#!/usr/bin/env python3
"""One-shot GitHub-hosted, disposable Linux OpenVPN data-plane QA.

NEVER run this on an owner device. Root-mode requires GitHub-hosted runner
identity, and confines the real TUN/route mutations to an ephemeral netns.
The receipt has no password, private key, raw profile or OpenVPN log.
"""
import argparse
import datetime as dt
import hashlib
import html
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import shutil
import stat
import struct
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend' / 'linux'))
from ipv6_route_guard import verify_ipv6_route_inventory
import nft_killswitch_plan as nft_plan

# Intentionally a disposable QA table, NEVER the product boot table.
QA_NFT_TABLE = "oig_qa_killswitch"
assert nft_plan.TABLE == QA_NFT_TABLE

SOURCE = 'https://www.vpnbook.com/freevpn/openvpn'
PROFILE_URL = 'https://www.vpnbook.com/api/openvpn?hostname=uk205.vpnbook.com&protocol=tcp443'
ENDPOINT = 'uk205.vpnbook.com'
EXPECTED_CA = 'c0c7c3663bd229bce127647dece873d37e022a5d283a35b162bb125ac70bb9ff'
EXPECTED_CN = 'server.vpnbook.com'
PREFIX = '10.243.254.0/30'
HOST_IP = '10.243.254.1/30'
GUEST_IP = '10.243.254.2/30'

def https_get(url, limit=160000):
    request = urllib.request.Request(url, headers={'User-Agent': 'OIG-GitHub-Hosted-Linux-Provider-QA/1.0'})
    with urllib.request.urlopen(request, timeout=12, context=ssl.create_default_context()) as r:
        if r.status != 200 or r.url != url:
            raise RuntimeError('Unexpected URL, redirect or non-200 official HTTPS response')
        data = r.read(limit + 1)
        if not data or len(data) > limit:
            raise RuntimeError('Official HTTPS data missing or too large')
        return data

def official_login():
    page = https_get(SOURCE, 600000).decode('utf8', 'strict')
    page = re.sub(r'<script\b[^>]*>[\s\S]*?</script>', ' ', page, flags=re.I)
    page = re.sub(r'<style\b[^>]*>[\s\S]*?</style>', ' ', page, flags=re.I)
    page = html.unescape(re.sub(r'<[^>]+>', ' ', page))
    page = re.sub(r'\s+', ' ', page)
    section = re.search(r'VPN Credentials\b(.{0,1000})', page, re.I)
    if not section:
        raise RuntimeError('Public credential section not found')
    found = re.findall(
        r'Username\s+vpnbook\s+Copy\s+Password\s+([A-Za-z0-9]{4,32})'
        r'\s+Copy\s+Last updated:\s+([A-Za-z]{3}\s+\d{1,2},\s+\d{4})',
        section.group(1), flags=re.I)
    if len(found) != 1:
        raise RuntimeError('Public credential ambiguous or missing')
    password, updated = found[0]
    date = dt.datetime.strptime(updated, '%b %d, %Y').replace(tzinfo=dt.timezone.utc)
    age = dt.datetime.now(dt.timezone.utc) - date
    if age.total_seconds() < -86400 or age.total_seconds() > 21 * 86400:
        raise RuntimeError('Public shared credential date outside freshness policy')
    return password, date.date().isoformat()

def official_profile():
    raw = https_get(PROFILE_URL, 100000)
    s = raw.decode('utf8', 'strict')
    remotes = re.findall(r'(?m)^\s*remote\s+(\S+)\s+(\d+)\s*$', s)
    if remotes != [(ENDPOINT, '443')] or not re.search(r'(?mi)^\s*proto\s+tcp\s*$', s):
        raise RuntimeError('Official config target or transport changed')
    if not re.search(r'(?mi)^\s*dev\s+tun1\s*$', s):
        raise RuntimeError('Official config TUN device changed')
    if not re.search(r'(?mi)^\s*auth-user-pass\s*$', s):
        raise RuntimeError('Unexpected external credential file in official profile')
    if not re.search(r'(?mi)^\s*client\s*$', s):
        raise RuntimeError('Official profile is not client configuration')
    for tag in ('ca', 'cert', 'key'):
        if len(re.findall(r'(?mi)^<' + tag + r'>', s)) != 1:
            raise RuntimeError('Missing or ambiguous inline profile certificate')
    ca = re.search(r'<ca>\s*(-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----)\s*</ca>', s)
    if not ca:
        raise RuntimeError('Official inline CA unavailable')
    ca_hash = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca.group(1))).hexdigest()
    if ca_hash != EXPECTED_CA:
        raise RuntimeError('Official provider CA no longer matches preaccepted trust pin')
    # The official payload must never supply executable hooks or management sockets.
    if re.search(r'(?mi)^\s*(?:script-security|plugin|up|down|route-up|ipchange|'
                 r'client-connect|client-disconnect|learn-address|tls-verify|'
                 r'management|daemon|log|status|cd|chroot|remote-random)\b', s):
        raise RuntimeError('Unexpected active directive in official provider profile')
    if re.search(r'(?mi)^\s*(?:verify-x509-name|remote-cert-tls)\b', s):
        raise RuntimeError('Unexpected pre-existing trust override in official profile')
    hardened = s.rstrip() + '\nremote-cert-tls server\n' \
        + 'verify-x509-name ' + EXPECTED_CN + ' name\n' \
        + 'auth-nocache\n'  # Official config already provides its own verb setting.
    return hardened, hashlib.sha256(raw).hexdigest()

def sh(args, timeout=12, check=True):
    p = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError('Command failed safely: ' + args[0] + ' ' + (args[1] if len(args) > 1 else ''))
    return p.stdout.strip()

def get_host_snapshot():
    return {
        'routes': sh(['ip','-4','route','show'], check=False),
        'ipv6_routes': sh(['ip','-6','route','show'], check=False),
        'iptables': sh(['iptables-save'], check=False),
        'ip_forward': Path('/proc/sys/net/ipv4/ip_forward').read_text().strip(),
        'resolv_sha256': hashlib.sha256(Path('/etc/resolv.conf').read_bytes()).hexdigest()
    }

def canonical_effective_iptables(text):
    """Ignore only newly materialized, empty ACCEPT-only builtin tables.

    iptables-nft may retain an empty table after the last temporary rule is
    deleted. Nonempty rules, custom chains and non-ACCEPT policies MUST still
    match byte-for-byte after comment removal; no global flush is allowed.
    """
    defaults = {
        'filter': {'INPUT', 'OUTPUT', 'FORWARD'},
        'nat': {'PREROUTING', 'INPUT', 'OUTPUT', 'POSTROUTING'},
        'mangle': {'PREROUTING', 'INPUT', 'FORWARD', 'OUTPUT', 'POSTROUTING'},
        'raw': {'PREROUTING', 'OUTPUT'},
        'security': {'INPUT', 'OUTPUT', 'FORWARD'},
    }
    tables = {}
    table = None
    contents = []
    def process(name, rows):
        if not rows:
            return
        has_rule = any(not x.startswith(':') for x in rows)
        benign_chains = all(
            re.fullmatch(r':([A-Za-z0-9_-]+) ACCEPT \[0:0\]', x)
            and x.split()[0][1:] in defaults.get(name, set())
            for x in rows
        )
        if not has_rule and benign_chains:
            return
        tables[name] = tuple(rows)
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('*'):
            if table is not None:
                raise RuntimeError('Malformed firewall snapshot: nested table')
            table = line[1:]
            contents = []
        elif line == 'COMMIT':
            if table is None:
                raise RuntimeError('Malformed firewall snapshot: unexpected COMMIT')
            process(table, contents)
            table, contents = None, []
        elif table is not None:
            # Packet/byte counters are traffic state, not effective firewall rules.
            if line.startswith(':'):
                line = re.sub(r'\[\d+:\d+\]$', '[0:0]', line)
            contents.append(line)
        else:
            raise RuntimeError('Malformed firewall snapshot outside table')
    if table is not None:
        raise RuntimeError('Malformed firewall snapshot: unterminated table')
    return tables

def firewall_shape(tables):
    # Only chain names/policies, counts and digest; no rules or host IPs.
    return {
        name: {
            'chain_policies': [row.split()[0][1:] + ':' + row.split()[1]
                               for row in rows if row.startswith(':')],
            'rule_count': sum(row.startswith('-A ') for row in rows),
            'other_line_count': sum(not row.startswith(':') and
                                    not row.startswith('-A ') for row in rows),
            'effective_sha256': hashlib.sha256(
                ('\\n'.join(rows)).encode()).hexdigest(),
        }
        for name, rows in tables.items()
    }

def public_trace(ns, interface=None):
    cmd = ['ip','netns','exec',ns,'curl','-4','--noproxy','*','-fsS',
           '--connect-timeout','6','--max-time','18']
    if interface:
        cmd += ['--interface',interface]
    trace = sh(cmd + ['https://www.cloudflare.com/cdn-cgi/trace'], timeout=22)
    values = dict(line.split('=',1) for line in trace.splitlines() if '=' in line)
    ipaddress.IPv4Address(values['ip'])
    return {'ip': values['ip'], 'loc': values.get('loc','')}


def verify_dns_route_owned(route, resolver='1.1.1.1'):
    """Refuse a configured DNS resolver that can egress outside owned TUN."""
    address = ipaddress.ip_address(resolver)
    if address.version != 4 or not address.is_global:
        raise RuntimeError('Isolated DNS resolver must be a public IPv4 address')
    if not re.search(r'\bdev\s+tun1(?:\s|$)', route) or not re.search(r'\bsrc\s+\d+\.\d+\.\d+\.\d+(?:\s|$)', route):
        raise RuntimeError('Configured DNS resolver route is not owned by TUN')
    return True


def parse_process_stat(raw, pid, parent):
    # /proc/<pid>/stat comm may contain spaces or parentheses.
    left, sep, right = raw.rpartition(")")
    fields = right.split()
    if (not sep or not left.startswith(str(pid) + " (")
            or len(fields) < 20 or fields[0] not in ("R", "S", "D")
            or fields[1] != str(parent) or not fields[19].isdigit()
            or int(fields[19]) <= 0):
        raise RuntimeError("Owned OpenVPN process identity unavailable")
    return int(fields[19])


def exact_tun_fdinfo(raw, name):
    return [line for line in raw.splitlines() if line.startswith("iff:")] == [
        "iff:\t" + name]


def owned_tun_snapshot(process, namespace, executable, name="tun1"):
    """Read kernel metadata only for the Popen child owned by this trial.

    A userspace TUN descriptor is required; this scoped test does not
    certify Linux DCO, production IPC, or authorize firewall transitions.
    No command line, log contents, or credential bytes enter this snapshot.
    """
    if os.geteuid() != 0 or process.poll() is not None:
        raise RuntimeError("Root-owned live child required")
    base = Path("/proc") / str(process.pid)
    def start():
        return parse_process_stat((base / "stat").read_text(),
                                  process.pid, os.getpid())
    initial = start()
    status = (base / "status").read_text()
    uid = re.findall(r"(?m)^Uid:\s+([0-9]+\s+[0-9]+\s+[0-9]+\s+[0-9]+)$", status)
    if len(uid) != 1 or uid[0].split() != ["0"] * 4:
        raise RuntimeError("OpenVPN process is not root-owned")
    actual_exe = (base / "exe").stat()
    expected_exe = Path(executable).stat()
    exe_key = (expected_exe.st_dev, expected_exe.st_ino)
    if (actual_exe.st_dev, actual_exe.st_ino) != exe_key:
        raise RuntimeError("OpenVPN executable identity mismatch")
    net = (base / "ns/net").stat()
    expected_net = (Path("/run/netns") / namespace).stat()
    host_net = Path("/proc/self/ns/net").stat()
    net_key = (net.st_dev, net.st_ino)
    if (net_key != (expected_net.st_dev, expected_net.st_ino)
            or net_key == (host_net.st_dev, host_net.st_ino)):
        raise RuntimeError("OpenVPN is outside the trial namespace")
    dev = Path("/dev/net/tun").stat()
    if not stat.S_ISCHR(dev.st_mode):
        raise RuntimeError("TUN device is not a character device")
    fds = list((base / "fd").iterdir())
    if len(fds) > 256:
        raise RuntimeError("Unbounded OpenVPN descriptor inventory")
    matches = []
    for fd in fds:
        try:
            item = fd.stat()
            if stat.S_ISCHR(item.st_mode) and item.st_rdev == dev.st_rdev:
                info = (base / "fdinfo" / fd.name).read_text()
                if len(info) > 16384:
                    raise RuntimeError("Oversized TUN descriptor evidence")
                if exact_tun_fdinfo(info, name):
                    matches.append(fd.name)
        except FileNotFoundError:
            continue
    if len(matches) != 1:
        raise RuntimeError("Expected exactly one owned userspace TUN descriptor")
    links = json.loads(sh(["ip", "netns", "exec", namespace,
                           "ip", "-j", "-d", "link", "show", "dev", name]))
    if (not isinstance(links, list) or len(links) != 1
            or links[0].get("ifname") != name
            or type(links[0].get("ifindex")) is not int
            or links[0]["ifindex"] <= 0
            or links[0].get("linkinfo", {}).get("info_kind") != "tun"):
        raise RuntimeError("Kernel TUN interface identity unavailable")
    if process.poll() is not None or start() != initial:
        raise RuntimeError("OpenVPN identity changed during observation")
    return (process.pid, initial, exe_key, net_key,
            links[0]["ifindex"], matches[0])


MAX_SESSION_LOG = 262144
INITIALIZED = "Initialization Sequence Completed"
INITIALIZED_EVENT = re.compile(
    r"(?:\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)? )?" + INITIALIZED)
SESSION_FAILURE = re.compile(
    r"AUTH_FAILED|VERIFY[^\r\n]*ERROR|TLS Error:|SIG(?:USR1|HUP|TERM|INT)\b|"
    r"process restarting|Restart pause|restarting connection|process exiting|"
    r"Connection reset|Inactivity timeout|TLS handshake failed", re.IGNORECASE)


def no_reconnect_observed(first, current):
    """Bounded QA log corroboration only, NOT continuous session attestation."""
    if (type(first) is not bytes or type(current) is not bytes or not first
            or len(current) > MAX_SESSION_LOG or not current.startswith(first)
            or not first.endswith(b"\n") or not current.endswith(b"\n")):
        return False
    try:
        text = current.decode("utf8", "strict")
    except UnicodeError:
        return False
    if "\x00" in text or SESSION_FAILURE.search(text):
        return False
    return sum(INITIALIZED_EVENT.fullmatch(line) is not None
               for line in text.splitlines()) == 1 and sum(
        INITIALIZED_EVENT.fullmatch(line) is not None
        for line in first.decode("utf8", "strict").splitlines()) == 1


def private_log_snapshot(path, identity):
    # Re-open only our precreated root-owned private regular log. No raw
    # bytes or process identifiers are copied to the public receipt.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if ((st.st_dev, st.st_ino) != identity or not stat.S_ISREG(st.st_mode)
                or st.st_uid != 0 or st.st_nlink != 1
                or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > MAX_SESSION_LOG):
            raise RuntimeError("Private session log identity unavailable")
        data = stream.read(MAX_SESSION_LOG + 1)
        if len(data) > MAX_SESSION_LOG:
            raise RuntimeError("Private session log exceeds evidence bound")
        return data


INITIAL_STATES = frozenset((
    'CONNECTING', 'RESOLVE', 'TCP_CONNECT', 'WAIT', 'AUTH',
    'GET_CONFIG', 'ASSIGN_IP', 'ADD_ROUTES',
))


def parse_connected_state(line, peer):
    """Fixed IPv4 TCP 443 test only: never a production auth receipt."""
    fields = line.split(',')
    if (len(fields) != 8 or len(line) > 1024
            or not fields[0].isascii() or not fields[0].isdigit()
            or int(fields[0]) <= 0 or fields[1:3] != ['CONNECTED', 'SUCCESS']
            or fields[4] != peer or fields[5] != '443'
            or not fields[7].isascii() or not fields[7].isdigit()
            or not 0 < int(fields[7]) <= 65535):
        raise RuntimeError('Untrusted management connected state')
    try:
        for i in (3, 4, 6):
            if type(ipaddress.ip_address(fields[i])) is not ipaddress.IPv4Address:
                raise RuntimeError('Non-IPv4 management state')
    except ValueError as exc:
        raise RuntimeError('Invalid management state IP') from exc
    return line


def verified_management_history(history, peer):
    if not isinstance(history, list) or not 1 <= len(history) <= 32:
        raise RuntimeError('Missing or unbounded management history')
    prior = 0
    for i, line in enumerate(history):
        if type(line) is not str or len(line) > 1024:
            raise RuntimeError('Invalid management history record')
        if i == len(history)-1:
            parse_connected_state(line, peer)
        else:
            fields = line.split(',')
            if (not 2 <= len(fields) <= 9 or not fields[0].isascii()
                    or not fields[0].isdigit() or int(fields[0]) <= 0
                    or fields[1] not in INITIAL_STATES):
                raise RuntimeError('Unapproved history state before connection')
        stamp = int(line.split(',',1)[0])
        if stamp < prior:
            raise RuntimeError('Out-of-order management state history')
        prior = stamp
    return history[-1]


def exit_event_matches(event):
    return (type(event) is str and
            re.fullmatch(r">STATE:[1-9][0-9]*,EXITING,SIGTERM,,,,,", event)
            is not None)


class OwnedManagementStates:
    """Bounded read-only management evidence bound to one root Popen child."""
    def __init__(self, process, path, peer):
        if os.geteuid() != 0 or process.poll() is not None:
            raise RuntimeError('Live root-owned child required for management')
        parent, node = path.parent.stat(), path.lstat()
        if (path.parent.resolve() != path.parent or parent.st_uid != 0
                or stat.S_IMODE(parent.st_mode) != 0o700
                or node.st_uid != 0 or not stat.S_ISSOCK(node.st_mode)
                or node.st_nlink != 1):
            raise RuntimeError('Untrusted private management socket')
        self.process, self.path, self.peer = process, path, peer
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.stream = None
        try:
            self.sock.settimeout(8)
            self.sock.connect(str(path))
            creds = struct.unpack('3i', self.sock.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))
            if creds != (process.pid, 0, 0) or process.poll() is not None:
                raise RuntimeError('Management socket is not the owned root OpenVPN child')
            self.stream = self.sock.makefile('rb')
            if not re.fullmatch(
                r">INFO:OpenVPN Management Interface Version [0-9]+ -- type 'help' for more info",
                    self._line()):
                raise RuntimeError('Invalid management greeting')
            self.sock.sendall(b'state on all\n')
            rows = self._rows()
            if not rows or rows[0] != 'SUCCESS: real-time state notification set to ON':
                raise RuntimeError('Management history subscription refused')
            self.initial = verified_management_history(rows[1:], peer)
        except Exception:
            self.close()
            raise

    def _line(self):
        raw = self.stream.readline(2049)
        if not raw or len(raw) > 2048 or not raw.endswith(b'\n'):
            raise RuntimeError('Management stream closed, partial or oversized')
        try:
            return raw.decode('ascii', 'strict').rstrip('\r\n')
        except UnicodeError as exc:
            raise RuntimeError('Malformed management state bytes') from exc

    def _rows(self):
        rows = []
        for _ in range(34):
            row = self._line()
            if row == 'END':
                return rows
            if row.startswith('>'):
                raise RuntimeError('Unexpected async management transition')
            rows.append(row)
        raise RuntimeError('Unbounded management response')

    def confirm_unchanged(self):
        if self.process.poll() is not None:
            raise RuntimeError('Managed OpenVPN child is no longer live')
        self.sock.sendall(b'state\n')
        if self._rows() != [self.initial]:
            raise RuntimeError('Management session changed or lost')
        if self.process.poll() is not None:
            raise RuntimeError('Managed OpenVPN child stopped during observation')
        return True

    def confirm_exit(self):
        if not exit_event_matches(self._line()):
            raise RuntimeError('Expected owned OpenVPN SIGTERM exit event absent')
        if self.stream.read(1) != b'':
            raise RuntimeError('Owned OpenVPN management connection did not close')
        return True

    def close(self):
        if self.stream is not None:
            self.stream.close()
            self.stream = None
        self.sock.close()


def relock_on_failed_sample(sample, relock):
    """One bounded QA observation, not an always-on monitor or unlock.

    A bad result/exception must invoke the one owned namespace relock.
    If relock itself fails, do NOT convert it into a successful recovery.
    Neither callback is ever exposed by the product or broker IPC.
    """
    try:
        if sample() is not True:
            raise RuntimeError('Untrusted or incomplete session sample')
    except Exception:
        relock()
        return False
    return True


def bounded_qa_session_watch(sample, on_fault, pause=time.sleep):
    """Four consecutive private root-session checks with immediate relock.

    Test-only, NEVER an installed service, persistent watchdog or unlock.
    Every failed/unknown observation or timer exception invokes the caller's
    owned-namespace relock; it may already be RELOCKED by a nested observer.
    This is intentional: idempotent relock must *verify* kernel DROP again.
    The watcher must never retry, reopen the tunnel or mask a relock error.
    """
    if not all(callable(fn) for fn in (sample, on_fault, pause)):
        raise RuntimeError('Bounded QA watcher callbacks unavailable')
    verified = 0
    for index in range(4):
        try:
            if index:
                pause(0.35)
            result = sample()
        except Exception:
            on_fault()  # A timer/observer exception MUST relock immediately.
            raise
        if result is not True:
            on_fault()  # Even a pre-relocked observer revalidates kernel DROP.
            return verified, False
        verified += 1
    return verified, True


def offline_leak_guard_regression():
    # No nft on an owner machine, no accidental control from offline QA.
    fake = Trial(Path('/nonexistent/qa-only'), {})
    try:
        fake._nft_scope()
    except RuntimeError as error:
        assert str(error).startswith('REFUSED: nft test only')
    else:
        raise RuntimeError('Isolated NFT scope accepted a non-created namespace')
    assert nft_plan.TABLE == QA_NFT_TABLE != nft_plan.BOOT_TABLE
    # A sampled loss must relock; an uncertain relock cannot become PASS.
    observed = []
    assert relock_on_failed_sample(lambda: True,
                                   lambda: observed.append('unexpected')) is True
    assert not observed
    assert relock_on_failed_sample(lambda: False,
                                   lambda: observed.append('reject')) is False
    def sample_lost():
        raise RuntimeError('synthetic-root-provider-loss')
    assert relock_on_failed_sample(sample_lost,
                                   lambda: observed.append('error')) is False
    assert observed == ['reject', 'error']
    def relock_uncertain():
        raise RuntimeError('unknown-guard-transaction')
    try:
        relock_on_failed_sample(sample_lost, relock_uncertain)
    except RuntimeError as err:
        assert str(err) == 'unknown-guard-transaction'
    else:
        raise RuntimeError('Uncertain isolated relock was wrongly accepted')
    # A finite, timed sample window refuses gaps, false samples and errors.
    ticks, calls = [], []
    def healthy_sample():
        calls.append('sample')
        return True
    healthy_relocks = []
    assert bounded_qa_session_watch(
        healthy_sample, lambda: healthy_relocks.append('unexpected'),
        lambda interval: ticks.append(interval)) == (4, True)
    assert calls == ['sample'] * 4 and ticks == [0.35] * 3
    assert healthy_relocks == []
    calls.clear()
    def second_sample_lost():
        calls.append('sample')
        return relock_on_failed_sample(lambda: len(calls) != 2,
                                        lambda: calls.append('relocked'))
    assert bounded_qa_session_watch(second_sample_lost,
        lambda: calls.append('kernel-drop-verified'), lambda _: None) == (1, False)
    assert calls == ['sample','sample','relocked','kernel-drop-verified']
    calls.clear()
    def second_timer_lost(_):
        raise RuntimeError('QA-time-source-unavailable')
    try:
        bounded_qa_session_watch(
            healthy_sample, lambda: calls.append('timer-relocked'),
            second_timer_lost)
    except RuntimeError as err:
        assert str(err) == 'QA-time-source-unavailable'
    else:
        raise RuntimeError('Untrusted sampling timer accepted')
    assert calls == ['sample','timer-relocked']
    for sample, fault, pause in (
            (None, lambda: None, lambda _: None),
            (lambda: True, None, lambda _: None),
            (lambda: True, lambda: None, None)):
        try: bounded_qa_session_watch(sample, fault, pause)
        except RuntimeError: pass
        else: raise RuntimeError('Untrusted sampling callback accepted')
    def untrusted_relock():
        raise RuntimeError('simulated-watch-relock-failed')
    try:
        bounded_qa_session_watch(lambda: False, untrusted_relock, lambda _: None)
    except RuntimeError as err:
        assert str(err) == 'simulated-watch-relock-failed'
    else:
        raise RuntimeError('Failed watcher relock wrongly counted as recovery')
    # Regression must prove a loss midway through an active watch window
    # relocks immediately and suppresses all remaining samples.
    mid_samples, mid_relocks = [], []
    def mid_window_probe():
        mid_samples.append('sample')
        return len(mid_samples) < 3
    assert bounded_qa_session_watch(
        mid_window_probe, on_fault=lambda: mid_relocks.append('kernel-relock'),
        pause=lambda _: None) == (2, False)
    assert len(mid_samples) == 3 and mid_relocks == ['kernel-relock']
    # Timer failure must ALSO directly relock before propagating.
    mid_relocks.clear()
    def timer_fault(_): raise RuntimeError('broken-monotonic-clock')
    try:
        bounded_qa_session_watch(lambda: True,
                                 on_fault=lambda: mid_relocks.append('kernel-relock'),
                                 pause=timer_fault)
    except RuntimeError as err:
        assert str(err) == 'broken-monotonic-clock'
    else:
        raise RuntimeError('Timer loss was silently accepted')
    assert mid_relocks == ['kernel-relock']
    # Exercise the actual scoped observer's branching with synthetic read
    # responses only. No /proc inspection, kernel nft calls or owner egress.
    probe = Trial(Path('/nonexistent/qa-only'), {})
    probe.nft_state = 'TUNNEL'
    probe._nft_scope = lambda: None
    probe._guard_confirm = lambda state: None if state is True else (
        (_ for _ in ()).throw(RuntimeError('Expected narrow QA tunnel')))
    probe.management = type('SyntheticManager', (), {
        'confirm_unchanged': lambda self: True})()
    probe.proc, probe.vpn_executable = object(), '/fake/qa-only'
    probe.route_is_tunnel = lambda: True
    probe.ns_run = lambda *args: (
        'local ::1 dev lo table local\nfe80::/64 dev guest0 proto kernel\n'
        'ff00::/8 dev guest0\nunreachable default dev lo\n'
        if '-6' in args else '1.1.1.1 dev tun1 src 10.8.0.2 uid 1000')
    events = []
    def note_relock():
        events.append('isolated-relock')
        probe.nft_state = 'RELOCKED'
    probe.relock_guard = note_relock
    original_snapshot = globals()['owned_tun_snapshot']
    globals()['owned_tun_snapshot'] = lambda *args: (9, 'synthetic-tun')
    try:
        assert probe.sample_owned_provider_or_relock(
            (9, 'synthetic-tun')) is True
        assert events == [] and probe.nft_state == 'TUNNEL'
        assert probe.sample_owned_provider_or_relock(
            (9, 'synthetic-replaced-tun')) is False
        assert events == ['isolated-relock'] and probe.nft_state == 'RELOCKED'
        probe.nft_state = 'TUNNEL'
        def lost_management():
            raise RuntimeError('qa-observation-stream-closed')
        probe.management = type('DroppedManager', (), {
            'confirm_unchanged': lambda self: lost_management()})()
        assert probe.sample_owned_provider_or_relock(
            (9, 'synthetic-tun')) is False
        assert events == ['isolated-relock', 'isolated-relock']
        probe.nft_state = 'TUNNEL'
        probe.relock_guard = relock_uncertain
        try:
            probe.sample_owned_provider_or_relock((9, 'synthetic-tun'))
        except RuntimeError as err:
            assert str(err) == 'unknown-guard-transaction'
        else:
            raise RuntimeError('Unknown sampled loss relock accepted')
    finally:
        globals()['owned_tun_snapshot'] = original_snapshot
    # Second stop/cleanup after a verified loss-triggered relock must
    # preserve the locked kernel state rather than treating it as UNKNOWN.
    already = Trial(Path('/nonexistent/qa-only'), {})
    already.nft_state = 'RELOCKED'
    already.nft_touched = True
    checked = []
    def verify_locked(allowed):
        if allowed is not False:
            raise RuntimeError('Idempotent second stop must remain locked')
        checked.append(False)
    already._guard_confirm = verify_locked
    already.relock_guard()
    assert checked == [False] and already.nft_state == 'RELOCKED'
    already.nft_state = 'UNKNOWN'
    try:
        already.relock_guard()
    except RuntimeError as err:
        assert str(err) == 'Isolated NFT kernel state unknown'
    else:
        raise RuntimeError('Unknown nft guard state accepted')
    # Even if kernel relock is UNKNOWN, a test-owned child must be stopped.
    class SyntheticProcess:
        returncode = None
        def __init__(self):self.stopped = False
        def poll(self):return None if not self.stopped else -15
        def send_signal(self, sig):
            assert sig == signal.SIGTERM
            self.stopped = True
            self.returncode = -15
        def wait(self, timeout=9):return self.returncode
    child=SyntheticProcess()
    fake.proc=child
    def unknown_relock():raise RuntimeError('simulated-unknown-relock')
    fake.relock_guard=unknown_relock
    try:fake.stop_vpn()
    except RuntimeError as err:
        assert str(err)=='simulated-unknown-relock'
    else:raise RuntimeError('Unknown relock was silently accepted')
    assert child.stopped and fake.proc is None
    plan = nft_plan.render_lockdown('tun1','oigcn12345','1.1.1.1',443,'tcp',table=QA_NFT_TABLE)
    assert 'policy drop' in plan and 'oifname "tun1" accept' not in plan
    assert 'oifname "tun1" accept' in nft_plan.render_transition(
        'tun1','oigcn12345','1.1.1.1',443,'tcp',
        tunnel_allowed=True,table=QA_NFT_TABLE)
    assert exit_event_matches('>STATE:1796273342,EXITING,SIGTERM,,,,,')
    for event in ('', 'EXITING', '>STATE:0,EXITING,SIGTERM,,,,,',
                  '>STATE:1796273342,CONNECTED,SUCCESS,,,,,',
                  '>STATE:1796273342,EXITING,SIGUSR1,,,,,',
                  '>STATE:1796273342,EXITING,SIGTERM,,,,,extra',
                  '>STATE:1796273342,EXITING,SIGTERM,,,,,\n'):
        assert not exit_event_matches(event)
    good = '1796273342,CONNECTED,SUCCESS,10.8.0.2,203.0.113.8,443,10.243.254.2,42000'
    assert parse_connected_state(good, '203.0.113.8') == good
    for bad in (good.replace('CONNECTED','RECONNECTING'), good.replace('SUCCESS','FAIL'),
                good.replace('203.0.113.8','203.0.113.9'), good.replace(',443,',',444,'),
                good.replace('1796273342','0'), good.replace('10.8.0.2','not-an-ip'),
                good + ',extra', good + '\n', good.replace('42000','65536')):
        try: parse_connected_state(bad, '203.0.113.8')
        except RuntimeError: pass
        else: raise RuntimeError('Invalid management state accepted')
    assert verified_management_history(['1796273339,CONNECTING,,,,,,',good], '203.0.113.8') == good
    for history in ((good,good), ('1796273339,RECONNECTING,,,,,,',good),
                    ('1796273339,EXITING,,,,,,',), ('broken',good),
                    ('1796273339,CONNECTING,,,,,,',)):
        try: verified_management_history(list(history), '203.0.113.8')
        except RuntimeError: pass
        else: raise RuntimeError('Invalid management history accepted')
    # Synthetic evidence is not a live process or a production receipt.
    first = b"2026-12-03 00:00:00 Initialization Sequence Completed\n"
    assert no_reconnect_observed(first, first + b"Data Channel: cipher AES-256-GCM\n")
    push = b"PUSH: Received control message: 'PUSH_REPLY,ping 10,ping-restart 60'\n"
    assert no_reconnect_observed(push + first, push + first)
    assert not no_reconnect_observed(first, first + b"\xff\n")
    assert not no_reconnect_observed(b"unexpected " + first, b"unexpected " + first)
    for changed in (
        b"", first[:-1], b"replacement\n" + first, first + first,
        first + b"SIGUSR1[soft,connection-reset] received, process restarting\n",
        first + b"Connection reset, restarting\n", first + b"TLS Error: handshake failed\n",
        first + b"AUTH_FAILED\n", first + b"VERIFY X509NAME ERROR: CN=wrong\n",
        first + b"SIGTERM[hard,] received, process exiting\n",
        first + b"x" * 262145,
    ):
        assert not no_reconnect_observed(first, changed)
    assert not no_reconnect_observed(b"", first)
    prefix = "123 (openvpn test) S 42 " + "0 " * 17
    assert parse_process_stat(prefix + "987 0", 123, 42) == 987
    for raw, pid, parent in ((prefix + "987 0", 124, 42),
                             (prefix + "987 0", 123, 43),
                             (prefix.replace(" S ", " Z ") + "987 0", 123, 42),
                             (prefix + "0 0", 123, 42), ("123 broken", 123, 42)):
        try:
            parse_process_stat(raw, pid, parent)
        except RuntimeError:
            pass
        else:
            raise RuntimeError("Invalid process identity accepted")
    assert exact_tun_fdinfo("pos:\t0\niff:\ttun1\n", "tun1")
    for raw in ("iff:\ttun10\n", "iff:\ttun1\niff:\ttun1\n",
                "prefix iff:\ttun1\n", "iff:\ttun2\n", ""):
        assert not exact_tun_fdinfo(raw, "tun1")
    safe = 'local ::1 dev lo table local\nfe80::/64 dev guest0 proto kernel\nff00::/8 dev guest0\nunreachable default dev lo\n'
    assert verify_ipv6_route_inventory(safe)
    assert verify_ipv6_route_inventory(safe + '2001:4860:1::/48 dev tun1\n')
    assert verify_dns_route_owned('1.1.1.1 dev tun1 src 10.8.0.2 uid 1000')
    dangerous = (
        'default via fe80::1 dev guest0',
        '2001:4860:4860::/48 dev guest0 table 123',
        'fc00::/7 dev guest0',
        'local 2001:4860::2 dev lo table local',
        'unknown-token-prefix dev guest0',
    )
    for route in dangerous:
        try:
            verify_ipv6_route_inventory(safe + route + '\n')
        except (RuntimeError, ValueError):
            pass
        else:
            raise RuntimeError('Fail-closed IPv6 leak guard accepted foreign route')
    for route, resolver in (
        ('1.1.1.1 via 10.243.254.1 dev guest0 src 10.243.254.2', '1.1.1.1'),
        ('1.1.1.1 dev tun1 src 10.8.0.2', '127.0.0.53'),
        ('1.1.1.1 dev tun1', '1.1.1.1'),
    ):
        try:
            verify_dns_route_owned(route, resolver)
        except (RuntimeError, ValueError):
            pass
        else:
            raise RuntimeError('Fail-closed DNS leak guard accepted bypass or ambiguous source')
    print('HOSTED_LINUX_OFFLINE_DNS_IPV6_ROUTE_LEAK_NEGATIVE_PASS')


class Trial:
    def __init__(self, scratch, receipt):
        suffix = str(os.getpid() % 100000)
        self.ns = 'oig-ci-' + suffix
        self.host_link = 'oigch' + suffix
        self.guest_link = 'oigcn' + suffix
        self.scratch = scratch
        self.receipt = receipt
        self.proc = None
        self.ns_created = False
        self.host_link_created = False
        self.changed_forward = False
        self.forward_before = ''
        self.firewall_undo = []
        self.management = None
        self.nft_state = "NEW"
        self.nft_touched = False
    def ns_run(self, *args, timeout=12):
        return sh(['ip','netns','exec',self.ns,*args], timeout=timeout)
    def _nft_scope(self):
        # This is not a generally accessible root service or an owner test.
        if (os.geteuid() != 0 or not self.ns_created
                or os.getenv('GITHUB_ACTIONS') != 'true'
                or os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted'
                or os.getenv('GITHUB_REPOSITORY') != 'GOD13emad/OpenInternetGateway'
                or os.getenv('GITHUB_EVENT_NAME') != 'pull_request'
                or re.fullmatch(r'[0-9]+', os.getenv('GITHUB_RUN_ID', '')) is None):
            raise RuntimeError('REFUSED: nft test only inside hosted disposable namespace')
        target = (Path('/run/netns') / self.ns).stat()
        host = Path('/proc/self/ns/net').stat()
        if (target.st_ino == host.st_ino or target.st_dev != host.st_dev
                or self.ns_run('readlink', '/proc/self/ns/net') !=
                'net:[' + str(target.st_ino) + ']'):
            raise RuntimeError('Isolated NFT kernel namespace unavailable')

    def _nft_rules(self):
        self._nft_scope()
        raw = self.ns_run('nft','-j','list','chain','inet',QA_NFT_TABLE,'output')
        if len(raw) > 65536:
            raise RuntimeError('Unbounded isolated NFT state')
        document = json.loads(raw)
        chains = [row['chain'] for row in document.get('nftables', [])
                  if isinstance(row, dict) and 'chain' in row]
        rules = [row['rule'] for row in document.get('nftables', [])
                 if isinstance(row, dict) and 'rule' in row]
        if (len(chains)!=1 or chains[0].get('policy')!='drop'
                or chains[0].get('hook')!='output'
                or len(rules) not in (4,5)):
            raise RuntimeError('Isolated NFT output shape not locked')
        return rules

    def _guard_confirm(self, tunnel_allowed):
        rules = self._nft_rules()
        present = any(rule.get('expr') == [
            {'match':{'op':'==','left':{'meta':{'key':'oifname'}},
                      'right':'tun1'}},
            {'accept':None}] for rule in rules)
        if present is not tunnel_allowed or len(rules) != (5 if tunnel_allowed else 4):
            raise RuntimeError('Isolated NFT tunnel rule not in expected state')
        fw = json.loads(self.ns_run('nft','-j','list','chain','inet',QA_NFT_TABLE,'forward'))
        chains = [row['chain'] for row in fw.get('nftables', [])
                  if isinstance(row,dict) and 'chain' in row]
        if len(chains)!=1 or chains[0].get('policy')!='drop':
            raise RuntimeError('Isolated NFT forward policy not DROP')

    def _guard_batch(self, stage):
        self._nft_scope()
        if stage == 'LOCKED':
            if self.nft_state != 'NEW':
                raise RuntimeError('Cannot install isolated guard twice')
            existing = json.loads(self.ns_run('nft','-j','list','tables'))
            if any(row.get('table',{}).get('name') == QA_NFT_TABLE
                   for row in existing.get('nftables',[]) if isinstance(row,dict)):
                raise RuntimeError('Isolated NFT table collision')
            script = nft_plan.render_lockdown('tun1',self.guest_link,
                         self.provider_peer_ipv4,443,'tcp',table=QA_NFT_TABLE)
        elif stage in ('TUNNEL','RELOCKED'):
            if self.nft_state != ('LOCKED' if stage == 'TUNNEL' else 'TUNNEL'):
                raise RuntimeError('Isolated NFT transition has invalid state')
            script = nft_plan.render_transition('tun1',self.guest_link,
                         self.provider_peer_ipv4,443,'tcp',
                         tunnel_allowed=stage=='TUNNEL',table=QA_NFT_TABLE)
        else:
            raise RuntimeError('Unrecognized isolated NFT transition')
        file=self.scratch/('guard-'+stage+'.nft')
        fd=os.open(file,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w',encoding='ascii') as f:
            f.write(script);f.flush();os.fsync(f.fileno())
        self.nft_state='UNKNOWN'
        self.nft_touched=True
        self.ns_run('nft','-c','-f',str(file))
        self.ns_run('nft','-f',str(file))
        self._guard_confirm(stage == 'TUNNEL')
        self.nft_state=stage
        return True

    def _guard_drop_count(self):
        rules=self._nft_rules()
        drops=[r['expr'][0]['counter']['packets'] for r in rules
               if isinstance(r.get('expr'),list) and len(r['expr'])==2
               and isinstance(r['expr'][0],dict)
               and 'counter' in r['expr'][0]
               and r['expr'][1]=={'drop':None}]
        if len(drops)!=1 or type(drops[0]) is not int:
            raise RuntimeError('No single isolated NFT drop counter')
        return drops[0]

    def _guard_probe_physical_dns(self):
        # Bind to ephemeral veth INSIDE the trial netns; never test on owner NIC.
        self._nft_scope()
        before=self._guard_drop_count()
        source=('import socket\n'
                's=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n'
                's.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,'
                +repr(self.guest_link.encode()+b'\0')+')\n'
                'for _ in range(4):\n'
                ' try:s.sendto(b"x",("9.9.9.9",53))\n'
                ' except OSError:pass\n'
                's.close()\n')
        self.ns_run('python3','-B','-c',source)
        if self._guard_drop_count()-before < 4:
            raise RuntimeError('Physical DNS kernel drop counter did not advance')
        return True

    def install_guard(self):
        self.receipt['isolated_guard_initial_lockdown_verified'] = self._guard_batch('LOCKED')
        self.receipt['isolated_guard_locked_physical_dns_dropped'] = (
            self._guard_probe_physical_dns())

    def permit_verified_tunnel(self):
        if (self.management is None or
                not self.management.confirm_unchanged() or
                owned_tun_snapshot(self.proc,self.ns,self.vpn_executable)!=self.vpn_identity
                or not self.receipt.get('configured_dns_route_tunnel_owned')
                or not self.receipt.get('ipv6_no_foreign_routes_all_tables')):
            raise RuntimeError('Independent live provider attestation unavailable')
        self.receipt['isolated_guard_attested_tun_allow_verified'] = (
            self._guard_batch('TUNNEL'))
        self.receipt['isolated_guard_active_physical_dns_dropped'] = (
            self._guard_probe_physical_dns())

    def sample_owned_provider_or_relock(self, expected_identity):
        """Read-only bounded sample; fail closed in the *private* QA kernel.

        It is not a production daemon, ongoing watch loop or proof of
        device-wide VPN loss coverage. The intentionally wrong comparison
        fixture in benchmark() tests real kernel relock while TUN is live.
        """
        self._nft_scope()
        if self.nft_state != 'TUNNEL':
            raise RuntimeError('No currently permitted QA tunnel to monitor')

        def observe():
            self._guard_confirm(True)
            if (self.management is None or
                    self.management.confirm_unchanged() is not True):
                raise RuntimeError('Owned provider management session lost')
            if owned_tun_snapshot(
                    self.proc, self.ns, self.vpn_executable) != expected_identity:
                raise RuntimeError('Owned provider TUN identity changed')
            if not self.route_is_tunnel():
                raise RuntimeError('Owned provider route lost')
            if not verify_dns_route_owned(
                    self.ns_run('ip','-4','route','get','1.1.1.1')):
                raise RuntimeError('Owned provider DNS route lost')
            if verify_ipv6_route_inventory(
                    self.ns_run('ip','-6','route','show','table','all')) is not True:
                raise RuntimeError('Owned provider IPv6 inventory untrusted')
            return True

        return relock_on_failed_sample(observe, self.relock_guard)

    def relock_guard(self):
        if self.nft_state == 'TUNNEL':
            self.receipt['isolated_guard_relocked_before_vpn_stop'] = (
                self._guard_batch('RELOCKED'))
            self.receipt['isolated_guard_relocked_physical_dns_dropped'] = (
                self._guard_probe_physical_dns())
        elif self.nft_state in ('LOCKED', 'RELOCKED'):
            # Repeated cleanup after a verified loss-triggered relock must
            # verify kernel DROP again, never mutate or unconditionally PASS.
            self._guard_confirm(False)
        elif self.nft_touched:
            raise RuntimeError('Isolated NFT kernel state unknown')

    def delete_guard(self):
        if not self.nft_touched or not self.ns_created:
            return
        self._nft_scope()
        result=subprocess.run(['ip','netns','exec',self.ns,'nft','delete','table',
                               'inet',QA_NFT_TABLE],capture_output=True,timeout=8)
        remaining=subprocess.run(['ip','netns','exec',self.ns,'nft','list','table',
                                  'inet',QA_NFT_TABLE],capture_output=True,timeout=8)
        if result.returncode or remaining.returncode == 0:
            raise RuntimeError('Isolated NFT table could not be removed')
        self.receipt['isolated_guard_removed'] = True
        self.nft_state = 'REMOVED'

    def create(self):
        if sh(['ip','route','show',PREFIX],check=False):
            raise RuntimeError('Existing host route conflicts with isolated trial prefix')
        default = sh(['ip','-4','route','show','default'])
        m = re.search(r'\bdev\s+([A-Za-z0-9_.:-]+)', default)
        if not m:
            raise RuntimeError('No explicit physical runner default-route interface')
        outbound = m.group(1)
        sh(['ip','netns','add',self.ns])
        self.ns_created = True
        sh(['ip','link','add',self.host_link,'type','veth','peer','name',self.guest_link])
        self.host_link_created = True
        sh(['ip','link','set',self.guest_link,'netns',self.ns])
        sh(['ip','addr','add',HOST_IP,'dev',self.host_link])
        sh(['ip','link','set',self.host_link,'up'])
        self.ns_run('ip','link','set','lo','up')
        self.ns_run('ip','addr','add',GUEST_IP,'dev',self.guest_link)
        self.ns_run('ip','link','set',self.guest_link,'up')
        self.ns_run('ip','route','add','default','via','10.243.254.1')
        self.forward_before = Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()
        if self.forward_before != '1':
            Path('/proc/sys/net/ipv4/ip_forward').write_text('1\n')
            self.changed_forward = True
        rules = [
            (['iptables','-I','FORWARD','1','-i',self.host_link,'-o',outbound,'-j','ACCEPT'],
             ['iptables','-D','FORWARD','-i',self.host_link,'-o',outbound,'-j','ACCEPT']),
            (['iptables','-I','FORWARD','1','-i',outbound,'-o',self.host_link,
              '-m','conntrack','--ctstate','ESTABLISHED,RELATED','-j','ACCEPT'],
             ['iptables','-D','FORWARD','-i',outbound,'-o',self.host_link,
              '-m','conntrack','--ctstate','ESTABLISHED,RELATED','-j','ACCEPT']),
            (['iptables','-t','nat','-I','POSTROUTING','1','-s',PREFIX,'-o',outbound,
              '-j','MASQUERADE'],
             ['iptables','-t','nat','-D','POSTROUTING','-s',PREFIX,'-o',outbound,
              '-j','MASQUERADE'])
        ]
        for insert, remove in rules:
            sh(insert)
            self.firewall_undo.append(remove)
        # netns-local resolver file bind mount, never replaces the runner host DNS.
        nsdir = Path('/etc/netns') / self.ns
        nsdir.mkdir(parents=True, exist_ok=False)
        # Explicit public test resolver. This file is bind-mounted only into
        # ip netns exec; it never edits the owner/runner /etc/resolv.conf.
        # The real DNS path is verified through the connected TUN below.
        (nsdir/'resolv.conf').write_text('nameserver 1.1.1.1\n')
        # Pin DNS once via the runner host; OpenVPN still verifies the actual peer cert.
        addr = socket.getaddrinfo(ENDPOINT, 443, family=socket.AF_INET,
                                  type=socket.SOCK_STREAM)[0][4][0]
        (nsdir/'hosts').write_text(Path('/etc/hosts').read_text() + '\n' + addr + ' ' + ENDPOINT + '\n')
        self.provider_peer_ipv4 = addr
        self.receipt['namespace_created'] = True
        self.receipt['runner_interface'] = outbound
    def start_vpn(self, conf, auth):
        log = self.scratch / 'openvpn.log'
        with os.fdopen(os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                               os.O_NOFOLLOW, 0o600), 'wb') as stream:
            st = os.fstat(stream.fileno())
            self.log_identity = (st.st_dev, st.st_ino)
        self.session_log = log
        management_socket = self.scratch / 'management.sock'
        if os.path.lexists(management_socket):
            raise RuntimeError('Existing private management socket')
        args = ['ip','netns','exec',self.ns,'openvpn','--config',str(conf),
                '--auth-user-pass',str(auth),'--auth-nocache','--auth-retry','none',
                '--connect-timeout','10','--connect-retry-max','1','--resolv-retry','0',
                '--verb','3','--log',str(log),
                '--management',str(management_socket),'unix',
                '--management-client-user','root']
        executable = shutil.which("openvpn")
        if not executable:
            raise RuntimeError("OpenVPN executable unavailable")
        self.vpn_executable = str(Path(executable).resolve(strict=True))
        args[4] = self.vpn_executable
        self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     start_new_session=True)
        deadline = time.monotonic() + 65
        while time.monotonic() < deadline:
            raw = private_log_snapshot(log, self.log_identity)
            text = raw.decode('utf8', 'strict')
            if raw and not raw.endswith(b'\n'):
                time.sleep(.1)
                continue
            if 'AUTH_FAILED' in text or 'VERIFY ERROR' in text or 'TLS Error:' in text:
                raise RuntimeError('Provider rejected credentials, trust or TLS')
            if 'Initialization Sequence Completed' in text:
                checks = {
                    'trusted_ca': 'VERIFY OK: depth=1, CN=vpnbook.com' in text,
                    'trusted_server_certificate': 'VERIFY OK: depth=0, CN=server.vpnbook.com' in text,
                    'exact_peer_cn': 'VERIFY X509NAME OK: CN=server.vpnbook.com' in text,
                    'public_user_authenticated': 'PUSH_REPLY' in text
                }
                self.receipt['trust_checks'] = checks
                if not all(checks.values()):
                    raise RuntimeError('Provider initialization occurred without all trust proofs')
                self.vpn_identity = owned_tun_snapshot(
                    self.proc, self.ns, self.vpn_executable)
                self.session_log_initial = private_log_snapshot(log, self.log_identity)
                if not no_reconnect_observed(raw, self.session_log_initial):
                    raise RuntimeError('Initial session log evidence incomplete or ambiguous')
                self.management = OwnedManagementStates(
                    self.proc, management_socket, self.provider_peer_ipv4)
                self.receipt['root_owned_management_peer_verified'] = True
                self.receipt['management_initial_connected_verified'] = True
                self.receipt['root_owned_tun_process_verified'] = True
                return
            if self.proc.poll() is not None:
                raise RuntimeError('OpenVPN exited before initialization')
            time.sleep(.3)
        raise RuntimeError('Timed out waiting for authenticated TUN initialization')
    def route_is_tunnel(self):
        a = self.ns_run('ip','-4','route','get','1.1.1.1')
        b = self.ns_run('ip','-4','route','get','8.8.8.8')
        return 'dev tun1' in a and 'dev tun1' in b
    def benchmark(self):
        ns = ['ip','netns','exec',self.ns]
        route = self.route_is_tunnel()
        self.receipt['route_tunnel_two_destinations'] = route
        if not route:
            raise RuntimeError('Two representative IPv4 destinations not routed via TUN')
        # A clean default alone is insufficient: a foreign specific route or
        # policy-routing table can leak IPv6 while both default probes pass.
        ipv6_routes = self.ns_run('ip','-6','route','show','table','all')
        self.receipt['ipv6_no_foreign_routes_all_tables'] = verify_ipv6_route_inventory(ipv6_routes)
        for address in ('2606:4700:4700::1111', '2001:4860:4860::8888'):
            check = subprocess.run(['ip','netns','exec',self.ns,'ip','-6','route','get',address],
                                   text=True,capture_output=True,timeout=8)
            if check.returncode != 0:
                if not re.search(r'Network is unreachable|No route to host',check.stderr):
                    raise RuntimeError('IPv6 route lookup failed without proved unreachable state')
            elif not re.search(r'\bdev\s+tun1(?:\s|$)',check.stdout) and not check.stdout.startswith(
                    ('unreachable ', 'prohibit ', 'blackhole ')):
                raise RuntimeError('IPv6 probe has foreign effective egress route')
        self.receipt['ipv6_representative_destinations_no_foreign_egress'] = True
        resolver = Path('/etc/netns') / self.ns / 'resolv.conf'
        contents = resolver.read_text(encoding='ascii')
        effective_resolver = self.ns_run('cat','/etc/resolv.conf')
        if contents.strip() != 'nameserver 1.1.1.1' or effective_resolver != contents.strip():
            raise RuntimeError('Isolated DNS resolver was unexpectedly replaced or not mounted')
        self.receipt['namespace_resolver_effective'] = True
        self.receipt['configured_dns_route_tunnel_owned'] = verify_dns_route_owned(
            self.ns_run('ip','-4','route','get','1.1.1.1'))
        self.permit_verified_tunnel()
        exit_trace = public_trace(self.ns, 'tun1')
        self.receipt['vpn_egress'] = exit_trace
        if exit_trace['loc'] == 'IR':
            raise RuntimeError('VPN egress unexpectedly located in IR')
        # No @server override: dig reads the netns-owned /etc/resolv.conf.
        # A passing explicit @1.1.1.1 test alone would not validate normal
        # resolver behavior. Recheck its effective route after DNS execution.
        dns = self.ns_run('dig','+short','+time=4','+tries=1','dns.google','A',timeout=10)
        addresses = [x for x in dns.splitlines() if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', x)]
        self.receipt['configured_dns_resolver_clean'] = (
            '8.8.8.8' in addresses and '10.10.34.35' not in addresses and
            verify_dns_route_owned(self.ns_run('ip','-4','route','get','1.1.1.1')))
        if not self.receipt['configured_dns_resolver_clean']:
            raise RuntimeError('Configured DNS resolver through tunnel not proven')
        # Keep trial traffic small; bind to TUN rather than using runner direct NIC.
        dl = sh(ns + ['curl','-4','--noproxy','*','-fsS','--interface','tun1',
                      '--connect-timeout','6','--max-time','30',
                      '--output','/dev/null','--write-out','%{size_download} %{time_total}',
                      'https://speed.cloudflare.com/__down?bytes=1000000'],timeout=35)
        dbytes,dsecs = map(float,dl.split())
        if dbytes < 900000 or dsecs <= 0:
            raise RuntimeError('VPN-bound download size/timing invalid')
        payload = self.scratch/'upload.bin'
        payload.write_bytes(os.urandom(262144))
        payload.chmod(0o600)
        ul = sh(ns + ['curl','-4','--noproxy','*','-fsS','--interface','tun1',
                      '--connect-timeout','6','--max-time','30',
                      '--data-binary','@'+str(payload),
                      '--output','/dev/null','--write-out','%{size_upload} %{time_total}',
                      'https://speed.cloudflare.com/__up'],timeout=35)
        ubytes,usecs = map(float,ul.split())
        if ubytes < 262144 or usecs <= 0:
            raise RuntimeError('VPN-bound upload size/timing invalid')
        self.receipt['download_mbps'] = round(dbytes * 8 / dsecs / 1000000, 2)
        self.receipt['upload_mbps'] = round(ubytes * 8 / usecs / 1000000, 2)
        self.receipt['throughput_path'] = 'tunnel-interface-bound'
        self.receipt['tunnel_route_verified_after_transfer'] = self.route_is_tunnel()
        if not self.receipt['tunnel_route_verified_after_transfer']:
            raise RuntimeError('TUN routes changed during throughput transfer')
        self.receipt['configured_dns_route_owned_after_transfer'] = verify_dns_route_owned(
            self.ns_run('ip','-4','route','get','1.1.1.1'))
        self.receipt['ipv6_no_foreign_routes_after_transfer'] = verify_ipv6_route_inventory(
            self.ns_run('ip','-6','route','show','table','all'))
        self.receipt['same_owned_tun_after_transfer'] = (
            owned_tun_snapshot(self.proc, self.ns, self.vpn_executable)
            == self.vpn_identity)
        if not self.receipt['same_owned_tun_after_transfer']:
            raise RuntimeError('Owned OpenVPN process or TUN changed during transfer')
        self.receipt['no_reconnect_observed_in_private_log'] = no_reconnect_observed(
            self.session_log_initial,
            private_log_snapshot(self.session_log, self.log_identity))
        if not self.receipt['no_reconnect_observed_in_private_log']:
            raise RuntimeError('Observed session log changed, incomplete or reconnect detected')
        self.receipt['management_same_session_after_transfer'] = (
            self.management is not None and self.management.confirm_unchanged())
        if not self.receipt['management_same_session_after_transfer']:
            raise RuntimeError('Management session continuity not observed')
        count, repeated = bounded_qa_session_watch(
            lambda: self.sample_owned_provider_or_relock(self.vpn_identity),
            self.relock_guard)
        self.receipt['isolated_guard_bounded_watch_sample_count'] = count
        self.receipt['isolated_guard_bounded_watch_verified'] = (
            repeated and count == 4)
        self.receipt['isolated_guard_live_owned_session_sample_verified'] = (
            self.receipt['isolated_guard_bounded_watch_verified'])
        if not self.receipt['isolated_guard_bounded_watch_verified']:
            raise RuntimeError('Bounded sampled session watch did not stay owned')
        # Inject ONLY a wrong EXPECTED identity on the third observation
        # of another live, bounded window. The actual OpenVPN child, TUN,
        # Management socket and network remain untouched until nft relocks.
        assert type(self.vpn_identity) is tuple and len(self.vpn_identity) == 6
        wrong_identity = self.vpn_identity[:-1] + ('__qa_identity_fault__',)
        probes = 0
        def midwindow_loss_sample():
            nonlocal probes
            probes += 1
            identity = self.vpn_identity if probes <= 2 else wrong_identity
            return self.sample_owned_provider_or_relock(identity)
        good_before_loss, uninterrupted = bounded_qa_session_watch(
            midwindow_loss_sample, self.relock_guard)
        self.receipt['isolated_guard_midwindow_loss_probe_count'] = probes
        self.receipt['isolated_guard_midwindow_loss_preceding_ok'] = good_before_loss
        self.receipt['isolated_guard_midwindow_loss_relocked'] = (
            not uninterrupted and probes == 3 and good_before_loss == 2
            and self.nft_state == 'RELOCKED')
        self.receipt['isolated_guard_synthetic_identity_loss_relocked'] = (
            self.receipt['isolated_guard_midwindow_loss_relocked'])
        if not self.receipt['isolated_guard_midwindow_loss_relocked']:
            raise RuntimeError('Mid-window owned session loss did not relock')
        self._guard_confirm(False)
        self.receipt['isolated_guard_synthetic_loss_dns_dropped'] = (
            self._guard_probe_physical_dns())
        self.receipt['data_plane_pass'] = True
    def stop_vpn(self):
        # Fail-closed before stopping the one owned VPN process. Never unlock.
        relock_error = None
        try:
            self.relock_guard()
        except Exception as exc:
            relock_error = exc
        if self.proc is None:
            if self.management is not None:
                self.management.close()
                self.management = None
            if relock_error is not None:
                raise relock_error
            return
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:self.proc.wait(timeout=9)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=4)
                self.receipt['openvpn_forced_kill'] = True
        manager, self.management = self.management, None
        shutdown_error = None
        if manager is not None:
            try:
                if (self.receipt.get('data_plane_pass')
                        and not self.receipt.get('openvpn_forced_kill')):
                    self.receipt['management_exit_and_eof_verified'] = manager.confirm_exit()
            except Exception as exc:
                shutdown_error = exc
            finally:
                manager.close()
        self.receipt['openvpn_exit_code'] = self.proc.returncode
        self.proc = None
        if relock_error is not None:
            raise relock_error
        if shutdown_error is not None:
            raise shutdown_error
    def cleanup(self):
        errors = []
        try:self.stop_vpn()
        except Exception as e:errors.append('openvpn stop: '+type(e).__name__)
        if self.ns_created:
            try:
                # Verify OpenVPN removed its own routes before deleting the netns.
                self.receipt['route_restored_in_namespace'] = not self.route_is_tunnel()
            except Exception:
                self.receipt['route_restored_in_namespace'] = False
        try:self.delete_guard()
        except Exception as e:errors.append('nft cleanup: '+type(e).__name__)
        for undo in reversed(self.firewall_undo):
            try:sh(undo)
            except Exception as e:errors.append('firewall undo: '+type(e).__name__)
        if self.host_link_created:
            try:sh(['ip','link','del',self.host_link])
            except Exception as e:errors.append('veth cleanup: '+type(e).__name__)
        if self.ns_created:
            try:sh(['ip','netns','del',self.ns])
            except Exception as e:errors.append('netns cleanup: '+type(e).__name__)
        if self.changed_forward:
            try:Path('/proc/sys/net/ipv4/ip_forward').write_text(self.forward_before + '\n')
            except Exception as e:errors.append('forward restore: '+type(e).__name__)
        nsdir = Path('/etc/netns') / self.ns
        for part in ('resolv.conf','hosts'):
            try:(nsdir/part).unlink(missing_ok=True)
            except Exception as e:errors.append('netns resolver cleanup: '+type(e).__name__)
        try:nsdir.rmdir()
        except FileNotFoundError:pass
        except Exception as e:errors.append('netns dir cleanup: '+type(e).__name__)
        self.receipt['cleanup_errors'] = errors

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--offline-leak-guard-regression', action='store_true')
    parser.add_argument('--probe-official-source-only', action='store_true')
    parser.add_argument('--run-hosted-tunnel', action='store_true')
    args = parser.parse_args()
    if sum((args.offline_leak_guard_regression, args.probe_official_source_only,
            args.run_hosted_tunnel)) != 1:
        parser.error('Select exactly one mode')
    if args.offline_leak_guard_regression:
        offline_leak_guard_regression()
        return 0
    if args.run_hosted_tunnel and (os.geteuid() != 0 or
            os.getenv('GITHUB_ACTIONS') != 'true' or
            os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted' or
            os.getenv('GITHUB_REPOSITORY') != 'GOD13emad/OpenInternetGateway'):
        raise SystemExit('REFUSED: owner host or non-disposable runner')
    conf, profile_sha = official_profile()
    password, credential_date = official_login()
    if args.probe_official_source_only:
        print(json.dumps({'source':'official HTTPS', 'target':ENDPOINT,'profile_sha256':profile_sha,
                          'ca_der_sha256':EXPECTED_CA,'credential_update':credential_date,
                          'credential_value_emitted':False,'tunnel_started':False}, sort_keys=True))
        return 0
    if not Path('/dev/net/tun').exists():
        raise SystemExit('NO_TUN_DEVICE_ON_HOSTED_RUNNER')
    temp = Path(os.environ['RUNNER_TEMP'])
    receipt_file = temp/'oig-linux-provider-dataplane.json'
    if receipt_file.exists():
        raise SystemExit('Receipt already exists; no blind rerun')
    rec = {'schema':'oig-hosted-linux-provider-v1','utc':dt.datetime.now(dt.timezone.utc).isoformat(),
           'scope':'disposable GitHub-hosted Linux TUN data-plane only; not owner physical Linux',
           'provider':ENDPOINT, 'ca_der_sha256':EXPECTED_CA,'server_cn':EXPECTED_CN,
           'profile_sha256':profile_sha,'public_credential_updated':credential_date,
           'server_identity_verified':False,'public_user_authenticated':False,
           'data_plane_pass':False,'host_runner_recovered':False,
           'root_owned_tun_process_verified':False,
           'same_owned_tun_after_transfer':False,
           'no_reconnect_observed_in_private_log':False,
           'root_owned_management_peer_verified':False,
           'management_initial_connected_verified':False,
           'management_same_session_after_transfer':False,
           'management_exit_and_eof_verified':False,
           'continuous_session_attestation':False,
           'production_session_attestation':False,
           'production_unlock_authorized':False,
           'isolated_guard_initial_lockdown_verified':False,
           'isolated_guard_locked_physical_dns_dropped':False,
           'isolated_guard_attested_tun_allow_verified':False,
           'isolated_guard_active_physical_dns_dropped':False,
           'isolated_guard_relocked_before_vpn_stop':False,
           'isolated_guard_relocked_physical_dns_dropped':False,
           'isolated_guard_removed':False,
           'isolated_guard_live_owned_session_sample_verified':False,
           'isolated_guard_bounded_watch_verified':False,
           'isolated_guard_bounded_watch_sample_count':0,
           'isolated_guard_midwindow_loss_probe_count':0,
           'isolated_guard_midwindow_loss_preceding_ok':0,
           'isolated_guard_midwindow_loss_relocked':False,
           'isolated_guard_synthetic_identity_loss_relocked':False,
           'isolated_guard_synthetic_loss_dns_dropped':False,
           'physical_owner_kill_switch_verified':False}
    baseline = get_host_snapshot()
    with tempfile.TemporaryDirectory(prefix='oig-hosted-provider-',dir=temp) as path:
        scratch = Path(path)
        os.chmod(scratch,0o700)
        cfg = scratch/'vpnbook.ovpn'
        cfg.write_text(conf)
        cfg.chmod(0o600)
        auth = scratch/'auth.txt'
        with os.fdopen(os.open(auth,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'w') as file:
            file.write('vpnbook\n' + password + '\n')
        password = ''
        trial = Trial(scratch, rec)
        try:
            trial.create()
            rec['direct_ip_before_tunnel'] = public_trace(trial.ns)
            trial.install_guard()
            trial.start_vpn(cfg,auth)
            rec['server_identity_verified'] = True
            rec['public_user_authenticated'] = True
            trial.benchmark()
        except Exception as e:
            rec['failure_category'] = type(e).__name__
            rec['failure_message'] = str(e)[:300]
        finally:
            trial.cleanup()
    after = get_host_snapshot()
    rec['host_snapshot_surface_equal'] = {
        name: baseline[name] == after[name] for name in baseline
    }
    effective_before = canonical_effective_iptables(baseline['iptables'])
    effective_after = canonical_effective_iptables(after['iptables'])
    rec['firewall_effective_equivalent'] = effective_before == effective_after
    rec['firewall_before_shape'] = firewall_shape(effective_before)
    rec['firewall_after_shape'] = firewall_shape(effective_after)
    rec['host_runner_recovered'] = (
        all(same for name, same in rec['host_snapshot_surface_equal'].items()
            if name != 'iptables')
        and rec['firewall_effective_equivalent']
        and not rec.get('cleanup_errors')
    )
    rec['completed_utc'] = dt.datetime.now(dt.timezone.utc).isoformat()
    rec['pass'] = bool(rec['server_identity_verified'] and rec['public_user_authenticated'] and
                       rec['data_plane_pass'] and rec['tunnel_route_verified_after_transfer'] and
                       rec.get('root_owned_tun_process_verified') and
                       rec.get('same_owned_tun_after_transfer') and
                       rec.get('no_reconnect_observed_in_private_log') and
                       rec.get('root_owned_management_peer_verified') and
                       rec.get('management_initial_connected_verified') and
                       rec.get('management_same_session_after_transfer') and
                       rec.get('management_exit_and_eof_verified') and
                       rec.get('isolated_guard_initial_lockdown_verified') and
                       rec.get('isolated_guard_locked_physical_dns_dropped') and
                       rec.get('isolated_guard_attested_tun_allow_verified') and
                       rec.get('isolated_guard_active_physical_dns_dropped') and
                       rec.get('isolated_guard_relocked_before_vpn_stop') and
                       rec.get('isolated_guard_relocked_physical_dns_dropped') and
                       rec.get('isolated_guard_removed') and
                       rec.get('isolated_guard_live_owned_session_sample_verified') and
                       rec.get('isolated_guard_bounded_watch_verified') and
                       rec.get('isolated_guard_bounded_watch_sample_count') == 4 and
                       rec.get('isolated_guard_midwindow_loss_relocked') and
                       rec.get('isolated_guard_midwindow_loss_probe_count') == 3 and
                       rec.get('isolated_guard_midwindow_loss_preceding_ok') == 2 and
                       rec.get('isolated_guard_synthetic_identity_loss_relocked') and
                       rec.get('isolated_guard_synthetic_loss_dns_dropped') and
                       rec.get('configured_dns_route_tunnel_owned') and
                       rec.get('configured_dns_resolver_clean') and
                       rec.get('namespace_resolver_effective') and
                       rec.get('configured_dns_route_owned_after_transfer') and
                       rec.get('ipv6_no_foreign_routes_all_tables') and
                       rec.get('ipv6_representative_destinations_no_foreign_egress') and
                       rec.get('ipv6_no_foreign_routes_after_transfer') and
                       rec.get('route_restored_in_namespace') and rec['host_runner_recovered'] and
                       not rec.get('openvpn_forced_kill') and not rec.get('failure_message'))
    with os.fdopen(os.open(receipt_file,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'w') as file:
        json.dump(rec,file,indent=2,sort_keys=True)
        file.write('\n')
    # The receipt contains no credentials or key material; make it readable by
    # the unprivileged GitHub artifact-upload step without relaxing its mode.
    os.chown(receipt_file, temp.stat().st_uid, temp.stat().st_gid)
    print('HOSTED_PROVIDER_RECEIPT='+json.dumps(rec,sort_keys=True))
    return 0 if rec['pass'] else 1

if __name__ == '__main__':
    raise SystemExit(main())
