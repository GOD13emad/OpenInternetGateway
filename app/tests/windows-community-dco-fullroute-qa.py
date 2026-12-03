#!/usr/bin/env python3
"""Disposable GitHub-hosted Windows: OpenVPN Community DCO IPv4 default-route QA.

This is NOT IPv6/DNS leak protection or a kill-switch acceptance test.
All network mutations are confined to a disposable GitHub Windows runner.
The test uses only a pinned peer, an owned adapter and bounded connection.
"""
import argparse
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

PROVIDER_CA = 'c0c7c3663bd229bce127647dece873d37e022a5d283a35b162bb125ac70bb9ff'
PROVIDER_CN = 'server.vpnbook.com'
PROVIDER_HOST = 'uk205.vpnbook.com'
ROUTE_PAIR = ('0.0.0.0/1', '128.0.0.0/1')


def module_from_path(path):
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location('oig_fullroute_' +
        path.stem.replace('-', '_'), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def route_indices(prefix):
    # Probe only, not a route mutation.
    output = scoped.ps(
        "@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '" + prefix +
        "' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceIndex)"
        " | ConvertTo-Json -Compress")
    if not output:
        return []
    result = json.loads(output)
    return [int(i) for i in (result if isinstance(result, list) else [result])]


def cleanup_owned_pair(prefix, index):
    if index in route_indices(prefix):
        scoped.ps(
            "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '" + prefix +
            "' -ErrorAction Stop | Where-Object {$_.InterfaceIndex -eq " +
            str(index) +
            "} | Remove-NetRoute -Confirm:$false -ErrorAction Stop", timeout=12)
    if index in route_indices(prefix):
        raise RuntimeError('OWNED_ROUTE_REMAINS_AFTER_CLEANUP')


def parse_effective_ipv4_route(raw, target, owned_index, owned_ip):
    """Strictly compare Windows best route AND selected source IP to DCO.

    A visible /1 pair is insufficient if a more-specific physical /32
    overrides the HTTPS destination. Windows Find-NetRoute reports the actual
    best MSFT_NetRoute plus its selected MSFT_NetIPAddress; require exactly
    one of each and refuse all partial/ambiguous output.
    """
    if type(raw) is not str or len(raw) > 2048 or type(owned_index) is not int:
        raise RuntimeError('FULLROUTE_EFFECTIVE_ROUTE_UNTRUSTED')
    try:
        destination = ipaddress.IPv4Address(target)
        owned_source = ipaddress.IPv4Address(owned_ip)
        value = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise RuntimeError('FULLROUTE_EFFECTIVE_ROUTE_UNTRUSTED') from exc
    if type(value) is not dict or set(value) != {
            'routeIndex', 'routePrefix', 'sourceIndex', 'sourceIp'}:
        raise RuntimeError('FULLROUTE_EFFECTIVE_ROUTE_UNTRUSTED')
    if (type(value['routeIndex']) is not int
            or type(value['sourceIndex']) is not int
            or type(value['routePrefix']) is not str
            or type(value['sourceIp']) is not str):
        raise RuntimeError('FULLROUTE_EFFECTIVE_ROUTE_UNTRUSTED')
    if value['routeIndex'] != owned_index or value['sourceIndex'] != owned_index:
        return False
    try:
        selected = ipaddress.IPv4Address(value['sourceIp'])
    except ipaddress.AddressValueError as exc:
        raise RuntimeError('FULLROUTE_EFFECTIVE_ROUTE_UNTRUSTED') from exc
    if selected != owned_source or value['routePrefix'] not in ROUTE_PAIR:
        return False
    return destination in ipaddress.IPv4Network(value['routePrefix'])


def effective_route_is_dco(target, owned_index, owned_ip):
    """Read-only fixed PowerShell query; no route/interface mutations."""
    target = str(ipaddress.IPv4Address(target))  # No caller-provided script.
    raw = scoped.ps(
        "$x=@(Find-NetRoute -RemoteIPAddress '" + target +
        "' -ErrorAction Stop); "
        "$r=@($x | Where-Object {$_.CimClass.CimClassName -eq 'MSFT_NetRoute'}); "
        "$s=@($x | Where-Object {$_.CimClass.CimClassName -eq 'MSFT_NetIPAddress'}); "
        "if ($r.Count -ne 1 -or $s.Count -ne 1) {throw 'AMBIGUOUS_EFFECTIVE_ROUTE'}; "
        "@{routeIndex=[int]$r[0].InterfaceIndex; "
        "routePrefix=[string]$r[0].DestinationPrefix; "
        "sourceIndex=[int]$s[0].InterfaceIndex; "
        "sourceIp=[string]$s[0].IPAddress} | ConvertTo-Json -Compress")
    return parse_effective_ipv4_route(raw, target, owned_index, owned_ip)


def bounded_fullroute_https_probe(baseline, owns_route, probe, diagnostic,
                                  pause=time.sleep):
    """Finite HTTPS acceptance, never a repair or a production VPN action.

    One curl error is weak evidence: require TWO consecutive, IDENTICAL
    public VPN egress addresses, each different from the direct baseline,
    with owned /1 routes, unchanged TUN and pinned session checked both
    before and after EVERY attempt. Only the exact transient HTTPS probe
    failure may be retried. A direct IP, lost ownership, malformed value,
    changed session, timer failure or unknown exception fails immediately.
    Raw IP addresses, stderr, credentials and logs are never exported.
    """
    if (type(baseline) is not str or not callable(owns_route)
            or not callable(probe) or type(diagnostic) is not dict
            or not callable(pause)):
        raise RuntimeError('FULLROUTE_QUORUM_ARGUMENTS_REFUSED')
    try:
        direct = ipaddress.IPv4Address(baseline)
    except ipaddress.AddressValueError as exc:
        raise RuntimeError('FULLROUTE_DIRECT_IP_INVALID') from exc
    if not direct.is_global:
        raise RuntimeError('FULLROUTE_DIRECT_NOT_PUBLIC')
    diagnostic.update({'attemptCount': 0, 'transientHttpsFailures': 0,
                       'httpsSuccessCount': 0, 'maxConsecutiveSuccesses': 0,
                       'twoConsecutiveSuccesses': False,
                       'ownedRouteStayedStable': True})
    last, consecutive = None, 0
    for index in range(4):
        if index:
            pause(0.35)
        if owns_route() is not True:
            diagnostic['ownedRouteStayedStable'] = False
            raise RuntimeError('FULLROUTE_ROUTE_OR_PROCESS_LOST')
        diagnostic['attemptCount'] += 1
        try:
            value = probe()
        except RuntimeError as exc:
            if str(exc) != 'HTTPS_EGRESS_PROBE_FAILED':
                raise
            diagnostic['transientHttpsFailures'] += 1
            value = None
        if owns_route() is not True:
            diagnostic['ownedRouteStayedStable'] = False
            raise RuntimeError('FULLROUTE_ROUTE_OR_PROCESS_LOST')
        if value is None:
            last, consecutive = None, 0
            continue
        if type(value) is not str:
            raise RuntimeError('FULLROUTE_UNTRUSTED_EGRESS_IP')
        try:
            via_vpn = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise RuntimeError('FULLROUTE_UNTRUSTED_EGRESS_IP') from exc
        if not via_vpn.is_global:
            raise RuntimeError('FULLROUTE_NONPUBLIC_EGRESS_IP')
        if via_vpn == direct:
            raise RuntimeError('FULLROUTE_EGRESS_MATCHES_DIRECT')
        diagnostic['httpsSuccessCount'] += 1
        consecutive = consecutive + 1 if via_vpn == last else 1
        last = via_vpn
        diagnostic['maxConsecutiveSuccesses'] = max(
            diagnostic['maxConsecutiveSuccesses'], consecutive)
        if consecutive >= 2:
            diagnostic['twoConsecutiveSuccesses'] = True
            return True
    raise RuntimeError('FULLROUTE_HTTPS_EGRESS_QUORUM_UNREACHED')


def offline_route_egress_quorum_regression():
    """Pure failures, no driver, PowerShell, routing or external probes."""
    calls=[]
    failures=iter((RuntimeError('HTTPS_EGRESS_PROBE_FAILED'),
                   '9.9.9.9', '9.9.9.9'))
    def retry_probe():
        calls.append('probe')
        entry=next(failures)
        if isinstance(entry, BaseException): raise entry
        return entry
    diag={}
    assert bounded_fullroute_https_probe(
        '1.1.1.1', lambda: True, retry_probe, diag,
        pause=lambda seconds: calls.append(('pause',seconds))) is True
    assert diag['attemptCount']==3 and diag['transientHttpsFailures']==1
    assert diag['twoConsecutiveSuccesses'] is True
    assert calls.count('probe')==3
    for bad in (lambda: '1.1.1.1', lambda: 'invalid-IP',
                lambda: (_ for _ in ()).throw(RuntimeError('UNKNOWN_NETWORK_FAILURE'))):
        try: bounded_fullroute_https_probe(
            '1.1.1.1',lambda: True,bad,{},pause=lambda _: None)
        except RuntimeError: pass
        else: raise RuntimeError('Untrusted egress accepted')
    checks=[True,False]
    try: bounded_fullroute_https_probe(
        '1.1.1.1',lambda: checks.pop(0),lambda: '9.9.9.9',{},pause=lambda _:None)
    except RuntimeError as err: assert str(err)=='FULLROUTE_ROUTE_OR_PROCESS_LOST'
    else: raise RuntimeError('Lost route after probe accepted')
    assert bounded_fullroute_https_probe(
        '1.1.1.1',lambda: True,lambda: '9.9.9.9',{},pause=lambda _:None) is True
    route = {'routeIndex': 42, 'sourceIndex': 42,
             'routePrefix': '0.0.0.0/1', 'sourceIp': '10.8.0.2'}
    assert parse_effective_ipv4_route(
        json.dumps(route),'9.9.9.9',42,'10.8.0.2') is True
    for altered in ({**route, 'routeIndex': 7},
                    {**route, 'sourceIndex': 7},
                    {**route, 'sourceIp': '10.8.0.9'},
                    {**route, 'routePrefix': '0.0.0.0/0'},
                    {**route, 'routePrefix': '128.0.0.0/1'}):
        assert parse_effective_ipv4_route(
            json.dumps(altered),'9.9.9.9',42,'10.8.0.2') is False
    for untrusted in ('{}','[]','{bad-json}',
                      json.dumps({**route, 'unexpected': True}),
                      json.dumps({**route, 'routeIndex': True})):
        try: parse_effective_ipv4_route(untrusted,'9.9.9.9',42,'10.8.0.2')
        except RuntimeError as err:
            assert str(err)=='FULLROUTE_EFFECTIVE_ROUTE_UNTRUSTED'
        else: raise RuntimeError('Ambiguous Windows effective route accepted')
    exhausted = {}
    def unreachable():
        raise RuntimeError('HTTPS_EGRESS_PROBE_FAILED')
    try:
        bounded_fullroute_https_probe('1.1.1.1',lambda: True,
                                     unreachable,exhausted,pause=lambda _:None)
    except RuntimeError as err:
        assert str(err)=='FULLROUTE_HTTPS_EGRESS_QUORUM_UNREACHED'
    else: raise RuntimeError('Four failed HTTPS calls accepted')
    assert exhausted['attemptCount']==4 and exhausted['transientHttpsFailures']==4
    # Alternating VPN addresses cannot establish one steady owned egress.
    changing = iter(('9.9.9.9','8.8.8.8','9.9.9.9','8.8.8.8'))
    try:
        bounded_fullroute_https_probe('1.1.1.1',lambda: True,
                                     lambda: next(changing),{},pause=lambda _:None)
    except RuntimeError as err:
        assert str(err)=='FULLROUTE_HTTPS_EGRESS_QUORUM_UNREACHED'
    else: raise RuntimeError('Unstable egress accepted')
    def broken_timer(_): raise RuntimeError('QUORUM_TIMER_UNKNOWN')
    try:
        bounded_fullroute_https_probe('1.1.1.1',lambda: True,
                                     unreachable,{},pause=broken_timer)
    except RuntimeError as err:
        assert str(err)=='QUORUM_TIMER_UNKNOWN'
    else: raise RuntimeError('Lost timer accepted')
    print('DCO_IPV4_FULLROUTE_BOUNDED_HTTPS_QUORUM_OFFLINE_PASS')


def check_host_guard(args):
    if os.environ.get('OIG_HOSTED_DCO_FULL_IPV4_QA') != '1':
        raise RuntimeError('FULL_IPV4_QA_EXPLICIT_OPT_IN_MISSING')
    root, receipt, exe = scoped.qa_guard(args)
    # Do not touch a host which has already been partially routed or managed
    # by an unrelated VPN, even when the host is a GitHub disposable runner.
    if any(route_indices(prefix) for prefix in ROUTE_PAIR):
        raise RuntimeError('PREEXISTING_SPLIT_DEFAULT_REFUSE_TO_TOUCH')
    return root, receipt, exe


def main(args):
    root, receipt, exe = check_host_guard(args)
    provider, helper = scoped.provider_modules()
    if (provider.EXPECTED_CA != PROVIDER_CA or
        provider.EXPECTED_CN != PROVIDER_CN or
        provider.ENDPOINT != PROVIDER_HOST):
        raise RuntimeError('PROVIDER_PIN_NOT_ACCEPTED')
    profile, profile_sha = provider.official_profile()
    password, updated = provider.official_login()
    if not re.fullmatch(r'[A-Za-z0-9]{4,32}', password):
        raise RuntimeError('PUBLIC_SHARED_LOGIN_CHANGED')
    files = []
    def private(name, value):
        output = scoped.write_private(root, name, value)
        files.append(output)
        return output
    pem = {tag: helper.extract_unique_pem(profile, tag)
           for tag in ('ca', 'cert', 'key')}
    ca = private('fullroute-ca.pem', pem['ca'] + '\n')
    cert = private('fullroute-client.pem', pem['cert'] + '\n')
    key = private('fullroute-client.key', pem['key'] + '\n')
    login = private('fullroute-login.txt', 'vpnbook\n' + password + '\n')
    password = ''
    log = root / 'fullroute-private-openvpn.log'
    # Use forward slashes; Windows backslashes are escapes in .ovpn files.
    lines = [
        'client', 'dev tun', 'dev-node ' + args.adapter, 'proto tcp-client',
        'remote ' + PROVIDER_HOST + ' 443', 'nobind', 'resolv-retry 1',
        'remote-cert-tls server', 'verify-x509-name ' + PROVIDER_CN + ' name',
        'ca "' + ca.as_posix() + '"', 'cert "' + cert.as_posix() + '"',
        'key "' + key.as_posix() + '"',
        'auth-user-pass "' + login.as_posix() + '"', 'auth-nocache',
        'data-ciphers AES-256-GCM:AES-128-GCM',
        'pull-filter ignore redirect-gateway',
        'pull-filter ignore route-ipv6',
        'pull-filter ignore dhcp-option',
        'redirect-gateway def1 block-local',
        'auth-retry none', 'connect-retry-max 1', 'verb 4',
        'log "' + log.as_posix() + '"', ''
    ]
    config = private('fullroute.ovpn', '\n'.join(lines))
    baseline = scoped.host_snapshot()
    baseline_ipv4 = scoped.echo_ipv4()
    pre_resolved_probe_ip = str(ipaddress.IPv4Address(socket.gethostbyname(scoped.PROBE_HOST)))
    result = {
        'schema': 'oig-hosted-windows-community-dco-ipv4-fullroute-v1',
        'sourceSha': os.environ['GITHUB_SHA'],
        'scope': 'disposable Windows real ovpn-dco IPv4 /1 route-pair only',
        'pinnedCaSha256': PROVIDER_CA, 'profileSha256': profile_sha,
        'publicCredentialUpdated': updated,
        'pinnedPeerVerified': False, 'dcoRoutePairActive': False,
        'publicIpv4ViaVpnVerified': False, 'httpsProbeDiagnostic': {},
        'ownedRoutesRemoved': False,
        'vpnProcessStopped': False, 'hostRoutesRestored': False,
        'hostDnsRestored': False,
        'ipv6LeakProtectionProven': False,
        'dnsLeakProtectionProven': False,
        'killSwitchProven': False, 'fullDeviceAccepted': False,
        'productionEngineChanged': False, 'ownerHostTouched': False,
        'pass': False
    }
    proc = None
    adapter_index = None
    failure = ''
    try:
        if any(route_indices(prefix) for prefix in ROUTE_PAIR):
            raise RuntimeError('PREEXISTING_SPLIT_ROUTE_LATE_REFUSED')
        proc = subprocess.Popen(
            [str(exe), '--config', str(config)], cwd=str(root),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        deadline = time.monotonic() + 70
        while time.monotonic() < deadline:
            info = log.read_text(errors='replace')[-180000:] if log.exists() else ''
            if ('Initialization Sequence Completed' in info and
                'VERIFY X509NAME OK: CN=' + PROVIDER_CN in info):
                result['pinnedPeerVerified'] = True
                break
            if proc.poll() is not None:
                raise RuntimeError('FULLROUTE_OPENVPN_EXITED_EARLY')
            time.sleep(0.4)
        if not result['pinnedPeerVerified']:
            raise RuntimeError('FULLROUTE_VPN_INIT_TIMEOUT')
        adapter = json.loads(scoped.ps(
            "Get-NetAdapter -Name '" + args.adapter +
            "' -ErrorAction Stop | Select-Object Name,Status,ifIndex,"
            "InterfaceDescription | ConvertTo-Json -Compress"))
        if ('OpenVPN' not in adapter['InterfaceDescription'] and
            'Data Channel Offload' not in adapter['InterfaceDescription']):
            raise RuntimeError('FULLROUTE_ADAPTER_UNTRUSTED')
        adapter_index = int(adapter['ifIndex'])
        owned_vpn_ip = scoped.interface_ip(args.adapter)
        if not owned_vpn_ip:
            raise RuntimeError('FULLROUTE_DCO_TUNNEL_IP_MISSING')
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            if all(route_indices(p) == [adapter_index] for p in ROUTE_PAIR):
                result['dcoRoutePairActive'] = True
                break
            time.sleep(0.4)
        if not result['dcoRoutePairActive']:
            raise RuntimeError('FULLROUTE_TWO_SPLIT_ROUTES_MISSING')
        target = pre_resolved_probe_ip
        def still_owned():
            if proc.poll() is not None:
                return False
            if not all(route_indices(p) == [adapter_index] for p in ROUTE_PAIR):
                return False
            if scoped.interface_ip(args.adapter) != owned_vpn_ip:
                return False
            if not effective_route_is_dco(target, adapter_index, owned_vpn_ip):
                return False
            # A stale successful initialization record must not hide a
            # restarted/replaced session during the external HTTPS window.
            recent = log.read_text(errors='replace')[-180000:]
            return (recent.count('Initialization Sequence Completed') == 1
                    and 'VERIFY X509NAME OK: CN=' + PROVIDER_CN in recent
                    and 'AUTH_FAILED' not in recent)
        result['httpsProbeDiagnostic'] = {}
        result['publicIpv4ViaVpnVerified'] = bounded_fullroute_https_probe(
            baseline_ipv4, still_owned,
            lambda: scoped.echo_ipv4(
                '--resolve', scoped.PROBE_HOST + ':443:' + target),
            result['httpsProbeDiagnostic'])
    except Exception as exc:
        failure = type(exc).__name__ + ':' + str(exc)[:120]
    finally:
        # This process was started by this test alone. Never kill by name.
        if proc:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=12)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=4)
                result['vpnProcessStopped'] = proc.poll() is not None
            except Exception as exc:
                failure += ';STOP_' + type(exc).__name__
        # OpenVPN should remove its routes. Only remove entries on our exact
        # owned adapter if it crashes before ordinary cleanup.
        if adapter_index is not None:
            for prefix in ROUTE_PAIR:
                try:
                    cleanup_owned_pair(prefix, adapter_index)
                except Exception as exc:
                    failure += ';ROUTE_' + type(exc).__name__
        try:
            result['ownedRoutesRemoved'] = all(
                not route_indices(prefix) for prefix in ROUTE_PAIR)
            restored = scoped.host_snapshot()
            result['hostRoutesRestored'] = baseline['routes'] == restored['routes']
            result['hostDnsRestored'] = baseline['dns'] == restored['dns']
        except Exception as exc:
            failure += ';RECHECK_' + type(exc).__name__
        for p in reversed(files):
            try:
                p.unlink(missing_ok=True)
            except Exception as exc:
                failure += ';SCRATCH_' + type(exc).__name__
        # Only fixed categories are exported, never raw logs or credentials.
        # OpenVPN may emit Options error before opening its log; this
        # classification is useful only when diagnostic text is available.
        private_log = log.read_text(errors='replace')[-100000:] if log.exists() else ''
        result['openvpnExitCode'] = proc.poll() if proc else None
        result['diagnosticSignals'] = {
            'optionsError': 'Options error:' in private_log,
            'unknownOption': 'Unrecognized option' in private_log,
            'driverError': any(x in private_log for x in (
                'ovpn-dco', 'TUN/TAP', 'DCO device')),
            'tlsError': 'TLS Error' in private_log,
            'peerVerifyError': 'VERIFY ERROR' in private_log,
            'authRejected': 'AUTH_FAILED' in private_log,
            'dnsConfigError': 'DNS' in private_log and 'error' in private_log.lower(),
            'routeAddError': any(x in private_log for x in (
                'ROUTE: route addition failed',
                'route addition failed', 'route-ipv6 add failed')),
            'fatalError': 'Exiting due to fatal error' in private_log
        }
        result['failureCategory'] = failure[:180]
        probe = result.get('httpsProbeDiagnostic', {})
        result['pass'] = bool(not failure and all(result[k] for k in (
            'pinnedPeerVerified', 'dcoRoutePairActive',
            'publicIpv4ViaVpnVerified', 'ownedRoutesRemoved',
            'vpnProcessStopped', 'hostRoutesRestored', 'hostDnsRestored'))
            and probe.get('twoConsecutiveSuccesses') is True
            and probe.get('ownedRouteStayedStable') is True
            and 2 <= probe.get('attemptCount', 0) <= 4
            and probe.get('maxConsecutiveSuccesses', 0) >= 2)
        with receipt.open('x', encoding='utf-8') as f:
            json.dump(result, f, indent=2)
            f.write('\n')
    if not result['pass']:
        raise RuntimeError('FULLROUTE_IPV4_QA_NOT_ACCEPTED_' + failure[:130])
    print('PASS_DISPOSABLE_DCO_IPV4_FULLROUTE_EGRESS_AND_TEARDOWN')


if __name__ == '__main__':
    if sys.argv[1:] == ['--offline-https-quorum-regression']:
        offline_route_egress_quorum_regression()
        raise SystemExit(0)
    try:
        parser = argparse.ArgumentParser()
        parser.add_argument('--root', required=True)
        parser.add_argument('--openvpn', required=True)
        parser.add_argument('--adapter', required=True)
        parser.add_argument('--receipt', required=True)
        args = parser.parse_args()
        scoped = module_from_path(
            Path(__file__).resolve().parent /
            'windows-community-dco-tunnel-qa.py')
        main(args)
    except Exception as exc:
        print('FAIL_HOSTED_DCO_IPV4_FULLROUTE_' +
              type(exc).__name__ + '_' + str(exc)[:170], file=sys.stderr)
        sys.exit(1)
