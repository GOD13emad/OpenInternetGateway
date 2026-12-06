#!/usr/bin/env python3
"""Disposable GitHub-hosted systemd dependency and root lifecycle QA.

Default mode: synthetic user units only. Root lifecycle mode: a transient
system service with the real LOCKED-only helper inside a fresh, named,
loopback-only network namespace. No persistent units, real NetworkManager
service, owner network, or boot persistence are tested or changed.
"""
import json
import os
from pathlib import Path
import pwd
import runpy
import stat
from dataclasses import asdict
import re
import subprocess
import sys
import time

SCHEMA = "oig-hosted-systemd-dependency-loss-v1"
REPO = Path(__file__).resolve().parents[2]
BOOTSTRAP = REPO / "app/backend/linux/killswitch_bootstrap.py"
MAX_WAIT = 10


def refuse(message):
    raise RuntimeError(message)


def scope(mode="--github-hosted-only"):
    env = os.environ
    uid = os.geteuid()
    run_id = env.get("GITHUB_RUN_ID", "")
    if (sys.argv[1:] != [mode]
            or uid == 0 or pwd.getpwuid(uid).pw_name != "runner"
            or Path("/.dockerenv").exists()
            or env.get("GITHUB_ACTIONS") != "true"
            or env.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or env.get("GITHUB_REPOSITORY") != "GOD13emad/OpenInternetGateway"
            or env.get("GITHUB_EVENT_NAME") != "pull_request"
            or not re.fullmatch(r"[0-9]{6,15}", run_id)
            or not env.get("GITHUB_WORKSPACE")
            or Path(env["GITHUB_WORKSPACE"]).resolve() != REPO
            or Path("/proc/1/comm").read_text().strip() != "systemd"):
        refuse("REFUSED: owner host or non-disposable runner")
    temp = Path(env.get("RUNNER_TEMP", "/not-the-runner-temp"))
    if (not temp.is_dir() or temp.is_symlink()
            or temp.stat().st_uid != uid or temp.stat().st_mode & 0o022):
        refuse("REFUSED: untrusted runner receipt directory")
    name = "oig-qa-loss-" + run_id
    return name, temp


def execute(args, timeout=10):
    if not isinstance(args, list) or not all(type(x) is str for x in args):
        refuse("Untrusted systemd argv")
    if args[:2] != ["/usr/bin/systemctl", "--user"]:
        refuse("Only user systemd permitted")
    p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=timeout, check=False)
    return p


def systemctl(*args, must=False):
    p = execute(["/usr/bin/systemctl", "--user", *args])
    if must and p.returncode != 0:
        refuse("User systemd refused " + args[0] + ": "
               + p.stderr.decode("utf8", "replace")[-280:])
    return p


def active(unit):
    return systemctl("is-active", "--quiet", unit).returncode == 0


def wait_until(check, seconds=MAX_WAIT):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return True
        time.sleep(0.125)
    return bool(check())


def write_exclusive(file, text):
    fd = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600)
    with os.fdopen(fd, "w", encoding="utf8") as out:
        out.write(text)
        out.flush()
        os.fsync(out.fileno())


def preview_is_strict():
    result = subprocess.run(
        ["/usr/bin/python3", "-B", "-I", str(BOOTSTRAP),
         "--print-noninstallable-nm-gate-preview"],
        capture_output=True, text=True, timeout=6, check=False)
    if result.returncode:
        refuse("Native boot preview unavailable")
    lines = [line.strip() for line in result.stdout.splitlines()
             if line and not line.lstrip().startswith("#")]
    if lines != ["[Unit]", "BindsTo=openinternetgateway-lockdown.service",
                 "After=openinternetgateway-lockdown.service"]:
        refuse("Unexpected real production preview dependency")
    return True


def main():
    name, temp = scope()  # MUST precede ALL systemd/filesystem actions
    preview_is_strict()
    if systemctl("is-system-running").returncode not in (0, 1):
        refuse("Hosted user systemd manager not running")
    if not Path("/usr/bin/sleep").is_file():
        refuse("Fixed synthetic executable unavailable")
    unit_dir = Path.home() / ".config/systemd/user"
    if unit_dir.is_symlink():
        refuse("Untrusted unit directory")
    unit_dir.mkdir(parents=True, exist_ok=True)
    if unit_dir.stat().st_uid != os.geteuid() or unit_dir.stat().st_mode & 0o022:
        refuse("User unit directory not private")
    guard = name + "-guard.service"
    dependent = name + "-dependent.service"
    guard_path = unit_dir / guard
    dependent_path = unit_dir / dependent
    if guard_path.exists() or dependent_path.exists():
        refuse("Existing unit collision")
    receipt_path = temp / "oig-hosted-systemd-dependency-loss.json"
    if receipt_path.exists() or receipt_path.is_symlink():
        refuse("Receipt collision")
    record = {
        "schema": SCHEMA,
        "pass": False,
        "hostedUserSystemdVerified": True,
        "productionBootServiceInstalled": False,
        "productionKillSwitchVerified": False,
        "ownerNetworkManagerTouched": False,
        "ownerNetworkChanged": False,
        "onlySyntheticUnits": True,
        "previewBindsToAfterExact": True,
        "syntheticDependenciesActive": False,
        "unexpectedGuardKillPropagatesStop": False,
        "skippedGuardBlocksDependent": False,
        "ownUnitsRemoved": False,
    }
    cleanup_error = None
    started = False
    created = []
    try:
        write_exclusive(guard_path, (
            "[Unit]\nDescription=Disposable OIG QA guard (not a firewall)\n"
            "[Service]\nType=simple\nExecStart=/usr/bin/sleep 70\n"
            "Restart=no\n"))
        created.append(guard_path)
        write_exclusive(dependent_path, (
            "[Unit]\nDescription=Disposable OIG QA dependent (not NM)\n"
            "BindsTo=" + guard + "\nAfter=" + guard + "\n"
            "[Service]\nType=simple\nExecStart=/usr/bin/sleep 70\n"
            "Restart=no\n"))
        created.append(dependent_path)
        systemctl("daemon-reload", must=True)
        systemctl("start", dependent, must=True)
        started = True
        if not wait_until(lambda: active(guard) and active(dependent), 4):
            refuse("Synthetic dependency startup not observed")
        record["syntheticDependenciesActive"] = True
        # Signal only the synthetic guard's main sleep process. No real
        # service is ever named in a mutating systemctl command.
        systemctl("kill", "--kill-whom=main", "--signal=SIGKILL", guard, must=True)
        if not wait_until(lambda: not active(dependent) and not active(guard)):
            refuse("BindsTo failed to propagate unexpected guard loss")
        if systemctl("is-failed", "--quiet", guard).returncode != 0:
            refuse("Synthetic guard did not enter failed state after SIGKILL")
        record["unexpectedGuardKillPropagatesStop"] = True
        systemctl("stop", dependent)
        systemctl("stop", guard)
        systemctl("reset-failed", dependent, guard)
        # Start condition skip must not leave BindsTo+After dependent active.
        guard_path.write_text(
            "[Unit]\nDescription=Disposable OIG QA skipped guard\n"
            "ConditionPathExists=" + str(temp / (name + "-never-created")) + "\n"
            "[Service]\nType=oneshot\nExecStart=/usr/bin/true\n"
            "RemainAfterExit=yes\n", encoding="utf8")
        systemctl("daemon-reload", must=True)
        systemctl("start", dependent)
        # Do not accept a transitory initial inactive state before systemd
        # has actually processed the skipped prerequisite start job.
        time.sleep(0.75)
        condition = systemctl("show", "-p", "ConditionResult", "--value",
                              guard, must=True).stdout.strip()
        if (condition != b"no"
                or active(guard) or active(dependent)):
            refuse("Skipped guard allowed dependent to start")
        time.sleep(0.25)
        if active(guard) or active(dependent):
            refuse("Skipped guard reactivated dependent")
        record["skippedGuardBlocksDependent"] = True
    finally:
        # The only systemd unit names we ever mutate are this run's exact
        # synthetic names; restore even if an assertion fails.
        for unit in (dependent, guard):
            p = systemctl("stop", unit)
            if p.returncode and started:
                cleanup_error = "SCOPED_UNIT_STOP_FAILED"
        systemctl("reset-failed", dependent, guard)
        for file in reversed(created):
            if file.is_symlink() or not file.is_file():
                cleanup_error = "SCOPED_UNIT_FILE_CHANGED"
            else:
                file.unlink()
        reload = systemctl("daemon-reload")
        if reload.returncode:
            cleanup_error = "SCOPED_RELOAD_FAILED"
        record["ownUnitsRemoved"] = (cleanup_error is None and
                                      not guard_path.exists() and
                                      not dependent_path.exists())
    record["pass"] = (record["syntheticDependenciesActive"]
                      and record["unexpectedGuardKillPropagatesStop"]
                      and record["skippedGuardBlocksDependent"]
                      and record["ownUnitsRemoved"])
    if cleanup_error:
        record["cleanupFailure"] = cleanup_error
    write_exclusive(receipt_path, json.dumps(record, sort_keys=True) + "\n")
    print("OIG_HOSTED_REAL_USER_SYSTEMD_DEPENDENCY_LOSS_RECEIPT="
          + json.dumps(record, sort_keys=True), flush=True)
    if not record["pass"]:
        refuse("Hosted synthetic systemd dependency loss not accepted")
    return 0


def root_lifecycle():
    """Only a disposable, exact-head hosted PR may create this fixture."""
    name, temp = scope("--root-lifecycle-hosted-only")
    if (os.environ.get("GITHUB_BASE_REF") != "integration/qa-v2520-20261019"
            or os.environ.get("GITHUB_HEAD_REF") != "qa/v2.5.20-operator-safety-20261019"):
        refuse("REFUSED: owner host or non-disposable runner")
    preview_is_strict()
    fixture = runpy.run_path(str(Path(__file__).with_name(
        "hosted-linux-root-boot-kernel-smoke.py")), run_name="oig_root_fixture")
    boot, contract, verifier = (fixture[k] for k in ("boot", "contract", "verifier"))
    approved = fixture["APPROVED"]
    # Do not stage privileged code beneath the hosted runner's /opt or
    # change its ownership/mode. These fixtures are visible at native
    # installed paths only in the transient service's mount namespace.
    stage = Path("/run") / (name + "-root-files")
    staged_opt = stage / "opt"
    staged_etc = stage / "etc"
    root = staged_opt / "open-internet-gateway"
    config = staged_etc / Path(contract.ROOT_CONFIG_DIR).name
    target = staged_opt / boot.INSTALLED_SCRIPT.parent.relative_to("/opt")
    manifest = config / contract.ROOT_CONFIG_NAME
    entry = target / "qa-namespace-entry.py"
    service_entry = boot.INSTALLED_SCRIPT.parent / entry.name
    nsname = name + "-root"
    nspath = Path("/run/netns") / nsname
    first = name + "-root-a.service"
    second = name + "-root-b.service"
    recovery = name + "-root-c.service"
    dependent = name + "-root-dependent.service"
    rootLifecycleReceipt = temp / "oig-hosted-root-systemd-lifecycle.json"
    units = (first, second, recovery, dependent)
    for path in (stage, nspath, rootLifecycleReceipt,
                 Path("/opt/open-internet-gateway"), Path(contract.ROOT_CONFIG_DIR)):
        if os.path.lexists(path):
            refuse("Existing root lifecycle fixture collision")
    for parent in (Path("/"), Path("/run")):
        if (parent.resolve(strict=True) != parent
                or not boot._is_immutable_root_path(parent, regular=False)):
            refuse("Untrusted disposable staging parent: " + str(parent))
    # Bind destinations must already be real directories, but we do not
    # depend on their host permissions or write anything beneath them.
    for parent in (Path("/opt"), Path("/etc")):
        if parent.resolve(strict=True) != parent or not parent.is_dir():
            refuse("Unexpected mount destination: " + str(parent))
    host_paths = {str(p): (p.stat().st_dev, p.stat().st_ino,
                           p.stat().st_uid, stat.S_IMODE(p.stat().st_mode))
                  for p in (Path("/opt"), Path("/etc"))}

    def privileged(args, *, check=True, timeout=15):
        p = subprocess.run(["/usr/bin/sudo", "-n", *map(str, args)],
                           stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=timeout, check=False)
        if check and p.returncode:
            refuse("Root lifecycle command failed: " +
                   p.stderr.decode("utf8", "replace")[-500:])
        return p

    def ctl(*args, check=True):
        return privileged(["/usr/bin/systemctl", *args], check=check)

    def property_of(unit, prop):
        value = ctl("show", "-p", prop, "--value", unit).stdout.decode(
            "utf8", "strict").strip()
        if not value or "\n" in value:
            refuse("Unverified systemd property: " + prop)
        return value

    for unit in units:
        if property_of(unit, "LoadState") != "not-found":
            refuse("Existing transient unit collision")
    host_inode = int(privileged(["/usr/bin/stat", "-Lc", "%i",
                                 "/proc/1/ns/net"]).stdout)
    namespace_inode = None
    created_dirs, created_files, attempted_units = [], [], []
    scratch_files = []
    required = (
        "privateNamespaceVerified", "rootOwnedFixtureVerified",
        "privateMountFixtureVerified", "hostInstallPathsUnchanged",
        "nativeReadyVerified", "watchdogHeartbeatAdvanced",
        "stopPreservedLockdown", "nativeRestartVerified",
        "syntheticDependentActive", "kernelLossStoppedGuardAndDependent",
        "explicitRecoveryVerified", "fixtureRemoved",
    )
    record = {
        "schema": "oig-hosted-root-systemd-lifecycle-v2",
        "pass": False, "productionKillSwitchVerified": False,
        "installedRootServiceVerified": False, "bootPersistenceVerified": False,
        "ownerNetworkChanged": False, "realNetworkManagerTouched": False,
        **{key: False for key in required},
    }

    def assert_namespace():
        if (namespace_inode is None or namespace_inode == host_inode
                or int(privileged(["/usr/bin/stat", "-Lc", "%i", nspath]).stdout)
                   != namespace_inode):
            refuse("Disposable namespace identity changed")

    def in_namespace(*argv):
        assert_namespace()
        return privileged(["/usr/sbin/ip", "netns", "exec", nsname, *argv])

    def table_names():
        data = json.loads(in_namespace("/usr/sbin/nft", "-j", "list", "tables").stdout)
        return [(x["table"]["family"], x["table"]["name"])
                for x in data["nftables"] if "table" in x]

    def locked():
        if table_names() != [("inet", boot.TABLE)]:
            refuse("Unexpected disposable table inventory")
        return boot.verify_guard_snapshot(
            approved, in_namespace("/usr/sbin/nft", "-j", "list", "table",
                                   "inet", boot.TABLE).stdout, verifier)

    def new_dir(path):
        privileged(["/usr/bin/mkdir", "-m", "0755", path])
        created_dirs.append(path)
        if not boot._is_immutable_root_path(path, regular=False):
            refuse("Untrusted created fixture directory: " + str(path))

    def put_file(src, dst, mode):
        if os.path.lexists(dst):
            refuse("Existing root fixture file")
        privileged(["/usr/bin/install", "-o", "root", "-g", "root",
                    "-m", mode, src, dst])
        created_files.append(dst)

    # Reuse the reviewed preview's exact service hardening, not its real
    # boot ordering. The transient QA-only namespace is mandatory.
    preview = boot.service_unit_preview().split("[Service]\n", 1)[1]
    properties = [line for line in preview.splitlines()
                  if line and not line.startswith(("#", "ExecStart="))]
    if (not {"Type=notify", "NotifyAccess=main", "WatchdogSec=20s",
             "NoNewPrivileges=true", "CapabilityBoundingSet=CAP_NET_ADMIN",
             "ProtectSystem=strict", "RestrictNamespaces=true"} <= set(properties)
            or any(line.startswith(("PrivateNetwork=", "NetworkNamespacePath=",
                                    "Exec", "Environment=", "User="))
                   and line != "User=root" for line in properties)):
        refuse("Unexpected production service preview")

    def start_guard(unit):
        assert_namespace()
        attempted_units.append(unit)
        opts = [*properties, "NetworkNamespacePath=" + str(nspath),
                "BindReadOnlyPaths=" + str(staged_opt) + ":/opt "
                + str(staged_etc) + ":/etc",
                "RuntimeMaxSec=90s", "TimeoutStopSec=10s"]
        mount_ids = [str(v) for p in (staged_opt, staged_etc)
                     for v in (p.stat().st_dev, p.stat().st_ino)]
        privileged(["/usr/bin/systemd-run", "--unit=" + unit,
                    *["--property=" + v for v in opts],
                    "/usr/bin/python3", "-B", "-I", service_entry,
                    str(namespace_inode), str(host_inode), *mount_ids], timeout=105)
        if property_of(unit, "ActiveState") != "active":
            refuse("Real systemd notify readiness not observed")
        pid = int(property_of(unit, "MainPID"))
        if pid <= 1 or int(privileged(["/usr/bin/stat", "-Lc", "%i",
                                      f"/proc/{pid}/ns/net"]).stdout) != namespace_inode:
            refuse("Native service not in pinned namespace")
        # Independently read the running service's mounted filesystems.
        for logical, staged in (("/opt", staged_opt), ("/etc", staged_etc)):
            observed = privileged(["/usr/bin/stat", "-Lc", "%d:%i",
                                   f"/proc/{pid}/root{logical}"]).stdout.decode().strip()
            expected = f"{staged.stat().st_dev}:{staged.stat().st_ino}"
            if observed != expected:
                refuse("Real service mount identity not verified: " + logical)
        record["privateMountFixtureVerified"] = True
        if not locked():
            refuse("Real kernel lockdown not verified")

    def stop(unit):
        ctl("stop", unit)
        if property_of(unit, "ActiveState") != "inactive":
            refuse("Transient unit did not stop")

    cleanup_ok = True
    try:
        # No physical interface, veth, route, DNS, or external traffic.
        privileged(["/usr/sbin/ip", "netns", "add", nsname])
        namespace_inode = int(privileged(["/usr/bin/stat", "-Lc", "%i", nspath]).stdout)
        assert_namespace()
        links = json.loads(in_namespace("/usr/sbin/ip", "-j", "link", "show").stdout)
        if ([x["ifname"] for x in links] != ["lo"] or table_names()
                or json.loads(in_namespace("/usr/sbin/ip", "-j", "route", "show").stdout)
                or json.loads(in_namespace("/usr/sbin/ip", "-6", "-j", "route", "show").stdout)):
            refuse("Fresh network namespace is not empty")
        record["privateNamespaceVerified"] = True

        for path in (stage, staged_opt, staged_etc, root, root / "resources",
                     root / "resources/backend", target, config):
            new_dir(path)
        for module in boot.MODULE_NAMES:
            src = BOOTSTRAP.parent / module
            if not src.is_file() or src.is_symlink():
                refuse("Untrusted root fixture source")
            put_file(src, target / module, "0644")
            if (not boot._is_immutable_root_path(target / module, regular=True)
                    or (target / module).read_bytes() != src.read_bytes()):
                refuse("Root-owned fixture mismatch")
        manifest_src = temp / (name + "-manifest.json")
        write_exclusive(manifest_src, json.dumps(
            {"schema": contract.SCHEMA, "approved": True, **asdict(approved)}))
        scratch_files.append(manifest_src)
        put_file(manifest_src, manifest, "0600")
        # This wrapper executes in the service's own namespace before the
        # product helper. It refuses host or mismatched namespace identity
        # and a non-loopback interface. exec retains systemd's MainPID.
        entry_src = temp / (name + "-entry.py")
        write_exclusive(entry_src, """import json, os, subprocess, sys
expected, host, opt_dev, opt_ino, etc_dev, etc_ino = map(int, sys.argv[1:])
for path, device, inode in (('/opt', opt_dev, opt_ino), ('/etc', etc_dev, etc_ino)):
    st = os.stat(path)
    if (st.st_dev, st.st_ino) != (device, inode) or st.st_uid != 0 or st.st_mode & 0o022:
        raise SystemExit('REFUSED: service mount identity mismatch')
    if not os.statvfs(path).f_flag & os.ST_RDONLY:
        raise SystemExit('REFUSED: service fixture mount is writable')
actual = os.stat('/proc/self/ns/net').st_ino
if actual != expected or actual == host:
    raise SystemExit('REFUSED: service network namespace mismatch')
links = json.loads(subprocess.check_output(
    ['/usr/sbin/ip', '-j', 'link', 'show'], timeout=5))
if [x['ifname'] for x in links] != ['lo']:
    raise SystemExit('REFUSED: non-loopback interface')
script = '/opt/open-internet-gateway/resources/backend/linux/killswitch_bootstrap.py'
os.execv('/usr/bin/python3', ['/usr/bin/python3', '-B', '-I', script, '--supervise-lockdown'])
""")
        scratch_files.append(entry_src)
        put_file(entry_src, entry, "0644")
        ms = manifest.stat()
        if (ms.st_uid != 0 or stat.S_IMODE(ms.st_mode) != 0o600
                or ms.st_nlink != 1 or not boot._is_immutable_root_path(entry, regular=True)):
            refuse("Root manifest or namespace entry not trusted")
        record["rootOwnedFixtureVerified"] = True

        start_guard(first)
        record["nativeReadyVerified"] = True
        stamp = property_of(first, "WatchdogTimestampMonotonic")
        if not stamp or stamp == "0" or not wait_until(
                lambda: property_of(first, "WatchdogTimestampMonotonic") not in
                ("", "0", stamp), 8):
            refuse("Real systemd watchdog heartbeat did not advance")
        record["watchdogHeartbeatAdvanced"] = True
        stop(first)
        record["stopPreservedLockdown"] = locked()
        start_guard(second)
        record["nativeRestartVerified"] = True
        attempted_units.append(dependent)
        privileged(["/usr/bin/systemd-run", "--unit=" + dependent,
                    "--property=BindsTo=" + second, "--property=After=" + second,
                    "--property=NetworkNamespacePath=" + str(nspath),
                    "--property=RuntimeMaxSec=70s", "/usr/bin/sleep", "60"])
        if property_of(dependent, "ActiveState") != "active":
            refuse("Synthetic dependent did not start")
        record["syntheticDependentActive"] = True
        # Deliberately lose ONLY the verified table in this private namespace.
        if not locked():
            refuse("Refused unverified guard loss injection")
        in_namespace("/usr/sbin/nft", "delete", "table", "inet", boot.TABLE)
        if not wait_until(lambda: property_of(second, "ActiveState") == "failed"
                          and property_of(dependent, "ActiveState") == "inactive", 15):
            refuse("Real root supervisor or synthetic dependent did not stop")
        if table_names():
            refuse("Unexpected auto-repair after loss")
        record["kernelLossStoppedGuardAndDependent"] = True
        start_guard(recovery)
        record["explicitRecoveryVerified"] = True
        stop(recovery)
    except Exception as exc:
        record["failureClass"] = type(exc).__name__
        record["failureDetail"] = str(exc)[:500]
    finally:
        for unit in reversed(attempted_units):
            try:
                ctl("stop", unit, check=False)
                ctl("reset-failed", unit, check=False)
                if not wait_until(lambda: property_of(unit, "ActiveState") == "inactive"
                                  and property_of(unit, "LoadState") == "not-found", 5):
                    cleanup_ok = False
            except Exception:
                cleanup_ok = False
        # Never delete a namespace whose identity was not independently pinned.
        if namespace_inode is not None and cleanup_ok:
            try:
                assert_namespace()
                privileged(["/usr/sbin/ip", "netns", "del", nsname])
            except Exception:
                cleanup_ok = False
        if cleanup_ok:
            for path in reversed(created_files):
                try:
                    privileged(["/usr/bin/rm", "--", path])
                except Exception:
                    cleanup_ok = False
            for path in reversed(created_dirs):
                try:
                    privileged(["/usr/bin/rmdir", "--", path])
                except Exception:
                    cleanup_ok = False
        for path in scratch_files:
            path.unlink()
        record["fixtureRemoved"] = cleanup_ok and not any(
            os.path.lexists(p) for p in (stage, nspath, *scratch_files))
        record["hostInstallPathsUnchanged"] = (
            not any(os.path.lexists(p) for p in
                    (Path("/opt/open-internet-gateway"), Path(contract.ROOT_CONFIG_DIR)))
            and all((Path(p).stat().st_dev, Path(p).stat().st_ino,
                     Path(p).stat().st_uid, stat.S_IMODE(Path(p).stat().st_mode)) == before
                    for p, before in host_paths.items()))
        record["pass"] = ("failureClass" not in record and
                          all(record[k] is True for k in required))
        write_exclusive(rootLifecycleReceipt, json.dumps(record, sort_keys=True) + "\n")
        print("OIG_HOSTED_ROOT_SYSTEMD_LIFECYCLE_RECEIPT=" +
              json.dumps(record, sort_keys=True), flush=True)
    if not record["pass"]:
        refuse("Transient root systemd lifecycle not accepted")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(root_lifecycle() if sys.argv[1:] == ["--root-lifecycle-hosted-only"] else main())
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from exc
