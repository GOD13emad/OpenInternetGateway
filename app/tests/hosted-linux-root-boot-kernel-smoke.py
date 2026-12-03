#!/usr/bin/env python3
"""Root boot-lockdown core against REAL nft kernel in disposable hosted Docker.

Not a boot service or production Kill Switch. Uses a dedicated TEST adapter
for the exact root boot policy, never relaxes installed-root-file validation
of NativeBootBackend, and only touches inet/oig_guard in disposable Docker.
It MUST refuse an owner host even if invoked by root or with a spoofed flag.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import shutil
from dataclasses import asdict
import subprocess
import sys
import tempfile

BACKEND = Path(__file__).resolve().parents[1] / "backend/linux"
sys.path.insert(0, str(BACKEND))
import killswitch_bootstrap as boot
import killswitch_lifecycle_contract as contract
import killswitch_nft_executor as verifier
import nft_killswitch_plan as policy

RECEIPT = Path("/out/oig-hosted-root-boot-kernel.json")
APPROVED = contract.Approved(
    1001, "c1234567-1234-4234-8234-123456789abc",
    "tun99", "eth0", "1.1.1.1", 443, "tcp",
    "a" * 64, "server.example.com"
)


def scope_guard():
    if sys.argv[1:] != ["--isolated-docker-only"]:
        raise RuntimeError("REFUSED: owner host or non-disposable runner")
    try:
        verifier.disposable_scope()
    except verifier.NftSafetyError as exc:
        raise RuntimeError("REFUSED: owner host or non-disposable runner") from exc
    if (boot.TABLE != policy.BOOT_TABLE
            or boot.TABLE == verifier.NFT_TABLE
            or not RECEIPT.parent.is_dir()
            or RECEIPT.exists()):
        raise RuntimeError("REFUSED: untrusted disposable boot test scope")


def nft_command(args, *, approved_batch=None):
    """Never shell; batch argv must reference this transaction's exact file."""
    if type(args) is not list or not all(type(x) is str for x in args):
        raise RuntimeError("Untrusted nft argv")
    allowed_read = (
        ["-j", "list", "tables"],
        ["-j", "list", "table", "inet", boot.TABLE],
        ["-j", "list", "chain", "inet", boot.TABLE, "output"],
        ["-j", "list", "chain", "inet", boot.TABLE, "forward"],
    )
    permitted_batch = (
        ["-c", "-f", approved_batch],
        ["-f", approved_batch],
    ) if type(approved_batch) is str else ()
    if args not in allowed_read and args not in permitted_batch:
        raise RuntimeError("Unexpected nft kernel command")
    if args in permitted_batch:
        policy_file = Path(approved_batch)
        if (not policy_file.is_absolute()
                or not policy_file.parent.name.startswith(
                    "oig-disposable-root-boot-")
                or policy_file.name != "lockdown.nft"
                or not policy_file.is_file()
                or policy_file.is_symlink()
                or policy_file.stat().st_mode & 0o777 != 0o600
                or policy_file.stat().st_nlink != 1):
            raise RuntimeError("Untrusted nft file")
    proc = subprocess.run(
        [verifier.NFT_BINARY, *args], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8,
        env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
        check=False
    )
    if proc.returncode or len(proc.stdout) > 65536 or len(proc.stderr) > 4096:
        raise RuntimeError("Disposable nft command failed: " +
                           proc.stderr.decode("utf8", "replace")[:300])
    return proc.stdout


def read_json(args):
    def unique_pairs(pairs):
        keys = [key for key, _ in pairs]
        if len(keys) != len(set(keys)):
            raise RuntimeError("Duplicate nft JSON keys")
        return dict(pairs)

    payload = json.loads(nft_command(args), object_pairs_hook=unique_pairs)
    if type(payload) is not dict or set(payload) != {"nftables"}:
        raise RuntimeError("Bad nft JSON")
    rows = payload["nftables"]
    if type(rows) is not list or len(rows) > 128:
        raise RuntimeError("Unbounded nft JSON")
    return rows


class DisposableBootBackend:
    def __init__(self):
        scope_guard()
        self.applies = 0

    def tables(self):
        return [(row["table"]["family"], row["table"]["name"])
                for row in read_json(["-j", "list", "tables"])
                if "table" in row]

    def verify_sole_table(self):
        document = nft_command(
            ["-j", "list", "table", "inet", boot.TABLE]
        )
        return verifier.verify_sole_lockdown_table(
            document, table_name=boot.TABLE
        )

    def chain(self, name):
        if name not in ("output", "forward"):
            raise RuntimeError("Untrusted chain")
        rows = [row["chain"] for row in read_json(
            ["-j", "list", "chain", "inet", boot.TABLE, name]
        ) if "chain" in row]
        if len(rows) != 1:
            raise RuntimeError("Unexpected chain cardinality")
        row = rows[0]
        if (row.get("family") != "inet" or row.get("table") != boot.TABLE
                or row.get("name") != name or row.get("type") != "filter"):
            raise RuntimeError("Wrong kernel chain")
        return row.get("hook"), row.get("policy"), row.get("prio")

    def rules(self, name):
        if name not in ("output", "forward"):
            raise RuntimeError("Untrusted rule chain")
        return [row["rule"] for row in read_json(
            ["-j", "list", "chain", "inet", boot.TABLE, name]
        ) if "rule" in row]

    def apply(self, script):
        assert self.applies == 0, "Bootstrap must never replay a transaction"
        expected = policy.render_lockdown(
            APPROVED.tunnel, APPROVED.underlay, APPROVED.peer_ipv4,
            APPROVED.peer_port, APPROVED.transport, table=boot.TABLE
        )
        if type(script) is not str or script != expected:
            raise RuntimeError("Untrusted lockdown policy")
        with tempfile.TemporaryDirectory(
                prefix="oig-disposable-root-boot-") as folder:
            target = Path(folder) / "lockdown.nft"
            fd = os.open(
                target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
            )
            with os.fdopen(fd, "w", encoding="utf8") as stream:
                stream.write(script)
                stream.flush()
                os.fsync(stream.fileno())
            nft_command(["-c", "-f", str(target)], approved_batch=str(target))
            nft_command(["-f", str(target)], approved_batch=str(target))
            self.applies += 1


def snapshot():
    def run_ip(args):
        proc = subprocess.run(
            ["/usr/sbin/ip", *args], capture_output=True,
            timeout=8, check=False
        )
        if proc.returncode or len(proc.stdout) > 65536:
            raise RuntimeError("Disposable route snapshot unavailable")
        return proc.stdout

    return tuple(hashlib.sha256(x).hexdigest() for x in (
        run_ip(["-4", "route", "show", "table", "all"]),
        run_ip(["-6", "route", "show", "table", "all"]),
        Path("/etc/resolv.conf").read_bytes()
    ))


def drop_count():
    rows = read_json(["-j", "list", "chain", "inet", boot.TABLE, "output"])
    drops = []
    for row in rows:
        data = row.get("rule", {})
        expr = data.get("expr", [])
        if any(isinstance(x, dict) and "drop" in x for x in expr):
            counters = [x["counter"] for x in expr
                        if isinstance(x, dict) and
                        isinstance(x.get("counter"), dict)]
            if len(counters) != 1 or type(counters[0].get("packets")) is not int:
                raise RuntimeError("Untrusted packet counter")
            drops.append(counters[0]["packets"])
    if len(drops) != 1:
        raise RuntimeError("Unexpected DROP counter cardinality")
    return drops[0]


def probe_dns():
    before = drop_count()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _ in range(8):
            try:
                sock.sendto(b"q", ("9.9.9.9", 53))
            except OSError:
                pass
    return drop_count() - before


def native_installed_path_fixture(result, backend):
    """Exercise the unmodified native CLI in a disposable container root.

    This is not a DEB installation, a systemd service, or a reboot test.
    No owner filesystem or owner network is mounted at these destinations.
    """
    scope_guard()
    root = Path("/opt/open-internet-gateway")
    config = Path(contract.ROOT_CONFIG_DIR)
    target = boot.INSTALLED_SCRIPT.parent
    manifest = config / contract.ROOT_CONFIG_NAME
    for parent in (root.parent, config.parent):
        if (parent.resolve(strict=True) != parent or parent.is_mount()
                or not boot._is_immutable_root_path(parent, regular=False)):
            raise RuntimeError("Refused non-private container fixture parent")
    if any(os.path.lexists(p) for p in (root, config)):
        raise RuntimeError("Refused existing installed-path fixture")
    initial_tables = backend.tables()
    if ("inet", boot.TABLE) in initial_tables:
        raise RuntimeError("Refused existing boot guard before native fixture")

    created = []
    def invoke():
        return subprocess.run(
            ["/usr/bin/python3", "-B", "-I", str(boot.INSTALLED_SCRIPT),
             "--bootstrap-lockdown"], capture_output=True, timeout=30,
            env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
            check=False)

    def refused(expected):
        proc = invoke()
        return (proc.returncode != 0 and not proc.stdout
                and ("OIG_ROOT_BOOTSTRAP_REFUSED:" + expected).encode() in proc.stderr
                and backend.tables() == initial_tables)

    try:
        for path in (root, config):
            path.mkdir(mode=0o755)
            created.append(path)
        target.mkdir(parents=True, mode=0o755)
        for name in boot.MODULE_NAMES:
            src = BACKEND / name
            if not src.is_file() or src.is_symlink():
                raise RuntimeError("Untrusted fixture source")
            dst = target / name
            with dst.open("xb") as stream:
                stream.write(src.read_bytes())
            dst.chmod(0o644)
        result["nativeInstalledPathFixtureVerified"] = all(
            boot._is_immutable_root_path(target / name, regular=True)
            and (target / name).read_bytes() == (BACKEND / name).read_bytes()
            for name in boot.MODULE_NAMES)
        if not result["nativeInstalledPathFixtureVerified"]:
            raise RuntimeError("Native root fixture file provenance not verified")
        result["nativeMissingManifestRefused"] = refused("ContractError")
        data = {"schema": contract.SCHEMA, "approved": True, **asdict(APPROVED)}
        with manifest.open("xb") as stream:
            stream.write(json.dumps(data, sort_keys=True).encode("utf8"))
        manifest.chmod(0o600)
        module = target / "killswitch_nft_executor.py"
        module.chmod(0o664)
        result["nativeWritableModuleRefused"] = refused("BootRefused")
        module.chmod(0o644)
        manifest.chmod(0o660)
        result["nativeWritableManifestRefused"] = refused("ContractError")
        manifest.chmod(0o600)
        if not all(result[key] is True for key in (
                "nativeMissingManifestRefused", "nativeWritableModuleRefused",
                "nativeWritableManifestRefused")):
            raise RuntimeError("Native trust precondition failed")
        first = invoke()
        if first.returncode or first.stdout.strip() != b"OIG_ROOT_BOOT_LOCKED_ONLY=NEW_LOCKED":
            raise RuntimeError("Native root bootstrap refused: " +
                               first.stderr.decode("utf8", "replace")[:200])
        result["nativeBootstrapCommandVerified"] = boot.verify_guard_snapshot(
            APPROVED, nft_command(["-j", "list", "table", "inet", boot.TABLE]), verifier)
        repeated = invoke()
        result["nativeBootstrapIdempotentVerified"] = (
            repeated.returncode == 0
            and repeated.stdout.strip() == b"OIG_ROOT_BOOT_LOCKED_ONLY=ALREADY_LOCKED"
            and boot.verify_guard_snapshot(APPROVED, nft_command(
                ["-j", "list", "table", "inet", boot.TABLE]), verifier))
        if not (result["nativeBootstrapCommandVerified"]
                and result["nativeBootstrapIdempotentVerified"]):
            raise RuntimeError("Native bootstrap or idempotency not verified")
        # Delete only the newly created, independently verified fixture table.
        scope_guard()
        if not boot.verify_guard_snapshot(APPROVED, nft_command(
                ["-j", "list", "table", "inet", boot.TABLE]), verifier):
            raise RuntimeError("Native guard ownership unverified")
        deletion = subprocess.run(
            [verifier.NFT_BINARY, "delete", "table", "inet", boot.TABLE],
            capture_output=True, timeout=8, check=False)
        if deletion.returncode or backend.tables() != initial_tables:
            raise RuntimeError("Native guard fixture cleanup not verified")
    finally:
        # Only directories exclusively created by this disposable fixture.
        for path in reversed(created):
            shutil.rmtree(path)
        result["nativeFixtureRemoved"] = (
            not any(os.path.lexists(p) for p in (root, config))
            and backend.tables() == initial_tables)


def new_receipt():
    return {
        "schema": "oig-hosted-root-boot-kernel-v2",
        "pass": False,
        "isolatedDockerScopeVerified": False,
        "kernelInitialLockdownVerified": False,
        "kernelIdempotentRestartVerified": False,
        "kernelTableContentsVerified": False,
        "supervisorWithheldHeartbeatAfterKernelLoss": False,
        "outputDefaultDropVerified": False,
        "forwardDefaultDropVerified": False,
        "physicalIpv4DnsDropDelta": 0,
        "isolatedOwnedTableRemoved": False,
        "containerRouteDnsBaselineRestored": False,
        "nativeInstalledPathFixtureVerified": False,
        "nativeMissingManifestRefused": False,
        "nativeWritableModuleRefused": False,
        "nativeWritableManifestRefused": False,
        "nativeBootstrapCommandVerified": False,
        "nativeBootstrapIdempotentVerified": False,
        "nativeFixtureRemoved": False,
        "productionKillSwitchVerified": False,
        "bootPersistenceVerified": False,
        "installedRootServiceVerified": False,
        "realOpenVpnIdentityVerified": False,
        "physicalOwnerNetworkChanged": False,
    }


def finalize_receipt(result):
    """Enforce honest, complete native-kernel evidence; never infer success."""
    required = (
        "isolatedDockerScopeVerified",
        "kernelInitialLockdownVerified",
        "kernelIdempotentRestartVerified",
        "kernelTableContentsVerified",
        "supervisorWithheldHeartbeatAfterKernelLoss",
        "outputDefaultDropVerified",
        "forwardDefaultDropVerified",
        "isolatedOwnedTableRemoved",
        "containerRouteDnsBaselineRestored",
        "nativeInstalledPathFixtureVerified",
        "nativeMissingManifestRefused",
        "nativeWritableModuleRefused",
        "nativeWritableManifestRefused",
        "nativeBootstrapCommandVerified",
        "nativeBootstrapIdempotentVerified",
        "nativeFixtureRemoved",
    )
    result["pass"] = (
        type(result) is dict
        and result.get("schema") == "oig-hosted-root-boot-kernel-v2"
        and all(result.get(key) is True for key in required)
        and type(result.get("physicalIpv4DnsDropDelta")) is int
        and result["physicalIpv4DnsDropDelta"] >= 8
        and "failureClass" not in result
        and all(result.get(key) is False for key in (
            "productionKillSwitchVerified", "bootPersistenceVerified",
            "installedRootServiceVerified", "realOpenVpnIdentityVerified",
            "physicalOwnerNetworkChanged",
        ))
    )
    return result["pass"]


def main():
    try:
        scope_guard()
    except RuntimeError:
        raise SystemExit("REFUSED: owner host or non-disposable runner") from None

    result = new_receipt()
    result["isolatedDockerScopeVerified"] = True
    baseline = None
    backend = None
    stage = "SNAPSHOT"
    sent = []
    try:
        baseline = snapshot()
        stage = "NO_FOREIGN_BOOT_TABLE"
        backend = DisposableBootBackend()
        if ("inet", boot.TABLE) in backend.tables():
            raise RuntimeError("REFUSED: preexisting root boot table")
        stage = "BOOT_LOCKDOWN"
        first = boot.boot_lockdown_core(APPROVED, backend, policy, verifier, contract)
        result["kernelInitialLockdownVerified"] = first == "NEW_LOCKED"
        result["kernelTableContentsVerified"] = backend.verify_sole_table()
        stage = "KERNEL_DNS_DROP"
        result["physicalIpv4DnsDropDelta"] = probe_dns()
        stage = "IDEMPOTENT_BOOT_RESTART"
        restarted = boot.boot_lockdown_core(
            APPROVED, backend, policy, verifier, contract
        )
        result["kernelIdempotentRestartVerified"] = (
            restarted == "ALREADY_LOCKED" and backend.applies == 1
        )
        result["outputDefaultDropVerified"] = (
            backend.chain("output") == ("output", "drop", -150)
        )
        result["forwardDefaultDropVerified"] = (
            backend.chain("forward") == ("forward", "drop", -150)
        )
    except Exception as exc:
        result["failureStage"] = stage
        result["failureClass"] = type(exc).__name__
        result["failureDetail"] = str(exc)[:240]
    finally:
        # Only delete a table whose exact contents we independently verified,
        # in this disposable netns. Failure never authorizes destructive
        # reconciliation; Docker itself destroys the entire namespace.
        if (backend is not None
                and result["kernelTableContentsVerified"] is True
                and result["kernelInitialLockdownVerified"] is True
                and "failureClass" not in result):
            try:
                def verify():
                    return boot.verify_guard_snapshot(
                        APPROVED,
                        nft_command(["-j", "list", "table", "inet", boot.TABLE]),
                        verifier,
                    )

                def remove_fixture(_seconds):
                    if sent == [b"READY=1"]:
                        return  # confirm one verified heartbeat first
                    if sent != [b"READY=1", b"WATCHDOG=1"]:
                        raise AssertionError("Unexpected supervisor sequence")
                    if result["isolatedOwnedTableRemoved"]:
                        raise AssertionError("Heartbeat loop continued after deletion")
                    delete_verified_fixture()

                def delete_verified_fixture():
                    assert verify() is True
                    deletion = subprocess.run(
                        [verifier.NFT_BINARY, "delete", "table", "inet", boot.TABLE],
                        capture_output=True, timeout=8, check=False
                    )
                    result["isolatedOwnedTableRemoved"] = (
                        deletion.returncode == 0 and
                        ("inet", boot.TABLE) not in backend.tables()
                    )
                    if not result["isolatedOwnedTableRemoved"]:
                        raise RuntimeError("Fixture table deletion unverified")

                try:
                    boot.supervise_locked(verify, sent.append, remove_fixture)
                except RuntimeError:
                    if not result["isolatedOwnedTableRemoved"]:
                        raise
                    result["supervisorWithheldHeartbeatAfterKernelLoss"] = (
                        sent == [b"READY=1", b"WATCHDOG=1"]
                        and ("inet", boot.TABLE) not in backend.tables()
                    )
            except Exception as exc:
                result.setdefault("failureStage", "ISOLATED_TABLE_CLEANUP")
                result.setdefault("failureClass", type(exc).__name__)
        if (backend is not None and result["isolatedOwnedTableRemoved"]
                and "failureClass" not in result):
            try:
                native_installed_path_fixture(result, backend)
            except Exception as exc:
                result["failureStage"] = "NATIVE_INSTALLED_PATH_FIXTURE"
                result["failureClass"] = type(exc).__name__
                result["failureDetail"] = str(exc)[:240]
        if baseline is not None:
            try:
                result["containerRouteDnsBaselineRestored"] = snapshot() == baseline
            except Exception as exc:
                result.setdefault("failureStage", "ISOLATED_ROUTE_DNS_POSTCHECK")
                result.setdefault("failureClass", type(exc).__name__)
        finalize_receipt(result)
        fd = os.open(
            RECEIPT, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(fd, "w", encoding="utf8") as stream:
            json.dump(result, stream, sort_keys=True)
            stream.write("\n")
        print("HOSTED_ROOT_BOOT_KERNEL_RECEIPT=" +
              json.dumps(result, sort_keys=True), flush=True)
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
