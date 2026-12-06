#!/usr/bin/env python3
"""Private OpenVPN TLS loopback smoke: --dev null, no TUN, routes or DNS changes.

Only localhost TCP and a private owned Unix management socket are used.
Generated certificate private keys never leave a
TemporaryDirectory; no outside VPN endpoints, systemctl or NetworkManager calls.
A successful TLS handshake does not prove a working device-wide VPN tunnel.
"""
import os
import pathlib
import pwd
import stat
import struct
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time


def run(command, *, deadline=8):
    p = subprocess.run(command, capture_output=True, text=True, timeout=deadline)
    if p.returncode:
        raise AssertionError(
            "Private test certificate generation failed with exit " + str(p.returncode))
    return p


def certificate(root, ca_cert, ca_key, label, *, server=False):
    key = root / (label + ".key")
    csr = root / (label + ".csr")
    crt = root / (label + ".crt")
    run(["openssl", "req", "-new", "-newkey", "ec",
         "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256",
         "-subj", "/CN=" + label, "-keyout", str(key), "-out", str(csr)])
    ext = root / (label + ".ext")
    ext.write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
                   "extendedKeyUsage=" + ("serverAuth" if server else "clientAuth") + "\n")
    run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_cert),
         "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(crt),
         "-days", "1", "-sha256", "-extfile", str(ext)])
    return crt, key


def local_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_server_listener(process, port, log, seconds=5):
    """Observe the local kernel LISTEN socket without consuming a TLS session.

    Fixed sleeps cause intermittent under-load false negatives: the client
    connects before the one-shot OpenVPN tcp-server finishes binding. Do not
    open a test connection here; that could consume --tls-exit's one session.
    Only Linux localhost sockets are inspected, with a bounded deadline.
    """
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        with open("/proc/net/tcp", encoding="ascii") as f:
            for entry in f.readlines()[1:]:
                fields = entry.split()
                if len(fields) < 4:
                    continue
                ip, sep, hexport = fields[1].partition(":")
                if (sep and ip == "0100007F" and fields[3] == "0A"
                        and int(hexport, 16) == port):
                    return
        time.sleep(0.06)
    tail = log.read_text(errors="replace") if log.exists() else ""
    raise AssertionError(
        "Private localhost OpenVPN server did not enter TCP LISTEN; " +
        " | ".join(tail.splitlines()[-5:]))


def terminate(process):
    if process is None:
        return
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=2)


def connected_state_matches(line, port):
    # Fixed local dev-null fixture: exact protocol state, both loopback
    # endpoints, expected peer port, positive timestamp and valid local port.
    fields = line.split(",")
    return (len(fields) == 8 and fields[0].isascii() and fields[0].isdigit()
            and int(fields[0]) > 0 and fields[1:5] ==
            ["CONNECTED", "SUCCESS", "", "127.0.0.1"]
            and fields[5:7] == [str(port), "127.0.0.1"]
            and re.fullmatch(r"[0-9]{1,5}", fields[7]) is not None
            and 0 < int(fields[7]) <= 65535)


def observe_owned_management_exit(process, path, port):
    """Test read-only state queries and loss on our own disposable child only."""
    parent = path.parent.stat()
    node = path.lstat()
    if (path.parent.resolve() != path.parent or parent.st_uid != os.geteuid()
            or stat.S_IMODE(parent.st_mode) != 0o700
            or node.st_uid != os.geteuid() or not stat.S_ISSOCK(node.st_mode)
            or process.poll() is not None):
        raise AssertionError("Private management endpoint not trusted")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(4)
        channel.connect(str(path))
        credentials = struct.unpack("3i", channel.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        if credentials != (process.pid, os.geteuid(), os.getegid()):
            raise AssertionError("Management endpoint is not our live child")
        with channel.makefile("rb") as stream:
            def line():
                raw = stream.readline(2049)
                if (not raw or len(raw) > 2048 or not raw.endswith(b"\n")):
                    raise AssertionError("Missing or oversized management record")
                return raw.decode("ascii", "strict").rstrip("\r\n")
            if not re.fullmatch(r">INFO:OpenVPN Management Interface Version [0-9]+ -- type 'help' for more info", line()):
                raise AssertionError("Unexpected management greeting")
            channel.sendall(b"state on\n")
            if line() != "SUCCESS: real-time state notification set to ON":
                raise AssertionError("Management subscription failed")
            channel.sendall(b"state\n")
            if not connected_state_matches(line(), port) or line() != "END":
                raise AssertionError("Management did not corroborate connected peer")
            if process.poll() is not None:
                raise AssertionError("Owned client already stopped")
            # Deliberate stop of the Popen-owned localhost test child only.
            # No management control command, TUN, or owner VPN mutation.
            process.terminate()
            if not re.fullmatch(r">STATE:[0-9]+,EXITING,SIGTERM,,,,,", line()):
                raise AssertionError("Management loss event not observed")
            if stream.read(1) != b"":
                raise AssertionError("Management stream did not close")
            process.wait(timeout=4)
    print("OIG_OWNED_MANAGEMENT_CONNECTED_EXITING_EOF_PASS")


def attempt(root, common, port, cert, key, expected_name, trial):
    # A retry must never reuse a preceding attempt's success/log file.
    log = root / ("client-" + expected_name.replace(".", "-") + "-trial-" + str(trial) + ".log")
    command = common + [
        "--proto", "tcp-client", "--remote", "127.0.0.1", str(port),
        # Each concurrent QA client must use a distinct ephemeral local port.
        # --local in the common flags implicitly bound all clients to 1194,
        # causing cross-session TLS record overflow under parallel tests.
        "--nobind", "--tls-client", "--remote-cert-tls", "server",
        "--verify-x509-name", expected_name, "name",
        "--cert", str(cert), "--key", str(key), "--connect-retry-max", "1",
        "--log", str(log)]
    management = root / ("mgmt-" + str(trial) + ".sock")
    if expected_name == "oig-loopback-server":
        if os.path.lexists(management):
            raise AssertionError("Existing management fixture socket")
        command += ["--management", str(management), "unix",
                    "--management-client-user", pwd.getpwuid(os.geteuid()).pw_name]
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        until = time.monotonic() + 11
        while time.monotonic() < until:
            data = log.read_text(errors="replace") if log.exists() else ""
            if "Initialization Sequence Completed" in data:
                actual = process.poll() is None
                if actual and expected_name == "oig-loopback-server":
                    observe_owned_management_exit(process, management, port)
                return actual, data
            if process.poll() is not None:
                break
            time.sleep(0.12)
        return False, log.read_text(errors="replace") if log.exists() else ""
    finally:
        terminate(process)


MAX_TRANSIENT_TRIALS = 3
TRANSIENT_TLS_ERRORS = (
    "packet length too long", "record layer failure", "wrong version number",
    "Connection reset", "connection-reset", "TLS handshake failed",
)


def classify_tls_attempt(expect_connected, actual, client_log, server_log):
    """Do not treat an arbitrary TLS error as a successful identity test.

    A transient OpenSSL/TCP error may justify a NEW LOCAL LISTENER ONLY.
    A connected client under the wrong-CN trial is always a fatal security
    regression; the negative trial passes solely on an explicit CN rejection.
    """
    if not all(type(x) is bool for x in (expect_connected, actual)):
        raise ValueError("Invalid TLS result")
    if not all(type(x) is str for x in (client_log, server_log)):
        raise ValueError("Invalid TLS evidence")
    # These are evidence requirements for our generated localhost fixture,
    # not a production session attestation or an authorization to unlock.
    # Match complete event lines, accepting OpenVPN's usual timestamp prefix.
    lines = [re.sub(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)? ", "", line)
             for line in client_log.splitlines()]
    positive = (
        "VERIFY OK: depth=1, CN=OIG-qa-loopback-CA",
        "VERIFY KU OK",
        "VERIFY EKU OK",
        "VERIFY X509NAME OK: CN=oig-loopback-server",
        "VERIFY OK: depth=0, CN=oig-loopback-server",
        "Initialization Sequence Completed",
    )
    wrong_cn = ("VERIFY X509NAME ERROR: CN=oig-loopback-server, "
                "must be wrong-oig-loopback-server")
    wrong_name = any("VERIFY X509NAME ERROR" in line for line in lines)
    other_trust_failure = any(
        tag in line for line in lines
        for tag in ("VERIFY ERROR", "VERIFY KU ERROR", "VERIFY EKU ERROR", "AUTH_FAILED"))
    if other_trust_failure:
        return "FAIL"
    if expect_connected:
        if wrong_name:
            return "FAIL"
        if actual:
            # Fresh log per attempt; all six events must appear exactly once
            # in order. A successful initialization alone is insufficient.
            if not all(lines.count(event) == 1 for event in positive):
                return "FAIL"
            if [lines.index(event) for event in positive] != sorted(
                    lines.index(event) for event in positive):
                return "FAIL"
            return "PASS"
    else:
        if actual or positive[-1] in lines:
            return "FAIL"
        if wrong_name:
            return "PASS" if lines.count(wrong_cn) == 1 else "FAIL"
    if positive[-1] in lines:
        return "FAIL"
    if any(token in client_log or token in server_log
           for token in TRANSIENT_TLS_ERRORS):
        return "RETRY"
    return "FAIL"


def classifier_self_test():
    good = "1796272975,CONNECTED,SUCCESS,,127.0.0.1,443,127.0.0.1,49152"
    assert connected_state_matches(good, 443)
    for invalid in (
        good.replace("CONNECTED", "RECONNECTING"), good.replace("SUCCESS", "FAIL"),
        good.replace(",443,", ",444,"), good.replace("127.0.0.1", "192.0.2.1"),
        good.replace("1796272975", "0"), good.replace("49152", "65536"),
        good + ",extra", "not-a-state", ">STATE:" + good, good + "\n",
    ):
        assert not connected_state_matches(invalid, 443)
    complete = "\n".join(("VERIFY OK: depth=1, CN=OIG-qa-loopback-CA",
                         "VERIFY KU OK", "VERIFY EKU OK",
                         "VERIFY X509NAME OK: CN=oig-loopback-server",
                         "VERIFY OK: depth=0, CN=oig-loopback-server",
                         "Initialization Sequence Completed"))
    assert classify_tls_attempt(True, True, complete, "") == "PASS"
    assert classify_tls_attempt(True, True, "Initialization Sequence Completed", "") == "FAIL"
    for line in complete.splitlines():
        missing = "\n".join(x for x in complete.splitlines() if x != line)
        assert classify_tls_attempt(True, True, missing, "") == "FAIL"
    assert classify_tls_attempt(True, False, complete, "") == "FAIL"
    assert classify_tls_attempt(True, True, complete + "\nVERIFY ERROR: certificate revoked", "") == "FAIL"
    assert classify_tls_attempt(True, True, "\n".join(reversed(complete.splitlines())), "") == "FAIL"
    assert classify_tls_attempt(True, True, complete.replace("CN=oig-loopback-server", "CN=oig-loopback-server-other"), "") == "FAIL"
    assert classify_tls_attempt(True, True, complete + "\n" + complete, "") == "FAIL"
    assert classify_tls_attempt(True, True, complete.replace(
        "VERIFY KU OK", "untrusted prefix VERIFY KU OK"), "") == "FAIL"
    stamped = "\n".join("2026-01-01 00:00:00 " + line for line in complete.splitlines())
    assert classify_tls_attempt(True, True, stamped, "") == "PASS"
    wrong = ("VERIFY X509NAME ERROR: CN=oig-loopback-server, "
             "must be wrong-oig-loopback-server")
    assert classify_tls_attempt(False, False, wrong, "") == "PASS"
    assert classify_tls_attempt(False, False, "VERIFY X509NAME ERROR", "") == "FAIL"
    assert classify_tls_attempt(False, False, wrong + "\nInitialization Sequence Completed", "") == "FAIL"
    assert classify_tls_attempt(False, False, wrong + "\nVERIFY ERROR: expired", "") == "FAIL"
    for actual, log in ((True, "Initialization Sequence Completed"),
                        (True, "VERIFY X509NAME ERROR"),
                        (False, "irrelevant failure")):
        assert classify_tls_attempt(False, actual, log, "") == "FAIL"
    assert classify_tls_attempt(True, False, "VERIFY X509NAME ERROR", "") == "FAIL"
    assert classify_tls_attempt(True, False, "invalid CA", "") == "FAIL"
    for tag in TRANSIENT_TLS_ERRORS:
        assert classify_tls_attempt(True, False, tag, "") == "RETRY"
        assert classify_tls_attempt(False, False, "", tag) == "RETRY"
    assert classify_tls_attempt(False, False, "OpenSSL record layer failure", "") != "PASS"
    print("OIG_LOCAL_TLS_BOUNDED_RETRY_CLASSIFIER_FAIL_CLOSED_PASS",
          len(TRANSIENT_TLS_ERRORS), "transient_patterns")


def main():
    # A bounded runner timeout must not orphan a localhost OpenVPN process.
    signal.signal(signal.SIGTERM, lambda sig, frame: sys.exit(128 + sig))
    if not all(shutil.which(x) for x in ("openvpn", "openssl")):
        raise RuntimeError("OpenVPN and OpenSSL must be installed for native loopback smoke")
    with tempfile.TemporaryDirectory(prefix="oig-loopback-tls-") as folder:
        root = pathlib.Path(folder)
        os.chmod(root, 0o700)
        ca_key = root / "ca.key"
        ca_cert = root / "ca.crt"
        run(["openssl", "req", "-new", "-x509", "-newkey", "ec",
             "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-days", "1", "-sha256", "-subj", "/CN=OIG-qa-loopback-CA",
             "-keyout", str(ca_key), "-out", str(ca_cert)])
        server_cert, server_key = certificate(
            root, ca_cert, ca_key, "oig-loopback-server", server=True)
        client_cert, client_key = certificate(
            root, ca_cert, ca_key, "oig-loopback-client")
        common = ["openvpn", "--dev", "null", "--ifconfig-noexec", "--route-noexec",
                  "--ca", str(ca_cert),
                  "--data-ciphers", "AES-256-GCM", "--verb", "3",
                  "--connect-retry-max", "1", "--tls-exit"]
        # A small number of transient OpenVPN TLS transport failures was
        # reproduced under concurrent localhost QA load. Retry only on
        # recognized TLS/transport errors, using a NEW private TCP listener.
        # Never retry an unexpected identity outcome into a false PASS.
        retries = 0
        for identity, should_connect in (
                ("oig-loopback-server", True),
                ("wrong-oig-loopback-server", False)):
            for trial in range(1, MAX_TRANSIENT_TRIALS + 1):
                port = local_port()
                server_log = root / ("server-" + identity + "-trial-" +
                                     str(trial) + ".log")
                server = subprocess.Popen(
                    common + ["--proto", "tcp-server", "--local", "127.0.0.1",
                              "--lport", str(port), "--tls-server", "--dh", "none",
                              "--cert", str(server_cert), "--key", str(server_key),
                              "--log", str(server_log)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    start_new_session=True)
                try:
                    wait_for_server_listener(server, port, server_log)
                    actual, client_log = attempt(
                        root, common, port, client_cert, client_key, identity, trial)
                    server_details = (server_log.read_text(errors="replace")
                                      if server_log.exists() else "")
                    outcome = classify_tls_attempt(
                        should_connect, actual, client_log, server_details)
                    if outcome == "PASS":
                        break
                    if outcome != "RETRY" or trial >= MAX_TRANSIENT_TRIALS:
                        raise AssertionError(
                            "Local TLS identity gate failed closed: " + identity +
                            " trial=" + str(trial) + " outcome=" + outcome +
                            "; client: " +
                            " | ".join(client_log.splitlines()[-12:]) +
                            "; server: " +
                            " | ".join(server_details.splitlines()[-12:]))
                    retries += 1
                    print("OIG_QA_LOOPBACK_TLS_TRANSIENT_RETRY identity=" +
                          ("valid" if should_connect else "wrong-cn") +
                          " trial=" + str(trial), file=sys.stderr)
                finally:
                    terminate(server)
        if retries:
            print("OIG_QA_LOOPBACK_TLS_RECOVERED_TRANSIENT_COUNT=" + str(retries))
        print("PASS: real OpenVPN TLS loopback authenticated peer, "
              "rejected wrong server identity, no TUN/routes/DNS used")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--self-test-classifier"]:
            classifier_self_test()
        elif not sys.argv[1:]:
            main()
        else:
            raise ValueError("Unexpected local QA argument")
    except (AssertionError, OSError, subprocess.TimeoutExpired, RuntimeError, ValueError) as exc:
        print("FAIL: " + str(exc), file=sys.stderr)
        sys.exit(1)
