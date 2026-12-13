#!/usr/bin/env python3
import hashlib
import json
import os
import stat
import sys

MARKER = "# OIG sandbox hardening: prefer a compatible root-owned setuid helper."
EXPORT_MARKER = "CHROME_DEVEL_SANDBOX"
NEEDLE = """if [ $HAVE_NO_SANDBOX -eq 0 ] && ! unshare -Ur true 2>/dev/null ; then
  NO_SANDBOX=(--no-sandbox)
fi"""
LEGACY_REPLACEMENT = """if [ $HAVE_NO_SANDBOX -eq 0 ]; then
  # OIG sandbox hardening: prefer a compatible root-owned setuid helper.
  if [ "$(stat -Lc '%u:%g:%a' "$APPDIR/chrome-sandbox" 2>/dev/null || true)" = "0:0:4755" ]; then
    :
  elif ! unshare -Ur true 2>/dev/null ; then
    NO_SANDBOX=(--no-sandbox)
  fi
fi"""
REPLACEMENT = """if [ $HAVE_NO_SANDBOX -eq 0 ]; then
  # OIG sandbox hardening: prefer a compatible root-owned setuid helper.
  if [ "$(stat -Lc '%u:%g:%a' "$APPDIR/chrome-sandbox" 2>/dev/null || true)" = "0:0:4755" ]; then
    export CHROME_DEVEL_SANDBOX="$(readlink -f "$APPDIR/chrome-sandbox")"
  elif ! unshare -Ur true 2>/dev/null ; then
    NO_SANDBOX=(--no-sandbox)
  fi
fi"""

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def emit(result):
    print(json.dumps(result, separators=(",", ":"), sort_keys=True))

def trusted_runtime_from_parent(raw=None, parent_executable=None):
    """Use the OS-reported *calling executable*, never an arbitrary CLI root.

    The installed backend helper is copied to user-data, not next to AppRun.
    On Linux Node/Electron obtains process.execPath from /proc/self/exe; its
    child observes that same binary at /proc/<ppid>/exe. Permit only the exact
    directory of the invoking executable, not a symlink or sibling tree.
    """
    if raw is not None and (not isinstance(raw, str) or not raw or len(raw) > 4096 or "\x00" in raw):
        return ""
    try:
        actual_exe = (parent_executable if parent_executable is not None else
                      os.readlink(f"/proc/{os.getppid()}/exe"))
        if not actual_exe or not os.path.isabs(actual_exe) or actual_exe.endswith(" (deleted)"):
            return ""
        actual_root = os.path.dirname(os.path.abspath(actual_exe))
        if os.path.islink(actual_root):
            return ""
        if raw is not None and (not os.path.isabs(raw) or
                os.path.normpath(raw) != raw or raw != actual_root):
            return ""
        return actual_root
    except (OSError, RuntimeError, ValueError):
        return ""


# Root-owned system helper locations supported by the packaged product.
# The optional environment setting may only prioritize one of these paths:
# it must never reintroduce arbitrary filesystem reads or symlink targets.
TRUSTED_ROOT_SANDBOX_HELPERS = (
    "/opt/open-internet-gateway/chrome-sandbox",
    "/opt/google/chrome/chrome-sandbox",
    "/usr/lib/chromium/chrome-sandbox",
    "/usr/lib/chromium-browser/chrome-sandbox",
    "/usr/local/lib/chromium/chrome-sandbox",
    "/usr/lib64/chromium/chrome-sandbox",
    "/usr/lib/x86_64-linux-gnu/chromium/chrome-sandbox",
)


def admitted_root_helper_path(raw):
    """Select only reviewed system installation paths, not raw env strings."""
    if not isinstance(raw, str) or not raw or len(raw) > 4096 or "\x00" in raw:
        return ""
    for trusted in TRUSTED_ROOT_SANDBOX_HELPERS:
        if raw == trusted:
            return trusted
    return ""


def verified_root_owned_helper(raw, expected_hash):
    candidate = admitted_root_helper_path(raw)
    if not candidate:
        return ""
    try:
        # A user-writable ancestor could redirect an apparently root-owned
        # setuid candidate. Require every component to be root-owned,
        # non-group/world writable, and *not* a symlink.
        cursor = candidate
        while True:
            info = os.lstat(cursor)
            if (info.st_uid != 0 or info.st_gid != 0 or
                    info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode)):
                return ""
            if cursor == candidate:
                if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o7777 != 0o4755:
                    return ""
            elif not stat.S_ISDIR(info.st_mode):
                return ""
            parent = os.path.dirname(cursor)
            if parent == cursor:
                break
            cursor = parent

        # No privileged operation is performed. Only root can replace a
        # regular file in the verified root-owned immutable directory chain.
        if sha256_file(candidate) != expected_hash:
            return ""
        return candidate
    except (OSError, RuntimeError, ValueError):
        return ""


def main():
    # The native OS process identity is the only authority; accepting a CLI
    # filesystem root here is unnecessary and creates a command-line boundary.
    runtime = trusted_runtime_from_parent() if len(sys.argv) == 1 else ""
    result = {
        "supported": False,
        "hardened": False,
        "changed": False,
        # The parent executable pathname can contain private home/profile
        # metadata. Only the Electron caller receives this OS detail directly
        # through process.execPath; do not write it into helper JSON/logs.
        "runtimeRoot": "",
        "helper": "",
        "reason": "",
    }
    app_run = os.path.join(runtime, "AppRun")
    local_sandbox = os.path.join(runtime, "chrome-sandbox")
    if not runtime or not os.path.isfile(app_run) or not os.path.lexists(local_sandbox):
        result["reason"] = ("Untrusted or absent parent runtime identity."
                            if not runtime else
                            "Packaged Linux runtime files are unavailable.")
        emit(result)
        return 0

    result["supported"] = True
    try:
        local_hash = sha256_file(local_sandbox)
    except Exception as exc:
        result["reason"] = "Could not hash runtime chrome-sandbox."
        emit(result)
        return 0

    candidates = []
    env_candidate = admitted_root_helper_path(os.environ.get("OIG_CHROME_SANDBOX", "").strip())
    if env_candidate:
        candidates.append(env_candidate)
    candidates.extend(TRUSTED_ROOT_SANDBOX_HELPERS)

    helper = ""
    for candidate in candidates:
        helper = verified_root_owned_helper(candidate, local_hash)
        if helper:
            break

    if not helper:
        result["reason"] = "No hash-compatible root-owned setuid Chromium sandbox was found."
        emit(result)
        return 0

    # Do not serialize an absolute root-owned executable pathname to
    # stdout/status logs. The caller only needs a success indicator.
    result["helper"] = "verified-root-owned"
    try:
        if os.path.realpath(local_sandbox) != helper:
            tmp_link = local_sandbox + f".oig-link-{os.getpid()}"
            try:
                os.unlink(tmp_link)
            except FileNotFoundError:
                pass
            os.symlink(helper, tmp_link)
            os.replace(tmp_link, local_sandbox)
            result["changed"] = True

        with open(app_run, "r", encoding="utf-8") as f:
            text = f.read()
        patched = text
        if MARKER not in text:
            if NEEDLE not in text:
                result["reason"] = "AppRun sandbox heuristic does not match the expected electron-builder template."
                emit(result)
                return 0
            patched = text.replace(NEEDLE, REPLACEMENT, 1)
        elif EXPORT_MARKER not in text:
            if LEGACY_REPLACEMENT not in text:
                result["reason"] = "Existing AppRun sandbox patch does not match the supported legacy template."
                emit(result)
                return 0
            patched = text.replace(LEGACY_REPLACEMENT, REPLACEMENT, 1)

        if patched != text:
            tmp_run = app_run + f".oig-patch-{os.getpid()}"
            mode = os.stat(app_run).st_mode & 0o777
            with open(tmp_run, "w", encoding="utf-8", newline="\n") as f:
                f.write(patched)
            os.chmod(tmp_run, mode)
            os.replace(tmp_run, app_run)
            result["changed"] = True

        st = os.stat(local_sandbox)
        mode = st.st_mode & 0o7777
        with open(app_run, "r", encoding="utf-8") as f:
            patched_now = MARKER in f.read()
        result["hardened"] = (
            st.st_uid == 0
            and st.st_gid == 0
            and mode == 0o4755
            and os.path.realpath(local_sandbox) == helper
            and patched_now
        )
        result["reason"] = (
            "Compatible setuid Chromium sandbox active."
            if result["hardened"]
            else "Sandbox helper or AppRun verification did not pass."
        )
    except Exception as exc:
        result["reason"] = "Sandbox hardening failed safely."

    emit(result)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
