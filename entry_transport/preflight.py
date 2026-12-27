"""Review saved per-variable Windows Fastboot receipts. Never invoke a client."""
import argparse
import json
from pathlib import Path
import re
import time

from entry_board.labels import _json

from . import GUARDED, PROFILES, _profile, _read, capacity, need, sha
from .replay import CLIENTS


# Signed Google LLC Windows clients whose loopback bytes were checked.
# Exact dependencies are part of the identity, including when the DLL
# filenames coincide across adjacent Platform Tools versions.
DLLS = {
    "36.0.0-13206524": (
        "9a56e72fe1372cb722a80c00b79dcecf2b37165884e470ed05f00c668c0043b0",
        "5e77ccb2f25cd3a97553745adf1cd28a5fe8137cf64613b7fef9c6f92ff91f37"),
    "37.0.0-14910828": (
        "120bef587119c6cb926b86b9be90fdfbce38937588eae28cd91a94ce63c7b965",
        "6ca69a2ca0e31309c087d288f058977d421ad03500e4c3e1dbd981241a069c60"),
}
FILES = ("fastboot.exe", "AdbWinApi.dll", "AdbWinUsbApi.dll")
HOSTS = {v: dict(zip(FILES, (exe, *DLLS[v]))) for v, exe in CLIENTS.items()}
EXPECTED = {"product": "canoe", "is-userspace": "no", "current-slot": "a",
            "unlocked": "yes", "secure": "yes", "slot-successful:a": "yes",
            "slot-unbootable:a": "no"}
LIMIT = "max-download-size"
KEYS = (*EXPECTED, LIMIT)
SCHEMA = "OPD2511_GETVAR_V1"
FIELDS = {"name", "target_sha256", "started_ms", "completed_ms", "exit_code", "stdout", "stderr"}
TRAILER = r"Finished\. Total time: [0-9]+\.[0-9]{3}s\r?\n?"
MAX_RECORD = 32768
# Host review policy. This is independent of firmware behavior and the
# separately anchored start of the current connection.
MAX_AGE_MS = 120_000


def _value(sample):
    """One AOSP DisplayVarOrError response, never a getvar-all substring."""
    key, code, out = sample["name"], sample["exit_code"], sample["stderr"]
    need(type(code) is int and sample["stdout"] == "" and type(out) is str and
         out.isascii() and len(out) <= 1024, "invalid process result for "+key)
    # AOSP can emit FAILED on stderr and still return zero. Only a
    # recognizable unsupported response is classified as unknown.
    failure = (r"getvar:"+re.escape(key)+r"[ \t]+FAILED \(remote: '"
               r"(?i:(?:getvar )?(?:variable not found|unknown variable|unsupported variable|"
               r"not supported|unsupported|unknown command|variable not supported))'\)"
               r"(?:\r?\n(?:"+TRAILER+r"|fastboot: error: Command failed\r?\n?)|\r?\n?)")
    if code in (0, 1) and re.fullmatch(failure, out):
        return None
    need(code == 0, "unsuccessful client for "+key)
    # INFO and TEXT may also be printed on stderr. Reject any additional
    # lines, prefixed messages, mismatched suffixes, or repeated responses.
    if re.fullmatch(re.escape(key)+r":[ \t]*(?i:not supported|not found|unknown variable|"
                    r"unsupported variable)\r?\n"+TRAILER, out):
        return None
    match = re.fullmatch(re.escape(key)+r":[ \t]*([A-Za-z0-9_.-]*)\r?\n"+TRAILER, out)
    need(match, "ambiguous or incomplete response for "+key)
    value = match[1]
    if value.lower() in ("", "unknown", "unsupported"):
        return None
    return value


def client_files(directory):
    """Hash an installed Windows client and its two DLLs without loading code."""
    d = Path(directory)
    need(not d.is_symlink() and d.is_dir(), "invalid client directory")
    files = {}
    for name in FILES:
        path = d/name
        n = path.lstat().st_size
        need(0 < n <= 3 << 20, "unexpected client file length")
        files[name] = sha(_read(path, n))
    need(files in HOSTS.values(), "unrecognized client or mixed dependencies")
    return files


def review(data, *, target_sha256, since_ms, now_ms, profile=GUARDED, client_dir=None):
    """Compare to an independently supplied binding and host observation window."""
    spec = _profile(profile)
    need(type(data) is bytes and 0 < len(data) <= MAX_RECORD, "invalid receipt length")
    need(type(target_sha256) is str and re.fullmatch(r"[0-9a-f]{64}", target_sha256),
         "invalid target digest")
    need(type(since_ms) is type(now_ms) is int and 0 < since_ms <= now_ms, "observation window")
    record = _json(data.decode("utf-8"))
    need(set(record) == {"schema", "image_sha256", "client_files", "samples"} and
         record["schema"] == SCHEMA and record["image_sha256"] == spec.image_sha,
         "receipt schema or envelope mismatch")
    host = next((v for v, files in HOSTS.items() if record["client_files"] == files), None)
    need(host, "unrecognized client or mixed dependencies")
    if client_dir is not None:
        need(client_files(client_dir) == HOSTS[host], "client changed since capture")
    samples = record["samples"]
    need(type(samples) is list and len(samples) <= len(KEYS), "invalid sample inventory")
    previous, values = max(since_ms, now_ms-MAX_AGE_MS), {}
    for s in samples:
        need(type(s) is dict and set(s) == FIELDS, "sample schema")
        key = s["name"]
        need(key in KEYS and key not in values, "unknown or duplicate variable")
        need(s["target_sha256"] == target_sha256, "different target")
        a, b = s["started_ms"], s["completed_ms"]
        need(type(a) is type(b) is int and previous <= a <= b <= now_ms,
             "stale, overlapping or future sample")
        previous = b
        values[key] = _value(s)
    unknown = [key for key in KEYS if values.get(key) is None]
    mismatched = [key for key, value in EXPECTED.items() if key not in unknown and values[key] != value]
    limit = None
    if LIMIT not in unknown:
        info = capacity(LIMIT+": "+values[LIMIT], profile=profile)
        limit = info["reported_bytes"]
        need(limit <= 0xffffffff, "limit outside Fastboot request range")
        if not info["size_fits"]:
            mismatched.append(LIMIT)
    status = "MISMATCH" if mismatched else "UNKNOWN" if unknown else "VALUES_MATCH"
    return dict(status=status, unknown=unknown, mismatched=mismatched, physical_handoff="HOLD",
                profile=profile, image_sha256=spec.image_sha, client_version=host,
                receipt_sha256=sha(data), required_bytes=spec.image_bytes, reported_bytes=limit,
                scope="Offline record check only. Host origin, firmware execution and authority unverified.")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("receipt", type=Path)
    ap.add_argument("--profile", choices=PROFILES, default=GUARDED)
    ap.add_argument("--target-sha256", required=True)
    ap.add_argument("--client-dir", type=Path, help="also compare the three local host files")
    ap.add_argument("--since-ms", type=int, required=True,
                    help="trusted start of this bootloader connection in Unix milliseconds")
    args = ap.parse_args()
    try:
        size = args.receipt.lstat().st_size
        need(0 < size <= MAX_RECORD, "receipt length")
        result = review(_read(args.receipt, size), target_sha256=args.target_sha256,
                        since_ms=args.since_ms, now_ms=time.time_ns()//1_000_000,
                        profile=args.profile, client_dir=args.client_dir)
    except (OSError, ValueError, RecursionError) as exc:
        ap.exit(1, "INVALID HOLD: "+str(exc)+"\n")
    print(json.dumps(result, sort_keys=True, indent=2))
    return {"VALUES_MATCH": 0, "UNKNOWN": 2, "MISMATCH": 3}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
