"""Source-only, terminal cold-start diagnostic. Never edits a linked kernel."""
from pathlib import Path
import hashlib
import struct
import subprocess

HERE = Path(__file__).resolve().parent
INCLUDE = HERE / "entry_log/bootstrap.inc"
START_SHA = "5cb1e85de4a7eede67a95141fff018917522b389ef223e5cee8b1084ec757032"
LOG_SHA = "9859b9f37ce4f6e5a61b26e5aa767c247f73d9064005ada070a8cc5fc0e570e3"
TEXT_SHA = "d25c694405b144c6a8a7d807e5ce3d65605f3a7f20ae2be7720da1d7de263624"
LOG_SIZE = 0x46c
# The first diagnostic is retained solely for replay of its sealed artifacts.
HISTORICAL = "00abb072bd1a630f0928121c39f2395816031c95818b6c36ea10709533a86031"
COLD_SHA = "7f7074dde6a61e55297d9ef7a9c05e24b017cfba0f0b3f2034836b82a50127e7"
COLD_BYTES = 142*4
FIRST = "\nLEXT(start_first_cpu)\n"
DEBUG = "\n\t// Unlock the core for debugging\n\tmsr\t\tOSLAR_EL1, xzr\n"
VECTOR = "\tMSR_VBAR_EL1_X0\n"
ANCHOR = "Lbootstrap_tables_ready:\n\t/* Ensure TTEs are visible */\n\tdsb\t\tish\n"
SYMBOLS = {"_opd_bootstrap_log", "_opd_bootstrap_park", "_opd_bootstrap_reject", "_bootstrap_pagetables"}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def instrument(text):
    """Insert only at the synchronized cold bootstrap point. No production fallthrough."""
    code = INCLUDE.read_bytes()
    need(sha(code) == LOG_SHA, "early log source drift")
    need(text.count(ANCHOR + "\n\n\tb\t\tcommon_start\n") == 1 and
         "_opd_bootstrap" not in text, "unexpected bootstrap or second instrumentation")
    return text.replace(ANCHOR, ANCHOR + code.decode("ascii"))


def cold_probe(text):
    """Preserve the firmware debug lock. Synchronize VBAR before boot_args reads."""
    need(text.count(FIRST) == 1, "missing or duplicated first CPU")
    head, tail = text.split(FIRST)
    need(tail.startswith(DEBUG+"\tmsr\t\tDAIFSet, #(DAIFSC_ALL)") and tail.count(ANCHOR) == 1,
         "unexpected first CPU prologue")
    prologue, rest = tail[len(DEBUG):].split(ANCHOR)
    need(prologue.count(VECTOR) == 1 and "OSLAR" not in prologue, "unexpected vector setup")
    vector = VECTOR+"\tisb\t\t// Synchronize the cold exception vector before loading boot_args\n"
    return head+FIRST+"\n\t// Leave the OS debug lock as found at entry.\n"+prologue.replace(
        VECTOR, vector)+ANCHOR+rest


def check_cold(code):
    need(len(code) == COLD_BYTES and sha(code) == COLD_SHA, "cold instruction drift")
    words = struct.unpack("<142I", code)
    need(words[0] == 0xd5034fdf and words[5:7] == (0xd518c000, 0xd5033fdf)
         and 0xd510109f not in words, "cold debug state or vector synchronization")


def prepare(start):
    data = start.read_bytes()
    need(sha(data) == START_SHA, "pinned M1 cold startup changed")
    changed = instrument(cold_probe(data.decode())).encode()
    start.write_bytes(changed)
    return {"source": START_SHA, "include": LOG_SHA, "instrumented": sha(changed)}


def requested():
    """Opt-in to exactly one extra relink on an entry logger change."""
    import os
    if os.environ.get("GITHUB_EVENT_NAME") != "push":
        return False
    r = subprocess.run(["git", "diff", "--quiet", "HEAD^", "HEAD", "--",
                        "entry_log/", "diagnostic.py"], cwd=HERE)
    need(r.returncode in (0, 1), "cannot determine diagnostic inputs")
    return r.returncode == 1


def locate(data, first, *, historical):
    """Map the four additional symbols after the regular standalone audit."""
    count = struct.unpack_from("<I", data, 16)[0]
    p = 32
    syms, segments = None, []
    for _ in range(count):
        cmd, size = struct.unpack_from("<II", data, p)
        need(size >= 8 and p + size <= len(data), "load command")
        if cmd == 0x19:
            segments.append(struct.unpack_from("<4QII", data, p + 24))
        if cmd == 2:
            need(syms is None, "duplicate symtab")
            syms = struct.unpack_from("<4I", data, p+8)
        p += size
    need(syms is not None, "no symtab")
    off, n, st, size = syms
    need(off+16*n <= len(data) and st+size <= len(data), "symbol bounds")
    symbols = {}
    for i in range(n):
        idx, kind, _, _, va = struct.unpack_from("<IBBHQ", data, off+i*16)
        if kind & 0xee != 0x0e or idx >= size:
            continue
        at = st+idx
        if not data.startswith((b"_opd_bootstrap_", b"_bootstrap_pagetables\0"), at):
            continue
        end = data.find(b"\0", at, st+size)
        need(end >= 0, "symbol spelling")
        name = data[at:end].decode("ascii")
        if name in SYMBOLS:
            need(name not in symbols, "duplicate log symbol")
            symbols[name] = va
    need(symbols.keys() == SYMBOLS, "missing diagnostic symbols")
    pc = symbols["_opd_bootstrap_log"]
    need(symbols["_opd_bootstrap_park"] == pc+LOG_SIZE-16 and
         symbols["_opd_bootstrap_reject"] == pc+LOG_SIZE-8, "log extent")
    code = [(fo+pc-va) for va, vs, fo, fs, _, prot in segments
            if prot & 4 and va <= pc-4 and pc+LOG_SIZE <= va+min(vs, fs)]
    need(len(code) == 1, "unbacked log")
    pos = code[0]
    if not historical:
        need(first+COLD_BYTES == pc and any(
            prot & 4 and va <= first and pc <= va+min(vs,fs) and fo+pc-va == pos
            for va, vs, fo, fs, _, prot in segments), "unbacked cold path")
        check_cold(data[pos-COLD_BYTES:pos])
    need(data[pos-4:pos] == bytes.fromhex("9f3b03d5"), "missing XNU table barrier")
    need(sha(data[pos:pos+LOG_SIZE]) == TEXT_SHA, "linked log instructions differ")
    return symbols


def verify(path, audit):
    data = path.read_bytes()
    need(audit["sha256"] == sha(data) and audit["standalone_fixups"] == "STRUCTURE_PASS"
         and audit["undefined"] == 0, "unverified standalone")
    first, tcr = int(audit["first_cpu_va"], 16), int(audit["tcr_write_va"], 16)
    historical = audit["sha256"] == HISTORICAL
    found = locate(data, first, historical=historical)
    need(first < found["_opd_bootstrap_log"] < found["_opd_bootstrap_reject"] < tcr,
         "unexpected cold startup range")
    base = int(audit["image_base"], 16)
    offset = found["_bootstrap_pagetables"] - base
    need(0 < offset <= audit["vm_span"] - 34*4096 and not offset % 4096, "table pool")
    state = {} if historical else {"debug_lock_untouched": True, "cold_sha256": COLD_SHA}
    return {**state, "code_sha256": TEXT_SHA, "file_sha256": audit["sha256"],
            "offsets": {k: v - base for k, v in found.items()},
            "scope": "terminal diagnostic before MMU, no arm_init or boot claim"}
