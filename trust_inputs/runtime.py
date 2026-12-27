"""Bind the missing static segment to the same historical ARM guest as the PID 1 errors."""
from hashlib import sha256
import json
import re
import struct

from .materials import check, inventory, read

pid1 = inventory.pid1
EMPTY = b"no external trust caches found (segment length is zero)"


def early(raw, stage, symbols):
    regs = json.loads(raw(stage+".json"))
    records = json.loads(raw(stage+"-translations.json"))["reads"]
    header = bytes.fromhex(records["log.msgbuf"]["raw"])
    data = raw(stage+"-msgbuf.bin")
    magic, n, w, r, p = struct.unpack("<iiiiQ", header)
    check(magic == 0x063061 and n == 131072 and r == 0 and 0 < len(data) == w <= 16384 and
          p == int(symbols["_smsg_bufc"], 16) and int(regs["cpsr"], 16) & 31 in (4, 5), "early EL1 log")
    for key, blob, addr in (("log.msgbuf", header, symbols["_msgbuf"]), ("log.ring1", data, hex(p))):
        item = records[key]
        check(item["pages"][0]["va"] == addr and bytes.fromhex(item["raw"]) == blob and
              item["sha256"] == sha256(blob).hexdigest(), "early ring identity")
    if stage == "_trust_cache_runtime_init":
        check(regs["pc"] == symbols[stage], "trust runtime pc")
        for key in ("_img4if", "_amfi"):
            item = records[key]
            value = bytes.fromhex(item["raw"])
            check(item["pages"][0]["va"] == symbols[key] and item["sha256"] == sha256(value).hexdigest() and
                  len(value) == 8 and int.from_bytes(value, "little") != 0, f"{key} absent at trust runtime")
    return data


def transition(before, after, first, last):
    check(after.startswith(before) and EMPTY not in before and
          re.match(rb"\[ *[0-9]+\.[0-9]+\]: " + re.escape(EMPTY) + rb"\n", after[len(before):]),
          "missing fresh empty-segment message")
    image = b"Security policy loaded: AppleImage4 hooks (AppleImage4)"
    amfi = b"Security policy loaded: Apple Mobile File Integrity (AMFI)"
    check(0 <= before.find(image) < before.find(amfi), "policy order")
    writer, tail = first
    start = writer-len(tail)
    check(0 <= start < len(after) < writer and tail.startswith(after[start:]), "early to exec overlap")
    log = after[:start] + tail
    check(last[0] > writer and last[0]-len(last[1]) < writer and
          log.endswith(last[1][:writer+len(last[1])-last[0]]), "exec to panic overlap")
    log += last[1][writer-last[0]:]
    cache_events = [line for line in log.splitlines() if b"external trust cache" in line]
    check(len(cache_events) == 1 and cache_events[0].endswith(EMPTY) and
          b"successfully loaded trust cache" not in log, "ambiguous cache load result")
    return log


def capture(chain, profile):
    subdir, digest, last = pid1.ORIGINALS[profile]
    folder = chain/subdir
    report = json.loads(read(folder/"result.json", 1 << 20, digest))

    def raw(name):
        return read(folder/name, 8 << 20, report["files"][name])

    check(report["timebase"] == profile and report["kernel_sha256"] == pid1.prelink.COMPRESSED[0] and
          report["boot_demonstrated"] is False and report["physical_handoff"] == "HOLD" and
          report["synthetic_fixture"] is False and report["secure_dt_input_match"] is True and
          last == report["root_follow"]["stop"] == "_panic", "guest identity")
    disk = report["ram_fixture"]
    tree = raw("qemu.adt")
    mapping = pid1.parse_adt(tree)["/chosen/memory-map"]
    check(sha256(tree).hexdigest() == report["adt_va_sha256"] and disk["sha256"] == pid1.ram.RESTORE and
          mapping == {"RAMDisk": struct.pack("<QQ", int(disk["pa"], 16), disk["size"])},
          "unexpected live map")
    symbols = json.loads(raw("symbols.json"))
    before = early(raw, "_trust_cache_runtime_init", symbols)
    after = early(raw, "_IOKitBSDInit", symbols)
    stages = ["init_path_ret", "init_fallback", last]
    rows = report["root_follow"]["samples"]
    check(report["root_follow"]["stages"][-3:] == stages, "unexpected execution stages")
    regs, snaps = zip(*(pid1.snapshot(stage, raw, symbols) for stage in stages))
    pid1.context(regs, rows["init_fallback"]["init"]["return_pc"], last, symbols["_panic"])
    interval = pid1.interval(snaps, rows, True)
    log = transition(before, after, snaps[0], snaps[-1])
    return dict(result_sha256=digest, running_kernel_sha256=report["kernel_sha256"],
                adt_memory_map=list(mapping), early_img4if_and_amfi_nonzero=True,
                empty_segment_message_offset=log.index(EMPTY), continuous_log_bytes=len(log),
                through_panic_log_sha256=sha256(log).hexdigest(), pid1_errors=interval["pid1_errors"],
                terminal=last, terminal_el=1, el0_observed=False)
