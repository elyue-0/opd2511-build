"""Read pinned ArmVirt archives. No VM, device or mutable log input."""
import json
import os
from pathlib import Path
import struct

from adt.ramlog import decode_kd
from .compare import (CI, EXEC, LINKS, WS, Image, adrp, branch, digest, find_call,
                      need, sealed, word, words)
from .mapping import RECEIPT, PID_RECEIPT
from .ramfb import FRAME, raster

CHAIN = Path(os.getenv("OPD_SOURCE_CHAIN", WS/"build-ci/chain"))
AFTER_TRACE = ("_console_init", "_stackshot_init", "_mac_policy_init")
TRACE_RUN = "ljj0hj6t"
ARCHIVES = {
    TRACE_RUN: "83b722d4aad7205d297c409075c80b93de83fcb047deeb6e6c17f8370c283fd2",
    "gsws3hdj": RECEIPT,
    "7c068xha": "4bcb862a3b0ab47349f00d83b8d9def8f8e78e795dca151ad11d93cad08b508a",
    "ncssr3aq": "95753047d75b12e82196239fe8b126d980f4400542f83c7c11875ebbe34be3ea",
    "6_b7wuta": PID_RECEIPT,
    "ukjspwvx": "f4c89b146c4023e76b7c9a7df8c11f8f5bf7b5318ee55945c1c20bf0684d3d3d",
    "mcuwef85": "a3bda775b7a74c96cedc77e0d6faebda44d4ae7bc80432e12eb83ff1be2eb881",
}
FONT = "648f8d05026dd3b29698a0e1fc955fb91cd097c0509bd9646639cd40fff6a618"
FIRST = ("kernel_startup_bootstrap", "arm_vm_init")
EARLY = {"kernel_startup_bootstrap": 0, "arm_vm_init": 243, "vm_return": 333,
         "_PE_create_console": 369, "_initialize_screen": 369, "_kernel_bootstrap": 758}
ANCHORS = {"_arm_init", "_atm_init", "_machine_init", "_kernel_debug_early",
           "_kernel_startup_initialize_upto"}
IMAGE4 = "_img4_interface_register"
TRUST = "_trust_cache_runtime_init"


def merge(prior, writer, tail):
    """Only the static, unread, unwrapped interval [0, writer) is supported."""
    lo = writer - len(tail)
    need(0 <= lo <= len(prior) <= writer < 131072 and len(tail) == min(16384, writer),
         "gap, rewind, wrap or invalid tail")
    overlap = len(prior)-lo
    need(prior[lo:] == tail[:overlap], "msgbuf overlap mismatch")
    return prior + tail[overlap:]


def check_event(log, prior, data):
    state = log["state"]
    count = state["_kd_early_index"]
    need(not state["_kd_early_overflow"] and 0 <= count <= 256, "early overflow")
    if state["_kd_early_done"]:
        need(log["kdebug"] == "CLOSED_BUFFER_MAY_BE_FREED" and count == 22 and
             len(prior) in (21*64, 22*64) and not data and "events" not in log and
             "kd_early_buffer" not in log["reads"], "closed early trace")
        return prior
    events = decode_kd(data, count)
    need(log["kdebug"] == "EARLY_RECORDS" and data.startswith(prior) and
         events == log["events"] and all("text" in e for e in events),
         "early records not append-only")
    return data


def validate_reads(log, syms, layout, trans, header, tail, kd):
    """Reconstruct the static header. Cross-check each read with its raw bytes."""
    state = log["state"]
    rows = {"msgbuf": (syms["_msgbuf"], header)}
    if tail:
        rows["ring1"] = syms["_smsg_bufc"] + log["write_cursor"] - len(tail), tail
    if kd:
        rows["kd_early_buffer"] = syms["_kd_early_buffer"], kd
    for label, value in state.items():
        raw = bytes.fromhex(log["reads"][label]["hex_bytes"])
        need(int.from_bytes(raw, "little") == value, "scalar read")
        rows[label] = syms[label], raw
    need(rows.keys() == log["reads"].keys(), "unaccounted log memory")
    need(log["source"] == ("QEMU_RSP_VA+QMP_PA" if trans is None else "QEMU_RSP_VA"),
         "observation method")
    for label, (va, raw) in rows.items():
        info = log["reads"][label]
        need((int(info["va"], 16), info["size"], info["sha256"]) == (va, len(raw), digest(raw)),
             "saved read mismatch")
        if trans is None:
            offset = int(layout["kernel_pa"], 16) - int(layout["kernel_base"], 16)
            need(int(info["pa"], 16) == va+offset, "early physical address")
        else:
            record = trans["log."+label]
            need(bytes.fromhex(record["raw"]) == raw and record["sha256"] == info["sha256"] and
                 int(record["pages"][0]["va"], 16) == va, "translated read")


def collect(read, stages, syms):
    layout = json.loads(read("layout.json"))
    msg, trace = b"", b""
    timeline = {}
    clipped = closed = console = None
    for stage in stages:
        log = json.loads(read(stage+"-ramlog.json"))
        state, n = log["state"], log["write_cursor"]
        need(log["stage"] == stage and log["msgbuf"] == "STATIC" and
             log["read_cursor"] == 0 and log["msgbuf_size"] == 131072, "msgbuf header")
        header = struct.pack("<iiiiQ", 0x63061, 131072, n, 0, syms["_smsg_bufc"])
        files = log.get("files", {})
        def blob(tag):
            name = stage+"-"+tag+".bin"
            if name not in files:
                return b""
            raw = read(name)
            need(files[name] == digest(raw), "ramlog digest")
            return raw
        tail, kd = blob("msgbuf"), blob("kdebug")
        trans = None if stage in FIRST else json.loads(read(stage+"-translations.json"))["reads"]
        validate_reads(log, syms, layout, trans, header, tail, kd)
        msg = merge(msg, n, tail)
        if n > len(tail) and not clipped:
            clipped = [stage, n-len(tail)]
        trace = check_event(log, trace, kd)
        if state["_kd_early_done"]:
            closed = closed or stage
        else:
            need(not closed, "reopened early trace")
        if state["_PE_kputc"]:
            console = console or stage
        need(not any(state[s] for s in ("_debug_buf_base", "_debug_buf_ptr", "_debug_buf_size")),
             "unreviewed debug buffer")
        timeline[stage] = [n, state["_kd_early_index"]]
    events = [e["text"] for e in decode_kd(trace, len(trace)//64)]
    extended = "kd_begin" in timeline
    need(closed == ("kd_resume" if extended else "_machine_init") and timeline["_atm_init"][1] == 21 and
         events[:4] == ["kernel_startup_bootstrap", "tunables", "timeouts", "locks"] and
         events[20:] == (["atm_init", "ktrace"] if extended else ["atm_init"]) and console == "_PE_create_console", "early chronology")
    need(all(timeline[k][0] == v for k, v in EARLY.items()), "early log positions")
    need(msg[:243].count(b"\n") == 3 and b"vm_cache_geometry_colors" in msg[:243] and
         b"do_cacheid()" in msg[:243] and b"[processor_init]" in msg[:243] and
         b"pmap_bootstrap" in msg[243:333] and b"kprintf initialized" in msg[333:369],
         "first five lines")
    return msg, timeline, clipped, events


def glyphs(font):
    """Printable ASCII, 8 x 16, bit zero at the left edge. Include inverse cursor."""
    need(len(font) == 4096, "font extent")
    table = {}
    for ch in range(32, 127):
        for inv in (False, True):
            tile = bytes(255 if ((row >> bit) & 1) ^ inv else 0
                         for row in font[16*ch:16*ch+16] for bit in range(8))
            need(tile not in table, "ambiguous printable glyph")
            table[tile] = ch, inv
    return table


def decode_frame(raw, table):
    plane = raw[::4]
    need(len(raw) == 800*600*4 and plane == raw[1::4] == raw[2::4] and
         not any(plane[592*800:]), "monochrome raster")
    chars = bytearray()
    cursors = []
    for y in range(37):
        for x in range(100):
            offset = y*16*800 + x*8
            tile = b"".join(plane[pos:pos+8] for pos in range(offset, offset+16*800, 800))
            need(tile in table, "unknown glyph")
            ch, inv = table[tile]
            chars.append(ch)
            if inv:
                cursors.append((x, y))
    need(cursors == [(0, 36)], "unexpected cursor")
    return bytes(chars)


def scanout(read, msg, timeline, m3):
    def frame(name):
        raw = read(name+".bgrx")
        raster(raw, read(name+".ppm"))
        return raw
    for name in ("pre-EBS", "entry", "arm_vm_init", "_gc_enable"):
        need(digest(frame(name)) == FRAME, "firmware image changed")
    endpoint = "_bsd_init" if m3 else "_panic"
    def vc(stage):
        return json.loads(read(stage+"-translations.json"))["reads"]
    font = bytes.fromhex(vc(endpoint)["vc.font"]["raw"])
    need(digest(font) == FONT, "font digest")
    table = glyphs(font)
    result = {}
    for stage in ([IMAGE4, TRUST, endpoint] if m3 else [endpoint]):
        raw = frame("stop" if stage == endpoint else stage)
        chars = decode_frame(raw, table)
        if m3:
            need(b"Darwin Image4 Extension Version 7.0.0" in chars and
                 (b"AMFI: Booted in a VM" in chars) == (stage != IMAGE4) and
                 (b"ArmVirtPlatform" in chars) == (stage == endpoint), "frame markers")
        reads = vc(stage)
        backed = "vc.characters" in reads
        need(backed == (stage != IMAGE4), "unexpected VC capture")
        if backed:
            need(bytes.fromhex(reads["vc.characters"]["raw"]) == chars and
                 bytes.fromhex(reads["vc.font"]["raw"]) == font, "VC backing mismatch")
        rows = [chars[i:i+100].rstrip() for i in range(0, 3700, 100)]
        visible = msg[:timeline[stage][0]]
        pos = 0
        for row in rows[:36]:
            hit = visible.find(row, pos)
            need(row and hit >= 0, "console row missing or reordered in contemporaneous msgbuf")
            pos = hit + len(row)
        need(not rows[-1], "cursor line not empty")
        result[stage] = dict(characters_sha256=digest(chars), backing=backed,
                             rows_matched=36, nonpadding_bytes=sum(map(len, rows)))
    return result


def ordinary_stops():
    """Verify call edges on the ordinary image only. No fixed address for filesets."""
    names = ANCHORS | {*AFTER_TRACE, "_kernel_bootstrap", "_cpu_init", "_processor_bootstrap", "_ktrace_startup",
                       "_kdebug_startup", "_kdebug_init", "_kdebug_trace_start", "_kd_early_done"}
    link = Image(sealed(CI/"mach.opd2511.standalone", LINKS["standalone"]), names)
    s = link.symbols
    need(b"kernel_bootstrap: %s" in link.raw and
         not any(k in link.raw for k in (b"_boot_progress_stage\0", b"arm_vm_init enter\0",
                                         b"arm_vm_init returned\0")), "progress string profile")
    order = ("_atm_init", *AFTER_TRACE, "_machine_init")
    calls = {key: find_call(link, "_kernel_bootstrap", key, 0x400) for key in order}
    need(list(calls.values()) == sorted(calls.values()), "calls bracketing closed log")
    returns = [find_call(link, "_arm_init", name, 0x1000)+4
               for name in ("_cpu_init", "_processor_bootstrap")]
    need(returns[1] == returns[0]+4, "unexpected arm_init call order")
    pc = s["_ktrace_startup"] + 0x24
    need(word(link.read(EXEC, pc, 4), 0) == branch(pc, s["_kdebug_startup"], False),
         "ktrace startup tail call")
    need(find_call(link, "_kdebug_startup", "_kdebug_init", 0x8c) == s["_kdebug_startup"]+0x6c and
         find_call(link, "_kdebug_init", "_kdebug_trace_start", 0x174) == s["_kdebug_init"]+0x130,
         "call sites supplying the saved link registers")
    start, flag = s["_kdebug_trace_start"], s["_kd_early_done"]
    # CBZ W0 -> ADRP X8, MOV W9,#1, STRB W9,[X8,#lo12(_kd_early_done)].
    pc, target = start+0x34, start+0xec
    need(link.read(EXEC, pc, 4) == words(0x34000000 | ((target-pc)//4) << 5) and
         link.read(EXEC, target, 12) == words(adrp(target, flag, 8), 0x52800029,
                                             0x39000109 | (flag & 4095) << 10),
         "zero-event early trace closure branch")
    return s, dict(after_cpu_init=hex(returns[0]), after_processor_bootstrap=hex(returns[1]),
                   kdebug_trace_start=hex(start), done_store_if_zero=hex(target+8),
                   bootstrap_calls={k: hex(v) for k, v in calls.items()})


def translated(record, root, va, bias):
    """Replay a single archived 4K page or 2 MiB block, without accessing guest memory."""
    raw = bytes.fromhex(record["raw"])
    page, = record["pages"]
    path = page["path"]
    need(digest(raw) == record["sha256"] and page["size"] == len(raw) and
         int(page["va"], 16) == va and va % 4096 + len(raw) <= 4096 and
         len(path) in (2, 3), "translation extent")
    table = root
    for level, (slot, value) in enumerate(path):
        shift = (30, 21, 12)[level]
        desc = int(value, 16)
        need(int(slot, 16) == table + ((va >> shift) & 511)*8, "descriptor slot")
        table = desc & 0xfffffffff000
        if level+1 < len(path):
            need(desc & 3 == 3, "table descriptor")
        else:
            need(desc & 3 == (1 if shift == 21 else 3) and desc & 0x400 and
                 table % (1 << shift) == 0 and
                 table + va % (1 << shift) == int(page["pa"], 16) == va+bias, "log mapping")
    return raw


def closure(read, ordinary, syms):
    """Three new stops anchor the former 21 -> 22 gap, independently of startup_trace."""
    layout = json.loads(read("layout.json"))
    bias = int(layout["kernel_pa"], 16) - int(layout["kernel_base"], 16)
    delta, = {syms[name]-ordinary[name] for name in ANCHORS}
    init, start = ordinary["_kdebug_init"]+delta, ordinary["_kdebug_trace_start"]+delta
    resume = init+0x134
    records = []
    for stage, pc, opcode, done in (("kd_init", init, 0xd503237f, 0),
                                     ("kd_begin", start, 0xd503237f, 0),
                                     ("kd_resume", resume, 0xa9447bfd, 1)):
        regs = json.loads(read(stage+".json"))
        log = json.loads(read(stage+"-ramlog.json"))
        trans = json.loads(read(stage+"-translations.json"))
        root, reads = int(trans["root"], 16), trans["reads"]
        def raw(key, va):
            return translated(reads[key], root, va, bias)
        need(int(regs["pc"], 16) == int(log["pc"], 16) == pc and
             int(regs["TCR_EL1"], 16) == 0x80022a5192511 and
             int(regs["TTBR1_EL1"], 16) == root == int.from_bytes(raw("_cpu_ttep", syms["_cpu_ttep"]), "little")
             and raw("pc", pc) == words(opcode), "kdebug PC or root")
        if not done:
            lr = resume if stage == "kd_begin" else ordinary["_kdebug_startup"]+delta+0x70
            need(int(regs["x0"], 16) & 0xffffffff == 0 and int(regs["x30"], 16) == lr,
                 "event count argument or link register")
            records.append(raw("log.kd_early_buffer", syms["_kd_early_buffer"]))
        else:
            need("log.kd_early_buffer" not in reads, "read after closure")
        for flag, expected in (("kd_early_index", words(22)), ("kd_early_overflow", b"\x00"),
                               ("kd_early_done", bytes([done]))):
            key = "_"+flag
            need(raw("startup."+flag, syms[key]) == raw("log."+key, syms[key]) == expected,
                 "redundant flag reads diverged")
    first, last = records
    need(first == last and len(first) == 1408 and first[:21*64] == read("_atm_init-kdebug.bin") and
         first[-56:] == struct.pack("<32sQIIQ", b"ktrace", 0, 0x07020010, 0, 0), "event 22")
    msg = read("kd_begin-msgbuf.bin")
    need(msg == read("kd_init-msgbuf.bin") == read("kd_resume-msgbuf.bin") and len(msg) == 3585 and
         msg.startswith(read("_atm_init-msgbuf.bin")) and msg.endswith(b"ATM subsystem is initialized\n"),
         "msgbuf across trace closure")
    return dict(event_22="ktrace", bytes=len(last), sha256=digest(last), before_done=0,
                after_done=1, requested_events=0, msgbuf_bytes=len(msg))


def archive(name, ordinary):
    root = CHAIN/("test-"+name)
    receipt = json.loads(sealed(root/"result.json", ARCHIVES[name]))
    files = receipt["files"]

    def read(path):
        return sealed(root/path, files[path])

    syms = {k: int(v, 16) for k, v in json.loads(read("symbols.json")).items()}
    for sym in ["_arm_init", *receipt["c_stages"]]:
        tag = "arm_init_target" if sym == "_arm_init" else sym[1:]
        need(int(json.loads(read(tag+".json"))["pc"], 16) == syms[sym] and
             ((tag+"-ramlog.json" in files) == (tag in FIRST)), "early sampling boundary")
    stages = [*FIRST, *receipt["advance"]["stages"], *receipt.get("root_follow", {}).get("stages", [])]
    need(len(stages) == len(set(stages)) and {s+"-ramlog.json" for s in stages} ==
         {f for f in files if f.endswith("-ramlog.json")} and stages[-1] == "_panic",
         "incomplete or duplicate chronology")
    msg, timeline, clipped, events = collect(read, stages, syms)
    m3 = receipt["fileset"]
    if m3:
        extra = 0 if name == "mcuwef85" else 1
        need(timeline["_bsd_init"][0] == 12016+extra and len(msg) == 22592+extra and
             clipped == ["_IOFindBSDRoot", 1052+extra] and msg.count(b"\n") == 292, "M3 log")
    else:
        need(len(msg) == 7751 and not clipped and msg.count(b"\n") == 99, "ordinary log")
    labels = [k[1:].encode() for k in AFTER_TRACE]
    labels += [b"kernel_bootstrap:", b"kernel_bootstrap_thread:", b"arm_vm_init enter",
               b"arm_vm_init returned", b"ktrace"]
    need(b"startup_debug" not in read("boot_args.bin") and not any(k in msg for k in labels) and
         not any(k in stages for k in AFTER_TRACE), "review newly observable startup stages")
    serial = read("serial.log")
    markers = (b"vm_cache_geometry_colors", b"kprintf initialized", b"Darwin Kernel Version",
               b"IOKit", b"AMFI:", b"BSD root")
    need(serial.endswith(b"B28 EBS_ATTEMPT_ONCE\n") and not any(k in serial for k in markers),
         "review additional serial output")
    offsets = {syms[k]-ordinary[k] for k in ANCHORS}
    if m3:
        need(offsets == {0x4614000}, "fileset text anchors changed")
    if name == "gsws3hdj":
        need(receipt["kernel_sha256"] == LINKS["standalone"] and offsets == {0},
             "ordinary reference changed")
    # A prior build has more than one delta. Never transfer an ordinary breakpoint by arithmetic.
    report = dict(receipt_sha256=ARCHIVES[name], kernel_sha256=receipt["kernel_sha256"], fileset=m3,
                  text_anchor_deltas=sorted(map(hex, offsets)), serial_end="B28 EBS_ATTEMPT_ONCE",
                  snapshots=len(stages), cursor_and_kd_index=timeline, first_observer_clip=clipped,
                  msgbuf_sha256=digest(msg), bytes=len(msg), recovered_prefix=max(0, len(msg)-16384),
                  lines=msg.count(b"\n"), scanout=scanout(read, msg, timeline, m3))
    if name == TRACE_RUN:
        need(stages[stages.index("_atm_init"):stages.index("_machine_init")+1] ==
             ["_atm_init", "kd_init", "kd_begin", "kd_resume", "_machine_init"], "closure order")
        report["closure"] = closure(read, ordinary, syms)
    else:
        need(len(events) == 21, "unexpected extension to older capture")
    return report, msg, events


def run():
    ordinary, points = ordinary_stops()
    reports, traces = {}, {}
    for name in ARCHIVES:
        reports[name], _, traces[name] = archive(name, ordinary)
    events = traces[TRACE_RUN]
    need(all(t[:21] == events[:21] for t in traces.values()), "early boot sequence divergence")
    return dict(ordinary_disassembly=points, common_events=events[:21], observed_event_22=events[21],
                runs=reports, snapshots=sum(r["snapshots"] for r in reports.values()),
                matched_rows=sum(v["rows_matched"] for r in reports.values()
                                 for v in r["scanout"].values()))


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
