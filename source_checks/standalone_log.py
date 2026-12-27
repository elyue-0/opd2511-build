"""Compare archived EL1 standalone observations. No guest or executable input."""
from collections import Counter
import json
import re
import struct

from adt.ramlog import decode_kd
from .bootlog import (ARCHIVES, CHAIN, FIRST, branch, check_event, digest, need, sealed,
                      translated, validate_reads, words)
from .compile import M1

EARLY, STRICT = "6bpxziwq", "5rt9skmo"
STRICT_SHA = "cfdf60db7c5ddf056f651dfd85c1b7fff9ff85806ac883d7767d6b71b1ee7121"
SHORT = (EARLY, "rx_7vzjf", "9_ggen4k")
LIMITED = ("3e87e8l_", "8q9n8oi5")
VIDEO = ("ncssr3aq", "7c068xha", "gsws3hdj")
PINS = {
    EARLY: "f7c134ec2c4246aef5860a72a14129a7e616827d8d0c4146ae6487b9ff5e5c6f",
    STRICT: "117c970624429a86649412d15c6f16c834d36a770a8c400ba88f0e4f94b92dde",
    "3e87e8l_": "1c8f09eba31caf218ba27c615fe82052b10d13cdbf99e389c5cc426a73a7fc91",
    "8q9n8oi5": "d199876b2ac71826f8ec4aa64f68beb558ef206cfbebad72fa745a88845231de",
    "rx_7vzjf": "be47c85e15b70adf9f669307eccc29a12d596fa8b6413fb5dbedf94c89994b0e",
    "9_ggen4k": "27ef8a14bcab03c96916e8571a904229ccd564c07d01a17251659129871c4aad",
    **{n: ARCHIVES[n] for n in VIDEO},
}
C_STAGES = ["_cpu_data_init", "_PE_init_platform", "_SecureDTInit", "_pe_identify_machine",
            "_ml_parse_cpu_topology", "_kernel_startup_bootstrap", "_arm_vm_init"]
REASON = "image4 interface not available @kern_trustcache.c:592"
EXTRA = b"initialize_screen: No video - forcing serial mode\n"


def clocks():
    clock = sealed(M1/"osfmk/arm/rtclock.c",
                   "ee244d13167783264460df675a42aee93ecd005804c12ce75e2f5455c98f85ec")
    log = sealed(M1/"libkern/os/log.c",
                 "1fd21f03d482d3fb52544b5dec7de5e918bf1f1d4c4393c314c6cf5ba67fe17a")
    need(b"rtclock_usec_divisor = divisor / USEC_PER_SEC;" in clock and
         b"*microsecs = (uint32_t)(abstime / rtclock_usec_divisor);" in clock and
         b'absolutetime_to_microtime(timestamp, &secs, &microsecs);' in log and
         b'"[%5lu.%06u]: "' in log, "timestamp source model")


def ticks(hz, sec, fraction):
    """Integer clock divisor. The printf field has a minimum width of six."""
    unit = hz//1_000_000
    start = sec*hz+fraction*unit
    need(unit > 0 and min(sec, fraction) >= 0 and start < (sec+1)*hz, "tick interval")
    return start, min(start+unit, (sec+1)*hz)


def text(msg, hz):
    prior, lines, wide, pairs = 0, [], 0, 0
    for row in msg.splitlines(keepends=True):
        item = re.fullmatch(rb"\[ *([0-9]+)\.([0-9]{6,7})\]: (.*\n)", row)
        need(item is not None, "timestamp framing")
        sec, frac, body = item.groups()
        lo, hi = ticks(hz, int(sec), int(frac))
        need(lo >= prior, "timestamp regression")
        prior = lo
        wide += len(frac) == 7
        # Some lines also print a separately sampled absolute counter. The samples
        # need not be identical. Compare proximity to the displayed tick interval.
        counter = re.match(rb"[^\[\n]{1,24}\[(\d{8,})\]", body)
        if counter:
            value = int(counter[1])
            need(lo-4*(hz//1_000_000) <= value < hi+4*(hz//1_000_000), "counter proximity")
            pairs += 1
        lines.append(body)
    return lines, dict(bytes=len(msg), lines=len(lines), seven_digit_fields=wide,
                       body_bytes=sum(map(len, lines)), nearby_counter_samples=pairs)


def shapes(lines):
    """Only for grouping. Raw message hashes, ordering details and page counts stay separate."""
    result = Counter()
    for row in lines:
        if row.startswith(b"initialize_screen:"):
            continue
        row = re.sub(rb"(Darwin Kernel Version 25\.5\.0:) .*?; runner", rb"\1 DATE; runner", row)
        result[re.sub(rb"0x[0-9a-fA-F]+|[0-9]+", b"#", row)] += 1
    return result


def extend(prior, tail, cursor, cap):
    need(0 <= len(prior) <= cursor < 131072 and cap in (4096, 16384) and
         len(tail) == min(cap, cursor), "cursor, capacity or wrap")
    first = cursor-len(tail)
    need(first <= len(prior) and prior[first:] == tail[:len(prior)-first], "gap or overlap")
    return prior+tail[len(prior)-first:]


def replay_span(record, root, va, bias):
    """Split each archived span at its recorded translation boundaries."""
    raw, off = bytes.fromhex(record["raw"]), 0
    need(record["sha256"] == digest(raw), "saved span digest")
    for page in record["pages"]:
        size = page["size"]
        part = raw[off:off+size]
        page_bias = bias if bias is not None else int(page["pa"], 16) - (va+off)
        need(size > 0 and translated(dict(pages=[page], raw=part.hex(), sha256=digest(part)),
                                     root, va+off, page_bias) == part, "archived page")
        off += size
    need(off == len(raw) > 0, "incomplete translated span")
    return raw


def panic(regs, raw, advance):
    pc, caller = int(regs["pc"], 16), int(regs["x30"], 16)-4
    need(raw("caller", caller) == words(branch(caller, pc)), "saved panic call")
    file_va, line = struct.unpack("<QQ", raw("varargs", int(regs["sp"], 16), stack=True))
    fmt = raw("format", int(regs["x0"], 16)).split(b"\0", 1)[0]
    filename = raw("file", file_va).split(b"\0", 1)[0]
    need(fmt == b"image4 interface not available @%s:%d" and filename == b"kern_trustcache.c"
         and line == 592 and (fmt % (filename, line)).decode() == REASON == advance["reason"] and
         advance["panic"]["text"] == REASON and int(advance["panic"]["caller"], 16) == caller and
         advance["panic"]["direct_bl"] and advance["stop"] == "_panic", "saved panic evidence")
    return dict(reason=REASON, caller=hex(caller), entry=hex(pc))


def capture(name):
    folder = CHAIN/("test-"+name)
    r = json.loads(sealed(folder/"result.json", PINS[name]))
    files = r["files"]

    def read(path):
        return sealed(folder/path, files[path])

    def record(path):
        return json.loads(read(path+".json"))

    syms = {k: int(v, 16) for k, v in record("symbols").items()}
    layout, args, advance = record("layout"), read("boot_args.bin"), r.get("advance", {})
    bias = int(layout["kernel_pa"], 16)-int(layout["kernel_base"], 16)
    hz = layout["cntfrq"]
    need(r.get("cntfrq_hz", hz) == hz and r["ebs_status"] == "0x0" and
         not r.get("fileset") and r["c_instruction_executed"] and not r["boot_demonstrated"] and
         r["c_stages"] == C_STAGES and (name in SHORT) == (not advance), "capture stages")
    cmd = args[108:1132].split(b"\0", 1)[0].decode()
    video = struct.unpack_from("<6Q", args, 40)
    expected = "" if name in SHORT else "-noprogress"+(" vc-text=1 -v" if name in VIDEO else "")
    need(cmd == expected and struct.unpack_from("<Q", args, 24)[0] == 256 << 20 and
         (video[1:5] == (1, 3200, 800, 600) if name in VIDEO else not any(video)), "boot args")
    for sym in ["_arm_init", *C_STAGES]:
        stage = "arm_init_target" if sym == "_arm_init" else sym[1:]
        regs = record(stage)
        need(int(regs["pc"], 16) == syms[sym] and int(regs["cpsr"], 16)&31 in (4, 5) and
             (stage+"-ramlog.json" in files) == (stage in FIRST), "C stage or first log")
        if sym == "_arm_init":
            need(regs["pc"] == r["virtual_pc"] and regs["x0"] == r["virtual_x0"] and
                 int(regs["x0"], 16)+bias == int(layout["args_pa"], 16), "first C handoff")
    vm_lr = int(regs["x30"], 16)
    need(int(regs["TCR_EL1"], 16) == int(r["tcr_el1"], 16) == 0x80022a5192519, "VM entry TCR")
    stages = [*FIRST, *advance.get("stages", [])]
    need(len(stages) == len(set(stages)) and {s+"-ramlog.json" for s in stages} ==
         {k for k in files if k.endswith("-ramlog.json")}, "missing log capture")
    msg, trace, timeline = b"", b"", {}
    clipped, closed, console, stop = None, None, None, None
    cap = 4096 if name in LIMITED else 16384
    for stage in stages:
        log, regs = record(stage+"-ramlog"), record(stage)
        pc = int(regs["pc"], 16)
        n, state = log["write_cursor"], log["state"]
        need(pc == int(log["pc"], 16) == syms.get(stage, pc) and int(regs["cpsr"], 16)&31 in (4, 5)
             and log["stage"] == stage and log["msgbuf"] == "STATIC" and
             log["msgbuf_size"] == 131072 and not log["read_cursor"], "EL1 log header")
        header = struct.pack("<iiiiQ", 0x63061, 131072, n, 0, syms["_smsg_bufc"])

        def blob(tag):
            key = stage+"-"+tag+".bin"
            return read(key) if key in files else b""

        tail, kd = blob("msgbuf"), blob("kdebug")
        trans = None
        if stage not in FIRST:
            saved = record(stage+"-translations")
            root, trans = int(saved["root"], 16), saved["reads"]
            need(int(regs["TTBR1_EL1"], 16) == root and int(regs["TCR_EL1"], 16) == 0x80022a5192511,
                 "kernel mappings")

            def raw(key, va, stack=False):
                return replay_span(trans[key], root, va, None if stack else bias)

            need(len(raw("pc", pc)) == 4, "saved opcode")
            for key, row in log["reads"].items():
                raw("log."+key, int(row["va"], 16))
            if stage == "vm_return":
                need(pc == vm_lr == int(advance["vm_init_return_pc"], 16) and
                     advance["vm_return_verified"] and
                     raw("caller", pc-4) == words(branch(pc-4, syms["_arm_vm_init"])), "VM return")
            if stage == "_panic":
                stop = panic(regs, raw, advance)
        validate_reads(log, syms, layout, trans, header, tail, kd)
        msg = extend(msg, tail, n, cap)
        if n > cap and not clipped:
            clipped = [stage, n-cap]
        trace = check_event(log, trace, kd)
        if state["_kd_early_done"]:
            closed = closed or stage
        else:
            need(not closed, "trace reopened")
        if state["_PE_kputc"]:
            console = console or stage
        need(not any(state[k] for k in ("_debug_buf_base", "_debug_buf_ptr", "_debug_buf_size")),
             "additional debug buffer")
        timeline[stage] = [n, state["_kd_early_index"]]
    lines, stats = text(msg, hz)
    events = [row["text"] for row in decode_kd(trace, len(trace)//64)]
    need(timeline[FIRST[0]] == [0, 1] and timeline[FIRST[1]] == [243, 4] and
         events[:4] == ["kernel_startup_bootstrap", "tunables", "timeouts", "locks"] and
         read("serial.log").endswith(b"B28 EBS_ATTEMPT_ONCE\n"), "early observations")
    report = dict(receipt=PINS[name], kernel=r["kernel_sha256"], args=cmd, cntfrq_hz=hz,
                  dram_bytes=int(r["_gDramSize"], 16), mem_bytes=256 << 20,
                  c_pc=hex(syms["_arm_init"]), vm_entry=hex(syms["_arm_vm_init"]),
                  msgbuf_sha256=digest(msg), msgbuf=stats, first_tail_clip=clipped,
                  timeline=timeline, first_console_pointer=console, first_done=closed,
                  saved_kdebug=len(events), overflow_observed=False, stop=stop)
    if advance:
        need(stages[-2:] == ["_trust_cache_runtime_init", "_panic"] and
             timeline["vm_return"] == [333, 4] and timeline["_atm_init"][1] == 21 and
             timeline["_machine_init"][1] == 22 and closed == "_machine_init" and
             events[-1] == "atm_init" and len(events) == 21 and stop and
             timeline[stages[-1]] == timeline[stages[-2]], "closure or stop")
        need(b"Firehose configured: 16 chunks, 8 io pages" in msg and
             b"Long logs support configured: size: 16384" in msg, "independent log configuration")
        need(REASON.encode() not in msg and lines[-1] == b"SDT: unable to find prelink info\n"
             and (EXTRA in lines) == (name not in VIDEO), "panic entry boundary")
        free, wired = re.findall(rb"vm_page_bootstrap: (\d+) free pages, (\d+) wired pages", msg)[0]
        need(int(free)+int(wired) == 65536 and stats["nearby_counter_samples"] == 21 and
             bool(clipped) == (name in LIMITED), "page totals, timer witnesses or clipping")
        report.update(vm_return=hex(vm_lr), free=int(free), wired=int(wired),
                      recovered_prefix=len(msg)-len(tail),
                      swap_precedes_memory=msg.index(b"vm: creating swap") < msg.index(b"memory outside"),
                      firehose_precedes_long_log=msg.index(b"Firehose configured:") <
                      msg.index(b"Long logs support configured:"))
    else:
        need(len(lines) == 3 and stop is None and not closed and not console, "early-only boundary")
    return report, lines, events


def run():
    clocks()
    runs = {name: capture(name) for name in PINS}
    reports = {name: value[0] for name, value in runs.items()}
    strict, reference, events = runs[STRICT]
    early = reports[EARLY]
    need(early["kernel"] == strict["kernel"] == STRICT_SHA and early["c_pc"] == strict["c_pc"]
         and early["vm_entry"] == strict["vm_entry"], "strict standalone pair")
    need(reports["3e87e8l_"]["kernel"] == reports["ncssr3aq"]["kernel"] and
         reports["rx_7vzjf"]["kernel"] == reports["8q9n8oi5"]["kernel"], "historical controls")
    baseline = shapes(reference)
    need(len(baseline) == 94 and sum(baseline.values()) == 98, "message shapes")
    for name, (report, lines, trace) in runs.items():
        need(lines[:3] == reference[:3] and trace == events[:len(trace)], "startup divergence")
        if name in SHORT:
            continue
        video = name in VIDEO
        need(shapes(lines) == baseline and lines[:5] == reference[:5] and
             (lines[5].startswith(b"initialize_screen: b=00000000") != video), "boot log content")
        actual = report["msgbuf"]
        expected = (7751, 99, 6162, 5) if video else (
            (7816, 100, 6212, 4) if name in LIMITED else (7817, 100, 6212, 5))
        need(tuple(actual[k] for k in ("bytes", "lines", "body_bytes", "seven_digit_fields")) ==
             expected, "msgbuf length accounting")
        need(report["firehose_precedes_long_log"] == report["swap_precedes_memory"] ==
             (name == STRICT), "recorded ordering")
        need(report["first_console_pointer"] == ("_PE_create_console" if video else "_kernel_bootstrap")
             and report["timeline"]["_kernel_bootstrap"] == [758 if video else 824, 5],
             "console observation")
    return dict(captures=reports, snapshots=sum(len(row["timeline"]) for row in reports.values()),
                visible_event_names=events, extra_no_video_bytes=len(EXTRA)+16,
                final_kdebug_index=22, final_event_payload_observed=False, firehose_ring_observed=False,
                after_panic_observed=False, physical_handoff="HOLD")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
