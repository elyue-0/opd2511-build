"""Read-only comparison of unfinished and complete APFS EL1 message archives."""
from collections import Counter
import json
import re
import struct

from .bootlog import (ARCHIVES, CHAIN, FIRST, TRACE_RUN, check_event, digest, merge, need,
                      sealed, validate_reads)
from .fileset_log import KERNEL
from .standalone_log import clocks, replay_span, ticks
from .vm_pages import COMPRESSED

FAILED = "vh31_rc_"
COMPLETE = "nmw420yp"
OLD = TRACE_RUN
OLD_FAILURE = "PID 1 panic: unexpected panic site"
BOOT_ARGS = "a8eddd81df81572d1b908a9a204d567413a78af197a75887a61e72749c0140cf"
VOLUME = "bf50583775b5617c9e9c18760625f01b0a0410a424cd9dd72e5453ec3f5e21f7"
RECEIPTS = {
    FAILED: "afc058fad71190b0b99bc33aa0b5b16036cb600a40fd265dcb61dfc8eb5731cb",
    COMPLETE: "b7cab2b432546e20ebc712a754d7b67356a3d5936124f9f13a0965719329608f",
    OLD: ARCHIVES[OLD],
}
# Independent post-capture fingerprints. The failed observer wrote no file manifest.
LOCKS = {
    FAILED: (507, "6c850bcd5c597eeb463c6b6954a3f9417e02722588cfa294c54018e4e33590a4"),
    COMPLETE: (544, "80e5e620b17e73d09f8ebb21349b7d743c4782a8f2228095f301842d58626eab"),
    OLD: (532, "01e402d861b4a8f71c3f6016cca9bd54b4082a2f03f0e4f30813e0e1c453ce03"),
}
CLOCK = re.compile(rb"^\[ *(\d+)\.(\d{6,7})\]: ")
HZ = 19_200_000


def line_history(msg):
    """Physical lines include blank lines and unprefixed continuations."""
    need(msg.endswith(b"\n"), "partial final line")
    lines, times = [], {}
    last, wide = 0, 0
    for i, row in enumerate(msg[:-1].split(b"\n"), 1):
        match = CLOCK.match(row)
        if match:
            sec, micros = match.groups()
            sample = ticks(HZ, int(sec), int(micros))
            need(sample[0] >= last, "timestamp order")
            times[i], last = sample, sample[0]
            row = row[match.end():]
            wide += len(micros) == 7
        lines.append(row)
    return lines, times, wide


def interval(times, a, b):
    x, y = times[a], times[b]
    return [y[0]-x[1]+1, y[1]-x[0]-1]


def template(row):
    # Preserve labels, filenames and multiplicities. Separately check literal denial lines.
    row = re.sub(rb"(Darwin Kernel Version 25\.5\.0:) .*?; runner", rb"\1 DATE; runner", row)
    return re.sub(rb"0x[0-9a-fA-F]+|[0-9]+", b"#", row)


def delta(left, right):
    """Compare only the common line count. A missing suffix cannot be treated as observed."""
    count = min(len(left), len(right))
    a, b = left[:count], right[:count]
    x, y = list(map(template, a)), list(map(template, b))
    raw = [i for i, (l, r) in enumerate(zip(a, b, strict=True), 1) if l != r]
    reordered = [i for i, (l, r) in enumerate(zip(x, y, strict=True), 1) if l != r]
    return dict(compared_lines=count, first_body_difference=raw[0] if raw else None,
                last_body_difference=raw[-1] if raw else None,
                first_template_difference=reordered[0] if reordered else None,
                last_template_difference=reordered[-1] if reordered else None,
                different_template_positions=len(reordered), equal_multiset=Counter(x) == Counter(y),
                left_uncompared=len(left)-count, right_uncompared=len(right)-count)


def unfinished(log, symbols, header, tail):
    """Last RSP reads carry digests, but no translation file or independent physical witness."""
    need(log["source"] == "QEMU_RSP_VA" and log["stage"] == "_panic", "failed stop")
    rows = {"msgbuf": (symbols["_msgbuf"], header),
            "ring1": (symbols["_smsg_bufc"]+log["write_cursor"]-len(tail), tail)}
    for key, value in log["state"].items():
        raw = bytes.fromhex(log["reads"][key]["hex_bytes"])
        need(int.from_bytes(raw, "little") == value, "failed scalar")
        rows[key] = symbols[key], raw
    need(rows.keys() == log["reads"].keys(), "unknown failed read")
    for key, (va, data) in rows.items():
        row = log["reads"][key]
        need((int(row["va"], 16), row["size"], row["sha256"]) == (va, len(data), digest(data)),
             "failed read metadata")


def manifest(files):
    return len(files), digest("".join(f"{files[f]}  {f}\n" for f in sorted(files)).encode())


def capture(name):
    folder = CHAIN/("test-"+name)
    failed = name == FAILED
    rec = json.loads(sealed(folder/("failure.json" if failed else "result.json"), RECEIPTS[name]))
    used = {}

    def read(path):
        raw = (folder/path).read_bytes() if failed else sealed(folder/path, rec["files"][path])
        used[path] = digest(raw)
        return raw

    def record(key):
        return json.loads(read(key+".json"))

    root = record("root-stages")
    layout = record("layout")
    symbols = {k: int(v, 16) for k, v in record("symbols").items()}
    need(digest(read("boot_args.bin")) == layout["boot_args_sha256"] == BOOT_ARGS and
         layout["cntfrq"] == rec["cntfrq_hz"] == HZ and rec["ram_fixture"]["sha256"] == VOLUME and
         rec["kernel_sha256"] == record("audit")["sha256"] == (COMPRESSED[0] if name == OLD else KERNEL)
         and not rec["boot_demonstrated"] and rec["advance"]["stop"] == "_bsd_init", "recovery scope")
    stages = [*FIRST, *rec["advance"]["stages"], *root["stages"]]
    if failed:
        need(rec["status"] == "HOLD" and rec["reason"] == OLD_FAILURE and "files" not in rec and
             not (folder/"result.json").exists() and not (folder/"_panic-translations.json").exists()
             and stages[-1] == "tc_mac_00_ret", "incomplete observer status")
        stages.append("_panic")
    else:
        need(stages[-1] == rec["root_follow"]["stop"] == "_panic" and
             root["stages"] == rec["root_follow"]["stages"] and
             rec["root_follow"]["root_mounted"] and not rec["root_follow"]["boot_demonstrated"],
             "root chronology")
    need(len(stages) == len(set(stages)) and {p.name for p in folder.glob("*-ramlog.json")} ==
         {s+"-ramlog.json" for s in stages}, "unaccounted logs")
    msg, trace = b"", b""
    clipped, timeline = None, {}
    for stage in stages:
        regs, log = record(stage), record(stage+"-ramlog")
        cursor = log["write_cursor"]
        need(log["stage"] == stage and log["pc"] == regs["pc"] and
             int(regs["cpsr"], 16)&31 in (4, 5) and log["msgbuf"] == "STATIC" and
             log["msgbuf_size"] == 131072 and log["read_cursor"] == 0, "log boundary")
        if stage in ("_bsd_init", "_panic"):
            need(int(regs["pc"], 16) == symbols[stage], "observed stop PC")

        def blob(tag):
            path = stage+"-"+tag+".bin"
            if path not in log.get("files", {}):
                return b""
            data = read(path)
            need(digest(data) == log["files"][path], "local evidence digest")
            return data

        tail, kd = blob("msgbuf"), blob("kdebug")
        header = struct.pack("<iiiiQ", 0x63061, 131072, cursor, 0, symbols["_smsg_bufc"])
        if failed and stage == "_panic":
            unfinished(log, symbols, header, tail)
        else:
            saved = None if stage in FIRST else record(stage+"-translations")
            trans = None if saved is None else saved["reads"]
            if stage in ("_panic", "_bsd_init"):
                table = int(saved["root"], 16)
                bias = int(layout["kernel_pa"], 16)-int(layout["kernel_base"], 16)
                need(int(regs["TTBR1_EL1"], 16) == table and
                     len(replay_span(trans["pc"], table, symbols[stage], bias)) == 4,
                     "EL1 endpoint translation")
            validate_reads(log, symbols, layout, trans, header, tail, kd)
        msg = merge(msg, cursor, tail)
        trace = check_event(log, trace, kd)
        if cursor > len(tail) and not clipped:
            clipped = [stage, cursor-len(tail)]
        timeline[stage] = [cursor, msg.count(b"\n")]
    need(manifest(used) == LOCKS[name] and len(trace) == 22*64 and
         log["state"]["_kd_early_done"] and log["msgbuf_tail"].encode() == tail,
         "local read set or final tail")
    lines, times, wide = line_history(msg)
    final = [stage for stage, (n, _) in timeline.items() if n == len(msg)]
    need(stages[-len(final):] == final, "noncontiguous final cursor")
    report = dict(final_cursor_stops=final, receipt_sha256=RECEIPTS[name], evidence_files=len(used), kernel=rec["kernel_sha256"],
                  failed_observer=failed, failure_reason=rec.get("reason"), receipt_status=rec["status"],
                  panic_translation_present=not failed, snapshots=len(stages), bytes=len(msg),
                  recovered_prefix=len(msg)-len(tail), first_clip=clipped, msgbuf_sha256=digest(msg),
                  physical_lines=len(lines), timed_lines=len(times), seven_digit_fractions=wide,
                  bsd_init=timeline["_bsd_init"], last_completed_root_stage=root["stages"][-1],
                  last_timed_line=max(times), last_time_tick_interval=times[max(times)])
    return report, lines, times, timeline


def summarize(fresh, old):
    _, left, times, stops = fresh
    _, right, previous, control = old
    difference = delta(left, right)
    need(len(left) == 280 and len(right) == 292 and
         difference["first_body_difference"] == 11 and difference["last_body_difference"] == 225 and
         difference["first_template_difference"] == 18 and difference["last_template_difference"] == 98 and
         difference["equal_multiset"] and left[17].startswith((b"compressor ", b"zones ")) and
         right[17].startswith(b"bufferhdr "), "review differences within matched interval")
    need(left[225:] == right[225:280] and
         left[268] == b"load_init_program: attempting to load /sbin/launchd" and
         left[278] == b"check_signature[pid: 1]: error = 1" and
         left[279] == b'proc 1: load code signature error 4 for file "launchd"',
         "matched launchd rejection")
    need(len([row for row in left if b"/usr/lib/dyld" in row]) == 0 and
         b"/usr/lib/dyld" in right[280] and b"Rejecting signature" in right[280] and
         right[290] == b'proc 1: load code signature error 4 for file "dyld"', "old suffix")
    need(stops["init_fallback"][1] == control["init_fallback"][1] == 269 and
         stops["tc_mac_00_ret"][1] == control["tc_mac_00_ret"][1] == 277 and
         stops["_panic"][1] == control["tc_mac_01"][1] == 280 and
         "tc_mac_01" not in stops and control["_panic"][1] == 292, "last messages at each stop")
    need(stops["_panic"][0]-stops["tc_mac_00_ret"][0] ==
         control["tc_mac_01"][0]-control["tc_mac_00_ret"][0] == 197, "saved rejection suffix")
    return dict(delta=difference, common_body_lines=[226, 280],
                common_body_sha256=digest(b"\n".join(left[225:])+b"\n"),
                strict_launchd_elapsed_ticks=interval(times, 269, 280),
                old_launchd_elapsed_ticks=interval(previous, 269, 280),
                old_first_dyld_message_after_launchd_ticks=interval(previous, 280, 281),
                strict_later_observation_duration=None, strict_dyld_check_logged=False,
                old_dyld_check_logged=True, dyld_execution_proven=False,
                strict_launchd_panic_cause_established_by_log=False)


def run():
    clocks()
    failed, complete, old = capture(FAILED), capture(COMPLETE), capture(OLD)
    matching = delta(complete[1], failed[1])
    need(matching["equal_multiset"] and matching["first_template_difference"] == 18 and
         matching["last_template_difference"] == 30 and complete[1][225:] == failed[1][225:] and
         complete[3]["tc_signature_ret"] == [21626, 279] and
         complete[0]["final_cursor_stops"] == ["tc_parse_ret", "tc_load_ret", "tc_reason",
                                                "tc_reason_ret", "tc_signal", "_panic"],
         "same-kernel controls")
    return dict(runs={FAILED: failed[0], COMPLETE: complete[0], OLD: old[0]},
                comparison=summarize(failed, old), complete_comparison=summarize(complete, old),
                same_kernel=matching,
                volume=VOLUME, clock_hz=HZ, boot_args=BOOT_ARGS, boot_demonstrated=False,
                physical_handoff="HOLD")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
