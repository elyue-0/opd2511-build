"""Correlate archived ramfb rows with the corresponding prefix of the EL1 msgbuf."""
import json
import re
import struct

from .bootlog import (CHAIN, FIRST, FONT, IMAGE4, TRUST, WS, collect, decode_frame, digest,
                      glyphs, need, scanout, sealed)
from .standalone_log import clocks, replay_span, shapes, text

STRICT = "8ptae97v"
KERNEL = "413d4610e93230d8d84853f4080f8498171bc68b013d1796f60d8adad45217af"
ARGS = "b732da29121f2db07faa9e733deca241c19bf25493e4561e527294bd8661fc4b"
FIRMWARE = "8e7f8a8c2e9408395f5b25a6879cc793b326ee2ba42df235ef054634a8cdc575"
PINS = {
    STRICT: "23096062efb6aaff22f373ef9c6e98774f7575e0f51b5e891c346ceb6f488eaa",
    "30wxha_6": "b02766f1f57cd169626d11825c0db9504179e9f5f18f6471747a2f163bca31ad",
    "vkuentl6": "54eb391ec54428fdddf2c687db806ee985dd35318944c4e25da844e070a0d7c6",
    "7xf_yqz0": "f5fc8be72d1e5be3e72d9e01a17ae582cc1c774b49b89112a1f590caec050a83",
    "y3uvt0dm": "4d0a8a42dc3f23c2996118ea31d9a21fd9d5c2249f37dc07babf880916587360",
}
FRAME_PA = 0x46ca0000
BSD = "_bsd_init"
WARNING = b"Could not open option rom 'vgabios-ramfb.bin': No such file or directory"
GOP_LOG = (WARNING, b"UEFI firmware", b"QemuRamfbDxe.efi",
           b"Ramfb: Framebuffer at 0x46CA0000, 3072 kB, 768 pages",
           b"Ramfb: SetMode 1 (800x600)", b"GraphicsConsole video resolution 800 x 600",
           b"B28 GOP_OK", b"B28 FRAME 0320 0258 0320 01",
           b"B28 REGION 0160 00FC 0060 0060", b"B28 TILE 0000000046CA0000 0000000046D65380",
           b"B28 BLT_WRITE_OK", b"B28 BLT_READ_OK", b"B28 RAW_OK 7548A802A7BFEA65",
           b"B28 DWELL_OK", b"B28 EBS_ATTEMPT_ONCE")


def ramfb_source():
    raw = sealed(WS/"edk2-clangpdb/OvmfPkg/QemuRamfbDxe/QemuRamfb.c",
                 "fab0ca7ac0f45b0386bd9b72774558cbdcf9623b172101bfe266a9c8bb214395")
    need(all(needle in raw for needle in (
        b'QemuFwCfgFindFile ("etc/ramfb"', b"QemuFwCfgSelectItem (mRamfbFwCfgItem)",
        b"QemuFwCfgWriteBytes (sizeof (Config), &Config)", b"&gEfiGraphicsOutputProtocolGuid")),
        "EDK2 ramfb reference")


def serial(log):
    need(log.startswith(WARNING+b"\n") and log.count(WARNING) == 1 and
         log.endswith(GOP_LOG[-1]+b"\n") and log.count(GOP_LOG[-1]) == 1, "serial boundaries")
    pos = 0
    for marker in GOP_LOG:
        at = log.find(marker, pos)
        need(at >= 0, "incomplete GOP chronology")
        pos = at+len(marker)


def handoff(read, r):
    log = read("serial.log")
    serial(log)
    args, initial = read("boot_args.bin"), read("boot_args.input")
    video = struct.pack("<6Q", FRAME_PA, 1, 3200, 800, 600, 32)
    need(len(initial) == 0x480 and not any(initial[40:88]) and
         initial[:40]+video+initial[88:] == args and digest(args) == ARGS, "GOP boot arguments")
    need(args[108:1132].rstrip(b"\0") == b"-noprogress vc-text=1 -v use_contiguous_hint=0"
         and struct.unpack_from("<Q", args, 24) == (256 << 20,), "fixture geometry")
    before, after = read("before.bin"), read("after.bin")
    entry = json.loads(read("entry.json"))
    a, b = (struct.unpack_from("<24Q", v, 0x480) for v in (before, after))
    need(len(before) == len(after) == 1344 and before[:0x480] == after[:0x480] and
         a[0] == 1 and a[1:7] == b[1:7] and a[1] == int(r["nonce"], 16) and
         a[2]+39*4096 == int(r["marker_pa"], 16) and a[5] == int(entry["pc"], 16) ==
         int(r["entry_pa"], 16) and a[6:8] == (0, (1 << 64)-1) and not any(a[10:]) and
         a[8:10] == b[8:10] and b[0] == 4 and b[7] == int(r["ebs_status"], 16) == 0 and
         b[10] == int(r["map_hash"], 16) != 0 and b[11] == b[12] and
         int(entry["cpsr"], 16)&31 in (4, 5) and entry["x0"] == r["args_pa"], "EBS and entry")
    gate, = re.findall(rb"^B28 GATE FF [0-9A-F]{4} ([0-9A-F]{16})$", log, re.M)
    need(int(gate, 16) == b[10], "EBS serial gate")


def locate(msg, rows):
    """Every match must be forced by the ordered rows, even for short wrap fragments."""
    first, last, lo, hi = [], [], 0, len(msg)
    for row in rows:
        idx = msg.find(row, lo)
        need(row and idx >= 0, "unmatched row")
        first.append(idx)
        lo = idx+len(row)
    for row in reversed(rows):
        hi = msg.rfind(row, 0, hi)
        need(hi >= 0, "unmatched suffix")
        last.append(hi)
    need(first == last[::-1], "ambiguous row history")
    return [(msg.count(b"\n", 0, at)+1, at, at+len(row))
            for at, row in zip(first, rows, strict=True)]


def frame_map(msg, rows, end):
    matches = locate(msg[:end], rows)
    indexes = [n for n, _, _ in matches]
    return dict(line_ids=indexes, distinct_lines=len(set(indexes)),
                visible_characters=sum(map(len, rows)), through_byte=end,
                matched_intervals=[[lo, hi] for _, lo, hi in matches])


def coverage(msg, frames):
    """Require complete visible line bodies after excluding timestamps and trailing blanks."""
    groups = {}
    for frame in frames.values():
        for i, (a, b) in zip(frame["line_ids"], frame["matched_intervals"], strict=True):
            groups.setdefault(i, set()).update(range(a, b))
    rows = msg.splitlines()
    for i, offsets in groups.items():
        body = re.sub(rb"^\[ *[0-9]+\.[0-9]+\]: ", b"", rows[i-1]).rstrip()
        need(body and body in bytes(msg[x] for x in sorted(offsets)), "partial message body")
    hidden = sorted(set(range(1, len(rows)+1))-groups.keys())
    spans = []
    for i in hidden:
        if not spans or spans[-1][1]+1 != i:
            spans.append([i, i])
        else:
            spans[-1][1] = i
    return dict(distinct_visible=len(groups), distinct_hidden=len(hidden), hidden_ranges=spans,
                visible_source_bytes=sum(map(len, groups.values())))


def archived_frame(stage, read, syms, bias, table):
    name = "stop" if stage == BSD else stage
    raw = read(name+".bgrx")
    chars = decode_frame(raw, table)
    rows = [chars[i:i+100].rstrip() for i in range(0, 3600, 100)]
    regs = json.loads(read(stage+".json"))
    obs = json.loads(read(stage+"-translations.json"))
    root, trans = int(obs["root"], 16), obs["reads"]
    pc = int(regs["pc"], 16)
    need(pc == syms[stage] and int(regs["TTBR1_EL1"], 16) == root and
         int(regs["cpsr"], 16)&31 in (4, 5) and
         len(replay_span(trans["pc"], root, pc, bias)) == 4, "EL1 frame checkpoint")
    if stage != IMAGE4:
        first_va = int(trans["vc.first"]["pages"][0]["va"], 16)
        for key, offset in (("vc.first", 0), ("vc.last", len(raw)-32)):
            sample = replay_span(trans[key], root, first_va+offset, FRAME_PA-first_va)
            need(len(sample) == 32 and sample == raw[offset:offset+32], "VC ramfb endpoints")
        for key, expected in (("vc.font", FONT), ("vc.characters", digest(chars))):
            va = int(trans[key]["pages"][0]["va"], 16)
            need(digest(replay_span(trans[key], root, va, None)) == expected, "VC backing")
    return rows


def one(name):
    folder = CHAIN/("test-"+name)
    r = json.loads(sealed(folder/"result.json", PINS[name]))

    def read(path):
        return sealed(folder/path, r["files"][path])

    need(r["fileset"] and r["scanout"] and r["uefi_used"] and r["firmware_sha256"] == FIRMWARE
         and r["cntfrq_hz"] == 19_200_000 and r["timebase"] == "native19" and
         r["guest_ram_bytes"] == 4 << 30 and r["platform_args_match"] and
         r["advance"]["vm_return_verified"] and r["advance"]["stop"] == BSD and
         r["status"] == "QEMU_BSD_INIT_ENTRY" and not r["boot_demonstrated"] and
         r["physical_handoff"] == "HOLD", "fileset comparison scope")
    if name == STRICT:
        need(r["kernel_sha256"] == KERNEL and "root_follow" not in r and "ram_fixture" not in r,
             "strict no-disk boundary")
    handoff(read, r)
    syms = {k: int(v, 16) for k, v in json.loads(read("symbols.json")).items()}
    layout = json.loads(read("layout.json"))
    bias = int(layout["kernel_pa"], 16)-int(layout["kernel_base"], 16)
    stages = [*FIRST, *r["advance"]["stages"]]
    need(stages[-1] == BSD and len(set(stages)) == len(stages), "stage order")
    msg, timeline, clipped, events = collect(read, stages, syms)
    need(len(events) == 21 and not clipped and timeline[BSD] == [len(msg), 22], "msgbuf extent")
    # The shared scanout check compares all BGRX planes to the PPM screendumps,
    # then checks four common firmware frames, cursor, font and backed characters.
    summary = scanout(read, msg, timeline, True)
    reads = json.loads(read(BSD+"-translations.json"))["reads"]
    table = glyphs(bytes.fromhex(reads["vc.font"]["raw"]))
    frames, rendered = {}, {}
    for stage in (IMAGE4, TRUST, BSD):
        rows = archived_frame(stage, read, syms, bias, table)
        rendered[stage] = rows
        frames[stage] = summary[stage] | frame_map(msg, rows, timeline[stage][0])
    covered = coverage(msg, frames)
    lines, stats = text(msg, r["cntfrq_hz"])
    need(stats["lines"] == 156 and stats["body_bytes"] == 9520 and stats["nearby_counter_samples"] == 20
         and covered["distinct_visible"] == 56 and covered["hidden_ranges"] ==
         [[1, 74], [94, 94], [129, 133], [135, 136], [139, 156]], "console coverage")
    need(lines[93].startswith(b"ulock_initialize") and
         [i for i, line in enumerate(lines, 1) if line.startswith(b"PMRD:")] ==
         [*range(129, 134), 135, 136, *range(139, 157)], "offscreen messages")
    free, wired = re.findall(rb"vm_page_bootstrap: (\d+) free pages, (\d+) wired pages", msg)[0]
    need(int(free)+int(wired) == 65536, "bootstrap page total")
    report = dict(receipt=PINS[name], kernel=r["kernel_sha256"], snapshots=len(stages),
                  adt_sha256=digest(read("qemu.adt")), ebs_status=r["ebs_status"],
                  bsd_init_pc=hex(syms[BSD]), msgbuf_sha256=digest(msg), bytes_summary=stats,
                  free_pages=int(free), wired_pages=int(wired), coverage=covered, frames=frames,
                  comparison_ends_at_bsd=True, later_follow_present="root_follow" in r)
    return report, lines, rendered, stages


def run():
    ramfb_source()
    clocks()
    captures = {n: one(n) for n in PINS}
    strict, lines, shown, stages = captures[STRICT]
    shapes0 = shapes(lines)
    need(len(shapes0) == 138 and strict["bytes_summary"]["bytes"] == 12016 and
         strict["snapshots"] == 51 and strict["free_pages"] == 30074, "strict history")
    for name, (report, bodies, rows, order) in captures.items():
        if name == STRICT:
            continue
        changed = [i for i, (x, y) in enumerate(zip(rows[BSD], shown[BSD], strict=True), 1) if x != y]
        need(changed == [1, 2] and shapes(bodies) == shapes0 and
             bodies[94:98] == lines[97:98]+lines[94:97] and
             rows[BSD][:2] == [s.rstrip() for s in bodies[96:98]] and
             shown[BSD][:2] == [s.rstrip() for s in lines[96:98]], "final console delta")
        report.update(identical_stop_order=order == stages, changed_final_rows=changed)
    return dict(boot_args_sha256=ARGS, firmware_sha256=FIRMWARE,
                captures={n: facts[0] for n, facts in captures.items()},
                option_rom_warning_all=True, rom_execution_proven=False, gop_mode=[800, 600, 3200],
                ramfb_pa=hex(FRAME_PA), pid1_observed_in_scope=False, physical_handoff="HOLD")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
