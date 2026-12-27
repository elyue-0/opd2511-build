"""Re-derive the ArmVirt observations from the raw RAM, QMP and serial captures."""
from collections import namedtuple
import json
from pathlib import Path
import re
import struct
import sys

_paths = sys.path[:]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from handoff.observe import FW, FW_SHA256, MASK, QMP, require as check, sha
from telemetry.decode import decode_ppm, pair
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"entry"))
from chain.scanout import check_frame, frame
from rsp import RSP
sys.path[:] = _paths

Obs = namedtuple("Obs", """state tile negative alloc image size first count stride first_hash
                 midr mpidr hz tick el sctlr fb fb_bytes width height pitch fmt
                 final n step final_hash key used status sp pre_rgb stores post_rgb pre_daif post_daif""")


def command(folder, *, debug=False):
    args = ["qemu-system-aarch64", "-nodefaults", "-machine", "virt,accel=tcg", "-cpu", "cortex-a57",
            "-m", "1024", "-smp", "1", "-display", "none", "-monitor", "none", "-serial", "stdio",
            "-nic", "none", "-no-reboot", "-device", "ramfb", "-bios", str(FW),
            "-kernel", str(folder/"QemuObservation.efi"), "-qmp", f"unix:{folder}/q,server=on,wait=off"]
    return args + (["-gdb", f"unix:{folder}/g,server=on,wait=off"] if debug else [])


def record(folder, stage):
    return Obs(*struct.unpack("<35Q", (folder/(stage+".bin")).read_bytes()))


def fnv(raw):
    h = 14695981039346656037
    for byte in raw:
        h = ((h ^ byte) * 1099511628211) & MASK
    return h


def memory_map(folder, stage, r):
    first = stage == "pre"
    addr, n, stride, expected = r[6:10] if first else r[22:26]
    raw = (folder/(stage+".map")).read_bytes()
    check(0 < n <= 256 and 40 <= stride <= 64 and not stride % 8 and len(raw) == n*stride, "map layout")
    low, high = (r.image, r.image+r.size) if first else (r.alloc, r.alloc+39*4096)
    check(low <= addr <= high-len(raw), "map location")
    rows = [struct.unpack_from("<I4x4Q", raw, i*stride) for i in range(n)]
    check(expected and fnv(b"".join(struct.pack("<I4Q", *row) for row in rows)) == expected, "map hash")
    last = 0
    for _, pa, va, pages, _ in sorted(rows, key=lambda row: row[1]):
        end = pa+pages*4096
        check(last <= pa < end <= MASK and not ((pa | va) & 4095), "overlapping or invalid map")
        last = end
    # Validate the actual transition from EfiConventionalMemory to LoaderData,
    # independently of any expected stage or metadata reported by the app.
    for begin, size, kind in ((r.alloc, 48*4096, 7 if first else 2),
                               (r.image, r.size, 1), (r.fb, r.fb_bytes, 0)):
        check(sum(t == kind and not va and not attr & 0x8000000000022000 and
                  p <= begin and begin+size <= p+4096*m for t,p,va,m,attr in rows) == 1,
              "map ownership")


def terminal(folder, stage, r, pa, image):
    regs = (folder/(stage+".txt")).read_text()
    def reg(key):
        value, = re.findall(r"\b"+key+r"=([a-fA-F0-9]+)", regs)
        return int(value, 16)
    check([reg(k) for k in ("X00","X01","X02","X03","X05","X06")] ==
          [pa, r.mpidr, r.hz, r.midr, r.el, r.sctlr] and reg("X04") > r.tick, "QMP CPU")
    check(reg("X07") == (reg("PSTATE") & 0x3c0), "terminal DAIF")
    check(r.alloc+40*4096 <= reg("SP") < r.alloc+48*4096 and not reg("SP") % 16 and
          "EL1h" in regs, "terminal stack or EL")
    # Re-derive the .text RVA from PE, not a hardcoded link address.
    pe, = struct.unpack_from("<I", image, 60)
    arch, n = struct.unpack_from("<HH", image, pe+4)
    check(image[pe:pe+4] == b"PE\0\0" and arch == 0xaa64 and 1 <= n <= 32, "PE machine")
    sections = pe+24+struct.unpack_from("<H", image, pe+20)[0]
    text, = [s for s in range(sections, sections+40*n, 40) if image[s:s+8].rstrip(b"\0") == b".text"]
    va, size, offset = struct.unpack_from("<3I", image, text+12)
    delta = reg("PC") - r.image - 36 - va
    # MRS X1..X3, ISB, MRS X4..X7, WFE, B -4. PC can be on either loop instruction.
    code = struct.pack("<10I", 0xd53800a1,0xd53be002,0xd5380003,0xd5033fdf,0xd53be044,
                       0xd5384245,0xd5381006,0xd53b4227,0xd503205f,0x17ffffff)
    raw = (folder/(stage+".pc")).read_bytes()
    check(0 <= delta <= size-44 and raw == image[offset+delta:offset+delta+44] and
          len(raw) == 44 and (raw[:40] == code or raw[4:] == code), "terminal MRS sequence")


def screen(folder, stage, r, before):
    check_frame(folder, stage)
    decoded = decode_ppm(folder/(stage+".ppm"))
    post = stage == "post"
    check(decoded == dict(stage=2 if post else 1, mpidr=r.mpidr, hz=r.hz, tile_id=r.tile,
                          daif=r.post_daif if post else r.pre_daif,
                          map_hash=r.final_hash if post else r.first_hash), "optical vs RAM")
    raw = (folder/(stage+".bgrx")).read_bytes()
    if before is not None and not post:
        check(raw == before, "premature display change")
    tile = bytearray()
    for y in range(600):
        start = y*3200
        if 252 <= y < 348:
            start += 352*4
            for p in range(start, start+96*4, 4):
                tile.extend(raw[p:p+3])
        if post:
            low = y*3200
            end = start + (96*4 if 252 <= y < 348 else 0)
            check(raw[low:start] == before[low:start] and raw[end:low+3200] == before[end:low+3200] and
                  raw[start+3:end:4] == before[start+3:end:4], "pixels outside write set")
    check(fnv(tile) == (r.post_rgb if post else r.pre_rgb), "tile readback")
    return decoded, raw


def verify(folder, *, debug=False):
    neg = folder.name == "1"
    stop = "rejected" if neg else "post"
    image = (folder/"QemuObservation.efi").read_bytes()
    check(folder.name in ("0","1") and sha(FW) == FW_SHA256 and
          "QEMU_OBSERVATION_ONLY".encode("utf-16le") in image and
          json.loads((folder/"args.json").read_text()) == command(folder, debug=debug) and
          json.loads((folder/"block.json").read_text()) == [], "VM profile")
    serial = (folder/"serial.log").read_text(errors="replace")
    trace = [line.split()[1] for line in serial.splitlines() if line.startswith("B28 ")]
    common = """BEGIN ARCH_OK COUNTER_OK IMAGE_OK ALLOC_OK GOP_OK FRAME REGION TILE BACKUP_OK BLT_WRITE_BEGIN
                BLT_WRITE_OK BLT_READ_OK RAW_OK OBS DWELL_BEGIN DWELL_OK STACK_BEGIN GATE FINAL EBS_ATTEMPT_ONCE"""
    extra = "EBS_REFUSED" if neg else "EBS_SUCCESS RETAINED POST_RETAIN_DWELL POST_CHANGE_BEGIN MARKER POST_MARKER_MEMORY_PASS"
    check(trace == common.split()+extra.split() and serial.count("QEMU_OBSERVATION_ONLY") == 1, "EBS trace")
    def line(name, *words):
        check("B28 "+name+" "+" ".join(words) in serial.splitlines(), "serial "+name)
    a, b = record(folder, "pre"), record(folder, stop)
    check(a.state == 1 and a.negative == int(neg) and not any(a[22:28]) and
          a.status == MASK and not (a.stores or a.post_rgb or a.sp), "pre state")
    header = (folder/"Opd2511B22Pkg/Application/Mode.h").read_text()
    check(a.tile >> 28 == 1 and header == f"#define OPD_TILE_ID 0x{a.tile:08X}U\n#define BAD_KEY {int(neg)}\n",
          "build label")
    pa = a.alloc+39*4096
    line("OBS", f"{pa:016X}", f"{a.tile:08X}", f"{a.first_hash:016X}")
    line("RAW_OK", f"{a.pre_rgb:016X}")
    line("GATE", "FF", f"{b.n:04X}", f"{b.final_hash:016X}")
    line("FINAL", f"{b.sp:016X}", f"{a.pre_rgb:016X}")
    check(0x40000000 <= a.alloc <= 0x80000000-48*4096 and 0 < a.size <= 0x200000 and
          0x40000000 <= a.image <= 0x80000000-a.size and 40*4096 <= b.sp < 48*4096 and
          not b.sp % 16 and not ((a.alloc | a.image | a.size) & 4095), "allocation")
    check((a.midr, a.mpidr, a.hz, a.el) == (0x411fd070,0x80000000,62500000,4) and
          a.sctlr & 0x1005 == 0x1005 and a.tick > 0, "ArmVirt CPU")
    check((a.fb, a.fmt, a.pitch*4, a.width, a.height, 32) == frame(serial) and
          1920000 <= a.fb_bytes <= 0x80000000-a.fb, "GOP")
    check(a[1:13] == b[1:13] and a[14:22] == b[14:22] and a.pre_rgb == b.pre_rgb, "identity drift")
    check(b.key ^ b.used == (MASK if neg else 0) and (b.state, b.status, b.stores) ==
          ((4,0x8000000000000002,0) if neg else (2,0,9216)), "EBS result")
    check(a.pre_daif == b.pre_daif and not a.pre_daif & ~0x3c0 and not a.post_daif, "pre DAIF")
    if neg:
        check(not b.post_daif, "DAIF on refused exit")
    else:
        check(not b.post_daif & ~0x3c0 and b.post_daif & 0xc0 == 0xc0, "post DAIF mask")
    phases = ("pre", stop) if neg else ("pre","retained",stop)
    if neg:
        check(not b.post_rgb and b.tick > a.tick, "bad-key terminal state")
    else:
        c = record(folder, "retained")
        check(c == b._replace(state=3, tick=c.tick, stores=0, post_rgb=0) and
              a.tick < c.tick and b.tick-c.tick >= a.hz*3, "retained state")
        line("RETAINED", f"{a.pre_rgb:016X}")
        line("MARKER", "2400", f"{b.post_rgb:016X}")
    terminal(folder, stop, b, pa, image)
    report = dict(status="QEMU_EBS_REFUSED" if neg else "QEMU_EBS_POST_OBSERVED",
                  physical_handoff="HOLD", xnu_entered=False, tile_id=a.tile, ebs_status=hex(b.status),
                  midr=a.midr, final_map_hash=b.final_hash, stores=b.stores, firmware_sha256=FW_SHA256)
    report["cpu_daif"] = {}
    before = None
    for stage in phases:
        r = record(folder, stage)
        # A retained stage still displays the pre-exit tile even though its
        # CPU is now executing with the independently sampled post-exit mask.
        pstate, = re.findall(r"\bPSTATE=([0-9a-fA-F]+)", (folder/(stage+".txt")).read_text())
        cpu = int(pstate, 16) & 0x3c0
        check(cpu == (r.post_daif if stage in ("retained", "post") else r.pre_daif),
              "QMP DAIF at "+stage)
        report["cpu_daif"][stage] = cpu
        memory_map(folder, stage, r)
        report[stage], raw = screen(folder, stage, r, before)
        if stage == "pre":
            before = raw
    if not neg:
        pair(report["pre"], report["post"], a.tile)
    names = ["QemuObservation.efi", "args.json", "serial.log", "block.json", stop+".pc"]
    names.extend(s+"."+ext for s in phases for ext in ("bin","bgrx","txt","map","ppm"))
    report["files"] = {name:sha(folder/name) for name in names}
    return report


def replay(folder):
    labels = set()
    for mode in ("0","1"):
        p = folder/mode
        report = verify(p)
        check(report == json.loads((p/"result.json").read_text()), "result drift")
        labels.add(report["tile_id"])
        print(mode, report["status"], report["physical_handoff"])
    check(len(labels) == 2, "duplicate build labels")


if __name__ == "__main__":
    replay(Path(sys.argv[1]).resolve())
