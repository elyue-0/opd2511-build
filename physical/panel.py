"""Exercise the compiled pair in two diskless ArmVirt VMs, or verify a saved run."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time

from prepare import OUT
from observation.verify import QMP, check, sha, FW, FW_SHA256, command, fnv
from chain.scanout import check_frame, frame
from telemetry.decode import decode_ppm, pair

BIN = Path("workspace/Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64")
REJECT = "OPD_PANEL_WRONG_CPU_HOLD"
ENTRY = "OPD_PANEL_ONCE_ENTRY"
VIRT = "OPD_PANEL_ARMVIRT_ONLY"


def binary(work, target):
    return work/BIN/(target+"PanelObserver.efi")


def audit(work, *, takeover=False):
    result = {}
    check(sha(FW) == FW_SHA256, "ArmVirt firmware drift")
    for target, wanted, forbidden in (("Board", [REJECT, ENTRY], [VIRT]),
                                      ("Qemu", [VIRT], [REJECT, ENTRY])):
        path = binary(work, target)
        b = path.read_bytes()
        pe, = struct.unpack_from("<I", b, 60)
        check(256 < len(b) <= 2 << 20 and b[:2] == b"MZ" and b[pe:pe+6] == b"PE\0\0\x64\xaa"
              and struct.unpack_from("<H", b, pe+24)[0] == 0x20b
              and struct.unpack_from("<H", b, pe+92)[0] == 10, "EFI app ABI")
        check(all(s.encode("utf-16le") in b for s in wanted) and
              all(s.encode("utf-16le") not in b for s in forbidden), "profile markers")
        result[target] = dict(bytes=len(b), sha256=sha(path))
    code = (work/"Board.i").read_text()
    check("0x09000000ULL" not in code and "BAD_KEY" not in code and
          "C->Bs->ExitBootServices(C->Image,C->Map.Key)" in code, "board profile")
    services = Counter(re.findall(r"->(\w+)\(", code))
    check(services == Counter(OutputString=2, GetMemoryMap=1, Blt=1, Stall=2, ExitBootServices=1,
                              LocateProtocol=1, HandleProtocol=1, AllocatePages=1, FreePages=1),
          "unexpected protocol call")
    asm = subprocess.check_output(["llvm-objdump-22", "-d", binary(work, "Board")], text=True)
    ops = re.findall(r"\s+(msr|at|smc|svc|hvc|dc|ic|tlbi|sys)\s+(\S+)", asm)
    wanted = [("at", "s1e1r,"), ("at", "s1e1w,"), ("msr", "PAR_EL1,")]
    if takeover:
        # The caller also checks the exact post-success instruction sequence.
        check("OPD_ENTRY    Green Violet" in code and "RETURN_DAIF" not in code and
              asm.count("DAIFSet, #0xf")==1, "entry-specific executable")
        wanted.append(("msr", "DAIFSet,"))
    check(ops == wanted, "instruction audit")
    ids = json.loads((work/"ids.json").read_bytes())
    check(ids["board"] >> 28 == 13 and ids["virt"] >> 28 == 4, "label namespace")
    for name, key in (("Board","board"), ("Qemu","virt")):
        check(f'0x{ids[key]:08X}U' in (work/(name+".i")).read_text(), "label drift")
        label = struct.pack("<III", 0x4d44504f, ids[key], ids[key]^0xffffffff)
        check(binary(work, name).read_bytes().count(label) == 1, "embedded label")
    return dict(binaries=result, labels=ids, board_protocol_sites=services, firmware=FW_SHA256)


def arguments(work, target):
    cmd = command(work/target)
    cmd[cmd.index("-kernel")+1] = str(binary(work, target))
    return cmd


def execute(work, target):
    folder = work/target
    folder.mkdir()
    serial = folder/"serial.log"
    cmd = arguments(work, target)
    (folder/"args.json").write_text(json.dumps(cmd))
    with serial.open("xb") as f:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic()+90

        def wait(tag):
            while time.monotonic() < deadline and p.poll() is None:
                check(serial.stat().st_size < 1 << 24, "log too long")
                log = serial.read_text(errors="replace")
                if tag in log:
                    return log
                check("\nB28 HOLD " not in log, "unexpected hold")
                time.sleep(.04)
            raise ValueError("VM deadline "+tag)

        virt = target == "Qemu"
        log = wait("\nB28 DWELL_BEGIN\n" if virt else REJECT)
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(8)
            client.connect(str(folder/"q"))
            q = QMP(client)
            check(q.call("query-block") == [], "unexpected drive")
            if virt:
                check("EBS_ATTEMPT_ONCE" not in log, "late capture")
                addr = frame(log)[0]
                for label in ("pre", "post"):
                    if label == "post":
                        wait("\nB28 POST_MARKER_MEMORY_PASS\n")
                    q.freeze()
                    q.call("pmemsave", val=addr, size=800*600*4, filename=str(folder/(label+".bgrx")))
                    q.call("screendump", filename=str(folder/(label+".ppm")))
                    q.call("screendump", filename=str(folder/(label+".png")), format="png")
                    if label == "pre":
                        q.call("cont")
            q.call("quit")
            check(p.wait(timeout=10) == 0, "unexpected QEMU exit")
    finally:
        if p.poll() is None:
            p.kill()
            p.wait(timeout=10)


def replay(work):
    result = audit(work)
    for label in ("Board","Qemu"):
        check(json.loads((work/label/"args.json").read_bytes()) == arguments(work,label), "VM command")
    neg = (work/"Board/serial.log").read_text(errors="replace")
    check(REJECT in neg and ENTRY not in neg and "B28 BEGIN" not in neg and
          "EBS_ATTEMPT_ONCE" not in neg, "board did not reject wrong CPU")
    q = work/"Qemu"
    log = (q/"serial.log").read_text(errors="replace")
    frame(log)
    tags = re.findall(r"^B28 ([A-Z_]+)", log, re.M)
    expected = """BEGIN ARCH_OK COUNTER_OK IMAGE_OK ALLOC_OK GOP_OK FRAME REGION TILE
        BACKUP_OK BLT_WRITE_BEGIN BLT_WRITE_OK BLT_READ_OK RAW_OK DWELL_BEGIN
        DWELL_OK STACK_BEGIN GATE FINAL EBS_ATTEMPT_ONCE EBS_SUCCESS RETAINED
        POST_RETAIN_DWELL POST_CHANGE_BEGIN MARKER POST_MARKER_MEMORY_PASS""".split()
    check(tags == expected, "phase order")
    fp, = re.findall(r"^B28 GATE FF [0-9A-F]{4} ([0-9A-F]{16})$", log, re.M)
    check(re.search(r"^B28 MARKER 2400 [0-9A-F]{16}$", log, re.M), "store count")
    pre, post = (decode_ppm(q/(x+".ppm")) for x in ("pre","post"))
    check(post["map_hash"] == int(fp, 16), "final map mismatch")
    evidence = pair(pre, post, result["labels"]["virt"])
    a,b = (check_frame(q, x) for x in ("pre","post"))
    before, after = ((q/(x+".bgrx")).read_bytes() for x in ("pre","post"))
    def readback(data):
        return "%016X" % fnv(b"".join(data[pos:pos+3] for y in range(252,348)
                             for pos in range(y*3200+352*4,y*3200+448*4,4)))
    old, new = readback(before), readback(after)
    check(f"B28 RAW_OK {old}" in log.splitlines() and f"B28 RETAINED {old}" in log.splitlines()
          and re.search(rf"^B28 FINAL [0-9A-F]{{16}} {old}$", log, re.M) and
          f"B28 MARKER 2400 {new}" in log.splitlines(), "GOP readback")
    outside = True
    for idx in range(600):
        pos = idx*3200
        start, end = (352*4,448*4) if 252 <= idx < 348 else (0,0)
        outside &= (before[pos:pos+start] == after[pos:pos+start] and
                    before[pos+end:pos+3200] == after[pos+end:pos+3200])
    check(a != b and outside and before[3::4] == after[3::4], "out-of-region or fourth byte drift")
    changed = sum(before[i:i+3] != after[i:i+3] for i in range(0,len(before),4))
    records = [f for label in ("Board","Qemu") for f in sorted((work/label).iterdir()) if f.is_file()]
    result.update(physical_handoff="HOLD", physical_execution=False, boot_demonstrated=False,
                  scope="only ArmVirt ran the accepted profile", qemu=evidence, wrong_cpu="REJECTED",
                  direct_stores=9216, changed_pixels=changed, files={str(f.relative_to(work)):sha(f) for f in records})
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("run", type=Path)
    cli.add_argument("--replay", action="store_true")
    args = cli.parse_args()
    work = args.run.resolve()
    check(work.parent == OUT and work.name.startswith("run-"), "unexpected workspace")
    output = work/"review.json"
    if args.replay:
        check(replay(work) == json.loads(output.read_bytes()), "review drift")
    else:
        check(not output.exists(), "use --replay")
        before = audit(work)
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda name: execute(work, name), ("Board", "Qemu")))
        result = replay(work)
        check(all(result[k] == v for k,v in before.items()), "build drift")
        output.write_text(json.dumps(result, indent=2)+"\n")
    print("ArmVirt panel observations verified. Wrong CPU refused. Physical execution unobserved.")
