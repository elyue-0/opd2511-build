"""Replay the B8 GOP through DarwinBoot, the ARM64 PE projection and XNU text rendering.

The test compiles pinned source slices in an isolated local directory. Its only
framebuffer is a host heap buffer. It neither produces nor invokes a boot image.
The graphics mode, mapping size and byte footprint are separate observations.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE.parent/"board"),str(HERE.parent)]
from intake import B28, frame_record
from physical import check as gate

XNU = ROOT/"m1-work/check-devices/xnu"
DRIVER = ROOT/"public-loader-v1/sources/darwin/DarwinBootPkg/Driver"
LIB = B28/"Opd2511B22Pkg/Library"
HOST = B28/"host-tests"
VC = XNU/"osfmk/console/video_console.c"
PE = XNU/"pexpert/arm/pe_init.c"
PEX = XNU/"pexpert/pexpert/pexpert.h"


def inputs():
    pins = json.loads((HERE/"sources.json").read_bytes())
    for name, sha in json.loads((HERE.parent/"board/intake_sources.json").read_bytes()).items():
        if name.startswith("b28-") and name.endswith((".h",".c")):
            pins[name] = sha
    for name,sha in pins.items():
        gate.need(gate.sha((ROOT/name).read_bytes()) == sha,"source drift "+name)
    for relative in ("package/IcelandLegacyDisplayProbe.cpp","package/IcelandDpuDirect.cpp",
                     "patches/xnu-12377/iceland-early-panic-diag.patch"):
        gate.need(pins["upstream-references/iceland/"+relative] ==
                  pins["upstream-references/canoe-kernel/board/opd2511/"+relative],
                  "the inherited display or logging code needs a fresh review")
    # Same BootArgs.h blob as yzddmr6/onepluspad-2pro-macos at 8ba1bacd.
    raw = (DRIVER/"BootArgs.h").read_bytes()
    gate.need(hashlib.sha1(b"blob %d\0"%len(raw)+raw).hexdigest() ==
              "aefcd90dbe85248c1d5fd49d6e883645bd5fa381","upstream video ABI drift")
    policy = gate.read(gate.B28/"evidence/reservation-adjudication.json",gate.RANGES)
    boot = gate.read(gate.B8/"bootenv.json",policy["source_hashes"]["upload/bootenv.json"])
    gop = boot["gop"]
    gate.need(gop["status"]=="HOLD" and gop["framebuffer_access_authorized"] is False and
              (gop["info_size"],gop["max_mode"],gop["mode"])==(36,1,0),"unreviewed GOP")
    return frame_record(boot)


def lines(path,*spans):
    text = path.read_text().splitlines(keepends=True)
    return "".join(f'#line {lo} "{path.name}"\n'+"".join(text[lo-1:hi]) for lo,hi in spans)


def compile_host(work):
    (work/"Library").mkdir()
    (work/"Library/BaseMemoryLib.h").write_text("#define ZeroMem(p,n) memset(p,0,n)\n")
    (work/"Base.h").write_text("""#include <Uefi.h>
typedef uint16_t UINT16;
#define STATIC_ASSERT _Static_assert
#define OFFSET_OF offsetof
#define PixelBlueGreenRedReserved8BitPerColor 1
""")
    (work/"types.inc").write_text(
        lines(XNU/"pexpert/pexpert/arm64/boot.h",(18,64))+
        lines(PEX,(283,309),(325,333))+
        lines(XNU/"osfmk/console/video_console.h",(87,102)))
    (work/"pe_video.inc").write_text(lines(PE,(458,469)))
    (work/"dispatch.inc").write_text(lines(PE,(568,578)))
    # Only the ARM path of initialize_screen. Exclude the x86 conditional,
    # diagnostic printing, flag policy and the actual IO mapping operation.
    (work/"dimensions.inc").write_text(lines(VC,(2813,2821),(2825,2825),(2827,2848),
                                              (2854,2854),(2877,2881)))
    (work/"painter.inc").write_text(
        '#include "iso_font.c"\n'+
        lines(VC,(182,185),(1263,1287),(1292,1296),(1380,1414),(1545,1614),
              (1822,1822),(2784,2796)))
    exe = work/"host"
    cmd = ["clang-22","-std=c11","-g","-O1","-Wall","-Werror",
           "-fsanitize=address,undefined","-fno-sanitize-recover=all"]
    for path in (work,HOST,LIB,DRIVER,VC.parent):
        cmd.extend(("-I",str(path)))
    cmd.extend(map(str,(HERE/"host.c",LIB/"BoardAdmission.c",LIB/"Policy.c","-o",exe)))
    subprocess.run(cmd,check=True,env={**os.environ,"TMPDIR":str(work)})
    return exe


def exercise(exe,data):
    def run(raw):
        return subprocess.run([str(exe)],input=raw,stdout=subprocess.PIPE)
    result = run(data)
    result.check_returncode()
    values = tuple(map(int,result.stdout.split()))
    gate.need(values==(32563200,424,150,13568,12,6,9216,128),"unexpected video projection")
    # Mutate a single captured field in host memory. A sanitizer failure or
    # an abort is never counted as an intentional refusal.
    for index in (0,1,2,3,4,5,7,11):
        bad = bytearray(data)
        bad[index*8] ^= 1
        gate.need(run(bad).returncode==3,"admitted changed GOP or descriptor hash")
    gate.need(run(data[:-1]).returncode==3,"admitted truncated metadata")
    size,cols,rows,stride,c,r,n,changed = values
    return dict(scope="host memory only, historical OPD2511 metadata",physical_handoff="HOLD",
                generic_gop_accepts_swapped_dimensions=True,
                inherited_opd2513_code_executed=False,
                boot_demonstrated=False,physical_mapping_tested=False,scanout_observed=False,
                video_bytes=size,expected_4k_pages=size//4096,row_bytes=stride,
                default_mode="graphics",vc_text_1_mode="text",text_grid=[cols,rows],
                xnu_reserved_bytes_changed_per_glyph=changed,preview_grid=[c,r],
                preview_pixels=n,preview_reserved_bytes_changed=0,outside_preview_changes=0,
                rejected_metadata_controls=9)


def compare_vm(exe, folder, data, fileset):
    # The VM is a control for the VC ABI and font only. Its display geometry
    # and FB addresses must never be carried into the board projection.
    expected = ("b6713ba56ddc6977a934e2baa89942aa5d8ae86ec3cd7b5319b6e3535466bc46" if fileset else
                "057a8e12f367f32fac1e11b5dcdba4ba4ad235d8bcc67e84452f3b88e0bcfe6f")
    r = gate.read(folder/"result.json",expected)
    gate.need(r["scanout"] and r["fileset"] is fileset and r["timebase"]=="native19" and
              not r["boot_demonstrated"] and r["physical_handoff"]=="HOLD","unreviewed guest")
    def raw(name):
        blob = (folder/name).read_bytes()
        gate.need(gate.sha(blob)==r["files"][name],"guest capture drift "+name)
        return blob
    mem = json.loads(raw("_panic-translations.json"))["reads"]
    def sample(key,n):
        desc = mem["vc."+key]
        b = bytes.fromhex(desc["raw"])
        gate.need(len(b)==n and gate.sha(b)==desc["sha256"],"wrong VC sample "+key)
        return b
    entry = json.loads(raw("_initialize_screen.json"))
    paint = json.loads(raw("_vc_paint_char.json"))
    gate.need(int(entry["x1"],16)==2 and int(paint["x0"],16)==int(paint["x1"],16)==0,
              "expected guest text at the top left")
    boot,info = raw("boot_args.bin"),sample("_vinfo",96)
    font,chars = sample("font",4096),sample("characters",3700)
    gate.need(len(boot)==0x480 and b"vc-text=1" in boot[0x6c:0x46c],"VM boot args")
    blob = boot+info+font+chars[:72]+data
    def run(b):
        return subprocess.run([str(exe),"--vm"],input=b,stdout=subprocess.PIPE)
    result = run(blob)
    result.check_returncode()
    for index in (0x28+16,0x480+72,0x480+96+512):
        bad = bytearray(blob)
        bad[index] ^= 1
        gate.need(run(bad).returncode==4,"missed mutated pitch, VC rows or font")
    return dict(kernel_sha256=r["kernel_sha256"],font_sha256=gate.sha(font),
                captured_text_grid=[100,37],first_observed_cell=[0,0],preview_glyphs=72,
                rejected_vm_controls=3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work",type=Path,default=ROOT/"m1-work")
    parser.add_argument("--vm",nargs=2,type=Path,metavar=("STANDALONE","FOUR_ROOT"),
                        help="paired saved native19 controls, evaluated without starting a VM")
    opt = parser.parse_args()
    data = inputs()
    with tempfile.TemporaryDirectory(prefix="compat-",dir=opt.work.resolve()) as folder:
        exe = compile_host(Path(folder))
        report = exercise(exe,data)
        if opt.vm:
            report["guest_controls"] = [compare_vm(exe,p,data,bool(i)) for i,p in enumerate(opt.vm)]
    print(json.dumps(report,indent=2))


if __name__=="__main__":
    main()
