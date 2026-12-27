"""Compile and run only the native UBSan framebuffer harness. No EFI image."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
WS = HERE.parents[1]
B28 = WS/"b28-board-scanout-continuity-v1"
OUT = WS/"m1-work/ebs-ladder"


def harness(tmp, *, source=None, frame=None):
    if (source is None) != (frame is None):
        raise ValueError("supply a native test and its frame implementation together")
    if frame is None:
        source = HERE/"test_host.c"
        frame = (HERE/"FrameStep.inc").read_text()
    else:
        (tmp/"FrameStep.inc").write_text(frame,encoding="ascii")
    manifest = (B28/"SHA256SUMS").read_bytes()
    if sha256(manifest).hexdigest() != "1d7bd930b23af259ce2b49d7f0dab222866fd62930cc1c0c18e89b946fd6c7a8":
        raise ValueError("B28 manifest drift")
    for line in manifest.decode().splitlines():
        digest,name = line.split(maxsplit=1)
        if name.startswith(("./Opd2511B22Pkg/Library/","./host-tests/")) or name.endswith("/Application/Common.c"):
            if sha256((B28/name).read_bytes()).hexdigest()!=digest:
                raise ValueError("B28 drift "+name)
    pkg = B28/"Opd2511B22Pkg"
    src = (pkg/"Application/Common.c").read_text()
    structs = src[src.index("typedef struct {"):src.index("STATIC B22_MAP Initial;")]
    readback = src[src.index("STATIC UINT64 RgbHash("):src.index("STATIC BOOLEAN Blt(")]
    (tmp/"host_core.inc").write_text(structs+readback)
    # Use B27's original bounded rewrite with the same three pixel source
    # substitutions as the ladder. Keep the rest of its checks intact.
    visual=(pkg/"Library/Visual.h").read_text()
    if visual.count("B25Color(Y,X)")!=2 or visual.count("B27Color(Y,X)")!=1:
        raise ValueError("B27 rewrite drift")
    (tmp/"host_visual.h").write_text(visual.replace("B25Color(Y,X)","LadderSource(Ctx,X,Y)")
                                     .replace("B27Color(Y,X)","Color(Ctx,X,Y,2)"))
    asm=[s.strip() for s in frame.splitlines() if "__asm__" in s]
    if asm != ['__asm__ __volatile__("mov %0, sp":"=r"(Sp));']:
        raise ValueError("unexpected assembly in shared frame core")
    exe = tmp/"test-frame"
    env=dict(os.environ,TMPDIR=str(tmp))
    subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-fshort-wchar",
                    "-fsanitize=undefined","-fno-sanitize-recover=all","-fno-omit-frame-pointer",
                    "-I",tmp,"-I",B28/"host-tests","-I",pkg/"Library","-I",HERE.parent/"telemetry",
                    source,"-o",exe],check=True,env=env)
    subprocess.run([exe],check=True,env=env)


if __name__=="__main__":
    OUT.mkdir(exist_ok=True,parents=True)
    with tempfile.TemporaryDirectory(dir=OUT,prefix="host-") as d:
        harness(Path(d))
