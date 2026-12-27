"""Apply the larger UEFI stack and a late map comparison to a fresh stage."""
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
PAGES = 80
DATA_PAGES = 40
BS_STACK = 128 * 1024
MARGIN = 4096
VISUAL = "090f1c6d7412a889d2a17e1ca791f6c32b52a96d395b3a3d8630f5f3231bba6c"
COMMON = "13480957fd63eb7283bd368ab57f935018ac679e67ab988be54bddf7ad861068"
GUARD = ''' __asm__ __volatile__("mov %0, sp":"=r"(Sp)::"memory");
 if(!OpdBsRoom((UINTN)C,Sp))return;'''


def _edit(src, before, after):
    if src.count(before) != 1:
        raise ValueError("unexpected memory stage anchor " + before[:60])
    return src.replace(before, after)


def harden(work):
    """Run after entry_board's original transformations and before CPU edits."""
    package = work / "Opd2511B22Pkg"
    visual = package / "Library/Visual.h"
    common = package / "Application/Common.c"
    if ((work / "input.json").exists() or (work / "workspace").exists() or
            work.is_symlink() or work.stat().st_mode & 0o077):
        raise ValueError("fresh private stage required")

    def checked(path, expected):
        if (not path.is_file() or path.is_symlink() or path.stat().st_nlink != 1 or
                path.resolve() != work.resolve() / path.relative_to(work)):
            raise ValueError("unexpected memory stage path")
        raw = path.read_bytes()
        if sha256(raw).hexdigest() != expected:
            raise ValueError("memory stage input drift " + path.name)
        return raw.decode("ascii")

    v = _edit(checked(visual, VISUAL), "#define B25_PAGES 48U", f"#define B25_PAGES {PAGES}U")
    c = _edit(checked(common, COMMON), '#include "Bridge.inc"',
              '#include "Bridge.inc"\n' + (HERE / "FinalMap.inc").read_text("ascii"))
    c = _edit(c, """ C->FinalMask=1;
 /* No GOP, USB, console, allocations or other BS calls after final
    GetMemoryMap, except exactly one ExitBootServices. QEMU serial only. */""",
              """ C->FinalMask=1;
 /* First validate the complete snapshot on the owned service stack.
    Recheck it after all expensive work, just before the only EBS attempt. */
""" + GUARD)
    c = _edit(c, ' if(!Numbers("FINAL",Vals,Fw,2)||!Trace("EBS_ATTEMPT_ONCE"))return;',
              ' if(!Numbers("FINAL",Vals,Fw,2))return;\n' + GUARD +
              '\n if(!Revalidate(C))return;\n' + GUARD +
              '\n if(!Trace("EBS_ATTEMPT_ONCE"))return;')
    visual.write_text(v, encoding="ascii")
    common.write_text(c, encoding="ascii")
