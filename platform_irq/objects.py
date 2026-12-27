"""Compile entire PE and ArmCpu units with pinned B31 and compare their B33 dependencies."""
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import shlex
import struct
import subprocess
from tempfile import TemporaryDirectory

from board_timing.check import audit, mem, need
from peripheral_contracts.inputs import B31, B33, CLANG_SHA, KERNEL, KERNEL_SHA
from platform_irq.check import driver, opt

MACROS = """
__ARM_ARCH_8_2__=1 __ARM_ARCH_8_3__=1 __ARM_ARCH_8_4__=1 __ARM_ARCH_8_5__=1
KERNEL KERNEL_PRIVATE DRIVER_PRIVATE APPLE XNU_TARGET_OS_OSX=1 DEVELOPMENT=1 PRIVATE XNU_KERNEL_PRIVATE
ARM64 __APPLE_API_PRIVATE ARM64_BOARD_CONFIG_BCM2837=1 IOKIT_KERNEL_PRIVATE DRIVERKIT_PRIVATE=1
IOMATCHDEBUG=1 IOALLOCDEBUG=1 PRIVATE_WIFI_ONLY=1 XNU_KERN_EVENT_DATA_IS_VLA=1
"""
FLAGS = """
-target arm64e-apple-ios27.0 -mcpu=apple-a14 -ffreestanding -mkernel -mgeneral-regs-only -Oz
-Wall -Wextra -Werror -Wno-unused-parameter -Wno-deprecated-enum-enum-conversion
-Wno-error=unused-but-set-variable
"""
CPP = """
-std=gnu++20 -fno-exceptions -fno-rtti -fc++-static-destructors=none
-fptrauth-function-pointer-type-discrimination -Wno-c99-designator -Wno-reorder-init-list
-Wno-missing-designated-field-initializers
"""
UNITS = {
    "ArmCpu.cpp": "18e961f7a66c017d7ace5c39abc35df46e0a79e4a7fd65635563c837acb3e2fe",
    opt.PE: "172398aa7b8ea891c775bcd46f7cffad38ed45d5d6e6631c8fe800ef42b8e3eb",
}
PUBLICATION = (opt.MIB, opt.CPU, opt.PLATFORM)


def digest(path):
    with path.open("rb") as handle:
        return file_digest(handle, "sha256").hexdigest()


def includes():
    root = B33 / ".cache/fakeroot"
    kit = root / "System/Library/Frameworks/Kernel.framework/Versions/A"
    native = "osfmk libkern bsd iokit iokit/Kernel pexpert security EXTERNAL_HEADERS libsa"
    exports = "iokit osfmk bsd libkern pexpert libsa security san"
    dirs = [opt.XNU / d for d in native.split()]
    dirs += [B33 / "build/xnu/obj/EXPORT_HDRS" / d for d in exports.split()]
    dirs += [kit / "PrivateHeaders", kit / "Headers", root / "usr/include", root / "usr/local/include"]
    need(all(d.is_dir() for d in dirs), "incomplete B33 cache")
    return ["-I" + str(d) for d in dirs]


def stage(work, patched):
    driver(work, patched=patched)
    for name, pin in opt.PINS.items():
        dst = work / name
        dst.parent.mkdir(exist_ok=True, parents=True)
        dst.write_bytes(mem.sealed(opt.XNU / name, pin))
    if patched:
        subprocess.run(["git", "apply", "--whitespace=error", opt.PATCH], cwd=work, check=True, timeout=10)


def names(path, *, undefined=False):
    cmd = ["llvm-nm-22", "-j", "-u" if undefined else "-g", *([] if undefined else ["--defined-only"]), path]
    return set(subprocess.check_output(cmd, text=True, timeout=20).splitlines())


def dependencies(work, filename):
    lines = (work / "unit.d").read_text().replace("\\\n", " ")
    paths = shlex.split(lines.split(": ", 1)[1])
    need(paths[0] == filename, "unexpected translation unit")
    files = {}
    for item in paths[1:]:
        path = (work / item).resolve(strict=True)
        for label, base in (("stage", work), ("M1", opt.XNU), ("B31", B31.parent), ("B33", B33)):
            if path.is_relative_to(base):
                files[label + "/" + str(path.relative_to(base))] = digest(path)
                break
        else:
            raise ValueError(f"outside expected include roots: {path}")
    need(files, "empty header manifest")
    return dict(headers=len(files), headers_sha256=sha256(json.dumps(files, sort_keys=True).encode()).hexdigest())


def translation(work, filename):
    cpp = filename.endswith(".cpp")
    tool = B31 / ("clang++" if cpp else "clang")
    args = [tool, *FLAGS.split(), *(CPP.split() if cpp else ["-std=gnu11"]),
            *["-D" + s for s in MACROS.split()], *includes()]
    if filename == opt.PE:
        args.append("-DPEXPERT_KERNEL_PRIVATE=1")
    if filename == opt.MIB:
        args += ["-DBSD_KERNEL_PRIVATE=1", "-Wno-error=void-pointer-to-int-cast"]
    dst = work / (Path(filename).stem + ".o")
    if filename in UNITS:
        args += ["-MD", "-MF", "unit.d", "-c", filename, "-o", dst.name]
    else:
        args += ["-fsyntax-only", filename]
    run = subprocess.run(args, cwd=work, env=dict(PATH="/usr/bin:/bin", LC_ALL="C", TMPDIR=str(work),
                                                HOME=str(work)), capture_output=True, timeout=45, text=True)
    warnings = [s.split("warning: ", 1)[1] for s in run.stderr.splitlines() if "warning: " in s]
    if filename not in UNITS:
        errors = [s for s in run.stderr.splitlines() if "error:" in s]
        need(run.returncode == 1 and len(errors) == 1 and
             errors[0].endswith("bsd/sys/ucred.h:173:20: error: '__ptrauth' qualifier must take between 1 and 3 arguments")
             and "authenticates-null-values" in run.stderr,
             f"publication compiler boundary changed for {filename}: {run.stderr}")
        return dict(status="HOLD", diagnostic=errors[0].split("/xnu/")[-1], warnings=warnings)
    need(run.returncode == 0 and not run.stdout and
         all(re.search(r"variable '(err|pic_base|timer_base|soc_phys|gController)' set but not used", s) for s in warnings),
         f"cross-compile {filename}: {run.stderr}")
    need(struct.unpack_from("<4I", dst.read_bytes()) == (0xfeedfacf, 0x100000c, 0x80000002, 1),
         "arm64e object subtype")
    return dict(source_sha256=digest(work / filename), object_sha256=digest(dst),
                warnings=warnings, **dependencies(work, filename)), names(dst), names(dst, undefined=True)


def run():
    audit.sources(audit.WORKSPACE, opt.host.DERIVED)
    cc = {(B31 / tool).resolve(strict=True) for tool in ("clang", "clang++")}
    need(len(cc) == 1 and digest(cc.pop()) == CLANG_SHA and digest(KERNEL) == KERNEL_SHA, "tool or M1 drift")
    kernel = names(KERNEL)
    with TemporaryDirectory(prefix="opd-tu-") as tmp:
        work = Path(tmp)
        base, changed = {}, {}
        for patched, store in ((False, base), (True, changed)):
            stage(work, patched)
            for name in (*UNITS, *PUBLICATION):
                store[name] = translation(work, name)
        rows = {}
        for name in UNITS:
            old, old_defs, old_undef = base[name]
            new, new_defs, new_undef = changed[name]
            extra, dropped = new_undef - old_undef, old_undef - new_undef
            expected = (set(), set()) if name == "ArmCpu.cpp" else ({"_memcmp", "_memcpy", "_panic"}, {"_strncmp"})
            need(old["headers_sha256"] == new["headers_sha256"] == UNITS[name] and old_defs == new_defs
                 and (extra, dropped) == expected and extra <= kernel and old["object_sha256"] != new["object_sha256"],
                 f"header, object or symbol change in {name}")
            rows[name] = dict(original=old, patched=new, global_definitions=len(new_defs),
                              original_imports=len(old_undef), patched_imports=len(new_undef),
                              added=sorted(extra), removed=sorted(dropped))
        holds = {name: changed[name] for name in PUBLICATION}
        need(all(base[name] == holds[name] for name in PUBLICATION), "new publication diagnostics")
    return dict(clang_sha256=CLANG_SHA, kernel_symbol_source=KERNEL_SHA, arm64e_units=rows,
                publication=holds, linked=False, physical_handoff="HOLD",
                scope="Local B31/B33 diagnostic flags. Symbol names alone do not establish ABI compatibility.")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
