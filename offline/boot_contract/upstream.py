"""Extract unedited public functions into a temporary, host-only translation unit."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WS = ROOT.parent
UNIXNU = WS / "b33-xnu-work/b33-49gdmrso/UniXNU"
DERIVED = WS / "m1-work/check4"
LAB = WS / "m1-work/contract-lab"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(path, digest):
    data = path.read_bytes()
    check(sha(data) == digest, f"source drift: {path}")
    return data.decode()


def modules():
    locks = json.loads((ROOT / "board/sources.json").read_bytes())
    for name, digest in locks["unixnu"].items():
        pin(UNIXNU / "scripts/unixnu" / name, digest)
    pin(DERIVED / "ArmCpu/ArmCpu.cpp", locks["derived"]["ArmCpu/ArmCpu.cpp"])
    pin(WS / "m1-work/cpu-lab/ArmDTPlatform/ArmDTPlatform.cpp",
        "9a87dab14cc7a028bc5f692ceb1368b2ebe584de902f383f16b201f76cec66ac")
    sys.path[:0] = [str(ROOT / "board"), str(UNIXNU / "scripts")]
    import audit
    from unixnu import devicetree
    check(Path(audit.__file__).resolve() == ROOT / "board/audit.py" and
          Path(devicetree.__file__).resolve() == UNIXNU / "scripts/unixnu/devicetree.py", "imports")
    return audit, devicetree


def section(src, first, after):
    start = src.index(first)
    return src[start:src.index(after, start)] + "\n"


def compile_host(temp):
    # DarwinBoot 59fcf5d493a579d1a8a81b758a06686ff23f3910.
    driver = WS / "public-loader-v1/sources/darwin/DarwinBootPkg/Driver"
    loader = pin(driver / "DarwinBoot.c", "0b207e6b2ea04746389a5ad44544b9e2fb5bf13cc1633da370db6c44936e844b")
    darwin = pin(driver / "BootArgs.h", "1d6b172a306bf5d3fc409d22bd7e674d166e5fde92652c4135de5c79f3eddd16")

    def xnu(name, digest):
        # Apple xnu-12377.121.6 ac9718fb1af618d5ce8678d0dc6e8a58f252216f and M1.
        pin(DERIVED / "xnu" / name, digest)
        return pin(UNIXNU / "refer/xnu" / name, digest)

    boot = xnu("pexpert/pexpert/arm64/boot.h", "479a74f100116358a0e425d8deefc62c5bcbee72e49e69721c9e2d9c53465cd3")
    types = xnu("iokit/IOKit/IOTypes.h", "f9cdd0f877589fe98b1dba6d3566c7ed6a2122ff1fac199ad6a4737c3a19f2d5")
    iodt = xnu("iokit/Kernel/IODeviceTreeSupport.cpp",
               "ad59e33481df5b0959a1ea9b2a8f495d0fba4b708b71f21a84bf851ccbedb3b1")
    (temp / "darwin.inc").write_text(
        section(boot, "#define BOOT_LINE_LENGTH", "#define SOC_DEVICE_TYPE_BUFFER_SIZE") +
        section(darwin, "typedef struct", "#endif") +
        section(loader, "#define WINDOW_SIZE", "STATIC EFI_HANDLE") +
        section(loader, "STATIC UINT32 U32", "STATIC\nEFI_STATUS\nReadBootVideo") +
        section(loader, "STATIC\nEFI_STATUS\nParseKernelHeader", "STATIC\nBOOLEAN\nAdtNode") +
        section(loader, "STATIC\nVOID\nPlaceImage", "// The table for free memory"))
    (temp / "iodt.inc").write_text(
        section(types, "#define IOPhysical32", "#define IOPhysSize") +
        section(iodt, "static bool\nGetUInt32(", "static IORegistryEntry *\nIODTFindInterruptParent") +
        section(iodt, "#if  defined(__arm64__)\nstatic SInt64\nDefaultCompare",
                "OSArray *\nIODTResolveAddressing"))
    exe = temp / "contract"
    subprocess.run(["g++", "-std=c++17", "-O1", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=undefined", "-fno-sanitize-recover=all", "-I", temp,
                    HERE / "host.cpp", "-o", exe], env=dict(os.environ, TMPDIR=str(temp)), check=True)
    return exe
