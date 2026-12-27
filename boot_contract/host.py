"""Build small ABI and page-selection probes in a caller-owned temporary directory."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess

from board_entry_memory.check import need, sealed

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
XNU = ROOT.parent/"m1-work/check4/xnu"
EDK2 = "aarch64-unknown-windows-msvc"
DARWIN = "arm64e-apple-ios27.0"
ICELAND = "38dd211647c174e45a36867a1075b7069f570db6"

RECOVERY = {
    "native19": ("test-mcuwef85", "a3bda775b7a74c96cedc77e0d6faebda44d4ae7bc80432e12eb83ff1be2eb881"),
    "scaled24": ("test-ukjspwvx", "f4c89b146c4023e76b7c9a7df8c11f8f5bf7b5318ee55945c1c20bf0684d3d3d"),
}

# New source inputs beyond those pinned by board/sources.json.
PINS = {
    "osfmk/arm/arm_init.c": "6ed63f2c48f6a307a4ec00c583016e5f3f94742a119318f57d891f28a8cb23fb",
    "osfmk/arm/commpage/commpage.c": "a45cefa97bbd12e2c73df3fef70e92c567c09b8cd58f7f0124bd1665bd3010e9",
    "bsd/kern/mach_loader.c": "c3adb90409c4538bb69fa1b5de2a26cc057e4a1efd1f319661dc9a0af8f3bf31",
    "osfmk/vm/vm_shared_region.c": "a3ce9eae5294472b70fd01e9096ccfb4dfee38e866bb2bc9c7a5c152c598aa8e",
    "osfmk/arm64/proc_reg.h": "6034310e47ffc5a127fde6ba4fc61c0669b2fffec146cfcb36beb920b2ff3525",
    "osfmk/mach/arm/vm_param.h": "18588c3f9f04e5251f63774ac485a9818edde97db929ff4eb29187436af0b428",
    "osfmk/arm/pmap/pmap.h": "98581098971a49881217fc6a2d4499348fe783075e62e0b2fce25b4542238c7b",
    "osfmk/vm/vm_protos.h": "d5c59a82a1e017ea7288f8aa9640af769fa581404081b466ab4e2f51e4cee2ef",
}

# Baseline line numbers and digests of the corresponding four *expressions*
# after applying only the upstream page selector changes to scratch sources.
# No vendor files, signature changes, pmap modifications or kernel images.
SELECTORS = {
    "arm_init": ("osfmk/arm/arm_init.c", 427, 456,
                 "f58baa35e3fe0d18fc0e7b89e836b9120ad76cfcb7aa6a5596f0b18dc02c9550"),
    "commpage": ("osfmk/arm/commpage/commpage.c", 160, 170,
                 "1b76a70bab1544407f79c7efe0f683e18992de8906fbe38042212f76bae4ccc4"),
    "mach_loader": ("bsd/kern/mach_loader.c", 800, 812,
                    "a1d706b2ec6f171611052a163230a029bd0a8ff20eebd0ca82ca8d9ffd391699"),
    "shared_region": ("osfmk/vm/vm_shared_region.c", 789, 805,
                      "3f76ca8c9a7595f0e41cf22f9d2d61b028751d2eead36b066cfe013980f6ce64"),
}
CFLAGS = ["clang-22", "-std=gnu11", "-Werror", "-O1"]
SAN = ["-fsanitize=undefined", "-fno-sanitize-recover=all"]


def compile_test(work, *args):
    subprocess.run([*CFLAGS, "-I", work, *args], cwd=work, check=True,
                   timeout=25, env=dict(os.environ, TMPDIR=str(work)))


def secure_dt_headers(work):
    pins = json.loads((ROOT/"board/sources.json").read_bytes())["derived"]
    for file in ("pexpert/pexpert/arm64/boot.h", "pexpert/gen/device_tree.c",
                 "pexpert/pexpert/device_tree.h"):
        raw = sealed(XNU/file, pins["xnu/"+file])
        (work/Path(file).name).write_bytes(re.sub(rb"^#include .*$", b"", raw, flags=re.M))


def secure_dt_host(work):
    secure_dt_headers(work)
    preamble = (ROOT/"adt/host-check.c").read_bytes().split(b"_Static_assert", 1)[0]
    need(sha256(preamble).hexdigest() == "9315f876658764eeff8de6adaa97faeb47da00e73d913999d7e2a98996c56938",
         "SecureDT test preamble")
    (work/"secure_dt_host.inc").write_bytes(preamble)


def efi_types(work, *, spec=None):
    if spec is None:
        from entry_board import checkpoint as spec
    for file, digest in {
        "Base.h": "e7ead5ac4f2c529e4ddcc2f092eeac51eabfd3ecb68592c8bf4edd571baf6cb9",
        "Uefi.h": "2948bb15ed223a690ad85c6c0bc8c39339cf4e85e46a25cb3d058fd033d13889",
    }.items():
        (work/file).write_bytes(sealed(spec.SOURCE/"host-tests"/file, digest))


def stage(work, *, spec=None):
    if spec is None:
        from entry_board import checkpoint as spec
    metadata = json.loads(sealed(spec.SOURCE/"input.json", spec.MANIFEST))
    for file in ("Application/BootArgs.h", "Application/PayloadOffsets.h",
                 "Application/Payload.h", "Application/Window.h", "Library/Policy.h",
                 "Library/BoardAdmission.h", "Library/BoardRanges.h", "Library/BoardDenyB14.h"):
        rel = "Opd2511B22Pkg/"+file
        (work/Path(rel).name).write_bytes(sealed(spec.SOURCE/rel, metadata["sources"][rel]))
    efi_types(work, spec=spec)
    secure_dt_headers(work)
    compile_test(work, "--target="+EDK2, "-ffreestanding", "-fsyntax-only", HERE/"abi.c")
    compile_test(work, "--target="+DARWIN, "-ffreestanding", "-DXNU_ABI", "-fsyntax-only", HERE/"abi.c")
    compile_test(work, *SAN, "-DHOST_PROBE", HERE/"abi.c", "-o", "writer")
    compile_test(work, *SAN, ROOT/"adt/host-check.c", "-o", "reader")
    return metadata


def page_probes(work):
    lines = {file: sealed(XNU/file, digest).splitlines(keepends=True) for file, digest in PINS.items()}

    def extract(file, first, last):
        return b"".join(lines[file][first-1:last])

    (work/"sizes.inc").write_bytes(
        extract("osfmk/arm64/proc_reg.h", 1861, 1867) +
        extract("osfmk/mach/arm/vm_param.h", 67, 73) +
        extract("osfmk/mach/arm/vm_param.h", 100, 100) +
        extract("osfmk/arm/pmap/pmap.h", 269, 269) +
        extract("osfmk/vm/vm_protos.h", 180, 188))
    for profile in ("m1", "iceland"):
        for name, (file, first, last, digest) in SELECTORS.items():
            block = extract(file, first, last)
            if profile == "iceland":
                condition = b"#if !defined(APPLE_ARM64_ARCH_FAMILY) && !__ARM_16K_PG__"
                block = block.replace(condition+b"\n", condition+b" && !ICELAND_VM16K\n")
                need(sha256(block).hexdigest() == digest, "upstream expression drift "+name)
            (work/(name+".inc")).write_bytes(block)
        compile_test(work, *SAN, "-D__arm64__=1", "-DXNU_TARGET_OS_OSX=1",
                     "-DICELAND_VM16K="+str(int(profile=="iceland")),
                     HERE/"pages.c", "-o", profile)
