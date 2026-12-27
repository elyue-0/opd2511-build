"""Rebuild the narrow startup and ABI object slices from two private source trees."""
from hashlib import sha256
from pathlib import Path
import json
import re
import shlex
import struct
import subprocess

from board_entry_memory.check import need, sealed
from .macho import Image

DIRECT = {False: "1e96ca801f8a6444a7bd1989bd2ddcad81080e96c0223a5283d7150889cc8a3b",
          True: "4ecb0f2050cfe0a5d18b0fd46e9b383e82f1e719c62f0ff4e237967c285ad2e5"}
LOCK = {False: (46, "f51e7068743a2ef00f6e50751ccf845f1abdd6831ba5fe26363f2f878c46496b"),
        True: (39, "b0e756a51dc6fd0a27839f764b27de509dc75b7422f4aaff7a8a13bb55329c02")}
HERE = Path(__file__).resolve().parent
WS = HERE.parents[1]
B33 = WS/"b33-xnu-work"
APPLE = B33/"source-cache/xnu"
M1 = WS/"m1-work/check-devices/xnu"
CI = WS/"m1-work/kernel/52076903323"
RECIPE = B33/"b33-49gdmrso/UniXNU/scripts/build-xnu-4k-baseline.sh"
REV = "ac9718fb1af618d5ce8678d0dc6e8a58f252216f"
CIRUN = "57b4b0a0036d3f96467164ff1210e2f618df3f6d111e160ae191cef95b18d00c"
BUILD = "22330b49e5c9e5d36f22a5779bc5a19ec177b2796fba56d373863b43e409765e"
SOURCES = ("osfmk/arm64/start.s", "osfmk/arm64/asm.h", "osfmk/arm64/genassym.c",
           "osfmk/arm/arm_init.c", "osfmk/arm64/arm_vm_init.c", "osfmk/arm/pmap/pmap.h",
           "pexpert/pexpert/arm64/boot.h", "makedefs/MakeInc.def", "osfmk/kern/stack.c")
FIELDS = ("args", "page", "shift", "pool", "tte_shift", "entries", "l1", "l2", "l3",
          "link", "boot_tcr", "user_tcr", "stack", "intstack", "excepstack", "stack_shift")
ASSYM = ("PGBYTES", "PGSHIFT", "BA_VIRT_BASE", "BA_PHYS_BASE", "BA_MEM_SIZE",
         "BA_TOP_OF_KERNEL_DATA", "BA_BOOT_FLAGS")


def digest(raw):
    return sha256(raw).hexdigest()


def region(text, begin, end, *, trailer=True):
    need(text.count(begin) == 1, "ambiguous marker "+begin)
    start = text.index(begin)
    finish = text.index(end, start+len(begin))
    return text[start:finish+(len(end) if trailer else 0)]+"\n"


def layout(source, native):
    if native:
        recipe = sealed(RECIPE, BUILD).decode()
        cfg = json.loads(sealed(CI/"result.json", CIRUN))["config"]
        for key, value in dict(UNIXNU_XNU_TARGET="macosx", UNIXNU_XNU_ARCH="arm64e",
                               UNIXNU_XNU_COMMIT=REV, UNIXNU_IOS_VERSION="27.0",
                               XNU_ARM64_16K_PAGES="0", XNU_NATIVE_PAN="1").items():
            need(cfg[key] == value, "native CI profile "+key)
        need("MACHINE_CONFIGS=BCM2837 KERNEL_CONFIGS=DEVELOPMENT" in recipe and
             "LARGE_MEMORY_DEFINE=-UARM_LARGE_MEMORY" in recipe and
             "macosx) XNU_TARGET_DEFINE=-DXNU_TARGET_OS_OSX" in recipe, "native command")
        pair, = re.findall(r"^  ARM64_LINK_ADDR=(0x\w+) ARM64_PLKSEG_ADDR=(0x\w+)", recipe, re.M)
    else:
        selection = region(source, "ifneq ($(filter $(PLATFORM),MacOSX),)\nARM64_LARGE_MEMORY", "endif")
        need("ARM64_LARGE_MEMORY = 1" in selection, "MacOSX layout")
        pair = tuple(re.search(key+r"\s*=\s*(0x\w+)", selection)[1] for key in
                     ("ARM64_LINK_ADDR", "ARM64_PLKSEG_ADDR"))
    need("-Wl,-image_base,$(ARM64_LINK_ADDR)" in source and
         "-Wl,-segaddr,__PRELINK_TEXT,$(ARM64_PLKSEG_ADDR)" in source, "linker placement")
    need("-Wl,-rename_section,__DATA,__const,__DATA_CONST,__const" in source, "const mapping")
    return tuple(int(n, 16) for n in pair)


def extract(src, work, native):
    inputs = {name: (src/name).read_bytes() for name in SOURCES}
    hashes = {key: digest(value) for key, value in inputs.items()}
    need(digest(json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()) == DIRECT[native],
         "direct XNU source digest")
    start, asm, gen, init, vm, pmap, boot, make, stack = [data.decode() for data in inputs.values()]
    link, prelink = layout(make, native)
    need("kernel_stack_size = KERNEL_STACK_SIZE;" in stack and
         "stack_addr_mask = roundup_pow2(kernel_stack_size) - 1;" in stack and
         "kernel_stack_mask = ~stack_addr_mask;" in stack, "stack sizing")
    need(("= __builtin_ctz(KERNEL_STACK_SIZE);" in stack) == native and
         ("unixnu_kernel_stack_shift = (unsigned int)__builtin_ctzll(stack_addr_mask + 1ULL);" in stack)
         == native, "native stack shift")
    (work/"boot.inc").write_text(region(boot, "#define BOOT_LINE_LENGTH", "} boot_args;"))
    pool = region(pmap, "#if defined(ARM_LARGE_MEMORY)\n/*\n * 2 L1 tables",
                  "#endif /* defined(ARM_LARGE_MEMORY) */")
    pool += region(vm, "SECURITY_READ_ONLY_LATE(uint8_t) bootstrap_pagetables", ";")
    (work/"pool.inc").write_text(pool)
    begin = ("#if !defined(APPLE_ARM64_ARCH_FAMILY) && !__ARM_16K_PG__\n\t\tPAGE_SHIFT_CONST" if native
             else "if (args->memSize > 1ULL")
    (work/"selector.inc").write_text(region(init, begin, "#ifdef  APPLETYPHOON", trailer=False))
    names = ASSYM + (("BOOTSTRAP_TABLE_BYTES",) if native else ())
    declarations = []
    for name in names:
        line, = [s.strip() for s in gen.splitlines() if s.strip().startswith(f'DECLARE("{name}",')]
        need(line.endswith(");"), "genassym expression")
        declarations.append(line[:-1])
    (work/"declare.inc").write_text("\n".join(declarations)+"\n")
    for expr in ("size_t bytes_mapped = dynamic_memory_begin - gVirtBase;",
                 "size_t l1_entries = 1 + ((bytes_mapped + ARM_TT_L1_SIZE - 1) / ARM_TT_L1_SIZE);",
                 "size_t pages_used = 2 * (l1_entries + 1);", "if (pages_used > BOOTSTRAP_TABLE_SIZE)"):
        need(expr in vm, "revisit C table units")
    need(("set_tcr(TCR_EL1_USER);" in vm) == native, "TCR switch")
    cold = """#include "assym.s"
#include <pexpert/arm64/board_config.h>
#include <arm64/proc_reg.h>
#define EXT(x) _ ## x
#define LEXT(x) EXT(x):
.text
"""
    for source, macro in ((asm, "MOV64"), (asm, "ARM64_PROLOG"), (start, "MSR_VBAR_EL1_X0"),
                          (start, "MSR_TCR_EL1_X1")):
        cold += region(source, ".macro "+macro+"\n", ".endmacro")
    cold += region(start, "\t.globl EXT(_start)\n", "b\tEXT(start_first_cpu)")
    cold += region(start, ".macro create_l1_table_entry\n", "\n\tMSR_TCR_EL1_X1")
    (work/"cold.S").write_text(cold)
    return link, prelink, names


def compiler_options(src, work, native, link):
    target = "arm64e-apple-ios27.0" if native else "arm64e-apple-macos26.0"
    board = "BCM2837" if native else "VMAPPLE"
    common = ["clang-22", "--target="+target, "-ffreestanding", "-Werror", "-O2",
              "-DDEVELOPMENT=1", "-DKERNEL=1", "-DKERNEL_PRIVATE=1", "-DXNU_KERNEL_PRIVATE=1", "-DXNU_TARGET_OS_OSX=1",
              "-D__arm64__=1", "-DARM64_BOARD_CONFIG_"+board, f"-DVM_KERNEL_LINK_ADDRESS={link:#x}"]
    common += ["-UARM_LARGE_MEMORY", "-DXNU_NATIVE_PAN=1"] if native else ["-DARM_LARGE_MEMORY=1"]
    common += ["-I", str(work)]
    for inc in ("osfmk", "pexpert", "EXTERNAL_HEADERS", "bsd", "libkern", "iokit"):
        common += ["-I", str(src/inc)]
    return common


def build(src, work, native):
    link, prelink, names = extract(src, work, native)
    common = compiler_options(src, work, native, link)

    def cc(name, source, flags):
        args = [*common, "-MD", "-MF", name+".d", *flags, "-c", source, "-o", name+".o"]
        subprocess.run(args, cwd=work, check=True, timeout=20, env=dict(PATH="/usr/bin:/bin",
                       LC_ALL="C", TMPDIR=str(work), HOME=str(work)))
        return (work/(name+".o")).read_bytes()

    probe = Image(cc("probe", HERE/"probe.c", []))
    data = probe.read(("__DATA", "__abi"))
    need(len(data) == 8*(len(names)+len(FIELDS)), "ABI section")
    abi = dict(zip(FIELDS+names, struct.unpack("<"+"Q"*(len(data)//8), data)))
    abi["prelink"] = prelink
    (work/"assym.s").write_text("".join(f"#define {key} {abi[key]}\n" for key in names))
    cold = cc("cold", "cold.S", ["-DASSEMBLER", "-D__ASSEMBLER__"])
    need(closure(src, work) == LOCK[native], "XNU source dependency digest")
    return abi, probe, Image(cold)


def closure(src, work):
    """Pin XNU extraction inputs plus transitive C and assembler dependencies."""
    files = set(SOURCES)
    generated = {"cold.S", "assym.s", "boot.inc", "pool.inc", "selector.inc", "declare.inc"}
    extra = {}
    for dep in ("cold.d", "probe.d"):
        for path in shlex.split((work/dep).read_text().replace("\\\n", " "))[1:]:
            path = (work/path).resolve()
            if path.is_relative_to(src):
                files.add(str(path.relative_to(src)))
            elif path == Path("/usr/lib/llvm-22/lib/clang/22/include/stdbool.h"):
                extra["clang22/stdbool.h"] = digest(path.read_bytes())
            else:
                need(path == HERE/"probe.c" or path.parent == work and path.name in generated,
                     "untracked dependency "+str(path))
    inputs = {name: digest((src/name).read_bytes()) for name in files} | extra
    return len(inputs), digest(json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode())
