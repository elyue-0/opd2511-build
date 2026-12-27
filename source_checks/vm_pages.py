"""Compare XNU page selection with the pinned recovery fileset and EL1 snapshots."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from offline.root_contract.prelink import COMPRESSED
from .bootlog import ARCHIVES, CHAIN
from .compare import adrp, branch, words
from .compile import APPLE, CI, CIRUN, HERE, M1, WS, digest, need, region, sealed

KERNEL_FILE = WS/"m1-work/root-prelink/apfs-w08yv6tg/kernel.macho"
RUNS = ("mcuwef85", "ukjspwvx", "6_b7wuta", "ljj0hj6t")
INPUTS = {
    "osfmk/arm/arm_init.c": (
        "14006b33b9b508d3579010ec2d3427c3d9255b8d59917cfa8b7826d3b71c60c0",
        "6ed63f2c48f6a307a4ec00c583016e5f3f94742a119318f57d891f28a8cb23fb"),
    "osfmk/arm64/proc_reg.h": (
        "fcbead4162ad09d0f51be9ce88e5f2d6d89e89e58934975ee1aa23e506485055",
        "6034310e47ffc5a127fde6ba4fc61c0669b2fffec146cfcb36beb920b2ff3525"),
    "osfmk/mach/arm/vm_param.h": (
        "26187787a868e33b75c2a5e5e289166ccf442589eac163f7d3e18954bfcf5d36",
        "18588c3f9f04e5251f63774ac485a9818edde97db929ff4eb29187436af0b428"),
    "osfmk/vm/vm_protos.h": (
        "606d20bdf7a0710a49300d5a1b59d25d42591dfa041c1516b53754bf9878b2c9",
        "d5c59a82a1e017ea7288f8aa9640af769fa581404081b466ab4e2f51e4cee2ef"),
    "bsd/kern/mach_loader.c": (
        "234fe095dd92cbea6135d56781619b44ccf17fe6ffd95c9c8fa06f7bb1fd4e30",
        "c3adb90409c4538bb69fa1b5de2a26cc057e4a1efd1f319661dc9a0af8f3bf31"),
    "bsd/kern/ubc_subr.c": (
        "b6523751b1e96da78148fb8dbf81012ce940bc3b3324309798f43f6b57a64059",
        "a6b85227d038cc0299b799e89fbb4009de480c4878dc92e0a0dc8b599d811d90"),
}
RESTORED = {
    "osfmk/vm/vm_protos.h": "941239cebd1a237c010daabc211e2b002012d5a22fb5a30ce274ee87ac96283b",
    "bsd/kern/ubc_subr.c": "df66644405681aaf511f31126368f36db1fd4a812142099705bbc4836dd0496b",
}
MEMORY = (768 << 20, 1 << 30, (1 << 30)+1, 4 << 30)
# Scalar selectors only. No executable image, CodeDirectory or policy object enters this program.
PROBE = r"""
#include <stdio.h>
#define KERNEL_PRIVATE 1
#define __arm64__ 1
/* MACROS */
int main(void) {
    struct { int is_64bit_addr; } result_value = {1}, *result = &result_value;
    struct { unsigned long long memSize; } memory, *args = &memory;
    struct { unsigned char pageSize; } input, *cd = &input;
    while (scanf("%llu", &args->memSize) == 1) {
        int PAGE_SHIFT_CONST, page_shift_user32;
        /* ARM_INIT */
        /* MACH_LOADER */
        printf("%u %u %u %u", ARM_PGSHIFT, PAGE_SHIFT_CONST, PAGE_SIZE, vm_map_pageshift);
        for (input.pageSize=12; input.pageSize<=15; ++input.pageSize) {
            int rejected = 0;
            /* UBC */ rejected = 1;
            printf(" %d", rejected);
        }
        putchar('\n');
    }
    return 0;
}
"""


def selectors(native, large, folder, restored=None):
    need(not (native and large), "no 16K M1 profile in these inputs")
    need(restored is None or native, "policy source comparison requires M1 settings")
    tree = restored or (M1 if native else APPLE)
    extra = RESTORED if restored else {}
    init, proc, vm, protos, loader, ubc = [
        sealed(tree/path, extra.get(path, pins[native])).decode() for path, pins in INPUTS.items()]
    macros = region(proc, "#ifdef __ARM_16K_PG__\n#define ARM_PGSHIFT", "#endif")
    macros += region(vm, "#if defined(KERNEL_PRIVATE) && __ARM_16K_PG__\n#define PAGE_SHIFT", "#define PAGE_MASK", trailer=False)
    for text, name in ((vm, "PAGE_MAX_SHIFT"), (protos, "FOURK_PAGE_SHIFT"),
                       (protos, "SIXTEENK_PAGE_SHIFT"), (ubc, "PAGE_SHIFT_4K")):
        line, = (row for row in text.splitlines() if row.startswith("#define "+name+" "))
        macros += line+"\n"
    begin = ("#if !defined(APPLE_ARM64_ARCH_FAMILY) && !__ARM_16K_PG__\n\t\tPAGE_SHIFT_CONST"
             if native else "if (args->memSize > 1ULL")
    init = region(init, begin, "#ifdef  APPLETYPHOON", trailer=False)
    # PID 1 uses the ARM64 default. The optional spawn-attribute override is outside this slice.
    select = region(loader, "int vm_map_pageshift = PAGE_SHIFT;", "#if PMAP_CREATE_FORCE_4K_PAGES",
                    trailer=False)
    predicate = region(ubc, "if ((cd->pageSize != PAGE_SHIFT_4K)", " {", trailer=False)
    source = PROBE.replace("/* MACROS */", macros).replace("/* ARM_INIT */", init).replace(
        "/* MACH_LOADER */", select).replace("/* UBC */", predicate)
    flags = ["-D__ARM_16K_PG__=1"] if large else []
    if native:
        cfg = json.loads(sealed(CI/"result.json", CIRUN))["config"]
        need(cfg["XNU_ARM64_16K_PAGES"] == "0" and cfg["XNU_NATIVE_CS_HASH_CACHE"] == "1",
             "historical M1 page configuration")
        flags.append("-DXNU_NATIVE_CS_HASH_CACHE="+cfg["XNU_NATIVE_CS_HASH_CACHE"])
    exe = folder/("select-%d-%d-%d" % (native, large, bool(restored)))
    subprocess.run(["/usr/bin/clang-22", "-std=c17", "-Wall", "-Wextra", "-Werror", *flags,
                    "-x", "c", "-", "-o", exe], input=source.encode(), check=True, timeout=15,
                   env=dict(PATH="/usr/bin:/bin", LC_ALL="C", TMPDIR=str(folder)))
    output = subprocess.check_output([exe], input="\n".join(map(str, MEMORY)), text=True, timeout=3)
    rows = []
    for memory, line in zip(MEMORY, output.splitlines(), strict=True):
        hw, kernel, page, mapped, *denials = map(int, line.split())
        default = 12 if native else 14
        expected = 14 if large or (not native and memory > 1 << 30) else 12
        need((hw, kernel, page, mapped) == (14 if large else 12, expected, 1 << expected, default),
             "unexpected page profile")
        need(denials == [0, 1, int(not native and kernel == 12), 1], "signature shift gate")
        rows.append(dict(mem_size=memory, granule_shift=hw, kernel_shift=kernel,
                         page_size=page, arm64_map_shift=mapped, rejects_shift_14=bool(denials[2])))
    return rows


def profiles():
    with tempfile.TemporaryDirectory() as tmp:
        results = {name: selectors(native, large, Path(tmp)) for name, native, large in (
            ("apple_4k_branch", False, False), ("apple_16k_branch", False, True),
            ("m1_4k", True, False))}
        if source := os.getenv("OPD_VM_RESTORED_XNU"):
            rows = selectors(True, False, Path(tmp), Path(source))
            need(rows == results["m1_4k"], "different selectors in restored source")
            results["restored_source_with_m1_flags"] = rows
        return results


def check_loader(read, s):
    """Decode only the reviewed register path on the immutable XNU fileset."""
    load = s["_load_machfile"]
    create = s["_vm_map_create_with_page_shift"]
    store = s["_vm_map_store_init"]
    user = s["_page_shift_user32"]
    shift = s["_PAGE_SHIFT_CONST"]

    def match(pc, *opcodes):
        need(read(pc, 4*len(opcodes)) == words(*opcodes), "unrecognized instruction path")

    # Result bit 7 comes from bit 3 of ip_flags. The 64-bit path selects W10=12.
    # The other path reads page_shift_user32. Neither value is a signature shift.
    match(load+0x24, 0xaa0403f5)
    match(load+0x44, 0xb940481a)
    match(load+0x6c, 0x53037f49, 0x79408aaa, 0x3319012a, 0x79008aaa)
    match(load+0xdc, adrp(load+0xdc, user, 8), 0x91000108 | (user & 4095) << 10,
          0x79408aa9, 0xb9400108, 0x7219013f, 0x5280018a, 0x1a8a0114, 0x53071d20,
          branch(load+0xfc, s["_vm_compute_max_offset"]), 0xaa0003e2, 0xf90043f6,
          0xaa1603e0, 0xd2800001, 0xaa1403e3, 0x52800004, branch(load+0x118, create))
    # X3 -> X24 -> X1, then store W1 as the halfword read by vm_map_page_shift.
    match(create+0x1c, 0xaa0303f8)
    match(create+0x4c, 0xaa1803e1, branch(create+0x50, store))
    match(store+0x10, 0xaa0003f3, 0x91006000, 0xa9018260, 0x79008a61)
    match(s["_vm_map_page_shift"]+8, 0x79408800, 0xd65f03c0)
    # The CodeDirectory pageSize load and the immutable size predicate.
    cd = s["_cs_validate_codedirectory"]
    match(cd+0x34, 0x39409c08, 0x7100311f, 0x54000140, adrp(cd+0x40, shift, 9),
          0x91000129 | (shift & 4095) << 10, 0xb9400129, 0x6b08013f, 0x540000a0,
          0x7100391f, 0x540006c1, 0x7100313f, 0x54000681, 0x39409408)
    return dict(arm64_default=4096, shift_14_recognized_on_4k=True,
                live_process_map_read=False, signature_acceptance_proven=False)


def replay(root, data, s, read_field, link, volume):
    receipt = json.loads(sealed(root/"result.json", ARCHIVES[root.name[5:]]))
    follow = receipt["root_follow"]
    need(receipt["kernel_sha256"] == COMPRESSED[0] and receipt["fileset"] and
         receipt["guest_ram_bytes"] == 4 << 30 and receipt["ram_fixture"]["sha256"] == volume and
         follow["root_mounted"] and follow["stop"] == "_panic" and not receipt["boot_demonstrated"],
         "wrong recovery run")

    def read(file):
        return sealed(root/file, receipt["files"][file])

    args = read("boot_args.bin")
    mem, = struct.unpack_from("<Q", args, 24)
    need(len(args) == 1152 and mem == 768 << 20, "XNU memory input")
    stages = {"_bsd_init": "_bsd_init", "init_fallback": "_load_init_program_at_path",
              "_panic": "_panic"}
    for stage, symbol in stages.items():
        regs = json.loads(read(stage+".json"))
        pc = s[symbol]
        snap = json.loads(read(stage+"-translations.json"))
        desc = {}

        def field(name, address, size):
            return read_field(snap, name, address, size, desc, 0x140000000)

        need(int(regs["pc"], 16) == pc and int(regs["cpsr"], 16) & 31 in (4, 5) and
             int(regs["TTBR1_EL1"], 16) == int(snap["root"], 16) and
             int(regs["TCR_EL1"], 16) == 0x80022a5192511 and
             field("pc", pc, 4) == struct.unpack_from("<I", data, pc-link)[0], "EL1 stop")
        if stage == "_bsd_init":
            for key, width, expected in (("_PAGE_SHIFT_CONST", 4, 12), ("_page_size", 8, 4096),
                                         ("_page_mask", 8, 4095)):
                need(field("abi."+key, s[key], width) == expected, "page ABI")
    returns = []
    for stage in ("tc_mac_00_ret", "tc_mac_01_ret"):
        if stage in follow["stages"]:
            regs = json.loads(read(stage+".json"))
            need(int(regs["pc"], 16) == s["_ubc_cs_blob_add"]+0x128 and
                 int(regs["cpsr"], 16) & 31 in (4, 5), "MACF return site")
            returns.append(int(regs["x0"], 16))
    need(returns in ([], [1, 1]) and read("_panic-msgbuf.bin").count(
        b"check_signature[pid: 1]: error = 1") == 2, "recorded denial")
    return dict(mem_size=mem, guest_ram=receipt["guest_ram_bytes"], bsd_page_size=4096,
                pid1_signature_errors=2, observed_mac_returns=returns, last_el=1)


def kernel(volume):
    # The existing offline parser uses sibling module imports.
    sys.path.insert(0, str(HERE.parent/"offline"))
    try:
        from stack_abi import KERNEL, LINK, Mach, named, replay_read
    finally:
        sys.path.pop(0)
    data = sealed(KERNEL_FILE, COMPRESSED[0])
    need(len(data) == COMPRESSED[1], "fileset extent")
    member = Mach(data, Mach(data, 0, 12).files[KERNEL][1], 2)
    start, size, off, extent = member.segments["__TEXT_EXEC"]
    need(start == LINK+off and extent == size, "kernel text")
    names = {"_PAGE_SHIFT_CONST", "_page_size", "_page_mask", "_page_shift_user32", "_bsd_init",
             "_vm_map_page_shift", "_vm_map_store_init", "_vm_map_create_with_page_shift",
             "_load_machfile", "_vm_compute_max_offset", "_cs_validate_codedirectory",
             "_ubc_cs_blob_add", "_load_init_program_at_path", "_panic"}
    s = named(member, names)

    def read(pc, length):
        need(pc % 4 == 0 and start <= pc <= start+size-length, "text bounds")
        return data[pc-LINK:pc-LINK+length]

    instructions = check_loader(read, s)
    runs = {n: replay(CHAIN/("test-"+n), data, s, replay_read, LINK, volume) for n in RUNS}
    return dict(sha256=COMPRESSED[0], static=instructions, runs=runs)


def review():
    from .vm_segments import recovery
    profiles_checked = profiles()
    images = recovery()
    return dict(selectors=profiles_checked, recovery=images, fileset=kernel(images["volume"]),
                physical_handoff="HOLD", boot_demonstrated=False)


if __name__ == "__main__":
    print(json.dumps(review(), indent=2, sort_keys=True))
