"""Read-only map_with_linking_np ABI comparison for the two archived filesets."""
import json
import re
import struct
import sys

from .compare import adrp, branch, word, words
from .compile import APPLE, HERE, M1, REV, WS, digest, need, sealed
from .dyld_pages import LOADER, PINS, SUBTYPES, inspect
from .vm_pages import COMPRESSED, KERNEL_FILE, kernel
from .vm_segments import LARGE, SMALL, recovery

NUMBER = 550
COUNT = 558
STOCK = WS/"m1-work/stock/ipsw/26C5035r/kernelcache.decompressed"
LIB = "/usr/lib/system/libsystem_kernel.dylib"
FUNCTION_SHA = "c9ec9b6ad50d42b134a466aaa7a972f00fc0ef3c8a2bf3ffc6d8a98c2f13d9c1"
USER_SHA = {
    LOADER: ("e3e7bd2d6f7f2930bc09581b4b58f86c9556e26e5266eac5a11ceb4f9075fa06",
             "a1c8829308563d6a352644e58803e1be5e1dfdbc7b852a856f89258294728eff"),
    LIB: ("a7365ab44294debd1f8081fb10cc49daa5ab08072237412588fadc47b33b5fad",
          "5610b25b511486865c4361a74e14c6cd68724fdeb424be47f9d47bb70229d840"),
}


def wire_layout(text, name):
    types = {"int": "i", "vm_prot_t": "i", "uint16_t": "H", "uint32_t": "I", "uint64_t": "Q",
             "mach_vm_address_t": "Q", "mach_vm_size_t": "Q"}
    body = text.split("struct "+name+" {", 1)[1].split("};", 1)[0]
    fields = re.findall(r"^\s*(\w+)\s+(mwl[ri]_\w+)\b", body, re.M)
    layout = {}
    fmt = "<"
    for kind, field in fields:
        offset = struct.calcsize(fmt)
        need(kind in types and field not in layout and not offset % struct.calcsize(types[kind]),
             "unexpected wire field")
        layout[field] = offset
        fmt += types[kind]
    return struct.calcsize(fmt), layout


def declarations():
    for tree, master, vm in (
        (APPLE, "7e866891439ad5b3464777d2cacc3b82fc2e7f439fb5a8686c3e6f160d5aeab5",
         "822a007542978158ddc0ad13ed8d8a2bcaef35cbb61a03dbd8a01625b9776861"),
        (M1, "54f4aab17600446dedd2ac7df62e41fd887448d41ccdf7ee194c83efd59ec289",
         PINS["bsd/vm/vm_unix.c"]),
    ):
        rows = sealed(tree/"bsd/kern/syscalls.master", master).decode().splitlines()
        row, = (s for s in rows if s.startswith(str(NUMBER)+"\t"))
        need("int map_with_linking_np(void *regions, uint32_t region_count, void *link_info, "
             "uint32_t link_info_size)" in row, "four argument declaration")
        text = sealed(tree/"bsd/vm/vm_unix.c", vm)
        pos = text.index(b"\nmap_with_linking_np(")
        function = text[pos:text.index(b"\n}", pos)+2]
        need(digest(function) == FUNCTION_SHA and
             b"info_hdr->mwli_page_size != PAGE_SIZE" in function, "XNU implementation")
        header = sealed(tree/"osfmk/mach/dyld_pager.h", PINS["osfmk/mach/dyld_pager.h"])
        need(b"#define MWL_INFO_VERS 7" in header and b"#define MWL_MAX_REGION_COUNT 5" in header,
             "dyld pager header")
        private = sealed(tree/"osfmk/vm/vm_dyld_pager.h",
                         "aec86b396ccc54e3cbcbbff802de2f62d7aba7a1505e6ece0f20dacf6828dd27")
        need(b"MWL_MIN_LINK_INFO_SIZE sizeof(struct mwl_info_hdr)" in private and
             b"MWL_MAX_LINK_INFO_SIZE (64 * 1024 * 1024)" in private, "link info size bounds")
        region_size, region = wire_layout(header.decode(), "mwl_region")
        header_size, info = wire_layout(header.decode(), "mwl_info_hdr")
        need((region_size, header_size) == (32, 40) and
             list(region.values()) == [0, 4, 8, 16, 24] and list(info.values()) ==
             [0, 4, 6, 8, 12, 16, 20, 24, 32] and info["mwli_page_size"] == 4 and
             info["mwli_pointer_format"] == 6, "pager wire layout")
    return dict(xnu=REV, identical_function_sha256=FUNCTION_SHA, number=NUMBER, argument_count=4,
                region_bytes=region_size, header_bytes=header_size, header_offsets=info,
                version=7, max_regions=5)


def check(data, off, *expected):
    need(0 <= off <= len(data)-len(expected)*4 and
         data[off:off+len(expected)*4] == words(*expected), f"ABI instruction mismatch at file offset {off:#x}")


def reference(data, at, target, reg):
    check(data, at, adrp(at, target, reg), 0x91000000 | (target & 4095) << 10 | reg*33)


def table(slots, position, stride):
    """Count consecutive relocation positions of the expected class, ignoring other call data."""
    start = position-NUMBER*stride
    need(start-stride not in slots and start+COUNT*stride not in slots and
         all(start+i*stride in slots for i in range(COUNT)), "table index or boundary")
    return start


def kernel_abi(stock):
    sys.path.insert(0, str(HERE.parent/"offline"))
    try:
        from stack_abi import KC_SHA, KERNEL, Mach, chains, named
    finally:
        sys.path.pop(0)
    h = KC_SHA if stock else COMPRESSED[0]
    d = sealed(STOCK if stock else KERNEL_FILE, h)
    outer = Mach(d, 0, 12)
    m = Mach(d, outer.files[KERNEL][1], 2)
    base = outer.segments["__TEXT"][0]
    for segment in ("__TEXT", "__DATA", "__DATA_CONST", "__TEXT_EXEC"):
        va, _, fileoff, _ = m.segments[segment]
        need(va == base+fileoff and not base % SMALL, "kernel member geometry")
    text, size = m.sections["__TEXT_EXEC", "__text"]
    cstr, length = m.sections["__TEXT", "__cstring"]
    const, span = m.sections["__DATA_CONST", "__const"]
    data, extent = m.sections["__DATA", "__data"]
    name = d.index(b"map_with_linking_np\0", cstr, cstr+length)
    version = d.index(b"%s: [%d(%s)]: unrecognized mwli_version=", cstr, cstr+length)
    # The Apple member lacks local symbols. Anchor its exact-build function using the
    # two C strings, table position, scalar checks and a file pin, without running it.
    if stock:
        f = 0x51ca230
        reference(d, f+0x490, name, 11)
        reference(d, f+0x4a0, version, 0)
    else:
        symbols = named(m, {"_map_with_linking_np", "_sysent", "_nsysent", "_PAGE_SHIFT_CONST"})
        f = symbols["_map_with_linking_np"]-base
        reference(d, f+0x400, name, 10)
        reference(d, f+0x410, version, 0)

    functions, names = {}, {}
    for at, target, *_ in chains(outer, 8, {}):
        a, t = at-base, target-base
        if const <= a < const+span and text <= t < text+size:
            functions[a] = t
        if data <= a < data+extent and cstr <= t < cstr+length:
            names[a] = t
    row, = (a for a, t in functions.items() if t == f)
    label, = (a for a, t in names.items() if t == name)
    start = table(functions, row, 24)
    table(names, label, 8)
    need(struct.unpack_from("<ihH", d, row+16) == (1, 4, 16), "sysent metadata")
    # Scalar arguments at +8 and +24, pointers at +0 and +16. Region stride
    # 32, 1..5 regions, header strictly larger than 40 and below 64 MiB.
    if stock:
        check(d, f+0xa0, 0xb9400837, 0xb9401833, 0x34000297, 0x71001aff, 0x54000303)
        check(d, f+0x110, 0x7100a27f, 0x540000e8)
        check(d, f+0x130, 0x531a7e68, 0x34000328)
        check(d, f+0x1c4, 0xf9400341, 0xaa1603e0, 0xaa1703e2, 0x52800403)
        check(d, f+0x2ec, 0xf9400b41)
        check(d, f+0x3a4, 0xb9400328, 0x71001d1f, 0x54000401, 0xb9400b29)
        # Header halfword +4 compared with immediate 4 << 12. Then +12 and +6.
        check(d, f+0x444, 0x79400b29, 0x7140113f, 0x54000301, 0xb9400f29, 0x79400f2b, 0x71000d7f)
        check(d, f+0x4ac, 0x52800098, 0x17ffffa6)
        check(d, f+0x260, 0x528002c8, 0x52800189, 0x71001b1f, 0x1a880128, 0x7100031f, 0x1a8803e0)
    else:
        need(start == symbols["_sysent"]-base and word(d, symbols["_nsysent"]-base) == COUNT,
             "project dispatch symbols")
        check(d, f+0xd0, 0xb9400835, 0xb9401834, 0x340001b5, 0x71001abf, 0x540002a3)
        check(d, f+0x134, 0x7100a29f, 0x54000168)
        check(d, f+0x164, 0x531a7e88, 0x34000708)
        check(d, f+0x274, 0xf9400321, 0xaa1303e0, 0xaa1503e2, 0x52800403)
        check(d, f+0x32c, 0xf9400b21)
        check(d, f+0x3ac, 0xb94002e8, 0x71001d1f, 0x540001e1, 0xb9400ae8)
        check(d, f+0x420, 0x79400ae9)
        reference(d, f+0x424, symbols["_PAGE_SHIFT_CONST"]-base, 10)
        check(d, f+0x42c, 0xb940014a, 0x5280002b, 0x1aca216a, 0x6b09015f, 0x54000281,
              0xb9400ee9, 0x79400eea, 0x71000d5f)
        check(d, f+0x48c, 0xd2800017, 0x52800001, 0x52800098, 0x17ffff43)
        check(d, f+0x1f8, 0x71001b1f, 0x528002c8, 0x52800189, 0x1a880128, 0x7100031f, 0x1a8803e0)
    return dict(kernel_sha256=h, kernel_uuid=str(m.uuid), dispatch_index=NUMBER,
                entries=COUNT, named_kernel_symbols=not stock, argument_offsets=[0, 8, 16, 24],
                row_fields=[1, 4, 16], page_comparison="constant 16384" if stock else "1 << _PAGE_SHIFT_CONST")


def symbols(d, limit):
    """Use only named definitions inside __TEXT,__text of these signed on-disk slices."""
    pos, text, ranges = 32, [], []
    count, length = struct.unpack_from("<II", d, 16)
    for _ in range(count):
        tag, size = struct.unpack_from("<II", d, pos)
        need(8 <= size <= 32+length-pos, "invalid user command span")
        if tag == 2:
            ranges.append(struct.unpack_from("<4I", d, pos+8))
        if tag == 0x19 and bytes(d[pos+8:pos+24]).rstrip(b"\0") == b"__TEXT":
            va, _, offset, backed = struct.unpack_from("<4Q", d, pos+24)
            section, segment, start, span, base = struct.unpack_from("<16s16sQQI", d, pos+72)
            need(section.rstrip(b"\0") == b"__text" and segment.rstrip(b"\0") == b"__TEXT"
                 and va % SMALL == offset == 0 and start == va+base and base+span <= backed <= limit,
                 "user text extent")
            text.append((va, start, span))
        pos += size
    (va, start, span), = text
    (off, entries, strings, extent), = ranges
    need(pos == 32+length <= off <= off+entries*16 <= strings <= strings+extent <= limit,
         "symbol and string extents")
    table_data = bytes(d[strings:strings+extent])
    for index, t, sid, _, address in struct.iter_unpack("<IBBHQ", d[off:off+entries*16]):
        if t & 0xee == 0xe and sid == 1 and start <= address < start+span:
            yield table_data[index:table_data.index(0, index)], address-va


def user_abi(path, subtype, d, limit):
    h = USER_SHA[path][SUBTYPES.index(subtype)]
    need(d.readonly and digest(d) == h, "unpinned original user slice")
    items = list(symbols(d, limit))

    def named(name):
        found, = (va for key, va in items if key == name)
        return found

    stub = named(b"___map_with_linking_np")
    selector = word(d, stub)
    need(selector & ~(0xffff << 5) == 0xd2800010 and selector >> 5 & 0xffff == NUMBER,
         "map_with_linking_np selector")
    report = dict(sha256=h, number=NUMBER)
    if path == LIB:
        return report

    need(b"PROJECT:dyld-27200.1\n\0" in bytes(d), "unexpected dyld")
    loader = b"__ZNK5dyld46Loader18setUpPageInLinkingER11DiagnosticsRNS_12RuntimeStateEmyRKN5dyld35ArrayIPKvEE"
    setup = named(loader)
    block = named(b"__"+loader+b"_block_invoke")
    starts = named(b"__ZNK6mach_o13ChainedFixups16startsForSegmentEj")
    regions = named(b"__ZN5dyld4L25setUpPageInLinkingRegionsERNS_12RuntimeStateEPKNS_6LoaderEmttb"
                    b"RKN5dyld35ArrayINS_18PageInLinkingRangeEEERKNS6_IPKvEE")
    local = named(b"__ZN5dyld4L24dyld_map_with_linking_npEPK10mwl_regionjPK12mwl_info_hdrj")

    def edge(at, target):
        check(d, at, branch(at, target))

    # The callback receives two captured byrefs. startsForSegment supplies format (+6)
    # and page width (+4). Their first recorded halfwords are kept separately.
    reference(d, setup+0x1c4, block, 16)
    check(d, setup+0xd4, 0x910603ea, 0xa9182bff)
    check(d, setup+0xec, 0x910583ec, 0xa91633ff)
    check(d, setup+0x1e4, 0xa903b3ea)
    edge(block+0x3c, starts)
    check(d, block+0x44, 0xaa0003f4, 0xf9401268, 0xf9400508, 0x7940310a, 0x79400c09,
          0x3400014a, 0x6b09015f, 0x54000120)
    check(d, block+0x80, 0x79003109, 0xf9401668, 0xf9400508, 0x7940310a, 0x79400a89,
          0x3400014a, 0x6b09015f, 0x54000120)
    check(d, block+0xbc, 0x79003109)
    # Page count times recorded width. If the optional path is enabled, the
    # segment predicate tests flag 0x10, count >= 2 and fewer than 5 prior regions.
    check(d, block+0xec, 0x7940312a, 0x79402a89, 0x9baa7d2a, 0xf90013ea)
    check(d, block+0x108, 0x3942126a, 0x7100055f, 0x54000201, 0xb9402aaa, 0x3720006a,
          0x7100093f, 0x54000183, 0xf9401a69, 0xf9400529, 0xf9401d2b, 0xf100117f, 0x540000e8)

    for load, site in ((0x228, 0x25c), (0x264, 0x290), (0x2a0, 0x2c8)):
        if site == 0x290:
            check(d, setup+load, 0xf940c7e8, 0x79403103, 0xf940b7e8, 0x79403104)
        else:
            check(d, setup+load, 0xf940c7e9, 0x79403123, 0xf940b7e9, 0x79403124)
        edge(setup+site, regions)
    # X4 and X3 feed +4 and +6 respectively. Version 7, first chains offset 40.
    check(d, regions+0x30, 0xaa0403fc, 0xaa0303fb)
    check(d, regions+0xe8, 0x528000e8, 0xb90002c8, 0x79000adc, 0x79000edb, 0x290156d3,
          0x52800508, 0x290252c8, 0xf9000eda)
    check(d, regions+0x194, 0xd37beb68)  # region bytes = count << 5
    check(d, regions+0x1dc, 0xad400700, 0xad000520)
    check(d, regions+0x2fc, 0xaa1903e0, 0xaa1a03e1, 0xaa1603e2, 0xf85903b4, 0xaa1403e3)
    edge(regions+0x310, stub)
    # Zero result branches past local processing. A nonzero result can reach it.
    check(d, regions+0x314, 0x34000280, 0xf85a03b3, 0xf9400668, 0x39460909, 0x37000089,
          0x39460508, 0x7100051f, 0x54000141)
    check(d, regions+0x358, 0xaa1603e0, 0xaa1403e1)
    edge(regions+0x360, local)
    return report | dict(version=7, region_bytes=32, chains_offset=40,
                         page_size_source="startsForSegment.page_size",
                         local_processing_edge=True, call_observed=False)


def compare_width(header_width, kernel_width):
    need(header_width in (SMALL, LARGE) and kernel_width in (SMALL, LARGE), "unsupported page case")
    return "equal" if header_width == kernel_width else "EINVAL if comparison reached"


def run():
    source = declarations()
    apple, project = kernel_abi(True), kernel_abi(False)
    users = {p: {} for p in USER_SHA}
    observations = {s: [] for s in SUBTYPES}

    def collect(path, subtype, data, limit):
        if path in users:
            users[path][hex(subtype)] = user_abi(path, subtype, data, limit)
        counts, _, _ = inspect(data, limit)
        if counts["reference_regions"]:
            observations[subtype].append(counts)

    files = recovery(collect)
    history = kernel(files["volume"])["runs"]
    need(all(r["bsd_page_size"] == SMALL for r in history.values()), "EL1 page size")
    need(all(len(rows) == 2 for rows in users.values()), "recovery slices")
    for rows in observations.values():
        need(len(rows) == 9 and sum(r["reference_regions"] for r in rows) == 12 and
             sum(r["reference_pages"] for r in rows) == 33 and
             all(r["format_12"] == r["regions"] for r in rows), "conditional region counts")
    return dict(declarations=source, apple=apple, project=project, recovery=users,
                volume_sha256=files["volume"], bsd_page_size={s: r["bsd_page_size"] for s, r in history.items()},
                conditional_per_subtype=dict(files=9, regions=12, pages=33, disk_width=LARGE),
                page_field_only={str(p): {str(k): compare_width(p, k) for k in (SMALL, LARGE)}
                                 for p in (SMALL, LARGE)},
                guest_call_observed=False, actual_mode_known=False, guest_mapping_proven=False,
                pid1_cause_proven=False)


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
