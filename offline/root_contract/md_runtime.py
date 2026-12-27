"""Observe the standard XNU md root route in one stopped ArmVirt guest.

Arm the extra sites after IOFindBSDRoot is reached. The surrounding observer
owns the three existing entry stops, the image and the independent PC checks.
Use the same observe() for live Walk and recorded Saved memory. No disk bytes,
opaque pointers or device registers are followed. A zero return describes just
the observed function, never a verified root filesystem or userspace boot.
"""
import struct

# bsd/dev/memdev.c:125,160-176. The devfs handles are opaque.
SLOT = struct.Struct("<QIiiII4x8s8s")
COUNT = 16
MASK = (1 << 32) - 1
CALLS = {
    "_IOFindBSDRoot": ("_IOFindBSDRoot", "md_find_ret"),
    "_mdevadd": ("_mdevadd", "md_add_ret"),
    "md_lookup": ("_mdevlookup", "md_lookup_ret"),
    "_vfs_mountroot": ("_vfs_mountroot", "md_mount_ret"),
    "md_bdevvp": ("_bdevvp", "md_bdevvp_ret"),
}
EXTRA = ("md_lookup", "md_bdevvp")
GLOBALS = ("_mdev", "_mdevBMajor", "_mdevCMajor", "_rootdevice", "_rootdev", "_rootvp")


def require(ok, message):
    if not ok:
        raise ValueError("md: " + message)


def signed(value):
    return ((value & MASK) ^ (1 << 31)) - (1 << 31)


def device(value):
    # bsd/sys/types.h:161-163. NODEV is -1, not major 255 minor 0xffffff.
    value &= MASK
    return dict(raw=hex(value), major=None if value == MASK else value >> 24,
                minor=None if value == MASK else value & 0xffffff)


def slots(raw):
    require(len(raw) == COUNT * SLOT.size, "mdev table length")
    result = []
    for i, (base, pages, flags, sector, block, char, bnode, cnode) in enumerate(SLOT.iter_unpack(raw)):
        # Always expose the requested md0, even before the first registration.
        if i == 0 or any((base, pages, flags, sector, block, char, any(bnode), any(cnode))):
            result.append(dict(index=i, base_page=hex(base), pages=pages, flags=flags,
                               initialized=bool(flags & 1), read_only=bool(flags & 2),
                               physical=bool(flags & 4), sector_bytes=sector,
                               block=device(block), char=device(char),
                               block_node=any(bnode), char_node=any(cnode)))
    return result


class MdTrace:
    def __init__(self, data, meta, rd_pa, rd_bytes, kernel_pa, kernel_va):
        self.sites = {}
        self.pending = {}
        self.seen = set()
        self.add = self.lookup = self.find = None
        self.enabled = rd_bytes not in (0, None)
        if not self.enabled:
            require(rd_pa in (0, None), "missing disk size")
            return
        import advance
        require(all(type(v) is int and v > 0 and not v % 4096
                    for v in (rd_pa, rd_bytes, kernel_pa, kernel_va)), "unaligned RAMDisk geometry")
        require(rd_bytes < 1 << 32 and kernel_pa <= rd_pa and rd_pa + rd_bytes < 1 << 64 and
                kernel_va + rd_pa - kernel_pa + rd_bytes < 1 << 64, "invalid RAMDisk geometry")
        self.base = int(meta["image_base"], 16)
        require(self.base == kernel_va, "kernel base disagreement")
        self.data = data
        # For this XNU mapping the reserved post-kernel region is linear.
        # Compare against XNU's actual ml_static_ptovirt result, never access
        # the computed disk address (arm_vm_init.c:1996).
        self.expected_page = (kernel_va + rd_pa - kernel_pa) >> 12
        self.pages = rd_bytes >> 12
        names = (*GLOBALS, *(fn for fn, _ in CALLS.values()))
        syms = advance._load_symbols(data, header=meta["kernel_header_offset"], extra=names)
        require(all(n in syms and self.base <= syms[n] < self.base + len(data) for n in names)
                and len({syms[n] for n in names}) == len(names), "missing or ambiguous kernel symbols")
        self.symbols = syms
        self.sites = {name: syms[CALLS[name][0]] for name in EXTRA}

    def _snapshot(self, mem):
        def read(sym, length):
            return mem.read(self.symbols[sym], length, "md." + sym)

        table = slots(read("_mdev", SLOT.size * COUNT))
        bmajor, = struct.unpack("<i", read("_mdevBMajor", 4))
        cmajor, = struct.unpack("<i", read("_mdevCMajor", 4))
        rootdev, = struct.unpack("<I", read("_rootdev", 4))
        name = read("_rootdevice", 32)
        root, end, _ = name.partition(b"\0")
        state = dict(mdev=table, block_major=bmajor, char_major=cmajor,
                     rootdev=device(rootdev), rootdevice=root.decode("ascii", "backslashreplace"),
                     rootdevice_terminated=bool(end), rootvp_present=any(read("_rootvp", 8)))
        first = table[0]
        state["md0_geometry"] = (first["initialized"] and not first["physical"] and
                                 first["base_page"] == hex(self.expected_page) and first["pages"] == self.pages)
        state["md0_nodes"] = (first["initialized"] and first["block_node"] and first["char_node"] and
                              first["block"]["major"] == bmajor and first["char"]["major"] == cmajor and
                              first["block"]["minor"] == first["char"]["minor"] == 0)
        state["root_is_md0"] = (state["md0_nodes"] and state["rootdevice"] == "md0" and
                                state["rootdevice_terminated"] and state["rootdev"] == first["block"])
        return state

    def _entry(self, stage, mem, regs, watch):
        import advance
        fn, label = CALLS[stage]
        pc, ret, sp = regs["pc"], regs["x30"], regs["sp"]
        require(pc == self.symbols[fn] and sp % 16 == 0, "entry PC or stack")
        offset = ret - self.base
        require(ret % 4 == 0 and 4 <= offset <= len(self.data)-4 and ret not in watch and
                label not in watch.values() and label not in self.pending, "return site collision or range")
        call = mem.read(ret-4, 4, "md.caller")
        require(call == self.data[offset-4:offset] and advance.decode_bl(ret, call) == pc,
                "wrong direct call target " + stage)
        row = dict(return_pc=hex(ret), entry_sp=hex(sp))
        if stage == "_IOFindBSDRoot":
            # Only the verified in-frame uint32_t output can be read on return.
            require((regs["x0"], regs["x1"] & MASK, regs["x2"], regs["x3"]) ==
                    (self.symbols["_rootdevice"], 32, self.symbols["_rootdev"], sp+16), "lookup outputs")
            row.update(capacity=regs["x1"] & MASK, flags_address=hex(regs["x3"]))
        elif stage == "_mdevadd":
            args = (signed(regs["x0"]), regs["x1"], regs["x2"] & MASK, signed(regs["x3"]))
            row.update(devid=args[0], base_page=hex(args[1]), pages=args[2], phys=args[3],
                       expected_base_page=hex(self.expected_page), expected_pages=self.pages,
                       matches_ramdisk=args == (-1, self.expected_page, self.pages, 0))
        elif stage == "md_lookup":
            row["devid"] = signed(regs["x0"])
        elif stage == "md_bdevvp":
            row.update(dev=device(regs["x0"]), output_is_rootvp=regs["x1"] == self.symbols["_rootvp"])
        self.pending[label] = (ret, sp, row.copy())
        watch[ret] = label
        return row

    def observe(self, stage, mem, regs, watch):
        """Return a JSON-safe observation. The caller retires each hit in watch."""
        if not self.enabled or stage not in CALLS and stage not in self.pending:
            return {}
        require(stage not in self.seen, "duplicate stop " + stage)
        self.seen.add(stage)
        if stage in CALLS:
            row = self._entry(stage, mem, regs, watch)
        else:
            ret, sp, entry = self.pending.pop(stage)
            require(regs["pc"] == ret and regs["sp"] == sp, "return PC or stack " + stage)
            w0 = regs["x0"] & MASK
            row = dict(w0=w0, same_sp=True)
            if stage in ("md_add_ret", "md_lookup_ret"):
                row["result"] = device(w0)
            if stage == "md_add_ret":
                self.add = w0
                row["matches_ramdisk"] = entry["matches_ramdisk"]
            elif stage == "md_lookup_ret":
                self.lookup = w0
                row.update(devid=entry["devid"], matches_add=w0 != MASK and w0 == self.add)
            elif stage == "md_find_ret":
                self.find = w0
                if w0 == 0:
                    row["oflags"], = struct.unpack("<I", mem.read(sp+16, 4, "md.oflags"))
            elif stage == "md_bdevvp_ret":
                row.update(dev=entry["dev"], output_is_rootvp=entry["output_is_rootvp"])
        row.update(self._snapshot(mem))
        block = row["mdev"][0]["block"]
        if stage in ("md_add_ret", "md_lookup_ret"):
            row["matches_md0"] = row["w0"] != MASK and row["md0_nodes"] and row["result"] == block
        if stage in ("md_find_ret", "_vfs_mountroot", "md_bdevvp", "md_bdevvp_ret", "md_mount_ret"):
            row["selection_consistent"] = (self.find == 0 and row["root_is_md0"] and
                                           self.add == self.lookup == int(block["raw"], 16))
        if stage in ("md_bdevvp", "md_bdevvp_ret"):
            row["matches_root"] = row["output_is_rootvp"] and row["dev"] == row["rootdev"]
        return row
