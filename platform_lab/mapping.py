"""Read-only XNU probe of the first full 4 KiB x 16 group in PRELINK/TEXT."""
import struct
from entry import check

FINALIZE = "_arm_vm_prot_finalize"
RETURN = "vm_finalize_ret"
FIELDS = {"_use_contiguous_hint": 4, "_segPRELINKTEXTB": 8, "_segSizePRELINKTEXT": 8,
          "_segTEXTB": 8, "_segSizeTEXT": 8}
PAGE = 4096
GROUP = 16 * PAGE
HINT = 1 << 52


def segment(data, header, wanted):
    pos = header + 32
    found = []
    for _ in range(struct.unpack_from("<I", data, header+16)[0]):
        cmd, size = struct.unpack_from("<II", data, pos)
        if cmd == 25:
            name, va, span = struct.unpack_from("<16sQQ", data, pos+8)
            if name.rstrip(b"\0") == wanted:
                found.append((va, span))
        pos += size
    result, = found
    return result


class Mapping:
    def __init__(self, data, meta, ungrouped):
        import advance
        header = meta["kernel_header_offset"]
        self.table = advance._load_symbols(data, header=header, extra=(FINALIZE, *FIELDS))
        self.sites = {FINALIZE: self.table[FINALIZE]}
        self.plk = segment(data, 0, b"__PRELINK_TEXT")
        self.text = segment(data, header, b"__TEXT")
        self.group = (max(self.plk[0], self.text[0]) + GROUP - 1) & -GROUP
        check(self.group + GROUP <= min(sum(self.plk), sum(self.text)), "no full shared TEXT group")
        self.plain = ungrouped
        self.rows = {}
        self.entry_stack = None

    def record(self, stage, regs, memory):
        if stage not in self.sites:
            return
        check(stage not in self.rows and regs["pc"] == self.sites[stage], "finalization PC")
        if stage == FINALIZE:
            self.sites[RETURN] = regs["x30"]
            self.entry_stack = regs["sp"]
        else:
            check(self.entry_stack == regs["sp"], "finalization stack")
        def field(k):
            return int.from_bytes(memory.read(self.table[k], FIELDS[k], "mapping."+k), "little")
        live = tuple(field(k) for k in FIELDS)
        check(live == (int(not self.plain), *self.plk, *self.text), "live XNU segment metadata")
        pt = memory.items if hasattr(memory, "items") else memory.reads
        leaves = []
        for n in range(16):
            key = "mapping.page%d" % n
            memory.read(self.group+n*PAGE, 4, key)
            page, = pt[key]["pages"]
            check(len(page["path"]) == 3, "expected L3 mapping")
            leaves.append((int(page["pa"], 16), int(page["path"][-1][1], 16)))
        pa = leaves[0][0]
        check(pa % GROUP == 0 and all(p == pa+n*PAGE for n,(p,_) in enumerate(leaves)),
              "noncontiguous TEXT pages")
        mask = (1 << 54) | (1 << 53) | (3 << 6) | 3  # UXN, PXN, AP, valid L3
        check(all((desc & mask) == mask ^ (1 << 6) for _,desc in leaves),
              "expected kernel-only read-only non-executable TEXT")
        hints = sum(bool(desc & HINT) for _,desc in leaves)
        check(hints == (0 if self.plain else 16), "unexpected contiguous group")
        self.rows[stage] = dict(va=hex(self.group), pa=hex(pa), pages=16, hints=hints,
                                kernel_only=True, read_only=True, execute_never=True)

    def report(self):
        check(list(self.rows) == ([FINALIZE, RETURN] if self.plain else [FINALIZE]), "finalization evidence")
        if self.plain:
            check(self.rows[FINALIZE] == self.rows[RETURN], "TEXT protection drift")
        return dict(use_contiguous_hint=not self.plain, observed=self.rows)
