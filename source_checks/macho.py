"""Read only the Mach-O section, symbol and relocation data used by this comparison."""
from dataclasses import dataclass
from struct import unpack_from

from board_entry_memory.check import need


@dataclass(frozen=True)
class Section:
    addr: int
    size: int
    offset: int
    align: int
    rel: int
    count: int
    flags: int


def cstr(raw):
    return raw.partition(b"\0")[0].decode("ascii")


class Image:
    def __init__(self, raw, symbols=None):
        """None selects a compiler object. A set selects definitions in a pinned link."""
        self.raw, self.sections, self.symbols, self.imports = raw, {}, {}, {}
        magic, cpu, sub, kind, count, size, _, _ = unpack_from("<8I", raw)
        need((magic, cpu, sub & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, 1 if symbols is None else 2),
             "thin arm64e image")
        end = 32 + size
        pos, table = 32, None
        need(end <= len(raw), "command area")
        for _ in range(count):
            command, n = unpack_from("<2I", raw, pos)
            need(8 <= n <= end - pos and n % 8 == 0, "load command")
            if command == 0x19:
                ns, = unpack_from("<I", raw, pos+64)
                need(72 + 80*ns == n, "section count")
                for i in range(ns):
                    name, segment, *fields = unpack_from("<16s16sQQ5I", raw, pos+72+80*i)
                    key = cstr(segment), cstr(name)
                    need(key not in self.sections, "duplicate section")
                    self.sections[key] = Section(*fields)
            elif command == 2:
                need(n == 24 and table is None, "symbol table")
                table = unpack_from("<4I", raw, pos+8)
            pos += n
        need(pos == end and table, "missing symbol table")
        at, count, strings, length = table
        need(at+16*count <= len(raw) and strings+length <= len(raw), "symbol bounds")
        wanted = None if symbols is None else {s.encode() for s in symbols}
        self.defined = set()
        for i in range(count):
            index, typ, _, _, va = unpack_from("<IBBHQ", raw, at+16*i)
            if typ & 0xe0:
                continue
            if typ & 0xe == 0xe:
                self.defined.add(va)
            elif wanted is not None:
                continue
            need(index < length, "string index")
            j = strings + index
            name = raw[j:raw.index(b"\0", j, strings+length)]
            if wanted is not None and name not in wanted:
                continue
            if typ & 0xe == 0xe:
                need(name.decode() not in self.symbols, "duplicate symbol")
                self.symbols[name.decode()] = va
            elif typ == 1:
                self.imports[i] = name.decode()
        if symbols is not None:
            need(self.symbols.keys() == symbols, "missing symbols "+str(symbols-self.symbols.keys()))

    def read(self, key, addr=None, n=None):
        s = self.sections[key]
        delta = 0 if addr is None else addr - s.addr
        size = s.size if n is None else n
        need(s.flags & 0xff == 0 and 0 <= delta and size >= 0 and delta+size <= s.size and
             s.offset+delta+size <= len(self.raw), "file-backed section range")
        return self.raw[s.offset+delta:s.offset+delta+size]

    def text_relocs(self):
        s = self.sections["__TEXT", "__text"]
        need(s.addr == 0 and 8*s.count+s.rel <= len(self.raw), "relocation bounds")
        result = {}
        for i in range(s.count):
            off, packed = unpack_from("<iI", self.raw, s.rel+i*8)
            kind, flags, idx = packed >> 28, packed >> 24 & 15, packed & 0xffffff
            need(0 <= off <= s.size-4 and off % 4 == 0 and off not in result and
                 kind in (2, 3, 4) and flags == (12 if kind == 4 else 13) and idx in self.imports,
                 "expected unique external ARM64 relocation")
            result[off] = kind, self.imports[idx]
        return result
