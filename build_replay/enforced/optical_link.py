"""Check the real diagnostic link, with the original cold relocation targets."""
from struct import pack_into, unpack_from

from bootstrap_trace import linked_stacks as base
from build_replay.catalog import require
from . import platform_inputs as board

TEXT = '780290099b5e8a737b7fe9d04741f02600ce49a762f93d88fa882a878a2a368c'
SIZE = 1972
LEAF = '_opd_s6_mark'


def normalize(code, symbols):
    start = symbols[base.FIRST]-4
    require(len(code) == SIZE and symbols['common_start'] == start+0x350 and
            symbols[LEAF] == start+0x5a4, 'diagnostic cold layout')
    data = bytearray(code)

    def word(offset):
        return unpack_from('<I',data,offset)[0]

    for offset, origin, dest, op in (
            (0, symbols['__start'], start+4, 0x14000000),
            (0x36c, start+0x36c, symbols['_set_mmu_ttb'], 0x94000000)):
        value = word(offset)
        require(value & 0xfc000000 == op and
                origin+4*base.signed(value & 0x3ffffff,26) == dest, 'cold branch')
        pack_into('<I',data,offset,op | int(offset==0))
    for old,name in base.PAGES.items():
        pos = old+(0x120 if old >= 0x22c else 0)
        value = word(pos)
        reg = value & 31
        require(value & 0x9f000000 == 0x90000000, 'cold ADRP')
        diff = (value >> 29 & 3) | ((value >> 5 & 0x7ffff) << 2)
        addr = ((start+pos) & ~4095) + (base.signed(diff,21) << 12)
        pack_into('<I',data,pos,0x90000000 | reg)
        if name != '_bootstrap_pagetables':
            add = word(pos+4)
            op = 0x91000000 | reg << 5 | reg
            require(add & ~0x3ffc00 == op, 'cold page offset')
            addr += add >> 10 & 4095
            pack_into('<I',data,pos+4,op)
        require(addr == symbols[name], 'incorrect cold target '+name)
    require(base.sha(data) == TEXT, 'unexpected optical startup instructions')
    return dict(text_sha256=TEXT,linked_sha256=base.sha(code),bytes=SIZE,
                relocations=20,runtime_checked=False)


def linked(path, expected, *, platform_inputs=True):
    require(platform_inputs is True, 'required platform inputs')
    raw = path.read_bytes()
    require(base.sha(raw) == expected,'unexpected diagnostic link')
    board.linked(raw)
    image = base.Image(raw,base.SYMBOLS|{LEAF,'_pe_identify_machine'})
    s = image.symbols
    body = image.read(base.EXEC,s['__start'],4)+image.read(base.EXEC,s[base.FIRST],SIZE-4)
    result = normalize(body,s)
    # No fixed compiler layout for C. Report incoming BLs in the diagnostic
    # functions' neighborhoods, leaving exact call arguments to local tracing.
    calls = []
    for caller in ('_arm_init','_pe_identify_machine'):
        begin = s[caller]
        section = image.sections[base.EXEC]
        n = min(16384, section.addr+section.size-begin)
        buf = image.read(base.EXEC,begin,n)
        sites = []
        for i in range(0,len(buf),4):
            op = unpack_from('<I',buf,i)[0]
            if op >> 26 == 0x25 and begin+i+4*base.signed(op & 0x3ffffff,26) == s[LEAF]:
                sites.append(hex(begin+i))
        calls.append(dict(anchor=caller,sites=sites))
    return dict(result,mark=hex(s[LEAF]),nearby_calls=calls)
