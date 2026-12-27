"""Decode the full virtual text console and correlate it with XNU's static message ring."""
import struct
from . import bootlog
from .compare import EXEC, branch, digest, need
from .panel_guest import BASE, WIDTH, HEIGHT, STRIDE, SIZE, LINK, TOP, PA, VC

COLS, ROWS = WIDTH//8, HEIGHT//16
CELLS = COLS*ROWS
FORMAT = b'image4 interface not available @%s:%d\0'
FILE = b'kern_trustcache.c\0'
CALLER = 0xfffffff007c59d18


def decode(raw, font):
    """Derive visible cells from pixels, independently of the kernel character buffer."""
    need(len(raw) == SIZE and digest(font) == bootlog.FONT, 'unexpected image or live font')
    mono = raw[::4]
    need(mono == raw[1::4] == raw[2::4] and WIDTH == COLS*8 and HEIGHT == ROWS*16,
         'non-monochrome console')
    table = bootlog.glyphs(font)
    chars, inverse = bytearray(), []
    for y in range(ROWS):
        for x in range(COLS):
            start = y*16*WIDTH+x*8
            glyph = b''.join(mono[i:i+8] for i in range(start,start+16*WIDTH,WIDTH))
            need(glyph in table, 'unknown glyph at '+str((x,y)))
            code, cursor = table[glyph]
            chars.append(code)
            if cursor:
                inverse.append((x,y))
    need(len(inverse) == 1, 'expected one inverse cursor')
    return bytes(chars), inverse[0]


def read(trace, addr, n):
    need(0xffffff8000000000 <= addr <= (1<<64)-n and 0 < n <= CELLS, 'bounded kernel read')
    return b''.join(trace.memory(addr+i,min(n-i,512)) for i in range(0,n,512))


def message(trace, syms):
    header = read(trace, syms['_msgbuf'], 24)
    magic, size, writer, reader, address = struct.unpack('<iiiiQ', header)
    need((magic,size,reader,address) == (0x63061,131072,0,syms['_smsg_bufc']) and
         0 < writer <= 16384, 'unsupported kernel ring')
    return read(trace, address, writer)


def check_text(cells, cursor, msg):
    need(len(cells) == CELLS and len(cursor) == 2 and 0 <= cursor[0] < COLS and 0 <= cursor[1] < ROWS,
         'console dimensions')
    lines = [cells[i:i+COLS].rstrip() for i in range(0,CELLS,COLS)]
    matches = [line for line in lines if len(line)>=24 and line in msg]
    need(len(set(matches)) >= 3 and all(32 <= c < 127 for c in cells), 'insufficient log matches')
    return dict(columns=COLS, rows=ROWS, cells=len(cells), matching_lines=len(matches),
                distinct_matching_lines=len(set(matches)), nonempty_rows=sum(bool(s) for s in lines),
                cursor=list(cursor), cells_sha256=digest(cells), log_bytes=len(msg), log_sha256=digest(msg))


def verify_stop(trace, link):
    syms = link.symbols
    pc = trace.reg('x30')-4
    need(pc == CALLER and trace.reg('x0') == 0xfffffff0070fb23e, 'standalone panic site')
    need(trace.memory(pc,4) == link.read(EXEC,pc,4) == struct.pack('<I', branch(pc, syms['_panic'])),
         'standalone direct caller')
    sp = trace.reg('sp')
    need(sp%16 == 0, 'panic stack alignment')
    address, line = struct.unpack('<QI4x',read(trace,sp,16))
    need(LINK <= address <= LINK+TOP-PA-len(FILE) and line == 592 and
         read(trace,address,len(FILE)) == FILE and read(trace,0xfffffff0070fb23e,len(FORMAT)) == FORMAT,
         'standalone panic arguments')
    return dict(file=FILE[:-1].decode(), line=line, caller=hex(pc), interface='Image4 unavailable')


def verify(trace, link, va, raw):
    syms = link.symbols
    reason = verify_stop(trace, link)
    values = {k: read(trace,syms[k],n) for k,n in VC.items()}

    def number(k):
        return int.from_bytes(values[k],'little')

    info = values['_vinfo']
    need(struct.unpack_from('<4IQ',info) == (HEIGHT, WIDTH, 32, STRIDE, va) and
         struct.unpack_from('<Q5I',info,64) == (BASE, ROWS, COLS, STRIDE, 1, 0), 'console metadata')
    need(tuple(number(k) for k in ('_gc_enabled','_gc_acquired','_console_mirror','_gc_buffer_columns',
                                    '_gc_buffer_rows','_gc_buffer_size')) == (1,1,1,COLS,ROWS,CELLS),
         'kernel text buffer availability')
    cursor = number('_gc_x'), number('_gc_y')
    pixels, inverse = decode(raw, read(trace,syms['_iso_font'],4096))
    need(cursor == inverse and pixels == read(trace,number('_gc_buffer_characters'),CELLS),
         'raster and live character buffer disagree')
    for offset in (0, SIZE-32):
        need(raw[offset:offset+32] == read(trace,va+offset,32), 'video VA and PA disagree')
    report = check_text(pixels, cursor, message(trace,syms))
    report.update(raster_sha256=digest(raw), font_sha256=bootlog.FONT, hold=reason)
    return report
