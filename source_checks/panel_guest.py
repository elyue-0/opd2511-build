"""Strict XNU, the historical OPD display geometry and synthetic QEMU RAM only.

No board package, firmware, panel command, passthrough or physical display access.
The 34 GiB sparse machine is only a virtual address-space fixture.
"""
import json
import struct

from bootstrap_trace import board_profile, full_stacks
from entry_board import guarded_checkpoint
from entry_optical.panel import snapshot
from policy_restore.measured import DELAYED
from . import ramfb as fb, ramfb_guest as vm
from .ramfb_guest import (PANEL_BASE as BASE, PANEL_END as END, PANEL_HEIGHT as HEIGHT, PANEL_SIZE as SIZE,
                          PANEL_TOP as TOP, PANEL_WIDTH as WIDTH, PA, LINK, ENTRY, digest, need, sealed)

VC = {'_vinfo':96, '_gc_enabled':4, '_gc_acquired':4, '_gc_buffer_columns':4, '_gc_buffer_rows':4,
      '_gc_buffer_size':4, '_gc_buffer_characters':8, '_gc_x':4, '_gc_y':4, '_console_mirror':1}
EXTRA = set(VC) | {'_iso_font', '_vc_paint_char', '_msgbuf'}
STRIDE = 4*WIDTH
PAGES = SIZE//fb.PAGE
XY = (1648, 1152)
TILE = XY[1]*STRIDE+4*XY[0]
ARGS = TOP-16384
PPM = f'P6\n{WIDTH} {HEIGHT}\n255\n'.encode()
PIXEL = bytes.fromhex('1da4ed00')
HELPER = '531935ef2ac04b53e177019ebd34b6826cd7879077aa2ee21195761da80abb9c'
ARCHIVE = vm.HERE.parent/'chain/test-gsws3hdj'
RECEIPTS = vm.HERE.parent/'policy_restore/receipts'/str(DELAYED.build.run)
KERNEL = '25823ff329c2b112811f044e6c437ed876562373fc3d4cfaeb82449391726c78'


def plane():
    data = snapshot.describe(*snapshot.load())['plane']
    receipt = board_profile.review(guarded_checkpoint)
    code = receipt['board_only']
    need(data['gop_status'] == 'HOLD' and data['scanout_verified'] is False and
         receipt['framebuffer_access'] is False and receipt['log_id'] == '0xb6681808' and
         data['format'] == 'BGRX8' and data['base'] == hex(BASE) and
         data['end_exclusive'] == hex(BASE+SIZE) and data['splash_end_exclusive'] == hex(END) and
         data['tile_first_byte'] == code['center'] == hex(BASE+TILE) and
         data['tile_last_pixel'] == code['last_word'] == hex(BASE+TILE+95*STRIDE+95*4) and
         data['stride'] == code['stride'] == STRIDE and data['tile_xy'] == code['tile_xy'] == list(XY) and
         code['pages_4k'] == 108 and BASE % fb.PAGE == SIZE % fb.PAGE == 0 and
         0x40000000 <= BASE < BASE+SIZE < END < PA, 'unmatched historical display geometry')
    return dict(gop_sha256=receipt['b8_sha256'], source='historical_geometry_only',
                access_authorized=False, plane_bytes=SIZE, reserved_extra_bytes=END-BASE-SIZE,
                base=hex(BASE), end_exclusive=hex(BASE+SIZE), reserved_end_exclusive=hex(END),
                width=WIDTH, height=HEIGHT, pitch=STRIDE, tile_pages=code['pages_4k'])


def helper(work):
    """Keep the reviewed fw_cfg code. Select the new descriptor and boot_args literal only."""
    vm.assemble(work)
    path = work/'fb.bin'
    raw = path.read_bytes()
    need(len(raw) == 280 and digest(raw) == vm.SETUP and
         struct.unpack_from('>Q5I', raw, 200) == (vm.FB, 0x34325258, 0, 800, 600, 3200) and
         struct.unpack_from('<QQ', raw, 264) == (vm.ARGS, ENTRY), 'unexpected virtual helper')
    body = bytearray(raw)
    struct.pack_into('>Q5I', body, 200, BASE, 0x34325258, 0, WIDTH, HEIGHT, STRIDE)
    struct.pack_into('<Q', body, 264, ARGS)
    need(body[:200] == raw[:200] and digest(body) == HELPER, 'unexpected virtual configuration')
    path.write_bytes(body)
    return HELPER


def marker():
    """Distinct row and column colors. The center is a solid patch without any diagnostic code."""
    band = b''.join(bytes((31+(x//64)%128, 53, 81+(x//16)%96, 0)) for x in range(WIDTH))
    frame = bytearray(band*HEIGHT)
    for y in range(HEIGHT):
        row = y*STRIDE
        frame[row+1:row+STRIDE:4] = bytes((39+y%149,))*WIDTH
    for y in range(96):
        i = TILE+y*STRIDE
        frame[i:i+384] = PIXEL*96
    need(len(frame) == SIZE and all(frame[i:i+4] != PIXEL for i in (0, SIZE-4)), 'marker geometry')
    return frame


def raster(raw, ppm):
    need(len(raw) == SIZE and len(ppm) == len(PPM)+WIDTH*HEIGHT*3 and ppm.startswith(PPM),
         'virtual raster dimensions')
    for i in range(3):
        need(raw[2-i::4] == ppm[len(PPM)+i::3], 'BGRX / RGB mismatch')


def arguments(archive=ARCHIVE):
    doc = json.loads(sealed(archive/'result.json', vm.RECEIPT))
    raw, adt = (sealed(archive/name, doc['files'][name]) for name in ('boot_args.bin', 'qemu.adt'))
    need(len(raw) == 1152 and len(adt) == 1744 and
         struct.unpack_from('<10Q', raw, 8) == (LINK, PA, 256 << 20, fb.TOP, vm.FB, 1, 3200, 800, 600, 32)
         and struct.unpack_from('<QI', raw, 96) == (LINK+vm.ARGS-PA+4096, len(adt)) and
         raw[108:].split(b'\0',1)[0] == b'-noprogress vc-text=1 -v' and
         all(struct.pack('<Q', v) not in adt for v in (vm.FB, vm.ARGS, vm.ARGS+4096, fb.TOP)),
         'virtual boot argument source')
    boot = bytearray(raw)
    struct.pack_into('<7Q', boot, 32, TOP, BASE, 1, STRIDE, WIDTH, HEIGHT, 32)
    struct.pack_into('<Q', boot, 96, LINK+ARGS-PA+4096)
    return boot, adt


def prepare(kernel, work=None):
    geometry = plane()
    build = DELAYED.build
    report = RECEIPTS/'result.json'
    row = json.loads(sealed(report, build.receipt))
    need(row['revision'] == build.revision and
         full_stacks.final_image._product(row, 'standalone')[1]['sha256'] == KERNEL, 'strict receipt')
    source = sealed(kernel, KERNEL)
    linked = full_stacks.linked.audit(source)
    need(linked == full_stacks.final_image._cold_record(row['links']['standalone'], 'standalone'),
         'linked cold code')
    link = vm.Image(source, vm.SYMBOLS | vm.EXTRA | EXTRA)
    plan, region, image, areas, pcs = full_stacks.inputs(kernel, KERNEL, 'high')
    need(region == dict(pa=PA, entry=ENTRY, args=ARGS, root=fb.ROOT) and
         PA+len(image) == TOP and areas['args'] == (ARGS-PA,1152) and
         not any(image[ARGS-PA+1152:]), 'cold placement')
    boot, adt = arguments()
    off = ARGS-PA
    image[off:off+len(boot)] = boot
    image[off+4096:off+4096+len(adt)] = adt
    frame = marker()
    if work is not None:
        (work/'payload.bin').write_bytes(image)
        (work/'frame.bin').write_bytes(frame)
        helper(work)
    receipt = dict(geometry=geometry, payload_sha256=digest(image), boot_args_sha256=digest(boot),
                   adt_sha256=digest(adt), frame_sha256=digest(frame), setup_sha256=HELPER,
                   strict_kernel_sha256=KERNEL, build=build.run, linked=linked)
    return receipt, link, plan, region, pcs
