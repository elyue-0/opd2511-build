"""EL1 sampled coverage on pinned 4 GiB ArmVirt fileset captures, through BSD entry only."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from struct import unpack_from

from .aarch64 import need
from .mmu import ADDRESS, CHAIN, PAGE, REG_KEYS, fields
from .review import checked

STRICT = ('test-8ptae97v', '23096062efb6aaff22f373ef9c6e98774f7575e0f51b5e891c346ceb6f488eaa',
          '413d4610e93230d8d84853f4080f8498171bc68b013d1796f60d8adad45217af')
PAIR = ('test-y3uvt0dm', '4d0a8a42dc3f23c2996118ea31d9a21fd9d5c2249f37dc07babf880916587360',
        'b39c768e3f0b8ceb76217f20a0820198826b93f4c16253545a8c2a5646982497')
ORIGINAL = ('test-vkuentl6', '54eb391ec54428fdddf2c687db806ee985dd35318944c4e25da844e070a0d7c6',
            '0e21cb26e21ad99b4ba34373df5fd6f964ac3d7e9e0755ac6e5971ca53fa6c7f')
START, END, HIGH = 0x40000000, 0x140000000, 1 << 32
FINAL, RET, BSD = '_arm_vm_prot_finalize', 'vm_finalize_ret', '_bsd_init'
TEXT = {'pc', 'caller', 'fault'}
VIDEO = {'vc.first', 'vc.last'}
FIXED = {'_cpu_ttep', 'log._PE_kputc', 'log._kd_early_done', 'log._kd_early_index',
         'log._kd_early_overflow', 'mapping._segTEXTB', 'mapping._segSizeTEXT',
         'mapping._segPRELINKTEXTB', 'mapping._segSizePRELINKTEXT', 'mapping._use_contiguous_hint'}


def high_root(value):
    need(HIGH <= value <= END-PAGE and value % PAGE == 0, 'expected high guest table page')
    return value


def resolve(root, part, code, slots):
    """Check one captured span. Apply hierarchical attributes before classifying."""
    va, pa = (int(part[k],16) for k in ('va','pa'))
    n, path = part['size'], part['path']
    need(va >> 39 == (1 << 25)-1 and 0 < n <= PAGE - va % PAGE and
         len(path) in (2,3), '39-bit upper VA or span')
    table = high_root(root)
    pxn = uxn = no_user = readonly = False
    for level, pair in enumerate(path, 1):
        shift = 39-9*level
        slot, desc = (int(x,16) for x in pair)
        need(slot == table+8*((va >> shift) & 511) and slots.setdefault(slot, desc) == desc,
             'inconsistent high descriptor slot')
        need(0 <= desc < 1 << 64 and desc & 1 and (desc & ADDRESS) < 1 << 40,
             'invalid or out-of-IPS descriptor')
        base = desc & ADDRESS
        if level < len(path):
            need(desc & 2, 'non-table ancestor')
            pxn |= bool(desc & (1 << 59))
            uxn |= bool(desc & (1 << 60))
            no_user |= bool(desc & (1 << 61))
            readonly |= bool(desc & (1 << 62))
            table = high_root(base)
            continue
        need(bool(desc & 2) == (level == 3) and desc & 1024 and not desc & (1 << 52),
             'leaf type, AF or unexpected contiguous hint')
        need(START <= base <= END-(1 << shift) and not base % (1 << shift) and
             pa == base + (va % (1 << shift)), 'full-width physical address')
        pxn |= bool(desc & (1 << 53))
        uxn |= bool(desc & (1 << 54))
        no_user |= not desc & 64
        readonly |= bool(desc & 128)
        need(uxn and no_user and pxn != code and (not code or readonly), 'effective permissions')
        return 'RX' if code else ('RO_XN' if readonly else 'RW_XN')
    raise ValueError('empty path')


def compare_final(before, after):
    """Locate changes at the two adjacent stops, independently of the summary page_trace."""
    need(before.keys() == after.keys() and FIXED <= before.keys(), 'unaligned finalization samples')
    changes = defaultdict(list)
    for name in sorted(before.keys()-{'pc'}):
        a, b = before[name], after[name]
        need(a['sha256'] == b['sha256'] and len(a['pages']) == len(b['pages']), 'changed data')
        for prev, now in zip(a['pages'], b['pages'], strict=True):
            if prev == now:
                continue
            old, new = prev['path'], now['path']
            need(all(prev[k] == now[k] for k in ('va','pa','size')) and
                 old[:-1] == new[:-1] and old[-1][0] == new[-1][0], 'changed path or physical alias')
            x, y = int(old[-1][1],16), int(new[-1][1],16)
            need(x ^ y == 128 and y & 128, 'expected only AP read-only transition')
            changes[hex(int(now['pa'],16) & -PAGE)].append(name)
    names = [name for group in changes.values() for name in group]
    need(len(names) == len(FIXED) and set(names) == FIXED and len(changes) == 4,
         'unexpected finalization coverage')
    return dict(changes)


def history(stages, samples):
    """Separate immediately bracketed attribute changes from sparsely sampled ones."""
    changes = {}
    for page, obs in sorted(samples.items()):
        kinds = {kind for _, kind in obs}
        if len(kinds) == 1:
            continue
        need(kinds == {'RW_XN','RO_XN'}, 'inconsistent physical alias')
        last_rw = max(i for i,k in obs if k == 'RW_XN')
        first_ro = min(i for i,k in obs if k == 'RO_XN')
        need(last_rw < first_ro, 'observed reversal or contradictory page permissions')
        changes[hex(page)] = [stages[last_rw], stages[first_ro]]
    return changes


def load(pin):
    folder, digest, expected = pin
    base = CHAIN/folder
    r = json.loads(checked(base/'result.json', digest))
    need(r['kernel_sha256'] == expected and r['fileset'] is True and r['synthetic_fixture'] is False and
         r['boot_demonstrated'] is False and r['physical_handoff'] == 'HOLD' and
         r['status'] == 'QEMU_BSD_INIT_ENTRY' and r['advance']['stop'] == BSD, 'capture scope')

    def read(file):
        path = base/file
        need(path.parent == base and path.resolve() == path, 'redirected capture')
        data = path.read_bytes()
        need(sha256(data).hexdigest() == r['files'][file], 'capture drift: '+file)
        return json.loads(data) if file.endswith('.json') else data

    def regs(stage):
        return {k:int(v,16) for k,v in read(stage+'.json').items()}

    return r, read, regs


def setup(r, read, regs):
    layout, args = read('layout.json'), read('args.json')
    need(int(r['_gDramBase'],16) == START and int(r['_gDramSize'],16) == r['guest_ram_bytes'] ==
         END-START and args[3:9] == ['-cpu','max,lpa2=off,cntfrq=19200000','-m','4096','-smp','1'],
         'guest RAM or CPU mismatch')
    need(layout['command_line'] == '-noprogress vc-text=1 -v use_contiguous_hint=0' and
         layout['window'] == 256 << 20 and layout['cntfrq'] == 19200000 and
         layout['video'] == [0x46ca0000,1,3200,800,600,32], 'diskless profile')
    boot, late = regs('arm_vm_init'), regs('vm_return')
    for s, lower in ((boot,39),(late,47)):
        cpu = fields(s['SCTLR'],s['TCR_EL1'])
        need(cpu['upper']['walk_enabled'] and cpu['lower']['walk_enabled'] and
             (cpu['lower']['va_bits'], cpu['upper']['va_bits'], cpu['pa_bits']) == (lower,39,40) and
             not cpu['upper']['TBI'] and not s['TCR_EL1'] & (1 << 42) and
             not cpu['flags']['EE'] and s['SCTLR'] & 0x1005 == 0x1005, 'walk geometry')
        need(high_root(s['TTBR0_EL1'])+PAGE == high_root(s['TTBR1_EL1']), 'root allocation')
    need(boot['x30'] == late['pc'] and boot['sp'] == late['sp'] and
         boot['TTBR0_EL1'] == int(r['root_pa'],16) and
         late['TTBR0_EL1'] == int(layout['top_pa'],16) > boot['TTBR1_EL1'], 'arm_vm_init transition')
    return layout, late


def original(dump, root, va):
    """The bootstrap tables used L1 and L2 even for later L3 instruction VAs."""
    at = root+PAGE
    for shift in (30,21):
        offset = at-root + 8*((va >> shift) & 511)
        need(0 <= offset <= len(dump)-8, 'bootstrap table address')
        word, = unpack_from('<Q', dump, offset)
        if shift == 30:
            need(word & 3 == 3, 'bootstrap L1')
            at = high_root(word & ADDRESS)
        else:
            need(word & 3 == 1 and word & 1024 and not (word & ADDRESS) % (1 << 21),
                 'bootstrap L2')
            return (word & ADDRESS) + va % (1 << 21)


def review(pin):
    r, read, regs = load(pin)
    layout, live = setup(r, read, regs)
    top, kva, kernel = (int(layout[k],16) for k in ('top_pa','kernel_base','kernel_pa'))
    video, _, pitch, _, height, _ = layout['video']
    framebuffer = {'vc.first': video, 'vc.last': video+pitch*height-32}
    stages = r['advance']['stages']
    need(stages[0] == 'vm_return' and stages[-1] == BSD and len(stages) == len(set(stages)) == 49 and
         stages.index(FINAL)+1 == stages.index(RET), 'incomplete common interval')
    boot = read('bootstrap.bin')
    need(sha256(boot).hexdigest() == r['table_sha256'], 'initial table drift')
    root, initial = live['TTBR1_EL1'], int(r['root_pa'],16)
    data, points, endpoints = {}, {}, []
    samples, tables, all_slots, classes = defaultdict(list), set(), set(), Counter()
    for i, stage in enumerate(stages):
        state, record = regs(stage), read(stage+'-translations.json')
        rows, slots, here = record['reads'], {}, set()
        tally = Counter()
        need(all(state[k] == live[k] for k in REG_KEYS) and int(record['root'],16) == root and
             state['cpsr'] & 15 == (5 if stage == 'sync_sp0' else 4), 'EL1 state or live root')
        need(int.from_bytes(bytes.fromhex(rows['_cpu_ttep']['raw']), 'little') == root and
             int(rows['pc']['pages'][0]['va'],16) == state['pc'], 'root or PC witness')
        for name, item in rows.items():
            raw = bytes.fromhex(item['raw'])
            need(raw and sha256(raw).hexdigest() == item['sha256'], 'saved interval digest')
            remaining = len(raw)
            cursor = int(item['pages'][0]['va'],16)
            for part in item['pages']:
                pa, va, length = int(part['pa'],16), int(part['va'],16), part['size']
                need(va == cursor and length == min(PAGE-va%PAGE,remaining), 'fragment coverage')
                cursor += length
                remaining -= length
                mode = resolve(root, part, name in TEXT, slots)
                if name in VIDEO:
                    need(pa == framebuffer[name] and length == 32 and mode == 'RW_XN', 'framebuffer interval')
                    endpoints.append((stage,name))
                else:
                    need(pa >= HIGH, 'unexpected low physical sample')
                if name in TEXT:
                    need(length == 4 and va % 4 == 0 and kernel <= pa < top and
                         pa == kernel+va-kva == original(boot,initial,va), 'instruction physical mismatch')
                if name.startswith('mapping.page'):
                    need(mode == 'RO_XN' and len(part['path']) == 3, 'PRELINK mapping permissions')
                tally[mode] += 1
                classes[mode] += 1
                here.add(pa & -PAGE)
                samples[pa & -PAGE].append((i,mode))
            need(not remaining, 'missing page fragment')
        tables.update(slot & -PAGE for slot in slots)
        all_slots.update(slots)
        if stage in (FINAL,RET,BSD):
            data[stage] = rows
            pc = rows['pc']['pages'][0]
            points[stage] = dict(pc=pc['va'], physical=pc['pa'], leaf_level=len(pc['path']),
                                 references=len(rows), spans=dict(tally), sampled_4k_frames=len(here))
    need(sorted(endpoints) == sorted((s,k) for s in ('_trust_cache_runtime_init',BSD) for k in VIDEO),
         'framebuffer coverage')
    need(regs(FINAL)['x30'] == regs(RET)['pc'] and regs(FINAL)['sp'] == regs(RET)['sp'],
         'VM finalization context')
    changes = compare_final(data[FINAL], data[RET])
    windows = history(stages, samples)
    need({k for k,v in windows.items() if v == [FINAL,RET]} == set(changes), 'transition timing')
    need(len(windows) == 8 and len(tables) == 13 and not tables.intersection(samples),
         'review changed frame or table coverage')
    for i in range(16):
        a = data[FINAL]['mapping.page'+str(i)]['pages'][0]
        need(int(a['pa'],16) == kernel+0xc000+i*PAGE and int(a['va'],16) == kva+0xc000+i*PAGE,
             'unexpected PRELINK window')
    return dict(folder=pin[0], result_sha256=pin[1], fileset_sha256=pin[2], adt_sha256=layout['adt_sha256'],
                common=dict(guest_ram=[hex(START),hex(END)], boot_args=layout['command_line'],
                            cntfrq=layout['cntfrq'], window=layout['window'], video=layout['video'],
                            bootstrap_sha256=r['table_sha256'], firmware_sha256=r['firmware_sha256'],
                            old_roots=[hex(initial),hex(initial+PAGE)], new_roots=[hex(top),hex(root)],
                            TCR=hex(live['TCR_EL1']), SCTLR=hex(live['SCTLR'])),
                observed_stages=stages, table_pages=[hex(p) for p in sorted(tables)], sampled_descriptor_slots=len(all_slots),
                spans=dict(classes), sampled_4k_frames=len(samples), low_framebuffer_spans=len(endpoints),
                checkpoints=points, directly_observed_changes=changes, permission_brackets=windows)


def report():
    rows = [review(p) for p in (STRICT,PAIR,ORIGINAL)]
    common = rows[0].pop('common')
    for row in rows[1:]:
        need(row.pop('common') == common, 'different virtual hardware or arguments')
    order, pair, early = [row['observed_stages'] for row in rows]
    # The older two-root capture visited createDeviceNubs before probing ArmCpu.
    nubs = '__ZN13ArmDTPlatform16createDeviceNubsEP9IOService'
    need(order == pair and order.index(nubs) == 39 and early.index(nubs) == 36 and
         [s for s in early if s != nubs] == [s for s in order if s != nubs], 'stop ordering')
    return dict(scope='DISKLESS_EL1_SAVED_SPANS_THROUGH_BSD_ENTRY', common=common, captures=rows,
                user_mapping_proven=False, root_mount_observed=False, physical_handoff='HOLD', pid1='HOLD')


if __name__ == '__main__':
    print(json.dumps(report(), sort_keys=True, indent=2))
