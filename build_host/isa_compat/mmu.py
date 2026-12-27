"""Read-only EL1 translation geometry for two sealed ArmVirt standalone captures.

No runner, guest, kernel image or device interface. Check the effective attributes
of the saved paths, in addition to the existing chain replay's byte checks.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from

from .aarch64 import need
from .review import REGS, checked

WORK = Path(__file__).resolve().parents[3]
CHAIN = WORK/'build-ci/chain'
STRICT = ('test-5rt9skmo', '117c970624429a86649412d15c6f16c834d36a770a8c400ba88f0e4f94b92dde',
          'cfdf60db7c5ddf056f651dfd85c1b7fff9ff85806ac883d7767d6b71b1ee7121')
ORDINARY = ('test-7c068xha', '4bcb862a3b0ab47349f00d83b8d9def8f8e78e795dca151ad11d93cad08b508a',
            '2b42848e360d82d4e017b48c00466ab32f4285f03b436dd8e729a6082c3be4ec')
EARLIER = ('test-6bpxziwq', 'f7c134ec2c4246aef5860a72a14129a7e616827d8d0c4146ae6487b9ff5e5c6f',
           STRICT[2])
B8 = '63b1804f334583adb98d29211577dc044ee513b8b1fd18e49cc3c4308921030d'
VM_SOURCE = '091899207a882a61e625c87bf4f9100ae25ec25bef37d065063817aca22d911e'
PAGE = 4096
RAM = (0x40000000, 0x80000000)
PA_BITS = (32, 36, 40, 42, 44, 48)
ADDRESS = (1 << 48) - PAGE
REG_KEYS = ('SCTLR', 'TCR_EL1', 'TTBR0_EL1', 'TTBR1_EL1', 'VBAR')


def fields(s, t):
    """Only the observed conventional (non-LPA2, 4 KiB) EL1 formats."""
    ips, ds = (t >> 32) & 7, (t >> 59) & 1
    tg0, tg1 = (t >> 14) & 3, (t >> 30) & 3
    need(not ds and ips < len(PA_BITS) and (tg0, tg1) == (0, 2), 'granule or physical format')
    flags = {key: bool(s >> shift & 1) for key, shift in
             [('M', 0), ('C', 2), ('SA', 3), ('SA0', 4), ('I', 12), ('WXN', 19), ('EE', 25)]}
    regions = []
    for half in (0, 1):
        sz = (t >> (16*half)) & 63
        disabled = bool(t >> (7+16*half) & 1)
        region = dict(TSZ=sz, EPD=disabled, TG=(tg0, tg1)[half], granule=PAGE,
                      TBI=bool(t >> (37+half) & 1), TBID=bool(t >> (51+half) & 1),
                      walk_enabled=flags['M'] and not disabled)
        # A disabled firmware region can contain a non-operative size encoding.
        if not disabled:
            bits = 64 - sz
            need(25 <= bits <= 48, 'VA size')
            levels = (bits-12+8)//9
            region.update(va_bits=bits, start_level=4-levels,
                          root_entries=1 << (bits-12-9*(levels-1)))
        regions.append(region)
    return dict(SCTLR=hex(s), TCR=hex(t), flags=flags, IPS=ips, pa_bits=PA_BITS[ips],
                pa_limit_exclusive=hex(1 << PA_BITS[ips]), lower=regions[0], upper=regions[1])


def cpu(regs, after):
    s, t = regs['SCTLR'], regs['TCR_EL1']
    profile = fields(s, t)
    low, high = profile['lower'], profile['upper']
    need(regs['cpsr'] & 15 == 4 and s & 0x1005 == 0x1005 and not s & (1 << 25), 'EL1t, M/C/I or EE')
    need(not t & (1 << 42) and profile['pa_bits'] == 40 and
         low['walk_enabled'] and high['walk_enabled'] and not high['TBI'] and
         (low['TSZ'], high['TSZ']) == (17 if after else 25, 25), 'unexpected EL1 walk format')
    roots = (regs['TTBR0_EL1'], regs['TTBR1_EL1'])
    # Both captures use 4 KiB allocations, ASID=0 and CnP=0. The lower user
    # format needs only 256 entries. A full page is a property of this trace.
    need(roots[1] == roots[0]+PAGE and all(RAM[0] <= r <= RAM[1]-PAGE and r % PAGE == 0
                                          for r in roots), 'unpaired or out-of-RAM roots')
    return profile | dict(ttbr0=hex(roots[0]), ttbr1=hex(roots[1]))


def walk(root, va, fetch, *, upper=True):
    """Resolve the observed 39-bit layout with effective EL1 and EL0 permissions.

    Both bootstrap halves and the late upper half are 39-bit. Never attempt to
    turn the late TTBR0 value into evidence of a live user translation.
    """
    need(0 <= va < (1 << 64) and va >> 39 == ((1 << 25)-1 if upper else 0), 'noncanonical VA')
    table = root
    pxn = uxn = ro = no_user = False
    for level, shift in ((1, 30), (2, 21), (3, 12)):
        need(RAM[0] <= table <= RAM[1]-PAGE and table % PAGE == 0, 'table outside RAM')
        desc = fetch(table + ((va >> shift) & 511)*8)
        need(0 <= desc < (1 << 64) and desc & 1, 'invalid descriptor')
        pa = desc & ADDRESS
        need(pa < (1 << 40), 'descriptor exceeds IPS')
        if level < 3 and desc & 2:
            pxn |= bool(desc & (1 << 59))
            uxn |= bool(desc & (1 << 60))
            no_user |= bool(desc & (1 << 61))
            ro |= bool(desc & (1 << 62))
            table = pa
            continue
        need(level in (2, 3) and bool(desc & 2) == (level == 3), 'leaf type')
        unit = 1 << shift
        need(pa % unit == 0 and RAM[0] <= pa <= RAM[1]-unit, 'misaligned or out-of-RAM leaf')
        need(desc & (1 << 10), 'access flag')
        return dict(pa=hex(pa + (va % unit)), level=level, bytes=unit, AF=True,
                    read_only=ro or bool(desc & 128), el0_access=not no_user and bool(desc & 64),
                    PXN=pxn or bool(desc & (1 << 53)), UXN=uxn or bool(desc & (1 << 54)),
                    contiguous_hint=bool(desc & (1 << 52)))
    raise ValueError('unterminated walk')


def execution(leaf, sctlr, late):
    need(not leaf['PXN'] and leaf['UXN'] and not leaf['el0_access'], 'EL1 instruction permissions')
    need(not sctlr & (1 << 19) or leaf['read_only'], 'writable mapping under WXN')
    need(leaf['read_only'] is late, 'unexpected instruction AP permissions')


def saved(record, name, root, va, length):
    item = record['reads'][name]
    part, = item['pages']
    need(int(record['root'], 16) == root and int(part['va'], 16) == va and
         part['size'] == length, 'record geometry')
    path = iter(part['path'])

    def fetch(address):
        pair = next(path, None)
        need(pair and int(pair[0], 16) == address, 'descriptor slot')
        return int(pair[1], 16)

    leaf = walk(root, va, fetch)
    need(next(path, None) is None and int(leaf['pa'], 16) == int(part['pa'], 16), 'record path')
    return leaf


def capture(pin):
    name, digest, kernel = pin
    base = CHAIN/name
    result = json.loads(checked(base/'result.json', digest))
    need(result['kernel_sha256'] == kernel and result['fileset'] is result['synthetic_fixture'] is
         result['boot_demonstrated'] is False and result['physical_handoff'] == 'HOLD', 'capture scope')

    def get(file):
        path = base/file
        need(path.resolve() == path and path.parent == base, 'capture path')
        data = path.read_bytes()
        need(sha256(data).hexdigest() == result['files'][file], 'capture drift: '+file)
        return json.loads(data) if file.endswith('.json') else data

    def regs(stage):
        return {k:int(v, 16) for k,v in get(stage+'.json').items()}

    return result, get, regs


def bootstrap(boot, dump, reserve, layout):
    # Find *all* valid first- and second-level slots. The reservation extends
    # beyond the mapped block interval by the kernel's 16 KiB displacement.
    base, kernel = int(reserve['start'], 16), int(layout['kernel_pa'], 16)
    kva = int(layout['kernel_base'], 16)
    size, prefix = reserve['initially_mapped'], reserve['prefix']
    end = base + reserve['size']
    need(size == layout['window'] == 256 << 20 and prefix == 16384 and
         kernel == base+prefix and end == kernel+size and RAM[0] <= base < end <= RAM[1],
         'reservation')
    root = boot['TTBR0_EL1']
    need(base <= root and root+len(dump) <= base+size, 'bootstrap range')

    def fetch(at):
        need(root <= at <= root+len(dump)-8, 'bootstrap slot')
        return unpack_from('<Q', dump, at-root)[0]

    def slots(table):
        return {i for i in range(512) if fetch(table+i*8) & 1}

    for table, va in ((root, base), (boot['TTBR1_EL1'], kva-prefix)):
        idx = (va >> 30) & 511
        need(slots(table) == {idx} and va % (1 << 21) == 0, 'extra or missing bootstrap L1')
        target = fetch(table+idx*8) & ADDRESS
        first = (va >> 21) & 511
        need(slots(target) == set(range(first, first+(size >> 21))), 'bootstrap block extent')
        for off in range(0, size, 1 << 21):
            leaf = walk(table, va+off, fetch, upper=table != root)
            need(leaf['level'] == 2 and int(leaf['pa'], 16) == base+off, 'bootstrap alias')
    return fetch, dict(mapped_pa=[hex(base), hex(base+size)], reserved_pa=[hex(base), hex(end)],
                       mapped_upper=[hex(kva-prefix), hex(kva-prefix+size)],
                       last_reserved_bytes_outside_blocks=end-base-size)


def transition(before, after, top):
    initial, final = cpu(before, False), cpu(after, True)
    need(before['x30'] == after['pc'] and before['sp'] == after['sp'] and
         not after['sp'] % 16 and not after['pc'] % 4, 'return context')
    need(before['VBAR'] == after['VBAR'] and not after['VBAR'] % 2048 and
         before['SCTLR'] == after['SCTLR'] and before['TCR_EL1'] ^ after['TCR_EL1'] == 8,
         'unexpected control transition')
    need(after['TTBR0_EL1'] == top and top > before['TTBR1_EL1'], 'new pair allocation')
    return initial, final


def trace(pin):
    result, get, regs = capture(pin)
    layout = get('layout.json')
    boot, late = regs('arm_vm_init'), regs('vm_return')
    entry, target, after_tcr = regs('entry'), regs('arm_init_target'), regs('after_tcr')
    top, kernel, kva = (int(layout[k], 16) for k in ('top_pa', 'kernel_pa', 'kernel_base'))
    advance = result['advance']
    stages = advance['stages']
    need(stages[0] == 'vm_return' and stages[-1] == '_panic' and '_kernel_bootstrap' in stages and
         len(set(stages)) == len(stages) and advance['vm_return_verified'] and
         int(advance['vm_init_return_pc'], 16) == late['pc'], 'stage coverage')
    need(get('args.json')[3:9] == ['-cpu','max,lpa2=off','-m','1024','-smp','1'] and
         int(result['_gDramBase'], 16) == RAM[0] and int(result['_gDramSize'], 16) ==
         result['guest_ram_bytes'] == RAM[1]-RAM[0], 'guest geometry')
    fw = unpack_from('<2Q', get('before.bin'), 0x480+8*8)
    need(fw == unpack_from('<2Q', get('after.bin'), 0x480+8*8) and
         fw == (int(result['sctlr_before'], 16), int(result['tcr_entry'], 16)) and
         fw[0] ^ entry['SCTLR'] == 0x1005 and fw[1] == entry['TCR_EL1'], 'firmware controls')
    need(entry['SCTLR'] == after_tcr['SCTLR'] and not entry['SCTLR'] & 0x1005 and
         after_tcr['TCR_EL1'] == boot['TCR_EL1'] and
         all(target[k] == boot[k] for k in REG_KEYS), 'initial translation sequence')
    before, after = transition(boot, late, top)
    fetch, ranges = bootstrap(boot, get('bootstrap.bin'), result['reservation'], layout)
    need(kernel < top < top+2*PAGE <= int(ranges['mapped_pa'][1], 16), 'allocation range')
    bounds = dict(ranges, guest_ram=[hex(x) for x in RAM], top_pa=hex(top))
    leaves, returns = Counter(), {}
    for stage in stages:
        current = regs(stage)
        need(all(current[k] == late[k] for k in REG_KEYS) and current['cpsr'] & 15 == 4,
             'post-return EL1t register drift')
        record = get(stage+'-translations.json')
        root, pc = current['TTBR1_EL1'], current['pc']
        root_value = record['reads']['_cpu_ttep']
        root_leaf = saved(record, '_cpu_ttep', root, int(root_value['pages'][0]['va'], 16), 8)
        need(int.from_bytes(bytes.fromhex(root_value['raw']), 'little') == root and
             root_leaf['PXN'] and root_leaf['UXN'] and not root_leaf['el0_access'],
             'root variable permissions or contents')
        for key, va in ([('pc', pc), ('caller', pc-4)] if stage == 'vm_return' else [('pc', pc)]):
            old = walk(boot['TTBR1_EL1'], va, fetch)
            new = saved(record, key, root, va, 4)
            execution(old, boot['SCTLR'], False)
            execution(new, current['SCTLR'], True)
            pa = kernel + va-kva
            need(kernel <= pa < top and old['pa'] == new['pa'] == hex(pa) and
                 walk(boot['TTBR0_EL1'], pa, fetch, upper=False)['pa'] == hex(pa),
                 'bootstrap and live PA correspondence')
            if key == 'pc':
                leaves[new['level']] += 1
            if stage == 'vm_return':
                need(old['level'] == 2 and new['level'] == 3, 'return leaf split')
                returns[key] = dict(va=hex(va), bootstrap=old, active=new)
    need(set(leaves) == {2, 3}, 'missing mixed leaf coverage')
    return dict(folder=pin[0], result_sha256=pin[1], kernel_sha256=pin[2], command=layout['command_line'],
                firmware=fields(*fw), xnu_entry=fields(entry['SCTLR'], entry['TCR_EL1']),
                after_tcr_write=fields(after_tcr['SCTLR'], after_tcr['TCR_EL1']), bounds=bounds,
                arm_vm_init=before, vm_return=after, return_paths=returns, pc_leaf_levels=dict(leaves),
                observed_stages=stages, stop=advance['reason'], late_ttbr0_walk_observed=False)


def report():
    strict, ordinary = trace(STRICT), trace(ORDINARY)
    prior, _, old = capture(EARLIER)
    _, _, fresh = capture(STRICT)
    a, b = old('arm_vm_init'), fresh('arm_vm_init')
    need('advance' not in prior and 'vm_return.json' not in prior['files'] and
         all(a[k] == b[k] for k in REG_KEYS+('sp','x30','pc')), 'entry-only scope')
    source = WORK/'m1-work/check-devices/xnu/osfmk/arm64'
    vm = checked(source/'arm_vm_init.c', VM_SOURCE)
    definitions = checked(source/'proc_reg.h', REGS)
    need('#define TCR_EL1_USER ((TCR_EL1_BOOT & ~(TCR_T0SZ_MASK << TCR_T0SZ_SHIFT)) | '
         '(T0SZ_USER << TCR_T0SZ_SHIFT))' in definitions, 'reference T0SZ macro')
    statements = ['invalid_tte = (tt_entry_t *)alloc_ptpage(TRUE);',
                  'bzero(invalid_tte, ARM_PGBYTES);', 'cpu_tte = (tt_entry_t *)alloc_ptpage(TRUE);',
                  'set_mmu_ttb_alternate(cpu_ttep & TTBR_BADDR_MASK);',
                  'set_mmu_ttb(invalid_ttep & TTBR_BADDR_MASK);', 'set_tcr(TCR_EL1_USER);']
    indices = [vm.index(s) for s in statements]
    need(indices == sorted(indices), 'source allocation order')
    data = json.loads(checked(WORK/'b8-admission-v1/evidence/bootenv.json', B8))['cpu']['registers']
    need(int(data['CURRENTEL'],16) == 4 and 'TTBR0_EL1' not in data and 'TTBR1_EL1' not in data,
         'board archive scope')
    board = fields(int(data['SCTLR_EL1'],16), int(data['TCR_EL1'],16))
    mmfr0 = int(data['ID_AA64MMFR0_EL1'], 16)
    need((mmfr0 >> 28) & 15 == 0 and (mmfr0 & 15) == 4, 'B8 MMFR0')
    board.update(sha256=B8, tgran4=0, parange_bits=PA_BITS[mmfr0 & 15], ttbr_recorded=False,
                 xnu_execution_observed=False)
    return dict(scope='SAVED_ARMVIRT_EL1_TRANSLATIONS_ONLY', strict=strict, ordinary=ordinary, board_b8=board,
                earlier_strict=dict(folder=EARLIER[0], result_sha256=EARLIER[1], vm_return_observed=False),
                source_reference_only=dict(arm_vm_init=VM_SOURCE, proc_reg=REGS),
                user_mapping_proven=False, boot_demonstrated=False, physical_handoff='HOLD', pid1='HOLD')


if __name__ == '__main__':
    print(json.dumps(report(), sort_keys=True, indent=2))
