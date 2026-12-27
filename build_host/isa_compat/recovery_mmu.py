"""Read-only comparison of recovery EL1 snapshots. Never interpret a TTBR0 path."""
from dataclasses import dataclass
from hashlib import sha256
import json

from .aarch64 import need
from .collection_mmu import CHAIN, FINAL, RET, BSD, PAGE, STRICT, high_root, resolve
from .review import checked


@dataclass(frozen=True)
class Capture:
    folder: str
    report: str
    digest: str
    kernel: str
    selected: str
    task_base: int


LATEST = Capture('test-nmw420yp', 'result.json',
                 'b7cab2b432546e20ebc712a754d7b67356a3d5936124f9f13a0965719329608f', STRICT[2],
                 '975d8390cc1de2877957557e5248301f681830e840fec229849b0f099dc34b04', 0x128526000)
INITIAL = Capture('test-vh31_rc_', 'failure.json',
                  'afc058fad71190b0b99bc33aa0b5b16036cb600a40fd265dcb61dfc8eb5731cb', STRICT[2],
                  'f73e8fd50c05a98b7dd558cb0c7e0c1d61d71776d4fe3ea235cf023ed1837360', 0x128523000)
HISTORY = Capture('test-ljj0hj6t', 'result.json',
                  '83b722d4aad7205d297c409075c80b93de83fcb047deeb6e6c17f8370c283fd2',
                  '8b7da3bcbc524d070564c74a03084d75c1ad35ff51c1ea22d12a01f783a60ab8',
                  '53b7ab24f8403e38012b10bce3fc73f9d7b120c894e90ea734bb2e649be842dc', 0x128529000)
ROOT = 0x127801000
VA = 0xfffffff007e19260
PA = 0x108e19260
WORDS = ('policy.cs_system_enforcement_enable', 'policy.cs_process_enforcement_enable',
         'policy.cs_library_val_enable')
PRE = ('_atm_init','cs_begin','cs_resume','_machine_init','_amfi_interface_register',
       '_trust_cache_runtime_init','static_ret',FINAL)
POST = (BSD,'init_fallback','tc_mac_00','tc_query_00','tc_query_00_ret','tc_query_01',
        'tc_query_01_ret','tc_query_02','tc_query_02_ret','tc_mac_00_ret')

FULL_POST = (BSD,'init_fallback','tc_load','tc_parse','tc_signature', *POST[2:],
             'tc_signature_ret','tc_parse_ret','tc_load_ret','tc_reason','tc_reason_ret','tc_signal','_panic')


def ttbr0(value, tcr):
    """Reported ASID and base only, using this capture's TCR.A1, AS and DS."""
    need(tcr == 0x80022a5192511 and not tcr & ((1 << 22) | (1 << 36) | (1 << 59)),
         'different ASID source, size or format')
    need(0 <= value < 1 << 56 and value % PAGE == 0, 'TTBR0 allocation or ASID width')
    base = high_root(value & ((1 << 48)-1))
    return dict(raw=hex(value), asid=value >> 48, base=hex(base))


def transition(stages, rows, task_base):
    """The change is bracketed by two samples, not timestamped to an instruction."""
    need(len(stages) == len(rows) and stages[0] == 'vm_return', 'transition coverage')
    position = stages.index('init_task')
    need(position > 0 and stages[position-1] == 'init_bootstrap', 'unbracketed TTBR0 change')
    old, new = ROOT-PAGE, (1 << 48) | task_base
    need(rows == [old]*position + [new]*(len(stages)-position), 'TTBR0 timing, base or ASID drift')
    return dict(previous=stages[position-1], first_observed=stages[position],
                previous_index=position-1, first_observed_index=position, index_origin='vm_return=0',
                before=ttbr0(old,0x80022a5192511), after=ttbr0(new,0x80022a5192511))


def fragment(item, length, address, code, slots):
    page, = item['pages']
    raw = bytes.fromhex(item['raw'])
    need(len(raw) == page['size'] == length and sha256(raw).hexdigest() == item['sha256'],
         'selected TTBR1 scalar digest or size')
    need(int(page['va'],16) == address, 'unexpected TTBR1 scalar address')
    mode = resolve(ROOT,page,code,slots)
    return page, mode, int.from_bytes(raw,'little')


def observe(words, slots):
    need(set(words) == set(WORDS), 'incomplete policy group')
    modes, paths = set(), set()
    for offset, key in enumerate(WORDS):
        page, mode, value = fragment(words[key],4,VA+4*offset,False,slots)
        need(value == 1 and int(page['pa'],16) == PA+4*offset and len(page['path']) == 3,
             'strict policy observation drift')
        modes.add(mode)
        paths.add(tuple((int(a,16), int(d,16)) for a,d in page['path']))
    need(len(modes) == len(paths) == 1, 'inconsistent scalar permissions')
    return modes.pop(), paths.pop()


def controls(values, measured, missing):
    if not measured:
        need(not values, 'unexpected historical policy evidence')
        return dict(sampled=False, reason='no policy words or matching observed page', values=None)
    post = POST if missing else FULL_POST
    need(tuple(values) == PRE+post, 'policy stop coverage')
    a, b = values[FINAL][1], values[BSD][1]
    need(a[:-1] == b[:-1] and a[-1][0] == b[-1][0] and
         a[-1][1] ^ b[-1][1] == 128 and b[-1][1] & 128, 'expected only the AP transition')
    need(all(values[s] == ('RW_XN', a) for s in PRE) and all(values[s] == ('RO_XN', b) for s in post),
         'policy mapping drift across stops')
    return dict(sampled=True, complete_groups=len(values), observed_values=[1,1,1], rw_xn=list(PRE),
                ro_xn=list(post), names=list(WORDS), va=[hex(VA+4*i) for i in range(3)],
                pa=[hex(PA+4*i) for i in range(3)], last_rw=FINAL, first_ro=BSD,
                descriptor_slot=hex(a[-1][0]), leaf_before=hex(a[-1][1]), leaf_after=hex(b[-1][1]),
                sampled_at_finalize_return=False)


def review(pin):
    base = CHAIN/pin.folder
    report = json.loads(checked(base/pin.report, pin.digest))
    missing = pin.report == 'failure.json'
    measured = pin.kernel == STRICT[2]
    need(report['kernel_sha256'] == pin.kernel and report['physical_handoff'] == 'HOLD'
         and report['boot_demonstrated'] is False and report['advance']['stop'] == BSD, 'capture scope')
    if missing:
        need('files' not in report and report['status'] == 'HOLD' and
             not (base/'_panic-translations.json').exists(), 'incomplete evidence scope')
    receipts = {}

    def read(tag):
        path = base/(tag+'.json')
        need(path.resolve() == path and path.parent == base, 'capture path')
        data = path.read_bytes()
        digest = receipts[path.name] = sha256(data).hexdigest()
        if not missing:
            need(report['files'][path.name] == digest, 'reported file changed')
        return json.loads(data)

    layout = read('layout')
    need(layout['command_line'] == '-noprogress vc-text=1 -v use_contiguous_hint=0 offline-apfs-load=1 rd=md0'
         and layout['window'] == 768 << 20 and int(layout['top_pa'],16) == ROOT-PAGE and
         PA == int(layout['kernel_pa'],16)+VA-int(layout['kernel_base'],16), 'recovery layout')
    advance = read('advance')
    need(advance == report['advance'], 'advance mismatch')
    pre, root = advance['stages'], read('root-stages')['stages']
    stages = pre+root
    need(len(set(stages)) == len(stages) and pre[-1] == BSD and
         root[-1] == ('tc_mac_00_ret' if missing else '_panic'), 'captured interval')
    states, observations, panic = [], {}, None
    for i, stage in enumerate(stages + (['_panic'] if missing else [])):
        reg = read(stage)
        tcr, low, high = (int(reg[key],16) for key in ('TCR_EL1','TTBR0_EL1','TTBR1_EL1'))
        need(high == ROOT and int(reg['cpsr'],16) & 15 == (5 if stage == 'sync_sp0' else 4)
             and int(reg['SCTLR'],16) == 0xfc54793d, 'EL1 context')
        ttbr0(low,tcr)
        if missing and stage == '_panic':
            # Not included in root-stages. There is no saved translation to replay.
            need(low == states[-1], 'unpaired register change')
            continue
        states.append(low)
        record, slots = read(stage+'-translations'), {}
        need(int(record['root'],16) == ROOT, 'wrong TTBR1 witness')
        rows = record['reads']
        pc, pc_mode, _ = fragment(rows['pc'],4,int(reg['pc'],16),True,slots)
        if stage == '_panic':
            panic = dict(kernel_pc=pc['va'], physical=pc['pa'], permissions=pc_mode,
                         level=len(pc['path']))
        root_item = rows['_cpu_ttep']
        _, mode, live = fragment(root_item,8,int(root_item['pages'][0]['va'],16),False,slots)
        need(live == ROOT and mode == ('RO_XN' if i >= stages.index(RET) else 'RW_XN'),
             'kernel root witness')
        words = {k:v for k,v in rows.items() if k.startswith('policy.cs_')}
        # Merely inspect the page metadata of other TTBR1 observations. Never
        # infer a historical scalar from the same address in a different image.
        for key,item in rows.items():
            for part in item['pages']:
                va, pa = int(part['va'],16), int(part['pa'],16)
                need(va >> 39 == (1 << 25)-1, 'not an upper address')
                if va//PAGE == VA//PAGE or pa//PAGE == PA//PAGE:
                    need(measured and key in WORDS, 'review newly sampled adjacent page')
        if words:
            observations[stage] = observe(words,slots)
    selected = sha256(json.dumps(receipts,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    need(selected == pin.selected, 'selected evidence manifest drift')
    return dict(folder=pin.folder, kernel_sha256=pin.kernel, report=pin.report, report_sha256=pin.digest,
                selected_sha256=selected, selected_files=len(receipts), original_manifest=not missing,
                ordered_register_translation_pairs=len(stages), last_paired=stages[-1],
                panic_registers=True, panic_translation=panic, ttbr1=hex(ROOT),
                lower_register_only=transition(stages,states,pin.task_base),
                policy=controls(observations,measured,missing))


def report():
    return dict(scope='RECOVERY_SAVED_KERNEL_OBSERVATIONS_ONLY', latest=review(LATEST), history=review(HISTORY),
                incomplete=review(INITIAL), ttbr0_walk_performed=False, user_execution_proven=False,
                runtime_policy_decision_proven=False, physical_handoff='HOLD', pid1='HOLD')


if __name__ == '__main__':
    print(json.dumps(report(), sort_keys=True, indent=2))
