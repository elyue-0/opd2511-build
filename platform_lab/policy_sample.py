"""Additional passive observations for the measured ArmVirt specimens.

Only the normal XNU startup callback, its return and selected EL1 stops are
sampled. All scalar reads go through the existing checked translation walk.
"""
from hashlib import sha256

from policy_restore.measured import APFS, COLD_APFS, select
from policy_restore.native import FLAGS
from .trust_trace import require

FUNCTIONS = {
    '_kdebug_init': 'c2ac839213dfd52fac4d019bb2906cf701ff153186549d392c8f7fd99327f367',
    '_kdebug_trace_start': '87b2fc24fc82b8ce188de350ed87a38efc911a0ceddfee005a3eabf849c6b5f2',
    '_trust_cache_runtime_init': 'f3ee030253108deced159d7755153feb044305936a08fa581bc292c402622804',
    '_load_static_trust_cache': '536a664e743976f50d5eeb1182a214e2bfeb32446d2f5e5c09484aaca1cbe0eb',
    '_cs_init': '6ee5bfe0f7b07170b0e494991c086b0e5c95d8e9724372c7cea3ba07093a9038',
}
CALLER = '_kernel_startup_initialize_upto'
NAMES = ('_cs_init', CALLER, *FLAGS)
CALLBACK = 0xfffffff00c20e278
BRANCH = bytes.fromhex('11093fd7')  # BLRAA X8, X17 at this build's callback dispatch.
SITES = ('cs_begin', 'cs_resume')
PRE_BSD = ('_atm_init', *SITES, '_machine_init', '_amfi_interface_register',
           '_trust_cache_runtime_init', 'static_ret', '_arm_vm_prot_finalize', '_bsd_init')


COLD_FUNCTIONS = {
    '_kdebug_init': '677fab578dd0aaaf56b563ce63ef93b35be4cb24d7c843b2c36019169a594130',
    '_kdebug_trace_start': 'c52ae052dd752f058c278b51878b3934fe7b31bf6f0e37dbdd63eb98a41ffd3b',
    '_trust_cache_runtime_init': 'aabb87739b6c6a3431daaa0b1625fa825496e1defe0b59f297d027921b9a0325',
    '_load_static_trust_cache': 'd196ec8f197c3c130b9e438abe15ca8fb951946f2b0b97035afd7fa93e6d5932',
    '_cs_init': FUNCTIONS['_cs_init'],
}
COLD_CALLBACK = 0xfffffff00c20e298


def profile(meta):
    layout = select(meta['sha256'])
    info = meta['strict_measurement']
    require(info['run_id'] == layout.build.run and info['review_sha256'] == layout.proofs['review.json']
            and info['map_sha256'] == layout.mapping and info['physical_handoff'] == 'HOLD'
            and info['user_space_authorized'] is False, 'mixed strict observation')
    if layout.apfs == COLD_APFS:
        return layout.apfs, COLD_FUNCTIONS, COLD_CALLBACK
    return layout.apfs, FUNCTIONS, CALLBACK


def initial(data, meta, symbols):
    base = int(meta['image_base'], 16)
    pin, _, callback = profile(meta)
    require(sha256(data).hexdigest() == pin, 'unreviewed collection for policy measurements')
    require(symbols[CALLER] + 0xc4 == callback and
            data[callback-base:callback-base+4] == BRANCH, 'unexpected dispatch')
    positions = [symbols[k] for k in FLAGS]
    require(positions == [0xfffffff007e19260, 0xfffffff007e19264, 0xfffffff007e19268] and
            all(data[i-base:i-base+4] == b'\1\0\0\0' for i in positions), 'policy symbol drift')


def sample(mem, symbols):
    row = {}
    for key in FLAGS:
        raw = mem.read(symbols[key], 4, 'policy.' + key[1:])
        require(len(raw) == 4, 'incomplete policy scalar')
        row[key[1:]] = int.from_bytes(raw,'little')
    # Never describe the strict run as validated if runtime disagrees.
    require(list(row.values()) == [1, 1, 1], 'runtime policy differs from strict initializers')
    return row


def event(owner, stage, regs, mem, row):
    if stage in PRE_BSD:
        row['policy'] = sample(mem, owner.symbols)
    if stage == 'cs_begin':
        lr = regs['x30']
        require(lr == owner.callback + 4 and lr not in owner.sites.values() and
                mem.read(lr - 4, 4, 'policy.dispatch') == BRANCH, 'startup callback caller')
        owner.stacks['cs'] = regs['sp']
        owner.sites['cs_resume'] = lr
        row['caller'] = hex(lr - 4)
    elif stage == 'cs_resume':
        require(owner.stacks.get('cs') == regs['sp'], 'startup callback stack')
        row['same_sp'] = True


def order(regular):
    # KTRACE is initialized before CODESIGNING, both before machine_init.
    return (*regular[:4], *SITES, *regular[4:])
