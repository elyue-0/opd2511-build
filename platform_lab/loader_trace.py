"""Observe pinned XNU loader failures from original EL1 calls and returns.

Only used for the measured ArmVirt recovery image. No process-memory reads,
stack layout guesses, signature data substitution or guest state changes.
"""
import re

from pid1_trace.reason import kernel_range
from .trust_trace import require, add

# Direct calls independently checked against the loaded bytes. Additional
# code in the activation function can create reasons for other failure paths.
CALLS = {
    'tc_load': ('_load_machfile', '_exec_mach_imgact', 0x314),
    'tc_parse': ('_parse_machfile', '_load_machfile', 0x3f4),
    'tc_signature': ('_load_code_signature', '_parse_machfile', 0x8f0),
    'tc_reason': ('_os_reason_create', '_exec_mach_imgact', 0xdbc),
    'tc_signal': ('_psignal_with_reason', '_exec_mach_imgact', 0xe28),
}
EXCLUDED = {'tc_dylinker': '_load_dylinker', 'tc_process': '_process_signature'}
NAMES = tuple(dict.fromkeys([n for target, caller, _ in CALLS.values() for n in (target,caller)]
                            + list(EXCLUDED.values())))
ROUTE = ('tc_load', 'tc_parse', 'tc_signature', 'tc_signature_ret', 'tc_parse_ret',
         'tc_load_ret', 'tc_reason', 'tc_reason_ret', 'tc_signal')
INTERLEAVED = ('tc_mac_00', 'tc_query_00', 'tc_query_00_ret', 'tc_query_01', 'tc_query_01_ret',
               'tc_query_02', 'tc_query_02_ret', 'tc_mac_00_ret')
EXPECTED = ('init_fallback', *ROUTE[:3], *INTERLEAVED, *ROUTE[3:], '_panic')
CDHASH = 'b779f3aea3d6d43ec86b6df216b576a0af4d8f8c'


class Loader:
    def __init__(self, data, base, symbols):
        self.data, self.base, self.syms = data, base, symbols
        require(all(k in symbols and base <= symbols[k] < base+len(data)-4 for k in NAMES)
                and len({symbols[k] for k in NAMES}) == len(NAMES), 'loader endpoint identity')
        self.seen, self.returns = [], {}
        self.obj = self.proc = None
        for key, (fn, caller, offset) in CALLS.items():
            self.call(key, symbols[caller] + offset, symbols[fn])

    def call(self, key, pc, target):
        from .startup_trace import relative_target
        name, caller, offset = CALLS[key]
        delta = pc - self.syms[caller]
        i = pc - self.base
        require(0 <= i <= len(self.data)-4 and pc % 4 == 0 and
                delta == offset and
                target == self.syms[name], 'unreviewed loader caller')
        code = self.data[i:i+4]
        require(relative_target(code,pc) == target, 'loader direct call')
        return code

    def watch(self, active, key):
        symbol = (CALLS[key][0] if key in CALLS else EXCLUDED[key])
        add(active,self.syms[symbol],key)

    def event(self, stage, regs, hmp, mem, active):
        require(len(self.seen) < len(EXPECTED) and stage == EXPECTED[len(self.seen)],
                'unexpected loader order ' + str(self.seen + [stage]))
        self.seen.append(stage)
        if stage == 'init_fallback':
            self.proc = regs['x0']
            for key in ('tc_load','tc_parse','tc_signature',*EXCLUDED):
                self.watch(active,key)
        elif stage in CALLS:
            lr, pc = regs['x30'], regs['pc']
            require(self.call(stage,lr-4,pc) == mem.read(lr-4,4,'exec.bl'), 'live loader caller')
            row = dict(function=CALLS[stage][0], caller=hex(lr-4))
            if stage == 'tc_signal':
                x2 = re.findall(r'\bX02=([0-9a-fA-F]{16})\b', hmp)
                require(regs['x0'] == self.proc and regs['x1'] & 0xffffffff == 9 and
                        len(x2) == 1 and int(x2[0],16) == regs['x2'] == self.obj,
                        'signal and reason identity')
                row.update(signal=9, same_process=True, same_reason=True)
            else:
                if stage == 'tc_reason':
                    row.update(namespace=regs['x0'] & 0xffffffff, code=regs['x1'])
                self.returns[stage] = lr,regs['sp']
                add(active,lr,stage+'_ret')
            return row
        elif stage in ROUTE and stage.endswith('_ret'):
            key = stage[:-4]
            require(self.returns.pop(key) == (regs['pc'],regs['sp']), 'loader return PC or stack')
            row = dict(same_sp=True)
            if key == 'tc_reason':
                self.obj = regs['x0']
                require(kernel_range(self.obj,48,8), 'reason object class')
                row['object_present'] = True
                self.watch(active, 'tc_signal')
            else:
                row['w0'] = regs['x0'] & 0xffffffff
                if key == 'tc_load':
                    self.watch(active,'tc_reason')
            return row
        elif stage == '_panic':
            require(not self.returns and self.obj == regs['x20'] and self.proc == regs['x24']
                    and all(active.get(self.syms[n]) == k for k,n in EXCLUDED.items()),
                    'terminal loader context or coverage')
            return dict(same_reason=True, same_process=True,
                        pending_entry_observers=list(EXCLUDED.values()))
        return None


# Complete call PC sets, independently resolved from each fileset and
# compared with the live BL reads. Never accept a mix of the two layouts.
ORIGINAL_CALLERS = (0xfffffff00be9f8c0, 0xfffffff00bf4dbec, 0xfffffff00bf4ea6c,
                    0xfffffff00bea0368, 0xfffffff00bea03d4)
COLD_CALLERS = (0xfffffff00be9f8e0, 0xfffffff00bf4dc0c, 0xfffffff00bf4ea8c,
                0xfffffff00bea0388, 0xfffffff00bea03f4)


def verify(rows, stages, *, cold_stacks=False):
    """Only classify the observed strict rejection, never infer execution."""
    require(tuple(stages[stages.index('init_fallback'):]) == EXPECTED, 'strict activation route')
    def trusted(k):
        return rows[k]['trust']
    def loader(k):
        return trusted(k)['loader']
    for label in ('tc_load_ret', 'tc_parse_ret', 'tc_signature_ret'):
        require(loader(label) == dict(same_sp=True,w0=4), 'expected LOAD_FAILURE')
    require(type(cold_stacks) is bool, 'unknown activation profile')
    callers = COLD_CALLERS if cold_stacks else ORIGINAL_CALLERS
    for (key, (function, _, _)), pc in zip(CALLS.items(), callers, strict=True):
        require(loader(key)['function'] == function and loader(key)['caller'] == hex(pc),
                'activation site drift '+key)
    require(loader('tc_reason')['namespace'] == 9 and loader('tc_reason')['code'] == 1 and
            loader('tc_signal')['signal'] == 9 and trusted('_panic')['calls'] == {'mac':1,'query':3},
            'different reason, signal or check count')
    why = trusted('_panic')['reason']
    require(why['namespace'] == 9 and why['code'] == 1 and
            why['code_name'] == 'EXEC_EXIT_REASON_BAD_MACHO' and
            why['evidence'] == 'EL1_stack_and_os_reason' and why['cs_killed_marker'] is False and
            why['description_present'] is False, 'unexpected SIGKILL reason')
    for i in range(3):
        key = f'tc_query_{i:02d}'
        query = trusted(key)
        require(query['cdhash'] == CDHASH and query['query_type'] == i+1 and
                trusted(key+'_ret')['w0'] == 56, 'launchd identity or trust query drift')
    require(trusted('tc_mac_00_ret')['w0'] == 1, 'MAC result drift')
