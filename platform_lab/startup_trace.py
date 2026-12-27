"""Observe a single cold ArmVirt startup, without supplying any trust data.

The only inputs from XNU are symbol-backed scalars, direct call sites, two
constant DT strings and the normal public API return registers. Kdebug bytes
are captured by the existing RAM log observer while the buffer is open.
"""
from hashlib import sha256
from .trust_trace import STATE, check_abi, require

PIN = '8b7da3bcbc524d070564c74a03084d75c1ad35ff51c1ea22d12a01f783a60ab8'
CODE = {
    '_kdebug_init':'7608812b1c7a48aa19296c354442d1aaec1562d88b0b52442e0c82d173c0cea1',
    '_kdebug_trace_start':'39184c63526e053c2c5549b6793fe1528920b8a991637e1361837874ace7552b',
    '_trust_cache_runtime_init':'dced6a5b00d93bba03bddccdc2ede130ecd3347a549b48397ff36a4bd867d5ff',
    '_load_static_trust_cache':'997bb7042788e9812f124cb26a0a5ad494e8187b92124264b667bbbe88288344',
}
CALLS = {
    'dt_entry':(0x54,'_SecureDTLookupEntry',b'chosen/memory-map\0'),
    'dt_property':(0x74,'_SecureDTGetProperty',b'TrustCache\0'),
}
KD = {'_kd_early_index':4, '_kd_early_done':1, '_kd_early_overflow':1}
ORDER = ('_atm_init','kd_init','kd_begin','kd_resume','_machine_init',
         '_amfi_interface_register','_trust_cache_runtime_init','static_begin',
         'dt_entry','dt_entry_ret','dt_property','dt_property_ret','static_ret',
         '_arm_vm_prot_finalize','_bsd_init')
ADDED = frozenset(k for k in ORDER if not k.startswith('_'))
NAMES = tuple(dict.fromkeys((*CODE,*STATE,'_trust_cache_rt_storage',*KD,
                             *(row[1] for row in CALLS.values()), *(s for s in ORDER if s not in ADDED))))


def relative_target(insn, pc):
    require(len(insn) == 4, 'short branch')
    word = int.from_bytes(insn,'little')
    require(word >> 26 == 0x25, 'direct call required')
    return pc + 4*(((word & 0x3ffffff) ^ 0x2000000) - 0x2000000)


def selected(stages, measured=False):
    expected, remove = ORDER, ADDED
    if measured:
        from . import policy_sample as strict
        expected = strict.order(ORDER)
        remove = ADDED.union(strict.SITES)
    sequence = [s for s in stages if s in expected]
    require(sequence == list(expected), 'startup sequence ' + str(sequence))
    require(measured or not {'cs_begin','cs_resume'}.intersection(stages), 'unexpected policy stops')
    return [s for s in stages if s not in remove]


def scalar(mem, symbols, widths):
    return {k[1:]:int.from_bytes(mem.read(symbols[k], n, 'startup.'+k[1:]),'little')
            for k,n in widths.items()}


def counts(mem, symbols):
    row = scalar(mem,symbols,STATE)
    runtime = row.pop('trust_cache_rt')
    require(runtime in (0,symbols['_trust_cache_rt_storage']), 'unrecognized runtime pointer')
    row['runtime_bound'] = runtime != 0
    require(row['trust_cache_static_init'] in (0,1) and row['trust_cache_static_loaded'] in (0,1),
            'unexpected startup booleans')
    return row


class Startup:
    def __init__(self, data, meta, symbols):
        self.symbols = symbols
        self.base = int(meta['image_base'],16)
        self.limit = self.base + len(data)
        self.measured = 'strict_measurement' in meta
        pin, names, code, self.order = PIN, NAMES, CODE, ORDER
        if self.measured:
            from . import policy_sample as strict
            pin, code, self.callback = strict.profile(meta)
            names, self.order = NAMES + strict.NAMES, strict.order(ORDER)
        require(meta['sha256'] == pin and sha256(data).hexdigest() == pin and
                all(k in symbols and self.base <= symbols[k] < self.limit-8 for k in names),
                'expected unmodified recovery fileset and symbols')
        require(len(set(symbols[k] for k in names)) == len(names), 'ambiguous startup symbol')
        at = lambda k:symbols[k]-self.base
        for k,pin in code.items():
            require(sha256(data[at(k):at(k)+512]).hexdigest()==pin, 'unexpected text for '+k)
        base = symbols['_load_static_trust_cache']
        self.sites = {'kd_init':symbols['_kdebug_init'],'kd_begin':symbols['_kdebug_trace_start'],
                      'kd_resume':symbols['_kdebug_init']+0x134, 'static_begin':base}
        if self.measured:
            strict.initial(data, meta, symbols)
            self.sites['cs_begin'] = symbols['_cs_init']
        for name,(delta,callee,_) in CALLS.items():
            pc = base + delta
            self.sites[name] = pc
            self.sites[name+'_ret'] = pc+4
            i = pc - self.base
            require(relative_target(data[i:i+4],pc) == symbols[callee], 'DT call target')
        i = at('_kdebug_init')+0x130
        require(relative_target(data[i:i+4],self.base+i)==self.sites['kd_begin'], 'early trace call')
        require(len(set(self.sites.values()))==len(self.sites), 'duplicate startup site')
        self.seen = {}
        self.stacks = {}

    def stop(self, stage, regs, text, mem):
        if stage not in self.order:
            return
        require(stage not in self.seen, 'duplicate startup stop')
        check_abi(text,regs)
        require(regs['pc'] == (self.symbols[stage] if stage.startswith('_') else self.sites[stage]),
                'unexpected startup PC')
        row = self.seen[stage] = {}
        if self.measured:
            from . import policy_sample as strict
            strict.event(self,stage,regs,mem,row)
            if stage in strict.SITES:
                return
        if stage in ORDER[:5]:
            row.update(scalar(mem,self.symbols,KD))
            if stage == 'kd_begin':
                require(regs['x30'] == self.sites['kd_resume'], 'early trace caller')
                self.stacks['kd'] = regs['sp']
                row['w0'] = regs['x0'] & 0xffffffff
            if stage == 'kd_resume':
                require(regs['sp'] == self.stacks['kd'], 'kdebug caller stack')
            return
        row.update(counts(mem,self.symbols))
        if stage == 'static_begin':
            lr = regs['x30']
            require(self.base <= lr < self.limit and lr % 4 == 0 and lr not in self.sites.values(),
                    'static loader caller range')
            self.sites['static_ret'] = lr
            self.stacks['static'] = regs['sp']
        if stage in CALLS:
            _,target,expected = CALLS[stage]
            pc = regs['pc']
            require(relative_target(mem.read(pc,4,'startup.call'),pc) == self.symbols[target],
                    'live DT call')
            arg = regs['x1']
            require(self.base <= arg <= self.limit-len(expected) and
                    mem.read(arg,len(expected),'startup.name') == expected,'DT call string')
            self.stacks[stage] = regs['sp']
            row.update(name=expected[:-1].decode('ascii'), callee=target)
        if stage.endswith('_ret'):
            source = stage[:-4]
            require(self.stacks[source] == regs['sp'], 'startup return stack')
            if source in CALLS:
                row['w0'] = regs['x0'] & 0xffffffff

    def arm(self, stage, watch):
        if self.measured and stage == 'cs_begin':
            pc = self.sites['cs_resume']
            require(pc not in watch, 'policy return observer collision')
            watch[pc] = 'cs_resume'
        if stage == 'static_begin':
            pc = self.sites['static_ret']
            require(pc not in watch, 'return observer collision')
            watch[pc] = 'static_ret'

    def report(self, stages):
        selected(stages,self.measured)
        require(tuple(self.seen) == self.order, 'incomplete startup observations')
        return dict(stops=self.seen, device_tree_changed=False, supplied_cache=False,
                    scope='ArmVirt startup observations on the pinned recovery fileset only')
