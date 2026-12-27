"""Compare two independently pinned ArmVirt filesets without loading either guest.

Only symbol offsets and counts are published. This is a consistency test on
previously checked maps and Mach-O inputs, never an ABI or trust assertion.
"""
import argparse
from collections import Counter
import json
from pathlib import Path

from . import measured as f
from .derive import canonical, need
from platform_lab import loader_trace, policy_sample, startup_trace, trust_trace

p = f.m.p
WATCH = frozenset((*loader_trace.NAMES, *policy_sample.NAMES, *startup_trace.NAMES,
                   *trust_trace.NAMES, '_panic', '__start', '_arm_init', '_arm_vm_init', '_start_first_cpu'))


def mappings(left, right):
    """Classify each named target independently. No blanket slide is valid."""
    def rest(x):
        return {k: v for k, v in x.items() if k not in ('inputs', 'functions')}

    for table, layout in ((left, f.ORIGINAL), (right, f.DELAYED)):
        need(table['inputs'] == dict(kernelcache_sha256=p.sec.KC_SHA, entry=p.cc.KERNEL,
                                     native_sha256=layout.build.noctf), 'map input mismatch')
    need(canonical(rest(left)) == canonical(rest(right)), 'stock or data mapping changed')
    a, b = left['functions'], right['functions']
    need(a.keys() == b.keys() and len(left['data']) == 287 and len(left['missing']) == 139,
         'target inventory differs')
    delta = {}
    for key, before in a.items():
        after = b[key]
        need(before['how'] == 'symbol' and canonical(dict(before, native=after['native'])) == canonical(after),
             'function metadata drift')
        delta[key] = int(after['native'], 16) - int(before['native'], 16)
    count = Counter(delta.values())
    need(count == {0: 347, 32: 3083} and
         canonical(delta) == '432bb37e4ac5be4901510971c1f2f880394cd15fd6c315c44667d406e7033669',
         'function placement drift')
    return dict(functions=len(delta), same_address=count[0], plus_32_bytes=count[32],
                data_unchanged=len(left['data']), unselected_misses=len(left['missing']),
                deltas_sha256=canonical(delta))


def inspect(root, layout):
    folder = root / 'apfs'
    path = folder/'kernel.macho'
    raw = p.fi._read(path)
    info = f.provenance(path, raw, profile=layout)
    kc = p.sec.Mach(raw, 0, 12)
    kernel = p.sec.Mach(raw, kc.files[p.cc.KERNEL][1], 2)
    syms = p.abi.named(kernel, WATCH)
    meta = dict(sha256=layout.apfs, image_base=hex(p.cc.LINK), strict_measurement=info)
    startup = startup_trace.Startup(raw, meta, syms)
    probe = trust_trace.Probe(raw, meta, syms)
    need(probe.loader is not None and len(startup.sites) == 9, 'missing EL1 observers')
    pcs = loader_trace.COLD_CALLERS if layout is f.DELAYED else loader_trace.ORIGINAL_CALLERS
    need(tuple(syms[caller]+off for _, caller, off in loader_trace.CALLS.values()) == pcs,
         'activation sites disagree with resolved instructions')
    mapping = p._json(folder/'kernel.map.json', layout.mapping)
    return (mapping, syms, p._json(root/'review.json', layout.proofs['review.json']),
            dict(run=layout.build.run, fileset=layout.apfs, mapping=layout.mapping, callback=hex(startup.callback),
                 panic=hex(probe.site.panic), callsite_sha256=probe.site.code, entry=hex(syms['__start']),
                 arm_init=hex(syms['_arm_init']), arm_vm_init=hex(syms['_arm_vm_init'])))


def compare(original, delayed):
    left, a, old, old_sites = inspect(original, f.ORIGINAL)
    right, b, new, new_sites = inspect(delayed, f.DELAYED)
    need(canonical(old['inputs']) == canonical(new['inputs']), 'closure or consumer drift')
    delta = {k: b[k]-a[k] for k in WATCH}
    need(Counter(delta.values()) == {0: 18, 32: 23}, 'observer symbols drift')
    stages = {}
    for role in p.ROOTS:
        before = dict(old['filesets'][role])
        after = dict(new['filesets'][role])
        cold = after['kernel_policy'].pop('cold_start')
        need(cold['text_sha256'] == new['cold_start']['text_sha256'] and
             cold['linked_sha256'] != new['cold_start']['linked_sha256'], 'unverified entry relocation')
        for k in ('mapping_sha256', 'sha256'):
            need(before.pop(k) != after.pop(k), 'repeated old digest')
        split = before.pop('split_records'), after.pop('split_records')
        need(split == (444004, 444006) and canonical(before) == canonical(after),
             'unexpected companion layout drift')
        stages[role] = dict(split_records=split, chain_slots=after['chain_slots'],
                            retargeted=after['kext_retargeted'], cold=cold)
    return dict(status='HOLD', scope='STATIC_RELOCATION_ONLY', original=old_sites, delayed=new_sites,
                mapping=mappings(left, right), symbols=len(WATCH), observer_delta_bytes=delta,
                loader_direct_calls_per_image=len(loader_trace.CALLS), stages=stages, static_holds=f.HOLDS,
                physical_handoff='HOLD', pid1='HOLD', runtime_abi='NOT_TESTED', user_space_authorized=False)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ('original', 'delayed'):
        cli.add_argument('--'+key, type=Path, required=True)
    args = cli.parse_args()
    try:
        report = compare(args.original, args.delayed)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
        print(json.dumps(dict(status='INVALID_EVIDENCE', reason=str(exc))))
        return 1
    print(f.m.rendered(report), end='')
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
