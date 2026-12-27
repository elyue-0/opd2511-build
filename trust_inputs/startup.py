"""Join the pinned cold DT observation to the EL1 exec results, with no guest changes."""
from hashlib import sha256
import json
import re
import struct

from platform_lab import startup_trace as startup
from trust_inputs import lookups as lookup, runtime
from trust_inputs.materials import check, read

pid1 = runtime.pid1
HEADER = '4778156e16addc5cd631be849e6cb72c2eed7c6de6346e3638e5e5756a31e37c'
COUNTS = ('num_engineering_trust_caches','num_loadable_trust_caches','num_static_trust_caches')


def sequence(document):
    stages = document['advance']['stages']
    startup.selected(stages)
    profile = document['startup_trace']
    seen = profile['stops']
    check(profile['device_tree_changed'] is False and profile['supplied_cache'] is False
          and set(seen) == set(startup.ORDER), 'unsupported startup observation')
    rows = []
    for name in startup.ORDER[5:]:
        row = seen[name]
        initial = startup.ORDER.index(name) < startup.ORDER.index('dt_entry')
        check(all(type(row[key]) is int and row[key] == 0 for key in COUNTS) and
              row['trust_cache_static_loaded'] == 0 and row['runtime_bound'] is True and
              row['trust_cache_static_init'] == int(not initial), 'cache state drift at '+name)
        rows.append(name)
    check(seen['dt_entry']['name'] == 'chosen/memory-map' and seen['dt_property']['name'] == 'TrustCache'
          and seen['dt_entry_ret']['w0'] == 1 and seen['dt_property_ret']['w0'] == 0xffffffff,
          'SecureDT call outcome')
    terminal = {key:0 for key in COUNTS}
    terminal.update(trust_cache_static_init=1,trust_cache_static_loaded=0,runtime_storage_bound=True)
    samples = document['root_follow']['samples']
    panic = samples['_panic']['trust']
    check(terminal == samples['init_fallback']['trust']['state'] == panic['state'] and
          panic['calls'] == {'mac':2,'query':6} and panic['reason']['namespace']==9 and
          panic['reason']['code']==8 and panic['exec']['ip_mac_return']==1,
          'later EL1 state differs')
    return rows


def logs(raw, syms):
    before = runtime.early(raw,'_trust_cache_runtime_init',syms)
    for stage in ('static_begin','dt_entry','dt_entry_ret','dt_property','dt_property_ret'):
        check(runtime.early(raw,stage,syms) == before, 'message cursor advanced before property result')
    after = runtime.early(raw,'static_ret',syms)
    check(after.startswith(before) and re.fullmatch(rb'\[ *[0-9]+\.[0-9]+\]: ' +
          re.escape(runtime.EMPTY)+rb'\n', after[len(before):]) and runtime.EMPTY not in before,
          'static loading log interval')
    bsd = runtime.early(raw,'_IOKitBSDInit',syms)
    check(bsd.startswith(after), 'lost static load record')
    _, first = pid1.snapshot('init_fallback',raw,syms)
    _, last = pid1.snapshot('_panic',raw,syms)
    log = runtime.transition(before,bsd,first,last)
    check(len(log)==last[0], 'incomplete contiguous message ring')
    return dict(before=len(before),after=len(after),at_panic=len(log),sha256=sha256(log).hexdigest())


def guest(document, raw):
    check(document['kernel_sha256'] == startup.PIN and document['timebase']=='native19'
          and document['physical_handoff']=='HOLD' and document['boot_demonstrated'] is False
          and document['synthetic_fixture'] is False and document['secure_dt_input_match'] is True
          and document['root_follow']['stop']=='_panic' and document['guest_ram_bytes']==4<<30,
          'expected original recovery observation')
    disk = document['ram_fixture']
    tree = raw('qemu.adt')
    mapping = pid1.parse_adt(tree)['/chosen/memory-map']
    check(sha256(tree).hexdigest() == document['adt_va_sha256'] and
          disk['sha256']==pid1.ram.RESTORE and mapping=={
              'RAMDisk':struct.pack('<QQ',int(disk['pa'],16),disk['size'])}, 'DT evidence')
    checked = sequence(document)
    message = logs(raw,json.loads(raw('symbols.json')))
    return dict(memory_map_keys=sorted(mapping), entry_status=1, property_status=-1,
                static_loader_returned=True, observed_population=0,
                cache_state_samples=checked+['init_fallback','_panic'], ring=message)


def review():
    path = lookup.LAB/'check-devices/xnu/pexpert/pexpert/device_tree.h'
    header = read(path,1<<20,HEADER)
    check(b'kError = -1,' in header and b'kSuccess = 1' in header, 'SecureDT ABI')
    folder = lookup.STARTUP_CAPTURE
    d = json.loads(read(folder/'result.json',1<<20,lookup.STARTUP_TRACE))
    def raw(name):
        return read(folder/name,8<<20,d['files'][name])
    early = guest(d,raw)
    later = lookup.review(startup=True)
    check(later['trace_sha256']==lookup.STARTUP_TRACE, 'mixed guest sessions')
    return dict(status='HOLD_EXEC_POLICY', startup=early, later=later, guest_started=False,
                independent_boot_permission=False, el0_launchd_observed=False,
                scope='One pinned ArmVirt observation. The missing property is measured. '
                      'No claim that provision of a cache would satisfy all execution policies.')


if __name__=='__main__':
    print(json.dumps(review(),sort_keys=True,indent=2))
