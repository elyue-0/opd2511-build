"""Review the pinned strict recovery observation. No guest, key or image input.

This is an index over an authenticated observation. It is complementary to
chain.verify_saved, which replays image bytes, PC checks and TTBR1 walks.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from . import measured as f
from .derive import ROOT, canonical, checked, need
from platform_lab import loader_trace as loader, policy_sample as policy
from platform_lab.startup_trace import ORDER, selected

CAPTURE = 'test-nmw420yp'
RESULT = 'b7cab2b432546e20ebc712a754d7b67356a3d5936124f9f13a0965719329608f'
COLD_CAPTURE = 'test-l987301d'
COLD_RESULT = '25256dc0b7ccf5d1d979309978c2a23cd1a3876109327ce7c6730ce1b9f7a5c9'
VOLUME = 'bf50583775b5617c9e9c18760625f01b0a0410a424cd9dd72e5453ec3f5e21f7'
STATE = dict(num_engineering_trust_caches=0, num_static_trust_caches=0,
             num_loadable_trust_caches=0, trust_cache_static_init=1, trust_cache_static_loaded=0)
POLICY = {key[1:]:1 for key in policy.FLAGS}


def same(x,y):
    return canonical(x) == canonical(y)


def scope(r, profile=None):
    # The shared aperture verifier has already authenticated the kernel.
    # review() supplies the independently pinned capture profile explicitly.
    if profile is None:
        profile = f.select(r['kernel_sha256'])
    need(profile is f.ORIGINAL or profile is f.DELAYED, 'unregistered recovery')
    cold = profile is f.DELAYED
    need(r['kernel_sha256'] == profile.apfs and r['strict_measurement'] == dict(
        scope='ARMVIRT_STRICT_MEASUREMENT_ONLY', run_id=profile.build.run, attempt=1,
        review_sha256=profile.proofs['review.json'], map_sha256=profile.mapping, static_holds=f.HOLDS,
        physical_handoff='HOLD', user_space_authorized=False), 'wrong layout or disposition')
    need(r['status'] == r['advance']['status'] == 'QEMU_BSD_INIT_ENTRY' and
         r['advance']['stop'] == '_bsd_init' and r['physical_handoff'] == 'HOLD' and
         r['fileset'] is r['uefi_used'] is r['advance']['vm_return_verified'] is True and
         r['synthetic_fixture'] is r['boot_demonstrated'] is False and r['ebs_status'] == '0x0' and
         r['timebase'] == 'native19' and r['cntfrq_hz'] == 19200000, 'non-equivalent guest')
    disk = r['ram_fixture']
    need(disk['sha256'] == VOLUME and disk['size'] == 385875968 and disk['window'] == 768 << 20
         and disk['host_backing'] is disk['md_read_only'] is False, 'wrong input or backing')
    start = r['startup_trace']
    need(start['device_tree_changed'] is start['supplied_cache'] is False, 'startup input changed')
    selected(r['advance']['stages'],measured=True)
    obs = start['stops']
    need(set(obs) == set(policy.order(ORDER)) and obs['cs_resume']['same_sp'] is True and
         obs['cs_begin']['caller'] == hex(policy.COLD_CALLBACK if cold else policy.CALLBACK), 'incomplete callback coverage')
    for stage in policy.PRE_BSD:
        need(same(obs[stage]['policy'],POLICY),'unexpected startup observation')
    need(obs['static_begin']['trust_cache_static_init'] == 0 and
         obs['dt_entry']['name'] == 'chosen/memory-map' and obs['dt_entry_ret']['w0'] == 1 and
         obs['dt_property']['name'] == 'TrustCache' and obs['dt_property_ret']['w0'] == 0xffffffff,
         'different property route')
    for stage in ('dt_entry','dt_entry_ret','dt_property','dt_property_ret','static_ret','_bsd_init'):
        need(obs[stage]['runtime_bound'] is True and
             same({k:obs[stage][k] for k in STATE},STATE),'unexpected trust population')
    tail = r['root_follow']
    need(tail['stop'] == '_panic' and tail['physical_handoff'] == 'HOLD' and
         tail['boot_demonstrated'] is tail['trust_trace']['el0_observed'] is
         tail['trust_trace']['guest_memory_modified_by_observer'] is False and
         tail['root_mounted'] is True, 'unexpected terminal scope')
    samples = tail['samples']
    md = samples['md_mount_ret']['md']
    need(md['w0'] == 0 and md['rootdevice'] == 'md0' and md['rootvp_present'] is True and
         samples['init_root_set']['init']['matches_output'] is True and
         samples['init_root_ret']['init']['w0'] == samples['init_devfs_ret']['init']['w0'] == 0 and
         samples['init_devfs_ret']['init']['path'] == '/dev' and
         samples['init_path_ret']['init']['w0'] == 2 and
         samples['init_fallback']['init']['path'] == '/sbin/launchd', 'incomplete init prefix')
    loader.verify(samples, tail['stages'], cold_stacks=cold)
    for stage in loader.EXPECTED:
        need(same(samples[stage]['trust']['policy'],POLICY), 'unexpected activation observation')
    for stage in ('init_fallback','_panic'):
        need(same(samples[stage]['trust']['state'],dict(STATE,runtime_storage_bound=True)),
             'cache state drift')
    return {**{k:obs[k] for k in policy.PRE_BSD},
            **{k:samples[k]['trust'] for k in loader.EXPECTED}}


def review(folder, profile=f.ORIGINAL):
    need(profile is f.ORIGINAL or profile is f.DELAYED, 'unregistered recovery')
    pin = COLD_RESULT if profile is f.DELAYED else RESULT
    need(folder.is_dir() and not folder.is_symlink() and not (folder/'failure.json').exists(),
         'incomplete or redirected observation')
    report = f.m.p._json(folder/'result.json', pin)
    files = report['files']
    need(len(files) == 730 and set(files) | {'result.json'} == {p.name for p in folder.iterdir()},
         'capture file set')
    for name, file_pin in files.items():
        need(f.m.digest(folder/name) == file_pin,'changed record ' + name)
    samples = scope(report, profile)
    for stage, row in samples.items():
        name = stage+'-translations.json'
        fields = json.loads(checked(folder/name,files[name]))['reads']
        expected = {'policy.'+k for k in POLICY}
        need({k for k in fields if k.startswith('policy.cs_')} == expected,'missing or extra policy fields')
        for key in expected:
            item = fields[key]
            raw = bytes.fromhex(item['raw'])
            need(sha256(raw).hexdigest() == item['sha256'] and len(raw) == 4 and
                 int.from_bytes(raw,'little') == row['policy'][key[7:]], 'policy read mismatch')
    tail = report['root_follow']
    def loader_row(stage):
        return samples[stage]['loader']
    return dict(scope='RECORDED_ARMVIRT_OBSERVATION_ONLY', status='HOLD', run_id=profile.build.run,
                result_sha256=pin, kernel_sha256=profile.apfs, reviewed_static_holds=f.HOLDS,
                files=len(files), bsd_stops=len(report['advance']['stages']), root_stops=len(tail['stages']),
                policy_samples=len(samples), policy_words=3*len(samples), policy_values=POLICY,
                volume_sha256=VOLUME, guest_ram_only=True, apfs_root=True, devfs=True,
                memory_map_lookup=1, trust_cache_property_signed_result=-1, cache_state=STATE,
                launchd_cdhash=loader.CDHASH, trust_queries=[
                    dict(kind=samples[k]['query_type'],w0=samples[k+'_ret']['w0'])
                    for k in ('tc_query_00','tc_query_01','tc_query_02')],
                mac_w0=samples['tc_mac_00_ret']['w0'],
                loader_returns={loader_row(k)['function']:loader_row(k+'_ret')['w0']
                                for k in loader.ROUTE[:3]}, reason=samples['_panic']['reason'],
                observed_signal=loader_row('tc_signal')['signal'], exec_errno_observed=None,
                guarded_entries_unseen=loader_row('_panic')['pending_entry_observers'],
                el0_observed=False, boot_demonstrated=False, physical_handoff='HOLD', pid1='HOLD')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--chain', type=Path, default=ROOT/'chain')
    cli.add_argument('--cold-stacks', action='store_true')
    args = cli.parse_args()
    try:
        result = (review(args.chain / COLD_CAPTURE, f.DELAYED) if args.cold_stacks
                  else review(args.chain / CAPTURE))
    except (ValueError,KeyError,TypeError,IndexError,OSError) as exc:
        print(json.dumps(dict(status='INVALID_EVIDENCE',reason=str(exc))))
        return 1
    print(json.dumps(result,sort_keys=True,indent=2))
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
