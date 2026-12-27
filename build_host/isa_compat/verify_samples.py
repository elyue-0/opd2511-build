"""Explicit, fail-closed archive replay. No auto-discovery or substituted samples."""
import json
from .aarch64 import DYLD, INIT, need
from .review import review


def verify(result):
    need(result['status'] == 'STATIC_ISA_INVENTORY_ONLY' and
         result['pid1'] == result['physical_handoff'] == 'HOLD' and
         result['guest_executed'] is result['compatibility_proven'] is False, 'scope')
    android = result['android']
    fields = set(android['common'])
    need({'paca','pacg','bti','atomics','lrcpc','ecv','dit','sve','sme'} <= fields and
         fields.isdisjoint({'mte','mte3','poe'}) and
         all(android['compiled_options']['CONFIG_ARM64_'+k] for k in ('MTE','POE')), 'Android evidence')
    need(result['xnu']['b8_field_values'] == {'ECV':2, 'LSE2':1, 'AdvSIMD':1, 'DIT':1}, 'B8 evidence')
    dyld, launchd = (result['images'][path] for path in (DYLD, INIT))
    for row, words, funcs, stubs, direct, all_starts, unknown in (
            (dyld,170383,3383,0,97661,167967,65), (launchd,96709,1475,572,36806,93175,16)):
        need(row['function_starts'] == funcs and row['stubs'] == stubs and
             row['from_entry']['words'] == direct and row['from_all_starts']['words'] == all_starts and
             row['all_words']['words'] == words == all_starts+row['unclassified_reachability']['words']
             and row['all_words']['classes']['decode_unknown'] == unknown, 'coverage drift')
        need(row['prefix']['comparison'] == {'android_disclosed':['paca'], 'android_not_disclosed':[],
                                             'no_mapping':[]}, 'prefix comparison')
    need(dyld['prefix']['classes'] == {'A64_base':20, 'PAuth_hint':1} and
         dyld['prefix']['stop'] == 'cbnz', 'dyld entry')
    need(launchd['prefix']['classes'] == {'A64_base':12, 'PAuth_hint':1, 'PAuth_transfer':1} and
         launchd['prefix']['stop'] == 'braa', 'launchd entry')
    classes = dyld['from_all_starts']['classes']
    need(all(classes[k] == n for k,n in {'FEAT_MTE':17, 'FEAT_S1POE2':206, 'TINDEX':284,
         'opaque_system_register':664, 'decode_unknown':9}.items()), 'dyld feature inventory')
    need(all(k not in classes and dyld['unclassified_reachability']['classes'][k] == n
             for k,n in [('FEAT_SVE',5),('FEAT_LSUI',1),('FEAT_CMPBR',1)]), 'residual coverage')
    need(launchd['from_all_starts']['classes']['decode_unknown'] == 1 and
         not launchd['from_all_starts']['comparison']['android_not_disclosed'], 'launchd coverage')


if __name__ == '__main__':
    report = review()
    verify(report)
    print(json.dumps(report, sort_keys=True, indent=2))
