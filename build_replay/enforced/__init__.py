"""Fail-closed contracts for a fresh, compile-only, enforced XNU build."""
from hashlib import sha256
import importlib
import inspect
import json
from pathlib import Path
import re
import sys

from build_replay.catalog import ROOT, digest, jsonsha, object_actions, require
from build_replay.plan import git
from build_replay.runner import HISTORICAL_ROOT, PROFILE
from build_replay.source_inputs import SOURCES
from m1 import pseudo

# Match the import environment of the historical entry point. No source edits.
sys.path.insert(0, str(ROOT / 'm1'))
from m1 import link
from minimal import b35

HERE = Path(__file__).resolve().parent
TREES = 'c42882eb21590f9a8b36143ea72a65734f2f2ae2c2b8f1f1decc4a943255966a'
ACTIONS = '888e1cad9a00a4c8b5a77fa0007fd59d3d8c374e57649d34d1c03168f6f0ead0'
CONFIG = '104775ee6f8994408be73509d2b4ffb1859141c1c35d67da1f7b8e4d2f486b70'
DERIVED = '36e140341bb13f6b5e8800b29ce889e951c52228f26e6785852ad2818d6cd3ef'
PATCHES = '8bba885b83c52ace04e39bf24db9637b1eeb25f1b7add623ac221fe8dc871aad'
TABLE = '4c62e80f6c4b4c0fbdb304411e8469dfa8187ed3f142c68fe308b618d5d52471'
ENFORCED = 'fe0cdfa03a30830a33c18b3b25f8201c5e4827914cef453721de35228387158e'
OBJ = 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
PINS = ('ArmCpu', 'ArmDTPlatform', 'corecrypto-2023', 'libpthread')
REFERENCES = ('xnu', 'libplatform', 'libdispatch', 'AvailabilityVersions')
HOOKS = {'_armcpu_sleep_last_cpu_off_rc', '_armcpu_sleep_stats', '_armcpu_smp_fail',
         '_armcpu_smp_psci_rc', '_armcpu_smp_step', '_corecrypto_kext_start'}


def checkout(revision):
    require(re.fullmatch('[0-9a-f]{40}', revision) and git('rev-parse', 'HEAD').decode().strip() == revision,
            'checkout revision mismatch')
    require(sha256(git('ls-tree', 'HEAD', *SOURCES, 'm1')).hexdigest() == TREES,
            'frozen build inputs changed')
    contracts = ('policy_restore/__init__.py', 'policy_restore/configure.py', 'policy_restore/derive.py',
                 'policy_restore/native.py', 'policy_restore/restored.json', 'offline/stack_abi.py',
                 'offline/check_candidate.py', 'offline/check_security_kc.py')
    require(sha256(git('ls-tree', '-r', 'HEAD', '--', *contracts)).hexdigest() ==
            '183bf24295e016821bb90d15e7fcc8a11e420c59c93f2192b5edc4580817287d',
            'policy or binary audit modules changed')
    require(not git('status', '--porcelain', '--untracked-files=all'), 'dirty orchestration checkout')


def policy_module():
    native = importlib.import_module('policy_restore.native')
    path = ROOT / 'policy_restore/native.py'
    require(Path(native.__file__).resolve() == path and not path.is_symlink(), 'unexpected policy module')
    for name, arity in (('prepare', 3), ('verify', 2)):
        inspect.signature(getattr(native, name)).bind(*[None] * arity, report={})
    return native


def policy_step(native, source, obj, report, *, upstream=None):
    preparing = upstream is not None
    if preparing:
        require('policy_restore' not in report and not obj.exists() and not obj.is_symlink(), 'cold tree required')
        result = native.prepare(source, upstream, obj, report=report)
        require(not obj.exists() and not obj.is_symlink(), 'prepare created objects')
    else:
        require(report['policy_restore']['stage'] == 'SOURCE_PREPARED', 'policy step order')
        result = native.verify(source, obj, report=report)
    stage = 'SOURCE_PREPARED' if preparing else 'OBJECTS_VERIFIED'
    require(isinstance(result, dict) and result == report['policy_restore'] and result['stage'] == stage
            and result['status'] == 'HOLD' and result['source_sha256'] == ENFORCED, 'missing policy receipt')
    if not preparing:
        require(result['groups'] == 8 and result['objects'] == 1086 and
                json.dumps(result['initial_values']) == '[1, 1, 1]' and
                re.fullmatch('[0-9a-f]{64}', result['object_manifest_sha256']), 'incomplete policy verification')


def configuration(uni, board):
    cfg = link.configuration(uni, board)
    normalized = cfg | {'UNIXNU_OS_PROFILE': str(HISTORICAL_ROOT / PROFILE)}
    require(cfg['UNIXNU_OS_PROFILE'] == str(uni / PROFILE) and jsonsha(normalized) == CONFIG,
            'diskless configuration drift')
    return cfg


def check_patch_list(rd, env):
    path = rd / 'patch-list.txt'
    require(env['UNIXNU_PATCH_LIST'] == str(path) and digest(path) == PATCHES, 'patch replay risk')


def target_actions(raw, expected):
    # A real cold build also reports SETUP host tools (lexer, config, etc.).
    # Keep all and only action lines targeting the exact audited kernel list.
    names = {Path(path).name.encode() for path in expected}
    require(len(names) == 1086, 'target object name collision')
    lines = (line for line in raw.splitlines() if line.split() and line.split()[-1] in names)
    actions = object_actions(b'\n'.join(lines))
    require(len(actions) == 1086 and jsonsha(actions) == ACTIONS, 'cold compile action drift')
    return actions


def cold_log(raw, bootstrap, expected):
    actions = target_actions(raw, expected)
    symbols = set(re.findall(r'^\s*"([^"]+)", referenced from:', raw.decode(errors='replace'), re.M))
    require(bootstrap['status'] == 'B35_XNU_BOOTSTRAP_OBJECTS_PASS_LINK_HOLD'
            and bootstrap['returncode'] > 0 and bootstrap['link_missing'] == 0 and bootstrap['link_objects'] == 1086
            and symbols == HOOKS,
            'unexpected bootstrap result')
    return dict(actions=len(actions), action_sha256=ACTIONS, unresolved=sorted(symbols),
                log_sha256=sha256(raw).hexdigest())


def devices(obj):
    # This is the exact generated table (including counts) from the old/new
    # doconf comparison. No pre-policy kernel objects or makefiles are needed.
    bsd = obj / 'bsd/DEVELOPMENT'
    table = bsd / 'ioconf.c'
    require(digest(table) == TABLE, 'unexpected device registration')
    names = [k for _, k in pseudo.initializers(table.read_text())]
    refs = link.names(bsd / 'ioconf.o', '-u')
    require(pseudo.KEEP <= set(names) and set(names).isdisjoint(pseudo.DEFER) and
            {'_' + k for k in names} <= refs and refs.isdisjoint('_' + k for k in pseudo.DEFER),
            'device object drift')
    return dict(initializers=names, deferred=sorted(pseudo.DEFER), object_sha256=digest(bsd / 'ioconf.o'))
