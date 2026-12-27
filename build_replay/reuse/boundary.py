"""Exercise the unmodified source and object freshness gates on a private WSL replica."""
from contextlib import redirect_stdout
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from build_replay.catalog import ROOT, digest, inventory, jsonsha, require
from build_replay.enforced import DERIVED, OBJ, b35, link, policy_module, policy_step, runner
from build_replay.enforced.offline import inputs

# The semantics under review are those of the active b81cb0c cold builder.
RECIPE = {
    'm1/minimal.py': '9e51bb129d80136736f07293469857763401fec758ac26350ea8610871109e0b',
    'm1/armcpu-wfi.patch': 'd88c414800f16a437ecac193e2fa84c6b85ebfba25c2893e63599cc7949aef90',
    'm1/derived.json': 'adc4cfba30fb8868acb5404899ab8cf050a43718452247887360a91902996237',
    'build_replay/enforced/__init__.py': '4a8332b8fe601f748f60d0b1c5d162c4e43d80ab36fc2383517c2b915adb5679',
    'build_replay/enforced/diagnostics.py': '0f58bc821ade18d43e78b913e572927a870fca674d075832ae24b9907ac23e3f',
    'b35/bootstrap.py': '82490a106e2dcad5545862b792b771517071fdad3d84cd41c4c08e3f424fe59e',
    '.github/workflows/opd2511-enforced.yml': '04c14b46865ce3dc72a008d25c773147eca0d3cc7859e82d75b59a622ed8f042',
    'build_replay/enforced/runner.py': '07ac44ca80e7ce0210570861008228540462a2fd5f3870d987d504b39a0c7dbc',
    'build_replay/enforced/providers.py': 'ae6bb48027295cbfd991e5df8fb8c00bcd3799f54dbc217e085f4f501242421e',
    'build_replay/enforced/receipt.py': '1fcb6c9b5c85342883e263304a36d9d90fc8d0eda27fd888178d9b09f2d5c031',
    'policy_restore/native.py': 'e4903e6e5b5dfc76d5cdd6a65a5bcfce07187446741cfece78f5fddaf06d1ea5',
    'm1/link.py': '87b282e193aa0fb68d34d53f3ef7eee39993c8f135e301b43a375e450e973af4',
}
PARTIAL = 'ddc51580621e59abc6087b560b20cf91b39442a4633250ba1acad2fbfc405f06'
CS = 'a063ba5d0666d0354a9906c7ab26c9138c6e16a0e77592b83c57d52bdd9e84db'


def baseline():
    require({k: digest(ROOT/k) for k in RECIPE} == RECIPE, 'review the changed build recipe first')
    return jsonsha(RECIPE)


def cpu_input(workspace, rd, changes):
    # Exercise precisely the source change between the two ArmCpu runs.
    # Never copy the original checkout metadata or pre-existing outputs.
    driver = rd/'cpu-probe'
    driver.mkdir()
    original = workspace/'m1-work/ArmCpu/ArmCpu.cpp'
    copy = driver/'ArmCpu.cpp'
    shutil.copyfile(original, copy)
    before = b35.blob(copy)
    with patch.dict(os.environ, GIT_CEILING_DIRECTORIES=str(rd)):
        changed = link.armcpu(driver)
        require(jsonsha(dict(source_changes=changes, armcpu_blob=changed)) == DERIVED,
                'different ArmCpu input')
        try:
            link.armcpu(driver)
        except RuntimeError as exc:
            require(str(exc) == 'unexpected ArmCpu', 'unknown provider refusal')
        else:
            raise ValueError('second derivation on the same source unexpectedly allowed')
    require(b35.blob(original) == before and before != b35.blob(copy) == changed,
            'ArmCpu source drift')
    return dict(original_blob=before, wfi_blob=changed, second_derivation_refused=True,
                arm64e_archive_built=False)


def exercise(workspace, scratch, previous):
    require(sys.platform == 'linux', 'WSL experiment only')
    result = dict(recipe_sha256=baseline(), current_job_observed=False, object_cache_authorized=False)
    native = policy_module()
    env = dict(PATH='/usr/bin:/bin', LC_ALL='C', GIT_ALLOW_PROTOCOL='file', **runner.GIT)
    with TemporaryDirectory(dir=scratch) as temp, patch.dict(os.environ, env, clear=True):
        rd = Path(temp).resolve()
        with redirect_stdout(sys.stderr):
            refs = inputs(rd, workspace, {})
            report = {}
            changes, _ = runner.prepare(rd, refs, native, report)
            result['cpu'] = cpu_input(workspace, rd, changes)
        source = rd/'unixnu/.cache/xnu-work'
        objects = rd/'unixnu'/OBJ
        marker = rd/'policy-restore-v1.json'
        original = report['policy_restore']
        require(original == json.loads(marker.read_bytes()) == native._receipt(source), 'unexpected preparation')
        try:
            policy_step(native, source, objects, deepcopy(report))
        except FileNotFoundError:
            result['absent_outputs_refused'] = True
        else:
            raise ValueError('empty tree accepted')
        # This is a fresh private temporary directory. Rename only the
        # disposable source we just prepared. No original reference is moved.
        copy = rd/'copy'
        original_dir = rd/'first-tree'
        require(all(path.resolve() == path and path.is_relative_to(rd)
                    for path in (source, copy, original_dir)), 'untrusted scratch path')
        shutil.copytree(source, copy, ignore=shutil.ignore_patterns('.git'))
        native._manifest(copy, native.AFTER)
        source.rename(original_dir)
        copy.rename(source)
        current = native._receipt(source)
        changed = sorted(k for k in original if current[k] != original[k])
        require(changed == ['workspace'], 'replacement did not isolate the workspace identity')
        try:
            policy_step(native, source, objects, deepcopy(report))
        except ValueError as exc:
            require(str(exc) == 'missing cold preparation', 'wrong replacement rejection')
            result.update(same_path_same_content_refused=True, changed_receipt_fields=changed,
                          source_sha256=native.AFTER)
        else:
            raise ValueError('replacement incorrectly accepted')
        # The real A06 experiment has all generated groups and isolated
        # probes, but no complete Apple object population.
        partial = previous/'obj'
        members = inventory(partial)
        require(jsonsha(members) == PARTIAL and digest(previous/'cs.o') == CS, 'WSL fixture drift')
        planned = native.generated(partial)
        found = sorted(set(members) & planned)
        require(not found and len(planned) == 1086, 'unexpected Apple objects in WSL fixture')
        total = sum((partial/f).stat().st_size for f in members)
        result['wsl_configuration'] = dict(generated_files=len(members), objects_present=len(found),
                                           expected_objects=len(planned), bytes=total)
        age = marker.stat().st_mtime_ns
        require((previous/'cs.o').stat().st_mtime_ns < age, 'not an older object')
        try:
            native._objects(previous, ['cs.o'], age)
        except ValueError as exc:
            require(str(exc) == 'unclean object cs.o', 'wrong object rejection')
            result['pre_marker_object_refused'] = True
        else:
            raise ValueError('older probe unexpectedly accepted')
    return result
