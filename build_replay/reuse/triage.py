"""Classify a locally supplied enforced failure summary. No claim of provenance or reuse."""
import argparse
import json
from pathlib import Path
import re

from build_replay.catalog import require
from build_replay.enforced import diagnostics, providers
from build_replay.intake.files import document, ordinary

HOLD = dict(status='HOLD', physical_handoff='HOLD', pid1='HOLD', runtime_trust='UNVERIFIED',
            boot_demonstrated=False, object_cache_used=False, code_signature_qualified=False)
PHASES = {
    'checkout': 'CHECK_RECEIPT_MODULES_AND_GIT_TREES',
    'Apple tools': 'CHECK_APPLE_TOOLS_PROBES_AND_M1_TESTS',
    'pinned sources': 'CHECK_PUBLIC_SOURCE_PINS',
    'prepare': 'REPLAY_SOURCE_PREPARATION',
    'cold bootstrap': 'CHECK_COLD_ACTIONS_AND_BOOTSTRAP_INPUTS',
    'providers': 'CHECK_PROVIDER_STAGING_AND_RECIPE',
    'provider ArmCpu': 'CHECK_BOTH_CPU_BUILDS_WFI_AND_DRIVER_RECIPE',
    'provider ArmDTPlatform': 'CHECK_DT_AND_DRIVER_RECIPE_RESTORATION',
    'provider corecrypto-plain': 'CHECK_CORECRYPTO_SOURCES_AND_TARGET',
    'provider corecrypto-namespace': 'CHECK_CORECRYPTO_VARIANTS_AND_KERNEL_SYMBOLS',
    'provider libpthread': 'CHECK_PTHREAD_AND_FULL_PROVIDER_SET',
    'collection': 'CHECK_LINK_ENVELOPE_AND_COLLECTION_AUDITS',
    'standalone': 'CHECK_LINK_ENVELOPE_AND_STANDALONE_AUDITS',
    'verify': 'CHECK_FINAL_OBJECT_SET_AND_BOTH_LINK_MANIFESTS',
    'archive': 'CHECK_REVISION_AGGREGATE_RECEIPT_AND_STAGING',
}
PAIR = frozenset(('collection', 'standalone'))
PREFIXES = {
    'collection': (set(), {'collection'}),
    'standalone': ({'collection'}, PAIR),
    'verify': (PAIR,),
    'archive': (PAIR,),
}


def classify(summary, revision):
    require(re.fullmatch('[0-9a-f]{40}', revision) and summary['revision'] == revision,
            'wrong revision')
    require(set(summary) == set(HOLD) | {'revision', 'phase', 'failure', 'linked_sha256'} and
            all(type(summary[k]) is type(v) and summary[k] == v for k, v in HOLD.items()),
            'expected failure summary only')
    phase = summary['phase']
    require(phase in PHASES and {k[9:] for k in PHASES if k.startswith('provider ')} ==
            set(providers.ARCHIVES), 'unknown phase or recipe drift')
    links = summary['linked_sha256']
    require(type(links) is dict and set(links) in PREFIXES.get(phase, (set(),)) and
            all(re.fullmatch('[a-f0-9]{64}', v) for v in links.values()), 'unexpected link progression')
    failure = summary['failure']
    reason = failure['reason']
    require(reason in {*diagnostics.REASONS.values(), 'SEE_CHECK_LOCATION'} and
            isinstance(failure.get('kind'), str) and failure['kind'], 'unknown diagnostic')
    action = PHASES[phase]
    if reason == 'ENVELOPE_FORMAT':
        require(phase == 'archive', 'CMS conformance can only be classified during staging')
        action = 'REPLAY_FROZEN_ENVELOPE_CHECKS'
    # No error messages, paths or other free text are passed through. SHA
    # presence says a link row completed, not that its final policy audit ran.
    return dict(scope='FAILURE_TRIAGE_ONLY', phase=phase, reason=reason, next_check=action,
                link_rows=len(links), eligible_objects=0, eligible_products=0,
                requires_new_cold_build_for_release=True, physical_handoff='HOLD', pid1='HOLD')


def read(path, revision):
    with ordinary(path, 65536) as f:
        return classify(document(f.read(65537)), revision)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--summary', type=Path, required=True)
    parser.add_argument('--revision', required=True)
    args = parser.parse_args()
    try:
        result = read(args.summary, args.revision)
    except (OSError, TypeError, ValueError, KeyError, RecursionError):
        parser.error('invalid failure report, unsupported revision or diagnostic')
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
