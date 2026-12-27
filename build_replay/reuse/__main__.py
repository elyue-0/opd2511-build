"""Replay pinned historical observations without a network or Apple tools."""
import argparse
import json
from pathlib import Path

from build_replay.catalog import ROOT, require
from . import boundary, history, sources


def study(workspace, scratch, evidence, supplemental, fixture):
    require(scratch.is_dir() and scratch.resolve() == scratch, 'use an existing canonical scratch directory')
    freshness = boundary.exercise(workspace, scratch, fixture)
    return dict(scope='HISTORICAL_REUSE_STUDY', remote_cache_claimed=False,
                object_cache_authorized=False, physical_handoff='HOLD', pid1='HOLD',
                history=history.analyze(evidence, supplemental, scratch),
                sources=sources.survey(workspace, scratch),
                freshness=freshness)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, default=ROOT.parent)
    parser.add_argument('--evidence', type=Path, default=Path('/mnt/e/OPD2511/evidence'))
    parser.add_argument('--scratch', type=Path, required=True)
    parser.add_argument('--supplemental', type=Path, help='fallback folder for prelink-52109868284.zip only')
    parser.add_argument('--a06-fixture', type=Path, help='A06 WSL configuration and older cs.o fixture')
    parser.add_argument('--history-only', action='store_true',
                        help='only verify the seven logs, eight links and two encrypted prelink packages')
    args = parser.parse_args()
    workspace = args.workspace.resolve(strict=True)
    scratch = args.scratch.resolve(strict=True)
    evidence = args.evidence.resolve(strict=True)
    supplemental = args.supplemental or workspace/'round4/a12/runner'
    fixture = args.a06_fixture or workspace/'round4/a06/policy_restore/defense-5p4_gy2z'
    if args.history_only:
        result = dict(scope='HISTORICAL_OBSERVATIONS_ONLY', object_cache_authorized=False,
                      history=history.analyze(evidence, supplemental, scratch))
    else:
        result = study(workspace, scratch, evidence, supplemental, fixture)
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
