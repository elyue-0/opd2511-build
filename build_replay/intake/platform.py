"""Replay the encrypted artifacts for the first strict clock and DRAM build."""
import argparse
import json
from pathlib import Path

from . import delayed
from .delayed import ROOT

PIN = delayed.Capture(
    run=52172087812, job=161329316861, number=3,
    revision='b41c61036f55856f2607bbcc38e50735e0ea4201',
    tree='3103b71a699566c1dde34bf8bc7524e2adc467a1',
    commit_sha256='adeb94cc15df1af7714b361bc1b262b46d9f7ec8c9d8d4edb801a1ecd265bcc1',
    workflow_sha256='ade329f71f6984c2ec310e12fef967570b4788f23a635fb9f8cbaf2376985ca8',
    job_sha256='df9271d1ce979de7203f2033da09c6c873ddc8df324cb6277f389b7ca52f5370',
    meta_sha256='1a57bd657ce1793c993c429ebd34bbcf54e191e00b96f8976c6989376958d1b9',
    summary_sha256='381446edcf0126881b6bf0290de0a2f29bd75503eb91c0bbbcbc5096b0029189',
    report_sha256='469c9703be5e77c0b3bafa064635ee47d1a605ad296d5631aab1478f44e559ab',
    intake_sha256='177d9120d15fdc87a80ca2e575684ceea757cc1bdc4c8f6ae8bc6c416abf7cfc',
    platform_inputs=True, early_members=frozenset({'collection.der', 'standalone.der'}))
EVIDENCE = delayed.EVIDENCE.parent/f'enforced-{PIN.run}'
RECEIPTS = delayed.RECEIPTS.parent/str(PIN.run)


def replay(folder=EVIDENCE, receipts=RECEIPTS, repo=ROOT):
    return delayed.replay(folder, receipts, repo, pin=PIN)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--evidence', type=Path, default=EVIDENCE)
    cli.add_argument('--receipts', type=Path, default=RECEIPTS)
    cli.add_argument('--repository', type=Path, default=ROOT)
    args = cli.parse_args()
    print(json.dumps(replay(args.evidence, args.receipts, args.repository), indent=2, sort_keys=True))
