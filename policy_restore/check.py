"""Produce a separate, reviewed source tree and offline HOLD report. Never links or boots."""
import argparse
import json
from pathlib import Path
import tempfile

from . import configure, derive, objects
from .derive import canonical, need

CONFIGURATION = '525de375a5bb12071d0e2c2fa01814b3606b05c718a1adacf68183c6fd805d90'
COMPILER = '991f71fb43c2e9f890f0cd930a37aae256db79bd15d78fde725d31e5c23c6d7e'


def review(folder):
    stage = folder / 'xnu'
    source = derive.derive(stage)
    config = configure.configure(folder)
    need(canonical(config) == CONFIGURATION, 'generated configuration drift')
    compiler = objects.measure(folder, source, config['settings'])
    need(canonical(compiler) == COMPILER, 'compiler evidence drift')
    need(canonical(derive.inventory(stage)) == source['tree'] and
         canonical(derive.inventory(derive.BASE)) == derive.FROZEN, 'source drift during review')
    record = dict(apple=derive.APPLE, base=derive.FROZEN, source=source, config=config,
                  compiler=compiler, restored_indices=list(derive.ORDER), stock=list(derive.STOCK),
                  status='HOLD', scope='offline policy source and arm64e object excerpts',
                  linked=False, booted=False, user_space_authorized=False)
    with (folder / 'review.json').open('x') as handle:
        json.dump(record, handle, sort_keys=True, indent=2)
        handle.write('\n')
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True, help='existing offline scratch parent')
    args = parser.parse_args()
    parent = args.work.resolve(strict=True)
    need(parent.is_dir() and not any(parent.is_relative_to(p.resolve()) for p in (
        derive.ROOT, derive.LAB, derive.UPSTREAM, objects.B31, objects.B32)), 'choose separate scratch space')
    stage = Path(tempfile.mkdtemp(prefix='policy-', dir=parent))
    print(stage, flush=True)
    record = review(stage)
    print(json.dumps(dict(status=record['status'], profile=record['source']['tree'],
                          groups=len(record['config']['groups']),
                          preprocessed=len(record['compiler']['units']),
                          errors=record['compiler']['compiler_errors'], record=canonical(record)), sort_keys=True))
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
