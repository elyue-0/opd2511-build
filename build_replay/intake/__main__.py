"""Read-only validation before the separately authorized local M1 importer."""
import argparse
import json
from pathlib import Path
import re

from . import files, verify


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--run-id', type=int, required=True)
    cli.add_argument('--attempt', type=int, required=True)
    cli.add_argument('--platform-inputs', action='store_true', help='require board clocks and DRAM profile')
    cli.add_argument('--cold-stacks', action='store_true', help='require the delayed cold entry profile')
    cli.add_argument('--revision', required=True)
    cli.add_argument('--artifacts', type=Path, required=True, help='independently saved Actions REST metadata')
    cli.add_argument('--metadata-sha256', help='optional independent digest of the raw REST response')
    cli.add_argument('--report-out', type=Path, help='new file for the checked, byte-identical result.json')
    for name in files.KINDS:
        cli.add_argument('--'+name, required=True, type=Path)
    args = vars(cli.parse_args())
    paths = {k: args.pop(k) for k in files.KINDS}
    try:
        result = verify(paths, **args)
    except Exception as exc:
        reason = str(exc) if type(exc) is ValueError and re.fullmatch('[A-Z0-9_]{1,80}', str(exc)) else type(exc).__name__
        print(json.dumps(dict(status='HOLD', reason=reason, decrypted=False, physical_handoff='HOLD')))
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
