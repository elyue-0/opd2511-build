"""Build or review a pinned board transport locally. No device operations."""
import argparse
import json
from pathlib import Path

from . import FROZEN, PROFILES, build, capacity, verify


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default=FROZEN)
    commands = parser.add_subparsers(dest="mode", required=True)
    new = commands.add_parser("build", help="write to a new directory")
    new.add_argument("pe", type=Path)
    new.add_argument("directory", type=Path)
    commands.add_parser("verify", help="read an existing envelope").add_argument("directory", type=Path)
    commands.add_parser("capacity", help="compare saved max-download-size text").add_argument("text")
    args = parser.parse_args()
    try:
        if args.mode == "build":
            report = build(args.pe, args.directory, profile=args.profile)
        elif args.mode == "capacity":
            report = capacity(args.text, profile=args.profile)
        else:
            report = verify(args.directory, profile=args.profile)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"HOLD: {exc}\n")
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
