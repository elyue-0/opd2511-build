"""Explicit compile-only entry. Invoking without --apple-build cannot start a job."""
import argparse

from .runner import run

if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--apple-build', action='store_true', required=True)
    cli.add_argument('--platform-inputs', action='store_true', help='require board clocks and DRAM profile')
    cli.add_argument('--cold-stacks', action='store_true', help='reviewed delayed cold stack and VBAR switch')
    cli.add_argument('--optical', action='store_true', help='ArmVirt-only source-level M, C and V')
    args = cli.parse_args()
    run(cold_stacks=args.cold_stacks, platform_inputs=args.platform_inputs, optical=args.optical)
