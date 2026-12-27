"""Explicit compile-only entry. Invoking without --apple-build cannot start a job."""
import argparse

from .runner import run

if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--apple-build', action='store_true', required=True)
    cli.add_argument('--cold-stacks', action='store_true', help='reviewed delayed cold stack and VBAR switch')
    run(cold_stacks=cli.parse_args().cold_stacks)
