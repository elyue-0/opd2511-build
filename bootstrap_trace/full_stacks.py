"""Run the unmodified delayed-stack standalone at one of two high guest PAs."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from board_entry_memory.check import need, sealed
from build_replay.intake import checks, files
from policy_restore import final_image
from . import cold_guest as guest, cold_stacks as src, linked_stacks as linked
from .transition import digest, mem, placed, sparse, tcg
from . import transition as t


def admit(kernel, expected, report, report_sha, revision):
    row = files.document(sealed(report, report_sha))
    checks(row, revision, cold_stacks=True)
    declared, product = final_image._product(row, 'standalone')
    need(product['sha256'] == expected, 'standalone receipt mismatch')
    raw = sealed(kernel, expected)
    link = linked.audit(raw)
    need(link == declared['cold_start'], 'standalone instruction record drift')
    # Independent forward resolution from a new WSL object at the new Apple link addresses.
    with TemporaryDirectory() as tmp:
        normal, trial = src.objects(Path(tmp))
    src.verify_objects(normal, trial)
    img = linked.Image(raw, linked.SYMBOLS)
    full = img.read(linked.EXEC, img.symbols['__start'], 4) + img.read(
        linked.EXEC, img.symbols[linked.FIRST], link['bytes']-4)
    need(src.resolve(trial, img.symbols) == full, 'Apple and WSL startup instructions differ')
    audit = final_image.audit(kernel, expected_sha256=expected, mode='standalone')
    need(audit['static_match'] and audit['initial_values'] == [1, 1, 1], 'standalone policy verification')
    return link


def inputs(kernel, expected, placement):
    plan, r, image, areas = placed(kernel, expected, placement)
    first = plan['offsets'][linked.FIRST]
    origin = first-4
    pcs = {k: r['pa']+origin+v for k, v in guest.POINTS.items()}
    pcs['arm_init'] = plan['symbols']['_arm_init']
    need(not plan['startup_writes_oslar'] and pcs['tcr'] == r['pa']+plan['tcr_write_offset'],
         'unreviewed first CPU path')
    areas['cold'] = (first, 1048)
    need(linked.audit(sealed(kernel, expected))['linked_sha256'] == digest(
         image[r['entry']-r['pa']:r['entry']-r['pa']+4]+image[first:first+1048]), 'loaded startup drift')
    return plan, r, image, areas, pcs


def observe(kernel, sha256, report, report_sha256, revision, placement, folder, capture=False):
    if capture:
        sparse.budget()
        need(digest(t.QEMU.read_bytes()) == t.QEMU_SHA, 'TCG identity')
    link = admit(kernel, sha256, report, report_sha256, revision)
    inp = inputs(kernel, sha256, placement)
    if capture:
        guest.run(folder, inp)
        tcg.probe.emit(folder/'budget.json', sparse.budget())
    budget = files.document((folder/'budget.json').read_bytes())
    sparse.budget_check(budget)
    observation = guest.replay(folder, inp)
    return dict(revision=revision, report_sha256=report_sha256, standalone_sha256=sha256,
                linked_instructions=link, host_budget=budget, placement=placement,
                full_standalone=True, uefi=False, adt=False, physical_handoff='HOLD',
                observation=observation, kernel_pa=hex(inp[1]['pa']), roots_pa=hex(inp[1]['root']))


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('folder', type=Path)
    cli.add_argument('--placement', choices=t.BASES, required=True)
    cli.add_argument('--capture', action='store_true')
    for key in ('kernel', 'report'):
        cli.add_argument('--'+key, type=Path, required=True)
    for key in ('sha256', 'report-sha256', 'revision'):
        cli.add_argument('--'+key, required=True)
    print(json.dumps(observe(**vars(cli.parse_args())), sort_keys=True, indent=2))
