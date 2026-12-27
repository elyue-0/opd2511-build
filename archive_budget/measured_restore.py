"""Replay both sealed 01:33 ArmVirt fileset recordings without an existing trace tree."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

from archive_budget import bsd_inventory as inventory
from archive_budget import measured_inputs as inputs
from archive_budget import m3_replay as m3
from archive_budget import strict_restore as sealed
from archive_budget.m3_replay import need

SUMS = "38ff44b16dcc5abdabffd54b9d6f2a5f6739c4d018694db7d239d22bd14e521b"
REVISION = "8659820c4e21ff6e721cbbded75f594320eeea68"
TREE = "83eb41f81f69836865e55e84c56c7ff4918e5484"
NAME = "archives/measured-armvirt.tar.gz"
MANIFEST = "records/measured-armvirt.sha256"
BUNDLE = "opd2511-final.bundle"
APERTURE = "offline/vm_aperture.py"
ORIGINAL = "68be9c40c1941812245c2d35cd771884c97e63238f0ade42f64e6950cf2a021d"
REVIEWER = "97ea23410939bccd41d65bfbbf0e922af779a8b3483226566725736b4f71c80d"

OUTPUTS = {
    "diskless": (49, 1025, "21fb6bfe4fc0c250b69a6082a24d584d2637f01403fcc80e115a5792c9a21ee1"),
    "recovery": (131, 3591, "94aa51ba41d2555c9358ede7c8c83160302ee267e613726b683b24ba6d046e78"),
}


def check_output(label, result):
    need((result["snapshots"], result["read_chunks"], result["output_sha256"]) == OUTPUTS[label],
         "translation proof drift " + label)


def install_reviewer(root):
    """Replace one verifier in a disposable export. The archived observations never change."""
    target = root / "build-ci" / APERTURE
    sealed.bounded(target, 1 << 16, ORIGINAL)
    source = Path(__file__).resolve().parents[1] / APERTURE
    data = sealed.bounded(source, 1 << 16, REVIEWER)
    target.write_bytes(data)
    sealed.bounded(target, 1 << 16, REVIEWER)


def load(root, current, entries):
    members = sealed.unpack(root, current / NAME, entries[NAME], 1057, entries[MANIFEST], 64 << 20)
    raw = sealed.bounded(current / MANIFEST, 1 << 20, entries[MANIFEST])
    need(inventory.sums(members) == raw, "noncanonical measured inventory")
    observed = inputs.supplement(root, tuple(inputs.LINK_MAPS))
    for case in (inventory.BSD, inventory.RECOVERY):
        observed.update(inventory.checked_delta(root, run=case))
    need(members == observed, "incomplete measured recordings")
    return len(members)


def replay(source, bundle, case, mapping, tree, volume):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="opd-measured-view-") as tmp:
        root = m3.checked_root(tmp)
        sealed.export(root, bundle, revision=REVISION, tree=TREE)
        if case is inventory.RECOVERY:
            need(volume is not None, "recovery volume required")
            install_reviewer(root)
        records = inventory.checked_delta(source, run=case)
        staged = inputs.stage(root, source, source, case, records)
        proof = inputs.verify(root, case, mapping, tree, volume)
        need(inventory.checked_delta(source, run=case) == records, "recording changed during replay")
        return dict(report_sha256=case.result, **staged, **proof)


def restore(old, current, mapping, tree, volume):
    entries, outer = sealed.checkpoint(current, SUMS)
    bundle = m3.pinned(current, BUNDLE, entries[BUNDLE])
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="opd-measured-source-") as tmp:
        source = m3.checked_root(tmp)
        count = load(source, current, entries)
        common = sealed.shared(source, old)
        results = {}
        for label, case, disk in (("diskless", inventory.BSD, None), ("recovery", inventory.RECOVERY, volume)):
            results[label] = replay(source, bundle, case, mapping, tree, disk)
            check_output(label, results[label])
        m3.pinned(current, BUNDLE, entries[BUNDLE])
        return dict(current_sums_sha256=outer, archive_sha256=entries[NAME], base_revision=REVISION,
                    base_tree=TREE, recovery_reviewer_sha256=REVIEWER,
                    measured_files=count, shared_files=len(common), results=results,
                    runtime_trust="UNVERIFIED", physical_handoff="HOLD", boot_demonstrated=False)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("old", "current", "mapping", "tree", "volume"):
        cli.add_argument("--" + name, type=Path, required=True)
    paths = {k: v.absolute() for k, v in vars(cli.parse_args()).items()}
    print(json.dumps(restore(**paths), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, EOFError, KeyError, subprocess.SubprocessError, tarfile.TarError) as exc:
        sys.exit(f"Measured recovery refused. {exc}")
