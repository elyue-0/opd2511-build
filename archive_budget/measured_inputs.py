"""Minimal handoff supplement and offline review of measured ArmVirt evidence.

The capture inventory belongs to archive_budget.bsd_inventory. This module
adds only two files per run, never the external kernel or private input tree.
"""
import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

from archive_budget import enforced_replay as shared
from archive_budget import m3_replay as m3
from archive_budget.m3_replay import need

DISKLESS = "build-ci/handoff/run-WMt51Q/0"
RECOVERY = "build-ci/handoff/run-ck3DYH/0"
LINK_MAPS = {
    DISKLESS: "35be87f1d0a6defffbc251c17194fa1b35ddf1abdd40a46d171c667d7864d3c4",
    RECOVERY: "9c5bacc3e408ec45afd0ad5ef394e802978670604bc82a9ef2e1dd399c87bb12",
}
ENTRY = m3.PINS[m3.HANDOFF + m3.SOURCE_SUFFIX]
PAIR_SUMS = "d1eead9ac341424ddc694fb96304bb00812b0d0b03bf168e53c32f55430c7768"
KERNEL = "413d4610e93230d8d84853f4080f8498171bc68b013d1796f60d8adad45217af"
TREE = "b9a50b3f7699d8d8718b844cda246b3e3232aeee812f2216367502f48b6e644d"
FIRST = "872bc702837f4030ced0cd33e910bb4490aed579"


def supplement(root, handoffs):
    """The map and staged Entry.S are consumed by chain.entry_poc.locate."""
    members = {}
    for folder in handoffs:
        for suffix, pin in ((m3.MAP_SUFFIX, LINK_MAPS[folder]), (m3.SOURCE_SUFFIX, ENTRY)):
            name = folder + suffix
            m3.pinned(root, name, pin)
            members[name] = pin
    need(len(members) == len(handoffs)*2, "duplicate handoff")
    if len(handoffs) == 2:
        need(sha256(shared.sums(members)).hexdigest() == PAIR_SUMS, "supplement drift")
    return members


def projected(root, run, records):
    """Rebind only the six recorded location strings and two dependent digests."""
    raw = records["result.json"]
    need(sha256(raw).hexdigest() == run.result, "original report drift")
    result = json.loads(raw)
    src = (m3.OLD + "/").encode()
    dst = (str(root) + "/").encode()
    need(src not in dst and dst not in src and raw.count(src) == 1 and
         result["efi_image"] == m3.OLD + "/" + run.handoff + m3.EFI_SUFFIX, "EFI path binding")
    changed = {}
    inverse = {}
    for name, count in (("args.json", 4), ("platform.json", 1)):
        data = records[name]
        original = result["files"][name]
        need(data.count(src) == count and sha256(data).hexdigest() == original, "option binding")
        local = data.replace(src, dst)
        need(local.replace(dst, src) == data, "non-reversible command")
        digest = sha256(local).hexdigest()
        result["files"][name] = digest
        inverse[digest.encode()] = original.encode()
        changed[name] = local
    result["efi_image"] = str(root / (run.handoff + m3.EFI_SUFFIX))
    changed["result.json"] = m3.encode(result)
    before = changed["result.json"].replace(dst, src)
    for new, old in inverse.items():
        before = before.replace(new, old)
    need(before == raw and all(src not in v for v in changed.values()), "non-reversible result")
    return changed


def export(root, revision):
    """Read tracked code only, excluding worktree edits and ignored evidence."""
    need(re.fullmatch("[0-9a-f]{40}", revision), "full trusted Git revision required")
    here = Path(__file__).resolve().parents[1]
    env = dict(HOME=str(root), PATH="/usr/bin:/bin", LC_ALL="C.UTF-8", GIT_NO_REPLACE_OBJECTS="1",
               GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="file", GIT_NO_LAZY_FETCH="1")
    raw = subprocess.check_output(["git", "-C", here, "archive", "--format=tar",
                                   "--prefix=build-ci/", revision], env=env, timeout=30)
    with tarfile.open(fileobj=BytesIO(raw), mode="r:") as code:
        need(all(m.isdir() or m.isfile() for m in code), "unexpected Git export member")
        code.extractall(root, filter="data")


def stage(root, source, common, run, records):
    """Only transfer the authenticated observation, linked entry evidence and five common files."""
    items = {**records, **supplement(source, (run.handoff,))}
    extra = shared.inherited(common)
    need(items.keys().isdisjoint(extra) and len(items) == run.count + 2, "overlapping dependencies")
    named = {name: (source / run.trace / name).read_bytes()
             for name in ("args.json", "platform.json", "result.json")}
    view = projected(root, run, named)
    logical = allocated = 0
    for name, pin in {**items, **extra}.items():
        path = (common if name in extra else source) / name
        info = m3.regular(path)
        need(info.st_size <= 4 << 20, "unexpected archive member size")
        data = path.read_bytes()
        need(sha256(data).hexdigest() == pin, "changed source member")
        logical += len(data)
        dest = root / name
        dest.parent.mkdir(exist_ok=True, parents=True)
        with dest.open("xb") as output:
            changed = view[dest.name] if name.startswith(run.trace + "/") and dest.name in view else data
            need(output.write(changed) == len(changed), "short scratch write")
            os.fchmod(output.fileno(), 0o700 if name == shared.CHECK else 0o600)
        allocated += dest.stat().st_blocks * 512
    shared.inherited(root)
    return dict(evidence_files=len(items), shared_files=len(extra), archive_bytes=logical,
                scratch_blocks_bytes=allocated)


# All binary layouts and both original maps stay in the external directory.
# policy_restore.measured.provenance is the authority for their content.
NATIVE = "mach.development.bcm2837.unstripped.noctf"
AUDIT = ("input.json", "measurements.json", "review.json",
         *(d + "/" + name for d in ("apfs", "pair") for name in
           ("summary.json", "kernel.json", "kernel.map.json", "kernel.macho", NATIVE)))


def external(mapping, tree, volume=None):
    files = [mapping / name for name in AUDIT]
    m3.pinned(tree.parent, tree.name, TREE)
    files.append(tree)
    if volume is not None:
        st = m3.regular(volume)
        need(stat.S_IMODE(st.st_mode) == 0o400 and st.st_uid == os.getuid()
             and st.st_size == 368 << 20, "wrong volume permissions or extent")
        files.append(volume)
    sizes = {str(f): m3.regular(f) for f in files}
    need(len(files) == len(sizes), "overlapping external paths")
    return sizes


_OBSERVE = r"""
import contextlib, io, json, os, resource, sys
from pathlib import Path
cfg = json.loads(sys.argv[1])
root, folder = cfg["root"], cfg["view"]
external = set(cfg["external"])
reads = set(cfg["local"]) | external
denied = []
host = root + "/build-ci/adt/out/host/check"
cmd = [host, folder+"/boot_args.bin", folder+"/qemu.adt", "19200000", "4294967296"]
if cfg["recovery"]:
    cmd.append("--restore-apfs")
commands = [cmd, cmd]
def refuse():
    denied.append(True)
    raise RuntimeError("unexpected external I/O")
def audit(event, data):
    if event == "open" and isinstance(data[0], (str, bytes)):
        path = os.path.realpath(os.fsdecode(data[0]))
        if path in external:
            if data[2] & (os.O_WRONLY | os.O_RDWR | os.O_TRUNC | os.O_CREAT | os.O_APPEND):
                refuse()
        elif not (path.startswith((root+"/", "/usr/", "/etc/")) or path == "/dev/null"):
            refuse()
        reads.discard(path)
    elif event == "subprocess.Popen":
        if not commands or os.fspath(data[0]) != host or list(map(os.fspath, data[1])) != commands[0]:
            refuse()
        commands.pop(0)
    elif event == "socket.connect":
        refuse()
sys.addaudithook(audit)
sys.path.insert(0, os.getcwd())
from platform_lab import source_method
from offline import vm_aperture
from policy_restore import measured
original = json.loads((Path(folder)/"result.json").read_bytes())
name, value = source_method.extract(cfg["tree"])
if name != source_method.NAME or source_method.metadata(value) != original["volatile_platform"]["algorithm_source"]:
    raise ValueError("source tree does not match recorded observation")
if cfg["sha"] != measured.APFS or cfg["sha"] != original["kernel_sha256"]:
    raise ValueError("wrong measured profile")
result = vm_aperture.review(Path(folder), Path(cfg["kernel"]), cfg["sha"])
if reads or commands or denied:
    raise RuntimeError("incomplete dependency coverage")
print(json.dumps([result, resource.getrusage(resource.RUSAGE_SELF).ru_maxrss]))
"""


def verify(root, run, mapping, tree, volume):
    before = external(mapping, tree, volume)
    local = [m3.FW, *(run.handoff + suffix for suffix in
                      (m3.MAP_SUFFIX, m3.SOURCE_SUFFIX, m3.EFI_SUFFIX, "/nonce"))]
    config = dict(root=str(root), view=str(root / run.trace), kernel=str(mapping / "apfs/kernel.macho"),
                  sha=KERNEL, tree=str(tree), recovery=volume is not None, external=list(before),
                  local=[str(root / f) for f in local])
    env = dict(PATH="/usr/bin:/bin", LC_ALL="C.UTF-8", HOME=str(root), TMPDIR=str(root),
               UNIXNU_ROOT=str(root / m3.UNI))
    if volume is not None:
        env["OPD_RESTORE_APFS"] = str(volume)
    args = [sys.executable, "-I", "-B", "-c", _OBSERVE, json.dumps(config)]
    proc = subprocess.run(args, cwd=root / "build-ci", env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=240)
    if proc.returncode:
        raise ValueError("offline replay failed: " + (proc.stderr.strip().splitlines() or ["unknown"])[-1])
    proof, peak = json.loads(proc.stdout)
    need(proof["kernel_sha256"] == KERNEL and proof["physical_handoff"] == "HOLD" and
         proof["boot_demonstrated"] is False and ("bsd_task" in proof) == (volume is not None),
         "wrong translation evidence scope")
    if volume is not None:
        need(proof["bsd_task"]["user_pages_read"] is proof["bsd_task"]["el0_observed"] is False,
             "unexpected user evidence")
    after = external(mapping, tree, volume)
    need(all((v.st_dev, v.st_ino, v.st_ctime_ns, v.st_size) ==
             (after[k].st_dev, after[k].st_ino, after[k].st_ctime_ns, after[k].st_size)
             for k, v in before.items()), "external input changed")
    return dict(external_files=len(before), external_bytes=sum(s.st_size for s in before.values()),
                external_blocks_bytes=sum(s.st_blocks*512 for s in before.values()), verifier_maxrss_kib=peak,
                snapshots=proof["snapshots"], read_chunks=proof["read_chunks"],
                output_sha256=sha256(m3.encode(proof)).hexdigest())


def replay(source, common, mapping, tree, *, recovery=False, volume=None, revision=None):
    from archive_budget import bsd_inventory as inventory
    run = inventory.RECOVERY if recovery else inventory.BSD
    common = m3.checked_root(common)
    need(run.handoff == (RECOVERY if recovery else DISKLESS) and run.kernel == KERNEL,
         "unreviewed observation selection")
    need(recovery or volume is None, "unexpected volume for diskless evidence")
    if recovery:
        volume = volume or common / m3.VOLUME
        need(revision, "recovery verifier revision required")
    revision = revision or FIRST
    records = inventory.checked_delta(source, run=run)
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="measured-inputs-") as tmp:
        root = m3.checked_root(tmp)
        export(root, revision)
        inputs = stage(root, source, common, run, records)
        observed = verify(root, run, mapping, tree, volume)
        need(inventory.checked_delta(source, run=run) == records, "source inventory drift")
        return dict(report_sha256=run.result, verifier_revision=revision, **inputs, **observed,
                    runtime_trust="UNVERIFIED", physical_handoff="HOLD", boot_demonstrated=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="root containing original trace and handoff evidence")
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--both", action="store_true", help="combined four-file handoff manifest")
    choice.add_argument("--recovery", action="store_true", help="select the measured recovery capture")
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--delta-sums", action="store_true", help="only emit supplemental checksums")
    actions.add_argument("--mapping", type=Path, help="external directory containing both measured layouts")
    parser.add_argument("--shared", type=Path, help="previously restored root containing the five common inputs")
    parser.add_argument("--tree", type=Path, help="external matching tree.adt")
    parser.add_argument("--volume", type=Path, help="external mode-0400 recovery APFS, default below --shared")
    parser.add_argument("--revision", help="full trusted local Git commit for the original offline verifier")
    opts = parser.parse_args()
    source = opts.source.absolute()
    if opts.delta_sums:
        handoffs = tuple(LINK_MAPS) if opts.both else (RECOVERY if opts.recovery else DISKLESS,)
        sys.stdout.buffer.write(shared.sums(supplement(source, handoffs)))
    else:
        if opts.both or not opts.tree or not opts.shared:
            parser.error("replay requires --tree, --shared and one selected recording")
        result = replay(source, opts.shared, opts.mapping.absolute(), opts.tree.absolute(),
                        recovery=opts.recovery, volume=opts.volume.absolute() if opts.volume else None,
                        revision=opts.revision)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as exc:
        sys.exit(f"Measured replay refused. {exc}")
