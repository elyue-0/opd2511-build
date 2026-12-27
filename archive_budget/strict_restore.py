"""Restore two standalone ArmVirt recordings in a fresh private directory.

Check four checkpoint inventories. Only the two pinned deltas and the five
shared dependencies are extracted by default. The standalone is read from
the explicit external path. No guest, installation or network is needed.
"""
import argparse
import gzip
from hashlib import file_digest, sha256
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

from archive_budget import enforced_replay as strict
from archive_budget import m3_replay as m3
from archive_budget import startup_restore as history
from archive_budget.m3_replay import need

OLD = "2a84c5bda93cd4dcd1f13cadb86e824c5e044929a4d8b359d6e7c3cf81b2c1ab"
PRIOR = "1ae8c80ee225b9333726cde7968ec826fb32f1dd27dc8538bdc418f9be620273"
STARTUP = "bf6a70cb1a3d8e9e909e53739d7cb1b1f5b0798219cc0d31a57fe332092d5cf6"
PAIR = "61a42771243085a75ff5811f0bf257049f8916300ce907a73a4ac69f3452ebbd"
ARCHIVE = "enforced-armvirt.tar.gz"
REVISION = "98414657f28b2c417c78432301b478ffb39c2d10"
TREE = "ceaefe3062fc266064462decfe52dd3c55a122ff"
RESULTS = {
    "early": "39ef76a4873f4ac29b5846d7b0c78b6da911f222d384e6bd7333c5ff20b02424",
    "advance": "65cf2b3a67689597008b5787dc905e7b910535adfa051140cd1bc8fe3b4bfdcd",
}


def bounded(path, size, expected=None):
    need(m3.regular(path).st_size <= size, "oversized " + path.name)
    with path.open("rb") as stream:
        data = stream.read(size + 1)
    need(len(data) <= size and (expected is None or sha256(data).hexdigest() == expected),
         "digest drift " + path.name)
    return data


def canonical(path):
    member = Path(path)
    return (member.parts and not member.is_absolute() and ".." not in member.parts and
            str(member) == path and not any(c in path for c in "\\\x00\n\r"))


def manifest(raw):
    """Accept the two historical sha256sum spelling conventions, never aliases."""
    items = {}
    for line in raw.decode("utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        need(match, "invalid checksum line")
        digest, path = match.groups()
        path = path.removeprefix("./")
        need(canonical(path) and path not in items, "duplicate or noncanonical checkpoint path")
        items[path] = digest
    need(items, "empty manifest")
    return items


def checkpoint(folder, pin):
    name = "SHA256SUMS"
    if pin == OLD and not (folder / name).exists():
        name = "ALL.sha256"  # byte-identical WSL mirror of the 21:30 inventory
    raw = bounded(folder / name, 2 << 20, pin)
    return manifest(raw), sha256(raw).hexdigest()


def current_member(entries):
    names = set(entries).intersection((ARCHIVE, "archives/" + ARCHIVE))
    need(len(names) == 1, "expected one enforced-armvirt archive")
    return names.pop()


def audit_tar(bundle, count, expected):
    """Hash the exact set before handing it to the shared regular-file extractor."""
    members = {}
    for item in bundle:
        need(len(members) < count and canonical(item.name) and item.name not in members
             and item.isfile() and not item.issparse() and not item.linkname and item.size >= 0,
             "unexpected archive member")
        with bundle.extractfile(item) as stream:
            members[item.name] = file_digest(stream, "sha256").hexdigest()
    need(len(members) == count and sha256(strict.sums(members)).hexdigest() == expected,
         "archive inventory drift")
    return members


def load_pair(root, current, entries):
    """Pin even a new, not-yet-frozen outer archive by the two original recordings."""
    name = current_member(entries)
    members = unpack(root, current / name, entries[name], 181, PAIR, 8 << 20)
    actual = {**strict.checked_delta(root), **strict.checked_delta(root, advance=True)}
    need(actual == members, "recording membership drift")
    return members


def unpack(root, path, checksum, count, inventory, limit):
    """Fully authenticate and bound both archive layers before writing selected files."""
    data = bounded(path, 8 << 20, checksum)
    # Bound gzip expansion before trusting any tar header or writing members.
    with gzip.GzipFile(fileobj=BytesIO(data)) as gz:
        plain = gz.read(limit + 1)
    need(len(plain) <= limit, "archive expansion limit")
    with tarfile.open(fileobj=BytesIO(plain), mode="r:") as bundle:
        members = audit_tar(bundle, count, inventory)
        need(len(plain) >= bundle.offset + 1024 and not any(plain[bundle.offset:]), "trailing archive data")
    # Reopen only these authenticated bytes, never a second read of mutable media.
    with tempfile.NamedTemporaryFile(dir=root) as copy:
        copy.write(data)
        copy.flush()
        history.extract(root, Path(copy.name), members)
    return members


def earlier(prior, startup):
    """Authenticate the intervening observations without needing a recovery volume."""
    archives = []
    for folder, pin, group, count in ((prior, PRIOR, "vm-root", 673), (startup, STARTUP, "startup", 724)):
        entries, _ = checkpoint(folder, pin)
        log, name = "logs/" + group + ".sha256", "archives/" + group + ".tar.gz"
        raw = bounded(folder / log, 1 << 20, entries[log])
        archive = m3.pinned(folder, name, entries[name])
        with tarfile.open(archive, "r:gz") as bundle:
            members = audit_tar(bundle, count, entries[log])
        need(members == manifest(raw), "historical inventory mismatch")
        if group == "startup":
            for item, digest in history.EXTRA.items():
                need(members.get(item) == digest, "supplemental input drift")
            delta = {k: v for k, v in members.items() if k not in history.EXTRA}
            need(sha256(strict.sums(delta)).hexdigest() == history.NEW_SUMS, "historical delta drift")
        else:
            need(entries[log] == history.OLD_SUMS, "legacy delta drift")
        archives.append((archive, members))
    return archives[-1]


def shared(root, old):
    entries, _ = checkpoint(old, OLD)
    for group in ("board-cpu", "integrated", "prior-traces"):
        digest, names = history.GROUPS[group]
        archive = group + ".tar.gz"
        need(entries[archive] == digest, "shared archive drift")
        history.extract(root, m3.pinned(old, archive, digest), {n: strict.INHERITED[n] for n in names})
    return strict.inherited(root)


def export(root, bundle=None, *, revision=REVISION, tree=TREE):
    """Use the fixed verifier revision from the trusted checkout or a checked local bundle."""
    here = Path(__file__).resolve().parents[1]
    env = dict(HOME=str(root), PATH="/usr/bin:/bin", LC_ALL="C.UTF-8", GIT_NO_REPLACE_OBJECTS="1",
               GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="file", GIT_NO_LAZY_FETCH="1")

    def git(*args):
        return subprocess.check_output(["git", "-C", here, *args], env=env, timeout=45)

    if bundle is not None:
        here = root / "source.git"
        here.mkdir(mode=0o700)
        git("init", "--quiet", "--bare", "--template=")
        git("bundle", "unbundle", bundle)
    need(all(re.fullmatch("[0-9a-f]{40}", pin) for pin in (revision, tree)), "full Git IDs required")
    need(git("rev-parse", revision + "^{tree}").decode().strip() == tree, "wrong replay revision")
    source = git("archive", "--format=tar", "--prefix=build-ci/", revision)
    with tarfile.open(fileobj=BytesIO(source), mode="r:") as bundle:
        need(all(i.isdir() or i.isfile() for i in bundle), "unexpected source file type")
        bundle.extractall(root, filter="data")


def restore(old, prior, startup, current, kernel, *, current_sha256=None, with_history=False, bundle=None):
    entries, outer = checkpoint(current, current_sha256)
    source = None
    if bundle is not None:
        need(bundle.endswith(".bundle") and bundle in entries, "missing checkpoint bundle")
        source = m3.pinned(current, bundle, entries[bundle])
    with tempfile.TemporaryDirectory(prefix="opd-strict-", dir="/tmp") as private:
        root = m3.checked_root(private)
        kernel = strict.kernel_input(root, kernel)
        pair = load_pair(root, current, entries)
        existing = earlier(prior, startup)
        export(root, source)
        if with_history:
            checkpoint(old, OLD)
            history.extract(root, *existing)
            legacy = history.restore(root, old, prior)
            common = strict.inherited(root)
        else:
            common = shared(root, old)
            legacy = None
        for label, digest in RESULTS.items():
            proof = strict.replay(root, kernel, advance=(label == "advance"))
            need(sha256(m3.encode(proof)).hexdigest() == digest, "output drift " + label)
        total = sum((root / k).stat().st_size for k in pair.keys() | common.keys())
        need(total == 6809533, "recording size drift")
        return dict(current_sums_sha256=outer, archive_sha256=entries[current_member(entries)],
                    pair_manifest_sha256=PAIR, early=59, advance=122, shared=len(common),
                    standalone_files=len(pair)+len(common), standalone_bytes=total,
                    checked_legacy_files=673+724, restored_history=legacy,
                    verifier_revision=REVISION, external_kernel_sha256=strict.KERNEL,
                    replay_sha256=RESULTS, image4="HOLD", physical_handoff="HOLD", boot_demonstrated=False)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for key, label in (("old", "21:30"), ("prior", "23:50"), ("startup", "00:22"), ("current", "new")):
        cli.add_argument("--" + key, required=True, type=Path, help=label + " checkpoint directory")
    cli.add_argument("--kernel", type=Path, required=True, help="explicit external 52137415235 standalone")
    cli.add_argument("--current-sha256", help="independent SHA-256 of the newest SHA256SUMS")
    cli.add_argument("--bundle", help="relative Git bundle in the newest checkpoint instead of the local repository")
    cli.add_argument("--with-history", action="store_true",
                     help="also reconstruct and inventory 1,412 historical inputs, including the recovery volume")
    args = cli.parse_args()
    print(json.dumps(restore(args.old.absolute(), args.prior.absolute(), args.startup.absolute(),
                             args.current.absolute(), args.kernel, current_sha256=args.current_sha256,
                             with_history=args.with_history, bundle=args.bundle), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, EOFError, KeyError, subprocess.SubprocessError, tarfile.TarError) as exc:
        sys.exit(f"Strict recovery refused. {exc}")
