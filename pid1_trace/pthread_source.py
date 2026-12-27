"""Offline provenance of the pthread provider recorded for native build 52137415235.

Read pinned source objects as data only. No fetch, checkout, patch application,
recipe evaluation, compilation, guest access or product modification.
"""
from collections import Counter
from hashlib import sha1, sha256
import json
import os
import re
import struct
import subprocess
import tomllib

from . import pthread_enforced as strict
from .pthread_user import check

kernel = strict.kernel
ROOT = kernel.h.ROOT
LAB = ROOT.parent
CI = "b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7"
CI_TREE = "be22a6c22307230ec3828ad81fe97933e50b8402"
RESULT = "604ba5ee14382858119fb420e550602829330cb2b52bb9cb8b097526a2c4e2f5"
PATCHES = "8bba885b83c52ace04e39bf24db9637b1eeb25f1b7add623ac221fe8dc871aad"
APPLE = "1f4f5265b319111142f1bf3a27d4484ef5a98314"
APPLE_TREE = "2174b64c664eb8b474dd387f826ae57d6f8d18a9"
TAG = "libpthread-539.100.4"
REPO = "apple-oss-distributions/libpthread"
UNIXNU = "0531d414fd04dcf60a3019e6e247547c8b33a326"
UNI_TREE = "20a35781be6272957d436039b9721cacf920419e"
UNI = LAB/"b33-xnu-work/b33-49gdmrso/UniXNU"
CACHE = LAB/"m1-work/peripherals/cache/UniXNU"
PROFILE = "profiles/os/macos-27.3-26C5035r/profile.toml"
PROJECT_PATCH = "patches/xnu-12377/source-pthread-bootstrap.patch"
PROVIDER_PATCH = "patches/libpthread/explicit-kernel-address.patch"
RECIPE = "scripts/build-libpthread-kernel.py"
LINK = "scripts/build-xnu-4k-baseline.sh"
CI_FILES = ("b35/bootstrap.py", "b35/locks.json", "b36/providers.json", "m1/link.py",
            "m1/minimal.py", "build_replay/runner.py", "build_replay/enforced/runner.py",
            "build_replay/enforced/providers.py", "build_replay/enforced/receipt.py",
            "build_replay/enforced/__init__.py", ".github/workflows/opd2511-enforced.yml")
UNI_FILES = ("refer/libpthread", "patches/libpthread", PROJECT_PATCH, RECIPE, LINK,
             "scripts/kernel_target.py", "scripts/xnu_symbols.py", PROFILE)
CI_LIST = "c05bdef652ee984675cb11e704cc4c4851249a41185531d0e7127139eae485e7"
UNI_LIST = "9e994355650863bce6e9a547b1fb99efc7f2f8f6e6b2afcc8688a56faac3ca9f"
ARCHIVE = "db631c14e98e83a471249b097b6ee1523c6442fc9b2ede2aeff41cd87a75056e"
BOOT = "deb398f782823c0817bb7d8e51625707a776fcdebc0fef0f09b5579c8ea972fd"


def git(repo, *args):
    check(args[0] in ("cat-file", "ls-tree"), "read-only object access")
    env = dict(PATH=os.environ["PATH"], LC_ALL="C", GIT_OPTIONAL_LOCKS="0", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
               GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="")
    return subprocess.check_output(["git", *args], cwd=repo, env=env, timeout=20)


def oid(kind, raw):
    return sha1(f"{kind} {len(raw)}\0".encode()+raw).hexdigest()


def objects(repo, revision, tree, paths, inventory, replica=None):
    commit = git(repo, "cat-file", "commit", revision)
    check(oid("commit", commit) == revision and commit.startswith(f"tree {tree}\n".encode()),
          "Git revision and tree")
    listing = git(repo, "ls-tree", "-r", revision, "--", *paths)
    check(sha256(listing).hexdigest() == inventory, "recipe manifest")
    files = {}
    for line in listing.decode("ascii").splitlines():
        mode, kind, digest, name = line.split()
        check(mode in ("100644", "100755") and kind == "blob" and name not in files, "recipe entry")
        if replica:
            file = replica/name
            check(file.resolve(strict=True) == file, "redirected replica")
            raw = kernel.h.pid1.inputs.regular(file, 1 << 20)
        else:
            raw = git(repo, "cat-file", "blob", digest)
        check(oid("blob", raw) == digest, "recipe blob " + name)
        files[name] = raw
    return files


def manifest(b35, b36, profile, row):
    check(b35["pins"]["unixnu"] == dict(repo="UniXNU/UniXNU", commit=UNIXNU, tree=UNI_TREE),
          "UniXNU lock")
    pin = b36["libpthread"]
    check(pin == dict(repo=REPO, commit=APPLE, tree=APPLE_TREE, dest="refer/libpthread"),
          "libpthread lock")
    refs = [r for r in profile["source"] if r["name"] == "libpthread"]
    check(refs == [dict(name="libpthread", kind="refer", git=f"https://github.com/{REPO}.git",
                        ref=TAG, commit=APPLE)] and row["pins"]["libpthread"] == APPLE,
          "profile and provider revision")


def ordered(rows):
    check(len(rows) == 185 and [r["index"] for r in rows] == list(range(1, 186)), "patch order")
    buf = "".join(f"{r['index']} {r['role']}:{r['path']} {r['sha']}\n" for r in rows).encode()
    check(sha256(buf).hexdigest() == PATCHES, "ordered patch manifest")
    return buf


def patches(rows, uni):
    listing = ordered(rows)
    local = kernel.h.sealed(LAB/"m1-work/check-devices/patch-list.txt", PATCHES, 21509)
    check(local == listing, "native and WSL patch order")
    item = rows[30]
    bootstrap = uni[PROJECT_PATCH]
    check(item["path"] == PROJECT_PATCH and item["role"] == "unixnu" and
          item["sha"] == oid("blob", bootstrap) and item["size"] == len(bootstrap)
          and b'.version = "519.120.4"' in bootstrap, "startup patch")
    changes = uni[PROVIDER_PATCH].decode("ascii")
    paths = {}
    for part in changes.split("diff --git ")[1:]:
        src, dst = part.splitlines()[0].split()
        check(src[2:] == dst[2:] and src[2:] not in paths, "pthread patch path")
        removed = re.findall(r"^-(?!-)(.*)$", part, re.M)
        added = re.findall(r"^\+(?!\+)(.*)$", part, re.M)
        edits = Counter()
        for before, after in zip(removed, added, strict=True):
            if before.replace("NULL", "0") == after:
                edits["integer_zero"] += 1
            elif after.replace("(uintptr_t)kwq", "kwq") == before:
                edits["queue_address_cast"] += 1
            elif after.replace("(vm_offset_t)ptr", "ptr") == before:
                edits["trace_address_cast"] += 1
            else:
                raise ValueError("unreviewed provider patch")
        paths[src[2:]] = dict(edits)
    check(paths == {"kern/kern_support.c": {"integer_zero": 4},
                    "kern/kern_synch.c": {"queue_address_cast": 7},
                    "kern/kern_trace.h": {"trace_address_cast": 1}}, "provider diff scope")
    return dict(xnu_manifest_sha256=PATCHES, count=len(rows), bootstrap_index=31,
                bootstrap_blob=item["sha"], provider_blob=oid("blob", uni[PROVIDER_PATCH]),
                separate_provider_edits=paths)


def recipe(ci, uni):
    """Spot-check the reviewed data flow after pinning the complete files and their revisions."""
    def sequence(buf, *terms):
        start = 0
        for term in terms:
            at = buf.find(term.encode(), start)
            check(at >= start, "missing or reordered recipe step " + term)
            start = at+len(term)

    base = "build_replay/enforced/"
    sequence(ci["b35/bootstrap.py"], "def checkout(", "commit mismatch", "tree mismatch",
             '"fsck","--full"', '"checkout","--detach"', "checkout not clean")
    sequence(ci[base+"providers.py"], "b36/providers.json", "b35.checkout(staging, key)",
             "source.rename(dest)", "existing provider output", "provider archive type",
             "compile_one('libpthread'", "pthread['revision'] == report['pins']['libpthread']",
             "pthread['target_audited'] is True", "pthread['sources'] == 3",
             "not pthread['missing_kernel_names']", "def verify(", "provider changed")
    sequence(ci[base+"runner.py"], "report['pins'] = providers.stage(rd)",
             "env['UNIXNU_LIBPTHREAD_COMMIT'] = report['pins']['libpthread']",
             "providers.build(", "links(work,", "receipt.stage(")
    sequence(ci[base+"runner.py"], "for mode in receipt.MODES", "providers.verify(",
             "link.attempt(", "providers.verify(")
    sequence(ci["m1/minimal.py"], '"SOURCE_PTHREAD"', 'cfg["XNU_" + name] == "1"')
    sequence(ci["m1/link.py"], "def attempt(", "scripts/build-xnu-4k-baseline.sh")
    sequence(ci["build_replay/runner.py"], "TARGET = 'arm64e-apple-ios27.0'")
    sequence(uni[RECIPE], "refer/libpthread", "UNIXNU_LIBPTHREAD_COMMIT", "!= REVISION",
             "--porcelain", ".cache/libpthread-work", "patches/libpthread", "SOURCE = WORK",
             "'kern_init.c', 'kern_support.c', 'kern_synch.c'", "pthread519_", "report.json",
             "libpthread_kernel.a", "source_pthread_bootstrap.c", "'ar', 'rcs'")
    sequence(uni[LINK], "XNU_SOURCE_PTHREAD", "libpthread-kernel/libpthread_kernel.a",
             "-force_load,$PTHREAD_ARCHIVE", "LD_KERNEL_ARCHIVES=$KERNEL_EXTRA_ARCHIVES")
    return dict(apple_units=["kern_init.c", "kern_support.c", "kern_synch.c"],
                bootstrap_unit="source_pthread_bootstrap.c", provider_target="arm64e-apple-ios27.0",
                ci_tree=CI_TREE, ci_inventory_sha256=CI_LIST,
                uni_revision=UNIXNU, uni_tree=UNI_TREE, uni_inventory_sha256=UNI_LIST)


def receipt(row):
    check(row["revision"] == row["recheck"]["revision"] == CI and row["status"] == "PASS"
          and row["phase"] == "archive" and row["recheck"]["errors"] == []
          and row["scope"] == "ENFORCED_NATIVE_LINKS_ONLY" and row["object_cache_used"] is False
          and row["boot_demonstrated"] is False and row["pid1"] == row["physical_handoff"] == "HOLD",
          "unexpected receipt status")
    check(row["patch_list_sha256"] == PATCHES and row["pins"]["libpthread"] == APPLE,
          "source receipt")
    provider = row["providers"]["libpthread"]
    bootstrap = row["pthread_bootstrap"]
    check(provider == dict(sha256=ARCHIVE, arch="arm64e",
                           log_sha256="dd1c6d7c614d6178968fc817d76ceaa1361adc87c10f6ac89d74d825ddcda385")
          and bootstrap == dict(sha256=BOOT, filetype=1, bytes=7056, subtype=0xc0000002),
          "provider and bootstrap digests")
    link = row["links"]["standalone"]
    check(link["status"] == "PASS" and link["build_rc"] == 0
          and link["nm_undefined"] == link["ld_missing"] == link["required_missing"] == []
          and link["static"]["sha256"] == kernel.ENFORCED[1] and
          link["mach.development.bcm2837.unstripped"] ==
          dict(bytes=kernel.ENFORCED[2], sha256=kernel.ENFORCED[1]), "standalone link identity")
    return dict(result_sha256=RESULT, ci_revision=CI, repository=REPO, revision=APPLE, tree=APPLE_TREE,
                profile_tag=TAG, archive=provider, bootstrap=bootstrap, cache_used=False)


def linked():
    image = kernel.Product("enforced")
    ident = strict.versions(image)
    kernel.registration(image)
    kernel.transfer(image)
    names = kernel.h.named(image.member, {"__psynch_cvwait", "__psynch_mutexwait",
                                         "_pthread519_current_uthread", "_pthread519_pthread_kern"})
    data = image.data
    off, count, st, size = struct.unpack_from("<4I", data, image.member.commands[2])
    check(off+count*16 <= len(data) and st+size <= len(data), "symbol table")
    group, archives, bootstrap = None, [], []
    for idx, typ, _, _, va in struct.iter_unpack("<IBBHQ", memoryview(data)[off:off+count*16]):
        if typ not in (0x64, 0x66, 0x24):
            continue
        check(idx < size, "debug string offset")
        start = st+idx
        name = data[start:data.index(0, start, st+size)].rsplit(b"/", 1)[-1]
        if typ == 0x64:
            group = [name]
        elif typ == 0x66:
            if group and len(group) == 1:
                group.append(name)
            if name.startswith(b"libpthread_kernel.a("):
                archives.append(name)
        elif name == kernel.BOOTSTRAP.encode():
            check(va == image.names[kernel.BOOTSTRAP], "bootstrap debug address")
            bootstrap.append(group)
    member = b"libpthread_kernel.a(source_pthread_bootstrap.o)"
    check(archives == [member] and bootstrap == [[b"source_pthread_bootstrap.c", member]],
          "unexpected pthread debug object mapping")
    return dict(standalone_sha256=image.pin, identity=ident, bootstrap_archive_member=member.decode(),
                additional_defined_symbols=sorted(names), syscall_366_table_checked=True,
                apple_units_with_individual_debug_archive_records=0)


def review():
    row = json.loads(kernel.h.sealed(LAB/"round4/main/enforced/52137415235/result.json", RESULT, 15936))
    ci = objects(ROOT, CI, CI_TREE, CI_FILES, CI_LIST)
    uni = objects(CACHE, UNIXNU, UNI_TREE, UNI_FILES, UNI_LIST, UNI)
    b35 = json.loads(ci["b35/locks.json"])
    manifest(b35, json.loads(ci["b36/providers.json"]), tomllib.loads(uni[PROFILE].decode()), row)
    return dict(scope="52137415235 recorded source and static corroboration only", recorded=receipt(row),
                patches=patches(b35["patches"], uni), recipe=recipe(ci, uni), binary=linked(),
                apple_tree_independently_rehashed=False, provider_archive_independently_rehashed=False,
                per_apple_object_source_binding=None, boot_demonstrated=False)


if __name__ == "__main__":
    print(json.dumps(review(), indent=2, sort_keys=True))
