"""Independent read-only syscall 366 regression for the sealed 52137415235 standalone."""
import argparse
import json
from pathlib import Path
import struct

from . import pthread_abi as abi, pthread_kernel as kernel
from .pthread_user import check

PREVIOUS = "ea9359cff91fb7390ae081c0d1de65b6cf6261e616141099742cac97a7cde31a"
DEFAULT = kernel.h.ROOT.parent / "round4/a08/pthread-abi.json"
INFO = "_source_pthread_bootstrap.info"
VERSION = ("_version_major", "_version_minor", "_version_revision")


def header(data):
    magic, cpu, sub, kind, n, extent = struct.unpack_from("<6I", data)
    check((magic, cpu, sub, kind) == (0xfeedfacf, 0x100000c, 0xc0000002, 2),
          "expected the kernel arm64e subtype and MH_EXECUTE")
    pos, builds = 32, []
    check(0 < n <= 256 and pos+extent <= len(data), "load command bounds")
    for _ in range(n):
        check(pos+8 <= 32+extent, "load command header")
        cmd, size = struct.unpack_from("<II", data, pos)
        check(size >= 8 and not size % 8 and pos+size <= 32+extent, "load command size")
        if cmd == 0x32:
            check(size == 32, "build version size")
            builds.append(struct.unpack_from("<6I", data, pos+8))
        pos += size
    check(pos == 32+extent and builds == [(2, 0x1b0000, 0x1b0000, 1, 3, 0x3bd0100)],
          "unexpected linked platform or tool version")
    return dict(arm64e_subtype=hex(sub), file_type="MH_EXECUTE", platform=2,
                minimum="27.0", sdk="27.0", linker_tool=3, linker_version="957.1.0")


def versions(image):
    result = header(image.data)
    image.names.update(kernel.h.named(image.member, {INFO, "_version", "_osrelease", *VERSION}))
    image.reference(kernel.BOOTSTRAP, 12, 0, INFO)
    info = image.fields(INFO, 0, "QII64s64s")
    check(info == (0, 1, 0, b"source-libpthread".ljust(64, b"\0"), b"519.120.4".ljust(64, b"\0")),
          "bootstrap module label")
    release = ".".join(str(image.fields(name, 0, "I")[0]) for name in VERSION)
    prefix = ("Darwin Kernel Version " + release + ": ").encode("ascii")
    check(release == "25.5.0" and image.fields("_osrelease", 0, "7s")[0] == b"25.5.0\0"
          and image.fields("_version", 0, f"{len(prefix)}s")[0] == prefix, "Darwin release")
    return dict(result, darwin_release=release, module_label="519.120.4",
                linked_libpthread_source_revision=None)


def original(path):
    # The immutable first report already binds the four client binaries, APFS and all three links.
    record = json.loads(kernel.h.sealed(path, PREVIOUS, 2616))
    check(record["kernel"]["links_sha256"] == {r: spec[1] for r, spec in kernel.PRODUCTS.items()}
          and record["client"]["files_sha256"] == abi.user.PINS,
          "original product set")
    return record


def compare(record, fields):
    frozen = record["kernel"]["common_fields"]
    check(fields == frozen and all(type(value) is type(frozen[name]) for name, value in fields.items()),
          "linked syscall fields differ")
    result = abi.compare(record["client"], fields)
    check(result == record["comparison"], "recovery comparison differs")
    return result


def review(path=DEFAULT):
    record = original(path)
    image = kernel.Product("enforced")
    identity = versions(image)
    fields = dict(**kernel.registration(image), **kernel.transfer(image))
    return dict(scope="52137415235 standalone plus the pinned three-link report, static only",
                input_sha256=image.pin, input_bytes=len(image.data), previous_sha256=PREVIOUS,
                linked_identity=identity, public_reference="libpthread-539.100.4",
                original_client_reparsed=False, original_links_reparsed=False,
                linked_fields=fields, comparison=compare(record, fields))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous", type=Path, default=DEFAULT, help="original pthread-abi.json")
    print(json.dumps(review(parser.parse_args().previous), indent=2, sort_keys=True))
