"""Replay the two pinned IcelandUfsWindow methods against the verified App image in RAM."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from root_path import app_seal, app_streams
from root_path.volume import check, inputs

REF = inputs.LAB.parent / "upstream-references"
HERE = Path(__file__).resolve().parent
SOURCE = "268e1f03b9b323c9485825c1e66117e4fffcad33b6d9a6c22517d25ca97f2b74"
HEADER = "1db2f3ceac7b200f37737c49da684281b6917a88075e2783430878f351bca886"
REPORT = "f2ed852d2bfa9f4ee4cad48d17a59db6201fe85fa2abd5035bdc3cfb02bc87f8"
SEAL = "4062a8eab4e71f373a1977c9ed6b04d75a153f895f19b6abd1c6f27cacd1180f"


def pinned(path, digest, maximum):
    data = inputs.regular(path, maximum)
    check(sha256(data).hexdigest() == digest, "unexpected " + path.name)
    return data


def fragments(reference):
    def sources(name, digest):
        board, original = [pinned(reference/folder/"package"/name, digest, 64 << 10)
                           for folder in ("canoe-kernel/board/opd2511", "iceland")]
        check(board == original, "UFS reference drift")
        return board.decode()

    def part(text, start, end):
        i = text.index(start)
        return text[i:text.index(end, i+len(start))] + "\n"

    api = sources("IcelandUfsApi.h", HEADER)
    cpp = sources("IcelandUfs.cpp", SOURCE)
    constants = part(cpp, "namespace {", "class IcelandUfsWindow")
    spec = part(api, "struct IcelandWindowSpec {", "#ifdef __cplusplus")
    members = part(cpp, "    IcelandWindowSpec spec_", "public:")
    methods = (part(cpp, "bool IcelandUfsWindow::configure(", "bool IcelandUfsWindow::authenticatesVolume(")
               + part(cpp, "IOReturn IcelandUfsWindow::doAsyncReadWrite(", 'extern "C"'))
    check(methods.count("IcelandUfsWindow::") == 2 and "IOMalloc" not in methods
          and "iceland_ufs_io_lock();" in methods and "completion->action(" in methods,
          "host method scope")
    return {"types.inc": constants+spec, "members.inc": members, "methods.inc": methods}


def validate(original, transferred, stats):
    check(transferred == original and len(transferred) == app_seal.SIZE
          and sha256(transferred).hexdigest() == app_seal.DIGEST, "transfer identity")
    count, peak, accepted, rejected, failed = map(int, stats.split())
    check((count, peak, accepted, rejected, failed) == ((app_seal.SIZE//4096+27)//28, 28, 161, 6, 6),
          "unexpected transfer counters")
    return dict(all_bytes_equal=True, virtual_block_bytes=512, backend_sector_bytes=4096,
                bytes=len(transferred), sha256=app_seal.DIGEST, whole_image_read_calls=count,
                peak_sectors_per_call=peak, complete_requests=accepted, early_rejections=rejected,
                completed_with_io_error=failed, write_path_entered=False)


def replay(data, reference):
    check(len(data) == app_seal.SIZE and sha256(data).hexdigest() == app_seal.DIGEST, "App input pin")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        env = {"PATH": "/usr/bin:/bin", "HOME": tmp, "TMPDIR": tmp, "LC_ALL": "C"}
        for name, text in fragments(reference).items():
            (work/name).write_text(text)
        subprocess.run(["/usr/bin/clang++-22", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-O1",
                        "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-I", work,
                        HERE/"window_host.cpp", "-o", "reader"], check=True, cwd=tmp, env=env, timeout=45)
        run = subprocess.run(["./reader"], env=env, cwd=tmp, input=data, check=True,
                             capture_output=True, timeout=30)
        return run.stdout, validate(data, run.stdout, run.stderr)


def review(media, reference=REF, source=app_streams.ZBM):
    # Reuse the prior offline Image4 and signature review. Only data integrity
    # is rechecked here. The test method has no authority over trust decisions.
    report = json.loads(pinned(media/"media.json", REPORT, 64 << 10))
    app = report["app"]
    roles = report["media"]["App"]["objects"]
    check(app["sha256"] == roles["Cryptex1,AppOS"]["sha256"] == app_seal.DIGEST
          and roles["Cryptex1,AppVolume"]["sha256"] == SEAL and app["root_hash_matches_casy"],
          "prior seal review")
    root = pinned(media/"Cryptex1,AppVolume", SEAL, 229)
    delivered, stats = replay(inputs.regular(media/app_seal.APP, app_seal.SIZE), reference)
    rows, extents, block = app_seal.catalog(delivered, root[37:69])
    _, _, summary = app_streams.verify(rows, extents, block, source)
    check((len(rows), len(extents), summary) == (app["tree_records"], app["extents"], app["signed_streams"]),
          "post-transfer seal coverage")
    return dict(scope="Host-only read requests into APFS bytes already held in RAM",
                method_source_sha256=SOURCE, spec_source_sha256=HEADER, media_review_sha256=REPORT,
                transfer=stats, receipt_matched=True, sealed_streams=summary, tree_records=len(rows),
                extents=len(extents), driver_started=False, io_kit_tested=False, device_access=False,
                os_or_systemos_checked=False, persistent_data_tested=False, storage_admission="HOLD",
                execution_authorized=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--media", type=Path, required=True)
    parser.add_argument("--reference", type=Path, default=REF)
    parser.add_argument("--source", type=Path, default=app_streams.ZBM)
    try:
        result = review(**vars(parser.parse_args()))
    except (ValueError, OSError, KeyError, TypeError, struct.error, subprocess.SubprocessError) as exc:
        parser.error(f"{type(exc).__name__} {exc}")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
