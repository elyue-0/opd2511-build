"""Revalidate the saved diskless diagnostic without starting QEMU or touching a device."""
from hashlib import sha256
from pathlib import Path
import json
from entry_board.run import OUT, profile, read, check
from entry_board.replay import verify
from entry_board.reproduce import compare

SOURCE = OUT/"run-v8lmcOmz"
COPY = OUT/"run-N2TnUjYj"
CAPTURE = SOURCE/"vm-uiat_8u1"
MACH = OUT.parent/"kernel/52109868284/mach.opd2511.entrylog"
KERNEL = "08f716faee828e879e0ea7f797e2475310988c4dc8da132ffd8cd3a8a5e75f51"
MANIFEST = "463b7242eb109ec594b939c4d10136723fc31d138063127ab07f6fdfe4123175"
COPIED = "37302b3ecb351d7a7c6adb7be489d00c3b5fdf7632161645e8cc53d4a1d50c73"
BOARD = "89ada3888649b63bfce6ef493c4eeaf62f0804cf188ba894dc88d0842aa1687c"
VIRTUAL = "5304753d3ae418707450585dfa8e53267f2358b1eb82560d1d7ffd6646042c9d"
WITNESS = "601d4205166ff5a310e930b9d7d18f51079aa559555b9d07445b08502ec1e16b"


def witness(path):
    check(path.is_dir() and not path.is_symlink(), "unavailable capture")
    h = sha256()
    count = 0
    for p in sorted(path.rglob("*")):
        check(not p.is_symlink(), "redirected capture")
        if p.is_dir():
            continue
        check(p.is_file(), "non-file capture member")
        h.update(p.relative_to(path).as_posix().encode()+b"\0"+sha256(p.read_bytes()).digest())
        count += 1
    check(count == 57 and h.hexdigest() == WITNESS, "record set drift")


def main():
    witness(CAPTURE)
    # Derive the original name only from a fully pinned capture. It is
    # never used for file I/O or to launch a guest.
    argv = read(CAPTURE/"Qemu/args.json")
    firmware = Path(argv[argv.index("-bios")+1])
    recorded = firmware.parents[5]
    check(recorded.is_absolute() and ".." not in recorded.parts, "invalid archived root")
    images = dict(Board=BOARD,Qemu=VIRTUAL)
    p = profile(SOURCE, MACH, KERNEL, images, MANIFEST)
    check(sha256((COPY/"input.json").read_bytes()).hexdigest() == COPIED, "rebuild source drift")
    compare(SOURCE, COPY, MANIFEST, BOARD, VIRTUAL, after=True, recorded=recorded)
    proof = verify(CAPTURE, p, recorded=recorded)
    check(json.loads(json.dumps(proof)) == read(CAPTURE/"result.json"), "derived result drift")
    witness(CAPTURE)
    print(json.dumps(dict(images=p["labels"],observation=proof,capture_sha256=WITNESS),indent=2))


if __name__ == "__main__":
    main()
