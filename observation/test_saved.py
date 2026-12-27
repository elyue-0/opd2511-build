"""Reject altered witnesses even when every file digest is recomputed. No guest is started."""
import json
import re
from pathlib import Path
import shutil
import sys
import tempfile

from stage import OUT
from verify import command, replay, sha, verify


def controls(folder):
    replay(folder)
    for mode, file, offset, reason in (
        ("0", "pre.bin", 33*8, "pre DAIF"),
        ("0", "post.bin", 34*8, "post DAIF mask"),
        ("1", "rejected.bin", 34*8, "DAIF on refused exit"),
        ("0", "pre.txt", "PSTATE", "QMP DAIF at pre"),
        ("0", "retained.txt", "PSTATE", "QMP DAIF at retained"),
        ("0", "post.txt", "X07", "terminal DAIF"),
        ("0", "post.map", 8, "map hash"),
        ("0", "post.bin", 11*8, "identity drift"),
        ("0", "retained.bin", 13*8+4, "retained state"),
        ("0", "post.pc", 16, "terminal MRS sequence"),
        ("1", "rejected.bin", 28*8, "EBS result"),
        ("1", "rejected.bgrx", 3, "premature display change"),
        ("0", "post.bgrx", 3, "pixels outside write set"),
        ("0", "post.ppm", -1, "scanout and guest RAM differ at post"),
        ("0", "foreign tile", None, "optical vs RAM"),
        ("1", "false post", None, "optical vs RAM"),
    ):
        with tempfile.TemporaryDirectory(dir=OUT) as tmp:
            src, work = folder/mode, Path(tmp)/mode
            work.mkdir()
            saved = json.loads((src/"result.json").read_text())
            header = "Opd2511B22Pkg/Application/Mode.h"
            for name in (*saved["files"], header):
                target = work/name
                target.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(src/name, target)
            (work/"args.json").write_text(json.dumps(command(work)))
            if offset is None:
                # Both PPM and BGRX are genuine and mutually consistent.
                donor, target = ("1/pre", "pre") if mode == "0" else ("0/post", "rejected")
                for ext in (".ppm", ".bgrx"):
                    shutil.copyfile(folder/(donor+ext), work/(target+ext))
            else:
                raw = bytearray((work/file).read_bytes())
                if isinstance(offset, str):
                    # Flip the IRQ mask without changing the width or EL.
                    match = re.search(rb"\b"+offset.encode()+rb"=([a-fA-F0-9]+)", raw)
                    pos = match.end(1)-2
                    raw[pos] = ord(format(int(chr(raw[pos]), 16) ^ 8, "x"))
                else:
                    raw[offset] ^= 0x80 if offset == 34*8 else 1
                (work/file).write_bytes(raw)
            saved["files"] = {name:sha(work/name) for name in saved["files"]}
            (work/"result.json").write_text(json.dumps(saved))
            try:
                verify(work)
            except ValueError as exc:
                if str(exc) != reason:
                    raise
            else:
                raise ValueError("accepted "+file)
            print("rejected", file, reason)


if __name__ == "__main__":
    controls(Path(sys.argv[1]).resolve())
