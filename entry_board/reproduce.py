"""Rebuild a pinned pair in a separate offline directory. No launcher or device I/O."""
import argparse
import hashlib
import json
from pathlib import Path

REL = Path("workspace/Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64")
PKG = "Opd2511B22Pkg/Application/"
ASM = PKG + "PayloadData.S"
WITNESS = PKG + "witness.inc"
ROOT = Path(__file__).resolve().parents[2]/"m1-work/entry-integration"


def need(value, why):
    if not value:
        raise ValueError(why)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def inventory(directory, pin=None):
    need(directory.parent == ROOT and directory.name.startswith("run-"), "invalid build directory")
    raw = (directory/"input.json").read_bytes()
    need(pin is None or digest(raw) == pin, "manifest digest mismatch")
    meta = json.loads(raw)
    hashes = {str(p.relative_to(directory)):digest(p.read_bytes())
              for p in (directory/"Opd2511B22Pkg").rglob("*")
              if p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(directory)}
    need(len(hashes) == 27 and hashes == meta["sources"], "source inventory mismatch")
    ids = meta["ids"]
    need(json.loads((directory/"ids.json").read_bytes()) == ids and ids.keys() == {"board","virt"},
         "different label files")
    a, b = ids["board"], ids["virt"]
    need(a >> 28 == 13 and b >> 28 == 4 and len({0, a & 0xfffffff, b & 0xfffffff}) == 3 and
         meta["log_ids"] == {"board":a-0x20000000, "virt":b+0x10000000}, "invalid labels")
    return meta


def compare(original, work, pin, board, qemu, *, after, recorded=None):
    need(original != work and not work.stat().st_mode & 0o077, "distinct private output required")
    old, new = inventory(original,pin), inventory(work)
    for name, expected in (("Board",board), ("Qemu",qemu)):
        path = REL/(name+"EntryLogger.efi")
        blob = (original/path).read_bytes()
        need(digest(blob) == expected, name+" reference PE digest")
        if after:
            need(blob == (work/path).read_bytes(), name+" PE bytes differ")
            if __name__ == "__main__":
                print(name, len(blob), expected, "identical")
    # Only this assembler file carries an absolute input path. Match its
    # contents byte for byte after substituting that one quoted filename.
    need(recorded is None or after, "path relocation only for archived comparison")
    def quoted(d):
        if recorded is not None:
            d = recorded / d.relative_to(ROOT.parent.parent)
        return ('"'+str(d/PKG/"PayloadSource.bin")+'"').encode()
    asm = (work/ASM).read_bytes()
    need(asm.count(quoted(work)) == old["offsets"]["SEGMENT_COUNT"] and
         asm.replace(quoted(work),quoted(original)) == (original/ASM).read_bytes(), "incbin drift")
    normalized = dict(new["sources"])
    normalized[ASM] = old["sources"][ASM]
    data = (work/WITNESS).read_bytes()
    for role in ("board","virt"):
        src = f"0x{new['ids'][role]:08X}U".encode()
        dst = f"0x{old['ids'][role]:08X}U".encode()
        need(data.count(src) == 1, "missing witness label")
        data = data.replace(src,dst)
    normalized[WITNESS] = digest(data)
    need(new | dict(ids=old["ids"],log_ids=old["log_ids"],sources=normalized) == old, "input drift")
    if after:
        need(new["ids"] == old["ids"], "wrong rebuilt labels")
        return
    need(not any((work/f).exists() for f in ("workspace","build.log","Board.pe.json","Qemu.pe.json")),
         "refuse to change a previously built directory")
    # Change only the newly staged directory. No copying of original PE,
    # payload, object files, compiler outputs or machine instructions.
    (work/WITNESS).write_bytes(data)
    (work/"ids.json").write_text(json.dumps(old["ids"],indent=2)+"\n")
    new["ids"],new["log_ids"] = old["ids"],old["log_ids"]
    new["sources"][WITNESS] = digest(data)
    (work/"input.json").write_text(json.dumps(new,indent=2)+"\n")
    inventory(work)


if __name__ == "__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("mode",choices=("stage","compare"))
    cli.add_argument("work",type=Path)
    cli.add_argument("reference",type=Path)
    cli.add_argument("manifest")
    cli.add_argument("board")
    cli.add_argument("qemu")
    a=cli.parse_args()
    compare(a.reference.resolve(),a.work.resolve(),a.manifest,a.board,a.qemu,after=a.mode=="compare")
