"""Read-only binding of a pinned build manifest to two CLANGPDB label sites.

The caller separately authenticates each complete PE and audits its control
flow. These checks cover the staged source tree, panel words and the actual
instruction sequence materializing the per-target pre-MMU log identifier.
"""
import json
from pathlib import Path
import struct

from board_entry_memory.pe_audit import need, parse, sha, unique


PROFILES = {"Board": ("board", 0xd, 0xb), "Qemu": ("virt", 4, 5)}
PKG = "Opd2511B22Pkg"
APP = PKG + "/Application/"
MEMBERS = {APP + name for name in (
    "Board.c Board.inf BootArgs.h Bridge.inc Common.c Entry.S FrameStep.inc "
    "Observation.h Payload.h PayloadData.S PayloadOffsets.h PayloadSource.bin "
    "Qemu.c Qemu.inf ReturnTile.inc Stack.S Tile.h Window.h witness.inc").split()}
MEMBERS.update(PKG + "/Library/" + name for name in (
    "BoardAdmission.c BoardAdmission.h BoardDenyB14.h BoardRanges.h "
    "Policy.c Policy.h Visual.h").split())
MEMBERS.add(PKG + "/" + PKG + ".dsc")


def _json(data):
    def checked(pairs):
        obj = dict(pairs)
        need(len(obj) == len(pairs), "duplicate JSON key")
        return obj
    obj = json.loads(data, object_pairs_hook=checked)
    need(type(obj) is dict, "expected JSON object")
    return obj


def _read(path):
    need(not path.is_symlink() and path.is_file(), "expected regular file " + path.name)
    return path.read_bytes()


def _ids(meta, saved):
    ids, logs = meta["ids"], meta["log_ids"]
    for values in (ids, logs, saved):
        need(type(values) is dict and set(values) == {"board", "virt"} and
             all(type(v) is int for v in values.values()), "expected two integer labels")
    need(ids == saved, "ids.json disagrees with pinned input")
    tags = set()
    for name, panel, log in PROFILES.values():
        tag = ids[name] & 0x0fffffff
        need(tag and tag not in tags and ids[name] >> 28 == panel and
             logs[name] == (log << 28 | tag), "label class, collision or unpaired log")
        tags.add(tag)


def _sources(work, meta):
    sources = meta["sources"]
    need(type(sources) is dict and set(sources) == MEMBERS, "unexpected source manifest")
    package = work / PKG
    need(not package.is_symlink() and package.is_dir(), "missing or redirected package")
    actual = {}
    for path in package.rglob("*"):
        need(not path.is_symlink(), "redirected package member")
        if path.is_dir():
            continue
        name = path.relative_to(work).as_posix()
        need(name in MEMBERS, "unlisted source " + name)
        data = _read(path)
        actual[name] = sha(data)
        if name == APP + "witness.inc":
            ids = meta["ids"]
            expected = (
                f'#if B22_BOARD\n#define OPD_TILE_ID 0x{ids["board"]:08X}U\n'
                f'#else\n#define OPD_TILE_ID 0x{ids["virt"]:08X}U\n#endif\n'
                '#define Color PayloadColor\n#include "Observation.h"\n#undef Color\n'
                '#include "ReturnTile.inc"\n'
                'STATIC CONST volatile UINT32 PanelLabel[3] = '
                '{0x4d44504fU,OPD_TILE_ID,~OPD_TILE_ID};\n')
            need(data == expected.encode("ascii"), "witness label declarations")
    need(actual == sources, "missing or altered staged source")
    need(actual[APP + "PayloadSource.bin"] == meta["kernel_sha256"] and
         actual[APP + "BootArgs.h"] == meta["boot_args_sha256"] and
         meta["offsets"]["PRE_MMU_LOG"] == 1, "payload or ABI binding")


def _image(data, panel, log):
    _, _, ro = parse(data)
    marker = unique(data, b"OPDM", "panel marker")
    panel_rva = ro.address(marker, 12)
    need(marker % 4 == 0 and struct.unpack_from("<II", data, marker+4) ==
         (panel, panel ^ 0xffffffff), "PanelLabel value or complement")

    # parse() already enforced one initialized RX .text with PE32+ header.
    opt = struct.unpack_from("<I", data, 60)[0] + 24
    count = struct.unpack_from("<H", data, opt - 18)[0]
    section, = (p for p in range(opt+240, opt+240+40*count, 40)
                if data[p:p+8] == b".text\0\0\0")
    vs, va, size, raw = struct.unpack_from("<4I", data, section+8)
    text = data[raw:raw+min(vs, size)]

    # Exact reviewed EntryBytes sequence. MOVN/MOVK x10 build log with the
    # upper 32 bits set. EOR x10,x10,x10,LSL #32 then STP x8,x10,[sp]
    # write log followed by ~log. x8 similarly carries the record magic.
    pos = unique(text, struct.pack("<I", 0x92967748), "log magic MOVN")
    code = struct.pack("<12I",
        0x92967748, 0x9280000a | ((~log & 0xffff) << 5),
        0xf9405669, 0xf2a62a48, 0xf2a0000a | ((log >> 16) << 5),
        0xf9406e6b, 0xca088108, 0xca0a814a,
        0xd37ef529, 0x72001e9f, 0x528d2914, 0xa9002be8)
    need(pos % 4 == 0 and text[pos:pos+len(code)] == code, "log label machine code")
    return dict(panel_id=panel, log_id=log, panel_rva=panel_rva, log_rva=va+pos,
                panel_raw=marker, log_raw=raw+pos, pe_sha256=sha(data))


def validate(work: Path, input_sha256: str, images: dict):
    """Verify a caller-pinned input and both images without executing either."""
    need(not work.is_symlink() and work.is_dir(), "invalid work directory")
    need(set(images) == set(PROFILES), "expected exactly Board and Qemu")
    raw = _read(work / "input.json")
    need(sha(raw) == input_sha256, "input.json SHA-256")
    meta = _json(raw)
    _ids(meta, _json(_read(work / "ids.json")))
    _sources(work, meta)
    targets = {}
    for target, (name, _, _) in PROFILES.items():
        path = images[target]
        need(path.resolve().is_relative_to(work.resolve()), "external image")
        targets[target] = _image(_read(path), meta["ids"][name], meta["log_ids"][name])
    return dict(input_sha256=input_sha256, source_count=len(MEMBERS), targets=targets)
