"""Cross-check the original and guarded boot ABI using independently sealed captures."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import tempfile

from board_entry_memory.check import need
from boot_contract import check, host
from entry_board import checkpoint
from entry_telemetry import decode

HEADER = struct.Struct("<4I6Q")
MAGIC = 0x31524c45


def split(snapshot, off, kernel, tag, payload=None):
    """Exclude only the verified VM tag pair and final tag plus CRC from equality."""
    note = off["DIAG_OFF"]
    need(len(snapshot) == off["TOP_OFF"] == off["ARGS_OFF"]+0x4000 and
         note == off["ARGS_OFF"] + check.ARG_SIZE and note + HEADER.size + 25 <= len(snapshot),
         "unexpected diagnostic page bounds")
    inverse = 0xffffffff
    need(HEADER.unpack_from(snapshot, note) ==
         (MAGIC, MAGIC ^ inverse, tag, tag ^ inverse, 0x46d65380, 3200,
          kernel+off["TABLE_OFF"], kernel+off["ARGS_OFF"], kernel, kernel+off["LOG_OFF"]),
         "wrong EFI record")
    start = note + HEADER.size
    if payload is None:
        need(not any(snapshot[start:]), "nonzero scratch before logger")
        return (snapshot[:note+8], snapshot[note+16:])
    need(len(payload) == 24 and int.from_bytes(payload[18:22], "little") == tag and
         snapshot[start:start+25] == payload+b"\x30" and not any(snapshot[start+25:]),
         "diagnostic RAM and decoded screen disagreement")
    return (snapshot[:note+8], snapshot[note+16:start+18], snapshot[start+24:])


def audit(work, guarded):
    captures = (checkpoint, guarded)
    inputs, data, labels = [], [], []
    for spec in captures:
        stage = work/spec.MANIFEST[:8]
        stage.mkdir()
        meta = host.stage(stage, spec=spec)
        raw, result = check.cold(stage, meta, spec=spec)
        inputs.append(meta)
        data.append((raw, result))
        labels.append(dict(board_efi=hex(meta["ids"]["board"]), board_xnu=hex(meta["log_ids"]["board"]),
                           armvirt_xnu=hex(meta["log_ids"]["virt"]), board_sha256=spec.BOARD,
                           armvirt_sha256=spec.VIRTUAL, capture_sha256=spec.WITNESS))
    a, b = inputs
    need(a["kernel_sha256"] == b["kernel_sha256"] and a["offsets"] == b["offsets"] and
         len({m["log_ids"]["virt"] for m in inputs}) == 2 and
         len({m["ids"]["board"] for m in inputs}) == 2, "mixed candidate identities")
    left, right = data
    need(left[0] == right[0] and left[1] == (right[1] | {"efi_sha256": checkpoint.BOARD}),
         "different boot contracts")
    off = a["offsets"]
    kernel, = struct.unpack_from("<Q", left[0], 0x10)
    spans = {}
    for file in ("loaded.bin", "at_log.bin", "after.bin"):
        pair = []
        for spec, meta in zip(captures, inputs, strict=True):
            folder = spec.CAPTURE/"Qemu"
            tag = meta["log_ids"]["virt"]
            payload = None
            if file == "after.bin":
                payload = bytes.fromhex(decode.inspect(folder/"after.bgrx", tag)["raw"])
            parts = split(memoryview((folder/file).read_bytes()), off, kernel, tag, payload)
            pair.append(parts)
        need(pair[0] == pair[1], "unexpected cross-run kernel delta in "+file)
        spans[file] = dict(bytes_compared=sum(map(len, pair[0])), total=off["TOP_OFF"])
    return dict(scope="Two independent ArmVirt runs only", candidates=labels,
                kernel_sha256=a["kernel_sha256"], boot_args_sha256=sha256(left[0]).hexdigest(),
                bytes_per_boot_args=len(left[0]), kernel_comparisons=spans,
                per_candidate_high_bases=left[1]["historical_high_bases"], adt_supplied=False,
                board_observed=False, physical_handoff="HOLD")


def main():
    from entry_board import guarded_checkpoint
    with tempfile.TemporaryDirectory(prefix="opd-paired-") as temp:
        print(json.dumps(audit(Path(temp).resolve(), guarded_checkpoint), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
