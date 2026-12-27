"""A self-contained LLVM fixture for the pinned NativeMetal MTLB/AIR readers."""
import hashlib
import struct

from locks import AIR, HERE, sha


def container(bitcode):
    """Minimal single-module parser fixture. Never loaded by Apple or the GPU."""
    def tag(name, data):
        return struct.pack("<4sH", name, len(data)) + data

    fields = (tag(b"NAME", b"opd_fill\0") + tag(b"TYPE", b"\x02")
              + tag(b"HASH", hashlib.sha256(bitcode).digest())
              + tag(b"OFFT", bytes(24)) + tag(b"MDSZ", struct.pack("<Q", len(bitcode))) + b"ENDT")
    records = struct.pack("<I", len(fields) + 4) + fields
    offset = 88 + 4 + len(records)
    head = struct.pack("<4sHHHBBHH9Q", b"MTLB", 0, 2, 6, 0, 0, 14, 0, offset + len(bitcode),
                       88, len(records), 0, 0, 0, 0, offset, len(bitcode))
    return head + struct.pack("<I", 1) + records + bitcode


def test(out, run):
    (out / "fill.ll").write_bytes((HERE / "fill.ll").read_bytes())
    run(["llvm-as-22", "fill.ll", "-o", "fixture.bc"])
    bitcode = (out / "fixture.bc").read_bytes()
    (out / "fixture.mtlb").write_bytes(container(bitcode))
    src = AIR / "src"
    run(["clang++-22", "-std=c++20", "-O0", "-UNDEBUG", "-fsanitize=address,undefined",
         "-fno-sanitize-recover=all", "-I", AIR / "include", src / "mtlb_parser.cpp",
         src / "bitcode_reader.cpp", src / "air_metadata.cpp", HERE / "frontend.cpp", "-o", "frontend"])
    run(["./frontend"])
    return dict(synthetic=True, bitcode_sha256=sha(bitcode), stage="compute", inputs=2,
                basic_blocks=3, hash_mismatch_rejected=True, truncation_rejected=True,
                nir_generated=False)
