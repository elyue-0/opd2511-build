"""Test a local overlay bounds patch against the genuine B40/Canoe/RamBlock ABI in RAM."""
from pathlib import Path
import hashlib
import os
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
WS = HERE.parents[2]
B40 = HERE.parents[1] / "b40"
PKG = WS / "upstream-references/canoe-kernel/board/opd2511/package"


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


def pinned(data, digest):
    require(hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() == digest, "source hash")
    return data


def ram_blob(blob):
    data = subprocess.check_output(["git", "-C", WS / "m1-work/peripherals/cache/RamBlock", "cat-file", "blob", blob],
            env=dict(os.environ, GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1"))
    return pinned(data, blob)


def run():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = root / "IcelandSourceStorage.cpp"
        src.write_bytes(pinned((PKG / src.name).read_bytes(), "58402ffb62b98cce6c22aee8540329bc448e8303"))
        for fname, sha in (("readv.cpp", "dfd22310b00fad208dd930f17d1c897d8a2ab3b42c59ee01aae6bd84769ed663"),
                           ("readv.h", "1be1a08059e55eeebcd32d4a683ddcdd77013d3801de19c4a8ce0b5f1f07a4b5")):
            data = (B40 / fname).read_bytes()
            require(hashlib.sha256(data).hexdigest() == sha, fname)
            (root / fname).write_bytes(data)
        caller = ram_blob("1e6c5cf5e935ecce9311bbeca5f482e8261fd876")
        require(b"native_ufs_store_open(persist::windowBlocks(pages), &first, &why)" in caller, "caller")
        (root / "PersistOverlay.h").write_bytes(ram_blob("8f6126aa0f326e7fa61fafc03560dcf747b58528"))
        for patched in (False, True):
            if patched:
                subprocess.run(["git", "-C", root, "apply", HERE / "limit.patch"],
                               env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(root.parent)), check=True)
            source = src.read_text()
            state = source[source.index("static uint64_t g_data_store_rel_lba"):source.index("static thread_call_t g_hb_call")]
            functions = source[source.index("int native_ufs_store_open("):source.index("unsigned native_ufs_store_gpt_check(")]
            (root / "provider.h").write_text(state + '\nextern "C" {\n' + functions + '}\n')
            subprocess.run(["clang++-22", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                            "-fno-sanitize-recover=all", "-I", root, f"-DFIX={int(patched)}", HERE / "memory.cpp",
                            root / "readv.cpp", "-o", root / "test"], check=True)
            subprocess.run([root / "test"], check=True)


if __name__ == "__main__":
    run()
