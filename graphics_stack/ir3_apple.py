"""Read our original Apple Metal fixture from the exact private CI archive, without extraction."""
from io import BytesIO
import json
import struct
from zipfile import ZipFile
from locks import HERE, require, sha, verified

RUN = 52151065547
REV = "4b925f1342760fd7598e2c4039280796fbf5f4b6"
ZIP = "7648291c8f9cd19949e6f6726862ca2e6beacae257c7fa884e0c2c255741fd9c"
LIBRARY = "da9905e96e305358e8cb0c9a2b31fa2c4d173453b2e528c5e170e8ed5b273b67"
WRAPPER = "7e3840705658066ddcbf3ffb22383212615e10e9736581c07d8bf3bce18bdf5e"


def air(data):
    require(len(data) == 4004 and data[:4] == b"MTLB" and
            struct.unpack_from("<Q", data, 16)[0] == len(data), "Metal library header")
    start, size = struct.unpack_from("<QQ", data, 72)
    require((start, size) == (318, 3328) and data[118:124] == b"HASH\x20\x00",
            "Metal bitcode region")
    module = data[start:start + size]
    require(sha(module) == data[124:156].hex() == WRAPPER and
            struct.unpack_from("<4I", module) == (0x0b17c0de, 0, 20, 3300) and
            module[20:24] == b"BC\xc0\xde", "Apple module hash or wrapper")
    require(sha(data) == LIBRARY, "Apple library digest")
    return module


def stage(path, out):
    require(not path.is_symlink() and path.is_file() and path.stat().st_size == 4860, "SDK receipt size")
    with ZipFile(BytesIO(verified(path, ZIP))) as z:
        require(len(z.infolist()) == 4 and set(z.namelist()) ==
                {"revision.txt", "vz.json", "components/inventory.json", "components/grid.metallib"},
                "SDK artifact members")
        require(z.read("revision.txt") == (REV+"\n").encode(), "SDK source revision")
        report = json.loads(z.read("components/inventory.json"))
        data = z.read("components/grid.metallib")
    item = report["metal"]
    require(report["xcode"] == "Xcode 26.6\nBuild version 17F113" and
            report["sdk"] == "26.5" and report["sdk_build"] == "25F70" and
            item["status"] == "COMPILED_ONLY" and item["gpu_submission"] is False and
            item["source_sha256"] == sha((HERE / "opd_grid.metal").read_bytes()) and
            item["sha256"] == LIBRARY and item["bytes"] == len(data), "SDK Metal identity")
    module = air(data)
    (out / "apple.mtlb").write_bytes(data)
    (out / "apple.bc").write_bytes(module)
    return dict(run=RUN, revision=REV, zip_sha256=ZIP, module_sha256=WRAPPER, library=item)
