"""Stage only digest-checked public inputs, with no fetch or in-place edits."""
import hashlib
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
WS = HERE.parents[1]
PINS = json.loads((HERE / "sources.json").read_bytes())
GPU = Path("cpp/pm4-a740")
REGS = GPU / "third_party/mesa-registers"
MESA = Path("src/freedreno/common")
AIR = Path("cpp/air-to-nir")
ABI = "NativeAdrenoABI.h"
BOOT = "b8-admission-v1/evidence/bootenv.json"
CAPTURE = "6d6195797fc85a463d114fab52895a38cb7d19341340b654b5bdb767edf4e8d4"


def require(ok, label):
    if not ok:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verified(path, expected):
    data = path.read_bytes()
    require(sha(data) == expected, "digest drift: " + str(path))
    return data


def stage(nm, mesa, kernel, out):
    """Freeze files before invoking any build tool, including Mesa's generators."""
    def copy(root, rel, digest):
        dest = out / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(verified(root / rel, digest))

    for name, root in (("NativeMetal", nm), ("Mesa", mesa)):
        for path, digest in PINS[name]["sha256"].items():
            copy(root, path, digest)
    manifest = json.loads((out / "manifests/mesa_pin.json").read_bytes())
    for key in ("commit", "tree"):
        require(manifest["mesa_" + key] == PINS["Mesa"][key], "Mesa pin")
    files = dict(manifest["source_files"])
    files.update({"generated/" + k: v for k, v in manifest["generated_headers"].items()})
    for path, row in files.items():
        copy(nm, REGS / path, row["sha256"])
    pin = json.loads((HERE.parent / "peripherals/pins.json").read_bytes())["sources"]["Adreno740"]
    data = (kernel / ABI).read_bytes()
    oid = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
    require(oid == pin["blobs"][ABI] == "bac58f7cc91d4da235c4e13fd4f9a18ff5277fef", "KMD ABI")
    (out / ABI).write_bytes(data)
    return {
        "commits": {k: spec["commit"] for k, spec in PINS.items()} | {"Adreno740": pin["commit"]},
        "abi_blob": oid, "mesa_register_files": len(files),
        "source_files": sum(len(r["sha256"]) for r in PINS.values()) + 1 + len(files),
    }


def historical(dtb, boot):
    """The raw device tree family ID is distinct from a slice-qualified runtime ID."""
    boot_sha = json.loads((HERE.parent / "board/sources.json").read_bytes())["workspace"][BOOT]
    gop = json.loads(verified(boot, boot_sha))["gop"]
    require((gop["width"], gop["height"], gop["pixels_per_scanline"], gop["pixel_format"],
             gop["framebuffer_size"]) == (3392, 2400, 3392, 1, 32563200), "GOP facts")
    require(gop["status"] == "HOLD" and not gop["framebuffer_access_authorized"], "GOP scope")
    verified(dtb, CAPTURE)

    def prop(name, fmt="x"):
        return subprocess.check_output(
            ["fdtget", "-t", fmt, dtb, "/soc/qcom,kgsl-3d0@3d00000", "qcom," + name],
            text=True).strip()

    model, chip, ubwc = prop("gpu-model", "s"), int(prop("chipid"), 16), int(prop("ubwc-mode"), 16)
    require((model, chip, ubwc) == ("Adreno840v2", 0x44050a01, 6), "GPU facts")
    return dict(dtb_sha256=CAPTURE, gpu=model, dt_chip=hex(chip), dt_ubwc_mode=ubwc,
                slice_mask=None, gop_sha256=boot_sha, width=gop["width"], height=gop["height"],
                stride_bytes=gop["pixels_per_scanline"] * 4, gop_bytes=gop["framebuffer_size"])
