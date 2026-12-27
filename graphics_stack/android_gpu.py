#!/usr/bin/env python3
"""Read OPPO's pinned Canoe GPU tables and a sealed, historical Android capture offline."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from locks import CAPTURE, HERE, WS, PINS, require, sha, verified
from plane_views import UMD, UMD_SHA

LOCAL = WS / "round4/a11"
PHASE = Path("/mnt/e/OPD2511-rescue/phase0/capture-20261225-001843-cf5efd39")
MANIFEST = "c129e81fb39564fca00ea2a37711cab84cea1ae41de4a151cbe18020f6d886fe"
PUBLIC = HERE / "android_gpu_sources.json"
AIR_REPORT = "c89f53992e01853c5a755bb890eed52c589f437f76e9ea8e5bbe58948e70cd1f"
COMPAT = ["qcom,adreno-gpu-gen8-2-1", "qcom,kgsl-3d0"]
GL_FEATURES = (
    "GL_KHR_texture_compression_astc_ldr", "GL_KHR_texture_compression_astc_hdr",
    "GL_EXT_texture_compression_s3tc", "GL_EXT_texture_compression_rgtc",
    "GL_EXT_texture_compression_bptc", "GL_OES_packed_depth_stencil",
    "GL_OES_texture_stencil8", "GL_OES_texture_view", "GL_OES_shader_image_atomic",
    "GL_EXT_geometry_shader", "GL_EXT_tessellation_shader", "GL_EXT_texture_buffer",
    "GL_EXT_shader_framebuffer_fetch", "GL_EXT_buffer_storage",
)


def one(items, what):
    values = list(items)
    require(len(values) == 1, what)
    return values[0]


def expect(text, *strings):
    for s in strings:
        require(s in text, "missing source anchor: " + s)


def blob(data, oid):
    require(hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() == oid, "source blob drift")
    return data.decode("utf-8-sig")


def sources(base, graphics, vendor):
    roots = dict(base=base, graphics=graphics, vendor=vendor)
    src = {}
    for group, entry in json.loads(PUBLIC.read_bytes()).items():
        for rel, row in entry["files"].items():
            name = Path(rel).name
            require(name not in src, "ambiguous vendor filename")
            src[name] = blob(verified(roots[group] / rel, row["sha256"]), row["git_blob"])
    require(len(src) == 15, "source count")
    return src


def capture(phase, unixnu):
    files = json.loads(verified(phase / "manifest.json", MANIFEST))["files"]

    def read(name):
        data = verified(phase / name, files[name]["sha256"])
        require(len(data) == files[name]["bytes"], "phase length")
        return data

    for rel, digest in json.loads((HERE.parent / "board/sources.json").read_bytes())["unixnu"].items():
        verified(unixnu / rel, digest)
    sys.path.insert(0, str(unixnu.parent))
    from unixnu import devicetree as dt
    require(Path(dt.__file__).resolve() == unixnu.resolve() / "devicetree.py", "FDT module")
    data = read("live.dtb")
    require(sha(data) == CAPTURE, "historical FDT")
    return dt.read_fdt(data), read("extended.txt").decode()


def renderer(text):
    lines = text.splitlines()
    idx = one((i for i, s in enumerate(lines) if s.startswith("GLES: ")), "GLES record")
    version = re.fullmatch(r"GLES: Qualcomm, Adreno \(TM\) 840, OpenGL ES (3\.2) V@([0-9.]+) \(GIT@.*", lines[idx])
    require(version and version[2] == "0842.41", "Android renderer")
    gl = set(lines[idx + 1].split())
    require(set(GL_FEATURES) <= gl, "Android GLES extension set")
    devices = text.split("=== platform devices ===\n", 1)[-1].split("===", 1)[0].splitlines()
    require(text.count("=== platform devices ===\n") == 1 and
            all(devices.count(name) == 1 for name in ("3d00000.qcom,kgsl-3d0", "3da0000.kgsl-smmu",
                "3da0000.qcom,kgsl-iommu:gfx3d_lpac", "3da0000.qcom,kgsl-iommu:gfx3d_user")),
            "KGSL platform devices")
    return dict(renderer="Qualcomm Adreno (TM) 840", gles=version[1], driver="V@" + version[2],
                observed_extensions=list(GL_FEATURES), kgsl_devices_enumerated=True,
                kgsl_module_build_id=None)


def child(node, name):
    return one((n for n in node.children if n.name == name and n.enabled()), "missing or duplicate " + name)


def ids(dts):
    values = one(re.findall(r"qcom,msm-id\s*=\s*([^;]+);", dts), "msm-id")
    return {(int(a, 0), int(b, 0)) for a, b in re.findall(r"<(\w+)\s+(\w+)>", values)}


def identify(src, root, gpu):
    expect(src["canoep-v2.dtsi"], '#include "canoe-v2.dtsi"')
    expect(src["canoe-v2.dtsi"], '#include "canoe.dtsi"')
    expect(src["canoe.dtsi"], "msm_gpu: qcom,kgsl-3d0@3d00000 { };")
    expect(src["canoe-v2-gpu.dts"], '#include "canoe-v2-gpu.dtsi"', '#include "canoe-v2-gpu-pwrlevels.dtsi"')
    live = root.cells("qcom,msm-id")
    pairs = set(zip(live[::2], live[1::2], strict=True))
    common = ids(src["canoe-v2-gpu.dts"]) & pairs
    require(ids(src["canoep-v2.dtsi"]) == {(661, 0x20000)} and (661, 0x20000) in common, "CanoeP v2 ID")
    require(not ids(src["canoep-sg-v2-gpu.dts"]) & pairs, "SG overlay is a different device")
    expect(src["canoep-sg-v2-gpu.dts"], 'qcom,gpu-model = "Adreno34v2";')
    expect(src["canoe-gpu.dtsi"], 'qcom,gpu-model = "Adreno840";', "qcom,chipid = <0x44050a00>;",
           "qcom,ubwc-mode = <6>;", "qcom,min-access-length = <32>;")
    expect(src["canoe-v2-gpu.dtsi"], '#include "canoe-gpu.dtsi"', 'qcom,gpu-model = "Adreno840v2";',
           'compatible = "qcom,adreno-gpu-gen8-2-1", "qcom,kgsl-3d0";', "qcom,chipid = <0x44050a01>;")
    require(gpu.strings("compatible") == COMPAT and gpu.strings("qcom,gpu-model") == ["Adreno840v2"]
            and gpu.scalar("qcom,chipid") == 0x44050a01 and gpu.scalar("qcom,ubwc-mode") == 6
            and gpu.scalar("qcom,min-access-length") == 32
            and gpu.strings("nvmem-cell-names") == ["gpu_debug_bus_bin", "speed_bin", "cpr_rev"]
            and not any(n.name == "qcom,gpu-models" for n in gpu.children), "GPU DT identity")
    return dict(model="Adreno840v2", family_id="0x44050a01", compatible=COMPAT, ubwc_mode=6,
                min_access_bytes=32, common_overlay_ids=sorted(common), exact_overlay_selected=None)


def power_rows(src):
    text = src["canoe-v2-gpu-pwrlevels.dtsi"]
    expect(src["canoe-gpu.dtsi"], "FC_UNKNOWN 0x0", "PCODE_UNKNOWN 0",
           "SKU_CODE(pcode, featurecode) ((pcode << 16) + featurecode)")
    blocks = re.split(r"qcom,gpu-pwrlevels-(\d+)\s*\{", text)[1:]
    rows = []
    for index, body in zip(blocks[::2], blocks[1::2], strict=True):
        require(int(index) == len(rows), "power bin order")
        initial = int(one(re.findall(r"qcom,initial-pwrlevel = <(\d+)>", body), "initial level"))
        speed = re.findall(r"qcom,speed-bin = <(\w+)>", body)
        wildcard = "qcom,sku-codes = <SKU_CODE(PCODE_UNKNOWN, FC_UNKNOWN)>;" in body
        require(len(speed) + int(wildcard) == 1, "bin selector")
        entries = re.findall(r"qcom,gpu-pwrlevel@(\d+)\s*\{\s*reg = <(\d+)>;\s*"
                             r"qcom,gpu-freq = <(\d+)>;", body)
        require(len(entries) == body.count("qcom,gpu-freq =") and
                all(int(a) == int(b) == i for i, (a, b, _) in enumerate(entries)), "level order")
        hz = [int(f) for _, _, f in entries]
        require(hz == sorted(set(hz), reverse=True) and 0 <= initial < len(hz), "GPU frequency order")
        rows.append(dict(index=int(index), speed_bin=int(speed[0], 0) if speed else None,
                         sku_codes=[0] if wildcard else [], initial=initial, hz=hz))
    return rows


def compare_power(rows, live):
    require(rows == live, "OPPO and Android power bins differ")
    require([r["speed_bin"] for r in rows] == [0xdd, 0xfc, 0x111, None]
            and [len(r["hz"]) for r in rows] == [16, 18, 19, 19]
            and [r["hz"][0] for r in rows] == [1050000000, 1200000000, 1300000000, 1300000000]
            and all(r["hz"][r["initial"]] == 222000000 and r["hz"][-1] == 160000000 for r in rows),
            "expected power tables")
    return dict(bins=rows, default_entry_hz=222000000, selected_bin=None,
                speed_bin=None, current_hz=None, maximum_hz=None)


def power(src, gpu):
    expect(src["adreno.c"], 'adreno_read_fuse(pdev, "speed_bin")', "match = (bin == device->speed_bin);",
           "sku_code == 0 || device->soc_code == sku_code", "pwr->default_pwrlevel = level;")
    bins = child(gpu, "qcom,gpu-pwrlevel-bins")
    live = []
    for i, node in enumerate(bins.children):
        require(node.enabled() and node.name == f"qcom,gpu-pwrlevels-{i}", "live bin index")
        hz = []
        for j, level in enumerate(node.children):
            require(level.enabled() and level.name == f"qcom,gpu-pwrlevel@{j}" and level.scalar("reg") == j,
                    "live level index")
            hz.append(level.scalar("qcom,gpu-freq"))
        live.append(dict(index=i, speed_bin=node.scalar("qcom,speed-bin") if "qcom,speed-bin" in node.properties
                         else None, sku_codes=node.cells("qcom,sku-codes"),
                         initial=node.scalar("qcom,initial-pwrlevel"), hz=hz))
    return compare_power(power_rows(src), live)


def kgsl(src, root):
    table = src["adreno-gpulist.h"]
    core = one(re.findall(r"adreno_gpu_core_gen8_2_1 = \{(.*?)\n\};", table, re.S), "KGSL core")
    expect(table, "&adreno_gpu_core_gen8_2_1.base,")
    expect(core, "DEFINE_ADRENO_REV(ADRENO_REV_GEN8_2_1,", f'.compatible = "{COMPAT[0]}"',
           ".gpudev = &adreno_gen8_hwsched_gpudev.base", ".uche_gmem_alignment = SZ_64M",
           ".gmem_size = 18 * SZ_1M", ".highest_bank_bit = 16")
    expect(src["adreno.c"], "of_device_is_compatible(node,", "return adreno_gpulist[i];",
           'of_property_read_u32(pdev->dev.of_node, "qcom,chipid", chipid)')
    expect(src["adreno.h"], "ADRENO_REV_GEN8_2_1 = ADRENO_GPUREV_VALUE(8, 2, 1)",
           "return adreno_is_gen8_2_0(adreno_dev) || adreno_is_gen8_2_1(adreno_dev)")
    expect(src["adreno_gen8.c"], "GET_SLICE_MASK(GEN8_2_0_NUM_PHYSICAL_SLICES, slice_mask)",
           "chipid |= FIELD_PREP(GENMASK(7, 4), hweight32(slice_mask))",
           "gpucore->gmem_size / GEN8_2_0_NUM_PHYSICAL_SLICES) *", "gen8_get_num_slices(adreno_dev)",
           'of_property_read_u32(device->pdev->dev.of_node, "qcom,ubwc-mode", &mode)',
           "case KGSL_UBWC_6_0:", "of_fdt_get_ddrtype() == 0x7", "adreno_dev->highest_bank_bit = 14;")
    expect(src["adreno_gen8.h"], "FIELD_GET(GENMASK(num_slices, 0), (value))",
           "return hweight32(gen8_dev->slice_mask);")
    expect(src["of_common.h"], 'of_find_node_by_path("/memory")', '"ddr_device_type"', "return ddr_type;")
    require(re.search(r"#define KGSL_UBWC_6_0\s+6\b", src["msm_kgsl.h"]), "UBWC enum")
    physical = int(one(re.findall(r"#define GEN8_2_0_NUM_PHYSICAL_SLICES\s+(\d+)",
                                  src["adreno_gen8.h"]), "physical slices"))
    ddr = child(root, "memory").scalar("ddr_device_type")
    require(physical == 3 and ddr == 8, "Canoe GPU and memory configuration")
    fields = one(re.findall(r"\.features = ([^,]+),", core), "KGSL features")
    features = [f.strip() for f in fields.split("|")]
    require({"ADRENO_IOCOHERENT", "ADRENO_AQE", "ADRENO_LPAC", "ADRENO_HW_FENCE"} <= set(features),
            "KGSL declarations")
    return dict(core_revision="8.2.1", gpudev="adreno_gen8_hwsched_gpudev", table_features=features,
                ddr_device_type=ddr, expected_highest_bank_bit=16, physical_slices=physical,
                gmem_bytes_per_active_slice=(18 << 20) // physical, uche_gmem_alignment=64 << 20,
                active_slice_mask=None, active_slices=None, runtime_chip_id=None, gmem_bytes=None)


def topology(mask):
    """Model the KGSL count field for comparison only. No assumed active bits."""
    if mask is None:
        return None
    require(type(mask) is int and 0 <= mask <= 0xffffffff, "invalid mask")
    # The macro takes an inclusive high bit of 3. Do not count the full low byte.
    count = (mask & 0xf).bit_count()
    require(0 < count <= 3, "slice count outside hardware limits")
    return dict(active_count=count, chip_id=hex(0x44050a01 | count << 4), gmem_bytes=count * (6 << 20))


def architecture(mesa, nm, prior, board_code, abi_dir):
    def pinned(name, root, rel):
        return verified(root / rel, PINS[name]["sha256"][rel]).decode()

    source = pinned("Mesa", mesa, "src/freedreno/common/freedreno_devices.py")
    mesa_id = int(one(re.findall(r'GPUId\(chip_id=(\w+), name="Adreno \(TM\) 840"\)', source),
                      "Mesa A840"), 0)
    require(mesa_id == 0xffff44050a31, "Mesa topology")
    prior = json.loads(verified(prior, AIR_REPORT))
    require(prior["host_probe_pass"] and prior["historical"]["dtb_sha256"] == CAPTURE and
            all(prior["inputs"]["commits"][k] == PINS[k]["commit"] for k in ("NativeMetal", "Mesa")),
            "compiler control provenance")
    examples = []
    for mask in (1, 3, 7):
        case = topology(mask)
        supported = (int(case["chip_id"], 0) | 0xffff00000000) == mesa_id
        baseline, checked = (8, 8) if supported else (7, 0)
        require(f'{case["chip_id"]} original_gen={baseline} checked_gen={checked}'
                in prior["air"]["comparisons"], "compiled AIR selector")
        examples.append(case | {"exact_mesa_profile": supported})
    pins = json.loads((HERE.parent / "peripherals/pins.json").read_bytes())
    power = blob((board_code / "adreno840/IcelandGpuPower.cpp").read_bytes(),
                 pins["board"]["adreno840/IcelandGpuPower.cpp"])
    expect(power, "__builtin_popcount(gM7.slices & 0xffu)", "0x44050a31u, 18u << 20",
           "16, 6, 1, 6, NativeAdrenoDeviceClientIova, 0")
    abi = blob((abi_dir / "NativeAdrenoABI.h").read_bytes(),
               pins["sources"]["Adreno740"]["blobs"]["NativeAdrenoABI.h"])
    expect(abi, "NativeAdrenoDeviceClientIova = 1", "NativeAdrenoDeviceCachedCoherent = 2")
    rust = pinned("NativeMetal", nm, "rust/backend-xnu-adreno/src/abi.rs")
    expect(rust, "CLIENT_IOVA: u32 = 1;", "CACHED_COHERENT: u32 = 2;")
    schema = pinned("NativeMetal", nm, "schema/rust/src/resource.rs")
    expect(schema, "0x4405_0A01", "ADRENO840_CHIP_MASK: u32 = 0xFFFF_FF00")
    umd = verified(nm / UMD, UMD_SHA).decode()
    expect(umd, "case MTLGPUFamilyMac2:", "case MTLGPUFamilyMetal3:",
           "supportsBCTextureCompression { return YES; }", "supportsASTCTextureCompression {",
           "maxThreadgroupMemoryLength { return 32768; }")
    fields = one(re.findall(r"pub struct NativeAdrenoAbiDeviceInfo \{([^}]+)", rust), "Rust device info")
    names = re.findall(r"pub (\w+):", fields)
    c_fields = one(re.findall(r"struct NativeAdrenoAbiDeviceInfo \{([^}]+)", abi), "C device info")
    require(names == re.findall(r"uint(?:32|64)_t (\w+);", c_fields), "wire fields")
    pending = {
        "topology": ["chip_id", "gmem_bytes"],
        "address_space": ["gmem_base", "uche_trap_base", "va_start", "va_size"],
        "compression": ["highest_bank_bit", "ubwc_swizzle", "macrotile_mode", "ubwc_version"],
        "native_mapping_and_coherency": ["flags"],
    }
    require(sum(pending.values(), []) + ["reserved"] == names, "unreviewed device field")
    return dict(umd_sha256=UMD_SHA, withheld_device_fields=pending,
                reference_board_commit=pins["board_commit"], mesa_record=hex(mesa_id),
                synthetic_slice_counts=examples, known_flag_values={"CLIENT_IOVA": 1, "CACHED_COHERENT": 2},
                board_verified_flags=[], native_device_info=None, metal_families_verified=[],
                device_publication="HOLD", hardware_qualified=False)


def run(args):
    src = sources(args.base, args.graphics, args.vendor or args.graphics)
    root, text = capture(args.phase, args.unixnu)
    gpu = child(child(root, "soc"), "qcom,kgsl-3d0@3d00000")
    return dict(scope="HISTORICAL_ANDROID_AND_PUBLIC_SOURCE_ONLY",
                provenance=dict(capture_manifest=MANIFEST, dtb=CAPTURE, public_sources=sha(PUBLIC.read_bytes()),
                                selector_report=AIR_REPORT, checker=sha(Path(__file__).read_bytes()),
                                profile_sha256=sha((HERE / "android_profile.hpp").read_bytes()),
                                tests_sha256=sha((HERE / "test_android_gpu.py").read_bytes())),
                android=renderer(text), dt=identify(src, root, gpu), kgsl=kgsl(src, root), power=power(src, gpu),
                native=architecture(args.mesa, args.native_metal, args.prior, args.board, args.abi))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", type=Path, default=PHASE)
    parser.add_argument("--base", type=Path, default=WS / "round4/a09/oppo/0")
    parser.add_argument("--graphics", type=Path, default=LOCAL / "oppo")
    parser.add_argument("--vendor", type=Path, help="separate OPPO vendor header checkout")
    parser.add_argument("--unixnu", type=Path, default=WS / "b33-xnu-work/b33-49gdmrso/UniXNU/scripts/unixnu")
    parser.add_argument("--mesa", type=Path, default=LOCAL / "mesa")
    parser.add_argument("--native-metal", type=Path, default=LOCAL / "a840")
    parser.add_argument("--prior", type=Path, default=LOCAL / "host-2/result.json")
    parser.add_argument("--board", type=Path, default=WS / "upstream-references/canoe-kernel/board/opd2511/package")
    parser.add_argument("--abi", type=Path, default=WS / "m1-work/peripherals/seed/Adreno740")
    print(json.dumps(run(parser.parse_args()), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
