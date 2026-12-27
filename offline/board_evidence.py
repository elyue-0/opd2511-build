#!/usr/bin/env python3
"""Check only named, public board properties in the existing OPD2511 FDT capture."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tomllib

HERE = Path(__file__).resolve().parent
REF = HERE.parents[1] / "upstream-references"
DT = Path("/mnt/e/OPD2511-rescue/live-opd2511-20261225.dtb")
PINS = json.loads((HERE.parent / "peripherals/pins.json").read_text())
CAPTURE_SHA = "6d6195797fc85a463d114fab52895a38cb7d19341340b654b5bdb767edf4e8d4"


def check(ok, name):
    if not ok:
        raise ValueError(name)


def file_blob(path):
    data = path.read_bytes()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def value(node, prop, kind="x"):
    text = subprocess.check_output(["fdtget", "-t", kind, DT, node, prop], text=True).strip()
    return text if kind == "s" else [int(x, 16) for x in text.split()]


def header_values(root, rel):
    source = root / rel
    check(file_blob(source) == PINS["board"][rel], rel)
    return {name: int(number, 0) for name, number in re.findall(
        r"^#define\s+(\w+)\s+(0x[\da-fA-F]+|\d+)[uUlL]*\b", source.read_text(), re.M)}


def package_hashes(path):
    return {str(p.relative_to(path)): file_blob(p) for p in path.rglob("*") if p.is_file()}


def main():
    check(hashlib.sha256(DT.read_bytes()).hexdigest() == CAPTURE_SHA, "capture hash")
    pkg = REF / "canoe-kernel/board/opd2511/package"
    items = package_hashes(pkg)
    check(items == package_hashes(REF / "iceland/package") and len(items) == 104, "board package diff")
    description = REF / "canoe-uefi/board.toml"
    check(file_blob(description) == "fa8746be4350761a006b1dabde573a85cc6915c8", "board pin")
    cfg = tomllib.loads(description.read_text())
    platform = cfg["platform"]
    gic = value("/soc/interrupt-controller@17000000", "reg")
    check([gic[1], gic[5]] == [int(platform[k], 16) for k in ("gic_dist", "gic_redist")], "GIC")
    check(value("/soc/timer", "clock-frequency") == [platform["timebase_hz"]], "timer")
    check(value("/", "qcom,msm-id")[0] == int(platform["msm_id"], 16), "SoC")
    check(value("/", "qcom,board-id") == [int(platform["board_id"], 16), 0], "board")
    check(platform["compatible"] in value("/", "compatible", "s").split(), "platform")
    gpu = header_values(pkg, "adreno840/IcelandGpuBoard.h")
    kgsl = "/soc/qcom,kgsl-3d0@3d00000"
    check(value(kgsl, "reg")[1] == gpu["IG_GPU_BASE"], "GPU MMIO")
    check(value(kgsl, "qcom,chipid") == [0x44050a01], "GPU chip")
    check(value("/soc/kgsl-smmu@3da0000", "reg")[1] == gpu["IG_SMMU_BASE"], "GPU SMMU")
    check(value("/soc/clock-controller@3d90000", "reg") == [0, gpu["IG_GPUCC_BASE"], 0, gpu["IG_GPUCC_SIZE"]], "GPU clock")
    direct = header_values(pkg, "touch/IcelandTouchBoard.h")
    qup = "/soc/qcom,qupv3_4_geni_se@1ac0000"
    spi = qup + "/spi@1a80000"
    touch = spi + "/nt36536@0"
    check(value(qup, "reg")[1] == direct["TB_QUP_WRAPPER_BASE"], "wrapper")
    check(value(spi, "reg") == [direct["TB_SE_BASE"], direct["TB_SE_SIZE"]], "SPI range")
    check(value(spi, "interrupts") == [0, 0x358, 4], "SPI IRQ")
    check(value(touch, "compatible", "s") == cfg["touch"]["compatible"], "touch")
    check(value(touch, "irq-gpio")[1] == direct["TB_GPIO_IRQ"], "GPIO IRQ")
    check(value(touch, "spi-max-frequency") == [direct["TB_SPI_MAX_HZ"]], "SPI limit")
    check(value(touch, "touchpanel,panel-coords") == [direct["TB_PANEL_X_MAX"], direct["TB_PANEL_Y_MAX"]], "panel")
    check(value(touch, "touchpanel,display-coords") == list(map(int, cfg["panel"]["resolution"].split("x"))), "resolution")
    video = header_values(pkg, "video/KaanapaliVideoCc.h")
    vidc = "/soc/qcom,vidc@2000000"
    check(value(vidc, "reg") == [0, video["KAANAPALI_IRIS_BASE"], 0, video["KAANAPALI_IRIS_SIZE"]], "Iris MMIO")
    check(value(vidc, "interrupts") == [0, 174, 4], "Iris IRQ")
    check(value("/soc/wcn786x", "compatible", "s") == "qcom,wcn786x", "wireless family")
    print(json.dumps(dict(capture=CAPTURE_SHA, identical_package_files=len(items), gic=[hex(gic[1]), hex(gic[5])],
        clock_hz=platform["timebase_hz"], gpu=value(kgsl, "qcom,gpu-model", "s"),
        panel=cfg["panel"]["resolution"], touch=value(touch, "chip-name", "s"), touch_spi_hz=direct["TB_SPI_MAX_HZ"],
        touch_firmware_id=value(touch, "firmware_name", "s"), video=value(vidc, "compatible", "s"),
        wifi_family="wcn786x", firmware_qualified=False, execution="HOLD"), indent=2))


if __name__ == "__main__":
    main()
