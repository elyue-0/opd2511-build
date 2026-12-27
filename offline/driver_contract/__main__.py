"""Host provider-input checks for saved single-CPU QEMU chains. No guest execution.

python3 -B offline/driver_contract [--chain chain/test-...]
Tests the legacy input, explicit-cell profiles and in-memory property omissions.
This does not simulate the live I/O Registry, matching order, MMIO or IRQ delivery.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LAB = ROOT.parent / "m1-work"
DERIVED = LAB / "check4"
XNU = DERIVED / "xnu"
KERNEL = XNU / "iokit/Kernel"
sys.path.insert(0, str(ROOT / "board"))
from audit import parse_adt, require


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fixed(path, expected):
    raw = path.read_bytes()
    require(sha(raw) == expected, f"source drift: {path}")
    return raw.decode()


def build(directory):
    def lines(path, digest, *ranges):
        text = fixed(path, digest).splitlines(keepends=True)
        return "".join("".join(text[a-1:b]) + "\n" for a, b in ranges)

    def io(name, digest, *ranges):
        return lines(KERNEL / (name + ".cpp"), digest, *ranges)

    # Exact line spans are bound to these hashes. No substitutions in the functions.
    arm = DERIVED / "ArmCpu/ArmCpu.cpp"
    cpu = "e88424566b0314776012a30dd45d17bd2e0d7c2f937ec5c06284e076e59029a5"
    platform = LAB / "cpu-lab/ArmDTPlatform/ArmDTPlatform.cpp"
    dt = "9a87dab14cc7a028bc5f692ceb1368b2ebe584de902f383f16b201f76cec66ac"
    (directory / "matches.inc").write_text(
        io("IODeviceTreeSupport", "ad59e33481df5b0959a1ea9b2a8f495d0fba4b708b71f21a84bf851ccbedb3b1", (915, 992)) +
        io("IORegistryEntry", "9f935fb858996f2260222a0f28e18e0148c14cafd9f9f2fb63477559d28f2b9e", (1250, 1277)) +
        io("IOService", "eb88d26393116579f86932497fe99961db55ed095a5e33457d9c166392bc9154", (772, 777)) +
        io("IOPlatformExpert", "c5783c32c125aa1d3245acda1edba91f6284c9271c0374b307c8140b5c34a7b5",
           (2087, 2092), (1625, 1639)) + lines(platform, dt, (154, 176)))
    # Only the leading structure and property tests of configure, no effects.
    (directory / "structure.inc").write_text(lines(platform, dt, (228, 247)))
    (directory / "cpu_ids.inc").write_text(
        lines(XNU / "osfmk/arm64/proc_reg.h", "6034310e47ffc5a127fde6ba4fc61c0669b2fffec146cfcb36beb920b2ff3525",
              (1064, 1072)) +
        lines(XNU / "osfmk/arm64/machine_routines.c", "cf834e617d3d6030f14135bf87dcd1f935378cae094938fda6282b4028b03c0f",
              (1461, 1465), (1473, 1485)))
    (directory / "cpu.inc").write_text(lines(arm, cpu, (27, 27), (161, 161), (217, 217), (506, 591)))
    (directory / "pe.inc").write_text(lines(
        XNU / "pexpert/pexpert/pexpert.h", "ac8e38e00647ad7165a539cd4719cec4ab341668abe85d49e15ac9be6c672fbc",
        (191, 217)))
    (directory / "frequency.inc").write_text(io(
        "IOCPU", "832013e8681fab08cc9552a060a631786b372716a3b78ef3ed1b1edf544a9d13", (419, 420)))
    table = fixed(KERNEL.parent / "KernelConfigTables.cpp",
                  "6df10584633949ab3574094b6afc8cf3bc954680edbcf84f32cd9b2ddf674233")
    keys = []
    for driver in ("ArmDTPlatform", "ArmVirtPlatform"):
        name, = re.findall(r"'IOClass'\s*=\s*" + driver +
                           r";[^}]+?'IOProviderClass'\s*=\s*IOPlatformExpertDevice;[^}]+?'IONameMatch'\s*=\s*'([^']+)'", table)
        keys.append(name)
    require(re.search(r"'IOClass'\s*=\s*ArmCpu;[^}]+?'IOProviderClass'\s*=\s*IOPlatformDevice;", table),
            "CPU personality")
    exe = directory / "probe"
    subprocess.run(["g++", "-std=c++17", "-O1", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                    "-fsanitize=undefined", "-fno-sanitize-recover=all", "-I", directory, HERE / "host.cpp",
                    "-o", exe], check=True, env=dict(os.environ, TMPDIR=str(directory)))
    return exe, keys


def timer_check(spec, ppi, mask):
    # arm,armv8-timer lists the EL1 virtual timer third. PPI indices are relative to INTID 16.
    require(len(spec) == 12 and spec[6:9] == [1, ppi - 16, 4] and 16 <= ppi < 32
            and mask == 1 | (1 << ppi), "virtual timer route")


def inputs(folder):
    result = json.loads((folder / "result.json").read_bytes())

    def read(name):
        data = (folder / name).read_bytes()
        require(sha(data) == result["files"][name], f"capture drift: {name}")
        return data

    require(result["kernel_sha256"] == "0e21cb26e21ad99b4ba34373df5fd6f964ac3d7e9e0755ac6e5971ca53fa6c7f",
            "unexpected fileset, recheck provider version")
    require(result["uefi_used"] and result["fileset"] and result["physical_handoff"] == "HOLD"
            and not result["boot_demonstrated"] and not result["synthetic_fixture"], "scope")
    raw = read("qemu.adt")
    require(sha(raw) == result["adt_va_sha256"], "guest ADT")
    tree = parse_adt(raw)
    # parse_adt normalizes the root path. Recover the actual root name from the record.
    key, n = struct.unpack_from("<32sI", raw, 8)
    require(key.rstrip(b"\0") == b"name" and n > 1, "root name")
    tree[""]["name"] = raw[44:44+n]
    cmd = read("boot_args.bin")[108:1132].split(b"\0")[0].split()
    require(not any(x.split(b"=")[0] in (b"armcpu-skip-gic", b"smp") for x in cmd), "non-default controls")
    vt = folder / "virt.dtb"
    require(sha(read(vt.name)) == json.loads(read("platform.json"))["fdt_sha256"], "guest FDT")

    def dt(*properties, strings=False):
        cmd = ["fdtget", "-t", "s" if strings else "x", vt, *properties]
        words = subprocess.check_output(cmd, text=True, timeout=5).split()
        return words if strings else [int(w, 16) for w in words]

    clock, = re.findall(rb"^B28 CLOCK ([0-9A-F]{16}) ([0-9A-F]{16}) ", read("serial.log"), re.M)
    mp, hz = (int(x, 16) for x in clock)
    require(mp == 0x80000000 and dt("/cpus", "#address-cells", "/cpus", "#size-cells",
            "/cpus/cpu@0", "reg") == [1, 0, mp & 0xffffff], "guest CPU affinity")
    cpu = tree["/cpus/cpu0"]
    require([p for p in tree if p.startswith("/cpus/")] == ["/cpus/cpu0"] and
            cpu["state"] == b"running\0" and cpu["reg"] == struct.pack("<I", mp & 0xffffff), "boot CPU")
    require(cpu["timebase-frequency"] == struct.pack("<I", hz) and hz == result["cntfrq_hz"], "counter")
    gic = "/intc@8000000"
    require(dt(gic, "compatible", strings=True) == ["arm,gic-v3"] and
            dt("/timer", "compatible", strings=True)[0] == "arm,armv8-timer", "QEMU timer and GIC")
    parent, handle, cells = dt("/", "interrupt-parent", gic, "phandle", gic, "#interrupt-cells")
    attrs = subprocess.check_output(["fdtget", "-p", vt, "/timer"], text=True, timeout=5).split()
    require(parent == handle != 0 and cells == 3 and
            not set(attrs).intersection(("interrupt-parent", "interrupts-extended")), "timer parent")
    regs = struct.unpack(">4Q", struct.pack(">8I", *dt(gic, "reg")))
    interrupts = dt("/timer", "interrupts")
    reads = json.loads(read("_InitIOKit-translations.json"))["reads"]
    pe = reads["timer._gPEClockFrequencyInfo"]
    data = bytes.fromhex(pe["raw"])
    require(len(data) == 80 and sha(data) == pe["sha256"], "PE snapshot")
    reported, = struct.unpack_from("<Q", data, 72)
    sample = result["timer_samples"]["_InitIOKit"]
    require(reported == sample["reported_hz"] and 0 < reported < 2**32, "PE rate")
    observed = {}
    for name in ("registered", "gic_ready", "gic_stride", "irq_phase", "irq_id"):
        item = reads["timer._armcpu_" + name]
        field = bytes.fromhex(item["raw"])
        require(len(field) == 4 and sha(field) == item["sha256"], "driver snapshot")
        observed[name], = struct.unpack("<I", field)
    observed["irq_masked"] = bool(int(json.loads(read("_InitIOKit.json"))["cpsr"], 16) & 0x80)
    require(observed == sample["driver"], "driver evidence")
    return tree, mp, hz, reported, regs, interrupts, observed


def run(folder, exe, keys, legacy=False):
    tree, mp, hz, reported, regs, interrupts, observed = inputs(folder)
    # No bank contents, random data or unrelated properties enter the process.
    fields = {
        "": ("name", "compatible", "model", "device_type"),
        "/cpus": (), "/defaults": (), "/options": (),
        "/chosen": ("nvram-bank-size", "nvram-proxy-data"),
        "/cpus/cpu0": ("device_type", "reg", "timebase-frequency"),
        "/arm-io": ("ranges",),
        "/arm-io/intc": ("compatible", "reg", "redistributor-stride"),
    }

    def probe(remove=None):
        lines = [" ".join([*keys, str(mp), str(reported)])]
        for path, props in fields.items():
            if path not in tree or remove == path:
                continue
            node = path or "/"
            lines.append(f"{node} - 0")
            for key in props:
                if remove == (path, key) or key not in tree[path]:
                    continue
                val = tree[path][key]
                line = f"{node} {key} {len(val)}"
                if path != "/chosen":
                    line += " " + " ".join(map(str, val))
                lines.append(line)
        return subprocess.check_output([exe], input="\n".join(lines) + "\n", text=True, timeout=5).split()

    virt, dt, stop, *values = probe()
    require((virt, dt) == ("1", "1"), "provider name predicates")
    if legacy:
        require(stop == "structure" and "/options" not in tree, "legacy structure")
        return dict(source=folder.name, stop=stop, absent="/options")
    require(stop == "before_map", "input rejection: " + stop)
    dist, ds, redist, rs, ppi, mask, projected = map(int, values)
    require((dist, ds, redist, rs) == regs, "map requests differ from guest DT")
    timer_check(interrupts, ppi, mask)
    require(projected == reported, "provider timebase")
    rejected = []
    for omit, expected in [
        (("", "name"), "no_dt_name"),
        ("/cpus", "structure"), ("/arm-io", "structure"),
        ("/defaults", "structure"), ("/options", "structure"),
        ("/chosen", "proxy_shape"),
        (("/cpus/cpu0", "reg"), "cpu_probe"),
        (("/cpus/cpu0", "device_type"), "cpu_probe"),
        ("/arm-io/intc", "gic_input"),
        (("/arm-io", "ranges"), "gic_input"),
        (("/arm-io/intc", "reg"), "gic_input"),
        (("/arm-io/intc", "compatible"), "gic_input"),
    ]:
        out = probe(omit)
        require(out[2] == expected, f"omission {omit}: {out}")
        rejected.append(expected)
    require(probe(("", "compatible"))[:3] == ["0", "1", "before_map"], "independent name keys")
    # Omit the virtual timer entry or its enable bit in the checker only.
    for spec, enable in ((interrupts[:6] + interrupts[9:], mask), (interrupts, mask & ~(1 << ppi))):
        try:
            timer_check(spec, ppi, enable)
        except ValueError as e:
            require(str(e) == "virtual timer route", "timer test")
            rejected.append("timer")
        else:
            raise ValueError("accepted incomplete timer route")
    return dict(source=folder.name, name_keys=keys, stop=stop, gic_requests=[hex(x) for x in regs],
                timer_intid=ppi, sgi_ppi_enable=hex(mask), cntfrq_hz=hz,
                projected_provider_hz=projected, driver_at_InitIOKit=observed,
                negative_checks=len(rejected))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain", action="append", type=Path)
    parser.add_argument("--reference", default=ROOT / "chain/test-80prmwlg", type=Path)
    args = parser.parse_args()
    captures = args.chain or [ROOT / "chain/test-h15knrke", ROOT / "chain/test-avbv65id"]
    with tempfile.TemporaryDirectory(dir=HERE) as temp:
        exe, keys = build(Path(temp))
        rows = [run(args.reference, exe, keys, True)] + [run(d, exe, keys) for d in captures]
    print(json.dumps(dict(scope="host input predicates only, before GIC mapping",
                          captures=rows, driver_start_verified=False, irq_delivery_verified=False,
                          physical_handoff="HOLD"), indent=2))


if __name__ == "__main__":
    main()
