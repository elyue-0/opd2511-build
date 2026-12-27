"""Cross-check archived Android kernel, early modules, DTBs and OPD2511 logs.

Run python3 -B -m board_timing.android_power from the build checkout in WSL.
No unverified image is passed to a decompressor. No launch or device access.
"""
import gzip
import hashlib
import json
import re
from struct import unpack_from

from board_timing import vendor_archive as vendor
from board_timing.check import mem, need, one, select
from platform_irq import power

PHASE = mem.ARCHIVE / "phase0/capture-20261225-001843-cf5efd39"
STOCK = mem.ARCHIVE / "stock/images-20261224-225026-65fb4bee"
PHASE_SHA = "c129e81fb39564fca00ea2a37711cab84cea1ae41de4a151cbe18020f6d886fe"
STOCK_SHA = "4b8c1af54069007f8488dff00b63b44de94e321107a16d679ac49c867e9134bb"
CPU_CONFIG = ("SMP", "ARM_ARCH_TIMER", "CPU_IDLE", "CPU_FREQ", "ARM_PSCI_FW",
              "ARM_PSCI_CPUIDLE", "ARM_PSCI_CPUIDLE_DOMAIN", "ARM_SCMI_CPUFREQ",
              "ARM_SCMI_PROTOCOL", "ARM_SCMI_TRANSPORT_MAILBOX", "ARM_SCMI_HAVE_SHMEM")


def archive(root, pin, kind):
    manifest = json.loads(mem.sealed(root/"manifest.json", pin))[kind]

    def read(key):
        rec = manifest[key]
        name = key
        if kind == "images":
            need(rec["status"] == "verified" and rec["file"] == key+".img", "stock manifest")
            name = rec["file"]
        data = mem.sealed(root/name, rec["sha256"])
        need(len(data) == rec["bytes"], "archived size")
        return data

    return read


def kernel(image, summary):
    need(image[:8] == b"ANDROID!" and len(image) >= 4096
         and unpack_from("<I", image, 40) == (4,), "stock boot v4")
    size, = unpack_from("<I", image, 8)
    raw = image[4096:4096+size]
    need(len(raw) == size and raw[56:60] == b"ARM\x64", "arm64 Image")
    release = one(set(re.findall(rb"Linux version ([\w+.-]+)", raw)), "kernel version").decode()
    need(summary.splitlines().count("uname="+release) == 1, "Android version mismatch")
    need(raw.count(b"IKCFG_ST") == raw.count(b"IKCFG_ED") == 1, "kernel config markers")
    data = raw.split(b"IKCFG_ST", 1)[1].split(b"IKCFG_ED", 1)[0]
    config = gzip.decompress(data).decode().splitlines()
    need(all(config.count(f"CONFIG_{key}=y") == 1 for key in CPU_CONFIG)
         and "# CONFIG_QCOM_CPUCP_MBOX is not set" in config, "stock timer and CPU features")
    hz = int(one((v.split("=")[1] for v in config if v.startswith("CONFIG_HZ=")), "kernel HZ"))
    need(hz == 250, "unexpected Android jiffy rate")
    return dict(uname=release, scheduler_hz=hz, built_in=list(CPU_CONFIG), generic_cpucp_mbox=False)


def modules(ramdisk):
    selected = ("clk-scmi.ko", "qcom_cpucp.ko", "qcom_lpm.ko")
    files = vendor.module_files(vendor.ramdisk(ramdisk), (*selected, "modules.load"))
    direct = files["modules.load"].decode().splitlines()
    rows = {}
    for name in selected:
        data = files[name]
        info = vendor.modinfo(data)
        need("name="+name[:-3].replace("-", "_") in info, "vendor module name")
        if name == "qcom_cpucp.ko":
            need("alias=of:N*T*Cqcom,cpucp-v2" in info, "vendor CPUCP v2 alias")
        need(direct.count(name) == int(name != "qcom_lpm.ko"), "first stage load policy")
        vermagic = one((s[9:] for s in info if s.startswith("vermagic=")), "module vermagic")
        rows[name] = dict(sha256=hashlib.sha256(data).hexdigest(), vermagic=vermagic,
                          directly_listed=name in direct, runtime_binding=None)
    return rows


def shared_rx(dt, root):
    soc = power.child(root, "soc")
    peers = [p for p in soc.children if p.enabled() and p.strings("compatible") == ["qcom,cpucp-v2"]]
    pdp = power.child(soc, "qcom,pdp-scmi")
    boxes = pdp.cells("mboxes")
    need(len(boxes) == 4 and boxes[0] == boxes[2] and boxes[1::2] == [0, 1], "PDP SCMI pair")
    owner = power.index(root)(boxes[0])
    need(len(peers) == 3 and any(owner is n for n in peers)
         and all(len(dt.registers(n)) == 2 for n in peers), "CPUCP controllers")
    rx = dt.registers(owner)[1]
    irq = owner.cells("interrupts")
    others = [n for n in peers if n is not owner and
              (dt.registers(n)[1] == rx or n.cells("interrupts") == irq)]
    sibling = one(others, "one shared PDP peer")
    need(dt.registers(sibling)[1] == rx and sibling.cells("interrupts") == irq
         and irq == [0, 34, 4] and dt.registers(owner)[0] != dt.registers(sibling)[0]
         and all(n.strings("reg-names") == ["tx", "rx"] and not
                 {"interrupts-extended", "interrupt-parent"}.intersection(n.properties)
                 for n in (owner, sibling)), "shared RX and SPI")
    a, b = (n.scalar("qcom,rx-chans") for n in (owner, sibling))
    need(a and b and a & b == 0 and a & (1 << boxes[3]), "PDP RX mask overlap or missing channel")
    need((a, b) == (7, 8), "changed PDP RX allocation")
    return dict(owner=owner.name, peer=sibling.name, rx_masks=[a, b], intid=irq[1]+32,
                rx_start=hex(dt.physical(soc, *rx)), rx_size=rx[1], exclusive=False)


def trees(dt, root, ids, memory, stock, dtbo):
    foreign = power.foreign_state()
    topology = power.topology(root, ids, foreign)
    transport = power.transport(dt, root, memory)
    shared = shared_rx(dt, root)
    timer = select(root, "arm,armv8-timer")
    need(timer.properties.get("always-on") == b"", "live always-on flag")
    matches = []
    bases = list(vendor.dtbs(stock))
    for blob in bases:
        base = dt.read_fdt(blob)
        if base.strings("compatible") not in (["qcom,canoe"], ["qcom,canoep"]):
            continue
        pair = base.cells("qcom,msm-id")
        if pair[0] not in (660, 661):
            continue
        other = select(base, "arm,armv8-timer")
        need("always-on" not in other.properties and
             all(other.properties[k] == timer.properties[k] for k in ("clock-frequency", "interrupts"))
             and power.topology(base, ids, foreign) == topology and shared_rx(dt, base) == shared,
             "Canoe base DTB disagreement")
        matches.append(pair)
    need(len(bases) == 14 and sorted(matches) == [[i, v] for i in (660, 661) for v in (65536, 131072)],
         "stock Canoe trees")
    overlays = [dt.read_fdt(x) for x in vendor.overlays(dtbo)]
    need(len(overlays) == 10 and not any("always-on" in n.properties for o in overlays for n in o.walk()),
         "review DTBO flags")
    same = [i for i, o in enumerate(overlays) if all(o.cells(k) == root.cells(k)
            for k in ("qcom,msm-id", "qcom,board-id"))]
    need(same == [1, 2, 3, 4, 8], "overlay candidate set")
    return dict(canoe_msm_ids=matches, matching_overlay_ids=same, selected_overlay=None,
                timer_always_on=dict(canoe_base=False, stock_dtbo_property=False, live=True, origin=None),
                scmi_domains=[v["scmi_domain"] for v in topology["cpus"].values()],
                protocol=transport["protocol"], shared_irq=shared)


def runtime(cpuinfo, devices, iomem, hz, scheduler):
    marker = "=== platform devices ===\n"
    need(devices.count(marker) == 1, "device capture section")
    platform = devices.split(marker, 1)[1].split("===", 1)[0].splitlines()
    wanted = ("17810000.timer", "soc:timer", "psci-cpuidle", "soc:psci", "soc:qcom,pdp-scmi",
              "19980000.qcom,pdp0", "1a980000.qcom,pdp1", "81f08000.pdp-sram",
              "soc:qcom,cpucp-scmi", "arm-scmi.0.auto", "arm-scmi.1.auto")
    need(all(platform.count(v) == 1 for v in wanted)
         and "17811000-17811fff : arch_mem_timer" in iomem
         and "81f08000-81f081ff : 81f08000.pdp-sram" in iomem, "Android enumerated devices")
    lpj = hz // scheduler
    expected = f"{lpj // (500000 // scheduler)}.{lpj // (5000 // scheduler) % 100:02d}"
    rows = re.findall(r"^processor[ \t]+:[ \t]+(\d+)\nBogoMIPS[ \t]+:[ \t]+([\d.]+)$", cpuinfo, re.M)
    need(rows == [(str(i), expected) for i in range(8)] and cpuinfo.count("BogoMIPS") == 8
         and cpuinfo.count("processor") == 8, "BogoMIPS compatibility")
    return dict(platform_devices=list(wanted), reported_bogomips=expected, compatible_lpj=lpj,
                independent_cpu_measurement=False)


def run():
    phase = archive(PHASE, PHASE_SHA, "files")
    stock = archive(STOCK, STOCK_SHA, "images")
    k = kernel(stock("boot"), phase("HARDWARE_SUMMARY.txt").decode())
    dt, live, ids, memory, digest = power.capture()
    need(hashlib.sha256(phase("live.dtb")).hexdigest() == digest, "phase0 FDT")
    rd, base = vendor.split_vendor(stock("vendor_boot"))
    graph = trees(dt, live, ids, memory, base, stock("dtbo"))
    optical = mem.third_observation()
    hz = optical["readings"]["counter_hz"]
    need(hz == 19200000 and all(select(live, c).scalar("clock-frequency") == hz
         for c in ("arm,armv8-timer", "arm,armv7-timer-mem")), "architected timer evidence")
    sleep = select(live, "qcom,mpm2-sleep-counter").scalar("clock-frequency")
    need(sleep == 32768, "sleep counter")
    android = runtime(*(phase(n+".txt").decode() for n in ("cpuinfo", "extended", "iomem")),
                      hz, k["scheduler_hz"])
    return dict(kernel=k, vendor=modules(rd), graph=graph, android=android, fdt_sha256=digest,
                optical_label=optical["label"], optical_calibrated=optical["calibrated"],
                cntfrq_hz=hz, sleep_counter_hz=sleep, cpu_hz=None, bus_hz=None,
                measured_tick_rate_hz=None, deep_idle_proven=False, physical_handoff="HOLD")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
