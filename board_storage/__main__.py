"""Compare pinned board GPT *metadata* with the public Iceland storage assumptions.

From build-ci run python3 -B -m board_storage --records /mnt/e/OPD2511-rescue
--evidence /mnt/e/OPD2511/evidence --self-test. No raw media, image files,
controller access or device code generation. --require-ready exits 2 on HOLD.
"""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import re
import subprocess
import tempfile

from board_storage import geometry
from offline.boot_contract.upstream import modules, WS
from physical import check as maps

check, pinned = geometry.check, geometry.pinned
HERE = Path(__file__).resolve().parent
REF = WS / "upstream-references"


def sources():
    def pair(path, digest):
        original = pinned(REF / "iceland" / path, digest)
        check(original == pinned(REF / "canoe-kernel/board/opd2511" / path, digest),
              "board/upstream discrepancy")
        return original.decode()
    base = pair("patches/xnu-12377/iceland-board-ufs-pac.patch",
                "328c0f60218e9ad375d1f3f9d6d80943ecd955ef8e14058975aa24841115ee80")
    dynamic = pair("patches/xnu-12377/iceland-dynamic-unixnu-gpt.patch",
                   "991b781bd953b6eb65d6adf72d27378213821ea577fbc73de1944cf3b0b7155a")
    controller = pair("package/IcelandSourceStorage.cpp",
                      "c7ea14daef0266c53075281ec8fce534f1364449ce529938a930f92e7507b374")
    window = pair("package/IcelandUfs.cpp",
                  "268e1f03b9b323c9485825c1e66117e4fffcad33b6d9a6c22517d25ca97f2b74")
    # Only extract the two complete read-only functions, never the driver.
    def function(patch, name):
        begin = patch.index("static bool\n+" + name + "(") - 1
        end = patch.index("\n+}\n", begin) + 3
        lines = patch[begin:end].splitlines()
        check(lines[0] in (" static bool", "+static bool") and
              all(line.startswith("+") for line in lines[1:]), "noncontiguous scanner")
        return "".join(line[1:] + "\n" for line in lines)
    code = function(base, "opd_utf16_eq") + function(dynamic, "opd_scan_lun0_gpt_locked")
    check(code.count("opd_ufs_read10(") == 2 and "write" not in code, "scanner scope")
    values = {k: int(v, 0) for k, v in re.findall(
        r"^\+#define (OPD_\w+)\s+(0x[0-9a-fA-F]+|\d+)[UL]*\b", base, re.M)}
    check('opd_scan_lun0_gpt_locked("unixnu"' in dynamic and
          'opd_scan_lun0_gpt_locked("rawdump"' in dynamic and
          "ok = ok && opd_unixnu_verified;" in base and "if (opd_gpt_verified)" in base,
          "independent volume and logging predicates")
    start = controller[controller.index("bool NativeUfs::start("):]
    order = ["thread_call_enter_delayed(g_hb_call", "int ufs_rc = opd_ufs_unixnu_init(",
             "if (ufs_rc != 0", "return false;", 'memcmp(hdr, "SHNGROOT"',
             "__GLOBAL__sub_I_IcelandUfs_cpp();", "iceland_create_ufs_window("]
    pos = 0
    for marker in order:
        pos = start.index(marker, pos) + len(marker)
    check("opd2513_ufs_heartbeat_flush(tag)" in controller and
          "class IcelandUfsWindow : public IOBlockStorageDevice" in window and
          "reportWriteProtection(bool *value) override { *value = !spec_.writable;" in window and
          "registerService();" in window, "upstream storage consumer")
    return values, code


def run_host(primary, code):
    head, parts = primary["header"], primary["partitions"]
    fields = [f"{head['first_usable']} {head['last_usable']} {len(parts)}"]
    for p in parts:
        check(re.fullmatch(r"[a-zA-Z0-9_]{1,35}", p["name"]), "lookup label")
        fields.append(f"{p['index']} {p['start_lba']} {p['end_lba']} {p['name']}")
    with tempfile.TemporaryDirectory(dir=HERE) as name:
        tmp = Path(name)
        env = {"PATH": "/usr/bin:/bin", "HOME": name, "TMPDIR": name, "LC_ALL": "C"}
        (tmp / "scanner.inc").write_text(code)
        tool = tmp / "host"
        subprocess.run(["clang++-22", "-std=c++17", "-O1", "-Wall", "-Wextra", "-Werror",
                        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                        "-I", tmp, HERE / "lookup.cpp", "-o", tool], check=True, env=env)
        result = subprocess.check_output([tool], env=env, input="\n".join(fields) + "\n",
                                         text=True, timeout=10)
    check(result == "15 present, unixnu absent, prefix and two read failures rejected\n",
          "unexpected host lookup result")
    return result.strip()


def check_tree(root, values):
    nodes = {n.name: n for n in root.walk() if n.parent and n.parent.name == "soc"}
    host = nodes["ufshc@1d84000"]
    smmu = nodes["apps-smmu@15000000"]
    resv = nodes["ufshc_dma_resv_region"]
    check(host.enabled() and host.strings("compatible") == ["qcom,ufshc"] and
          host.strings("reg-names")[0] == "ufs_mem" and host.cells("reg")[:4] ==
          [0, values["OPD_UFSHC_PHYS"], 0, values["OPD_UFSHC_SIZE"]], "UFS host DT")
    check(smmu.enabled() and smmu.scalar("#iommu-cells") == 2 and
          host.cells("iommus") == [smmu.scalar("phandle"), 0x60, 0] and
          host.strings("qcom,iommu-dma") == ["fastmap"] and
          host.properties.get("dma-coherent") == b"", "DMA translation declaration")
    check(host.cells("memory-region") == [resv.scalar("phandle")] and
          resv.cells("iommu-addresses") == [host.scalar("phandle"), 0, 0, 0, 4096],
          "IOVA reservation")
    return dict(reference_controller_range_matches=True, apps_smmu_declared=True,
                fastmap_declared=True, reserved_iova_bytes=4096, identity_dma_confirmed=False)


def dma(records, values):
    policy = json.loads(pinned(maps.B28 / "evidence/reservation-adjudication.json", maps.RANGES))
    locks = policy["source_hashes"]
    board = json.loads(pinned(maps.B8 / "bootenv.json", locks["upload/bootenv.json"]))
    tables = {"bootenv": board["memory_map"]}
    for key, sub, digest in (
        ("memmap", "usb-map-20261226-160106-192576", locks["upload/memmap.json"]),
        ("alignedspan", "usb-alignedspan-20261226-172722-769130", maps.B11),
        ("ownedcanary", "usb-ownedcanary-20261226-173958-300782", locks["upload/ownedcanary.json"]),
    ):
        row = json.loads(pinned(records / "efi-test" / sub / (key + ".json"), digest))
        tables[key] = row if key == "memmap" else maps.canary(row)
    base, size = values["OPD_DMA_PHYS_BASE"], values["OPD_DMA_PHYS_SIZE"]
    interval = [(base, base + size)]
    # Absence of a descriptor cannot confer ownership. No address is proposed.
    coverage = {}
    for name, table in tables.items():
        rows = maps.merge((a, b) for a, b, *_ in maps.decode(table))
        coverage[name] = maps.extent(maps.intersect(rows, interval))
    check(size == 128 << 10 and not any(coverage.values()), "revisit reference DMA coverage")
    return dict(reference_dma_bytes=size, historical_descriptor_bytes=coverage, dma_ownership_proven=False)


def controls(args, root, values):
    def reject(fn, reason):
        try:
            fn()
        except ValueError as exc:
            check(str(exc) == reason, "unexpected negative result " + str(exc))
            return
        raise ValueError("missed rejection " + reason)
    def corrupt(which, keys, value, reason):
        clone = deepcopy(args)
        item = clone[which]
        for key in keys[:-1]:
            item = item[key]
        item[keys[-1]] = value
        reject(lambda: geometry.validate(*clone), reason)
    corrupt(0, ["disks", "sda", "geometry", "sector_bytes"], 512, "sector geometry")
    corrupt(0, ["disks", "sda", "copies", "backup", "header", "entry_count"], 128, "primary/backup mismatch")
    corrupt(1, ["kernel_evidence", 0, "size_512"], 0, "Linux block units")
    corrupt(1, ["status"], "incomplete", "v2 provenance")
    corrupt(2, ["android", "properties", "ro.product.device"], "other", "Android evidence binding")
    corrupt(3, ["userdata"], "other", "unresolved named partition")
    for key, error in (("iommus", "DMA translation declaration"), ("memory-region", "IOVA reservation")):
        altered = deepcopy(root)
        node, = (n for n in altered.walk() if n.name == "ufshc@1d84000")
        node.properties[key] = bytes(len(node.properties[key]))
        reject(lambda: check_tree(altered, values), error)
    return 8


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--records", type=Path, required=True)
    cli.add_argument("--evidence", type=Path, required=True)
    cli.add_argument("--self-test", action="store_true")
    cli.add_argument("--require-ready", action="store_true")
    opt = cli.parse_args()
    args = geometry.load(opt.records, opt.evidence)
    primary = geometry.validate(*args)
    values, code = sources()
    _, dt = modules()
    tree = dt.read_fdt(pinned(opt.records / "live-opd2511-20261225.dtb",
        "6d6195797fc85a463d114fab52895a38cb7d19341340b654b5bdb767edf4e8d4"))
    result = dict(status="HOLD", scope="historical metadata and host-only name lookup",
                  geometry=geometry.contrast(primary, values), tree=check_tree(tree, values),
                  dma=dma(opt.records, values), host_projection=run_host(primary, code),
                  heartbeat_scheduled_before_volume_check_if_allocated=True,
                  io_kit_ufs_publication_observed=False, device_io=False)
    if opt.self_test:
        result["in_memory_rejections"] = controls(args, tree, values)
    print(json.dumps(result, indent=2))
    return 2 if opt.require_ready else 0


if __name__ == "__main__":
    raise SystemExit(main())
