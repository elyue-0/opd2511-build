"""Match the fixed OPPO Canoe RPMh declarations to archived OPD2511 DTBs."""
from pathlib import Path
import re
from struct import pack
import subprocess
from hashlib import sha256

from board_storage import ufs_topology as u
from board_timing import vendor_archive
from board_timing.check import mem, need, old, one

VENDOR_REF = "6e9dd7c9bc953b000eca61447debd4ac1350fae1"
CACHE = u.CACHE.parents[1] / "a09/rpmh/1"
FILES = {
    "include/dt-bindings/soc/qcom,rpmh-rsc.h": "6810c83419f95e8908c1de201ccd40022c9d149ab77f54e2bb12590585370b2d",
    "drivers/clk/qcom/clk-rpmh.c": "45b893704e9b7f9e134bbaa932dfeff67e59198dbb4ce84206ca3c65db392a9e",
    "drivers/regulator/proxy-consumer.c": "77802e6d77447a6d7bfbab3735f92d3f9a7fd29766efadc8d9598cb7a5e9485f",
    "drivers/regulator/qti-ocp-notifier.c": "01dd938ee6fa09ea915f36cf3a9d3e2211497078f53d1abe6ecd6e98d732c52c",
    "drivers/soc/qcom/cmd-db.c": "85272d42e241a80a6cdd64ac58faff1124ffdce4e75ae91166a51b8a7fc3de01",
}
DSI = {**{f"mdss_dsi{i}": ("vdda-1p2-supply", "L1D") for i in range(2)},
       **{f"mdss_dsi_phy{i}": ("vdda-0p9-supply", "L3D") for i in range(2)}}
CHANGES = {"L14B": {"qcom,init-voltage": pack(">I", 2800000), "regulator-max-microvolt": pack(">I", 2800000)},
           **{f"LS{i}B_E0": {"regulator-always-on": b""} for i in range(1, 5)}}


def inputs(folder=CACHE):
    return {Path(k).name: mem.sealed(folder / k, v).decode() for k, v in FILES.items()}


def symbol(g, name):
    path = one(g.symbols.strings(name), "symbol " + name) if not name.startswith("/") else name
    n = g.nodes.get(path)
    need(n and n.enabled(), "missing or disabled " + name)
    return n


def controller(g, files):
    drv = symbol(g, "apps_rsc_drv2")
    rsc = symbol(g, "apps_rsc")
    need(drv.parent is rsc and rsc.strings("compatible") == ["qcom,rpmh-rsc"]
         and symbol(g, "rpmhcc").parent is drv, "apps RSC driver")
    pd = symbol(g, "CLUSTER_PD2")
    need(u.path(pd) == "/soc/psci/cluster-pd2" and pd.scalar("#power-domain-cells") == 0 and
         rsc.cells("power-domains") == [pd.scalar("phandle")], "apps RSC power domain")
    decl = u.block(g.base, "apps_rsc_drv2")
    for field in ("qcom,drv-id", "qcom,tcs-offset", "qcom,tcs-distance"):
        g.numbers(drv, decl, field)
    defines = {k: int(v) for k, v in re.findall(r"#define\s+(\w+_TCS)\s+(\d+)", files["qcom,rpmh-rsc.h"])}
    config = u.tokens(u.prop(one(re.findall(r"channel@0\s*\{([^{}]+)\}", decl), "channel"), "qcom,tcs-config"))
    pairs = list(zip(config[::2], config[1::2], strict=True))
    nodes = [n for n in drv.children if n.name.startswith("channel@") and n.enabled()]
    channel = one(nodes, "active channel")
    need(channel.name == "channel@0" and len(pairs) == len(defines)
         and set(config[::2]) == defines.keys() and
         channel.cells("qcom,tcs-config") == [i for k, v in pairs for i in (defines[k], int(v))], "TCS layout")
    db = symbol(g, "aop_cmd_db_mem")
    need(db.strings("compatible") == ["qcom,cmd-db"] and db.parent.name == "reserved-memory"
         and db.properties.get("no-map") == b"" and "reusable" not in db.properties, "command DB reservation")
    cells = g.numbers(db, u.block(g.base, "aop_cmd_db_mem"), "reg")
    need(len(cells) == 4 and cells[0] == cells[2] == 0, "command DB cells")
    regs = g.numbers(rsc, u.block(g.base, "apps_rsc"), "reg")
    index = drv.scalar("qcom,drv-id")
    need(index == 2 and rsc.strings("reg-names")[index] == "drv-2" and len(regs) == 12, "driver window")
    _, start, _, size = regs[4*index:4*index+4]
    return dict(driver=u.path(drv), power_domain=u.path(pd), tcs={k: int(v) for k, v in pairs},
                window=[start, start+size],
                cmd_db=dict(base=hex(cells[1]), size=cells[3], no_map=True, contents=None))


def inventory(phase, ctrl, resources):
    """Join device registration and RAM reservations without assuming ownership."""
    start, end = ctrl["window"]
    name = ctrl["driver"].split("/")[2].split("@")[1] + ".rsc"
    expected = f"{start:x}-{end-1:x} : {name} drv-2"
    need(phase("iomem.txt").decode().splitlines().count(expected) == 1, "Android RSC window")
    devices = phase("extended.txt").decode().splitlines()
    prefix = name+":drv@2:"
    actual = [x.removeprefix(prefix) for x in devices if x.startswith(prefix+"rpmh-regulator-")]
    need(sorted(actual) == sorted(r["path"].split("/")[-1] for r in resources.values()),
         "Android RPMh device inventory")
    db = ctrl["cmd_db"]
    base = int(db["base"], 16)
    need(devices.count(f"{base:x}.aop_cmd_db_region") == 1, "Android command DB")
    maps = mem.maps(mem.ARCHIVE)[1]
    need(set(maps) == {"bootenv", "usb_memmap", "b11_pre", "b12_pre"}, "EFI captures")
    for raw in maps.values():
        rows = old.decode(raw)
        need([row for row in rows if row[0] < base+db["size"] and row[1] > base] ==
             [(0x81c00000, 0x81ca0000, 0, 0, 1)], "command DB EFI reservation")
        need(not any(lo < end and hi > start for lo, hi, *_ in rows), "review RSC EFI coverage")
    return dict(enumerated_regulators=len(actual), cmd_db_reserved_maps=sorted(maps),
                driver_window_in_efi_maps=False, driver_binding=None)


def declared(g, live):
    """Only the flat strings, constants, phandles and flags in the pinned regulator include."""
    drv = symbol(g, "apps_rsc_drv2")
    body = u.block(g.rails, "&apps_rsc_drv2")
    stack = [(drv, {}, set())]
    delta = {}
    for text, mark in re.findall(r"([^{};]*)([{};])", body):
        n, props, children = stack[-1]
        field = text.strip()
        if mark == "{":
            *labels, name = [item.strip() for item in field.split(":")]
            child = one((c for c in n.children if c.name == name and c.enabled()), "RPMh node " + name)
            need(name not in children and all(symbol(g, k) is child for k in labels), "RPMh node identity")
            children.add(name)
            stack.append((child, {}, set()))
        elif mark == "}":
            need(len(stack) > 1 and not field and {c.name for c in n.children} == children, "RPMh children")
            actual = {k: v for k, v in n.properties.items() if k != "phandle"}
            for key in actual.keys() | props.keys():
                if actual.get(key) != props.get(key):
                    delta.setdefault(u.path(n), {})[key] = actual.get(key)
            stack.pop()
        elif field:
            key, _, value = field.partition("=")
            key, value = key.strip(), value.strip()
            need(key not in props, "duplicate declaration")
            if not value:
                props[key] = b""
            elif value.startswith('"'):
                need(re.fullmatch(r'"[^"]+"', value), "RPMh string")
                props[key] = value[1:-1].encode()+b"\0"
            else:
                props[key] = b"".join(pack(">I", symbol(g, v[1:]).scalar("phandle")
                                      if v.startswith("&") else g.value(v)) for v in u.tokens(value))
    resources = [n for n in drv.children if "qcom,resource-name" in n.properties]
    need(len(stack) == 1 and len(resources) == 83 and {n.name for n in resources} == stack[0][2],
         "RPMh resource set")
    expected = {u.path(symbol(g, label)): changes for label, changes in CHANGES.items()} if live else {}
    need(delta == expected, "unexplained regulator drift")
    for k, (prop, label) in DSI.items():
        need(symbol(g, k).cells(prop) == [symbol(g, label).scalar("phandle")], "DSI shared rail " + k)
    return resources


def overrides(tree, g):
    nodes = {u.path(n): n for n in tree.walk()}
    fix = nodes["/__fixups__"]
    matching = []
    for alias, expected in CHANGES.items():
        refs = [s.split(":")[0] for s in fix.strings(alias) if s.endswith(":target:0")]
        if not refs:
            continue
        frag = one(refs, "duplicate overlay target " + alias)
        need(frag in nodes and nodes[frag].cells("target") == [0xffffffff], "external DTBO target")
        body = nodes[frag+"/__overlay__"]
        target = symbol(g, alias)
        need(all(body.properties.get(k) == v == target.properties.get(k) for k, v in expected.items()),
             "overlay mismatch " + alias)
        matching.append(alias)
    return matching


def stock_trees(g, vendor_trees, dtbo):
    dt = u.modules()[1]
    roots = [dt.read_fdt(x) for x in vendor_archive.dtbs(vendor_trees)]
    ids = []
    for tree in roots:
        pair = tree.cells("qcom,msm-id")
        if pair[0] in (660, 661):
            declared(u.Graph(g.src, tree), False)
            ids.append(pair)
    need(sorted(ids) == [[i, v] for i in (660, 661) for v in (65536, 131072)], "Canoe DTB set")
    live = g.nodes[""]
    candidates = {}
    for i, blob in enumerate(vendor_archive.overlays(dtbo)):
        tree = dt.read_fdt(blob)
        if all(tree.cells(k) == live.cells(k) for k in ("qcom,msm-id", "qcom,board-id")):
            candidates[i] = overrides(tree, g)
    need(candidates == {**{i: list(CHANGES) for i in (1, 2, 3, 4)}, 8: ["LS3B_E0", "LS4B_E0"]},
         "changed overlay candidates")
    return dict(base_ids=ids, matching_changes=candidates, chosen_overlay=None)


def stock_modules(rd):
    """Read module metadata and relocations from the verified stock ramdisk through stdin."""
    selected = ("cmd-db.ko", "proxy-consumer.ko", "qcom_rpmh.ko", "rpmh-regulator.ko", "clk-rpmh.ko")
    files = vendor_archive.module_files(vendor_archive.ramdisk(rd), ("modules.load", *selected))
    direct = files["modules.load"].decode().splitlines()
    identities = {}
    for name in selected:
        info = vendor_archive.modinfo(files[name])
        need(direct.count(name) == 1 and "name="+name[:-3].replace("-", "_") in info,
             "RPMh module " + name)
        identities[name] = sha256(files[name]).hexdigest()
    reloc = subprocess.check_output(["llvm-readelf-22", "-rW", "-"], input=files["rpmh-regulator.ko"],
                                    timeout=10).decode()
    imports = set(re.findall(r"R_AARCH64_CALL26\s+[0-9a-f]+\s+(\w+)", reloc))
    need({"cmd_db_read_addr", "cmd_db_read_slave_id", "cmd_db_read_aux_data", "rpmh_write",
          "rpmh_write_async", "devm_regulator_proxy_consumer_register"} <= imports and
         re.search(r"R_AARCH64_ABS64\s+[0-9a-f]+\s+regulator_proxy_consumer_sync_state ", reloc),
         "RPMh proxy or command DB linkage")
    names = "regulator_proxy_consumer_sync_state,regulator_proxy_consumer_remove"
    assembly = subprocess.check_output(["llvm-objdump-22", "-dr", "--disassemble-symbols="+names, "-"],
                                       input=files["proxy-consumer.ko"], timeout=10).decode()
    match = re.search(r"(?m)^([0-9a-f]+) <regulator_proxy_consumer_remove>:", assembly)
    need(match is not None, "proxy release function")
    remove, sync = assembly[match.start():].split("<regulator_proxy_consumer_sync_state>:")
    need(re.search(r"R_AARCH64_CALL26\s+\.text\+"+hex(int(match[1], 16))+r"\b", sync)
         and re.search(r"R_AARCH64_CALL26\s+regulator_disable\b", remove)
         and re.search(r"R_AARCH64_CALL26\s+regulator_put\b", remove), "proxy cleanup callback")
    return dict(modules_load=identities, sync_state_has_release_path=True, callback_execution=None)
