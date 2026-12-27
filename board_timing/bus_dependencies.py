"""Read archived ICC and DMA client declarations. No mapping, request or probe is made."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
from struct import iter_unpack, pack_into

from board_timing import android_power as android, clock_modules, clock_providers as clocks
from board_timing.canoe_icc import Fabric
from board_timing.check import mem, need, old, one
from board_timing.rpmh import TOUCH, symbol, u

LOCK = Path(__file__).with_name("bus_inputs.json")
PIN = "692dab4feb85784a497dbc32891e618f517e02c6185c59588b47898b1b68d404"
CACHE = clocks.CACHE.parent/"paths"
CLIENTS = {"ufshc_mem": "ufs", "qupv3_se19_spi": "touch", "mdss_mdp": "display", "sde_cesta": "display"}
IMPORTS = {
    "qnoc-canoe": ["qcom_icc_rpmh_probe"],
    "icc-rpmh": ["icc_link_create", "icc_provider_register", "of_bcm_voter_get"],
    "icc-bcm-voter": ["crm_get_device"],
    "msm_drm": ["of_icc_get", "icc_set_bw", "icc_set_tag", "crm_get_device", "iommu_get_domain_for_dev"],
    "spi-msm-geni": ["geni_icc_get", "geni_icc_set_bw", "geni_icc_enable", "geni_icc_disable", "dma_request_chan"],
    "msm_gpi": ["of_dma_controller_register"],
    "ufs-qcom": ["devm_of_icc_get", "icc_set_bw"],
}
ALIASES = {"crm-v2": "qcom,disp-crm-v3", "arm_smmu": "qcom,qsmmu-v500", "msm_gpi": "qcom,gpi-dma"}


def files(folder=CACHE):
    names = json.loads(mem.sealed(LOCK, PIN))["sha256"]
    return {Path(k).name: mem.sealed(folder/k, v).decode() for k, v in names.items()}


def stock():
    names = sorted(set(IMPORTS) | set(ALIASES))
    read = android.archive(android.STOCK, android.STOCK_SHA, "images")
    blob, _ = android.vendor.split_vendor(read("vendor_boot"))
    contents = android.vendor.module_files(android.vendor.ramdisk(blob), ["modules.load"]+[k+".ko" for k in names])
    direct = contents["modules.load"].decode().splitlines()
    modules = {}
    for k in names:
        m = clock_modules.Objects(contents[k+".ko"])
        need("name="+k.replace("-", "_") in m.info, "module identity "+k)
        index = one((i for i, h in enumerate(m.headers) if h[1] == 2), "ELF symbols")
        strings = m.section(m.headers[index][6])
        imports = {strings[o:strings.index(b"\0", o)].decode() for o, _, _, sec, _, _ in
                   iter_unpack("<IBBHQQ", m.section(index)) if not sec}
        need(set(IMPORTS.get(k, ())) <= imports, "module ICC imports "+k)
        if k in ALIASES:
            need("alias=of:N*T*C"+ALIASES[k] in m.info, "module OF alias "+k)
        m.listed = k+".ko" in direct
        modules[k] = m
    return modules


def tuples(g, n, block, key, width):
    """Resolve only the first cell of each tuple as a phandle. Keep selectors numeric."""
    tokens = u.tokens(u.prop(block, key))
    need(len(tokens) % (width+1) == 0, "truncated tuple "+key)
    cells = []
    for pos in range(0, len(tokens), width+1):
        label = tokens[pos]
        need(label.startswith("&"), "expected phandle "+key)
        target = symbol(g, label[1:])
        cells.append(target.scalar("phandle"))
        cells.extend(g.value(x) for x in tokens[pos+1:pos+width+1])
    need(n.cells(key) == cells, "mismatched "+key)
    return cells


def dma_clients(g, docs, cf):
    provider = symbol(g, "apps_smmu")
    need(provider.scalar("#iommu-cells") == 2 and provider.strings("compatible") == ["qcom,qsmmu-v500"],
         "apps SMMU cells")
    g.numbers(provider, u.block(g.smmu, "apps_smmu"), "#iommu-cells")
    qup = cf["canoe-qupv3.dtsi"]
    result = {}
    for name, source in (("ufshc_mem", g.base), ("smmu_sde_unsec", docs["canoe-sde.dtsi"]),
                         ("qupv3_4", qup), ("gpi_dma4", qup)):
        node, block = symbol(g, name), u.block(source, name)
        if name != "ufshc_mem":
            u.names(node, block, "compatible")
        handle, a, b = tuples(g, node, block, "iommus", 2)
        need(handle == provider.scalar("phandle") and node.properties.get("dma-coherent") == b"",
             "DMA provider or coherency")
        region = one(u.tokens(u.prop(block, "memory-region")), "DMA region")
        need(region.startswith("&"), "DMA region reference")
        r = symbol(g, region[1:])
        need(node.cells("memory-region") == [r.scalar("phandle")], "unrelated DMA reservation")
        # Count only references owned by this client. No address from the list
        # is interpreted as an active translation or exposed as a framebuffer.
        entries = r.cells("iommu-addresses")
        owned = entries[::5].count(node.scalar("phandle"))
        need(len(entries) % 5 == 0 and owned, "missing DMA reservation")
        early = "qcom,iommu-earlymap" in node.properties
        need(early == (name == "smmu_sde_unsec") == ("qcom,iommu-earlymap;" in block),
             "continuous splash declaration")
        result[name] = dict(provider="apps_smmu", specifier=[a, b], region=region[1:], owned_entries=owned,
                            earlymap_property=early, attached_domain=None)
    need(len({tuple(v["specifier"]) for v in result.values()}) == 4, "merged DMA clients")
    for key in ("mdss_mdp", "sde_cesta", "qupv3_se19_spi", TOUCH):
        need("iommus" not in symbol(g, key).properties, "review direct client "+key)
    spi, dma = symbol(g, "qupv3_se19_spi"), symbol(g, "gpi_dma4")
    block = u.block(qup, "qupv3_se19_spi")
    need(spi.parent is symbol(g, "qupv3_4") and symbol(g, TOUCH).parent is spi and
         dma.scalar("#dma-cells") == 5 and u.names(spi, block, "dma-names") == ["tx", "rx"], "SPI parent")
    cells = tuples(g, spi, block, "dmas", 5)
    need(cells[::6] == [dma.scalar("phandle")]*2 and cells[1] == 0 and cells[7] == 1, "GPI channels")
    gpi = docs["msm_gpi.c"]
    need("REQ_OF_DMA_ARGS (5)" in gpi and "gpii_chan->protocol = args->args[2];" in gpi and
         "gpii_chan->req_tres = args->args[3];" in gpi and
         "if (mas->gsi_mode && !mas->is_deep_sleep)" in cf["spi-msm-geni.c"], "GPI selection")
    sde = docs["msm_smmu.c"]
    need('"qcom,smmu_sde_unsec"' in sde and
         re.search(r"client->domain = iommu_get_domain_for_dev\(client->dev\);\s*if \(!client->domain\)", sde),
         "display domain dependency")
    return dict(clients=result, gpi_channels=dict(tx=cells[1:6], rx=cells[7:12]), spi_transfer_mode=None,
                same_domain=None, identity_translation=None, active_scanout_mapping=None)


def ufs_table(g, module):
    text = g.src["1-ufs-qcom.c"]
    modes = ["MODE_MIN", "MODE_PWM", "MODE_HS_RA", "MODE_HS_RB", "MODE_MAX"]
    need(re.findall(r"(?m)^\s*(MODE_\w+),$", text) == modes and
         "icc_set_bw(host->icc_ddr, 0, mem_bw)" in text and "icc_set_bw(host->icc_cpu, 0, cfg_bw)" in text and
         "ufs_qcom_icc_set_bw(host, ufs_qcom_bw_table[MODE_MAX][0][0].mem_bw," in text, "UFS ICC API")
    rows = re.findall(r"\[(MODE_\w+)\]\[(?:UFS_(?:PWM|HS)_G)?(\d)\]\[(?:UFS_LANE_)?(\d)\]\s*="
                      r"\s*\{\s*(\d+),\s*(\d+)\s*\}", text)
    table = bytearray(5*6*3*8)
    parsed = {}
    for mode, gear, lanes, memory, config in rows:
        index = (modes.index(mode)*6+int(gear))*3+int(lanes)
        need(index not in parsed and int(gear) <= 5 and int(lanes) <= 2, "UFS table index")
        parsed[index] = [int(memory), int(config)]
        pack_into("<II", table, index*8, *parsed[index])
    need(len(parsed) == 32 and table == module.value("ufs_qcom_bw_table"), "compiled UFS bandwidth table")
    return dict(initial_peak_kBps=dict(zip(("ufs-ddr", "cpu-ufs"), parsed[72], strict=True)),
                initial_average_kBps=0, populated_rows=len(parsed), selected_mode=None)


def bandwidth(g, docs, cf, modules):
    node = symbol(g, "mdss_mdp")
    vote = g.numbers(node, u.block(docs["canoe-sde.dtsi"], "&mdss_mdp"), "qcom,sde-ib-bw-vote")
    scale = g.numbers(node, u.block(docs["canoe-sde-common.dtsi"], "mdss_mdp"), "qcom,sde-reg-bus,vectors-KBps")
    names = re.findall(r"(?m)^\s*SDE_POWER_HANDLE_DBUS_ID_(\w+),$", docs["sde_power_handle.h"])
    need(names == ["MNOC", "LLCC", "EBI", "DDR_RT", "MAX"] and len(vote) == 3 and len(scale) == 8 and
         "phandle->ib_quota[i] = ib_quota[i]*1000;" in docs["sde_power_handle.c"] and
         "qcom,sde-llcc-bus" not in node.strings("interconnect-names"), "display bus quotas")
    defaults = docs["qcom-geni-se-common.h"]
    constants = {k: int(v) for k, v in re.findall(r"(?m)^#define\s+(\w+)[ \t]+\(?(\d+)\)?$", defaults)}
    need('geni_icc_get(se, "qup-memory")' in defaults and
         "geni_se_common_resources_init(spi_rsc, SPI_CORE2X_VOTE," in cf["spi-msm-geni.c"] and
         "se->icc_paths[i].avg_bw, se->icc_paths[i].avg_bw" in cf["qcom-geni-se.c"], "GENI ICC defaults")
    startup = {"qup-core": constants["SPI_CORE2X_VOTE"], "qup-config": constants["APPS_PROC_TO_QUP_VOTE"],
               "qup-memory": constants["DEFAULT_SE_CLK"]*constants["DEFAULT_BUS_WIDTH"]}
    return dict(ufs=ufs_table(g, modules["ufs-qcom"]), spi_initial_average_and_peak_kBps=startup,
                display_ib_kBps=dict(zip(names[:4], vote+[None], strict=True)),
                display_register_pairs_kBps=[scale[i:i+2] for i in range(0, len(scale), 2)],
                active_votes=None, measured_bandwidth=None)


def plane(g, docs):
    """Check matching reservation geometry only. No address is translated."""
    lock = old.read(old.B28/"evidence/reservation-adjudication.json", old.RANGES)["source_hashes"]
    gop = old.read(old.B8/"bootenv.json", lock["upload/bootenv.json"])["gop"]
    width, height = gop["width"], gop["height"]
    size = gop["framebuffer_size"]
    need(gop["schema"] == "OPDG1" and gop["status"] == "HOLD" and gop["framebuffer_access_authorized"] is False
         and (width, height) == (3392, 2400) and width == gop["pixels_per_scanline"]
         and 4*width*height == size and gop["pixel_format"] == 1, "archived GOP")
    splash = g.nodes["/reserved-memory/splash_region"].cells("reg")
    need(len(splash) == 4 and splash[:3] == [0, int(gop["framebuffer_base"], 16), 0]
         and splash[3] >= size, "splash extent")
    client = symbol(g, "smmu_sde_unsec")
    provider = symbol(g, "apps_smmu")
    pair = g.numbers(provider, u.block(g.smmu, "apps_smmu"), "qcom,handoff-smrs")
    need(pair == client.cells("iommus")[1:], "SDE handoff descriptor")
    label = "smmu_sde_iommu_region_partition"
    decl = u.block(docs["canoe-sde.dtsi"], label)
    n = symbol(g, label)
    refs = n.cells("iommu-addresses")
    tag = client.scalar("phandle")
    own = [refs[i+1:i+5] for i in range(0, len(refs), 5) if refs[i] == tag]
    raw = u.tokens(u.prop(decl, "iommu-addresses"))
    source = [[g.value(v) for v in raw[i+1:i+5]] for i in range(0, len(raw), 5) if raw[i] == "&smmu_sde_unsec"]
    need(own == source and own.count(splash) == 1, "SDE splash reservation")
    return dict(archived_dimensions=[width, height], stride=4*width, archived_gop_bytes=size,
                splash_bytes=splash[3], excess_reservation_bytes=splash[3]-size,
                sde_reservation_matches_splash=True, handoff_pair_matches=True,
                cpu_access_now=None, current_scanout=None, spare_bytes_usable=None)


def routes(fabric, docs, cf):
    g = fabric.graph
    result = {}
    for key in CLIENTS:
        node = symbol(g, key)
        src = {"ufshc_mem": g.base, "qupv3_se19_spi": cf["canoe-qupv3.dtsi"]}.get(key, docs["canoe-sde.dtsi"])
        block = u.block(src, "&mdss_mdp" if key == "mdss_mdp" else key)
        u.names(node, block, "interconnect-names")
        tuples(g, node, block, "interconnects", 1)
        for name, path in fabric.paths(node).items():
            need(name not in result, "duplicate ICC path")
            voter = name.replace("qcom,sde-data-bus-", "disp_crm_").replace("-", "_") if key == "sde_cesta" else "hlos"
            need(path["voter"] == voter, "ICC path voter")
            result[name] = dict(client=key, group=CLIENTS[key], **path)
    need(len(result) == 18 and set(fabric.crm) == {r["voter"] for r in result.values()}-{"hlos"},
         "incomplete bus paths")
    need(symbol(g, "aggre1_noc") is symbol(g, "aggre2_noc") is symbol(g, "aggre_noc"), "aggre aliases")
    return result


def display_dependencies(g, docs, cf):
    cesta = symbol(g, "sde_cesta")
    decl = u.block(docs["canoe-sde.dtsi"], "sde_cesta")
    blocks = u.names(cesta, decl, "reg-names")
    need([v for v in blocks if v.startswith("scc_")] == ["scc_"+str(i) for i in range(9)], "SCC count")
    source = docs["sde_cesta.c"]
    need(source.count("path = of_icc_get(&pdev->dev, bus_name);") == 2 and
         "of_icc_get(&pdev->dev, DATA_BUS_SW_CLIENT_0_NAME)" in source and
         'crm_get_device("disp_crm")' in source and
         'compatible = "qcom,disp-crm-v3"' in docs["crm-v2.c"] and
         "crm->dev = crm_get_device(crm_name);" in docs["bcm-voter.c"] and
         "cmd_db_read_aux_data(bcm->name," in docs["icc-rpmh.c"], "display ICC dependencies")
    tags = {"idle": "PWR_ST_0", "active": "PWR_ST_1", "software": "AMC"}
    need(all(f"QCOM_ICC_TAG_{t}" in source and f"QCOM_ICC_TAG_{t}" in docs["qcom,icc.h"] for t in tags.values()),
         "CESTA vote tags")
    ids = dict(re.findall(r"(?m)^#define\s+(\w+)\s+(\d+)$", cf["qcom,dispcc-canoe.h"]))
    cc = symbol(g, "dispcc").scalar("phandle")
    mdp = [cc, int(ids["DISP_CC_MDSS_MDP_CLK"])]
    for label in ("smmu_sde_unsec", "/soc/qcom,dsi-display-primary", "/soc/qcom,dsi-display-secondary"):
        n = symbol(g, label)
        index = n.strings("clock-names").index("mdp_core_clk")
        need(n.cells("clocks")[2*index:2*index+2] == mdp, "SDE core clock")
    need(u.names(cesta, decl, "clock-names") == ["branch_clk", "core_clk", "xo"] and
         cesta.cells("clocks") == mdp+[cc, int(ids["DISP_CC_MDSS_MDP_CLK_SRC"]),
                                      symbol(g, "rpmhcc").scalar("phandle"), g.value("RPMH_CXO_CLK")] and
         symbol(g, "disp_crm").cells("clocks") == [cc, int(ids["DISP_CC_MDSS_AHB_CLK"])], "CRM display clocks")
    return dict(hardware_slots=9, handles_per_initialized_slot=2, software_handles=1, tags=tags,
                mdp_clock_id=mdp[1], crm_ahb_clock_id=int(ids["DISP_CC_MDSS_AHB_CLK"]),
                initialized_slots=None, registered_handles=None, cmd_db_units=None)


def inventory(fabric, lines):
    """Match Android platform device names. Unit addresses can differ from the first resource."""
    g = fabric.graph
    names = {key: symbol(g, key) for key in (*CLIENTS, "apps_smmu", "disp_crm", "smmu_sde_unsec",
                                            "qupv3_4", "gpi_dma4")}
    names.update((k, g.nodes[p]) for p, k in fabric.providers.items())
    names.update({k: fabric.labels[k] for k in fabric.crm})
    result = {}
    for key, node in names.items():
        reg = node.cells("reg")
        if reg:
            width = node.parent.scalar("#address-cells")
            need(width in (1, 2) and (width == 1 or reg[0] == 0), "device name width")
            label = f"{reg[width-1]:x}."+node.name.split("@")[0]
        else:
            need(node.parent.name == "soc", "unreviewed platform naming")
            label = "soc:"+node.name
        need(lines.count(label) == 1, "Android inventory "+key)
        result[key] = label
    need(len(result) == len(set(result.values())), "ambiguous platform names")
    return result


def shared(paths, field):
    found = defaultdict(set)
    for p in paths.values():
        for k in p[field]:
            found[k].add(p["group"])
    return {k: sorted(v) for k, v in found.items() if len(v) > 1}


def inspect(fabric, docs, cf, modules, lines, *, full=False):
    g = fabric.graph
    paths = routes(fabric, docs, cf)
    used = sorted({v for p in paths.values() for v in p["bcm_objects"]})
    keep = [k for k in used if fabric.bcms[k]["keepalive"]]
    registered = inventory(fabric, lines)
    result = dict(physical_handoff="HOLD", provider_count=len(fabric.providers), node_count=len(fabric.routes),
                  bcm_count=len(fabric.bcms), path_count=len(paths), listed_devices=len(registered),
                  shared_nodes=shared(paths, "nodes"), shared_bcms=shared(paths, "bcm_objects"),
                  declared_keepalive=keep, dma=dma_clients(g, docs, cf), bandwidth=bandwidth(g, docs, cf, modules),
                  display=display_dependencies(g, docs, cf), crm_voters=fabric.crm,
                  active_routes=None, bound_drivers=None, safe_to_release=None, firmware_ownership=None,
                  inherited_plane=plane(g, docs), new_scanout_supported=None)
    if full:
        result.update(paths=paths, bus_managers={k: fabric.bcms[k] for k in used}, android_names=registered,
                      stock_modules={k: dict(sha256=v.sha, direct=v.listed, checked_imports=IMPORTS.get(k, []))
                                     for k, v in modules.items()})
    return result


def load(sources=CACHE, clock_files=clocks.CACHE, ufs=u.CACHE):
    docs, cf = files(sources), clocks.files(clock_files)
    g = u.Graph(*u.material(ufs, u.TREE))
    phase = android.archive(android.PHASE, android.PHASE_SHA, "files")
    lines = phase("extended.txt").decode().splitlines()
    modules = stock()
    return Fabric(g, docs, modules["qnoc-canoe"]), docs, cf, modules, lines


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", default=CACHE, type=Path)
    parser.add_argument("--clock-files", default=clocks.CACHE, type=Path)
    parser.add_argument("--ufs", default=u.CACHE, type=Path)
    parser.add_argument("--path", help="a declared interconnect name, e.g. ufs-ddr")
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()
    report = inspect(*load(args.sources, args.clock_files, args.ufs), full=args.full or bool(args.path))
    if args.path:
        if args.path not in report["paths"]:
            parser.error("unknown interconnect name")
        path = report["paths"][args.path]
        report = dict(physical_handoff="HOLD", declared_path=path, active_route=None,
                      managers={k: report["bus_managers"][k] for k in path["bcm_objects"]})
    print(json.dumps(report, indent=2, sort_keys=True))
