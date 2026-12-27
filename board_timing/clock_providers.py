"""Resolve selected OPD2511 clock references through the pinned Canoe providers."""
import argparse
from collections import defaultdict
from fractions import Fraction
import json
from pathlib import Path
import re
from struct import pack

from board_timing import clock_interrupts, clock_modules, rpmh
from board_timing.check import mem, need, one
from board_timing.rpmh import symbol, u

LOCK = Path(__file__).with_name("clock_inputs.json")
PIN = "c9f3f4e32e2850b246ae9bb15eb880e08d3484859f7b3dcb18cfa83e14626d56"
CACHE = rpmh.source.CACHE.parents[1] / "clocks"
TABLES = {"gcc": ("gcc-canoe", "gcc"), "dispcc": ("dispcc-canoe", "disp_cc"),
          "dispcc_mx": ("dispcc-canoe", "disp_cc_mx"), "tcsrcc": ("tcsrcc-canoe", "tcsr_cc")}


def files(folder=CACHE):
    names = json.loads(mem.sealed(LOCK, PIN))["sha256"]
    return {Path(k).name: mem.sealed(folder/k, v).decode() for k, v in names.items()}


def objects(src):
    # The approved tables have declarations ending at column zero. No C preprocessing.
    rows = re.findall(r"(?ms)^static (?:const )?struct (\w+) \*?(\w+)(?:\[\])? = \{(.*?)^\};", src)
    result = {key: (kind, value) for kind, key, value in rows}
    need(len(result) == len(rows) and rows, "duplicate or missing C declarations")
    return result


def optional(pattern, body):
    items = re.findall(pattern, body)
    return one(items, pattern) if items else None


def dsi_outputs(graph, table):
    result = {}
    for idx in (0, 1):
        key = "mdss_dsi_phy"+str(idx)
        n = symbol(graph, key)
        need(n.strings("compatible") == ["qcom,dsi-phy-v7.2"] and
             n.strings("pll-label") == ["dsi_pll_3nm"] and n.scalar("cell-index") == idx and
             n.scalar("#clock-cells") == 1 and {"dsi_phy", "pll_base", "dyn_refresh_base"}.issubset(
                 n.strings("reg-names")) and "qcom,dsi-phy-pll-bypass" not in n.properties and
             "qcom,dsi-pll-in-trusted-vm" not in n.properties, "DSI provider path")
        for slot, output in enumerate(("byteclk", "dsiclk")):
            index = 2*idx+slot
            name = table[index]
            need(name == f"dsi{idx}_phy_pll_out_{output}", "DSI output index")
            result[name] = dict(terminal=name, provider=key, id=slot, pll_table="dsi_pllcc_3nm",
                                pll_index=index, runtime_registration=None)
    return result


class Providers:
    def __init__(self, graph, inputs, modules, extra):
        self.graph, self.inputs, self.modules = graph, inputs, modules
        self.supplies = rpmh.Supplies(graph, extra)
        self.objects, self.owner, self.outputs, self.evidence = {}, {}, {}, {}
        self.nodes, self.visiting = {}, set()
        self.clock_names = {}
        self.maps, self.rates = set(), {}
        need("#define F(f, s, h, m, n) { (f), (s), (2 * (h) - 1), (m), (n) }" in
             inputs["clk-rcg.h"], "RCG divider encoding")
        defines = dict(graph.defines)
        defines.update({k: int(v) for k, v in re.findall(r"(?m)^#define\s+(\w+)\s+(\d+)$",
                                                        inputs["qcom,dispcc-canoe.h"])})
        for provider, (module, prefix) in TABLES.items():
            text = inputs[module+".c"]
            node = symbol(graph, provider)
            compat = "qcom,canoe-"+provider
            if provider != "tcsrcc":
                block = u.block(graph.base, provider)
                u.names(node, block, "clock-names")
                graph.links(node, block, "clocks", "clock")
            else:
                need(not node.cells("clocks") and not node.strings("clock-names"), "TCSR parent")
            need(compat in node.strings("compatible") and node.scalar("#clock-cells") == 1
                 and f'.compatible = "{compat}"' in text
                 and "alias=of:N*T*C"+compat in modules[module].info, "clock provider " + provider)
            table = prefix+"_canoe_clocks"
            entries = objects(text)
            self.objects[provider] = entries
            refs = re.findall(r"\[(\w+)\]\s*=\s*&(\w+)\.clkr", entries[table][1])
            slots = {defines[key]: (key, name) for key, name in refs}
            need(".clks = "+table in text and len(slots) == len(refs), "conflicting provider IDs")
            self.evidence[provider] = modules[module].slots(table, slots)
            self.outputs[provider] = slots
            for _, name in slots.values():
                need(name not in self.owner, "duplicate named clock")
                self.owner[name] = provider
            self.clock_names[u.path(node)] = provider
        self.rpmh = symbol(graph, "rpmhcc")
        self.dual = {u.path(symbol(graph, "mdss_dsi_phy"+str(i))): i for i in (0, 1)}
        self.dsi = dsi_outputs(graph, clock_modules.dsi_table(modules["msm_drm"], inputs))
        self.gcc_iface = defines["GCC_DISP_AHB_CLK"]

    def resolve(self, parent, args):
        path = u.path(parent)
        if path in self.clock_names:
            provider = self.clock_names[path]
            index = one(args, "provider ID")
            if provider == "gcc" and index == self.gcc_iface:
                need(index in self.evidence["gcc"]["empty"] and
                     re.search(r"Keep clocks always enabled:[^/]*\bgcc_disp_ahb_clk\b",
                               self.inputs["gcc-canoe.c"]), "GCC display AHB slot")
                return dict(provider=provider, id=index, control="probe policy", terminal="GCC_DISP_AHB_CLK")
            need(index in self.outputs[provider], "unpopulated provider slot")
            token, clock = self.outputs[provider][index]
            self.visit(clock)
            return dict(provider=provider, id=index, binding=token, clock=clock)
        if parent is self.rpmh:
            idx = one(args, "RPMh clock")
            need(idx in self.supplies.clock_ids, "unknown RPMh clock")
            ref = self.supplies.clock_ids[idx]
            return dict(provider="rpmhcc", id=idx, binding=ref["id"], terminal=ref["resource"],
                        vote_sets=ref["sets"])
        if path in self.dual:
            idx = one(args, "DSI PLL output")
            need(idx in (0, 1), "DSI PLL index")
            key = "mdss_dsi_phy"+str(self.dual[path])
            ref = one((v for v in self.dsi.values() if v["provider"] == key and v["id"] == idx), "DSI output")
            return dict(binding_mode="OF phandle", **ref)
        need(not args and parent.strings("compatible") == ["fixed-clock"], "unreviewed clock " + path)
        return dict(provider=path, declared_hz=parent.scalar("clock-frequency"),
                    terminal=one(parent.strings("clock-output-names"), "fixed clock output"))

    def firmware_parent(self, provider, fw, name):
        matches = [(p, args) for k, p, args in self.supplies.clocks(symbol(self.graph, provider)) if k == fw]
        if matches:
            return self.resolve(*one(matches, "ambiguous clock "+fw))
        need(provider == "dispcc" and fw == name and name in clock_modules.DSI_NAMES, "orphan FW parent " + fw)
        # A matching PLL output exists. The framework can only use its global
        # name on the fallback path. The archive has no registration record.
        return dict(binding_mode="global name candidate", **self.dsi[name])

    def parents(self, clock, provider, body):
        table = self.objects[provider]
        map_name = optional(r"\.parent_map\s*=\s*(\w+)", body)
        if not map_name:
            parents = re.findall(r"&(\w+)\.clkr\.hw", body)
            fw = re.findall(r'\.fw_name\s*=\s*"(\w+)"', body)
            need(len(parents)+len(fw) <= 1, "unmapped parent choice")
            if fw:
                return [self.firmware_parent(provider, fw[0], None)]
            return [dict(clock=name) for name in parents]
        data_name = one(re.findall(r"\.parent_data\s*=\s*(\w+)", body), "parent array")
        need(f".num_parents = ARRAY_SIZE({data_name})" in body, "parent count")
        mapping = re.findall(r"\{\s*(P_\w+),\s*(\d+)\s*\}", table[map_name][1])
        rows = re.findall(r"\{([^{}]+)\}", table[data_name][1])
        need(mapping and len(mapping) == len(rows) == len(set(x[1] for x in mapping)), "mux shape")
        module = TABLES[provider][0]
        enum = one(re.findall(r"(?s)enum \{\s*(P_[^}]+)\};", self.inputs[module+".c"]), "parent enum")
        ids = re.findall(r"\bP_\w+", enum)
        binary = bytes(v for tag, code in mapping for v in (ids.index(tag), int(code)))
        need(self.modules[module].value(map_name) == binary, "compiled selector map " + map_name)
        self.modules[module].references(clock, map_name)
        self.maps.add(map_name)
        result = []
        for (tag, code), row in zip(mapping, rows, strict=True):
            fw = optional(r'\.fw_name\s*=\s*"(\w+)"', row)
            name = optional(r'\.name\s*=\s*"(\w+)"', row)
            hw = optional(r"\.hw\s*=\s*&(\w+)\.clkr\.hw", row)
            need(bool(fw) != bool(hw), "ambiguous source")
            entry = dict(clock=hw) if hw else self.firmware_parent(provider, fw, name)
            result.append(dict(source=tag, source_id=ids.index(tag), selector=int(code), **entry))
        return result

    def visit(self, clock):
        need(clock not in self.visiting, "clock parent cycle")
        if clock in self.nodes:
            return
        self.visiting.add(clock)
        provider = self.owner[clock]
        decls = self.objects[provider]
        kind, body = decls[clock]
        init = optional(r"\.clkr\.hw\.init\s*=\s*&(\w+)", body)
        if init:
            body += decls[init][1]
        need(f'.name = "{clock}"' in body, "clock identity " + clock)
        parents = self.parents(clock, provider, body)
        need(parents or kind == "clk_branch", "missing parent " + clock)
        ops = one(re.findall(r"\.ops\s*=\s*&(\w+)", body), "clock ops")
        entry = dict(provider=provider, kind=kind, ops=ops, parents=parents,
                     active_parent=None, observed_hz=None)
        if not parents:
            entry["terminal"] = "gate without declared parent"
        table = optional(r"\.freq_tbl\s*=\s*(\w+)", body)
        if table:
            rows = re.findall(r"F\((\d+),\s*(P_\w+),\s*([\d.]+),\s*(\d+),\s*(\d+)\)", decls[table][1])
            need(rows and all(p in {v["source"] for v in parents} for _, p, *_ in rows), "frequency parents")
            ids = {v["source"]: v["source_id"] for v in parents}
            data = bytearray()
            for hz, tag, div, m, n in rows:
                code = 2*Fraction(div)-1
                need(code.denominator == 1 and 0 <= code <= 255, "RCG pre-divider")
                data += pack("<QBBHH2xQ", int(hz), ids[tag], int(code), int(m), int(n), 0)
            module = self.modules[TABLES[provider][0]]
            need(module.value(table) == data+bytes(24), "compiled clock frequencies " + table)
            module.references(clock, table)
            self.rates[table] = len(rows)
            entry["table"] = table
            entry["declared_table"] = [dict(hz=int(hz), source=p, divisor=div, m=int(m), n=int(n))
                                       for hz, p, div, m, n in rows]
        for parent in parents:
            if "clock" in parent:
                self.visit(parent["clock"])
        self.nodes[clock] = entry
        self.visiting.remove(clock)

    def consumer(self, alias):
        n = symbol(self.graph, alias)
        outputs = {}
        for name, p, args in self.supplies.clocks(n):
            need(name not in outputs, "duplicate clock " + name)
            outputs[name] = self.resolve(p, args)
        return outputs

    def trace(self, ref):
        """Keep mux selector codes on every path, without choosing a current source."""
        if "terminal" in ref:
            return [[ref["terminal"]]]
        node = self.nodes[ref["clock"]]
        if not node["parents"]:
            return [[ref["clock"], node["terminal"]]]
        return [[ref["clock"] + (f"[{p['selector']}]" if "selector" in p else ""), *rest]
                for p in node["parents"] for rest in self.trace(p)]


def touch(p, refs):
    g = p.graph
    for key in ("qupv3_4", "qupv3_se19_spi"):
        block = u.block(p.inputs["canoe-qupv3.dtsi"], key)
        n = symbol(g, key)
        u.names(n, block, "clock-names")
        g.links(n, block, "clocks", "clock")
    dev = symbol(g, rpmh.TOUCH)
    maximum = dev.scalar("spi-max-frequency")
    need(maximum == 12_000_000 and dev.parent is symbol(g, "qupv3_se19_spi"), "touch ceiling or controller")
    entry = refs["qupv3_se19_spi"]["se-clk"]
    need(entry["binding"] == "GCC_QUPV3_WRAP4_S0_CLK", "wrong serial engine")
    root = one(p.nodes[entry["clock"]]["parents"], "SE parent")["clock"]
    need(f"DEFINE_RCG_DFS({root})" in p.inputs["gcc-canoe.c"] and
         "init->ops = &clk_rcg2_dfs_ops;" in p.inputs["clk-rcg2.c"] and
         "rcg->freq_tbl = NULL;" in p.inputs["clk-rcg2.c"], "QUP DFS support")
    spi = p.inputs["spi-msm-geni.c"]
    geni = p.inputs["qcom-geni-se.c"]
    need("mas->oversampling = 1;" in spi and "mas->oversampling = 2;" in spi and
         "DIV_ROUND_UP(sclk_freq,  (mas->oversampling*speed_hz))" in spi and
         "divider = DIV_ROUND_UP(tbl[i], req_freq);" in geni and
         re.search(r"if \(new_delta == 0\)\s*return 0;", geni), "SPI source matching")
    rows = p.nodes[root]["declared_table"]
    rates = [f["hz"] for f in rows]
    need(rates == sorted(set(rates)) and maximum not in rates, "review SPI rate table")
    # If GENI enumerates these exact source rates in order, the first integer
    # match wins. A live DFS table, HW revision and current request are unknown.
    possible = []
    for oversampling in (1, 2):
        required = maximum*oversampling
        row = next((v for v in rows if v["hz"] % required == 0), None)
        need(row is not None, "no exact SPI rate")
        parent = one((q for q in p.nodes[root]["parents"] if q["source"] == row["source"]), "SE source")
        possible.append(dict(oversampling=oversampling, source_hz=row["hz"], divisor=row["hz"]//required,
                             parent=parent["clock"], selector=parent["selector"], m=row["m"], n=row["n"]))
    return dict(ceiling_hz=maximum, conditional_at_ceiling=possible, dfs_active=None,
                runtime_table=None, measured_spi_hz=None)


def storage(p, refs):
    g = p.graph
    selected = g.topology()["nonzero_opp_hz"]
    host, phy = refs["ufshc_mem"], refs["ufsphy_mem"]
    result = {}
    for name, rates in selected.items():
        result[name] = {}
        for field, hz in rates.items():
            root = one(p.nodes[host[field]["clock"]]["parents"], "UFS parent")["clock"]
            src = p.nodes[root]
            row = one((f for f in src["declared_table"] if f["hz"] == hz), "missing UFS rate")
            parent = one((v for v in src["parents"] if v["source"] == row["source"]), "UFS source")
            result[name][field] = dict(source=root, selector=parent["selector"], parent=parent["clock"],
                                       hz=hz, divisor=row["divisor"])
    for direction, lane in (("rx", 0), ("rx", 1), ("tx", 0)):
        sync = host[f"{direction}_lane{lane}_sync_clk"]["clock"]
        mux = phy[f"{direction}_sym{lane}_mux_clk"]["clock"]
        fixed = phy[f"{direction}_sym{lane}_phy_clk"]
        need(p.nodes[sync]["parents"] == [{"clock": mux}] and fixed["declared_hz"] == 1000
             and [(v["selector"], v["terminal"]) for v in p.nodes[mux]["parents"]] ==
             [(0, fixed["terminal"]), (2, "xo.lvl")], "UFS symbol mux")
    return dict(candidates=result, selected_opp=None, link_hz=None)


def display(p, refs):
    iface = p.consumer("dispcc")["iface"]
    need(iface.get("terminal") == "GCC_DISP_AHB_CLK" and iface["id"] == 14, "display AHB")
    for i in (0, 1):
        for side in ("primary", "secondary"):
            screen = refs["/soc/qcom,dsi-display-"+side]
            for idx, field in enumerate(("byte", "dsi")):
                output = screen[f"pll_{field}_clk{i}"]
                need(output["provider"] == "mdss_dsi_phy"+str(i) and output["id"] == idx and
                     output["binding_mode"] == "OF phandle", "DSI display phandle")
        dsi = refs[f"mdss_dsi{i}"]
        for field, prefix, ops in (("byte", "BYTE", "clk_byte2_ops"), ("pixel", "PCLK", "clk_pixel_ops")):
            branch = dsi[field+"_clk"]
            src = dsi[field+"_clk_rcg"]
            need(branch["binding"] == f"DISP_CC_MDSS_{prefix}{i}_CLK"
                 and p.nodes[branch["clock"]]["parents"] == [{"clock": src["clock"]}]
                 and p.nodes[src["clock"]]["ops"] == ops
                 and {v.get("terminal") for v in p.nodes[src["clock"]]["parents"]} ==
                 clock_modules.DSI_NAMES | {"xo.lvl"}, "DSI source identity")
        need(dsi["osc_clk"]["binding"] == "DISP_CC_OSC_CLK" and
             dsi["esync_clk"]["binding"] == f"DISP_CC_ESYNC{i}_CLK", "display provider namespace")
    sleep = one(p.nodes["disp_cc_pll2"]["parents"], "MX PLL parent")
    need(p.owner["disp_cc_pll2"] == "dispcc_mx" and sleep["terminal"] == "sleep_clk" and
         sleep["declared_hz"] == 32000, "MX PLL parent")
    return dict(iface=iface, outputs=p.dsi,
                name_to_active_phy=None, measured_pixel_hz=None)


def inspect(p, *, consumer=None, clock=None, full=False):
    profiles = {key: group for group, keys in rpmh.PROFILES.items() for key in keys}
    refs = {key: p.consumer(key) for key in profiles}
    users = defaultdict(set)
    common = defaultdict(set)
    for owner, entries in refs.items():
        for key, ref in entries.items():
            for trace in p.trace(ref):
                if trace[-1] != "gate without declared parent":
                    users[trace[-1]].add(owner+"."+key)
                    for item in trace:
                        common[item.partition("[")[0]].add(profiles[owner])
    shared = {k: sorted(v) for k, v in common.items() if len(v) > 1}
    result = dict(physical_handoff="HOLD", scope="Static parent candidates. No live selection or IRQ.",
                  possible_shared=shared,
                  unparented_gates=sorted(k for k, v in p.nodes.items() if not v["parents"]),
                  provider_tables=p.evidence, compiled_maps=sorted(p.maps), compiled_rate_tables=p.rates,
                  clock_objects=len(p.nodes),
                  clock_references=sum(map(len, refs.values())), possible_users={k: sorted(v) for k, v in users.items()},
                  irqs=clock_interrupts.route(p.graph, p.inputs, p.modules), touch=touch(p, refs),
                  storage=storage(p, refs), display=display(p, refs),
                  modules={k: dict(sha256=v.sha, directly_listed=v.listed) for k, v in p.modules.items()})
    if consumer:
        selected = p.consumer(consumer)
        need(clock is None or clock in selected, "unknown consumer clock")
        result["query"] = {k: dict(reference=v, paths=p.trace(v)) for k, v in selected.items()
                           if clock is None or k == clock}
    else:
        need(clock is None, "a clock requires a consumer")
    if full:
        result.update(objects=p.nodes, consumers=refs)
    return result


def load(sources=CACHE, ufs=u.CACHE, rpmh_files=rpmh.source.CACHE):
    graph = u.Graph(*u.material(ufs, u.TREE))
    return Providers(graph, files(sources), clock_modules.modules(), rpmh.source.inputs(rpmh_files))


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--sources", default=CACHE, type=Path)
    args.add_argument("--ufs", default=u.CACHE, type=Path)
    args.add_argument("--rpmh-files", default=rpmh.source.CACHE, type=Path)
    args.add_argument("--consumer")
    args.add_argument("--clock")
    args.add_argument("--full", action="store_true")
    cfg = args.parse_args()
    model = load(cfg.sources, cfg.ufs, cfg.rpmh_files)
    out = inspect(model, consumer=cfg.consumer, clock=cfg.clock, full=cfg.full)
    print(json.dumps(out["query"] if cfg.consumer and not cfg.full else out, indent=2, sort_keys=True))
