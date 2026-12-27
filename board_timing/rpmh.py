"""Read-only supply and clock references. Resolves declared dependencies only."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re

from board_storage import ufs_topology as u
from board_timing import android_power as android, rpmh_source as source
from board_timing.check import need, one
from board_timing.rpmh_source import symbol

TOUCH = "/soc/qcom,qupv3_4_geni_se@1ac0000/spi@1a80000/nt36536@0"
PROFILES = {
    "ufs": ("ufshc_mem", "ufsphy_mem"),
    "display": ("mdss_mdp", *source.DSI, "/soc/qcom,dsi-display-primary", "/soc/qcom,dsi-display-secondary"),
    "touch": (TOUCH, "qupv3_se19_spi", "qupv3_4"),
}


def votes(n):
    mask = n.scalar("qcom,set")
    need(mask in (1, 2, 3), "unsupported regulator vote set")
    sets = [key for bit, key in ((1, "active"), (2, "sleep")) if mask & bit]
    arc = n.parent.strings("compatible") == ["qcom,rpmh-arc-regulator"]
    result = dict(path=u.path(n), sets=sets, always_on="regulator-always-on" in n.properties,
                  proxy_enable="qcom,proxy-consumer-enable" in n.properties)
    if "regulator-min-microvolt" in n.properties:
        lo, hi = [n.scalar(f"regulator-{k}-microvolt") for k in ("min", "max")]
        initial = n.scalar("qcom,init-voltage-level" if arc else "qcom,init-voltage")
        need(lo <= initial <= hi, "invalid initial request")
        result["level" if arc else "microvolts"] = dict(minimum=lo, maximum=hi, initial=initial)
    if "qcom,init-enable" in n.properties:
        result["initial_enable"] = n.scalar("qcom,init-enable")
    if "qcom,init-mode" in n.properties:
        result["initial_mode"] = n.scalar("qcom,init-mode")
    return result


def clock_ids(g, files):
    # Normal and AO outputs are distinct voters even when they share a resource.
    text = files["clk-rpmh.c"]
    table = text.split("static struct clk_hw *canoe_rpmh_clocks[] = {", 1)[1].split("};", 1)[0]
    pairs = dict(re.findall(r"\[(RPMH_\w+)\]\s*=\s*&(\w+)\.hw", table))
    need('DEFINE_CLK_RPMH_ARC(xo_pad, "xo.lvl", 0x03, 2)' in text
         and "DEFINE_CLK_RPMH_FIXED(pineapple, bi_tcxo, bi_tcxo_ao, xo_pad, xo_pad_ao, 2)" in text
         and "c->aggr_state = c->state | c->peer->state" in text, "RPMh clock peers")
    xo = symbol(g, "xo_board")
    g.numbers(xo, u.block(g.base, "xo_board"), "clock-frequency")
    need(xo.scalar("clock-frequency") == 76_800_000, "XO input")
    outputs = {}
    for token, obj, resource in (("CXO_CLK", "pineapple_bi_tcxo", "xo.lvl"),
                                 ("CXO_PAD_CLK", "clk_rpmh_xo_pad_div2", "xo.lvl"),
                                 ("LN_BB_CLK3", "clk_rpmh_c8a_e0_div2", "C8A_E0"),
                                 ("LN_BB_CLK4", "clk_rpmh_c9a_e0_div2", "C9A_E0")):
        if resource != "xo.lvl":
            need(f'DEFINE_CLK_RPMH_VRM({resource.lower()}, _div2, "{resource}", 2)' in text, "VRM source")
        for ao in (False, True):
            key = "RPMH_" + token + ("_A" if ao else "")
            need(pairs[key] == obj + ("_ao" if ao else ""), "Canoe clock binding")
            outputs[g.value(key)] = dict(id=key, resource=resource, sets=["active", "wake"] if ao
                                         else ["active", "wake", "sleep"], optional=resource != "xo.lvl")
    return outputs


def display_fixed(g):
    # These two GPIO regulator declarations sit outside the RPMh controller.
    # A boot flag and a self-referencing proxy do not identify a panel consumer.
    result = {}
    for i, name in enumerate(("display_panel_avdd", "display_panel_vdd"), 1):
        n = symbol(g, f"/soc/display_gpio_regulator@{i}")
        need(n.strings("compatible") == ["qti-regulator-fixed"] and n.strings("regulator-name") == [name]
             and n.properties.get("regulator-boot-on") == n.properties.get("qcom,proxy-consumer-enable") == b""
             and n.scalar("proxy-supply") == n.scalar("phandle")
             and n.scalar("regulator-min-microvolt") == n.scalar("regulator-max-microvolt"),
             "external display rail")
        result[name] = dict(path=u.path(n), declared_uv=n.scalar("regulator-min-microvolt"),
                            boot_on=True, current_enable=None, panel_association=None)
    return result


class Supplies:
    def __init__(self, g, files):
        self.g = g
        self.handles = {n.scalar("phandle"): n for n in g.nodes.values() if "phandle" in n.properties}
        self.controller = source.controller(g, files)
        self.clock = symbol(g, "rpmhcc")
        self.clock_ids = clock_ids(g, files)
        self.resources = {}
        self.names = {}
        self.edges = defaultdict(list)
        self.nulls = []
        self.unmapped = []
        for n in source.declared(g, True):
            key = one(n.strings("qcom,resource-name"), "RPMh key")
            need(key not in self.resources, "duplicate RPMh key")
            r = dict(kind=one(n.strings("compatible"), "regulator type"), path=u.path(n),
                     send_defaults="qcom,send-defaults" in n.properties, voters={}, references=[])
            self.resources[key] = r
            for v in n.children:
                name = one(v.strings("regulator-name"), "regulator name")
                need(name not in r["voters"], "duplicate regulator")
                r["voters"][name] = votes(v)
                self.names[u.path(v)] = (key, name)
        for p, n in sorted(g.nodes.items()):
            if not n.enabled():
                continue
            for prop in sorted(k for k in n.properties if k.endswith("-supply")):
                h = n.scalar(prop)
                if h == 0:
                    self.nulls.append([p, prop])
                    continue
                target = self.handles.get(h)
                need(target and target.enabled(), "unknown supply " + p + " " + prop)
                q = u.path(target)
                if q not in self.names:
                    self.unmapped.append([p, prop, q])
                    continue
                resource, name = self.names[q]
                if "qcom,regulator-ocp-notifier" in n.strings("compatible"):
                    role = "monitor"
                elif prop == "proxy-supply":
                    need((n is target or n is target.parent) and
                         "qcom,proxy-consumer-enable" in target.properties, "invalid proxy")
                    role = "proxy"
                elif p in self.names:
                    need(prop == self.names[p][1]+"-parent-supply", "unexpected voter parent")
                    role = "parent"
                else:
                    role = "consumer"
                edge = dict(consumer=p, property=prop, voter=name, role=role)
                self.resources[resource]["references"].append(edge)
                if role in ("consumer", "parent"):
                    self.edges[p].append((q, resource, prop))
        for name in self.names:
            self.resolve([name])

    def clocks(self, n):
        cells = n.cells("clocks")
        names = n.strings("clock-names")
        for name in names:
            need(cells, "missing clock " + name)
            provider = self.handles.get(cells.pop(0))
            need(provider and provider.enabled(), "unavailable clock " + name)
            width = provider.scalar("#clock-cells")
            need(width <= len(cells), "clock arguments")
            args, cells = cells[:width], cells[width:]
            yield name, provider, args
        need(not cells, "unmatched clock specifier")

    def resolve(self, roots):
        """Follow regulator parents and declared clock providers, including shared peers once."""
        seen, active, resources, clocks = set(), set(), set(), []

        def walk(n):
            path = u.path(n)
            need(path not in active, "dependency cycle at " + path)
            if path in seen:
                return
            seen.add(path)
            active.add(path)
            if path in self.names:
                resources.add(self.names[path][0])
            for q, _, _ in self.edges[path]:
                walk(self.g.nodes[q])
            for key, provider, args in self.clocks(n):
                if provider is self.clock:
                    i = one(args, "RPMh clock ID")
                    need(i in self.clock_ids, "unreviewed RPMh clock")
                    clocks.append(dict(consumer=path, name=key, **self.clock_ids[i]))
                else:
                    walk(provider)
            active.remove(path)

        for root in roots:
            walk(symbol(self.g, root))
        return dict(resources=sorted(resources), clocks=clocks,
                    out_of_scope=[e for e in self.unmapped if e[0] in seen],
                    unresolved=[e for e in self.nulls if e[0] in seen])

    def profiles(self):
        info = {k: self.resolve(v) for k, v in PROFILES.items()}
        rails = {k: set(v["resources"]) for k, v in info.items()}
        need(all(not p["unresolved"] for p in info.values()), "null profile supply")
        panel = {"tvdd": "L4B", "vdd": "L11B", "vci": "L13B", "vddio": "L12B"}
        for path in PROFILES["display"][-2:]:
            n = symbol(self.g, path)
            need(n.strings("compatible") == ["qcom,dsi-display"] and
                 {k: n.cells(k) for k in n.properties if k.endswith("-supply")} ==
                 {k+"-supply": [symbol(self.g, label).scalar("phandle")] for k, label in panel.items()},
                 "panel supplies")
        device = symbol(self.g, TOUCH)
        need(device.strings("compatible") == ["novatek,nf_nt36536"]
             and device.parent is symbol(self.g, "qupv3_se19_spi")
             and device.parent.parent is symbol(self.g, "qupv3_4")
             and not any(k.endswith("-supply") for k in device.properties), "touch power evidence")
        info["touch"]["panel_supply"] = None
        need(rails["touch"] == {"cx.lvl", "mx.lvl"} and
             rails["ufs"] & rails["display"] == {"L1D_E0", "L3D_E0", "cx.lvl", "mx.lvl"},
             "shared regulator set")
        for resource, owners in (("C8A_E0", ("ufs",)), ("C9A_E0", ("display",)),
                                 ("xo.lvl", tuple(info))):
            need(tuple(k for k, x in info.items() if any(c["resource"] == resource
                 for c in x["clocks"])) == owners, "clock scope " + resource)
        return info


def audit(ufs=u.CACHE, extra=source.CACHE, fdt=u.TREE, *, resources=(), consumer=(), full=False):
    texts, root = u.material(ufs, fdt)
    g = u.Graph(texts, root)
    base = g.topology()
    files = source.inputs(extra)
    s = Supplies(g, files)
    stock = android.archive(android.STOCK, android.STOCK_SHA, "images")
    ramdisk, trees = android.vendor.split_vendor(stock("vendor_boot"))
    profiles = s.profiles()
    phase = android.archive(android.PHASE, android.PHASE_SHA, "files")
    retain = {key: [p for p, row in profiles.items() if key in row["resources"]] for key in s.resources}
    clocks = {k: {c["resource"] for c in p["clocks"]} for k, p in profiles.items()}
    result = dict(fdt=u.TREE_SHA, vendor_source=source.VENDOR_REF, ufs_regulators=base["regulator_count"],
                  profiles=profiles, controller=s.controller, modules=source.stock_modules(ramdisk),
                  external_boot_rails=display_fixed(g),
                  archived_inventory=source.inventory(phase, s.controller, s.resources),
                  retain_dependencies={key: v for key, v in retain.items() if v},
                  retain_clocks={k: sorted(v) for k, v in clocks.items()},
                  shared_clocks=sorted(set.intersection(*clocks.values())),
                  stock=source.stock_trees(g, trees, stock("dtbo")),
                  resource_count=len(s.resources), voter_count=len(s.names),
                  roles=Counter(e["role"] for r in s.resources.values() for e in r["references"]),
                  null_references=s.nulls,
                  always_on=[name for r in s.resources.values() for name, v in r["voters"].items() if v["always_on"]],
                  physical_handoff="HOLD", active_votes=None, sleep_votes=None, measured_voltages=None,
                  inherited_ownership=None, safe_to_release=None)
    if consumer:
        result["selection"] = s.resolve(consumer)
    if full or resources:
        result["resources"] = s.resources if full else {k: s.resources[k] for k in resources}
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ufs", type=Path, default=u.CACHE)
    parser.add_argument("--extra", type=Path, default=source.CACHE)
    parser.add_argument("--fdt", type=Path, default=u.TREE)
    parser.add_argument("--resource", action="append", default=[])
    parser.add_argument("--consumer", action="append", default=[])
    parser.add_argument("--full", action="store_true")
    args = vars(parser.parse_args())
    print(json.dumps(audit(resources=args.pop("resource"), **args), sort_keys=True, indent=2))
