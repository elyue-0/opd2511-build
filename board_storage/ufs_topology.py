"""Join an archived FDT to pinned Canoe sources. Purely static, with no device I/O."""
import argparse
import json
from pathlib import Path
import re
import struct

from board_storage.geometry import pinned, check
from offline.boot_contract.upstream import modules, WS

LOCK = Path(__file__).with_name("ufs_sources.json")
LOCK_SHA = "a2d299235380e6c932002921658c7a88f5360ce56cefe908b5f98590e8be0909"
TREE = Path("/mnt/e/OPD2511-rescue/live-opd2511-20261225.dtb")
TREE_SHA = "6d6195797fc85a463d114fab52895a38cb7d19341340b654b5bdb767edf4e8d4"
CACHE = WS / "round4/a07/ufs"


def material(folder, fdt):
    meta = json.loads(pinned(LOCK, LOCK_SHA))
    source = {name: pinned(folder / name, digest).decode()
              for name, (_, _, digest) in meta["files"].items()}
    return source, modules()[1].read_fdt(pinned(fdt, TREE_SHA))


def single(items, description):
    check(len(items) == 1, "missing or ambiguous " + description)
    return items[0]


def block(text, label):
    """A delimited node in the four fixed DTSI inputs, outside comments."""
    clean = re.sub(r"//[^\n]*|/\*.*?\*/", "", text, flags=re.S)
    pattern = (re.escape(label) if label.startswith(("&", "/")) else
               re.escape(label) + r":\s*(?:[\w-]+:\s*)*[\w@,-]+")
    start = single(list(re.finditer(r"(?m)^\s*" + pattern + r"\s*\{", clean)), label).end()
    depth = 1
    for brace in re.finditer(r"[{}]", clean[start:]):
        depth += 1 if brace[0] == "{" else -1
        if not depth:
            return clean[start:start + brace.start()]
    raise ValueError("unclosed " + label)


def prop(text, key):
    # Child nodes can repeat the parent's property names.
    while "{" in text:
        text, count = re.subn(r"[^;{}]*\{[^{}]*\}\s*;", "", text)
        check(count, "nested block syntax")
    return single(re.findall(r"(?m)^\s*" + re.escape(key) + r"\s*=\s*([^;]+);", text), key)


def names(node, text, key):
    values = re.findall(r'"([^"]+)"', prop(text, key))
    check(values and node.strings(key) == values, node.name + " " + key)
    return values


def tokens(value):
    check(re.fullmatch(r"<[\w&\s]+>(?:\s*,\s*<[\w&\s]+>)*", value.strip()), "cell syntax")
    return re.findall(r"&?\w+", value)


def path(node):
    return (path(node.parent) + "/" + node.name) if node.parent else ""


class Graph:
    def __init__(self, src, root):
        self.src = src
        self.base = src["0-canoe.dtsi"]
        self.overlay = src["0-canoe-mtp.dtsi"]
        self.smmu = src["0-msm-arm-smmu-canoe.dtsi"]
        self.rails = src["0-canoe-regulators.dtsi"]
        self.defines = {}
        for name, text in src.items():
            if name.endswith(".h"):
                for key, value in re.findall(r"(?m)^#define\s+(\w+)[ \t]+(\d+)\s*$", text):
                    check(key not in self.defines, "duplicate definition " + key)
                    self.defines[key] = int(value)
        self.nodes = {}
        handles = set()
        for node in root.walk():
            p = path(node)
            check(p not in self.nodes, "duplicate FDT path")
            self.nodes[p] = node
            if "phandle" in node.properties:
                tag = node.scalar("phandle")
                check(0 < tag < 0xffffffff and tag not in handles, "ambiguous phandle")
                handles.add(tag)
        self.symbols = self.nodes["/__symbols__"]
        self.checked = set()

    def value(self, name):
        if name.startswith("0x") or name.isdigit():
            return int(name, 0)
        check(name in self.defines, "unresolved constant " + name)
        return self.defines[name]

    def get(self, label):
        p = single(self.symbols.strings(label), label)
        node = self.nodes.get(p)
        check(node and node.enabled(), "unavailable " + label)
        if label not in self.checked and label not in {"ufshc_mem", "ufsphy_mem"}:
            source = self.smmu if label == "apps_smmu" else self.base
            if re.fullmatch(r"[LS]\d+[A-Z]", label):
                source = self.rails
            entry = block(source, label)
            if label != "ufshc_dma_resv" and source != self.rails:
                names(node, entry, "compatible")
            if label.startswith("ufs_phy_"):
                names(node, entry, "clock-output-names")
                self.numbers(node, entry, "clock-frequency")
            self.checked.add(label)
        return node

    def numbers(self, node, text, key):
        values = [self.value(v) for v in tokens(prop(text, key))]
        check(node.cells(key) == values, node.name + " " + key)
        return values

    def links(self, node, text, key, spec=None):
        # Resolve provider identity through __symbols__, independent of the
        # consumer's numerical phandle. Counts come from each provider.
        fields = tokens(prop(text, key))
        expect, result = [], []
        while fields:
            label = fields.pop(0)
            check(label.startswith("&"), "provider " + key)
            target = self.get(label[1:])
            n = target.scalar("#" + spec + "-cells") if spec else 0
            check(n <= len(fields), "missing arguments " + key)
            args, fields = fields[:n], fields[n:]
            expect += [target.scalar("phandle"), *(self.value(a) for a in args)]
            result.append(" ".join([label[1:], *args]))
        check(node.cells(key) == expect, node.name + " " + key)
        return result

    def supplies(self, node, overlay):
        keys = set(re.findall(r"(?m)^\s*([\w,-]+-supply)\s*=", overlay))
        actual = {key for key in node.properties if key.endswith("-supply")}
        if node is self.get("ufshc_mem"):
            actual.discard("depends-on-supply")
        check(keys == actual, node.name + " rail set")
        report = {}
        for key in sorted(keys):
            label = single(self.links(node, overlay, key), key)
            rail = self.get(label)
            entry = block(self.rails, label)
            check(rail.parent.strings("compatible") == ["qcom,rpmh-vrm-regulator"]
                  and rail.parent.strings("qcom,resource-name") == [label + "_E0"], "RPMh parent")
            name = single(names(rail, entry, "regulator-name"), "rail name")
            mask = self.numbers(rail, entry, "qcom,set")[0]
            check(mask == (self.value("RPMH_REGULATOR_SET_ACTIVE") |
                           self.value("RPMH_REGULATOR_SET_SLEEP")), "RPMh state coverage")
            for bound in ("min", "max"):
                self.numbers(rail, entry, "regulator-" + bound + "-microvolt")
            self.numbers(node, overlay, key.removesuffix("-supply") + "-max-microamp")
            report[key] = dict(provider=label, name=name, active_and_sleep_declared=True)
        return report

    def device(self, label):
        node = self.get(label)
        base, add = block(self.base, label), block(self.overlay, "&" + label)
        check(prop(base, "status") == '"disabled"' and names(node, add, "status") == ["ok"],
              label + " enablement")
        compat = names(node, base if label == "ufshc_mem" else add, "compatible")
        names(node, base, "reg-names")
        check(self.numbers(node, base, "lanes-per-direction") == [2], "lanes")
        clocks = names(node, base, "clock-names")
        deps = self.links(node, base, "clocks", "clock")
        check(len(set(clocks)) == len(clocks) == len(deps) == 9, label + " clock count")
        domain = single(self.links(node, base, "power-domains", "power-domain"), label)
        reset = single(self.links(node, add if label == "ufshc_mem" else base, "resets", "reset"), label)
        return dict(compatible=compat, clocks=dict(zip(clocks, deps)), power_domain=domain,
                    reset=reset, supplies=self.supplies(node, add))

    def opp(self, host, base, clocks):
        label = single(self.links(host, base, "operating-points-v2"), "opp")
        table = self.get(label)
        original = block(self.base, label)
        entries = re.findall(r"(opp-\d+)\s*\{\s*opp-hz\s*=\s*([^;]+);", original)
        check(len(entries) == len(table.children) == 2, "operating point count")
        result = {}
        for name, value in entries:
            ref = single([n for n in table.children if n.name == name and n.enabled()], name)
            hz = [int(x) for x in re.findall(r"/bits/\s+64\s+<(\d+)>", value)]
            check(len(hz) == len(clocks) and ref.properties["opp-hz"] ==
                  struct.pack(">" + "Q" * len(hz), *hz), name + " frequency vector")
            result[name] = {k: v for k, v in zip(clocks, hz) if v}
        return result


    def board(self):
        root = self.nodes[""]
        model = single(root.strings("model"), "model")
        mtp = self.src["0-canoe-mtp-overlay.dtso"]
        variants = {k: v for k, v in self.src.items() if k.startswith("0-iceland-")}
        check(len(variants) == 4 and all('#include "../qcom/canoe-mtp-overlay.dtso"' in v
              for v in variants.values()) and '#include "canoe-mtp.dtsi"' in mtp,
              "common MTP include")
        match = single([k for k, v in variants.items() if prop(block(v, "/"), "model") == '"' + model + '"'],
                       "Iceland model")
        mtp = block(mtp, "/")
        names(root, mtp, "compatible")
        self.numbers(root, mtp, "qcom,board-id")
        saved = root.cells("qcom,msm-id")
        public = [self.value(x) for x in tokens(prop(mtp, "qcom,msm-id"))]
        def pairs(cells):
            ids = set(zip(cells[::2], cells[1::2]))
            check(len(cells) == 2 * len(ids), "MSM ID pairs")
            return ids
        check(pairs(saved) < pairs(public) and "oplus,project-id" not in root.properties,
              "reassess board provenance")
        return dict(model_match=match, common_mtp_variants=len(variants), project_id_proven=False,
                    captured_msm_pairs=len(pairs(saved)), source_msm_pairs=len(pairs(public)),
                    captured_strict_subset=True, exact_overlay_revision_proven=False)

    def topology(self):
        host = self.get("ufshc_mem")
        phy = self.get("ufsphy_mem")
        check(self.nodes["/aliases"].strings("ufshc1") == [path(host)], "embedded host alias")
        h, p = self.device("ufshc_mem"), self.device("ufsphy_mem")
        base, add = block(self.base, "ufshc_mem"), block(self.overlay, "&ufshc_mem")
        check(names(host, base, "phy-names") == ["ufsphy"] and
              self.links(host, base, "phys", "phy") == ["ufsphy_mem"] and
              p["reset"] == "ufshc_mem 0", "host and PHY coupling")
        names(host, add, "reset-names")
        pin = single(self.links(host, add, "reset-gpios", "gpio"), "device reset")
        self.numbers(phy, block(self.overlay, "&ufsphy_mem"), "vdda-phy-min-microvolt")
        rails = [entry["provider"] for dev in (h, p) for entry in dev["supplies"].values()]
        check(len(rails) == 9 and len(set(rails)) == 8 and rails.count("L4D") == 2, "rail alias")
        routes = self.links(host, base, "interconnects", "interconnect")
        paths = names(host, base, "interconnect-names")
        check(len(routes) == 4 and paths == ["ufs-ddr", "cpu-ufs"], "interconnect paths")
        noc = dict(zip(paths, (routes[:2], routes[2:])))
        gic = self.get("intc")
        check(host.parent.cells("interrupt-parent") == [gic.scalar("phandle")] and
              "interrupt-parent" not in host.properties and gic.scalar("#interrupt-cells") == 3,
              "inherited IRQ domain")
        irq = self.numbers(host, base, "interrupts")
        msi = self.links(host, base, "msi-parent", "msi")
        its = self.get("gic_its")
        check(its.parent is gic and its.properties.get("msi-controller") == b"", "GIC ITS")
        dependency = self.links(host, base, "depends-on-supply")
        iommu = self.links(host, base, "iommus", "iommu")
        check(dependency == ["apps_smmu"] and len(iommu) == 1 and
              iommu[0].split()[0] == dependency[0], "SMMU probe order")
        smmu = self.get("apps_smmu")
        handoff = self.numbers(smmu, block(self.smmu, "apps_smmu"), "qcom,handoff-smrs")
        mode = single(names(host, base, "qcom,iommu-dma"), "DMA mode")
        self.numbers(host, base, "qcom,iommu-msi-size")
        region = single(self.links(host, base, "memory-region"), "DMA region")
        reserve = self.get(region).cells("iommu-addresses")
        dt_reserve = tokens(prop(block(self.base, region), "iommu-addresses"))
        check(dt_reserve[0] == "&ufshc_mem" and reserve == [host.scalar("phandle"), 0, 0, 0, 4096]
              and reserve[1:] == [self.value(x) for x in dt_reserve[1:]]
              and host.properties.get("dma-coherent") == b"", "DMA reservation")
        return dict(board=self.board(), host=h, phy=p, regulator_count=len(set(rails)), reset_gpio=pin,
                    nonzero_opp_hz=self.opp(host, base, h["clocks"]), interconnects=noc,
                    irq=dict(gic_interrupts=irq, msi=msi),
                    dma=dict(probe_dependency=dependency, iommus=iommu, mode=mode,
                             handoff_smrs_property=handoff, low_iova_reserved_bytes=reserve[-1],
                             identity_translation_proven=False))


def driver_evidence(src, report):
    """Test named consumers in reviewed source. These are static references only."""
    result = {}
    def markers(name, anchors):
        data = src[name]
        lines = {}
        for role, anchor in anchors.items():
            check(anchor in data, name + " " + role)
            lines[role] = data.count("\n", 0, data.index(anchor)) + 1
        result[name] = lines
        return lines

    common = dict(match='.compatible = "qcom,ufshc"', reset_provider="devm_reset_controller_register(",
                  phy='devm_phy_get(dev, "ufsphy")', host_reset='devm_reset_control_get_optional(',
                  gpio='devm_gpiod_get_optional(dev, "reset"', ddr='devm_of_icc_get(dev, "ufs-ddr")',
                  cpu='devm_of_icc_get(dev, "cpu-ufs")', suspend="static int ufs_qcom_suspend(",
                  resume="static int ufs_qcom_resume(")
    for name in ("1-ufs-qcom.c", "3-ufs-qcom.c"):
        lines = markers(name, common)
        check(lines["reset_provider"] < lines["phy"], name + " provider order")
        for lane in (k for k in report["host"]["clocks"] if k.endswith("_sync_clk")):
            check('"' + lane + '"' in src[name], name + " lane clock")
        for operation, action in (("suspend", "disable"), ("resume", "enable")):
            body = src[name].split(common[operation], 1)[1].split("\n}", 1)[0]
            check("ufs_qcom_" + action + "_lane_clks(" in body, name + " lane PM")
    markers("1-rpmh-regulator.c", dict(active="set & RPMH_REGULATOR_SET_ACTIVE",
                                        sleep="set & RPMH_REGULATOR_SET_SLEEP"))
    markers("1-phy-qcom-ufs.c", dict(reset="devm_reset_control_get_exclusive_by_index(",
                                     **{k: 'ufs_qcom_phy_clk_get(phy_common->dev, "' + k + '"'
                                        for k in report["phy"]["clocks"]}))
    markers("1-phy-qcom-ufs-qmp-v4-canoe.c", dict(phy_match=report["phy"]["compatible"][0]))
    markers("3-ufshcd-pltfrm.c", dict(opp="devm_pm_opp_of_add_table(",
                                       voltage='ufshcd_populate_vreg(dev, "vccq"'))
    markers("3-ufs-common.yaml", dict(opp="operating-points-v2: [ clocks, clock-names ]"))
    markers("3-qcom,ufs-common.yaml", dict(phy="const: ufsphy", reset="const: rst",
                                           iommu="  iommus:", ddr="const: ufs-ddr", cpu="const: cpu-ufs"))
    schema = src["3-qcom,sm8650-ufshc.yaml"]
    specific = re.findall(r"- const: (\w+)", schema.split("  clock-names:\n", 1)[1].split("  qcom,ice:", 1)[0])
    check(specific == [k for k in report["host"]["clocks"] if k != "core_clk_ice"]
          and report["host"]["compatible"] == ["qcom,ufshc"] and
          "qcom,ufshc" not in schema.split("\nproperties:", 1)[0], "specific binding mismatch")
    return dict(line_numbers=result, sm8650_schema_selects_captured_host=False,
                host_clock_extra_vs_sm8650_schema="core_clk_ice")


def xnu_evidence():
    def pair(relative, digest):
        a, b = [pinned(WS / "upstream-references" / folder / relative, digest)
                for folder in ("iceland", "canoe-kernel/board/opd2511")]
        check(a == b, "reference pair drift")
        return a.decode()
    patch = pair("patches/xnu-12377/iceland-board-ufs-pac.patch",
                 "328c0f60218e9ad375d1f3f9d6d80943ecd955ef8e14058975aa24841115ee80")
    storage = pair("package/IcelandSourceStorage.cpp",
                   "c7ea14daef0266c53075281ec8fce534f1364449ce529938a930f92e7507b374")
    window = pair("package/IcelandUfs.cpp",
                  "268e1f03b9b323c9485825c1e66117e4fffcad33b6d9a6c22517d25ca97f2b74")
    check("Legacy Doorbell (MCQ=0), SMMU untouched" in patch and
          "Attempt single wake recovery if link entered hibern8" in patch and
          "bool NativeUfs::start(IOService *provider)" in storage and
          "class IcelandUfsWindow : public IOBlockStorageDevice" in window, "reference assumptions")
    hooks = ["setPowerState", "registerPowerDriver", "PMinit", "IOMapper",
             "IODMACommand", "IOInterruptEventSource"]
    check(all(hook not in patch + storage + window for hook in hooks), "reassess XNU coverage")
    return dict(host_mode_comment="legacy doorbell", read_retry_comment="single Hibern8 recovery",
                block_frontend="IcelandUfsWindow", verified_on_opd2511=False,
                tokens_absent_in_three_files=hooks)


def audit(folder=CACHE, fdt=TREE):
    src, root = material(folder, fdt)
    report = Graph(src, root).topology()
    return dict(status="OFFLINE_TOPOLOGY_VERIFIED", storage_ready=False, device_access=False,
                probe_authorized=False, fdt_sha256=TREE_SHA, manifest_sha256=LOCK_SHA,
                source_count=len(src), topology=report, linux=driver_evidence(src, report),
                xnu_reference=xnu_evidence(),
                unverified=["post-EBS power and reset ownership", "PHY and link state",
                            "clock and bandwidth votes", "suspend and resume",
                            "DMA ownership and translations", "interrupt delivery"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, default=CACHE)
    parser.add_argument("--fdt", type=Path, default=TREE)
    args = parser.parse_args()
    print(json.dumps(audit(args.sources, args.fdt), indent=2, sort_keys=True))
