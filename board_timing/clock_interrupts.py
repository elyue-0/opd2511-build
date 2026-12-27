"""Resolve archived device interrupt specifiers using the owning controller's width."""
import re
from struct import pack

from board_timing.check import need, one
from board_timing.rpmh import TOUCH, symbol, u


def specifiers(g, n, controller):
    parent = symbol(g, controller)
    cursor = n
    while "interrupt-parent" not in cursor.properties:
        cursor = cursor.parent
        need(cursor is not None, "missing interrupt parent")
    need("interrupts-extended" not in n.properties and cursor.scalar("interrupt-parent") == parent.scalar("phandle")
         and parent.properties.get("interrupt-controller") == b"" and "interrupt-map" not in parent.properties,
         "wrong interrupt domain")
    width = parent.scalar("#interrupt-cells")
    cells = n.cells("interrupts")
    need(width and cells and len(cells) % width == 0, "invalid interrupt specifier width")
    return [cells[i:i+width] for i in range(0, len(cells), width)]


def route(g, files, modules):
    gic = symbol(g, "intc")
    need(gic.strings("compatible") == ["arm,gic-v3"] and gic.scalar("#interrupt-cells") == 3, "GICv3")
    # Cross-check the AP side of each SPI against its specific consumer.
    direct = {}
    for label, expected in (("ufshc_mem", 265), ("mdss_mdp", 83), ("qupv3_se19_spi", 856), ("tlmm", 208)):
        n = symbol(g, label)
        packet = one(specifiers(g, n, "intc"), "GIC SPI")
        if label != "mdss_mdp":
            src = files["canoe-qupv3.dtsi"] if label == "qupv3_se19_spi" else g.base
            g.numbers(n, u.block(src, label), "interrupts")
        need(packet == [g.value("GIC_SPI"), expected, g.value("IRQ_TYPE_LEVEL_HIGH")], "unexpected IRQ "+label)
        direct[label] = dict(spi=packet[1], intid=packet[1]+32)
    mdp = symbol(g, "mdss_mdp")
    domain = files["sde_core_irq.c"]
    need(mdp.scalar("#interrupt-cells") == 1 and mdp.strings("compatible") == ["qcom,sde-kms"] and
         ".xlate = irq_domain_xlate_onecell" in domain and
         "irq_domain_add_linear(dev->of_node, 32," in domain, "MDP interrupt width")
    index = one(re.findall(r"platform_get_irq\(dsi_ctrl->pdev,\s*(\d+)\)", files["dsi_ctrl.c"]), "DSI IRQ")
    need(index == "0", "DSI request index")
    children = {}
    for i in (0, 1):
        name = f"mdss_dsi{i}"
        ctrl = symbol(g, name)
        need(ctrl.strings("compatible") == ["qcom,dsi-ctrl-hw-v2.10"], "DSI controller")
        parts = specifiers(g, ctrl, "mdss_mdp")
        need(parts == [[4+i], [0]], "DSI local specifiers")
        children[name] = parts
    touch = symbol(g, TOUCH)
    tlmm, pdc = symbol(g, "tlmm"), symbol(g, "pdc")
    need(tlmm.scalar("wakeup-parent") == pdc.scalar("phandle") and
         pdc.scalar("interrupt-parent") == gic.scalar("phandle") and pdc.scalar("#interrupt-cells") == 2
         and pdc.properties.get("interrupt-controller") == b"" and pdc.strings("compatible") ==
         ["qcom,canoe-pdc", "qcom,pdc"], "PDC IRQ parent")
    pin, flags = one(specifiers(g, touch, "tlmm"), "touch IRQ")
    need([pin, flags] == [158, 0x2002] and touch.cells("irq-gpio") == [tlmm.scalar("phandle"), pin, flags]
         and pin not in tlmm.cells("qcom,gpios-reserved"), "touch GPIO")
    data = one(re.findall(r"(?s)canoe_pdc_map\[\]\s*=\s*\{(.*?)\n\};", files["pinctrl-canoe.c"]), "PDC map")
    pairs = [(int(a), int(b)) for a, b in re.findall(r"\{\s*(\d+),\s*(\d+)\s*\}", data)]
    need(modules["pinctrl-canoe"].value("canoe_pdc_map") == b"".join(pack("<II", *p) for p in pairs),
         "compiled wake map")
    wake = one((b for a, b in pairs if a == pin), "GPIO to PDC route")
    request = files["pinctrl-msm.c"]
    irq = files["qcom-pdc.c"]
    need("[158] = PINGROUP(158," in files["pinctrl-canoe.c"] and
         ".wakeirq_map = canoe_pdc_map," in files["pinctrl-canoe.c"] and
         "skip = irq_domain_qcom_handle_wakeup(chip->irq.parent_domain);" in request and
         "*parent = map->wakeirq;" in request and
         "if (intr_cfg & BIT(g->intr_wakeup_present_bit))" in request and
         "d->flags & IRQ_DOMAIN_FLAG_QCOM_PDC_WAKEUP" in files["irq.h"] and
         "IRQ_DOMAIN_FLAG_QCOM_PDC_WAKEUP," in irq and
         "((r)->parent_base + (p) - (r)->pin_base)" in irq and
         "parent_fwspec.param[1]    = pin_to_hwirq(region, hwirq);" in irq, "PDC wake policy")
    ranges = g.numbers(pdc, u.block(g.base, "pdc"), "qcom,pdc-ranges")
    rows = list(zip(ranges[::3], ranges[1::3], ranges[2::3], strict=True))
    base, start, size = one((r for r in rows if r[0] <= wake < r[0]+r[2]), "PDC pin range")
    spi = start+wake-base
    need(wake == 104 and spi == 615, "touch wake SPI")
    requested = {name: parts[int(index)][0] for name, parts in children.items()}
    return dict(gic=direct, mdp_children=children, requested_mdp_local=requested,
                gpio=pin, raw_flags=hex(flags), wake_map_rows=len(pairs),
                pdc_pin=wake, pdc_range=[base, start, size], pdc_spi=spi, pdc_intid=spi+32,
                mapped_gpio_policy="PDC parent handles direct line if the hierarchy is established",
                hardware_wake_present=None, active_touch_route=None, observed_irqs=None)
