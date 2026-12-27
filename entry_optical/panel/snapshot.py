"""Read-only reconstruction of OPD2511's archived display and input topology.

Only named observations leave this module. Never serialize a whole FDT node,
/chosen tokens, a user path, firmware contents or the complete boot record.
"""
import json
from pathlib import Path
import sys

from board_entry_memory.check import ARCHIVE, sealed
from offline.boot_contract.upstream import ROOT, UNIXNU
from physical.check import B8, need, read

DT_SHA = "6d6195797fc85a463d114fab52895a38cb7d19341340b654b5bdb767edf4e8d4"
GOP_SHA = "63b1804f334583adb98d29211577dc044ee513b8b1fd18e49cc3c4308921030d"
PANEL = "qcom,mdss_dsi_panel_XN251_P_D_A0024_vid"
TOUCH = "novatek,nf_nt36536"
DSI = "qcom,mdss-dsi-"
DSC = "qcom,mdss-dsc-"
PORCH = {"pw": "pulse-width", "bp": "back-porch", "fp": "front-porch"}


def load():
    """Use the project's pinned UniXNU parser without requiring a kernel build."""
    scripts = UNIXNU / "scripts"
    for name, digest in json.loads((ROOT / "board/sources.json").read_bytes())["unixnu"].items():
        sealed(scripts / "unixnu" / name, digest)
    sys.path.insert(0, str(scripts))
    try:
        from unixnu import devicetree as dt
    finally:
        sys.path.pop(0)
    need(Path(dt.__file__).resolve() == scripts / "unixnu/devicetree.py", "wrong FDT parser")
    root = dt.read_fdt(sealed(ARCHIVE / "live-opd2511-20261225.dtb", DT_SHA))
    return Board(dt, root), read(B8 / "bootenv.json", GOP_SHA)["gop"]


def single(items, description):
    items = list(items)
    need(len(items) == 1, description)
    return items[0]


def child(parent, name):
    return single((n for n in parent.children if n.name == name and n.enabled()), "missing or ambiguous " + name)


def flag(node, name):
    need(node.properties.get(name) == b"", "missing or malformed flag " + name)


class Board:
    def __init__(self, dt, root):
        self.dt = dt
        self.root = root
        self.soc = child(root, "soc")
        self.refs = {}
        for n in root.walk():
            if "phandle" in n.properties:
                i = n.scalar("phandle")
                need(0 < i < 0xffffffff and i not in self.refs, "invalid phandle")
                self.refs[i] = n

    def resolve(self, idx, compatible=None):
        n = self.refs.get(idx)
        need(n is not None and n.enabled(), "unresolved or disabled phandle")
        need(not compatible or compatible in n.strings("compatible"), "incompatible phandle")
        return n

    def reg(self, node, key=None):
        regs = self.dt.registers(node)
        if key:
            names = node.strings("reg-names")
            need(len(names) == len(regs) and names.count(key) == 1, "reg-names " + key)
            base, size = regs[names.index(key)]
        else:
            base, size = single(regs, "single register interval")
        addr = self.dt.physical(node.parent, base, size)
        need(0 < size and 0 <= addr < addr + size <= (1 << 64), "invalid physical interval")
        return addr, size

    def spi_intid(self, node):
        parent = node
        while parent is not None and "interrupt-parent" not in parent.properties:
            parent = parent.parent
        need(parent is not None, "interrupt-parent")
        gic = self.resolve(parent.scalar("interrupt-parent"), "arm,gic-v3")
        flag(gic, "interrupt-controller")
        cells = node.cells("interrupts")
        need("interrupts-extended" not in node.properties and
             len(cells) == gic.scalar("#interrupt-cells") == 3 and
             cells[0] == 0 and cells[2] == 4 and cells[1] < 988, "GIC SPI encoding")
        return cells[1] + 32

    def selection(self):
        tokens = single(child(self.root, "chosen").strings("bootargs"), "chosen arguments").split()

        def selector(name):
            fields = single((s.partition("=")[2] for s in tokens if s.startswith(name + "=")),
                            "missing or ambiguous " + name).split(":")
            return fields[:2]  # discard any serial and remaining boot metadata immediately

        need(selector("msm_drm.dsi_display0") == [PANEL, "PanelID-0x00AC8000"] and
             selector("oplus_bsp_tp_custom.dsi_display0") == [PANEL.split(",")[1], TOUCH] and
             selector("touch_panel0") == ["0", TOUCH], "display and touch selection disagree")
        primary = child(self.soc, "qcom,dsi-display-primary")
        need(primary.strings("compatible") == ["qcom,dsi-display"] and
             all(not n.enabled() for n in self.soc.children if n.name == "qcom,dsi-display-primary0"),
             "primary display selection")
        mdp = self.resolve(primary.scalar("qcom,mdp"), "qcom,sde-kms")
        selected = child(mdp, PANEL)
        default = self.resolve(primary.scalar("qcom,dsi-default-panel"))
        need(default.parent is mdp and default.name == "qcom,mdss_dsi_vtdr6130_fhd_plus_vid",
             "unexpected fallback panel")
        return primary, mdp, selected, default.name

    def links(self, primary, mdp, panel):
        base, size = self.reg(mdp, "mdp_phys")
        need(mdp.strings("qcom,sde-dsc-hw-rev") == ["dsc_1_2"], "DPU DSC revision")
        kinds, offsets = mdp.strings("qcom,sde-intf-type"), mdp.cells("qcom,sde-intf-off")
        need(kinds == ["dp", "dsi", "dsi", "dp"] and len(offsets) == len(kinds), "DSI interfaces")
        links = []
        ctrls = primary.cells("qcom,dsi-ctrl")
        phys = primary.cells("qcom,dsi-phy")
        need(len(set(ctrls + phys)) == 4 and len(ctrls) == len(phys) == 2 and
             panel.cells("qcom,dsi-ctrl-num") == panel.cells("qcom,dsi-phy-num") == [0, 1],
             "dual DSI indices")
        for i, (ctrl_id, phy_id) in enumerate(zip(ctrls, phys)):
            ctrl = self.resolve(ctrl_id, "qcom,dsi-ctrl-hw-v2.10")
            phy = self.resolve(phy_id, "qcom,dsi-phy-v7.2")
            addr, length = self.reg(ctrl, "mdp_intf_base")
            need(self.resolve(ctrl.scalar("interrupt-parent")) is mdp and
                 addr == base + offsets[i + 1] and addr + length <= base + size,
                 "DSI route to MDP")
            ctrl_base, ctrl_size = self.reg(ctrl, "dsi_ctrl")
            phy_base, phy_size = self.reg(phy, "dsi_phy")
            need(ctrl_base + ctrl_size == phy_base and phy_size == 0xa00, "DSI PHY pairing")
            links.append(dict(ctrl_base=hex(ctrl_base), phy_base=hex(phy_base), intf_offset=hex(addr - base)))
        vig = [hex(off) for kind, off in zip(mdp.strings("qcom,sde-sspp-type"),
                                             mdp.cells("qcom,sde-sspp-off"), strict=True) if kind == "vig"]
        need(len(vig) == 4 and len(set(vig)) == 4, "VIG inventory")
        context = child(self.soc, "qcom,smmu_sde_unsec_cb")
        iommu_id, sid, mask = context.cells("iommus")
        smmu = self.resolve(iommu_id, "qcom,qsmmu-v500")
        need(context.strings("compatible") == ["qcom,smmu_sde_unsec"] and
             smmu.scalar("#iommu-cells") == 2 and smmu.cells("qcom,handoff-smrs") == [sid, mask],
             "SDE handoff stream and mask")
        smmu_base, _ = self.reg(smmu)
        return dict(base=hex(base), size=hex(size), intid=self.spi_intid(mdp), links=links,
                    vig_offsets=vig, smmu_base=hex(smmu_base), sid=hex(sid), mask=hex(mask),
                    context_bank_verified=False, stream_translation_verified=False)

    def plane(self, gop, width, height):
        region = child(child(self.root, "reserved-memory"), "splash_region")
        start, length = self.reg(region)
        stride = 4 * gop["pixels_per_scanline"]
        base, size = int(gop["framebuffer_base"], 16), gop["framebuffer_size"]
        need(gop["schema"] == "OPDG1" and gop["status"] == "HOLD" and
             gop["framebuffer_access_authorized"] is False and
             (width, height) == (gop["width"], gop["height"]) == (3392, 2400) and
             stride == 4 * width and size == stride * height and start == base and size <= length and
             gop["pixel_format"] == 1 and [int(x, 16) for x in gop["pixel_masks"]] ==
             [0xff0000, 0xff00, 0xff, 0], "GOP and splash extent")
        x, y = (width - 96) // 2, (height - 96) // 2
        first = base + y * stride + x * 4
        end = first + 95 * stride + 96 * 4
        need(base <= first < end <= base + size, "tile extent")
        return dict(gop_status=gop["status"], gop_reason=gop["reason"], format="BGRX8", stride=stride,
                    base=hex(base), end_exclusive=hex(base + size), splash_end_exclusive=hex(start + length),
                    tile_xy=[x, y], tile_first_byte=hex(first), tile_last_pixel=hex(end - 4),
                    tile_rows=96, tile_bytes_per_row=384, scanout_verified=False)

    def pin(self, handle, tlmm, gpio, function, drive, is_input=False):
        ref = self.resolve(handle)
        mux, cfg = child(ref, "mux"), child(ref, "config")
        need(ref.parent.parent is tlmm and mux.strings("pins") == cfg.strings("pins") == [f"gpio{gpio}"] and
             mux.strings("function") == [function] and cfg.scalar("drive-strength") == drive,
             "pinctrl selection")
        if is_input:
            flag(cfg, "input-enable")
        return cfg

    def touch(self, width, height):
        qup = child(self.soc, "qcom,qupv3_4_geni_se@1ac0000")
        spi = child(qup, "spi@1a80000")
        chip = single((n for n in spi.children if n.enabled()), "SPI target")
        need(qup.strings("compatible") == ["qcom,geni-se-qup"] and
             spi.strings("compatible") == ["qcom,spi-geni"] and chip.strings("compatible") == [TOUCH] and
             chip.cells("reg") == [0] and chip.scalar("spi-max-frequency") <= spi.scalar("spi-max-frequency"),
             "touch controller binding")
        for prop in ("noflash_support", "lcd_trigger_load_tp_fw_support", "pen_support"):
            flag(chip, prop)
        gpio_id = chip.scalar("interrupt-parent")
        tlmm = self.resolve(gpio_id, "qcom,canoe-tlmm")
        flag(tlmm, "gpio-controller")
        flag(tlmm, "interrupt-controller")
        need(tlmm.scalar("#gpio-cells") == tlmm.scalar("#interrupt-cells") == 2 and
             chip.cells("irq-gpio") == [gpio_id, *chip.cells("interrupts")] == [gpio_id, 158, 0x2002] and
             chip.cells("cs-gpio") == [gpio_id, 51, 0], "touch IRQ and CS")
        need(spi.strings("pinctrl-names")[:1] == chip.strings("pinctrl-names")[:1] == ["default"],
             "default pinctrl index")
        for gpio, handle in zip((49, 48, 50, 51), spi.cells("pinctrl-0"), strict=True):
            self.pin(handle, tlmm, gpio, "qup4_se0_l" + str(gpio - 48), 6)
        self.pin(chip.scalar("pinctrl-0"), tlmm, 158, "gpio", 8, True)
        raw = chip.cells("touchpanel,panel-coords")
        logical = chip.cells("touchpanel,display-coords")
        need(logical == [height, width] and raw == chip.cells("touchpanel,pen-panel-coords") ==
             [10 * height, 10 * width] and chip.scalar("touchpanel,max-num-support") == 10,
             "touch and GOP geometry")
        base, size = self.reg(spi, "se_phys")
        return gpio_id, dict(compatible=TOUCH, qup_base=hex(self.reg(qup)[0]), spi_base=hex(base),
                             spi_size=hex(size), spi_intid=self.spi_intid(spi),
                             spi_limit=chip.scalar("spi-max-frequency"), spi_gpios=[48, 49, 50, 51],
                             irq_gpio=158, irq_flags=hex(0x2002), irq_drive_strength=8, contacts=10,
                             raw=raw, display=logical, pen_max_pressure=chip.scalar("touchpanel,pen-max-pressure"),
                             pen_max_tilt=chip.cells("touchpanel,pen-max-tilt"), mount=None,
                             noflash=True, lcd_triggered_fw_load=True, firmware_verified=False)

    def power(self, panel, gpio_id):
        supply = self.resolve(panel.scalar("qcom,panel-supply-entries"))
        vddio = child(supply, "qcom,panel-supply-entry@0")
        need(vddio.strings("qcom,supply-name") == ["vddio"] and
             vddio.scalar("qcom,supply-min-voltage") == vddio.scalar("qcom,supply-max-voltage") == 1900000,
             "panel supply")
        gpios = {"platform-reset-gpio": 171, "error-flag-gpio": 86, "error-flag-gpio-slave": 87}
        for k, gpio in gpios.items():
            need(panel.cells("qcom," + k) == [gpio_id, gpio, 0], "panel GPIO")
        for key in ("qcom,esd-check-enabled", "oplus,bl-use-ktz8869-ic-ctrl", DSI + "bl-inverted-dbv"):
            flag(panel, key)
        need(panel.strings(DSI + "panel-status-check-mode") == ["error_flag"] and
             panel.strings(DSI + "bl-pmic-control-type") == ["bl_ctrl_external"] and
             panel.strings("qcom,bl-update-flag") == ["delay_until_first_frame"], "backlight dependency")
        buses, pads = [], []
        # Preserve the vendor's 'salve' spelling when matching the second device.
        for role in ("master", "salve"):
            chip = single((n for n in self.soc.walk() if n.enabled() and n.name == "ktz8869@11" and
                           n.strings("compatible") == ["ktz8869-i2c-" + role]), "backlight topology")
            need(chip.cells("reg") == [0x11] and chip.parent.strings("compatible") == ["qcom,i2c-geni"],
                 "KTZ8869 bus")
            port = len(buses) + 1
            pins = [8, 9] if port == 1 else [12, 13]
            need(chip.parent.strings("pinctrl-names")[:1] == ["default"], "backlight pins")
            handles = chip.parent.cells("pinctrl-0")
            need(len(handles) == 2, "I2C pins")
            for index, handle in enumerate(handles):
                cfg = self.pin(handle, self.resolve(gpio_id), pins[index], f"qup3_se{port}_l{index}", 2)
                flag(cfg, "bias-pull-up")
            pads.append(pins)
            buses.append(hex(self.reg(chip.parent)[0]))
        need(len(set(buses)) == 2, "KTZ8869 bus collision")
        return dict(vddio_uv=1900000, gpios=gpios, backlight="KTZ8869", i2c_bases=buses, i2c_pads=pads,
                    address="0x11",
                    levels=[panel.scalar(DSI + "bl-min-level"), panel.scalar("oplus,dsi-brightness-default-level"),
                            panel.scalar(DSI + "bl-max-level")],
                    inverted_dbv=True, defer_until_first_frame=True, sequence_verified=False)


def timing(panel):
    t = child(child(panel, DSI + "display-timings"), "timing@0")
    for lane in range(4):
        flag(panel, DSI + f"lane-{lane}-state")
    flag(panel, DSI + "pan-enable-dynamic-fps")
    need(panel.strings(DSI + "panel-type") == ["dsi_video_mode"] and
         panel.strings(DSI + "pan-fps-update") == ["dfps_immediate_porch_mode_both_hv_porch"] and
         t.strings("qcom,compression-mode") == ["dsc"] and t.scalar(DSC + "version") == 0x12 and
         t.cells("qcom,display-topology") == [2, 2, 2, 4, 4, 2] and t.scalar("qcom,default-topology-index") == 1,
         "DSI mode and DSC topology")
    half, height = (t.scalar(DSI + "panel-" + axis) for axis in ("width", "height"))
    sw, sh = (t.scalar(DSC + "slice-" + axis) for axis in ("width", "height"))
    need((sw, sh) == (848, 20) and half == sw * t.scalar(DSC + "slice-per-pkt") == 2 * sw and
         height % sh == 0 and t.scalar(DSC + "bit-per-component") == t.scalar(DSC + "bit-per-pixel") == 8 and
         panel.scalar(DSI + "bpp") == 24, "DSC coverage")
    fps = panel.cells("qcom,dsi-supported-dfps-list")
    need(fps == [120, 144, 90, 60, 50, 48, 30] and t.scalar(DSI + "panel-framerate") == fps[0],
         "DFPS index")
    cols = {}
    for a in "hv":
        for code, field in PORCH.items():
            values = panel.cells("qcom,dsi-dfps-" + a + code + "-list")
            need(len(values) == len(fps) and all(0 < n <= 0xffff for n in values) and
                 values[0] == t.scalar(DSI + a + "-" + field), "DFPS column " + a + code)
            cols[a + code] = values
    modes = []
    for i, rate in enumerate(fps):
        h = [cols["h" + k][i] for k in PORCH]
        v = [cols["v" + k][i] for k in PORCH]
        ht, vt = 2 * (half + sum(h)), height + sum(v)
        modes.append(dict(hz=rate, h_per_link=h, v=v, total=[ht, vt], nominal_pixels_s=ht * vt * rate))
    return dict(width=2 * half, height=height, lanes_per_link=4, link_width=half, input_bpp=24,
                dsc=dict(version="1.2", slice_px=[sw, sh], slices_across=2 * half // sw, bpc=8, bpp=8),
                clockrate_property=t.scalar(DSI + "panel-clockrate"), porch_order=list(PORCH.values()),
                modes=modes, active_hz=None)


def describe(board, gop):
    primary, mdp, panel, fallback = board.selection()
    timings = timing(panel)
    size = (timings["width"], timings["height"])
    gpio_id, touch = board.touch(*size)
    return dict(schema="OPD2511_PANEL_1", scope="archived-inputs-only", admission="HOLD",
                sources=dict(dtb=DT_SHA, bootenv=GOP_SHA), panel=panel.name, default_panel=fallback,
                timings=timings, dpu=board.links(primary, mdp, panel), plane=board.plane(gop, *size),
                touch=touch, power=board.power(panel, gpio_id))
