"""Independent archived Android observations. Never infer a live display clock or input ABI."""
import re

from .snapshot import ROOT, need, sealed, single

REF = ROOT.parent / "upstream-references"
LOGS = {
    "drm-dsi-modes": "4acaad192207921db7fd4b755c256cd8fa28032de7b39303b633b3fcfde67631",
    "dsi-clocks": "9a0fe9adaeba2e2b22ee8d02bd1916f105fbc7a9e8be3803b938b0d791928870",
    "touch-binding": "a8c0dd010da9a01a85bc4bd59e4e1b6c4c97ecbf3e6880ecafe4010318aa856d",
    "touch-proc": "c7bb9a190331aef887f09763747734572abef6cfa33f73394f0eb85eb1cd7a00",
}
BACKLIGHT = "0b2f94b9c6a500c8b4b94582ae00826c516ab441230119e6c76a510efe273745"


def records():
    folder = REF / "canoe-uefi/evidence/panel"
    files = {name: sealed(folder / f"2026-12-15-{name}.txt", digest).decode().splitlines()
             for name, digest in LOGS.items()}
    for tree in ("iceland", "canoe-kernel/board/opd2511"):
        files["backlight"] = sealed(REF / tree / "package/power/IcelandBacklight.cpp", BACKLIGHT).decode()
    return files


def descriptor(raw, timings):
    # EDID detailed timing descriptor, 18 bytes. Pulses and offsets use split bitfields.
    clock = 10000 * int.from_bytes(raw[:2], "little")
    width, height = raw[2] + ((raw[4] >> 4) << 8), raw[5] + ((raw[7] >> 4) << 8)
    hb, vb = raw[3] + ((raw[4] & 15) << 8), raw[6] + ((raw[7] & 15) << 8)
    hp, hf = raw[9] + ((raw[11] >> 4 & 3) << 8), raw[8] + ((raw[11] >> 6) << 8)
    vp, vf = (raw[10] & 15) + ((raw[11] & 3) << 4), (raw[10] >> 4) + ((raw[11] >> 2 & 3) << 4)
    need(clock and not raw[17] & 0x80 and (width, height) == (timings["width"], timings["height"]),
         "invalid EDID timing")
    matched = single((m for m in timings["modes"] if
                      [hp, hb-hp-hf, hf] == [2*n for n in m["h_per_link"]] and
                      [vp, vb-vp-vf, vf] == m["v"]), "EDID geometry or porch mismatch")
    total = (width + hb) * (height + vb)
    need(matched["total"] == [width + hb, height + vb], "EDID totals")
    return dict(geometric_match_hz=matched["hz"], clock_hz=clock,
                implied_millihz=(1000*clock + total//2)//total,
                clock_matches_nominal=clock == matched["nominal_pixels_s"])


def display(lines, timings):
    modes = [tuple(map(int, m.groups())) for line in lines
             if (m := re.fullmatch(r"(\d+)x(\d+)x(\d+)vid", line))]
    need(sorted(modes) == sorted((timings["width"], timings["height"], m["hz"]) for m in timings["modes"]),
         "DRM mode list")
    need(lines[12:17] == ["connected", "--", "enabled", "--", "Off"], "archived DPMS observation")
    edid = bytes.fromhex(" ".join(s for s in lines if re.fullmatch(r" +(?:[\da-f]{2} ){15}[\da-f]{2}", s)))
    need(len(edid) == 128 and edid[:8] == bytes.fromhex("00 ff ff ff ff ff ff 00") and
         edid[126] == 0 and sum(edid) % 256 == 0 and edid[113:126] == b"XN251 p d dsc",
         "EDID block integrity")
    entries = [descriptor(edid[i:i+18], timings) for i in (54, 72, 90)]
    need([d["geometric_match_hz"] for d in entries] == [120, 144, 90], "EDID geometry order")
    return dict(listed_hz=[hz for _,_,hz in modes], dpms="Off", edid_cm=list(edid[21:23]),
                detailed_timings=entries, use_edid_for_refresh=False)


def clocks(lines, timings):
    rates = {}
    for line in lines:
        tok = line.split()
        if tok and re.fullmatch(r"dsi[01]_phy_pll_out_(?:dsi|byte)clk", tok[0]):
            need(tok[1:4] == ["0"]*3 and tok[0] not in rates, "unexpected clock vote")
            rates[tok[0]] = int(tok[4])
    need(len(rates) == 4, "incomplete clock list")
    d0 = rates["dsi0_phy_pll_out_byteclk"]
    need(4*d0 == 3*rates["dsi0_phy_pll_out_dsiclk"], "DSI0 clock ratio")
    return dict(rates_hz=rates, enable_counts_zero=True, active_link_verified=False,
                panel_property_minus_eight_times_dsi0_byteclk=timings["clockrate_property"] - 8*d0)


def inputs(lines, axes, touch):
    expected = f'/{touch["qup_base"][2:]}.qcom,qupv3_4_geni_se/{touch["spi_base"][2:]}.spi/'
    need(expected in lines[4] and lines[4].endswith("/spi19/spi19.0") and
         lines[5].endswith("/drivers/" + touch["compatible"]) and lines[6] == "spi:nf_nt36536",
         "Android touch binding")
    for name, key, trigger, device in [("GICv3", "spi_intid", "Level", "spi_geni"),
                                       ("msmgpio", "irq_gpio", "Edge", "touch-00")]:
        need(any(s.split()[-4:] == [name, str(touch[key]), trigger, device] for s in lines),
             "Android interrupt binding")
    groups = []
    for line in axes:
        if line.strip() == "Raw Touch Axes:":
            groups.append({})
        elif groups and (m := re.match(r"^ +(\w+): min=(-?\d+), max=(-?\d+),", line)):
            groups[-1][m[1]] = [int(m[2]), int(m[3])]
    xy = {a: [0, extent-1] for a, extent in zip("XY", touch["raw"])}
    finger = xy | {"TouchMajor": [0, 255]}
    pen = xy | {"Pressure": [0, touch["pen_max_pressure"]-1], "Distance": [0, 1],
                "TiltX": [-touch["pen_max_tilt"][0], touch["pen_max_tilt"][0]]}
    need(groups == [finger, pen]*2 and sum(s.strip()=="Pressure: unknown range" for s in axes) == 2,
         "Android input ranges")
    return dict(finger=finger, pen=pen, finger_pressure_range=None, pen_tilt_y_observed=False,
                input_orientation_verified=False)


def backlight(code, panel):
    values = {k: int(v, 0) for k,v in re.findall(r"constexpr uint(?:8|32)_t\s+(\w+)\s*=\s*(\w+)u;", code)}
    pads = [[int(x), int(y)] for x,y in re.findall(r'"(?:master|slave)\(i2c\d+\)",\s+(\d+)u,\s+(\d+)u', code)]
    need(values["kKtzAddr"] == int(panel["address"], 16) and pads == panel["i2c_pads"],
         "KTZ8869 pad pairing")
    return dict(upstream_default=values["kDefaultLevel"], upstream_manual_ceiling=values["kMaxLevel"],
                default_matches=values["kDefaultLevel"] == panel["levels"][1], brightness_curve_verified=False)


def corroborate(record, files):
    return dict(display=display(files["drm-dsi-modes"], record["timings"]),
                clocks=clocks(files["dsi-clocks"], record["timings"]),
                inputs=inputs(files["touch-binding"], files["touch-proc"], record["touch"]),
                backlight=backlight(files["backlight"], record["power"]))
