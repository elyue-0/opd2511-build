"""Check OF provider slots in the actual arm64 modules without executing any module."""
from collections import defaultdict
from hashlib import sha256
import re
from struct import iter_unpack, unpack_from

from board_timing import android_power as a
from board_timing.check import need, one

DRIVERS = ("gcc-canoe", "dispcc-canoe", "tcsrcc-canoe", "pinctrl-canoe",
           "qcom-pdc", "spi-msm-geni", "msm_drm")
DSI_NAMES = {f"dsi{i}_phy_pll_out_{name}" for i in (0, 1) for name in ("byteclk", "dsiclk")}


class Objects:
    """Restricted ELF64 reader for the sealed, little-endian ET_REL inputs."""
    def __init__(self, data):
        self.info = a.vendor.modinfo(data)
        self.sha = sha256(data).hexdigest()
        pos, = unpack_from("<Q", data, 40)
        count, = unpack_from("<H", data, 60)
        self.data = data
        self.headers = [unpack_from("<IIQQQQIIQQ", data, pos+64*i) for i in range(count)]
        tab = one((i for i, h in enumerate(self.headers) if h[1] == 2), "ELF symbols")
        need(self.headers[tab][9] == 24, "ELF symbol width")
        strtab = self.section(self.headers[tab][6])
        self.symbols = []
        self.objects = defaultdict(list)
        for off, info, _, section, val, size in iter_unpack("<IBBHQQ", self.section(tab)):
            self.symbols.append((section, val))
            if info & 15 == 1 and section and size:
                name = strtab[off:strtab.index(b"\0", off)].decode()
                self.objects[name].append((section, val, size))
        self.has_dsi_names = all(s.encode()+b"\0" in data for s in DSI_NAMES)

    def section(self, index):
        header = self.headers[index]
        pos, size = header[4:6]
        need(header[1] != 8 and pos+size <= len(self.data), "ELF section range")
        return self.data[pos:pos+size]

    def location(self, name):
        return one(self.objects[name], "module object " + name)

    def value(self, name):
        section, pos, size = self.location(name)
        data = self.section(section)
        need(pos+size <= len(data), "ELF object size")
        return data[pos:pos+size]

    def references(self, name, table):
        """Require a single link to the exact start of the named table."""
        section, pos, length = self.location(name)
        target = self.location(table)[:2]
        links = []
        for i, h in enumerate(self.headers):
            if h[1] != 4 or h[7] != section:
                continue
            for off, info, addend in iter_unpack("<QQq", self.section(i)):
                if pos <= off < pos+length and info & 0xffffffff == 257:
                    group, base = self.symbols[info >> 32]
                    if (group, base+addend) == target:
                        links.append(off)
        one(links, "unlinked table "+table+" for "+name)

    def slots(self, table, declarations, *, exact=False):
        """An ABS64 pointer may point inside an object at its embedded clkr field."""
        section, start, size = self.location(table)
        need(size % 8 == 0 and size//8 == max(declarations)+1 and
             not any(self.value(table)), "clock array size or addend encoding")
        filled = {}
        for i, h in enumerate(self.headers):
            if h[1] != 4 or h[7] != section:
                continue
            need(h[9] == 24, "ELF RELA width")
            for off, info, addend in iter_unpack("<QQq", self.section(i)):
                if not start <= off < start+size:
                    continue
                idx, remainder = divmod(off-start, 8)
                need(not remainder and idx in declarations and idx not in filled and
                     info & 0xffffffff == 257, "unexpected clock relocation")
                target, base = self.symbols[info >> 32]
                name = declarations[idx][1]
                if exact:
                    # Different PLL revisions define identically named local objects.
                    one((p for p in self.objects[name] if p[:2] == (target, base+addend)),
                        "wrong PLL object")
                else:
                    owner, lo, extent = self.location(name)
                    need(target == owner and lo <= base+addend < lo+extent, "wrong clock object")
                filled[idx] = (target, base+addend)
        need(filled.keys() == declarations.keys(), "absent clock relocation")
        if exact:
            return filled
        return dict(slots=size//8, relocated=len(filled), empty=sorted(set(range(size//8))-filled.keys()))


def modules():
    read = a.archive(a.STOCK, a.STOCK_SHA, "images")
    compressed, _ = a.vendor.split_vendor(read("vendor_boot"))
    files = a.vendor.module_files(a.vendor.ramdisk(compressed), ["modules.load"]+[n+".ko" for n in DRIVERS])
    direct = files["modules.load"].decode().splitlines()
    out = {}
    for name in DRIVERS:
        data = files[name+".ko"]
        module = Objects(data)
        need("name="+name.replace("-", "_") in module.info, "module name " + name)
        module.listed = name+".ko" in direct
        out[name] = module
    need(b"qcom,spi-geni\0" in files["spi-msm-geni.ko"], "SPI compatible")
    need(out["msm_drm"].has_dsi_names and out["dispcc-canoe"].has_dsi_names
         and all(len(out["msm_drm"].objects[s]) == 3 for s in DSI_NAMES), "DSI provider names")
    return out


def dsi_table(drm, files):
    """Check the 3nm dispatch and resolve the ten exact object pointers in msm_drm."""
    phy, pll = files["dsi_phy.c"], files["dsi_pll.c"]
    source = files["dsi_pll_3nm.c"]
    need('dsi_pll_init(pdev, &dsi_phy->pll)' in phy and
         re.search(r'"qcom,dsi-phy-v7.2",\s*\.data = &dsi_phy_v7_2,', phy) and
         re.search(r'!strcmp\(label, "dsi_pll_3nm"\)\)\s*pll_res->pll_revision = DSI_PLL_3NM;', pll) and
         re.search(r'case DSI_PLL_3NM:\s*rc = dsi_pll_clock_register_3nm\(', pll), "DSI dispatch")
    for line in ("byteclk_idx = 2 * ndx;", "dsiclk_idx = 2 * ndx + 1;",
                 "of_clk_src_onecell_get, clk_data"):
        need(line in source, "DSI PLL index")
    for slot, key in enumerate(("byteclk", "dsiclk")):
        marker = "&dsi_pllcc_3nm["+key+"_idx]->hw"
        piece = one(re.findall(r"devm_clk_register\(&pdev->dev,\s*"+re.escape(marker)+
                               r"(?s:.*?)clk_data->clks\[(\d+)\] = clk;", source), "PLL registration")
        need(int(piece) == slot, "DSI output slot")
    enum = one(re.findall(r"enum \{\s*(MDSS_[^}]+)\};", files["dsi_pll_3nm.h"]), "PLL output enum")
    ids = [s.strip() for s in enum.split(",") if s.strip()]
    table = one(re.findall(r"(?s)dsi_pllcc_3nm\[\] = \{([^}]+)\};", source), "PLL table")
    entries = re.findall(r"\[(\w+)\] = &(\w+),", table)
    need(len(ids) == len(entries) == 10 and set(ids) == {k for k, _ in entries}, "PLL table shape")
    slots = {ids.index(key): (key, name) for key, name in entries}
    need({slots[i][1] for i in range(4)} == DSI_NAMES, "DSI local output names")
    actual = drm.slots("dsi_pllcc_3nm", slots, exact=True)
    # Verify these are separate objects in the shipped binary, even when
    # relocation records target the same section instead of named symbols.
    previous = [drm.slots(f"dsi_pllcc_{nm}nm", slots, exact=True) for nm in (4, 5)]
    need(len({loc for rev in [actual, *previous] for loc in rev.values()}) == 30, "aliased PLL revisions")
    return {idx: slots[idx][1] for idx in range(4)}
