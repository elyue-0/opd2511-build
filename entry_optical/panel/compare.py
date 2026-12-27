"""Compare immutable public evidence against the OPD2511 display inventory."""
import json
import re

from physical.check import need
from .snapshot import ROOT, describe, load, sealed, single
from . import android

CACHE = ROOT.parent / "upstream-references"
LOG_SHA = "653372c03b6662598018b57e23514a931cf1ff79f59a5add928cf88611885515"
CODE_SHA = {
    "IcelandDpuDirect.cpp": "750ac2082af74fefd7b3f720e22135a8b2c52422a23abc6f2c490f1623d39a31",
    "touch/IcelandTouchBoard.h": "b313c1b203a7372af1d7e241d019d1392477479f864f0a327b4845fd80cb322f",
    "touch/IcelandTouchProbe.cpp": "3b53b8f64492325d4d42b62fbaf92498cc4c83486e8f7207c3aa4731886b5707",
}


def sources():
    log = sealed(CACHE / "canoe-uefi/evidence/panel/2026-12-15-panel-timings.txt", LOG_SHA)
    code = {}
    for rel, sha in CODE_SHA.items():
        # Both projects published the same bytes for these files.
        for folder in ("iceland", "canoe-kernel/board/opd2511"):
            code[rel] = sealed(CACHE / folder / "package" / rel, sha).decode()
    return log.decode(), code


def match_log(timings, log):
    modes = {m["hz"]: m for m in timings["modes"]}
    observations = []
    for line in log.splitlines():
        if not line.startswith("[") or "[drm:dsi_display_set_mode [msm_drm]]" not in line:
            continue
        parts = re.findall(r"([a-z_]+)=(\d+)", line)
        fields = {k: int(v) for k, v in parts}
        hz = fields.get("fps")
        need(len(parts) == len(fields) and hz in (60, 120), "unexpected mode log format")
        mode = modes[hz]
        expected = dict(hactive=timings["width"], vactive=timings["height"], fps=hz, h_skew=0,
                        mdp_transfer_time=0, clk_rate=timings["clockrate_property"])
        for name, h, v in zip(("sync_width", "back_porch", "front_porch"),
                              mode["h_per_link"], mode["v"], strict=True):
            expected["h_" + name], expected["v_" + name] = 2 * h, v
        need(fields == expected, "Android and FDT timing mismatch")
        observations.append(hz)
    need(observations == [60, 120, 60, 120, 120, 60], "Android mode sequence")
    return observations


def literals(code, pattern):
    return {k: int(v, 0) for k, v in re.findall(pattern, code, re.M)}


def compare(record, log, code):
    dpu, touch, timers = record["dpu"], record["touch"], record["timings"]
    modes = {m["hz"]: m for m in timers["modes"]}
    d = code["IcelandDpuDirect.cpp"]
    values = literals(d, r"^constexpr uint(?:32|64)_t (\w+)\s*=\s*(0x[\da-f]+|\d+)(?:u|ULL);")
    for prop, key in [("kMdssPa", "base"), ("kSmmuPa", "smmu_base"), ("kDisplaySid", "sid")]:
        need(values[prop] == int(dpu[key], 16), "DPU constant " + prop)
    for i, lnk in enumerate(dpu["links"]):
        need(values[f"kDsi{i}Pa"] == int(lnk["ctrl_base"], 16) and
             values[f"kIntfDsi{i}Off"] == int(lnk["intf_offset"], 16), "DSI route constants")
    size = int(dpu["size"], 16)
    need(values["kMdssSize"] == (size + 4095) & ~4095, "DPU extent")
    recs = single(re.findall(r"kRec0\[4\]\s*=\s*\{([^}]+)\}", d), "REC offsets")
    offsets = [int(x, 16) for x in re.findall("0x[0-9a-f]+", recs)]
    delta = [addr - int(vig, 16) for addr, vig in zip(offsets, dpu["vig_offsets"], strict=True)]
    need(delta == [4096] * 4, "REC and VIG offset difference")
    calls = re.findall(r"dfpsWriteTiming\(hact, (.+?), vact, (.+?), (true|false), mode\);", d)
    need(len(calls) == 2 and "if (hz != 120u && hz != 144u) return -2;" in d and
         "if (hz == 120u) {" in d, "DFPS branch")
    for hz, (h, v, restore) in zip((120, 144), calls, strict=True):
        need([int(n) for n in re.findall(r"(\d+)u", h)] == modes[hz]["h_per_link"] and
             [int(n) for n in re.findall(r"(\d+)u", v)] == modes[hz]["v"] and
             (restore == "true") == (hz == 120), "DFPS argument mismatch")
    need("gDfps.saved.curHz = 120u;" in d and "if (restoreRaw && gDfps.saved.valid)" in d and
         "(void)dfpsWaitLineWindow(200u, 1800u);" in d, "DFPS restoration behavior")
    header = code["touch/IcelandTouchBoard.h"]
    probe = code["touch/IcelandTouchProbe.cpp"]
    tb = literals(header, r"^#define TB_(\w+)\s+(0x[\da-f]+|\d+)(?:u|ULL)$")
    for prop, key in [("QUP_WRAPPER_BASE", "qup_base"), ("SE_BASE", "spi_base"), ("SE_SIZE", "spi_size")]:
        need(tb[prop] == int(touch[key], 16), "touch bus constant " + prop)
    need([tb["GPIO_SPI_" + k] for k in ("MISO", "MOSI", "CLK", "CS")] == touch["spi_gpios"] and
         tb["GPIO_IRQ"] == touch["irq_gpio"] and tb["SPI_MAX_HZ"] == touch["spi_limit"] and
         [tb["PANEL_X_MAX"], tb["PANEL_Y_MAX"]] == touch["raw"], "touch board constants")
    need(probe.count("tb_pin_cfg(0u, 0u)") == 2 and
         probe.count("nvt_download_firmware_nt36536(") == 2, "touch ownership dependencies")
    return dict(android_mode_log_hz=match_log(timers, log), dfps_argument_match_hz=[120, 144],
                shared_source_files=list(CODE_SHA), extra_bytes_in_rounded_dpu_map=values["kMdssSize"] - size,
                snapshot_assumed_hz=120, restore_uses_saved_registers=True, line_window_failure_checked=False,
                rec_minus_vig=delta, upstream_irq_drive_code=0, irq_drive_encoding_verified=False,
                touch_firmware_compatible=None, programming_authorized=False)


def report():
    record = describe(*load())
    record["comparison"] = compare(record, *sources())
    record["android"] = android.corroborate(record, android.records())
    record["sources"].update({"Android timing log": LOG_SHA, **CODE_SHA, **android.LOGS,
                              "power/IcelandBacklight.cpp": android.BACKLIGHT})
    return record


if __name__ == "__main__":
    print(json.dumps(report(), indent=2, sort_keys=True))
