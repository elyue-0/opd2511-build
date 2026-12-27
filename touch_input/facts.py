"""Pinned OPPO input topology, shared source slices and existing Mach-O contracts. Offline."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from entry_optical.panel import android
from entry_optical.panel.snapshot import ROOT, child, describe, flag, load, need, sealed, single

EVIDENCE = ROOT.parent/"round4/a10/touch_input"
REFS = Path(os.environ.get("OPD_INPUT_REFS", EVIDENCE/"refs"))
BASE_DTS = "kernel_platform/qcom/opensource/devicetree/qcom/canoe.dtsi"
BASE = Path(os.environ.get("OPD_CANOE_DTS", ROOT.parent/"round4/a09/oppo/0"/BASE_DTS))
OBJECTS = Path(os.environ.get("OPD_TOUCH_OBJECTS", ROOT.parent/"m1-work/peripheral-compat-nrzpaevt"))
PIN = "9c00d76025550b3e60b25ea1e210cf3160540f6c"
HID = "57ad33add7ec79c129c0c657307e009c2f09ff3a"
HID_BLOB = "3fd7633bef5953c4d3e92f6c265c095529d12a13"
SLICES = {
    "descriptor": (67,77,"428d79d42af1a29855f54c602224e8b7572b733b91461b2ff57e7d655d4106f6"),
    "fields": (290,300,"973aeac78f277e6266426c026241bc01b30ee0b6e6f2b47ec60b9eb8990ecea9"),
    "pack": (327,368,"be8abda8d6f88f3b6ac26ca2b25944b9d6db606f626ea0fde9ce0e623d0da0f9"),
    "remember": (373,378,"b499e869411bf8607271fb3ca9269e99bcecec42338160eb019a63a672dc6520")
}
DIGESTS = {
    "GeniSpi": "3866a52361147a044410977ae4b3b3e5a6bf4bbf84c5c6ab6dbe958501d3deb3",
    "IcelandTouchProbe": "3e5b93e158cef8e0cdcf711aa0ca782c5662d7da7d4400672c57a7897aee0129",
    "IcelandHidProbe": "628f1e98d91a74079d7a8925661ccfa6bbb0f9150139277e3f3ebd50e711799a",
    "IcelandNvtProtocol": "5e7365daf914cb9ca8bfc8dd4986612054016211eff006f2264c45f55a5c4490"
}


def dependency():
    """Verify the KEXT build input gitlink from the existing offline object store."""
    pin = json.loads((ROOT/"peripherals/pins.json").read_text())["sources"]["UniXNU-sheng"]
    need(pin["commit"] == "57c106525f340cb869d4f6f98501bc7a1fcbc054","shared pin drift")
    store = ROOT.parent/"m1-work/peripherals/cache/UniXNU-sheng"
    line = subprocess.check_output(["git","--git-dir",store,"ls-tree",pin["commit"],"drivers/ShengHidInput"],
                                   env=dict(os.environ,GIT_NO_LAZY_FETCH="1",GIT_ALLOW_PROTOCOL=""),
                                   text=True).split()
    need(line == ["160000","commit",HID,"drivers/ShengHidInput"],"ShengHidInput gitlink")
    build = sealed(android.REF/"canoe-kernel/board/opd2511/package/touch/build_touch.py",
                   "4445c92b10e12ecaa0c95c20c797bb06d808e971b4fd84e3ff68985842ce4a18").decode()
    need("checkouts/UniXNU-sheng/drivers/ShengHidInput/NativeHidInput.cpp" in build and
         "-DNATIVE_HID_SOURCE_API=1" in build, "HID build selection")
    return dict(parent=pin["commit"],submodule=HID,blob=HID_BLOB,source_api=True)


def hid_sources():
    """Accept either pinned tiny excerpts or the full pinned public source file."""
    original = os.environ.get("OPD_NATIVE_HID_CPP")
    if original:
        blob = Path(original).read_bytes()
        sha = hashlib.sha1(b"blob "+str(len(blob)).encode()+b"\0"+blob).hexdigest()
        need(sha == HID_BLOB,"ShengHidInput Git blob drift")
        lines = blob.splitlines(keepends=True)
    result = {}
    for name,(start,end,digest) in SLICES.items():
        data = b"".join(lines[start-1:end]) if original else sealed(REFS/(name+".inc"),digest)
        need(hashlib.sha256(data).hexdigest() == digest, "changed HID excerpt "+name)
        result[name] = data
    return result


def chip_properties(dts, chip):
    """Read the selected node only. No preprocessor or firmware includes."""
    text = re.sub(r"/\*.*?\*/|//[^\n]*","",dts,flags=re.S)
    chip_block = single(re.findall(r"\bnt36536@0\s*\{([^{}]+)",text),"TP node")
    need(chip.name == "nt36536@0" and '&qupv3_se19_spi {' in text and
         'compatible = "novatek,nf_nt36536";' in chip_block and 'status = "ok";' in chip_block,
         "official controller")
    keys = ["reg","spi-max-frequency","interrupts","platform_support_project"]
    keys += ["touchpanel,"+name for name in (
        "irq_need_dev_resume_time","max-num-support","tx-rx-num","panel-coords","display-coords",
        "touchmajor-limit","single-optimized-time","pen-tx-rx-num","doze-tx-num","pen-panel-coords",
        "pen-max-pressure","pen-max-tilt")]
    compared = {}
    for key in keys:
        expr = r"^\s*"+re.escape(key)+r"\s*=\s*<([^>]+)>;"
        raw = single(re.findall(expr,chip_block,re.M),"official "+key)
        cells = [int(x,0) for x in raw.split()]
        need(chip.cells(key) == cells,"official/FDT mismatch "+key)
        compared[key] = cells
    for key in ("tx_rx_num_exchange_support","noflash_support","pen_support","lcd_trigger_load_tp_fw_support"):
        need(re.search(r"^\s*"+key+r";",chip_block,re.M),"official "+key)
        flag(chip,key)
        compared[key] = True
    return compared


def topology():
    base = sealed(BASE,"3e1641373eb062ccb362f9957d3758f9c711d39fc934199874f03c94a831687a").decode()
    overlay = sealed(REFS/"iceland-25926-canoe-overlay.dtso",
                     "5f2679cac97edea5679289ed7ece4aab58169815f01f80a2c948ba386246623c").decode()
    source = sealed(REFS/"iceland-oplus-tp-25926.dtsi",
                    "fefa27b4ac79e65d7507e4b9343d78ea98d115e2aefea10cbee5c72d3a2b3ac0").decode()
    need("spi19 = &qupv3_se19_spi;" in base and
         '#include "tp/iceland-oplus-tp-25926.dtsi"' in overlay and
         "oplus,project-id = <25926>;" in overlay,"OPPO overlay route")
    board,gop = load()
    touch = describe(board,gop)["touch"]
    spi = child(child(board.soc, "qcom,qupv3_4_geni_se@1ac0000"),"spi@1a80000")
    props = chip_properties(source,child(spi,"nt36536@0"))
    logs = android.records()
    axes = android.inputs(logs["touch-binding"],logs["touch-proc"],touch)
    return dict(oppo_commit=PIN,matched_fields=props,android=axes,project_id_observed=False,
                mount_verified=False,packet_integrity_verified=False,hardware_exercised=False)


def objects():
    report = json.loads(sealed(OBJECTS/"result.json",
        "fa8731cfc6250c541259a8dbf9197966a2b738782618d2eca955ca0bc34d5edb"))
    need(report["status"] == "OBJECT_CONTRACT_ONLY" and report["linked"] is False,"object contract")
    missing = set(report["touch"]["group"]["unmatched_strong"])
    ext,defined = set(),set()
    for name,digest in DIGESTS.items():
        path = OBJECTS/(name+".o")
        data = sealed(path,digest)
        need(data[:12] == bytes.fromhex("cffaedfe0c00000102000080"),"not arm64e "+name)
        for opt,symbols in (("-u",ext),("--defined-only",defined)):
            symbols.update(subprocess.check_output(["llvm-nm-22","-gj",opt,path],text=True).splitlines())
    hid = {"__GLOBAL__sub_I_NativeHidInput.cpp","_native_hid_input_allocate","_native_hid_touch_allocate"}
    need(hid <= missing <= ext-defined and len(missing) == 6,"touch group external references")
    need({"_nvt_read_coords_nt36536","_native_touch_set_sink"} <= defined,"missing input endpoints")
    return dict(status=report["status"],arm64e_objects=list(DIGESTS),kernel_sha256=report["kernel"],
                linked=False,hid_implementation=HID,unmatched_strong=sorted(missing),
                unmatched_weak=report["touch"]["group"]["unmatched_weak_only"])


if __name__ == "__main__":
    print(json.dumps(dict(topology=topology(),dependency=dependency(),objects=objects(),admission="HOLD"),indent=2))
