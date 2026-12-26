#!/usr/bin/env python3
"""Pinned source-only contract for the OPD2511 full XNU link. Never runs upstream code."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import tomllib

HERE = Path(__file__).resolve().parent
PINS = json.loads((HERE / "pins.json").read_text())
PKG = "board/opd2511/package"
CONFIGS = [
    ("unixnu", "profiles/arch/arm64e/configs/common.config"),
    ("board", "board/sm8850/configs/sm8850.config"),
    ("unixnu", "profiles/os/macos-27.3-26C5035r/configs/macos.config"),
    ("board", "board/opd2511/configs/opd2511_macos_defconfig"),
]
# Exact full link, not B35 bootstrap's intentionally suppressed external archives.
SELECTED = {
    "XNU_SOURCE_CORECRYPTO14": ("build/corecrypto-2023/libcorecrypto_kernel_noasm-namespaced.a", "B36 corecrypto-namespace"),
    "XNU_ARM_DT_PLATFORM": ("build/armdt-platform/libArmDTPlatform.a", "B36 ArmDTPlatform"),
    "XNU_ARMCPU": ("build/armcpu/libArmCpu.a", "B36 ArmCpu"),
    "XNU_NATIVE_UFS": ("build/sheng-ufs/libShengUfs.a", "B37 composite storage recipe"),
    "XNU_NATIVE_ADRENO": ("build/adreno740/libAdreno740.a", "HOLD firmware qualification"),
    "XNU_NATIVE_LEGACY_DISPLAY": ("build/native-legacy-display/libNativeLegacyDisplay.late.a", "HOLD ABI/dependency closure"),
    "XNU_SOURCE_PTHREAD": ("build/libpthread-kernel/libpthread_kernel.a", "B36 libpthread"),
}
DISABLED = """XNU_ARMVIRT_PLATFORM XNU_NATIVE_AES XNU_NATIVE_VIRTIO_BLOCK
XNU_NATIVE_VIRTIO_CONSOLE XNU_NATIVE_MOBILE_DISPLAY XNU_NATIVE_OFFLINE_GPU
XNU_ADRENO_FIRMWARE_PROBE XNU_ADRENO_PM4_PROBE XNU_SMMU4K_PROBE XNU_CONSTANT_UPLOADS_PROBE
XNU_VERIFIED_ROOT_PROBE XNU_SOURCE_MOCKFS XNU_SHENG_PMGR XNU_BOOT_PROGRESS""".split()
def need(ok, reason):
    if not ok:
        raise ValueError(reason)
def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
def read_sources(unixnu, board):
    result = {}
    for role, root in (("unixnu", unixnu), ("board", board)):
        root = root.resolve()
        for name, sha in PINS[role]["files"].items():
            p = root / name
            need(p.resolve().is_relative_to(root), "source path escaped root")
            need(all(not x.is_symlink() for x in (p, *p.parents) if x != root and x.is_relative_to(root)), f"symlink: {name}")
            raw = p.read_bytes()
            need(blob(raw) == sha, f"source identity mismatch: {role}/{name}")
            result[role, name] = raw.decode("utf-8")
    return result
def config(s):
    cfg = {}
    for k in CONFIGS:
        for line in s[k].splitlines():
            line = line.strip()
            m = re.fullmatch(r"# CONFIG_(XNU_\w+) is not set", line)
            if m:
                cfg[m[1]] = "0"
            elif line and not line.startswith("#"):
                m = re.fullmatch(r"CONFIG_(XNU_\w+)=(.*)", line)
                need(m, "unrecognized config line")
                key, value = m.groups()
                value = {"y": "1", "n": "0"}.get(value, value)
                cfg[key] = json.loads(value) if value.startswith('"') else value
    return cfg
def inspect(unixnu, board, metadata=None):
    s = read_sources(unixnu, board)
    cfg = config(s)
    need(all(cfg.get(k) == "1" for k in SELECTED), "selected archive flags drift")
    need(all(cfg.get(k, "0") == "0" for k in DISABLED), "additional archive flag enabled")
    need(cfg.get("XNU_SOURCE_STORAGE") == cfg.get("XNU_NATIVE_RAM_BLOCK") == "1", "storage composition drift")
    need(cfg.get("XNU_CRYPTO_BOOTSTRAP") == "source", "crypto mode drift")
    need(not cfg.get("XNU_EXTRA_LD_ARCHIVES"), "unexpected extra archives")
    arch = tomllib.loads(s["unixnu", "profiles/arch/arm64e/profile.toml"])["arch"]
    need(arch["name"] == "arm64e" and arch["page_size"] == 4096, "arch drift")
    shell = s["unixnu", "scripts/build-xnu-4k-baseline.sh"]
    for path, _ in SELECTED.values():
        need("$ROOT/" + path in shell, "link path missing: " + path)
    need('if [ "$NATIVE_RAM_BLOCK" = 1 ] && [ "${XNU_SOURCE_STORAGE:-0}" != 1 ]' in shell,
         "standalone ram block condition drift")
    need("source_pthread_bootstrap.o" in shell and "-lfirehose_kernel" in shell, "additional link input drift")
    gpu = s["board", PKG+"/build-iceland-adreno840.py"]
    assigns = [node.value for node in ast.parse(gpu).body if isinstance(node, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == "EXPECTED_FIRMWARE" for t in node.targets)]
    need(len(assigns) == 1 and ".incbin" in gpu, "GPU firmware contract drift")
    expected = ast.literal_eval(assigns[0])
    need(len(expected) == 4, "GPU firmware count drift")
    fw = []
    for _, (name, expected_sha) in expected.items():
        rec = {"name": name, "expected_sha256": expected_sha, "identity": "UNKNOWN", "static_embed": "UNKNOWN"}
        if metadata is not None and name in metadata:
            item = metadata[name]
            need(isinstance(item["bytes"], int) and item["bytes"] > 0, "invalid firmware size")
            need(re.fullmatch("[0-9a-f]{64}", item["sha256"]), "invalid firmware hash")
            rec.update(identity="MATCH" if item["sha256"] == expected_sha else "MISMATCH",
                       bytes=item["bytes"], static_embed="HOLD" if item["bytes"] > 16384 else "WITHIN_SIZE_LIMIT")
        fw.append(rec)
    need(">16 KiB" in s["board", "AGENTS.md"], "board embedding policy drift")
    return {
        "status": "B37_LINK_CONTRACT_PASS",
        "source_blobs": len(s), "arch": "arm64e", "page_size": 4096,
        "external_archives": [{"flag": k, "path": v[0], "plan": v[1], "qualified": False} for k,v in SELECTED.items()],
        "other_inputs": ["-lfirehose_kernel", "build/libpthread-kernel/source_pthread_bootstrap.o"],
        "excluded_alternatives": ["build/ram-block/libRamBlock.a", "build/software-aes/libSoftwareAES.a",
                                  "build/corecrypto-2023/libcorecrypto_kernel_noasm.a"],
        "gpu_firmware": fw,
        "data_uuid_ready": cfg.get("XNU_OWNER_DATA_VOLUME_UUID") != "00000000-0000-0000-0000-000000000000",
        "full_link": "HOLD", "physical_handoff": "HOLD",
        "notes": ["Source contract only, no archive qualification.",
                  "Do not repin mismatched firmware or embed oversized blobs.",
                  "Legacy display is a composite that requires separate ABI and dependency closure.",
                  "Firmware metadata comparison is not proof of binary authenticity or ABI compatibility."],
    }
def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--unixnu", type=Path, required=True)
    p.add_argument("--board", type=Path, required=True)
    p.add_argument("--firmware-manifest", type=Path, help="Optional private filename -> bytes and sha256 mapping")
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    metadata = json.loads(a.firmware_manifest.read_text()) if a.firmware_manifest else None
    result = inspect(a.unixnu, a.board, metadata)
    with a.out.open("x") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print(result["status"], result["source_blobs"], "source blobs;", len(result["external_archives"]), "archives; FULL_LINK=HOLD")
    print("REPORT", a.out)
if __name__ == "__main__":
    main()
