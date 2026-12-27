"""Reproduce the private storage 26C5035r QEMU fileset with locked XnuPrelink.

python3 -B offline/root_contract/prelink.py [--devices [--compression]] [--pair PATH] [--work PATH]
All inputs are local, read-only and content-pinned. Only a new private directory
is populated. No guest execution or runtime qualification is performed.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import struct
import subprocess
import sys
import tempfile
import tomllib

sys.dont_write_bytecode = True
OFFLINE = Path(__file__).resolve().parents[1]
WS = OFFLINE.parents[1]
LAB = WS / "m1-work"
STOCK = LAB / "stock"
NATIVE = "mach.development.bcm2837.unstripped.noctf"
ORIGINAL = ("pair-p015aykd",
            "3986b1308c3f79f3be26ca8582b0632a0b4b11ed0c03de784e02432c4d1efcdf",
            "7520d451c94a0e16ddf5382e87fa5a146e0f8069",
            "0e21cb26e21ad99b4ba34373df5fd6f964ac3d7e9e0755ac6e5971ca53fa6c7f",
            "d9adefc68a57694fb44e8f86d4ab80947b3b26199ca0d93e5689945fcfff2d04")
DEVICES = ("pair-1weyw4v7",
           "17e4266d0fde2414db3f6cbe049fa1d4ad83cf7763cac1ccb9f931e3917c9fb2",
           "8ae7f35cf5b0754d7cc13f57c0aa614e3c6f4971",
           "b39c768e3f0b8ceb76217f20a0820198826b93f4c16253545a8c2a5646982497",
           "78d1b44e5ee750c3842ca9808468bf0f6ed487576a33b324f19b1c339f656c29")
APFS = "com.apple.filesystems.apfs"
STORAGE = "com.apple.iokit.IOStorageFamily"
ADDED = {APFS, STORAGE, "com.apple.driver.AppleEffaceableStorage"}
ZLIB = "com.apple.AppleFSCompression.AppleFSCompressionTypeZlib"
COMPRESSED = ("8b7da3bcbc524d070564c74a03084d75c1ad35ff51c1ea22d12a01f783a60ab8", 142573568)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read_json(path):
    return json.loads(path.read_bytes())


def shared():
    loader = OFFLINE / "prelink.py"
    require(digest(loader) == "283e262d2b0cde81cce6a29e138c631d339b4d1c3716241612e858f7369b793d",
            "review changes to the two-root input locks")
    sys.path.insert(0, str(OFFLINE))
    spec = importlib.util.spec_from_file_location("base_prelink", loader)
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    return base


def storage_metadata(path, wanted=ADDED):
    """Inspect only the added drivers' declared metadata in the collection."""
    with path.open("rb") as f:
        head = f.read(32)
        count, size = struct.unpack_from("<II", head, 16)
        commands = f.read(size)
        offset = 0
        for _ in range(count):
            cmd, n = struct.unpack_from("<II", commands, offset)
            if cmd == 25 and commands[offset+8:offset+24].rstrip(b"\0") == b"__PRELINK_INFO":
                start, length = struct.unpack_from("<QQ", commands, offset + 40)
                f.seek(start)
                entries = plistlib.loads(f.read(length).split(b"\0", 1)[0])["_PrelinkInfoDictionary"]
                selected = {e["CFBundleIdentifier"]: e for e in entries if e["CFBundleIdentifier"] in wanted}
                require(set(selected) == wanted, "storage metadata incomplete")
                return selected
            offset += n
    raise ValueError("no prelink metadata")


def run(work, devices=False, pair=None, compression=False):
    require(not compression or devices, "compression profile requires --devices")
    default, NATIVE_SHA, REVISION, BASELINE, EXPECTED = DEVICES if devices else ORIGINAL
    PAIR = pair or STOCK / default
    os.umask(0o077)
    base = shared()
    kit = STOCK / ("XnuPrelink-" + base.KIT)
    kc = STOCK / "ipsw/26C5035r/kernelcache.decompressed"
    profile = WS / "b33-xnu-work/b33-49gdmrso/UniXNU/profiles/os/macos-27.3-26C5035r/profile.toml"
    require(base.tool_id(kit) == base.KIT_SHA256, "tool or fixture drift")
    raw = profile.read_bytes()
    require(hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest() == base.PROFILE, "profile drift")
    cfg = tomllib.loads(raw.decode())
    spec = cfg["kernel"]["prelink"]
    # Explicit IOStorageFamily root retains the stock media matching declarations.
    roots = (*base.ROOTS, APFS, STORAGE)
    added = ADDED
    size = 142573568
    if compression:
        roots += (ZLIB,)
        added = ADDED | {ZLIB}
        EXPECTED, size = COMPRESSED
    require(cfg["ipsw"]["build"] == "26C5035r" and set(roots) <= set(spec["roots"]), "profile roots")
    require(digest(kc) == base.KC_SHA == spec["kernelcache_sha256"], "stock KC drift")
    prior = read_json(PAIR / "kernel.json")
    previous = read_json(PAIR / "summary.json")
    require(digest(PAIR / "kernel.macho") == BASELINE == prior["candidate_sha256"] ==
            previous["candidate_sha256"] and previous["revision"] == REVISION, "two-root origin")
    require(digest(PAIR / NATIVE) == NATIVE_SHA == prior["inputs"]["native_sha256"] ==
            previous["native_sha256"] and prior["inputs"]["kernelcache_sha256"] == base.KC_SHA,
            "pre-CTF input drift")

    work.mkdir(mode=0o700, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="apfs-", dir=work.resolve()))
    print(out, flush=True)
    native = out / NATIVE
    with native.open("xb") as target:
        target.write((PAIR / NATIVE).read_bytes())
    audit = base.audit_kernel(native)
    require(audit["sha256"] == NATIVE_SHA and audit["undefined"] == 0 and
            audit["lc_dyld_chained_fixups_bytes"] and not audit["threaded_starts"] and
            audit["tg0_bytes"] == audit["tg1_bytes"] == 4096, "native kernel ABI")

    output = out / "kernel.macho"
    command = [sys.executable, "-B", kit / "emit_prelink.py", "--kernel", native, "--prelinked", kc,
               "--slide=0", "--page-size", "4096", "--early-security-init", spec["early_security_init"]]
    for root in roots:
        command.extend(["--root", root])
    env = dict(os.environ, TMPDIR=str(out), PYTHONDONTWRITEBYTECODE="1",
               UNIXNU_TOOLCHAIN=str(STOCK / "tools"), LD_LIBRARY_PATH=str(STOCK / "tools/lib"))
    with (out / "prelink.log").open("xb") as log:
        subprocess.run([*command, "--output", output], check=True, cwd=out, env=env,
                       stdout=log, stderr=subprocess.STDOUT, timeout=600)

    row = read_json(out / "kernel.json")
    require(row["missing"] == row["stubbed"] == {} and row["stub_symbol"] is None and
            row["allow_missing"] is False and row["mapping_complete"] and row["candidate_written"],
            "strict prelink incomplete")
    require(row["early_security_init"] == prior["early_security_init"] and row["inputs"] == prior["inputs"]
            and row["page_size"] == 4096 and set(row["closure"]) == set(prior["closure"]) | added
            and len(row["closure"]) == 17+int(compression) and row["personalities_dropped"] == prior["personalities_dropped"],
            "unexpected prelink configuration or dependencies")
    require(row["candidate_sha256"] == digest(output) == EXPECTED and
            row["candidate_bytes"] == output.stat().st_size == size,
            "candidate differs from reviewed storage output")
    stock, actual = storage_metadata(kc,added), storage_metadata(output,added)
    for name in sorted(added):
        for key in ("CFBundleVersion", "OSBundleLibraries", "IOKitPersonalities"):
            require(stock[name].get(key) == actual[name].get(key), f"storage metadata drift: {name} {key}")
        require(set(actual[name]["OSBundleLibraries"]) <= set(row["closure"]), "storage dependency")
    if compression:
        info = actual[ZLIB]
        driver = info["IOKitPersonalities"][ZLIB]
        require(info["OSBundleRequired"]=="Root" and driver["IOProviderClass"]=="IOResources" and
                driver["IOResourceMatch"]=="IOBSD" and
                driver["com.apple.AppleFSCompression.providesType4"] is True,
                "missing type 4 filesystem decompressor")
    summary = dict(status="MAPPED_ONLY", revision=REVISION, native_sha256=NATIVE_SHA,
                   stock_sha256=base.KC_SHA, kit=base.KIT, roots=roots, root_count=len(roots), rc=0,
                   missing_sites=0, owners=0, mapping_complete=True, candidate_written=True,
                   closure_count=len(row["closure"]), added_closure=sorted(added), extra_dropped=[],
                   candidate_sha256=EXPECTED, candidate_bytes=row["candidate_bytes"], boot_demonstrated=False)
    with (out / "summary.json").open("x") as target:
        json.dump(summary, target, indent=2)
        target.write("\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, default=LAB / "root-prelink")
    parser.add_argument("--devices", action="store_true", help="pin the diskless 11-initializer build")
    parser.add_argument("--compression", action="store_true", help="include filesystem decompression for the recovery volume")
    parser.add_argument("--pair", type=Path, help="local two-root input matching the selected digests")
    run(**vars(parser.parse_args()))
