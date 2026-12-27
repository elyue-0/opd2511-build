"""File-only Android host envelope for the two pinned board diagnostics.

No device discovery, submission, authorization, key material or third-party
tools. Every successful result retains the physical handoff hold.
"""
import json
import os
from pathlib import Path
import re
import struct
from typing import NamedTuple

from board_entry_memory.pe_audit import need, parse, sha
from entry_board.labels import _image as check_labels


BOARD_SHA = "89ada3888649b63bfce6ef493c4eeaf62f0804cf188ba894dc88d0842aa1687c"
KERNEL_SHA = "08f716faee828e879e0ea7f797e2475310988c4dc8da132ffd8cd3a8a5e75f51"
# Independent captures of the Windows Google clients 36 and 37, documented
# in README.md. An operator-provided digest cannot change the target.
IMAGE_SHA = "275d9f602696a093d1ceb369684ce512d062d55c68d3218f86cc971b02558548"
PANEL, LOG = 0xD9F319BC, 0xB9F319BC
PE_BYTES, LOADED_BYTES = 26_262_016, 26_329_088
MACH_OFFSET, MACH_BYTES = 18_432, 26_238_800
PAGE = 2048
IMAGE_BYTES = PAGE + PE_BYTES + (-PE_BYTES % PAGE)
IMAGE, MANIFEST = "boot.img", "manifest.json"


class _Profile(NamedTuple):
    board_sha: str
    image_sha: str
    panel: int
    log: int
    pe_bytes: int
    mach_offset: int

    @property
    def image_bytes(self):
        return PAGE + self.pe_bytes + (-self.pe_bytes % PAGE)


FROZEN = "frozen"
GUARDED = "guarded-v1"
PROFILES = (FROZEN, GUARDED)


def _profile(name):
    need(type(name) is str and name in PROFILES, "unknown transport profile")
    if name == FROZEN:
        return _Profile(BOARD_SHA, IMAGE_SHA, PANEL, LOG, PE_BYTES, MACH_OFFSET)
    return _Profile("ee079b5e8fc18eda8e33122682ad1774ac8f41c2e7863678dfe0fef38bc68192",
                    "0df485e8f873ad8500c4a1c994cfe3d11ddba88f7cd745d2e769ad4879fda382",
                    0xD6681808, 0xB6681808, 26_265_088, 21_504)


def _read(path, size):
    need(not path.is_symlink() and path.is_file(), "expected regular file " + path.name)
    need(path.stat().st_size == size, "wrong length " + path.name)
    with path.open("rb") as f:
        data = f.read(size+1)
    need(len(data) == size, "changed length " + path.name)
    return data


def _header(profile=FROZEN):
    # AOSP fastboot initializes a packed boot_img_hdr_v2 even when
    # header_version is zero. Its inactive dtb_addr survives the copy.
    h = bytearray(PAGE)
    struct.pack_into("<8s10I", h, 0, b"ANDROID!", _profile(profile).pe_bytes, 0x10008000,
                     0, 0x11000000, 0, 0x10f00000, 0x10000100, PAGE, 0, 0)
    struct.pack_into("<Q", h, 1652, 0x01100000)
    return bytes(h)


def inspect(image, *, profile=FROZEN):
    """Re-read every field, unknown byte, and the pinned embedded binaries."""
    spec = _profile(profile)
    need(len(image) == spec.image_bytes, "transport length")
    need(image[:8] == b"ANDROID!", "boot image magic")
    n, kernel, rd, raddr, second, saddr, tags, page, version, os_version = (
        struct.unpack_from("<10I", image, 8))
    need((n, page, version) == (spec.pe_bytes, PAGE, 0), "kernel length or header profile")
    need(not (rd or second or os_version), "unexpected auxiliary image or OS version")
    need((kernel, raddr, saddr, tags) == (0x10008000, 0x11000000, 0x10f00000, 0x10000100),
         "host address fields")
    need(not any(image[48:1652]) and not any(image[1660:page]) and
         struct.unpack_from("<Q", image, 1652) == (0x01100000,), "host header residue")
    end = page+n
    need(not any(image[end:]) and len(image) == end+(-n % page), "trailing padding")
    pe = image[page:end]
    need(sha(pe) == spec.board_sha, "pinned board PE SHA-256")
    entry, loaded, ro = parse(pe)
    need((entry, loaded) == (4096, LOADED_BYTES), "PE entry or loaded span")
    binding = check_labels(pe, spec.panel, spec.log)
    mach = memoryview(pe)[spec.mach_offset:spec.mach_offset+MACH_BYTES]
    need(ro.address(spec.mach_offset, MACH_BYTES) == 24576 and sha(mach) == KERNEL_SHA,
         "embedded diagnostic Mach-O")
    need(sha(image) == spec.image_sha, "transport SHA-256")
    result = {
        "status": "FROZEN_ENVELOPE_VERIFIED_OFFLINE" if profile == FROZEN else
                  "GUARDED_ENVELOPE_VERIFIED_OFFLINE",
        "physical_handoff": "HOLD",
        "scope": "Host bytes only. No USB, firmware capacity, placement or execution claim.",
        "transport": {
            "file": IMAGE, "bytes": len(image), "sha256": spec.image_sha,
            "download": f"download:{len(image):08x}", "header_version": version,
            "page_bytes": page, "padding_bytes": len(image)-end,
            "ramdisk_bytes": rd, "second_bytes": second,
        },
        "board": {
            "image_offset": page, "bytes": n, "sha256": spec.board_sha,
            "loaded_bytes": loaded, "entry_rva": entry,
            "panel_id": hex(binding["panel_id"]), "log_id": hex(binding["log_id"]),
        },
        "kernel": {
            "image_offset": page+spec.mach_offset, "bytes": MACH_BYTES, "sha256": KERNEL_SHA,
        },
    }
    if profile == GUARDED:
        result["handoff_profile"] = GUARDED
    return result


def _canonical(obj):
    return (json.dumps(obj, sort_keys=True, indent=2)+"\n").encode("ascii")


def verify(directory, *, profile=FROZEN):
    """Check an exact two-file envelope without trusting a claimed manifest."""
    d = Path(directory)
    need(d.is_dir() and not d.is_symlink(), "invalid envelope directory")
    need({p.name for p in d.iterdir()} == {IMAGE, MANIFEST}, "envelope inventory")
    result = inspect(_read(d/IMAGE, _profile(profile).image_bytes), profile=profile)
    canonical = _canonical(result)
    need(_read(d/MANIFEST, len(canonical)) == canonical, "noncanonical manifest")
    return result


def build(pe_path, directory, *, profile=FROZEN):
    """Build in a new private directory and verify both files from disk."""
    spec = _profile(profile)
    pe = _read(Path(pe_path), spec.pe_bytes)
    need(sha(pe) == spec.board_sha, "pinned board PE SHA-256")
    image = _header(profile)+pe+bytes(-len(pe) % PAGE)
    result = inspect(image, profile=profile)
    d = Path(directory)
    d.mkdir(mode=0o700, exist_ok=False)
    for name, data in ((IMAGE, image), (MANIFEST, _canonical(result))):
        with (d/name).open("xb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    return verify(d, profile=profile)


def capacity(text, *, profile=FROZEN):
    """Compare one saved host getvar transcript to the full transfer size.

    This is arithmetic only. A string supplied here has no proof of origin,
    identity, time or transport state and is never an admission record.
    """
    need(isinstance(text, str) and text.isascii() and len(text) <= 1024,
         "expected short ASCII transcript")
    pattern = (r"[ \t]*(?:\(bootloader\)[ \t]*)?max-download-size:[ \t]*"
               r"(0[xX][0-9a-fA-F]{1,16}|0|[1-9][0-9]{0,19})[ \t]*"
               r"(?:\r?\nFinished\. Total time: [0-9]+\.[0-9]+s)?\r?\n?")
    match = re.fullmatch(pattern, text)
    need(match, "ambiguous or missing max-download-size")
    limit = int(match[1], 0)
    need(0 < limit < (1 << 64), "invalid max-download-size")
    needed = _profile(profile).image_bytes
    return dict(physical_handoff="HOLD", scope="Unattested size comparison only",
                reported_bytes=limit, needed_bytes=needed,
                difference_bytes=limit-needed, size_fits=limit >= needed)
