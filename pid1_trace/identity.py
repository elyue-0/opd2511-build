"""Connect both MACF checks to the exact image_params saved at the PID 1 panic.

The caller authenticates the report, fileset and raw(name) files, verifies
the panic frame chain, and checks query order and return values separately.
"""
from hashlib import sha256
import json
import re
import struct

from offline.root_contract import restore_code
from .entry_profile import LAUNCHD, DYLD, DIRECTORY, SIGNATURE
from .reason import PANIC, kernel_range, require

MAC = 0xfffffff00c1a9588
RET = 0xfffffff00bf185a4
# _load_code_signature through BL _ubc_cs_blob_add, then that callee through
# BL _mac_vnode_check_signature. These keep the reviewed data flow fixed.
CODE = (
    (0xfffffff00bf52b08, 0x398, "87227750b9a5f4e3236f8eb09bab64b0c6f0955aacde98d666d3767ef843c9ec"),
    (0xfffffff00bf1847c, 0x128, "015fe138c73f063bf3c3df71c24577ad3464030cc0b976fe1c728077e938df80"),
)


def hmp_value(text, key):
    label = {"pc": "PC", "sp": "SP", "cpsr": "PSTATE"}.get(key)
    if label is None:
        label = f"X{int(key[1:]):02d}"
    digits = 8 if key == "cpsr" else 16
    values = re.findall(r"\b" + label + r"=([0-9A-Fa-f]{" + str(digits) + r"})\b", text)
    require(len(values) == 1, "ambiguous register " + label)
    return int(values[0], 16)


def observe(raw, data, base, profiles=None):
    """Return only scalar observations, hashes and match status. No pointer dumps.

    Optional profiles = pid1_trace.entry_profile.profile()["files"] rechecks the
    pinned values against a fresh, read-only parse of the original APFS volume.
    """
    from .historical import LINK, replay_read
    require(base == LINK, "unexpected fileset base")
    for va, size, digest in CODE:
        require(sha256(data[va-base:va-base+size]).hexdigest() == digest, "MAC caller ABI")

    def stop(stage, pc):
        regs = {k: int(v, 16) for k, v in json.loads(raw(stage+".json")).items()}
        snap = json.loads(raw(stage+"-translations.json"))
        require(regs["pc"] == pc and regs["cpsr"] & 31 in (4, 5)
                and kernel_range(regs["sp"], 16, 16)
                and regs["TTBR1_EL1"] & 0x0000fffffffff000 == int(snap["root"], 16), "stop " + stage)
        descriptors = {}

        def field(key, addr, width=8):
            return replay_read(snap, key, addr, width, descriptors, 0x140000000)

        require(field("pc", pc, 4) == struct.unpack_from("<I", data, pc-base)[0], "stop instruction")
        if stage != "_panic":
            hmp = raw(stage+".txt").decode("ascii")
            for name in ("pc", "sp", "cpsr", "x0", "x1", "x20", "x21", "x22", "x23", "x25", "x26"):
                require(hmp_value(hmp, name) == regs[name], "HMP register disagreement " + name)
            # These RSP snapshots omit X2 and X27. HMP records both. Compare
            # X2 to X23 at entry only, as X2 is caller-saved.
            for key in ("x2", "x27", "x30"):
                value = hmp_value(hmp, key)
                require(regs.get(key, value) == value, "HMP drift " + key)
                regs[key] = value
        return regs, field

    panic, read = stop("_panic", PANIC)
    image = read("pid1.imgp", panic["sp"]+0xe0)
    require(kernel_range(image, 816, 8) and image == read("pid1.imgp_again", panic["sp"]+0x1b8),
            "panic image_params")
    files = {}
    vnodes = []
    for i, path in enumerate((LAUNCHD, DYLD)):
        name = f"tc_mac_{i:02d}"
        regs, field = stop(name, MAC)
        after, _ = stop(name+"_ret", RET)
        require(regs["x30"] == RET and field("tc.caller", RET-4, 4) ==
                struct.unpack_from("<I", data, RET-4-base)[0], "MAC branch")
        require(regs["sp"] >> 14 == panic["sp"] >> 14 and regs["sp"] < panic["sp"]
                and all(regs[k] == after[k] for k in
                        ("sp", "x20", "x21", "x22", "x23", "x25", "x26", "x27")), "MAC preserved context")
        require(regs["x2"] == regs["x23"] == image and
                regs["x1"] == regs["x25"] == regs["sp"]+0x120 and
                regs["x0"] == regs["x20"] and kernel_range(regs["x0"], 1, 8)
                and regs["x21"] == 0x100000c, "MAC image_params or blob arguments")
        vnodes.append(regs["x0"])
        offset, allocation = SIGNATURE[path]
        require((regs["x26"], regs["x27"]) == (offset, allocation), "LC_CODE_SIGNATURE")
        info = dict(cpu_subtype="0x80000002", file_sha256=restore_code.FILES[path][3],
                    code_directory_sha256=DIRECTORY[path], signature_offset=offset,
                    signature_allocation=allocation)
        if profiles is not None:
            require(all(profiles[path].get(k) == v for k, v in info.items()), "APFS signature profile")
        files[path] = dict(info, stage=name, x26_rsp_hmp_match=True, x27_hmp_pair_match=True)
    require(vnodes[0] != vnodes[1], "expected distinct vnodes")
    return dict(same_image_params_at_both_mac_checks_and_panic=True, distinct_vnodes=True,
                apfs_reparsed=profiles is not None, files=files)
