"""Trace only the original exec argument-block layout in the two closed EL1 captures."""
from hashlib import sha256
import json
import struct

from . import historical, identity, trace_pair as pair
from .entry_profile import LAUNCHD
from .reason import kernel_range, require

INIT = "_load_init_program"
PATH = "_load_init_program_at_path"
EXEC = "___mac_execve"
PREFIXES = {
    INIT: (0x1a4, "42e798110150112612068056d3c9e0bc9fe8419cf6dcb1f642c55713067fbec5"),
    PATH: (0x128, "e2083fe303e92bc5fe29b16e1c15dbe13ad1988415ae2d184d686c3dbc175a42"),
    EXEC: (0xc4, "6c8e34f79c22b58a7cc42fedf83eb4a9b6dff31d03ba76711dbb876aac5ea95d"),
}


def shape(caller, block, copies):
    """Exact instructions for this fileset. BL destinations are checked by historical.image."""
    require(caller == (0xf94017e1, 0xaa1303e0, 0xaa1403e2), "fallback argument registers")
    # STP X20,X21,[SP,#56] and STP XZR,XZR,[SP,#72]. ADD X1,SP,#56 sets the
    # argument block. The first zero is offset +16 from this base.
    require(block == (0xa903d7f4, 0xa904ffff, 0x9100e3e1, 0xaa1303e0), "exec argument block")
    # X23 is the argument block. X19 is image_params. Copy two 8-byte fields.
    require(copies == (0xf94006ea, 0xf900066a, 0xf9400aea, 0xf9000a6a), "exec field copies")
    return dict(block_sp_offset=56, argp_offset=8, envp_offset=16, envp_input_null=True,
                image_params_envv_offset=16, input_copied_by_kernel=True)


def compiled(data, symbols):
    prefixes = {}
    for name, (size, digest) in PREFIXES.items():
        start = symbols[name]-historical.LINK
        code = data[start:start+size]
        require(start >= 0 and len(code) == size and sha256(code).hexdigest() == digest,
                "unreviewed argument ABI " + name)
        prefixes[name] = code
    require(struct.unpack_from("<I", prefixes[EXEC], 0x24)[0] == 0xaa0103f7, "preserve argument block")
    require(struct.unpack_from("<I", prefixes[EXEC], 0x58)[0] == 0xaa0003f3, "image_params base")
    return shape(struct.unpack_from("<3I", prefixes[INIT], 0x194),
                 struct.unpack_from("<4I", prefixes[PATH], 0x114),
                 struct.unpack_from("<4I", prefixes[EXEC], 0x70))


def observed(c, symbols):
    """Require the cross-checked EL1 caller. No argument pointer or user memory is followed."""
    regs = {k: int(v, 16) for k, v in c.read("init_fallback").items()}
    hmp = c.files["init_fallback.txt"].decode("ascii")
    for name in ("pc", "sp", "cpsr", "x0", "x1", "x2", "x3", "x20", "x30"):
        require(regs[name] == identity.hmp_value(hmp, name), "fallback HMP disagreement " + name)
    item = c.report["root_follow"]["samples"]["init_fallback"]["init"]
    require(regs["pc"] == symbols[PATH] and regs["cpsr"] & 31 in (4, 5)
            and regs["x30"] == symbols[INIT]+0x1a4 == int(item["return_pc"], 16)
            and regs["sp"] == int(item["entry_sp"], 16)
            and item["path"] == LAUNCHD and item["el0_observed"] is False, "fallback site")
    first = c.read("init_path")
    require(kernel_range(regs["x0"], 1) and regs["x0"] == identity.hmp_value(hmp, "x19")
            == int(first["x0"], 16) and regs["x1"] == int(first["x1"], 16), "caller context")
    reads = c.read("init_fallback-translations")["reads"]
    path = reads["init.path"]
    require(kernel_range(regs["x2"], 14) and regs["x2"] == regs["x20"] == int(path["pages"][0]["va"], 16)
            and bytes.fromhex(path["raw"]) == LAUNCHD.encode("ascii")+b"\0", "path evidence")
    require(regs["x3"] != 0, "unexpected historical X3")
    # Caller and panic proc addresses differ across exec. No proc is opened or dereferenced.
    require(regs["x0"] != int(c.read("_panic")["x24"], 16), "unexpected proc identity")
    return dict(path=LAUNCHD, hmp_rsp_match=True, x3_nonzero_at_entry=True,
                proc_address_differs_at_panic=True)


def review():
    prior = pair.review()
    require(prior["kernel_sha256"] == pair.KC and prior["pid1"]["stable_stops"] == 18
            and prior["user_pages_read"] is False and prior["el0_observed"] is False,
            "two sealed EL1 denials required")
    data, symbols, _ = historical.image(pair.KERNEL)
    abi = compiled(data, symbols)
    stops = [observed(pair.load(pin), symbols) for pin in pair.PINS]
    require(stops[0] == stops[1], "fallback entry disagreement")
    return dict(scope="Sealed EL1 fallback entry and pinned kernel ABI only",
                result_sha256=[p[1] for p in pair.PINS], kernel_sha256=pair.KC,
                stable_projection_sha256=prior["pid1"]["stable_projection_sha256"],
                observed_at_both=stops[0], static_call_contract=abi,
                direct_observation_of_exec_block=False,
                delivered_environment=None, argv_count=None, env_count=None, apple_count=None,
                user_pages_read=False, el0_observed=False, boot_demonstrated=False)


if __name__ == "__main__":
    print(json.dumps(review(), indent=2, sort_keys=True))
