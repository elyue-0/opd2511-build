"""Replay real panic arguments and reject mutations after input authentication.

Run with python3 -B -m pid1_trace.test_reason [--chain PATH]. No guest starts.
The complete page-table replay remains the job of chain/verify_saved.py.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from . import reason
from .exec_context import observe_exec
from .historical import ROOT, sealed, prelink

FRESH = {
    "test-6_b7wuta": "3d1bda079700e098fd9a370cb9855b2baab1b284c2f3166a85b7c422c9584578",
}


def check(ok, why):
    if not ok:
        raise AssertionError(why)


class Reads:
    """Restrict the decoder to exactly the pid1.* fields of this capture."""
    def __init__(self, fields, mutation):
        self.fields = fields.copy()
        self.mutation = mutation

    def read(self, va, size, name):
        item = self.fields.pop(name)
        raw = bytes.fromhex(item["raw"])
        check(len(raw) == size and int(item["pages"][0]["va"], 16) == va
              and sha256(raw).hexdigest() == item["sha256"], "wrong VA, size or digest " + name)
        if name in self.mutation:
            copy = bytearray(raw)
            copy[self.mutation[name]] ^= 1
            return bytes(copy)
        return raw


def controls(folder, digest):
    report = json.loads(sealed(folder / "result.json", digest))
    check(report["kernel_sha256"] == prelink.COMPRESSED[0] and
          report["root_follow"]["stop"] == "_panic" and report["boot_demonstrated"] is False
          and report["physical_handoff"] == "HOLD", "capture scope")

    def raw(name):
        return sealed(folder / name, report["files"][name])

    regs = {k: int(v, 16) for k, v in json.loads(raw("_panic.json")).items()}
    symbols = {"_panic": int(json.loads(raw("symbols.json"))["_panic"], 16)}
    hmp = raw("_panic.txt").decode("ascii")
    lookup_sp = int(json.loads(raw("init_fallback.json"))["sp"], 16)
    records = json.loads(raw("_panic-translations.json"))["reads"]
    fields = {k: v for k, v in records.items() if k.startswith("pid1.")}
    row = report["root_follow"]["samples"]["_panic"]["trust"]

    def observe(*, mutation=None, registers=regs, text=hmp, sp=lookup_sp, syms=symbols):
        mem = Reads(fields, mutation or {})
        decoded = reason.observe(mem, registers, syms)
        hmp_view = reason.from_hmp(text, registers, syms)
        reason.require(dict(decoded, evidence=hmp_view["evidence"]) == hmp_view, "HMP mismatch")
        details = observe_exec(mem, registers, sp)
        reason.require(decoded == row["reason"] and details == row["exec"], "report drift")
        check(not mem.fields, "unconsumed reads")
        return decoded, details

    decoded, details = observe()
    check(decoded["namespace"] == 9 and decoded["code"] == 8 and
          not decoded["cs_killed_marker"] and not decoded["description_present"] and
          details["ip_mac_return"] == 1 and details["ip_cs_error_present"] is True and
          details["frame_bytes"] == 0x2f0, "unexpected denial")
    count = 0

    def rejected(expected, **options):
        nonlocal count
        try:
            observe(**options)
        except ValueError as exc:
            check(str(exc) == "PID 1 panic: " + expected, "unexpected rejection " + str(exc))
            count += 1
        else:
            raise AssertionError("accepted control " + expected)

    rejected("unexpected panic site", syms={"_panic": reason.PANIC + 4})
    for key in ("pc", "x30", "x0"):
        rejected("unexpected panic site", registers=dict(regs, **{key: regs[key] + 4}))
    for key, value, why in (("sp", regs["sp"] + 8, "EL1 stack"), ("cpsr", 0, "EL1 stack"),
                            ("x20", 0x1000, "reason address"), ("x20", (1 << 64)-8, "reason address"),
                            ("x22", 1, "string pointer class"), ("x21", 2, "string pointer class")):
        rejected(why, registers=dict(regs, **{key: value}))
    rejected("HMP register X11", text=hmp + "\nX11=0000000000000009")
    rejected("HMP register X09", text=hmp.replace("X09=", "Z09="))
    rejected("HMP mismatch", text=hmp.replace("X09=0000000000000008", "X09=0000000000000009"))
    rejected("HMP drift X26", registers=dict(regs, x26=0))
    rejected("exec stack extent", sp=lookup_sp + 16)
    for index, why in ((0, "string selectors"), (8, "CS_KILLED selector"),
                       (16, "os_reason and stack disagree"), (20, "namespace not zero extended"),
                       (24, "os_reason and stack disagree"), (32, "string selectors")):
        rejected(why, mutation={"pid1.arguments": index})
    for name, why in {
        "callsite": "unreviewed vararg setup", "format": "format drift",
        "namespace": "os_reason and stack disagree", "code": "os_reason and stack disagree",
        **{"fp" + str(i): "exec frame" for i in range(4)},
        "imgp": "image_params pointer", "imgp_again": "image_params pointer",
        "proc": "process identity", "proc_again": "process identity",
        "kill_reason": "signal reason identity", "ip_flags": "unexpected spawn or image flags",
        "ip_mac_return": "MAC result drift", "signal_errno": "signalling errno drift",
    }.items():
        rejected(why, mutation={"pid1." + name: 0})
    # A corrupt but internally matching object and stack must still disagree
    # with independently recorded HMP registers.
    rejected("HMP mismatch", mutation={"pid1.arguments": 24, "pid1.code": 0})
    check(observe() == (decoded, details), "baseline affected by controls")
    return dict(capture=folder.name, result_sha256=digest, reads=len(fields),
                rejected=count, reason=decoded, exec=details)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--chain", type=Path, default=ROOT / "chain")
    args = cli.parse_args()
    print(json.dumps([controls(args.chain / n, d) for n, d in FRESH.items()], indent=2))
