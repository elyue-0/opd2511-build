"""Offline regression for six ArmVirt capture profiles. No guest or device I/O."""
import argparse
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from chain.verify_saved import verify
from entry import check

# Each profile gets at least one late-stage rejection after replaying the original.
CASES = {
    "baseline": {"abort": "panic stack disagrees", "poc": "entry instruction coverage"},
    "volatile": {"bank": "CHRP image differs from initial ADT", "format": "unexpected volatile panic"},
    "grouped": {"assertion": "VM assertion site", "hint": "unexpected contiguous group"},
    "native19": {"page": "live XNU segment metadata", "counter": "counter input mismatch"},
    "scaled24": {"terminal": "unexpected BSD stop metadata", "guest": "VM configuration"},
    "cpu": {"stack": "ArmCpu trace drift", "gic": "ArmCpu trace drift",
            "shared": "ArmCpu return receiver", "duplicate": "inconsistent physical reads"},
}


def read(folder, name):
    return json.loads((folder/name).read_bytes())


def profile(r):
    if "cpu_trace" in r:
        return "cpu"
    if "page_trace" in r:
        return "grouped" if r["page_trace"]["use_contiguous_hint"] else r["timebase"]
    return "volatile" if "volatile_platform" in r else "baseline"


def mutate(work, case):
    report = read(work, "result.json")

    def save(name, value):
        data = value if isinstance(value, bytes) else json.dumps(value).encode()
        (work/name).write_bytes(data)
        report["files"][name] = sha256(data).hexdigest()

    def flip(name, field):
        table = read(work, name)
        item = table["reads"][field]
        raw = bytearray.fromhex(item["raw"])
        raw[0] ^= 1
        item.update(raw=raw.hex(), sha256=sha256(raw).hexdigest())
        save(name, table)

    if case in ("abort", "format", "assertion", "terminal"):
        late = report["advance"]
        if case == "abort":
            late["panic"]["direct_bl"] = not late["panic"]["direct_bl"]
        elif case == "format":
            late["abort_instruction"] = "100040f9"
        elif case == "assertion":
            late["abort_instruction"] = "00000000"
        else:
            late["reason"] = "Kernel data abort."
        save("advance.json", late)
    elif case == "poc":
        frames = read(work, "poc-stops.json")
        # Lose an interior cache line, keeping QMP/RSP mutually consistent.
        del frames[6]
        save("poc-stops.json", frames)
    elif case == "bank":
        flip("chrp_image-translations.json", "platform.chrp")
    elif case == "hint":
        name = "_arm_vm_prot_finalize-translations.json"
        table = read(work, name)
        leaf = table["reads"]["mapping.page7"]["pages"][0]["path"][-1]
        leaf[1] = hex(int(leaf[1], 16) ^ (1 << 52))
        save(name, table)
    elif case == "page":
        flip("vm_finalize_ret-translations.json", "mapping._use_contiguous_hint")
    elif case == "counter":
        layout = read(work, "layout.json")
        report["cntfrq_hz"] = layout["cntfrq"] = 24_000_000
        save("layout.json", layout)
    elif case == "guest":
        args = read(work, "args.json")
        args[args.index("-smp")+1] = "2"
        save("args.json", args)
    elif case in ("stack", "shared"):
        # Both register sources agree. For the shared caller, even the summary is
        # rewritten. The saved callee-preserved receiver must still implicate
        # the other service, despite the forged SP.
        name = "cpu_start_ret" if case == "shared" else "cpu_map_ret"
        row = read(work, name+".json")
        start = read(work, "__ZN6ArmCpu5startEP9IOService.json")
        sp = start["sp"]
        check(sp != row["sp"] and int(row["x0"],16) == 1, "requires distinct return stacks")
        if case == "shared":
            check(start["x20"] != row["x20"], "requires a shared caller and distinct receiver")
            trace = report["cpu_trace"]
            trace["events"][name].update(same_sp=True, w0=1)
            trace["status"]["cpu_start"] = "ok"
        row["sp"] = sp
        hmp = (work/(name+".txt")).read_bytes()
        changed, count = re.subn(rb"\bSP=[0-9a-fA-F]+", b"SP="+sp[2:].encode(), hmp)
        check(count == 1, "ambiguous QMP stack")
        save(name+".json", row)
        save(name+".txt", changed)
    elif case == "gic":
        flip("cpu_map_ret-translations.json", "cpu.gic_ready")
    elif case == "duplicate":
        name = "_bsd_init-translations.json"
        rows = read(work, name)["reads"]
        cpu, timer = rows["cpu.gic_ready"], rows["timer._armcpu_gic_ready"]
        check(cpu["pages"] == timer["pages"] and cpu["raw"] == timer["raw"] == "00000000",
              "requires duplicate ready observations")
        flip(name, "cpu.gic_ready")
        report["cpu_trace"]["events"]["_bsd_init"]["driver"]["gic_ready"] = 1
    else:
        raise ValueError(case)
    (work/"result.json").write_text(json.dumps(report))


def run(args):
    folder, kernel, expected = args
    key = profile(read(folder, "result.json"))
    verify(folder, kernel, expected)
    for case, reason in CASES[key].items():
        with TemporaryDirectory() as temp:
            work = Path(temp)
            for src in folder.iterdir():
                if src.is_file() and not src.is_symlink():
                    shutil.copyfile(src, work/src.name)
            mutate(work, case)
            try:
                verify(work, kernel, expected)
            except ValueError as exc:
                if str(exc) != reason:
                    raise
            else:
                raise ValueError("accepted inconsistent capture "+case)
            print("rejected", key, case, reason, flush=True)
    return key


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folders", nargs="+", type=Path)
    cli.add_argument("--kernel", type=Path, required=True)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--jobs", type=int, choices=(1, 2), default=2)
    opt = cli.parse_args()
    with ProcessPoolExecutor(max_workers=opt.jobs) as workers:
        done = list(workers.map(run, [(p, opt.kernel, opt.sha256) for p in opt.folders]))
    print("verified", len(done), "captures, rejected", sum(len(CASES[k]) for k in done), "mutations")
