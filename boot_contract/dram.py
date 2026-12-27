"""Validate the actual arm_init DRAM loads against saved ADTs and an opt-in fix."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile

from board_entry_memory.check import need, sealed
from boot_contract import host

SOURCE = "osfmk/arm/arm_init.c"
PATCH = host.HERE/"dram-alignment.patch"
PATCHED = "3865547a7f7464f2a640de3d81aa87a014c41e8ef6c35bd8185c308f6bbd270e"


def stage(work, updated):
    host.secure_dt_host(work)
    path = work/SOURCE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(sealed(host.XNU/SOURCE, host.PINS[SOURCE]))
    if updated:
        subprocess.run(["git", "apply", "--whitespace=error", PATCH], cwd=work, check=True, timeout=5)
    lines = sealed(path, PATCHED if updated else host.PINS[SOURCE]).splitlines(True)
    block = b"".join(lines[564:(585 if updated else 582)])
    need(block.endswith(b"pmap_first_pnum = (ppnum_t)atop(gDramBase);\n"), "DRAM fragment end")
    (work/"dram.inc").write_bytes(b'#line 565 "arm_init.c"\n'+block)


def compile_readers(work):
    for mode in ("original", "patched"):
        stage(work, updated=mode == "patched")
        host.compile_test(work, *host.SAN, host.HERE/"dram.c", "-o", mode)
        host.compile_test(work, "--target="+host.DARWIN, "-ffreestanding", "-DFREESTANDING",
                          "-mstrict-align", "-c", host.HERE/"dram.c", "-o", mode+".o")


def run(work, tree, *, original=False, reject=None):
    proc = subprocess.run([work/("original" if original else "patched")], input=tree,
                          capture_output=True, timeout=5)
    if reject == "unaligned":
        line = proc.stderr.splitlines()[0] if proc.stderr else b""
        need(original and proc.returncode != 0 and not proc.stdout and
             re.fullmatch(rb"arm_init.c:58[01]:\d+: runtime error: load of misaligned address 0x[0-9a-f]+ "
                          rb"for type 'const unsigned long', which requires 8 byte alignment", line),
             "expected original DRAM alignment diagnostic")
        return line.split(b":", 2)[1].decode("ascii")
    if reject:
        need(not original and proc.returncode == 3 and not proc.stdout and
             proc.stderr == f"read_dram: Missing or invalid '{reject}' entry in the 'chosen' DT node\n".encode(),
             "expected DRAM width rejection")
        return
    need(proc.returncode == 0 and not proc.stderr, "DRAM reader failed")
    base, size, pnum, at_base, at_size = map(int, proc.stdout.split())
    need(base >> 12 == pnum and at_base % 4 == at_size % 4 == 0, "inconsistent DRAM result")
    return base, size, at_base, at_size


def audit(folder):
    from boot_contract import chosen
    observations = {}
    with tempfile.TemporaryDirectory(prefix="opd-dram-") as tmp:
        work = Path(tmp).resolve()
        compile_readers(work)
        for name, pin in (chosen.CONTROL, *host.RECOVERY.values()):
            path = folder/name
            report = json.loads(sealed(path/"result.json", pin))
            def get(file):
                return sealed(path/file, report["files"][file])
            tree = get("qemu.adt")
            va = int(json.loads(get("layout.json"))["adt_va"], 16)
            chosen.secure_dt(get, va, len(tree))
            need(report["adt_va_sha256"] == sha256(tree).hexdigest() and report["secure_dt_input_match"]
                 and va % 8 == 0 and run(work, tree, original=True, reject="unaligned") == "580",
                 "unexpected original alignment")
            base, size, start, end = run(work, tree)
            need((start, end) == (628, 672) and base == int(report["_gDramBase"], 16) == 1 << 30
                 and size == int(report["_gDramSize"], 16) == 4 << 30, "guest DRAM values drift")
            observations[name] = dict(dram_base=hex(base), dram_size=hex(size),
                                      base_value_va=hex(va+start), size_value_va=hex(va+end),
                                      original_host_ubsan="misaligned load at arm_init.c:580",
                                      patched_matches_saved_guest=True)
    return dict(scope="Host fragment execution and freestanding arm64e object compilation",
                patch_sha256=sha256(PATCH.read_bytes()).hexdigest(), patched_source_sha256=PATCHED,
                observations=observations, frozen_kernel_changed=False, physical_handoff="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain-root", type=Path, default=host.ROOT/"chain")
    options = parser.parse_args()
    print(json.dumps(audit(options.chain_root), sort_keys=True, indent=2))
