"""Exercise the checked XNU clock code on the host. No privileged instructions."""
from pathlib import Path
import hashlib
import re
import subprocess

HERE = Path(__file__).resolve().parent


def compile_pe(pe, work):
    # All source files and line ranges are pinned by audit.py before extraction.
    host = (HERE.parent / "adt/host-check.c").read_bytes().split(b"_Static_assert", 1)[0]
    if hashlib.sha256(host).hexdigest() != "9315f876658764eeff8de6adaa97faeb47da00e73d913999d7e2a98996c56938":
        raise ValueError("SecureDT host preamble changed")
    (work / "secure_dt_host.inc").write_bytes(host)
    for name in ("gen/device_tree.c", "pexpert/device_tree.h", "pexpert/arm64/boot.h"):
        contents = (pe / name).read_text()
        (work / Path(name).name).write_text(re.sub(r"^#include .*$", "", contents, flags=re.M))
    header = (pe / "pexpert/pexpert.h").read_text()
    (work / "clock_info.h").write_text(header[header.index("struct clock_frequency_info_t {"):
                                              header.index("struct timebase_freq_t {")])
    source = (pe / "arm/pe_identify_machine.c").read_text().splitlines(keepends=True)
    (work / "identify.inc").write_text('#line 16 "pe_identify_machine.c"\n' + "".join(source[15:226]))
    ml = (pe.parent / "osfmk/arm64/machine_routines.c").read_text().splitlines(keepends=True)
    (work / "cpu_props.inc").write_text(
        '#line 1088 "machine_routines.c"\n' + "".join(ml[1087:1114]) +
        '#line 1135 "machine_routines.c"\n' + "".join(ml[1134:1150]))
    output = work / "pe_check"
    subprocess.run(["clang-22", "-std=gnu11", "-Werror", "-O1", "-I", str(work),
                    "-fsanitize=integer-divide-by-zero", "-fno-sanitize-recover=all",
                    str(HERE / "pe_check.c"), "-o", str(output)], check=True)
    return output


def verify_pe(pe, work, reference, synthetic, hz):
    exe = compile_pe(pe, work)

    def run(blob):
        return subprocess.run([str(exe), str(hz), str(len(blob))], input=blob,
                              capture_output=True, timeout=5)

    good = run(synthetic)
    good.check_returncode()
    if good.stdout.split() != b"96000000 384000000 24000000 5 4".split():
        raise ValueError("Unexpected synthetic clock conversion")
    bad = run(reference)
    error = bad.stderr.decode().splitlines()
    if bad.returncode == 0 or not error or not re.search(
            r"pe_identify_machine.c:198:\d+: runtime error: division by zero", error[0]):
        raise ValueError(f"Expected host division-by-zero diagnostic, received {bad.returncode} {error}")
    return {"reference_ubsan": error[0], "synthetic_control": "PE clock calculation and 5/4 scale verified"}
