"""Compare the user's local gen80200 hashes and check the upstream GMU plan in memory."""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from board_evidence import HERE, REF, DT, PINS, check, file_blob


def adreno_blob(rel, expected):
    repo = HERE.parents[1] / "m1-work/peripherals/cache/Adreno740"
    commit = PINS["sources"]["Adreno740"]["commit"]
    env = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="")
    data = subprocess.check_output(["git", "-C", repo, "show", f"{commit}:{rel}"], env=env)
    check(hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() == expected, rel)
    return data.decode()


def main():
    pkg = REF / "canoe-kernel/board/opd2511/package"
    src = pkg / "adreno840"
    builder = pkg / "build-iceland-adreno840.py"
    check(file_blob(builder) == "9151d37a1952030f70960adcdbb93830e6b8bdf7", "package builder")
    fw_map, = [ast.literal_eval(node.value) for node in ast.parse(builder.read_text()).body
               if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "EXPECTED_FIRMWARE"]
    for relative in ("IcelandGmu.h", "NativeAdrenoGpuContext.h", "IcelandGpuPower.cpp"):
        check(file_blob(src / relative) == PINS["board"]["adreno840/" + relative], relative)
    parser = src / "IcelandGmu.c"
    check(file_blob(parser) == "f672b5d6f10b91d46301f23938adb5bc2456ef03", "GMU planner")
    board = (src / "NativeAdrenoGpuContext.h").read_text()
    fwroot = DT.parent / "vendor-fw/gpu-fw"
    results = {}
    for name, expected in fw_map.values():
        data = (fwroot / name).read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        row = dict(file_sha256=actual, opd2513_pin=expected, same=actual == expected, bytes=len(data))
        if name == "gen80200_gmu.bin":
            check(actual == "95c6774eb42e883a45da2f07192d86cb2ba1aefc7839df3657ab151b67e7cdb1", "new GMU sample")
            gmu = data
        elif name.endswith(".fw"):
            unit = name.split("_")[1].split(".")[0].capitalize()
            size = int(re.search(rf"Gpu{unit}Bytes=(0x[0-9a-f]+)", board)[1], 16)
            check(4 < len(data) <= size + 4, "buffer size")
            row.update(capacity=size, copied_bytes=len(data) - 4)
        results[name] = row
    check(len(results) == 4, "firmware list drift")
    memory = adreno_blob("NativeAdrenoGmuMemory.cpp", "29b38d70660434634d021dbeb3a303ac7ad8865e")
    memory_h = adreno_blob("NativeAdrenoGmuMemory.h", "0c47cdfdcd6cb4062553a7931c86a4cf1b4a6099")
    caller = adreno_blob("NativeAdrenoGmuContext.cpp", "54a6ab6b42ce5ff16e1cfdff589cfd30c44b5ee1")
    check("gmu_.allocate(NativeAdrenoGmuDefaultSizes()," in caller, "allocator")
    icache, dummy = re.search(r"return \{(0x[a-f0-9]+),(0x[a-f0-9]+),", memory).groups()
    ciova, diova = re.search(r"GmuIcacheIova=(0x[a-f0-9]+), GmuUncachedBase=(0x[a-f0-9]+)", memory_h).groups()
    sizes = dict(ICACHE_BYTES=icache, DUMMY_BYTES=dummy, ICACHE_IOVA=ciova, DUMMY_IOVA=diova, GMU_LENGTH=len(gmu))
    with tempfile.TemporaryDirectory(dir=HERE) as temp:
        exe = Path(temp) / "test"
        (Path(temp) / "sizes.h").write_text("".join(f"#define {k} {v}\n" for k, v in sizes.items()))
        subprocess.run(["clang-22", "-std=c11", "-Wall", "-Wextra", "-Werror", "-ffunction-sections",
                        "-Wl,--gc-sections", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                        "-I", temp, "-I", src, HERE / "gpu_plan_test.c", parser, "-o", exe], check=True)
        names = subprocess.check_output(["nm", "-g", "--defined-only", "-j", exe], text=True).splitlines()
        check({s for s in names if s.startswith("igm_")} == {"igm_plan"}, "GMU planner isolation")
        plan = json.loads(subprocess.check_output([exe], input=gmu))
    print(json.dumps(dict(inputs=results, gmu_plan=plan, package_compatible=all(row["same"] for row in results.values()),
                          hardware="HOLD", firmware_qualified=False), indent=2))


if __name__ == "__main__":
    main()
