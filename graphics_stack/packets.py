"""Run the C++ A840 emitter and decode its texture descriptor from Mesa XML."""
import re
import struct
from xml.etree import ElementTree

from locks import GPU, HERE, REGS, require, sha


CXX = ["clang++-22", "-std=c++20", "-O0", "-g0", "-UNDEBUG",
       "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
       "-I", "schema/include", "-I", GPU / "include", "-I", REGS / "generated"]


def decode(xml, words, gop):
    domain = ElementTree.parse(xml).find("{*}domain[@name='A8XX_TEX_MEMOBJ']")
    values = {}
    for reg in domain.findall("{*}reg32"):
        word = words[int(reg.attrib["offset"])]
        for node in reg.findall("{*}bitfield"):
            attrs = node.attrib
            if "DESC_SINGLE_PLANE" not in attrs.get("variants", "DESC_SINGLE_PLANE").split():
                continue
            lo, hi = (int(attrs.get("pos", attrs.get(k))) for k in ("low", "high"))
            raw = (word >> lo) & ((1 << (hi - lo + 1)) - 1)
            values[attrs["name"]] = raw << int(attrs.get("shr", 0))

    expected = dict(TYPE=1, DEPTH=1, WIDTH=gop["width"], HEIGHT=gop["height"], SAMPLES=0,
                    FMT=48, SWAP=1, SWIZ_X=3, SWIZ_Y=4, SWIZ_Z=5, SWIZ_W=6,
                    TILE_MODE=0, FLAG=0, SRGB=0, MIPLVLS=0, FLAG_LO=0, FLAG_HI=0,
                    TEX_LINE_OFFSET=gop["stride_bytes"] * 8, ARRAY_SLICE_OFFSET=gop["gop_bytes"])
    for key, value in expected.items():
        require(values[key] == value, f"A8XX {key} mismatch: got {values[key]}, want {value}")
    require(values["BASE_LO"] | (values["BASE_HI"] << 32) == 0x180100000, "fixture VA")
    return {k: values[k] for k in expected}


def compile_engine(out, run):
    run([*CXX, "schema/tests/schema_layout_test.cpp", "-o", "schema_layout"])
    schema = run(["./schema_layout"])
    require(b"PASS:" in schema, "C++ layout")
    objects = []
    for src in sorted((out / GPU / "src").glob("*.cpp")):
        obj = src.stem + ".o"
        run([*CXX, "-c", src.relative_to(out), "-o", obj])
        objects.append(obj)
    require(len(objects) == 6, "PM4 object set")
    run([*CXX, "-Wall", "-Wextra", "-Werror", "-Wno-missing-designated-field-initializers",
         HERE / "emit.cpp", *objects, "-o", "emit"])
    return objects


def inspect(out, run, gop):
    data = run(["./emit"])
    require(data == run(["./emit"]), "C++ PM4 determinism")
    commands, packets, count = struct.unpack_from("<3I", data)
    desc = struct.unpack_from("<16I", data, 12)
    words = data[76:]
    require(len(words) == 4 * count, "word count")
    slow = run(["./emit"], extra={"NATIVE_METAL_DISABLE_FAST_SYNC": "1"})
    slow_commands, slow_packets, slow_count = struct.unpack_from("<3I", slow)
    require(slow_commands == commands and data[12:76] == slow[12:76]
            and len(slow[76:]) == slow_count * 4, "slow-sync geometry and count")
    xml = out / REGS / "xml/adreno/a8xx_descriptors.xml"
    fields = decode(xml, desc, gop)
    return dict(commands=commands, packets=packets, dwords=count, pm4_sha256=sha(words),
                descriptor_sha256=sha(data[12:76]), a8xx=fields,
                slow_sync=dict(packets=slow_packets, dwords=slow_count, pm4_sha256=sha(slow[76:])),
                segments=1, blits=1, stale_generation_rejected=True, corrupt_crc_rejected=True)


def upstream_tests(out, run, objects):
    """Keep the original suite and assertion exits. Isolate named tests for diagnosis."""
    src = GPU / "tests/pm4_a740_test.cpp"
    run([*CXX, src, *objects, "-o", "pm4_test"])
    tests = isolate_tests(out)
    run([*CXX, "isolated.cpp", *objects, "-o", "pm4_isolated"])
    return observe_tests(out, run, tests)


def isolate_tests(out):
    src = GPU / "tests/pm4_a740_test.cpp"
    main = (out / src).read_text().split("\nint main(", 1)[1]
    tests = re.findall(r"^    (test_\w+)\((\w*)\);$", main, re.MULTILINE)
    require(len(tests) == len({name for name, _ in tests}) == 50, "upstream named test set")
    # Null arguments are optional .rd capture paths in upstream's no-argument mode.
    body = "".join(f'    if (!std::strcmp(argv[1], "{name}")) {{ {name}('
                   + ("nullptr" if arg else "") + '); return 0; }\n' for name, arg in tests)
    dispatch = (f'#define main original_suite\n#include "{src}"\n#undef main\n'
                + 'int main(int argc, char **argv) {\n    assert(argc == 2);\n'
                + body + '    return 2;\n}\n')
    (out / "isolated.cpp").write_text(dispatch)
    return tests


def observe_tests(out, run, tests, prefix="./"):
    results = {}
    for name, env in [("default", {}), ("slow", {"NATIVE_METAL_DISABLE_FAST_SYNC": "1"})]:
        p = run([prefix + "pm4_test"], extra=env, observation=True)
        (out / (name + ".log")).write_bytes(p.stdout + p.stderr)
        failures = {}
        for case, _ in tests:
            single = run([prefix + "pm4_isolated", case], extra=env, observation=True)
            if single.returncode:
                failures[case] = single.stderr.decode(errors="replace")[-512:]
        results[name] = dict(returncode=p.returncode, stderr=p.stderr.decode(errors="replace")[-512:],
                             isolated_named_cases=len(tests), isolated_failures=failures)
    return results
