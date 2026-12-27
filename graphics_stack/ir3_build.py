"""Private, offline Mesa and NativeMetal compiler builds. Never build a device driver."""
from concurrent.futures import ThreadPoolExecutor
import fcntl
import importlib.metadata
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

from air_profile import apply_air_overlay
from ir3_source import check
from ir3_pass import stage_pass
from locks import AIR, HERE, PINS, require, sha, verified

LOCAL = {
    "cpp/air-to-nir/include/air_to_nir/air_cache_cabi.h": "96a8599b55c74b260e85e3f679e9aa57f3a8f5d26073fa00999a4df3e2051697",
    "cpp/air-to-nir/include/air_to_nir/air_to_nir.hpp": "6c7d63686f893f73990f9b3fbdb746a0b06894f2963e142d8f6c92fa9986ce1f",
    "cpp/air-to-nir/src/air_to_nir_internal.hpp": "1250fc5040feb288f14ba2e044a5488b27c0ba2c5551a90d3c59b4cc04f6bea4",
    "cpp/air-to-nir/src/ir3_pipeline.cpp": "8567caf281d94d7c8ebbce8be1d355f55354eb837500db6877eaa8402850786f"
}
EXTRA = {
    "cpp/air-to-nir/src/air_cache.cpp": "2c2a599663d131aff25de2705a521ff4a938d7edd3d12953f7efe9895dcb4a63",
    "cpp/air-to-nir/src/air_to_nir.cpp": "c9765920dd47caaa539a10bd11c02e1f4c7943e6b3657b871478efd711695d80",
}
OPTIONS = [
    "--wrap-mode=nofallback", "--buildtype=plain", "-Db_ndebug=false",
    # tools=freedreno alone selects nir_stub.c on this revision. Request real
    # NIR at configure time, then constrain Ninja to the three IR3 executables.
    "-Dplatforms=[]", "-Dgallium-drivers=softpipe", "-Dvulkan-drivers=[]", "-Dopengl=true",
    "-Dglx=disabled", "-Dgles1=disabled", "-Dgles2=disabled", "-Dgbm=disabled",
    "-Degl=disabled", "-Dlibunwind=disabled", "-Dllvm=disabled", "-Dshader-cache=disabled",
    "-Dzstd=disabled", "-Dxmlconfig=disabled", "-Dspirv-tools=disabled",
    "-Dtools=freedreno", "-Dbuild-tests=false",
]
DECODER = "src/freedreno/isa/ir3-disasm"
UPSTREAM = ["src/freedreno/ir3/ir3_disasm", "src/freedreno/ir3/ir3_delay_test", DECODER]
LIBS = [
    "freedreno/ir3/libfreedreno_ir3.a", "freedreno/isa/libir3encode.a",
    "freedreno/isa/libir3decode.a", "freedreno/common/libfreedreno_common.a",
    "compiler/nir/libnir.a", "compiler/isaspec/libisaspec.a", "compiler/libcompiler.a",
    "util/libmesa_util.a", "c11/impl/libmesa_util_c11.a", "util/libmesa_util_simd.a",
    "util/blake3/libblake3.a", "util/libmesa_util_clflush.a", "util/libmesa_util_clflushopt.a",
]
CXX = ["clang++-22", "-std=c++20", "-O0", "-g0", "-UNDEBUG", "-DNM_AIR_HAS_MESA=1", "-DHAVE_GFX_COMPUTE=1",
       "-DHAVE_FUNC_ATTRIBUTE_PACKED=1", "-DMESA_DEBUG=0", "-DHAVE_PTHREAD=1",
       "-DUTIL_ARCH_LITTLE_ENDIAN=1", "-DUTIL_ARCH_BIG_ENDIAN=0", "-DHAVE_TIMESPEC_GET=1",
       "-DHAVE_STRUCT_TIMESPEC=1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]


def digest(record):
    return sha(json.dumps(record, sort_keys=True).encode())


def freeze(path, data):
    """Never update an existing cache entry under the same name."""
    if not path.exists():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(data)
    require(path.is_file() and path.read_bytes() == data, f"cache drift in {path}")


def command_log(out, meson):
    env = {"HOME": str(out), "PATH": f"{meson.parent}:/usr/bin:/bin",
           "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0",
           "CC": "clang-22", "CXX": "clang++-22", "PYTHONPATH": os.getenv("PYTHONPATH", "")}

    def run(args, *, cwd=out, reject=None):
        argv = [os.fspath(e) for e in args]
        with (out / "build.log").open("ab") as log:
            log.write((f"> [{cwd}] " + shlex.join(argv) + "\n").encode())
        p = subprocess.run(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=1200)
        with (out / "build.log").open("ab") as log:
            log.write(p.stderr)
            if p.returncode:
                log.write(p.stdout)
        if reject is not None:
            require(p.returncode == 1 and reject in p.stderr and not p.stdout, "decoder rejection")
            return p.stderr
        if p.returncode:
            print((p.stdout[-2500:] + p.stderr[-2500:]).decode(errors="replace"), file=sys.stderr)
            p.check_returncode()
        return p.stdout
    return run


def toolchain(run, meson):
    programs = [meson, "clang-22", "clang++-22", "llvm-as-22", "ninja", "bison", "flex", "ld", "pkg-config"]
    return {
        "programs": {Path(name).name: run([name, "--version"]).decode().splitlines()[0] for name in programs},
        "python": sys.version,
        "modules": {k: importlib.metadata.version(k) for k in ("meson", "mako", "markupsafe", "pyyaml", "packaging")},
    }


def mesa_build(source, cache, out, run, meson):
    stats = check(source)
    recipe = dict(source=stats, source_root=str(source), tools=toolchain(run, meson),
                  meson=str(meson), options=OPTIONS, targets=UPSTREAM)
    key = digest(recipe)
    bld = cache / ("mesa-" + key[:20])
    freeze(bld / "recipe.json", json.dumps(recipe, indent=2, sort_keys=True).encode())
    if not (bld / "build.ninja").exists():
        data = run([meson, "setup", bld, source, *OPTIONS], cwd=cache)
        (out / "setup.log").write_bytes(data)
    units = json.loads((bld / "compile_commands.json").read_bytes())
    for name in ("ir3_compiler.c", "nir.c"):
        cmd, = [e["command"] for e in units if Path(e["file"]).name == name and
                ("/ir3/" in e["file"] or "/compiler/nir/" in e["file"])]
        require("-DHAVE_FUNC_ATTRIBUTE_PACKED" in cmd and "-DMESA_DEBUG=0" in cmd and
                "-DNDEBUG" not in cmd, "Mesa packed enums and assertion mode")
    graph = run(["ninja", "-C", bld, "-t", "commands", *UPSTREAM], cwd=cache)
    require(any(arg.endswith(b"/nir/nir.c") for arg in graph.split()) and not any(bad in graph for bad in
            (b"/nir_stub.c", b"/drivers/softpipe/", b"/freedreno/drm/", b"/freedreno/vulkan/")),
            "real NIR and compiler-only dependencies")
    build = run(["ninja", "-C", bld, "-j3", *UPSTREAM], cwd=cache)
    (out / "ninja.log").write_bytes(build)
    hashes = {rel: sha((bld / rel).read_bytes()) for rel in [*UPSTREAM, *("src/" + f for f in LIBS)]}
    freeze(bld / "products.json", json.dumps(hashes, indent=2, sort_keys=True).encode())
    return bld, dict(recipe=recipe, key=key, products=hashes)


def compiler_sources(nm, extra):
    staged = {}
    for path, checksum in (PINS["NativeMetal"]["sha256"] | LOCAL | EXTRA).items():
        if not path.startswith((str(AIR / "include") + "/", str(AIR / "src") + "/")):
            continue
        data = verified((extra if path in EXTRA else nm) / path, checksum)
        if path.endswith("/air_to_nir_cabi.cpp"):
            data = apply_air_overlay(data.decode()).encode()
        staged[Path(path).relative_to(AIR)] = data
    return staged


def air_build(nm, extra, patches, src, bld, cache, out, run, mesa):
    staged = compiler_sources(nm, extra)
    nir = stage_pass(staged, patches)
    cflags = ['clang-22', '-std=gnu11', *CXX[2:]]
    recipe = dict(mesa=digest(mesa), nir=nir, cflags=cflags, native=PINS["NativeMetal"]["commit"],
                  files={str(p): sha(v) for p, v in staged.items()}, flags=CXX)
    key = digest(recipe)
    private = cache / ("air-" + key[:20])
    freeze(private / "recipe.json", json.dumps(recipe, indent=2, sort_keys=True).encode())
    for rel, data in staged.items():
        freeze(private / rel, data)
    includes = ["-I", private / "include", "-I", private / "src"]
    paths = [src / "include", src / "src", bld / "src"]
    for root in (src / "src", bld / "src"):
        paths.extend(root / s for s in ("compiler", "compiler/nir", "freedreno", "freedreno/common",
                                       "freedreno/ir3", "freedreno/isa"))
    for path in paths:
        includes.extend(["-isystem", path])
    flags = [*CXX, *includes]

    def compile_one(rel):
        obj = private / (rel.name + ".o")
        stamp = private / (rel.name + ".sha256")
        if not (obj.is_file() and stamp.is_file()):
            tmp = private / (rel.name + ".tmp")
            opts = cflags if rel.suffix == ".c" else CXX
            run([*opts, *includes, "-c", private / rel, "-o", tmp])
            checksum = sha(tmp.read_bytes())
            freeze(stamp, checksum.encode())
            tmp.replace(obj)
        verified(obj, stamp.read_text())
        return obj

    with ThreadPoolExecutor(max_workers=3) as pool:
        files = sorted(rel for rel in staged if rel.suffix in (".cpp", ".c"))
        objects = list(pool.map(compile_one, files))
    require(len(objects) == 8, "AIR core, cache and NIR pass translation units")
    libs = ["-Wl,--start-group", *(bld / "src" / lib for lib in LIBS), "-Wl,--end-group",
            "-lm", "-ldl", "-pthread", "-lz"]
    warnings = ["-Wall", "-Wextra", "-Werror"]
    run([*cflags, *includes, *warnings, "-c", HERE / "ir3_tables.c", "-o", "tables.o"])
    opt, = [o for o in objects if o.name.endswith(".c.o")]
    run([*flags, "tables.o", opt, *libs, "-o", "tables"])
    checks = run(["./tables"])
    require(checks == b"values 54 kept 6\n", "table pass controls")
    (out / "tables.log").write_bytes(checks)
    run([*flags, *warnings, HERE / "ir3_probe.cpp", *objects, *libs, "-o", "probe"])
    return dict(recipe=recipe, key=key, products={obj.name: sha(obj.read_bytes()) for obj in objects},
                tables=checks.decode().strip())


def build(args, out):
    meson = shutil.which(args.meson)
    require(meson, "Mesa requires Meson >= 1.4")
    meson = Path(meson).resolve()
    run = command_log(out, meson)
    cache, src = args.cache.resolve(), args.mesa.resolve()
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (cache / ".build.lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        bld, mesa = mesa_build(src, cache, out, run, meson)
        air = air_build(args.native_metal, args.supplement, args.nir_patches, src, bld, cache, out, run, mesa)
    return bld, mesa, air, run
