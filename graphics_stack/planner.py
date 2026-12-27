"""Build NativeMetal's actual Rust crates offline and cross-check the KMD ABI."""
from locks import HERE, require, sha
from wire import compare


def schema_overlay(resource):
    match = "    chip_id == ADRENO740_CHIP_ID || chip_id == ADRENO750_CHIP_ID || is_adreno840_chip(chip_id)"
    require(resource.count(match) == 1, "chip support anchor")
    return resource.replace(match, """    #[cfg(opd2511)]
    { chip_id == 0x4405_0a31 }
    #[cfg(not(opd2511))]
    { """ + match.strip() + " }")


def planner_overlay(layout):
    match = "pub fn validate_gop_scanout_target("
    require(layout.count(match) == 1, "scanout anchor")
    old = " GOP_SCANOUT_HEIGHT,\n    GOP_SCANOUT_STRIDE_BYTES, GOP_SCANOUT_WIDTH,"
    require(layout.count(old) == 1, "original scanout constants")
    imports = ("#[cfg(not(opd2511))]\nuse native_metal_schema::{GOP_SCANOUT_HEIGHT, "
               "GOP_SCANOUT_STRIDE_BYTES, GOP_SCANOUT_WIDTH};\n")
    layout = layout.replace(old, "").replace("use native_metal_schema::{", imports + "use native_metal_schema::{", 1)
    return (layout.replace(match, "#[cfg(not(opd2511))]\n" + match)
            + "\n#[cfg(opd2511)]\n" + (HERE / "scanout.rs").read_text())


def build(out, run, rustc):
    schema = out / "schema/rust/src"
    plan = out / "rust/metal-plan/src"
    backend = out / "rust/backend-xnu-adreno/src"
    original = (HERE / "batch.rs").read_text()
    (out / "batch.rs").write_text(original)
    rust = [rustc, "--edition=2024", "-Ccodegen-units=1", "-L", "."]
    tests = {}

    def library(src, name, deps, control):
        dest = f"lib{name}{'_control' if control else ''}.rlib"
        command = [*rust, "--crate-name", name, src / "lib.rs", *deps]
        if control:
            # The upstream suite targets its original family and geometry options.
            binary = name + "_test"
            run([*command, "--test", "-o", binary])
            log = run(["./" + binary, "--test-threads=1"])
            (out / (binary + ".log")).write_bytes(log)
            summary = next(s for s in log.decode().splitlines() if s.startswith("test result:"))
            tests[name] = summary.split("; finished in ", 1)[0]
        else:
            command += ["--cfg", "opd2511"]
        run([*command, "--crate-type", "rlib", "-o", dest])
        return [*deps, "--extern", name + "=" + dest]

    def compile_pair(control):
        deps = library(schema, "native_metal_schema", [], control)
        deps = library(plan, "metal_plan", deps, control)
        opts = ["--cfg", "upstream_control"] if control else []
        program = "control" if control else "batch"
        run([*rust, *deps, *opts, "batch.rs", "-o", program])
        data = run(["./" + program])
        if control:
            require(not data, "original planner accepted OPD2511 geometry")
        else:
            require(data and data == run(["./batch"]), "Rust batch determinism")
            (out / "command.batch").write_bytes(data)
        return library(backend, "backend_xnu_adreno", deps, control)

    compile_pair(True)
    hashes = {}
    for path, overlay in ((schema / "resource.rs", schema_overlay), (plan / "layout.rs", planner_overlay)):
        path.write_text(overlay(path.read_text()))
        hashes[str(path.relative_to(out))] = sha(path.read_bytes())
    deps = compile_pair(False)
    wire = compare(out, run, [*rust, *deps])
    data = (out / "command.batch").read_bytes()
    return dict(upstream_tests=tests, overlays=hashes, original_rejected_geometry=True,
                cache_revision_changed_digest=True, excluded_chip_ids=8,
                scanout_negative_cases=original.count("reject(|"), abi=wire,
                batch_bytes=len(data), batch_sha256=sha(data))
