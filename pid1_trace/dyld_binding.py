"""Resolve static import names on the original recovery volume. Never loads a guest image."""
import argparse
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import struct

from root_path import canonical, graph, macho, volume
from root_path.volume import INIT, LOADER, check
from . import boot_config, dyld_layout, dyld_symbols as symbols, entry_profile, login

SYSTEM = "/usr/lib/libSystem.B.dylib"
LIBDYLD = "/usr/lib/system/libdyld.dylib"
COMBINE = "/System/Library/Frameworks/Combine.framework/Versions/A/Combine"
SECTIONS = {
    LIBDYLD: {b"__dyld_apis": (b"__TPRO_CONST", 8), b"__helper": (b"__DATA_CONST", 8)},
    SYSTEM: {b"__init_offsets": (b"__TEXT", 4)},
}
MACOS = 1
RELEASE = 0x1b0300
TRIE = 0x80000033
CHAINS = 0x80000034


@dataclass
class Library:
    paths: list
    versions: list
    install_version: tuple
    platforms: dict
    rpaths: int
    imports: list
    exports: dict
    sections: dict
    use_flags: dict


def selected(raw, path):
    """Review only the first arm64e slice used by the two recorded image activations."""
    if path in (INIT, LOADER):
        entry_profile.identify(raw, path)
    magic, count, cpu, sub, off, size, align = struct.unpack_from(">7I", raw)
    check((magic, count, cpu, sub, align) == (0xcafebabe, 2, macho.CPU, 0x80000002, 14)
          and off == 16384 and off+size <= len(raw), "first arm64e slice")
    return memoryview(raw)[off:off+size]


def inspect(raw, path, saved):
    data = selected(raw, path)
    kind = {INIT: 2, LOADER: 7}.get(path, 6)
    deps, limit, _ = macho.commands(data, 0x80000002, path, kind)
    check([list(d) for d in deps] == saved["imports"], "pinned dependency list")
    sl = saved["slices"][0]
    # Only an out-of-graph, optional export-name check has this incomplete receipt.
    missing = ["_CodeSignature/CodeResources"] if path == COMBINE else []
    check(sl["cpu_subtype"] == "0x80000002" and "RestoreTrustCache" in sl["members"]
          and sl["code_pages"] == (limit+16383)//16384 and sl["missing_metadata"] == missing,
          "recovery slice receipt")
    ncmds, _, flags = struct.unpack_from("<3I", data, 16)
    check(flags & 0x80, "two-level namespace required")
    pos, rpaths, sections, uses = 32, 0, {}, {}
    platforms, tables, mappings = {}, {}, []
    install, versions = [], []
    for _ in range(ncmds):
        op, n = struct.unpack_from("<II", data, pos)
        if op == 0x19:
            name, vm, span, off, size = struct.unpack_from("<16s4Q", data, pos+8)
            expected = SECTIONS.get(path, {})
            for j in range((n-72)//80 if expected else 0):
                key, seg, addr, length, start = struct.unpack_from("<16s16sQQI", data, pos+72+80*j)
                key = key.rstrip(b"\0")
                if key in expected:
                    check(key not in sections and seg == name and
                          (name.rstrip(b"\0"), length) == expected[key] and
                          vm <= addr < addr+length <= vm+span and addr-vm == start-off and
                          off <= start < start+length <= off+size <= limit, "helper section")
                    sections[key] = length
            if name.rstrip(b"\0") == b"__LINKEDIT":
                mappings.append((off, off+size))
        elif op in (TRIE, CHAINS):
            check(n == 16 and op not in tables, "duplicate link-edit command")
            tables[op] = struct.unpack_from("<II", data, pos+8)
        elif op == 0x32:
            check(n >= 24, "short build version")
            platform, minimum, sdk, tools = struct.unpack_from("<4I", data, pos+8)
            check(n == 24+tools*8 and platform not in platforms, "build version extent")
            platforms[platform] = (minimum, sdk)
        elif op == 0x8000001c:
            rpaths += 1
        elif op == 0xd or (op in macho.IMPORTS and op != 0xe):
            version = struct.unpack_from("<II", data, pos+16)
            if op != 0xd and struct.unpack_from("<I", data, pos+8)[0] == 28:
                flags, = struct.unpack_from("<I", data, pos+24)
                check(op == 0xc and flags == 12, "unreviewed dylib use flags")
                uses[len(versions)+1] = flags
            (install if op == 0xd else versions).append(version)
        pos += n
    check(MACOS in platforms and 0 < platforms[MACOS][0] <= RELEASE and platforms[MACOS][1] == RELEASE,
          "macOS deployment metadata")
    paths = [d for d in deps if d[0] != "loader"]
    check(len(paths) == len(versions) and len(install) == int(kind == 6), "dylib ordinals")
    check(not rpaths and all(p.startswith("/") for _, p in deps), "path expansion outside scope")
    (begin, end), = mappings
    check(begin < limit <= end == len(data) and set(tables) == {TRIE, CHAINS},
          "link-edit segment")
    extents = sorted((i, i+n) for i, n in tables.values())
    check(begin <= extents[0][0] < extents[0][1] <= extents[1][0] < extents[1][1] <= limit,
          "link-edit metadata bounds")

    def table(key):
        off, size = tables[key]
        return bytes(data[off:off+size])

    imports = symbols.imports(table(CHAINS), len(paths))
    # The executable and its interpreter are not library providers in this graph.
    exports = symbols.exports(table(TRIE), len(paths)) if kind == 6 else {}
    check(sections.keys() == SECTIONS.get(path, {}).keys(), "missing helper section")
    measured = {SECTIONS[path][k][0].decode() + "," + k.decode(): v for k, v in sections.items()}
    return Library(paths, versions, install[0] if install else (), platforms, rpaths,
                   imports, exports, measured, uses)


def search(libs, target, name, seen=None):
    """Static two-level search. Preserve path, explicit aliases and implicit re-exports."""
    if seen is None:
        seen = set()
    if (target, name) in seen:
        return None
    seen.add((target, name))
    check(target in libs and len(seen) <= 128, "re-export outside measured providers")
    lib = libs[target]
    item = lib.exports.get(name)
    if item is not None:
        if not item.ordinal:
            return ([target], item.flags)
        check(1 <= item.ordinal <= len(lib.paths), "forwarded ordinal")
        candidates = [(lib.paths[item.ordinal-1][1], item.alias or name)]
    else:
        candidates = [(dep, name) for how, dep in lib.paths if how == "reexport"]
    for dep, symbol in candidates:
        result = search(libs, dep, symbol, seen)
        if result is not None:
            route, flags = result
            return ([target] + route, flags)
    return None


def libraries(tree, media, *, visit_required=None):
    raw = canonical.customer.trust.read(media/"review-full.json", 1 << 20, canonical.RESTORE)
    doc = json.loads(raw)
    check(doc["volume"]["sha256"] == volume.SHA and doc["build"] == "26C5035r", "receipt scope")
    paths, _ = graph.walk([INIT], doc["images"].get, include_weak=False)
    check(len(paths) == 57 and COMBINE not in paths, "strong recovery graph")
    config = {}

    def read(path, row):
        node = tree.find(path)
        check(node is not None and node.identifier == row["inode"] and node.size == row["bytes"],
              "recovery program identity")
        data = tree.read(path, node, binary=True)
        if path == INIT:
            settings, pins = boot_config.extract(data)
            config.update(config_sha256=pins["config_sha256"], system_roots=settings["SystemRoots"],
                          boot_items=len(settings["Boot"]), active_configuration=None,
                          external={login.CONFIG: login.recovery_path(tree, login.CONFIG)})
        lib = inspect(data, path, row)
        if visit_required is not None and path in paths:
            visit_required(path, data, lib)
        return lib

    libs = {path: read(path, row) for path, row in paths.items()}
    outside = doc["images"][COMBINE]
    optional = read(COMBINE, outside)
    return libs, optional, config, outside["slices"][0]["missing_metadata"]


def weak_candidates(libs, name):
    """Inventory direct definitions and alias endpoints. The runtime winner remains unknown."""
    endpoints = set()
    for path, lib in libs.items():
        if name in lib.exports:
            result = search(libs, path, name)
            check(result is not None, "missing weak alias endpoint")
            route, flags = result
            endpoints.add((route[-1], flags))
    return sorted(endpoints)


def trace(libs, optional):
    """Inventory import *rows* in file order. No slot or runtime call order is inferred."""
    initial, dyld, system = (libs[p] for p in (INIT, LOADER, SYSTEM))
    check(initial.paths[0] == ("load", SYSTEM) and ("reexport", LIBDYLD) in system.paths
          and not dyld.imports and not dyld.paths and COMBINE not in libs, "initial dependencies")
    check(initial.versions[0] == system.install_version, "libSystem version tuple")
    rows, kinds, providers, targets = Counter(), Counter(), Counter(), Counter()
    details, uses, mismatches = [], [], []
    digest = sha256()
    for path, lib in sorted(libs.items()):
        for number, ((mode, dep), version) in enumerate(zip(lib.paths, lib.versions, strict=True), 1):
            if number in lib.use_flags:
                uses.append(dict(client=path, target=dep, flags=lib.use_flags[number]))
            if dep not in libs:
                check(mode == "weak", "outside strong graph")
                continue
            supplied = libs[dep].install_version
            check(version[1] == supplied[1], "compatibility fields differ")
            if version[0] != supplied[0]:
                mismatches.append(dict(client=path, target=dep, recorded=version[0], installed=supplied[0]))

        for i, imp in enumerate(lib.imports):
            rows["total"] += 1
            key = [path, i, imp.ordinal, imp.weak, imp.name.hex(), imp.addend]
            if imp.ordinal == -3:
                candidates = weak_candidates(libs, imp.name)
                check(path != INIT and not imp.weak and len(candidates) == 1
                      and candidates[0][1] == symbols.WEAK_DEF, "weak definition candidates")
                rows["runtime_weak_lookup"] += 1
                key.extend(["runtime", candidates])
            else:
                check(0 <= imp.ordinal <= len(lib.paths), "unsupported import ordinal")
                how, target = lib.paths[imp.ordinal-1] if imp.ordinal else ("self", path)
                if target not in libs:
                    check(path != INIT and how == "weak" and imp.weak and target == COMBINE,
                          "outside the measured closure")
                    item = optional.exports.get(imp.name)
                    check(item is not None and not item.ordinal and not item.flags, "optional name")
                    rows["external_weak_name_only"] += 1
                    key.extend(["optional", target])
                else:
                    result = search(libs, target, imp.name)
                    check(result is not None, "no static export for " + path + " row " + str(i))
                    route, flags = result
                    rows["in_graph_name"] += 1
                    kinds["weak_import"] += int(imp.weak)
                    kinds["resolver"] += int(bool(flags & symbols.RESOLVER))
                    kinds["nonzero_addend"] += int(bool(imp.addend))
                    key.extend(["static", route, flags])
                    if path == INIT:
                        targets[target] += 1
                        if target == SYSTEM:
                            providers[route[-1]] += 1
                        if not i or imp.weak or flags:
                            details.append(dict(row=i, name=imp.name.decode("ascii"),
                                                ordinal=imp.ordinal, route=route, flags=flags,
                                                weak_import=imp.weak))
            digest.update(json.dumps(key, separators=(",", ":")).encode("ascii") + b"\n")
    check(rows["total"] == sum(rows[k] for k in
                              ("in_graph_name", "runtime_weak_lookup", "external_weak_name_only"))
          and sum(targets.values()) == len(initial.imports), "row accounting")
    return dict(rows=rows, in_graph_subsets=kinds, row_order_sha256=digest.hexdigest(),
                install_current_version_differences=mismatches, extended_use_flags=uses,
                launchd=dict(
                    interpreter=LOADER, interpreter_rows=len(dyld.imports), imports=len(initial.imports),
                    weak_imports=sum(it.weak for it in initial.imports), targets=targets,
                    dylib_edges=Counter(k for k, _ in initial.paths),
                    first_required=dict(path=SYSTEM, ordinal=1, versions=list(system.install_version),
                                        rows=sum(providers.values()), providers=providers,
                                        direct_terminals=len(system.exports),
                                        reexport_commands=sum(k == "reexport" for k, _ in system.paths)),
                    first_and_special_rows=details))


def review(media, image=volume.IMAGE):
    with volume.open_tree(image) as (tree, meta):
        jobs = tree.services()
        census = dyld_layout.census(tree)
        check(not census["dyld_shared_cache_names"], "unreviewed recovery cache")
        libs, optional, config, missing = libraries(tree, media)
        external = {dep: login.recovery_path(tree, dep)["kind"] for lib in libs.values()
                    for mode, dep in lib.paths if mode == "weak" and dep not in libs}
    check(all(set(lib.platforms) <= {MACOS, 6} for lib in libs.values()), "unexpected platform")
    return dict(
        scope="26C5035r recovery, first arm64e slice, link-edit metadata only",
        apfs_sha256=meta["sha256"], receipt_sha256=canonical.RESTORE,
        environment=dict(census=census, launch_daemon_plists=len(jobs), launchd=config,
                         cache_mappings_observed=None, arguments_observed=None),
        closure=dict(files=len(libs), providers=len(libs)-2, architecture="0x80000002",
                     literal_absolute_paths=True, rpaths=sum(o.rpaths for o in libs.values()),
                     macos_min=Counter(hex(o.platforms[MACOS][0]) for o in libs.values()),
                     macos_sdk=hex(RELEASE), also_catalyst=sum(6 in o.platforms for o in libs.values()),
                     sections={p: libs[p].sections for p in SECTIONS}),
        external_weak_paths=external,
        optional_export_check=dict(path=COMBINE, missing_metadata=missing,
                                   transitive_closure_reviewed=False, runtime_accepted=None),
        names=trace(libs, optional),
        runtime=dict(trust_accepted=None, el0_entry=None, actual_bindings=None,
                     helper_version=None, resolver_execution=None, initializers=None))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--media", required=True, type=Path, help="directory with pinned review-full.json")
    args = parser.parse_args()
    print(json.dumps(review(args.media), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
