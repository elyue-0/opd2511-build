"""Resolve only literal absolute import paths. No dyld or guest execution."""
from collections import Counter, deque
from pathlib import PurePosixPath

from offline.apfs_fixture import inputs
from offline.root_contract import restore_code
from . import macho
from .volume import check, INIT, LOADER, PROXY


def cache_sets(restore_cache, compare_caches=None):
    data = inputs.regular(restore_cache, 23323)
    original, _ = restore_code.cache(data)
    caches = {"RestoreTrustCache": {(cdhash, kind) for cdhash, kind, _ in original}}
    if compare_caches:
        from trust_inputs.review import cache_entries
        for role in ("StaticTrustCache", "Ap,BaseSystemTrustCache",
                     "Cryptex1,SystemTrustCache", "Cryptex1,AppTrustCache"):
            entries = cache_entries(inputs.regular(compare_caches / role, 1 << 20), role=role)
            caches[role] = {(entry[0], entry[1]) for entry in entries}
    return caches


def analyze(tree, path, kind, caches):
    node = tree.find(path)
    if node is None:
        return None
    if path in restore_code.FILES:
        check(node.identifier == restore_code.FILES[path][0], "unexpected recovery inode")
    external = {}
    # Embedded dylibs beside a framework executable do not own its resource slots.
    item = PurePosixPath(path)
    if item.parent.parent.name == "Versions" and item.parents[2].name == item.name + ".framework":
        for slot, relative in macho.SLOTS.items():
            name = path.rsplit("/", 1)[0] + "/" + relative
            attr = tree.find(name)
            if attr is not None:
                external[slot] = tree.read(name, attr)
    contents = tree.read(path, node, binary=True)
    return dict(inode=node.identifier, bytes=len(contents), **macho.analyze(contents, path, kind, external, caches))


def walk(roots, load, *, include_weak=True):
    """Recheck the requiredness of each incoming edge, including late strong uses."""
    pending = deque((None, "root", path) for path in sorted(roots))
    visited = {}
    absent = set()
    while pending:
        parent, kind, path = pending.popleft()
        if path not in visited:
            check(len(visited) < 512, "unexpected graph size")
            record = load(path)
            visited[path] = record
            if record is not None:
                pending.extend((path, how, name) for how, name in record["imports"]
                               if include_weak or how != "weak")
        if visited[path] is None:
            check(kind == "weak", f"missing required dependency {path} from {parent}")
            absent.add(path)
    return {k: v for k, v in visited.items() if v is not None}, sorted(absent)


def summary(table, missing, caches, include_weak):
    slices = [sl for row in table.values() for sl in row["slices"]]
    all_dirs = slices + [sl["alternate"] for sl in slices if "alternate" in sl]
    edges = Counter(k for row in table.values() for k, _ in row["imports"] if include_weak or k != "weak")
    gaps = Counter(item for sl in slices for item in sl["missing_metadata"])
    customer = None
    if len(caches) > 1:
        customer = sum(any(k != "RestoreTrustCache" for k in sl["members"]) for sl in slices)
    return dict(mach_o_files=len(table), slices=len(slices), edges=sum(edges.values()),
                commands=dict(sorted(edges.items())), weak_paths_absent=missing,
                primary_code_pages=sum(sl["code_pages"] for sl in slices),
                alternate_directories=len(all_dirs) - len(slices),
                primary_cms_verified=len(slices), unresolved_external_slots=dict(gaps),
                primary_in_any_compared_customer_role=customer,
                primary_cache_matches={k: sum(k in sl["members"] for sl in slices) for k in caches},
                all_cache_matches={k: sum(k in sl["members"] for sl in all_dirs) for k in caches})


def closure(tree, caches, *, details=False):
    jobs = tree.services()
    programs = {INIT, PROXY} | {j["program"] for j in jobs if not j["disabled"]}
    table = {}

    def load(path):
        if path not in table:
            kind = 2 if path in programs else 7 if path == LOADER else 6
            try:
                table[path] = analyze(tree, path, kind, caches)
            except ValueError as exc:
                raise ValueError(f"{path}: {exc}") from exc
        return table[path]

    scenarios = {}
    for label, roots, weak in (("pid1_strong", [INIT], False), ("pid1", [INIT], True),
                               ("with_services", programs, True)):
        rows, missing = walk(roots, load, include_weak=weak)
        scenarios[label] = summary(rows, missing, caches, weak)
    check(len({v["inode"] for v in rows.values()}) == len(rows), "executable inode aliases")
    result = dict(jobs=jobs, scenarios=scenarios, decmpfs_files=dict(Counter(tree.methods.values())),
                  disabled_script_analyzed=False)
    if details:
        result["images"] = rows
    return result
