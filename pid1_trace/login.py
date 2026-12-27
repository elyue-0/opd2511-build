"""Compare exact graphical login landmarks in the pinned OS metadata and recovery image."""
import argparse
import json
from pathlib import Path
import stat
import struct
import subprocess
import tomllib

from cryptography.exceptions import InvalidSignature
from pyasn1.error import PyAsn1Error

from root_path import canonical, media as sources, os_index as index, volume
from root_path.volume import DAEMONS, INIT, LOADER, PROXY, check
from . import historical, login_log

LIBRARY = "/System/Library"
AGENTS = LIBRARY + "/LaunchAgents"
FRAMEWORKS = LIBRARY + "/Frameworks"
PRIVATE = LIBRARY + "/PrivateFrameworks"
FEATURE = LIBRARY + "/FeatureFlags/Domain/WindowServer.plist"
WS = PRIVATE + "/SkyLight.framework/Versions/A/Resources/WindowServer"
CONFIG = LIBRARY + "/xpc/launchd.plist"
CORE = (INIT, LOADER, PROXY)
REPOS = {
    "iceland": ("UniXNU/UniXNU-iceland", "ed9dc17c91cfc994d755c8bc76c2de70aed3c20d"),
    "canoe-kernel/board/opd2511": (
        "qqraise/OPPO-Pad-5-Pro-macOS", "1c42c75a3682133055f0293b48e55ff4772922c9"),
}
SOURCE_FILES = {
    "display": ("dp/NativeLegacyDisplay.cpp",
                "6481782614742a5fa8e0557b7c032d8e7aaa3c55c0ae0024dd759b698d1d0253"),
    "timing": ("ShengEthernet.cpp",
               "ab439d553ae2334919f1f217c906d9ba6995fbbdcc2b3c9995fb7c9156926bdd"),
}
BUNDLES = {
    "surfaces": ["com.apple.iokit." + name for name in (
        "IOSurface", "IOGraphicsFamily", "IOMobileGraphicsFamily", "IOGPUFamily")],
    "input": ["com.apple.iokit.IOHIDFamily"],
    "timing": ["com.apple.iokit.IOTimeSyncFamily"],
    "authentication": ["com.apple.driver.AppleCredentialManager"],
}
# Probe candidates only. Neither the catalog nor the profile establishes a service dependency.
RUNTIME_PROOFS = {
    "pid1": "Accepted exec, first user instruction and a surviving PID 1",
    "bootstrap": "Authentic configuration accepted, job registration and actual child exec",
    "compositor": "WindowServer process with a connected display and visible scanout",
    "login": "Identified pre-login session and visible loginwindow on that display",
    "input": "Input service bound to an active device and events delivered to that session",
    "timing": "Clock provider, clocksyncd readiness and actual consumer behavior",
    "authentication": "Account and credential services with an authorized session transition",
    "session": "Processes running under the same authenticated graphical session",
}


def app(name):
    return f"{LIBRARY}/CoreServices/{name}.app/Contents/MacOS/{name}"


def candidates():
    """Groups are observation targets. Within a group no execution order is presumed."""
    roles = {}

    def add(name, group, proof, **paths):
        check(name not in roles and proof in RUNTIME_PROOFS, "duplicate or unknown login role")
        roles[name] = dict(group=group, evidence_needed=proof, paths=paths)

    def pair(name, program, proof, group="support", directory=DAEMONS):
        add(name, group, proof, job_plist=directory + "/com.apple." + name + ".plist",
            program=program)

    add("pid1", "focus", "pid1", program=INIT, loader=LOADER)
    add("bootstrap", "focus", "bootstrap", helper=PROXY, config=CONFIG, signature=CONFIG + ".sig")
    pair("WindowServer", WS, "compositor", "focus")
    pair("loginwindow", app("loginwindow"), "login", "focus")
    pair("hidd", "/usr/libexec/hidd", "input")
    pair("UserEventAgent-LoginWindow", "/usr/libexec/UserEventAgent", "input", directory=AGENTS)
    pair("clocksyncd", "/usr/libexec/clocksyncd", "timing")
    pair("opendirectoryd", "/usr/libexec/opendirectoryd", "authentication")
    pair("securityd", "/usr/sbin/securityd", "authentication")
    pair("CoreAuthentication.daemon", FRAMEWORKS + "/LocalAuthentication.framework/Support/coreauthd",
         "authentication")
    pair("security.agent.login", FRAMEWORKS + "/Security.framework/Versions/A/MachServices/"
         "SecurityAgent.bundle/Contents/MacOS/SecurityAgent", "authentication")
    for name in ("Finder", "Dock", "SystemUIServer", "WindowManager"):
        pair(name, app(name), "session", "post_login", AGENTS)
    return roles


def framework_paths():
    paths = {}
    for name in ("AppKit", "CoreDisplay", "CoreGraphics", "IOSurface", "Metal", "QuartzCore", "SkyLight"):
        base = (PRIVATE if name == "SkyLight" else FRAMEWORKS) + "/" + name + ".framework"
        version = "C" if name == "AppKit" else "A"
        paths[name] = (base + "/" + name, base + "/Versions/" + version + "/" + name)
    return paths


def references(kernel):
    """Bind comparisons to the original profile, two reference snapshots and one ArmVirt KC."""
    pins = {}
    for key, (suffix, digest) in SOURCE_FILES.items():
        pins[key] = dict(sha256=digest, sources=[])
        for folder, (repo, rev) in REPOS.items():
            relative = "package/" + suffix
            sources.trust.read(sources.WS / "upstream-references" / folder / relative,
                               256 << 10, digest)
            prefix = "" if folder == "iceland" else "board/opd2511/"
            pins[key]["sources"].append(f"https://github.com/{repo}/blob/{rev}/{prefix}{relative}")
    profile = tomllib.loads(sources.trust.read(sources.PROFILE, 128 << 10, sources.PINS).decode())
    roots = profile["kernel"]["prelink"]["roots"]
    check(profile["ipsw"]["build"] == "26C5035r" and len(set(roots)) == len(roots), "reference profile")
    image = historical.sealed(kernel, *historical.prelink.COMPRESSED)
    members = historical.Mach(image, 0, 12).files
    selected = {}
    for role, names in BUNDLES.items():
        selected[role] = {name: dict(profile_root=name in roots, armvirt_fileset=name in members)
                          for name in names}
    return dict(source_pins=pins, profile_sha256=sources.PINS, profile_roots=len(roots),
                armvirt_sha256=historical.prelink.COMPRESSED[0], armvirt_fileset_entries=len(members),
                selected=selected, device_matches=None, services_registered=None)


def recovery_path(tree, path):
    """Walk exact names without following a link in any component."""
    node = tree.root
    parts = volume.path_parts(path)
    for i, name in enumerate(parts):
        child = tree.children(node).get(name)
        if child is None:
            return dict(kind="absent")
        check(child.parent_identifier == node.identifier, "unexpected recovery parent")
        node = child
        if stat.S_ISLNK(node.file_mode) or node.symbolic_link_target:
            return dict(kind="link" if i + 1 == len(parts) else "under_link",
                        component="/" + "/".join(parts[:i+1]), inode=node.identifier)
        if i + 1 < len(parts):
            check(stat.S_ISDIR(node.file_mode), "non-directory component")
    if stat.S_ISDIR(node.file_mode):
        return dict(kind="dir", inode=node.identifier)
    check(stat.S_ISREG(node.file_mode), "unexpected recovery object")
    return dict(kind="file", inode=node.identifier, bytes=node.size, mode=oct(stat.S_IMODE(node.file_mode)))


def recovery_jobs(tree):
    """Read declarations only. Preserve selectors that qualify RunAtLoad."""
    tree.services()  # Original product, build, daemon set and program checks.
    jobs = {}
    for directory in (DAEMONS, AGENTS):
        for name in sorted(tree.children(tree.find(directory))):
            path = directory + "/" + name
            doc = tree.plist(path)
            program = doc.get("Program") or doc["ProgramArguments"][0]
            check(name == doc["Label"] + ".plist" and recovery_path(tree, program)["kind"] == "file",
                  "recovery service declaration")
            jobs[path] = dict(label=doc["Label"], program=program,
                              disabled=doc.get("Disabled", False), run_at_load=doc.get("RunAtLoad", False),
                              hardware=doc.get("LimitLoadToHardware"), session=doc.get("LimitLoadToSessionType"),
                              mach_services=sorted(doc.get("MachServices", {})), running=None)
    check(len(jobs) == 10, "recovery agent set")
    flags = tree.plist(FEATURE)
    check(not flags.keys() & {"Label", "Program", "ProgramArguments"}, "feature flag control changed")
    return jobs


def os_path(row, streams, recovered=None):
    if row is None:
        return dict(kind="absent", digest=None)
    stream = row["stream"]
    if row["kind"] != "file":
        check(stream is None, "non-file digest stream")
        return dict(row, inode=str(row["inode"]), digest=None)
    check(stream is not None and stream in streams, "unexamined digest stream")
    digest = index.compare(streams[stream], recovered) if streams[stream] else None
    # mtree identifiers can exceed 2**53. Preserve them through common JSON readers.
    return dict(row, inode=str(row["inode"]), stream=str(stream), digest=digest)


def missing(paths, files, side):
    """Count only exact regular paths, with a digest record required in the OS catalog."""
    gaps = {}
    for key, path in paths.items():
        item = files[path][side]
        if item["kind"] != "file":
            gaps[key] = item["kind"]
        elif side == "os" and not item["digest"]:
            gaps[key] = "no_digest"
    return gaps


def summarize(roles, files):
    nodes = {}
    for name, role in roles.items():
        paths = role["paths"]
        evidence = ["os.mtree", "os.digest_db", "recovery.apfs"]
        proof = role["evidence_needed"]
        if name in login_log.SELECT:
            evidence.append("reference.opd2513.exec_records." + name)
        if name in ("pid1", "bootstrap"):
            evidence.append("reference.opd2513.init_lines")
        if proof in ("compositor", "input"):
            evidence.append("reference.source_pins.display")
        if proof == "timing":
            evidence.append("reference.source_pins.timing")
        bundle_role = "surfaces" if proof == "compositor" else proof
        if bundle_role in BUNDLES:
            evidence.append("reference.selected." + bundle_role)
        nodes[name] = dict(role, sources=evidence,
                           os_gaps=missing(paths, files, "os"),
                           recovery_gaps=missing(paths, files, "recovery"),
                           os_job_program_binding=None, running=None)
    totals = {}
    for group in ("focus", "support", "post_login"):
        selected = [node for node in nodes.values() if node["group"] == group]
        count = sum(len(n["paths"]) for n in selected)
        totals[group] = dict(paths=count,
                             os_with_digest=count - sum(len(n["os_gaps"]) for n in selected),
                             recovery_regular=count - sum(len(n["recovery_gaps"]) for n in selected))
    return nodes, totals


def review(materials, media, stock=volume.inputs.APPLE, image=volume.IMAGE, kernel=historical.DEFAULT_KERNEL):
    reference = references(kernel)
    raw, origin = canonical.authenticated(materials, media, stock)
    db, mtree = index.unpack(raw)
    del raw
    roles, frameworks = candidates(), framework_paths()
    targets = {p for role in roles.values() for p in role["paths"].values()}
    check(len(targets) == sum(len(r["paths"]) for r in roles.values()) and FEATURE not in targets,
          "overlapping login paths")
    targets.update(p for paths in frameworks.values() for p in paths)
    targets.add(FEATURE)
    rows, counts = index.catalog(mtree, targets)
    streams, stats = index.lookup(db, {r["stream"] for r in rows.values() if r["stream"]})
    del db, mtree
    files = {}
    with volume.open_tree(image) as (tree, meta):
        jobs = recovery_jobs(tree)
        for path in sorted(targets):
            recovered = tree.read(path, tree.find(path), binary=True) if path in CORE else None
            files[path] = dict(os=os_path(rows.get(path), streams, recovered),
                               recovery=recovery_path(tree, path))
            if path == INIT:
                files[path]["recovery"]["arm64e_uuid"] = login_log.launchd_uuid(recovered)
    repo, rev = REPOS["iceland"]
    reference["opd2513"] = login_log.read(files[INIT]["recovery"]["arm64e_uuid"],
                                          f"https://github.com/{repo}/blob/{rev}/")
    nodes, totals = summarize(roles, files)
    return dict(scope="26C5035r exact path probes only, no execution or service dependency claims",
                os=dict(origin=origin, mtree=counts, digest_db=stats,
                        member_pins={n.decode(): pin for n, _, pin in index.FILES},
                        payloads_examined=False, exact_sizes_known=False, executable_modes_known=False,
                        configuration_signature_valid=None, job_contents_examined=False),
                recovery=dict(apfs=meta, declarations=jobs, non_job_feature_control=FEATURE),
                reference=reference, files=files, nodes=nodes, path_counts=totals,
                framework_probes=frameworks, framework_cache_resolution=None,
                required_observations=RUNTIME_PROOFS, dependency_order=None,
                trust_policy_evaluated=False, revocation_checked=False, trusted_timestamp_checked=False,
                guest_acceptance=False, boot_demonstrated=False, desktop_demonstrated=False,
                physical_handoff="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--materials", type=Path, required=True)
    parser.add_argument("--media", type=Path, required=True)
    parser.add_argument("--stock", type=Path, default=volume.inputs.APPLE)
    parser.add_argument("--image", type=Path, default=volume.IMAGE)
    parser.add_argument("--kernel", type=Path, default=historical.DEFAULT_KERNEL)
    try:
        result = review(**vars(parser.parse_args()))
    except (ValueError, KeyError, TypeError, IndexError, OSError, struct.error, subprocess.SubprocessError,
            InvalidSignature, PyAsn1Error) as exc:
        parser.error(f"{type(exc).__name__} {exc}")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
