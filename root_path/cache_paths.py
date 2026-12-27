"""Identify the actual App launch agents and direct ARM dependencies from sealed files."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import PurePosixPath
import plistlib
import struct

from board_storage import window
from . import app_code, app_seal, app_streams, macho, volume
from .volume import check

APP = "/System/Cryptexes/App"
OS = "/System/Cryptexes/OS"
LIB = "/System/Library"
LA = LIB + "/LaunchAgents"
LD = LIB + "/LaunchDaemons"
STAGE = LIB + "/StagedFrameworks/Safari"
SAFARI = "/System/Applications/Safari.app/Contents/MacOS/Safari"
read = struct.unpack_from


def app_inventory(media, decoder=app_streams.ZBM):
    """Recheck the sealed App against the earlier ticket and code review."""
    report = json.loads(window.pinned(media/"media.json", window.REPORT, 64 << 10))
    app = window.pinned(media/app_seal.APP, app_seal.DIGEST, app_seal.SIZE)
    seal = window.pinned(media/"Cryptex1,AppVolume", window.SEAL, 229)
    rows, extents, block = app_seal.catalog(app, seal[37:69])
    files, paths, checks = app_streams.verify(rows, extents, block, decoder)
    check(checks == report["app"]["signed_streams"] and
          len(paths) == report["app"]["executable_signatures"]["files"], "App inventory drift")
    check(not any(k[10:-1].startswith(b"dyld_shared_cache_") for k, _ in rows if k[7] >> 4 == 9),
          "unexpected App cache name")
    return files, paths


def agents(files, binaries):
    jobs, seen = {}, set()
    for path, raw in sorted(files.items()):
        if not path.startswith((LA+"/", LD+"/")):
            continue
        item = plistlib.loads(raw)
        key = item["Label"]
        check(path == LA+"/"+key+".plist" and key not in jobs, "unexpected App job label or directory")
        explicit = "Program" in item
        check(explicit != ("ProgramArguments" in item), "App program source")
        program = item["Program"] if explicit else item["ProgramArguments"][0]
        volume.path_parts(program)
        services = set(item.get("MachServices", {}))
        check(program.startswith(APP+"/usr/libexec/") and program[len(APP):] in binaries
              and not seen.intersection(services), "App launch agent binding")
        seen.update(services)
        check("Disabled" not in item and "RunAtLoad" not in item, "App job declarations changed")
        jobs[key] = dict(program=program, source="Program" if explicit else "ProgramArguments[0]",
                         mach_services=len(services))
    check(len(jobs) == len({j["program"] for j in jobs.values()}) == 10 and len(seen) == 23,
          "App agent totals")
    return jobs


def bootstrap(config, jobs):
    """Cross-check declarations in memory without treating a listed job as executed."""
    roots = config["SystemRoots"]
    boot = config["Bootstrap"]
    for name in ("OS", "App"):
        prefix = "/System/Cryptexes/"+name
        check(prefix+LIB in roots and "/System/Volumes/Preboot/Cryptexes/"+name+LIB in roots,
              "launchd declared roots")
        for key in ("", "SafeBoot"):
            check(prefix+LD in boot[key+"Paths"] and prefix+LA in boot[key+"UserPaths"],
                  "launchd bootstrap directories")
    return dict(os_app_roots=True, app_agent_directory=APP+LA, app_agents=len(jobs),
                app_daemons=0, declared_mach_services=sum(j["mach_services"] for j in jobs.values()),
                program_execution_observed=False)


def _name(body):
    offset, = read("<I", body, 8)
    name, zero, pad = body[offset:].partition(b"\0")
    check(offset == 12 and name and zero and not any(pad), "App path command")
    return name.decode("ascii")


def _slice(data, arch, path):
    app_code.parts_of(data, arch)  # Validates all load-command bounds.
    kind, count = read("<II", data, 12)
    pos, deps, aliases, stage, rpaths = 32, [], [], set(), []
    for _ in range(count):
        cmd, size = read("<II", data, pos)
        body = data[pos:pos+size]
        if cmd in macho.IMPORTS:
            deps.append((macho.IMPORTS[cmd], macho.dependency(cmd, body)))
        elif cmd == 0xd:
            aliases.append(macho.dependency(cmd, body))
        elif cmd == 0x27:  # LC_DYLD_ENVIRONMENT is data, never applied.
            name, target = _name(body).split("=", 1)
            check(name in ("DYLD_FRAMEWORK_PATH", "DYLD_LIBRARY_PATH") and name not in stage
                  and target == APP+STAGE, "unreviewed App staging declaration")
            stage.add(name)
        elif cmd == 0x8000001c:
            rpaths.append(_name(body))
        else:
            check(cmd in (2, 0xb, 0x19, 0x1b, 0x1d, 0x26, 0x29, 0x2a, 0x32,
                          0x80000028, 0x80000033, 0x80000034), "unexpected App command")
        pos += size
    check(aliases == ([APP+path] if kind == 6 else []) and len(stage) in (0, 2)
          and rpaths in ([], ["@executable_path/../Frameworks"]), "App paths")
    check([p for how, p in deps if how == "loader"] == ([volume.LOADER] if kind == 2 else []),
          "App loader")
    return dict(kind=kind, dependencies=deps, staged_search=bool(stage), rpath=bool(rpaths))


def imports(data, path):
    magic, count = read(">II", data)
    check(magic == 0xcafebabe and count in (2, 3), "App universal format")
    pair, end = {}, 8+20*count
    for i in range(count):
        cpu, subtype, start, size, align = read(">5I", data, 8+20*i)
        check(align == 14 and not start % 16384 and end <= start < start+size <= len(data),
              "App universal bounds")
        end = start+size
        if cpu == macho.CPU:
            check(subtype not in pair, "duplicate ARM architecture")
            pair[subtype] = _slice(data[start:end], (cpu, subtype), path)
        else:
            check((cpu, subtype) == app_code.X86, "unexpected architecture")
    check(end == len(data) and tuple(pair) in (macho.SUBTYPES, (0, macho.SUBTYPES[1]))
          and pair[next(iter(pair))] == pair[macho.SUBTYPES[1]], "ARM dependency disagreement")
    return pair[macho.SUBTYPES[1]]


def prefixes(paths):
    """Include all ancestors so a symlink is not mistaken for an absent framework."""
    result = set(paths)
    for path in paths:
        volume.path_parts(path)
        result.update(str(p) for p in PurePosixPath(path).parents if p.name)
    return result


def placement(path, rows):
    if path in rows:
        return dict(kind=rows[path]["kind"])
    for parent in PurePosixPath(path).parents:
        if rows.get(str(parent), {}).get("kind") == "link":
            return dict(kind="link_ancestor", path=str(parent))
    return dict(kind="uncataloged")


def classify(images, rows, files):
    uses = defaultdict(Counter)
    for image in images.values():
        for how, name in image["dependencies"]:
            uses[name][how] += 1
    result = {}
    for path, counts in sorted(uses.items()):
        result[path] = dict(required=bool(set(counts)-{"weak"}), uses=dict(counts),
                            os=placement(path, rows), app_regular_file=path in files)
    total = Counter(k for item in images.values() for k, _ in item["dependencies"])
    required = [r for r in result.values() if r["required"]]
    return dict(mach_o_files=len(images), arm_slices=2*len(images), unique_paths=len(result),
                loads=dict(total), required=len(required), weak_only=len(result)-len(required),
                required_os_kinds=dict(Counter(r["os"]["kind"] for r in required)),
                app_direct_files=sum(r["app_regular_file"] for r in result.values()),
                staged_search_files=sum(item["staged_search"] for item in images.values()),
                rpath_files=sum(item["rpath"] for item in images.values())), result


def literals(blob, expected):
    """Check only selected path literals in the two pinned recovery dyld text segments."""
    check(sha256(blob).hexdigest() == macho.restore_code.FILES[volume.LOADER][3], "recovery dyld pin")
    evidence = {}
    for i, subtype in enumerate(macho.SUBTYPES):
        cpu, sub, off, length, align = read(">5I", blob, 8+20*i)
        check((cpu, sub, align) == (macho.CPU, subtype, 14), "dyld slice")
        data = blob[off:off+length]
        _, limit, _ = macho.commands(data, subtype, volume.LOADER, 7)
        count, extent = read("<II", data, 16)
        pos, sections = 32, []
        for _ in range(count):
            cmd, n = read("<II", data, pos)
            if cmd == 0x19:
                name, vm, _, begin, stored = read("<16s4Q", data, pos+8)
                for j in range(read("<I", data, pos+64)[0]):
                    key, seg, addr, size, start = read("<16s16sQQI", data, pos+72+j*80)
                    if key.rstrip(b"\0") == b"__cstring":
                        check(not begin and name == seg and seg.rstrip(b"\0") == b"__TEXT"
                              and 32+extent <= start < start+size <= stored <= limit
                              and addr == vm+start, "dyld string section bounds")
                        sections.append(data[start:start+size])
            pos += n
        section, = sections
        strings = set(section.split(b"\0"))
        check(all(p.encode() in strings for p in expected), "dyld path literals")
        evidence[hex(sub)] = dict(selected_literals=len(expected),
                                  cstring_sha256=sha256(section).hexdigest())
    return evidence
