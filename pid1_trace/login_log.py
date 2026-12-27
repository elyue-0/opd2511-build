"""Parse only the saved Iceland OPD2513 log as an independent comparison."""
import re
import struct
from uuid import UUID

from root_path import media, volume
from . import entry_profile

check = volume.check
NAME = "evidence/full-6subsys-v15-boot.log"
PIN = "f3fc7c4bf6a89cf730202925d114a4f3569d2a361e5d62787e7be9cefd7e8d38"
SELECT = ("opendirectoryd", "securityd", "WindowServer", "loginwindow", "clocksyncd", "hidd")
EXEC = re.compile(rb"exec: pid ([1-9][0-9]*) ([a-zA-Z0-9_.-]+)")


def launchd_uuid(blob):
    """Use the same pinned first recovery slice as the observed exec context."""
    entry_profile.identify(blob, volume.INIT)
    start, = struct.unpack_from(">I", blob, 16)
    count, = struct.unpack_from("<I", blob, start + 16)
    pos, tags = start + 32, []
    for _ in range(count):
        cmd, length = struct.unpack_from("<II", blob, pos)
        if cmd == 0x1B:
            check(length == 24, "LC_UUID size")
            tags.append(str(UUID(bytes=blob[pos+8:pos+24])).upper())
        pos += length
    tag, = tags
    return tag


def pairs(lines):
    """Use intact exec lines, with a unique earlier proxy for the same PID."""
    events = {}
    for number, line in enumerate(lines, 1):
        hit = EXEC.fullmatch(line)
        if hit:
            names = events.setdefault(int(hit[1]), [])
            names.append((number, hit[2].decode("ascii")))
    result = {}
    for name in SELECT:
        paths = [(pid, steps) for pid, steps in events.items() if any(n == name for _, n in steps)]
        check(len(paths) == 1, "missing or ambiguous upstream exec " + name)
        pid, steps = paths[0]
        check([n for _, n in steps] == ["xpcproxy", name], "upstream proxy sequence " + name)
        first, last = steps[0][0], steps[1][0]
        exit_line = re.compile(rb"(?:exit: pid |exit pid=)" + str(pid).encode() + rb"\b")
        check(not any(exit_line.search(line) for line in lines[first:last-1]), "intervening exit")
        result[name] = dict(pid=pid, xpcproxy_line=first, exec_line=last)
    return result


def read(recovery_uuid, source_url):
    raw = media.trust.read(media.WS / "upstream-references/iceland" / NAME, 128 << 10, PIN)
    # LF line numbering agrees with the pinned Git blob. Embedded CR must not split a line.
    lines = [line.strip(b"\r") for line in raw.split(b"\n")]

    def one(marker):
        found = [i for i, line in enumerate(lines, 1) if marker in line]
        check(len(found) == 1, "ambiguous upstream log marker")
        return found[0]

    early = dict(board=one(b"SourceStorage on OPD2513"), hid=one(b"iceland-hid: IOHIDFamily load"),
                 display_warning=one(b"NativeLegacyDisplay: display object not attached"),
                 publication=one(b"iceland-fb: NativeLegacyDisplay published"))
    mounts = {name: one(b"mount-complete volume " + name.encode() + b",") for name in (
        "Macintosh HD", "FizzSeedUpdate26C5035r.arm64eSystemCryptex", "Data", "AppCryptex")}
    init = dict(launchd=one(b"exec: pid 1 launchd"), cache=one(b"dyld[1]: dyld cache mapped system-wide: development"),
                uuid=one(b"hello, launchd UUID: "), ondemand=one(b"(system) <Notice>: entering ondemand mode"),
                early_complete=one(b"(boot) <Notice>: Early boot complete."))
    logged = str(UUID(lines[init["uuid"]-1].split(b"launchd UUID: ")[1].decode("ascii"))).upper()
    programs = pairs(lines)
    window = programs["WindowServer"]
    submit = one(b"iceland-gpu: SUBMIT_IN #1 pid=" + str(window["pid"]).encode() + b"(WindowServer)")
    returned = one(b"iceland-gpu: SUBMIT_OUT #1 st=0x0 ")
    check(window["exec_line"] < submit and returned == submit+1, "unpaired upstream submit")
    check(max(mounts.values()) < init["launchd"] and list(init.values()) == sorted(init.values())
          and init["early_complete"] < min(p["exec_line"] for p in programs.values()),
          "upstream record sequence")
    return dict(scope="OPD2513 reference log, intact LF lines only", sha256=PIN, source=source_url + NAME,
                early_lines=early, mount_lines=mounts, init_lines=init, exec_records=programs,
                cache_kind="development", launchd_uuid=logged,
                matches_recovery_arm64e_uuid=logged == recovery_uuid,
                window_submit_lines=[submit, returned], scanout_observed=None,
                authenticated_session_observed=None, service_readiness=None, job_bindings=None)
