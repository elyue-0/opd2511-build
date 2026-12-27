"""Read only the saved fourth-trial JSON receipts. No client or device access."""
import argparse
from datetime import datetime, timezone, timedelta
from hashlib import sha256
import json
from pathlib import Path
import re

from android_return.review import inventory
from entry_board.labels import _json
from . import GUARDED, _profile, _read, need, sha
from .preflight import EXPECTED, KEYS, MAX_RECORD, review as preflight


SPEC = _profile(GUARDED)
FILES = (
    "scope", "baseline", "port", "transition", "android-return", "after",
    "android-pair-transition", "owner-port", "manual", "getvar", "getvar-checked",
    "attempt", "boot-result", "host-removal", "return-context", "returned",
    "android-pair-manual",
)
# One content pin over this closed set, without publishing individual target,
# port, serial, partition or Android observation digests.
ARCHIVE = "e15a863fcc6de6aabf970733ef0fabf84498abe542c32294ae3245dbc57a172a"
ZONE = timezone(timedelta(hours=8))
TICKS = 10_000_000  # PnP timestamps have 100 ns resolution.
RESULT = re.compile(
    r"Sending 'boot\.img' \(([0-9]+) KB\) +OKAY \[ +([0-9]+\.[0-9]{3})s\]\r?\n"
    r"Booting +OKAY \[ +([0-9]+\.[0-9]{3})s\]\r?\n"
    r"Finished\. Total time: ([0-9]+\.[0-9]{3})s\r?\n?"
)


def _seal(raw):
    h = sha256(b"OPD2511 trial 4 JSON v1\0")
    for name in FILES:
        h.update(name.encode("ascii") + b"\0")
        h.update(len(raw[name]).to_bytes(4, "big"))
        h.update(raw[name])
    return h.hexdigest()


def _ticks(stamp):
    m = re.fullmatch(r"(2026-12-27T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{6,7}))?\+08:00", stamp)
    need(m, "unexpected trial timestamp")
    seconds = int(datetime.fromisoformat(m[1]).replace(tzinfo=ZONE).timestamp())
    return seconds*TICKS + int((m[2] or "").ljust(7, "0"))


def _ms(ticks):
    return ticks // 10_000


def _fields(observation, **expected):
    for key, value in expected.items():
        need(type(observation[key]) is type(value) and observation[key] == value, "inconsistent "+key)


def _check(raw):
    rows = {key: _json(raw[key].decode("utf-8")) for key in FILES}
    for key in ("scope", "baseline", "transition", "after", "manual", "attempt",
                "boot-result", "returned"):
        _fields(rows[key], trial=4, image_sha256=SPEC.image_sha)

    scope, port, transition = rows["scope"], rows["port"], rows["transition"]
    owner, manual, attempt = rows["owner-port"], rows["manual"], rows["attempt"]
    result, back = rows["boot-result"], rows["return-context"]
    early, removal = rows["android-return"], rows["host-removal"]
    _fields(scope, attempted=False, preexisting_bootloader=True, prior_event_id=1010,
            bytes=SPEC.image_bytes)
    _fields(port, history=True, event_record=160, event_id=scope["prior_event_id"], port_match=True)
    target = port["target_sha256"]
    need(re.fullmatch(r"[0-9a-f]{64}", port["port_sha256"]), "port digest")
    prior = _ticks(port["timestamp"])
    need(_ticks(scope["prior_event_local"]) == prior // TICKS * TICKS, "prior event")
    _fields(transition, target_sha256=target, baseline_sha256=sha(raw["baseline"]),
            owner_ready=True, started_ms=_ms(_ticks(transition["recorded"])),
            scope="one Android to bootloader transition")
    _fields(early, command_exit=0, fastboot_observed=False, fastboot_bytes_sent=0,
            boot_requests=0, boot_reason="bootloader", sys_boot_reason="bootloader")

    # The first transition used baseline.json. The later manual arrival has a
    # new starting observation, even though the selected Android values match.
    before = sha(raw["after"])
    arrived = _ticks(owner["arrival"])
    _fields(owner, target_sha256=target, port_match=True, arrival_ms=_ms(arrived))
    _fields(manual, target_sha256=target, arrival=owner["arrival"], owner_ready=True,
            started_ms=owner["arrival_ms"], baseline_sha256=before,
            scope="owner confirmed manual Fastboot arrival and recording, single unchanged diagnostic")
    consumed, completed = _ticks(attempt["when"]), _ticks(result["completed"])
    # Historical replay as of consumption. Current time cannot renew the receipt.
    check = preflight(raw["getvar"], target_sha256=target, since_ms=owner["arrival_ms"],
                      now_ms=_ms(consumed), profile=GUARDED)
    _fields(check, status="VALUES_MATCH", reported_bytes=805306368,
            client_version="36.0.0-13206524")
    need(json.dumps(rows["getvar-checked"], sort_keys=True) == json.dumps(check, sort_keys=True),
         "preflight result differs")
    samples = rows["getvar"]["samples"]
    need(tuple(s["name"] for s in samples) == KEYS, "unexpected variable order")
    _fields(attempt, status="ATTEMPT_CONSUMED_BEFORE_TRANSPORT", retries=0, remaining=0,
            bytes=SPEC.image_bytes, labels=[f"0x{SPEC.panel:08X}", f"0x{SPEC.log:08X}"],
            bootloader_match=True, port_match=True, owner_manual_bootloader=True,
            recording_ready=True, baseline_sha256=before, getvar_sha256=sha(raw["getvar"]))
    _fields(result, attempt_sha256=sha(raw["attempt"]), returncode=0, stdout="")
    reply = RESULT.fullmatch(result["stderr"])
    need(reply and reply[1] == str(SPEC.image_bytes//1024), "ambiguous transport reply")
    sent_ms, boot_ms, total_ms = (int(s.replace(".", "")) for s in reply.groups()[1:])
    need(sent_ms+boot_ms <= total_ms <= _ms(completed-consumed),
         "inconsistent client durations")

    removed = _ticks(removal["time"])
    _fields(removal, log="Microsoft-Windows-Kernel-PnP/Device Management", id=port["event_id"],
            record=192, prior_record=port["event_record"], common_identity=True, device_match=True)
    _fields(back, attempt_sha256=sha(raw["attempt"]), boot_result_sha256=sha(raw["boot-result"]),
            before_sha256=before, boot_reason="reboot,userrequested",
            sys_boot_reason="reboot,userrequested")
    events = (
        prior, _ticks(scope["opened"]), _ticks(rows["baseline"]["started"]),
        _ticks(rows["baseline"]["finished"]), _ticks(transition["recorded"]),
        _ticks(early["time"]), _ticks(rows["after"]["started"]), _ticks(rows["after"]["finished"]),
        arrived, _ticks(owner["seen"]), _ticks(manual["recorded"]),
        samples[0]["started_ms"]*10_000, samples[-1]["completed_ms"]*10_000,
        consumed, completed, removed, _ticks(back["time"]),
        _ticks(rows["returned"]["started"]), _ticks(rows["returned"]["finished"]),
    )
    need(all(a < b for a, b in zip(events, events[1:])), "invalid trial chronology")

    inventories = {}
    for name in ("baseline", "after", "returned"):
        _fields(rows[name], kind=name, matched=True)
        inventories[name] = inventory(rows[name]["android"])
    ref = inventories["after"]
    for other in ("baseline", "returned"):
        inventory(inventories[other], ref)
    count, props = len(ref["hashes"]), len(ref["properties"])
    for key in ("android-pair-transition", "android-pair-manual"):
        _fields(rows[key], selected_partitions=count, properties=props, same_serial_digest=True,
                slot="_a", extra_observations_compared=2, gpt_checked=False,
                full_disk_checked=False, physical_authorization=False)
    # No unvalidated free-form fields, host identifiers or digests are returned.
    return {
        "trial": 4, "remaining": 0, "retries": 0, "physical_authorization": False,
        "transition": {"started": transition["recorded"], "android": early["time"],
                       "fastboot_bytes": 0, "boot_requests": 0},
        "manual": {"arrival": owner["arrival"], "recorded": manual["recorded"],
                   "attempt_consumed": attempt["when"], "client_completed": result["completed"],
                   "getvar_count": len(samples), "matched_values": dict(EXPECTED),
                   "getvar_window_ms": samples[-1]["completed_ms"]-samples[0]["started_ms"],
                   "client": check["client_version"], "recorded_port_match": owner["port_match"],
                   "profile": GUARDED, "reported_max_bytes": check["reported_bytes"],
                   "planned_bytes": SPEC.image_bytes, "sending_kib": int(reply[1]),
                   "send_okay_count": 1, "boot_okay_count": 1, "total_client_seconds": reply[4]},
        "host_removal": {"time": removal["time"], "event_id": removal["id"],
                         "record": removal["record"], "prior_record": removal["prior_record"],
                         "recorded_match": removal["common_identity"],
                         "seconds_from_consumption": (removed-consumed)/TICKS,
                         "seconds_from_completion": (removed-completed)/TICKS},
        "android": {"transition_pair": ["baseline.json", "after.json"],
                    "transmission_pair": ["after.json", "returned.json"],
                    "returned": back["time"], "comparison_finished": rows["returned"]["finished"],
                    "reason_reported": back["boot_reason"], "slot": "_a",
                    "equal_properties": props, "equal_selected_partitions": count,
                    "same_android_serial_digest": True},
        "scope": "Saved host records only. No wire digest, independent port or cross-mode "
                 "identity proof, firmware execution, removal cause, GPT, backup or full disk audit.",
    }


def review(folder):
    directory = Path(folder)
    need(not directory.is_symlink() and directory.is_dir(), "expected trial directory")
    # Check only transport-related names. No media, backup, GPT or device logs.
    for stem in ("attempt", "boot-result"):
        need([p.name for p in directory.glob(stem+"*.json")] == [stem+".json"],
             "ambiguous transport records")
    raw = {}
    for name in FILES:
        path = directory/(name+".json")
        length = path.lstat().st_size
        need(0 < length <= MAX_RECORD, "invalid record length")
        raw[name] = _read(path, length)
    need(_seal(raw) == ARCHIVE, "trial archive differs")
    return _check(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    try:
        report = review(args.archive)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        parser.exit(1, "Fourth-trial records rejected. No authority remains.\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
