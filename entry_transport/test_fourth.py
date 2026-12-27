"""Synthetic fixture and rejection cases. No environment discovery or real identifiers."""
import contextlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from android_return.review import NAMES, OTHER, PROPS
from . import sha
from . import fourth as trial
from .preflight import HOSTS, review as preflight
from .test_preflight import fixture as getvar_fixture, TARGET


def stamp(sec):
    return f"2026-12-27T01:02:{sec:02}.0000000+08:00"


def encode(record):
    return json.dumps(record).encode()


def changed(raw, key, **fields):
    return {**raw, key: encode({**json.loads(raw[key]), **fields})}


def synthetic():
    """Independent synthetic contents exercise the inner checks, never the archived seal."""
    raw = {}
    base = trial._ms(trial._ticks(stamp(0)))
    header = dict(trial=4, image_sha256=trial.SPEC.image_sha)
    match = dict(target_sha256=TARGET, port_match=True)
    raw["scope"] = encode(dict(header, opened=stamp(1), attempted=False, preexisting_bootloader=True,
                               prior_event_id=1010, prior_event_local=stamp(0), bytes=26267648))
    raw["port"] = encode(dict(match, history=True, event_record=160, event_id=1010,
                              port_sha256="e"*64, timestamp=stamp(0)))
    mobile = dict(serial_sha256="c"*64, hashes={p: "b"*64 for p in NAMES},
                  properties={**PROPS, **dict.fromkeys(OTHER, "synthetic")},
                  root="uid=0(root) synthetic")
    for key, sec in (("baseline", 2), ("after", 6), ("returned", 18)):
        raw[key] = encode(dict(header, kind=key, started=stamp(sec), finished=stamp(sec+1),
                               matched=True, android=mobile))
    for key in ("android-pair-transition", "android-pair-manual"):
        raw[key] = encode(dict(selected_partitions=29, properties=8, same_serial_digest=True,
                               slot="_a", extra_observations_compared=2, gpt_checked=False,
                               full_disk_checked=False, physical_authorization=False))
    raw["transition"] = encode(dict(header, owner_ready=True, target_sha256=TARGET, recorded=stamp(4),
                                    baseline_sha256=sha(raw["baseline"]), started_ms=base+4000,
                                    scope="one Android to bootloader transition"))
    raw["android-return"] = encode(dict(time=stamp(5), command_exit=0, boot_reason="bootloader",
                                        sys_boot_reason="bootloader", fastboot_observed=False,
                                        fastboot_bytes_sent=0, boot_requests=0))
    arrived = base+8000
    raw["owner-port"] = encode(dict(match, arrival=stamp(8), seen=stamp(9), arrival_ms=arrived))
    before = sha(raw["after"])
    raw["manual"] = encode(dict(
        header, target_sha256=TARGET, arrival=stamp(8), owner_ready=True, recorded=stamp(10),
        started_ms=arrived, baseline_sha256=before,
        scope="owner confirmed manual Fastboot arrival and recording, single unchanged diagnostic"))
    rec = getvar_fixture()
    rec["client_files"] = HOSTS["36.0.0-13206524"]
    rec["samples"][-1]["stderr"] = "max-download-size: 805306368\nFinished. Total time: 0.001s\n"
    for i, sample in enumerate(rec["samples"]):
        sample.update(started_ms=base+11000+i*10, completed_ms=base+11005+i*10)
    raw["getvar"] = encode(rec)
    raw["getvar-checked"] = encode(preflight(raw["getvar"], target_sha256=TARGET,
                                              since_ms=arrived, now_ms=base+12000))
    raw["attempt"] = encode(dict(
        header, status="ATTEMPT_CONSUMED_BEFORE_TRANSPORT", when=stamp(12), bytes=26267648,
        labels=["0xD6681808", "0xB6681808"], baseline_sha256=before, retries=0, remaining=0,
        getvar_sha256=sha(raw["getvar"]), bootloader_match=True, port_match=True,
        owner_manual_bootloader=True, recording_ready=True))
    reply = ("Sending 'boot.img' (25652 KB)   OKAY [  0.480s]\r\n"
             "Booting  OKAY [  0.001s]\r\nFinished. Total time: 0.500s\r\n")
    raw["boot-result"] = encode(dict(header, completed=stamp(13), attempt_sha256=sha(raw["attempt"]),
                                     returncode=0, stdout="", stderr=reply))
    raw["host-removal"] = encode(dict(time=stamp(16).replace(".0000000", ".1234567"),
                                      log="Microsoft-Windows-Kernel-PnP/Device Management",
                                      id=1010, record=192, prior_record=160,
                                      common_identity=True, device_match=True))
    raw["return-context"] = encode(dict(
        time=stamp(17), before_sha256=before, attempt_sha256=sha(raw["attempt"]),
        boot_result_sha256=sha(raw["boot-result"]), boot_reason="reboot,userrequested",
        sys_boot_reason="reboot,userrequested"))
    return raw


class FourthTrial(unittest.TestCase):
    def setUp(self):
        self.raw = synthetic()

    def reject(self, key, **fields):
        with self.subTest(record=key, fields=list(fields)), self.assertRaises(ValueError):
            trial._check(changed(self.raw, key, **fields))

    def test_sequence_and_reduced_report(self):
        report = trial._check(self.raw)
        self.assertEqual(report["transition"]["boot_requests"], 0)
        self.assertEqual(report["manual"]["boot_okay_count"], 1)
        self.assertEqual(report["android"]["transmission_pair"], ["after.json", "returned.json"])
        self.assertEqual(report["host_removal"]["seconds_from_consumption"], 4.1234567)
        self.assertEqual(report["host_removal"]["seconds_from_completion"], 3.1234567)
        self.assertFalse(report["physical_authorization"])
        self.assertEqual(report["remaining"], 0)
        self.assertNotRegex(json.dumps(report), r"[0-9a-f]{64}|synthetic|uid=")

    def test_transition_cannot_be_counted_as_a_transfer(self):
        self.reject("android-return", fastboot_bytes_sent=1)
        self.reject("android-return", boot_requests=1)
        self.reject("android-return", fastboot_observed=True)
        self.reject("transition", baseline_sha256=sha(self.raw["after"]))
        self.reject("manual", baseline_sha256=sha(self.raw["baseline"]))
        self.reject("attempt", baseline_sha256=sha(self.raw["baseline"]))
        self.reject("return-context", before_sha256=sha(self.raw["baseline"]))

    def test_port_and_event_links(self):
        self.reject("port", history=False)
        self.reject("owner-port", target_sha256="1"*64)
        self.reject("owner-port", port_match=False)
        self.reject("owner-port", arrival_ms=0)
        self.reject("manual", recorded=stamp(7))
        self.reject("host-removal", time=stamp(11))
        self.reject("host-removal", id=192)
        self.reject("host-removal", prior_record=192)
        self.reject("host-removal", common_identity=False)
        self.reject("host-removal", device_match=False)

    def test_no_retry_or_unsigned_approval_inference(self):
        self.reject("attempt", retries=1)
        self.reject("attempt", remaining=1)
        self.reject("attempt", remaining=False)
        self.reject("attempt", owner_manual_bootloader=False)
        self.reject("attempt", labels=["0xD9F319BC", "0xB9F319BC"])
        self.reject("getvar-checked", physical_handoff="PASS")
        self.reject("getvar-checked", reported_bytes=0)
        self.reject("getvar", samples=json.loads(self.raw["getvar"])["samples"][:-1])
        self.reject("attempt", when=stamp(10))
        self.reject("attempt", getvar_sha256="0"*64)
        self.reject("return-context", attempt_sha256="0"*64)
        self.reject("return-context", boot_result_sha256="0"*64)

    def test_transport_requires_one_complete_success(self):
        self.reject("boot-result", returncode=False)
        self.reject("boot-result", stdout="unexpected")
        good = json.loads(self.raw["boot-result"])["stderr"]
        for bad in (good*2, good.replace("25652", "25651"), good.replace("OKAY", "FAILED"),
                    good.replace("0.500", "0.100"), good.replace("0.500", "1.100"),
                    "INFO "+good, good.split("Booting")[0]):
            self.reject("boot-result", stderr=bad)

    def test_compare_partitions_and_properties_again(self):
        for key in ("baseline", "returned"):
            for item in ("serial", "hash", "missing", "property"):
                obs = json.loads(self.raw[key])["android"]
                if item == "serial":
                    obs["serial_sha256"] = "d"*64
                elif item == "hash":
                    obs["hashes"]["boot_a"] = "d"*64
                elif item == "missing":
                    obs["hashes"].pop("boot_b")
                else:
                    obs["properties"]["ro.build.display.id"] = "different"
                self.reject(key, android=obs)
        self.reject("android-pair-manual", gpt_checked=True)
        self.reject("android-pair-transition", selected_partitions=28)

    def test_duplicates_and_archive_pin(self):
        duplicate = self.raw["attempt"].replace(b'"trial": 4', b'"trial": 4, "trial": 4')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            trial._check({**self.raw, "attempt": duplicate})
        with TemporaryDirectory() as name:
            folder = Path(name)
            for k, data in self.raw.items():
                (folder/(k+".json")).write_bytes(data)
            with self.assertRaisesRegex(ValueError, "archive differs"):
                trial.review(folder)
            (folder/"attempt-retry.json").write_bytes(self.raw["attempt"])
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                trial.review(folder)

    def test_cli_suppresses_private_input_on_error(self):
        error = io.StringIO()
        with TemporaryDirectory() as root, contextlib.redirect_stderr(error), \
                patch("sys.argv", ["fourth", str(Path(root)/TARGET)]), \
                self.assertRaises(SystemExit) as stop:
            trial.main()
        self.assertEqual(stop.exception.code, 1)
        self.assertNotIn(TARGET, error.getvalue())


if __name__ == "__main__":
    unittest.main()
