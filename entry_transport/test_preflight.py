"""Synthetic negative and boundary cases for the file-only getvar review."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from . import FROZEN, GUARDED, IMAGE_SHA, _profile
from .preflight import EXPECTED, FILES, HOSTS, KEYS, LIMIT, MAX_AGE_MS, SCHEMA, client_files, main, review


TARGET = "a"*64
TRAILER = "Finished. Total time: 0.005s\r\n"
START = 1_000_000


def sample(n, name, value):
    return dict(name=name, target_sha256=TARGET, started_ms=START+10*n,
                completed_ms=START+10*n+5, exit_code=0, stdout="",
                stderr=f"{name}: {value}\r\n"+TRAILER)


def fixture():
    values = {**EXPECTED, LIMIT: "0x0190d000"}
    return dict(schema=SCHEMA, image_sha256=_profile(GUARDED).image_sha,
                client_files=dict(HOSTS["37.0.0-14910828"]),
                samples=[sample(i, name, val) for i, (name, val) in enumerate(values.items())])


def check(rec, **override):
    data = rec if type(rec) is bytes else json.dumps(rec).encode()
    opts = dict(target_sha256=TARGET, since_ms=START, now_ms=START+80)
    return review(data, **{**opts, **override})


class Preflight(unittest.TestCase):
    def test_both_clients_and_profiles(self):
        for host, files in HOSTS.items():
            for profile in FROZEN, GUARDED:
                rec = fixture()
                spec = _profile(profile)
                rec.update(image_sha256=spec.image_sha, client_files=files)
                rec["samples"][-1] = sample(7, LIMIT, spec.image_bytes)
                info = check(rec, profile=profile)
                self.assertEqual((info["status"], info["client_version"]), ("VALUES_MATCH", host))
                self.assertEqual(info["physical_handoff"], "HOLD")
                self.assertEqual(info["reported_bytes"], spec.image_bytes)
                self.assertNotIn(TARGET, json.dumps(info))

    def test_each_missing_or_unsupported_answer_remains_unknown(self):
        for n, key in enumerate(KEYS):
            for msg, code in ((None, 0), (f"{key}: \n"+TRAILER, 0),
                              (f"{key}: unknown\n"+TRAILER, 0),
                              (f"{key}: Not supported\n"+TRAILER, 0),
                              (f"getvar:{key}    FAILED (remote: 'GetVar Variable Not found')\r\n"+TRAILER, 0),
                              (f"getvar:{key} FAILED (remote: 'not supported')\n"
                               "fastboot: error: Command failed\n", 1)):
                with self.subTest(key=key, msg=msg):
                    rec = fixture()
                    if msg is None:
                        rec["samples"].pop(n)
                    else:
                        rec["samples"][n].update(stderr=msg, exit_code=code)
                    info = check(rec)
                    self.assertEqual((info["status"], info["unknown"]), ("UNKNOWN", [key]))
                    self.assertEqual(info["physical_handoff"], "HOLD")
                    if key == LIMIT:
                        self.assertIsNone(info["reported_bytes"])

    def test_each_disagreement(self):
        wrong = ["other", "yes", "b", "no", "no", "no", "yes", "26267647"]
        for i, key in enumerate(KEYS):
            rec = fixture()
            rec["samples"][i] = sample(i, key, wrong[i])
            info = check(rec)
            self.assertEqual(info["mismatched"], [key])
            self.assertEqual(info["status"], "MISMATCH")
            self.assertEqual(info["physical_handoff"], "HOLD")
        rec = fixture()
        rec["samples"].pop()
        rec["samples"][0] = sample(0, "product", "other")
        info = check(rec)
        self.assertEqual((info["status"], info["unknown"]), ("MISMATCH", [LIMIT]))

    def test_no_scan_for_a_matching_substring(self):
        old = "product: canoe\n"
        for text in (old, old+old, old+"product: other\n", "(bootloader) "+old, old+"OKAY\n",
                     old+"FAILED\n", "product: canoe\x00\n", "Product: canoe\n", "serialno: x\n",
                     "getvar:product FAILED (remote: 'unknown variable')\n"+old,
                     "getvar:product FAILED (remote: 'permission denied')\n", "product: canoe\r\r\n",
                     "product: canoe \n", "product: canoe\n\n", "product: cano\u0435\n"):
            rec = fixture()
            rec["samples"][0]["stderr"] = text+(TRAILER if text != old else "")
            with self.subTest(text=text), self.assertRaises(ValueError):
                check(rec)
        for change in (dict(stdout=old), dict(exit_code=1), dict(exit_code=False), dict(exit_code="0"),
                       dict(target_sha256="b"*64), dict(name="all"), dict(name="slot-successful:b"),
                       dict(stderr="P"*1025), dict(stderr=None), dict(extra=True)):
            rec = fixture()
            rec["samples"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                check(rec)

    def test_reject_duplicates_even_if_identical(self):
        rec = fixture()
        rec["samples"][1] = sample(1, "product", "canoe")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            check(rec)
        data = json.dumps(fixture())
        for token in ('"schema": "OPD2511_GETVAR_V1"', '"exit_code": 0', '"name": "product"'):
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                check(data.replace(token, token+", "+token, 1).encode())

    def test_passive_client_check(self):
        with tempfile.TemporaryDirectory() as d:
            for name in FILES:
                (Path(d)/name).write_bytes(b"x")
            with self.assertRaisesRegex(ValueError, "unrecognized client"):
                client_files(d)
        with patch("entry_transport.preflight.client_files", return_value=HOSTS["36.0.0-13206524"]):
            with self.assertRaisesRegex(ValueError, "client changed"):
                check(fixture(), client_dir=Path("."))

    def test_freshness_window(self):
        self.assertEqual(check(fixture(), now_ms=START+MAX_AGE_MS)["status"], "VALUES_MATCH")
        with self.assertRaisesRegex(ValueError, "stale"):
            check(fixture(), since_ms=1, now_ms=START+MAX_AGE_MS+1)
        for opts in (dict(since_ms=START+1), dict(now_ms=START+74), dict(now_ms=False),
                     dict(since_ms=0), dict(target_sha256=None), dict(target_sha256="a"*63)):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                check(fixture(), **opts)
        for field, value in (("started_ms", START+4), ("started_ms", START+16),
                             ("started_ms", float(START+11)), ("completed_ms", START+22),
                             ("completed_ms", START+81), ("completed_ms", True)):
            rec = fixture()
            rec["samples"][1][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                check(rec)

    def test_cli_exit_codes_remain_hold(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"receipt.json"
            args = ["review", str(path), "--target-sha256", TARGET, "--since-ms", str(START)]
            for mode, result in (("match", 0), ("unknown", 2), ("mismatch", 3), ("invalid", 1)):
                rec = fixture()
                if mode == "unknown":
                    rec["samples"].pop()
                if mode == "mismatch":
                    rec["samples"][-1] = sample(7, LIMIT, "26265600")
                if mode == "invalid":
                    rec["samples"][1] = sample(1, "product", "canoe")
                path.write_text(json.dumps(rec))
                out = io.StringIO()
                with self.subTest(mode=mode), patch("sys.argv", args), contextlib.redirect_stdout(out), \
                        contextlib.redirect_stderr(out), patch("time.time_ns", return_value=(START+80)*10**6):
                    if mode == "invalid":
                        with self.assertRaises(SystemExit) as stopped:
                            main()
                        self.assertEqual(stopped.exception.code, result)
                    else:
                        self.assertEqual(main(), result)
                    self.assertIn("HOLD", out.getvalue())

    def test_reject_wrong_or_unbound_record(self):
        for changed in ({"image_sha256": IMAGE_SHA}, {"approval": True}, {"samples": {}},
                        {"client_files": {}}, {"schema": "v0"}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                check({**fixture(), **changed})
        rec = fixture()
        rec["client_files"]["AdbWinApi.dll"] = HOSTS["36.0.0-13206524"]["AdbWinApi.dll"]
        with self.assertRaisesRegex(ValueError, "dependencies"):
            check(rec)
        for value in ("00026267648", "0x", "0", "0x100000000", "0x10000000000000000", "26267648B", "2e9"):
            rec = fixture()
            rec["samples"][-1] = sample(7, LIMIT, value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                check(rec)


if __name__ == "__main__":
    unittest.main()
