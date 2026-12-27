"""Read-only positive and negative tests for the sealed run and filtered job."""
from copy import deepcopy
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from upstream_licenses import native_host as host
from upstream_licenses import versions

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parents[1]
RESULT = WORKSPACE / "round4/main/enforced/52137415235/result.json"
JOB = Path("/mnt/e/OPD2511/evidence/enforced-52137415235/job.json")
REPO = HERE.parent if (HERE.parent / versions.WORKFLOW).is_file() else WORKSPACE / "build-ci"


class Metadata(unittest.TestCase):
    def test_index_edition(self):
        source = host.read_pinned((HERE / "host_sources.json").read_bytes(), host.PUBLIC_SHA, "public")
        edition = source["third_party_index"]["entry"]
        self.assertEqual(edition["version"]["build"], source["github_runner_inventory"]["xcode_build"])
        self.assertEqual(edition["sdks"]["iOS"][0]["build"], "23F81a")
        self.assertNotIn("23F81a", json.dumps(source["github_runner_inventory"]))

    def test_reference_bytes_changed(self):
        with self.assertRaisesRegex(ValueError, "public reference digest"):
            host.read_pinned((HERE / "host_sources.json").read_bytes() + b"\n",
                             host.PUBLIC_SHA, "public reference")


@unittest.skipUnless(JOB.is_file() and RESULT.is_file() and (REPO / versions.WORKFLOW).is_file(),
                     "requires the archived 52137415235 metadata and public workflow")
class JobMetadata(unittest.TestCase):
    def setUp(self):
        self.workflow = (REPO / versions.WORKFLOW).read_bytes()
        self.job = host.read_pinned(JOB.read_bytes(), host.JOB_SHA, "job")
        self.result = host.read_pinned(RESULT.read_bytes(), versions.RECEIPT, "result")
        self.refs = host.read_pinned((HERE / "host_sources.json").read_bytes(), host.PUBLIC_SHA, "public")

    def verify(self):
        return host.extract(self.job, self.workflow, self.result, self.refs)

    def test_sdk_reference_never_becomes_an_observation(self):
        base = versions.enforced(REPO, RESULT)
        full = versions.enforced(REPO, RESULT, JOB)
        self.assertIsNone(base["exact_host_build"])
        self.assertEqual((full["host_os"], full["exact_host_build"], full["xcode_build"]),
                         ("macOS 26.7.3", "25G342", "17F113"))
        self.assertEqual(full["successful_steps"], 7)
        self.assertEqual(full["third_party_sdk_reference_only"]["build"], "23F81a")
        self.assertFalse(full["sdk_contents_examined"] or full["guest_abi_verified"])
        for entry in (base, full):
            self.assertIsNone(entry["selected_sdk_build"])
            self.assertFalse(entry["target_kc_abi_verified"] or entry["boot_demonstrated"])
        self.assertNotIn("23F81a", json.dumps([self.job, self.result]))

    def test_indirect_preflight(self):
        raw = versions.enforced(REPO, RESULT, JOB)
        self.assertNotIn("sdk_preflight_inference", raw)
        report = versions.enforced(REPO, RESULT, JOB, derive_sdk=True)
        inferred = report.pop("sdk_preflight_inference")
        self.assertEqual(raw, report)
        self.assertIsNone(report["selected_sdk_build"])
        self.assertEqual(inferred["source_blobs_checked"], 7)
        self.assertEqual(inferred["command"], ["xcrun", "--sdk", "iphoneos", "--show-sdk-build-version"])
        self.assertEqual(inferred["required_stripped_output"], "23F81a")
        self.assertFalse(inferred["raw_output_archived_in_job_or_result"])
        self.assertFalse(inferred["per_action_sysroot_verified"])

    def test_result_only_cannot_infer_sdk(self):
        with self.assertRaisesRegex(ValueError, "requires --job"):
            versions.enforced(REPO, RESULT, derive_sdk=True)

    def test_preflight_call_or_guard_changed(self):
        read = Path.read_bytes
        for path, old, new in (
                ("build_replay/runner.py", b"23F81a", b"23F81b"),
                ("build_replay/enforced/runner.py", b"host.live_apple(tools)", b"host.wsl(None, tools)"),
                ("m1/kernel_audit.py", b"raise ValueError(reason)", b"return")):
            target = (REPO / path).resolve()
            data = read(target)
            self.assertIn(old, data)
            with self.subTest(path=path), patch.object(Path, "read_bytes",
                    lambda p: data.replace(old, new) if p == target else read(p)):
                with self.assertRaisesRegex(ValueError, "public source changed"):
                    versions.enforced(REPO, RESULT, JOB, derive_sdk=True)

    def test_non_archive_result(self):
        job = self.verify()
        self.result["phase"] = "Apple tools"
        with self.assertRaisesRegex(ValueError, "successful cold build"):
            host.preflight(REPO, self.result, job)

    def test_receipt_digest_enforced(self):
        with self.assertRaisesRegex(ValueError, "unexpected job digest"):
            versions.enforced(REPO, RESULT, Mock(read_bytes=lambda: JOB.read_bytes() + b" "))

    def test_cross_run(self):
        self.job["job"]["run_id"] += 1
        with self.assertRaisesRegex(ValueError, "origin"):
            self.verify()

    def test_revision(self):
        self.job["verified_commit"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "revision"):
            self.verify()

    def test_failed_or_unordered_steps(self):
        saved = self.job["job"]["steps"]
        for variant in ("failure", "skipped", "misordered", "omitted"):
            steps = deepcopy(saved)
            if variant in ("failure", "skipped"):
                steps[2]["conclusion"] = variant
            elif variant == "misordered":
                steps[2], steps[1] = steps[1], steps[2]
            else:
                steps.pop()
            self.job["job"]["steps"] = steps
            with self.subTest(variant=variant), self.assertRaisesRegex(ValueError, "step sequence"):
                self.verify()

    def test_wrong_build_or_swapped_compilers(self):
        lines = self.job["log_excerpt"]
        for index, wrong in [(3, "25G341"), (5, "Version: 20261215.0952.2"),
                             (7, "Build version 23F81a"), (8, self.result["compiler"])]:
            old = lines[index]
            lines[index] = old.split(" ", 1)[0] + " " + wrong
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "version disagreement"):
                self.verify()
            lines[index] = old

    def test_timestamp_order(self):
        lines = self.job["log_excerpt"]
        lines[5], lines[6] = lines[6], lines[5]
        with self.assertRaisesRegex(ValueError, "timestamp"):
            self.verify()

    def test_job_summary_has_different_result(self):
        self.result["object_cache_used"] = True
        with self.assertRaisesRegex(ValueError, "summary"):
            self.verify()

    def test_swapped_link_hash(self):
        links = self.result["links"]
        links["collection"]["static"]["sha256"] = links["standalone"]["static"]["sha256"]
        with self.assertRaisesRegex(ValueError, "link digest"):
            self.verify()

    def test_mismatched_upload_notice(self):
        self.job["log_excerpt"][-1] += "0"
        with self.assertRaisesRegex(ValueError, "upload receipt"):
            self.verify()

    def test_release_candidate_same_build_number(self):
        self.refs["third_party_index"]["entry"]["version"]["release"] = {"rc": 2}
        with self.assertRaisesRegex(ValueError, "edition"):
            self.verify()

    def test_swapped_sdk_build(self):
        self.refs["third_party_index"]["entry"]["sdks"]["iOS"][0]["build"] = "17F113"
        with self.assertRaisesRegex(ValueError, "SDK"):
            self.verify()

    def test_other_compiler(self):
        self.result["compiler"] = "Homebrew LLVM version 20.1.8"
        with self.assertRaisesRegex(ValueError, "compiler mapping"):
            self.verify()
