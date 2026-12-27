"""Join a sealed GitHub job excerpt to the verified 52137415235 native link report.

No API calls, SDK reads, binaries, or other logs. The public image and third-party
index describe available tools. Neither reports the invocation's selected SDK.
"""
from hashlib import sha256
import json
import re

from upstream_licenses.check import HERE, require

JOB_SHA = "a50f4695d32b5ef31cc4c45e9393a08a87697e10ac05fb545841756f230625ef"
PUBLIC_SHA = "f3d8c0734bf8848463f03287337e8352c0654eb863031f46664f1361d63367b4"
JOB = 161218166308
WORKFLOW = 470527352
API = "https://api.github.com/repos/elyue-0/opd2511-build/actions/runs/"


def read_pinned(data, digest, label):
    require(sha256(data).hexdigest() == digest, "unexpected " + label + " digest")
    return json.loads(data)


def extract(doc, workflow, result, public):
    """Check source agreement independently of the file digests."""
    run, job = doc["run"], doc["job"]
    expected = 52137415235
    require(run["id"] == job["run_id"] == expected and job["id"] == JOB
            and run["workflow_id"] == WORKFLOW and run["run_number"] == 1
            and run["jobs_url"] == API + str(expected) + "/jobs"
            and run["logs_url"] == API + str(expected) + "/logs"
            and run["name"] == "OPD2511 enforced native links" and job["name"] == "enforced"
            and doc["verified_commit"] == result["revision"], "job origin or revision")
    steps = job["steps"]
    names = re.findall(r"^      - name: (.+)$", workflow.decode("utf-8"), re.M)
    require(len(names) == 5 and [s["name"] for s in steps] == ["Set up job", *names, "Complete job"]
            and [s["number"] for s in steps] == list(range(1, 8))
            and all(r["status"] == "completed" and r["conclusion"] == "success"
                    for r in [run, job, *steps]), "workflow step sequence or outcome")

    lines, previous = [], ""
    for line in doc["log_excerpt"]:
        ts, _, body = line.partition(" ")
        require(re.fullmatch(r"2026-12-27T\d\d:\d\d:\d\d\.\d{7}Z", ts)
                and ts > previous and body, "excerpt timestamp or order")
        lines.append(body)
        previous = ts
    image = public["github_runner_inventory"]
    prefix = ["##[group]Operating System", "macOS", image["macos"], image["macos_build"],
              "Image: " + image["image"], "Version: " + image["image_version"],
              "Xcode " + image["xcode"], "Build version " + image["xcode_build"],
              "Homebrew LLVM version " + image["homebrew_llvm"]]
    require(len(lines) == 16 and lines[:9] == prefix and lines[9].startswith("ENFORCED_SUMMARY "),
            "runner, OS or tool version disagreement")
    summary = json.loads(lines[9].split(" ", 1)[1])
    require(all(summary[key] == result[key] for key in
                ("revision", "status", "phase", "pid1", "physical_handoff", "boot_demonstrated",
                 "object_cache_used")), "run summary disagreement")
    digests = {mode: row["static"]["sha256"] for mode, row in result["links"].items()}
    require(summary["linked_sha256"] == digests and len(set(digests.values())) == 2,
            "link digest disagreement")
    for index, kind in enumerate(("status", "link", "prelink")):
        name = f"opd2511-enforced-{kind}-{expected}-1"
        first, second = lines[10 + 2*index:12 + 2*index]
        marker = re.fullmatch(r"Artifact " + re.escape(name) +
                              r"\.zip successfully finalized\. Artifact ID (\d+)", first)
        require(marker and re.fullmatch(r"Artifact " + re.escape(name) +
                r" has been successfully uploaded! Final size is [1-9]\d* bytes\. Artifact ID is "
                + marker[1], second), "upload receipt pair")

    item = public["third_party_index"]["entry"]
    version, ios, clang = item["version"], item["sdks"]["iOS"], item["compilers"]["clang"]
    require(item["name"] == "Xcode" and version["release"] == {"release": True}
            and item["date"] == {"year": 2026, "month": 6, "day": 25}
            and version["number"] == image["xcode"] and version["build"] == image["xcode_build"]
            and len(ios) == len(clang) == 1, "external Xcode edition or build")
    sdk, tool = ios[0], clang[0]
    require(tool["release"] == sdk["release"] == {"release": True}
            and result["compiler"] == f"Apple clang version {tool['number']} (clang-{tool['build']})"
            and image["listed_sdk_versions"]["iphoneos"] == sdk["number"] == "26.5"
            and sdk["build"] == "23F81a", "external SDK or compiler mapping")

    return {"job_id": JOB, "workflow_id": WORKFLOW, "successful_steps": len(steps),
            "job_json_sha256": JOB_SHA, "verified_summary_sha256_by_mode": digests,
            "host_os": lines[1] + " " + lines[2], "exact_host_build": lines[3],
            "runner_image": lines[4].removeprefix("Image: "),
            "runner_image_version": lines[5].removeprefix("Version: "),
            "xcode_version": lines[6].removeprefix("Xcode "),
            "xcode_build": lines[7].removeprefix("Build version "),
            "llvm_objcopy_banner": lines[8],
            "published_inventory_sdks": image["listed_sdk_versions"],
            "third_party_sdk_reference_only": {"source": public["third_party_index"]["url"],
                "name": "iOS", "number": sdk["number"], "build": sdk["build"]},
            "sdk_contents_examined": False, "guest_abi_verified": False}


def checked_job(path, workflow, result):
    doc = read_pinned(path.read_bytes(), JOB_SHA, "job")
    refs = read_pinned((HERE / "host_sources.json").read_bytes(), PUBLIC_SHA, "public reference")
    return extract(doc, workflow, result, refs)
