"""Run one cold strict bootstrap, then inspect and link only the additional public components."""
import json
import os
from pathlib import Path
import re
import sys
import traceback

from build_replay import pac, runner as host
from build_replay.catalog import ROOT, digest, jsonsha, require
from build_replay.enforced import (OBJ, REFERENCES, b35, check_patch_list, checkout, diagnostics,
                                   policy_module, policy_step, runner)
from .audit import (BASE, PARTS, classify, inspect_inputs, inventory, kernel_symbols,
                    make_archive, partial, policy_path)

REF = "refs/heads/codex/opd2511-m3-or-ci"
STAGES = ("setup", "sources", "recipes", "compile", "inspect", "policy")


def tools(work):
    # The archive recipient and signing material are outside this source-only job.
    host.validate_recipes()
    require(os.environ.get("DEVELOPER_DIR") == host.DEVELOPER and sys.version_info >= (3,11), "host")
    sdk = ["xcrun", "--sdk", "iphoneos"]
    require(host.output("xcodebuild","-version").splitlines()==["Xcode 26.6","Build version 17F113"]
            and host.output(*sdk,"--show-sdk-build-version").strip()=="23F81a"
            and "Apple clang version 21.0.0 (clang-2100.1.1.101)" in host.output(*sdk,"clang","--version"),
            "Apple tool versions")
    paths = {name: Path(host.output(*sdk,"--find",name).strip()) for name in
             ("clang","ld","mig","iig","nm","ar","lipo")}
    require(all(p.is_absolute() and p.resolve().is_relative_to(Path(host.DEVELOPER).resolve())
                and os.access(p,os.X_OK) for p in paths.values()), "unavailable Xcode tools")
    probes = pac.compile_probes(paths["clang"], work/"pac")
    require(probes["meets_probe_contract"], "Apple PAC probe")
    return paths, dict(compiler_sha256=probes["compiler_sha256"], four_argument_ptrauth=True)


def perform(work, summary):
    revision = summary["revision"]
    checkout(revision)
    native = policy_module()
    summary["phase"] = "apple_tools"
    paths, summary["tools"] = tools(work)
    summary["phase"] = "public_inputs"
    rd = work/"build"
    rd.mkdir()
    refs = {k:b35.checkout(rd,k) for k in ("unixnu","board",*REFERENCES,"trustcache")}
    uni = refs["unixnu"]
    summary["phase"] = "strict_sources"
    details = {}
    _, env = runner.prepare(rd,refs,native,details)
    summary["phase"] = "cold bootstrap"
    runner.bootstrap(rd,env,native,details)
    obj = uni/OBJ
    source = uni/".cache/xnu-work"
    summary["phase"] = "enforcement"
    policy_step(native,source,obj,details)
    record = details["policy_restore"]
    files = native.link_inputs(obj,native.generated(obj))
    summary["bootstrap"] = dict(kernel_objects=len(files),source_sha256=record["source_sha256"],
                                object_manifest_sha256=record["object_manifest_sha256"],
                                enforcement=record["initial_values"],
                                expected_unresolved=len(details["cold"]["unresolved"]))
    summary["phase"] = "policy_input"
    policy = policy_path(work.parent)
    present = policy is not None
    if present:
        from owner_root.embedded import APP_BYTES, APP_SHA256
        receipt = policy.with_name("app.json")
        require(receipt.resolve(strict=True) == receipt and receipt.stat().st_size < 2048, "App receipt")
        app = json.loads(receipt.read_bytes())
        require(app["revision"] == revision and app["build"] == "26C5035r" and
                app["role"] == "App" and app["ephemeral_policy_verified"] is True and
                app["image_bytes"] == APP_BYTES and app["blocks"] == 13312 and
                app["image_sha256"] == APP_SHA256 and app["phase"] == "ready" and
                app["policy_c_sha256"] == digest(policy), "verified App input changed")
    summary["policy_present"] = present
    summary["phase"] = "components"
    from owner_root.transport.apple import compile_objects
    result = (compile_objects(rd,uni,env,policy_source=policy) if present
              else compile_objects(rd,uni,env))
    summary["phase"] = "abi_comparison"
    folder = rd/"opd-objects"
    units = result["objects"]
    summary["source_objects"] = {s:dict(sha256=row["sha256"],source=row["source_sha256"],
                                          subtype=row["subtype"],auth=row["auth_relocations"])
                                 for s,row in units.items()}
    original, vm = units["reference"], units[PARTS[0]]
    summary["pac_delta"] = dict(control_ufs=original["ufs_auth"], vm_ufs=vm["ufs_auth"],
                                 same_other_targets=original["other_auth_sha256"] == vm["other_auth_sha256"])
    parts, group, reference, summary["dispatch"] = inspect_inputs(folder,result,present,summary)
    require(summary["pac_delta"]["same_other_targets"] and original["ufs_auth"] in (0,1) and
            vm["ufs_auth"] == 0, "provider PAC change")
    if present:
        require(result["objects"]["policy"]["source_sha256"] == app["policy_c_sha256"], "policy copy")
    require(present, "a genuinely verified, disposable App policy is required")
    summary["group"] = dict(components=len(parts),strong=len(group.strong),weak=len(group.weak),
                            defined=len(group.defined),auth=group.auth)
    # Keep inventory and link outcomes independent. Fail on any missing VM check.
    summary["phase"] = "kernel_symbols"
    try:
        kernel = kernel_symbols(obj,files)
        summary["inventory"] = inventory(group,reference,kernel)
        summary["imports"] = classify(group,reference,kernel,present)
    except Exception as exc:
        summary["inventory_failure"] = failure(exc)
    summary["phase"] = "relocatable_link"
    try:
        summary["partial"] = partial(folder,parts,group,paths["ld"],env,summary)
    except Exception as exc:
        summary["relocatable_failure"] = failure(exc)
    summary["phase"] = "vm_archive"
    try:
        archive = make_archive(folder,parts,paths["ar"],env,result,summary)
        summary["phase"] = "force_load"
        summary["archive_link"] = partial(folder,parts,group,paths["ld"],env,summary,archive=archive)
    except Exception as exc:
        summary["archive_failure"] = failure(exc)
    summary["phase"] = "final_verification"
    require(all(digest(folder/(s+".o")) == units[s]["sha256"] for s in parts), "VM input changed")
    check_patch_list(rd,env)
    require(jsonsha({name:digest(obj/name) for name in native.link_inputs(obj,native.generated(obj))})
            == record["object_manifest_sha256"], "strict objects changed")
    checkout(revision)
    require("inventory_failure" not in summary and "relocatable_failure" not in summary and
            "archive_failure" not in summary and "imports" in summary and "partial" in summary and
            summary.get("archive_link") == summary["partial"] and present, "incomplete static checks")
    summary.update(audit="COMPLETE",phase="complete")


def failure(exc):
    # Never export free text, file paths, policy code, tool diagnostics or symbol lists.
    out = dict(kind=type(exc).__name__ if isinstance(exc,(ValueError,TypeError,RuntimeError,OSError,
               KeyError,ImportError,IndexError)) and type(exc).__module__=="builtins" else "check")
    code = getattr(exc,"public_code",None)
    if type(code) is str and code in STAGES:
        out["component_phase"] = code
    cause = exc.__cause__ or exc
    for frame, line in traceback.walk_tb(cause.__traceback__):
        rel = Path(frame.f_code.co_filename)
        if rel.is_relative_to(ROOT) and frame.f_code.co_name not in ("need","require"):
            short = rel.relative_to(ROOT).as_posix()
            if re.fullmatch(r"(?:owner_root|build_replay|b35|m1|policy_restore)/[\w/-]+\.py",short):
                out["source"] = short
                out["line"] = line
    return out


def compile_details(work):
    # Intentionally exclude policy.c, compiler command lines and all raw message text.
    folder = work/"build/opd-objects"
    safe = set(PARTS) | {BASE}
    locations = []
    for stem in sorted(safe):
        path = folder/(stem+".log")
        if not path.is_file() or path.resolve() != path:
            continue
        with path.open(errors="replace") as stream:
            for line in stream:
                if "error:" not in line or len(locations) >= 12:
                    continue
                code = next((tag for word,tag in diagnostics.CATEGORIES if word in line.lower()),"OTHER")
                hit = diagnostics.COORD.search(line)
                loc = dict(unit=stem,category=code)
                if hit:
                    loc["line"] = int(hit[2])
                    candidates = {s+".cpp" for s in (BASE,PARTS[0])} | {
                        "binding.h","binding.c","verified_root.c","verified_root.h","xnu_crypto.c",
                        "OSMetaClass.h","IOBlockStorageDevice.h","vm_kern_xnu.h","storage-abi.h"}
                    name = Path(hit[1]).name
                    if name in candidates:
                        loc["source"] = name
                locations.append(loc)
    return locations


def main():
    require(sys.platform=="darwin" and os.uname().machine=="x86_64" and os.geteuid()!=0,
            "nonroot Intel macOS required")
    require(os.environ.get("GITHUB_REPOSITORY")=="elyue-0/opd2511-build"
            and os.environ.get("GITHUB_REF")==REF, "wrong repository or ref")
    revision = os.environ["GITHUB_SHA"]
    require(re.fullmatch("[a-f0-9]{40}",revision), "revision")
    os.umask(0o077)
    temp = Path(os.environ["RUNNER_TEMP"])
    require(temp.is_absolute() and temp.is_dir() and not temp.is_symlink(), "temporary root")
    work = temp.resolve()/"opd2511-owner-link"
    require(not work.is_relative_to(ROOT) and not any(c.isspace() for c in str(work)), "output location")
    work.mkdir(mode=0o700)
    clean = {k:os.environ[k] for k in ("PATH","HOME","TMPDIR","DEVELOPER_DIR","RUNNER_TEMP")
             if k in os.environ}
    os.environ.clear()
    os.environ.update(clean,**runner.GIT,LC_ALL="C",GIT_ALLOW_PROTOCOL="https:file",PYTHONDONTWRITEBYTECODE="1")
    summary = dict(revision=revision,status="HOLD",audit="FAILED",phase="checkout",
                   kernel_linked=False,boot_demonstrated=False,physical_handoff="HOLD")
    try:
        with diagnostics.private_output(work/"orchestration.log"):
            perform(work,summary)
    except (Exception,SystemExit) as exc:
        summary["failure"] = failure(exc)
        if summary["phase"] == "components":
            summary["compiler_errors"] = compile_details(work)
    with (work/"summary.json").open("x",encoding="ascii") as output:
        json.dump(summary,output,indent=2,sort_keys=True)
        output.write("\n")
    print("M3_OR_APPLE_STATIC",summary["audit"],summary["phase"],"KERNEL_HOLD")
    return 0 if summary["audit"]=="COMPLETE" else 2


if __name__ == "__main__":
    sys.exit(main())
