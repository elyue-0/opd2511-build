"""List offline regressions. Only --run-host runs the fixed, reviewed Linux subset."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]

# Keep the executable selectors in code. Neither quick.sh, a README nor a new
# test file can opt a command in. The digest covers the named test source only.
HOST = {
    "archive_budget.test_budget":"9644637ee72d6d98c751a33637bcff81d32f6b576ae46fe9b0775824b963f964",
    "archive_budget.test_m3_replay":"170a9a24cc523e5eaee6905dba4069c11046c9067a893e99c255d19fc59a8083",
    "archive_budget.test_plan":"0e53762b735d8f762795f998e59574c563d49794bc6ba575328142b89401cbaf",
    "boot_contract.test_chosen":"369e445fec965f0975644fe79afc4a7e603b1e81767e7f8f468afcc8929abe91",
    "boot_contract.test_contract":"489dd541836d8107955e6dedc2375697178836bcf9728dbaad1bec61454054a4",
    "boot_contract.test_paired":"4f178e0afe0cf77ba82a1df70fa03fc74c125c19e5a7124cb87df4583a88ab9c",
    "build_host.test_budget":"96001c500626bde2b8614a57385a20209299ca5c571898636fd6f41efc1e9277",
    "build_host.test_regress":"a9116d936ef5ac78cb11d10d26b9881dce23b883cc8e23e65fe98e1bd0af457d",
    "build_replay.test_catalog":"14f22bd00c7eae4d5392a5e328130642ba7c3736bc86d596acf25cc4bd02e6e1",
    "build_replay.test_doconf":"8350b4222ad2056b363b4cc561d461c416e2cf4ecd6a40dbad4a542715c54627",
    "build_replay.test_receipts":"2ffae81467bae85011ea9cdabe83b714b2c045efef38ddcb687f904ee75ebd19",
    "build_replay.test_recheck":"b850880d41dcd73b9830b776f5182e577d20bf5947dd3c59f023caa936d19fd7",
    "build_replay.test_runner":"2ff8a7eeffae5427a85f002cb6dd7cc065500afa47d138fd6cccbba2a10349b7",
    "chain.test_readback":"e381c64cd5e82549526523be3e076046d6893f45aded0b191bd3582f927b33b2",
    "entry_optical.test_diagnose":"401ba51a63f09131213faefa853ecbffba3617200c6f74db1d102fd80aeff332",
    "entry_optical.test_sequence":"6389f62c073082fe53b3db42906fba47edfaf2b8fbf161ea543ca62d3aae9bc8",
    "entry_transport.test_fourth":"c64ab15030284fdc005f82d66aa2b58c520e9f1b2e23e5118d5ee9154b505ee0",
    "entry_transport.test_preflight":"f72be2a07f93245699134d8c36b9aa9e8c39c3f4a57ed9687a5a63e242711246",
    "graphics_stack.test_graphics":"1f1831079b9aea8f407d1c5eb8292d054cba7b97c5496ba932d2fb32a5ec7d0b",
    "handoff.test_modules":"e0fcd2f6c01fe3c08776d33d0063739aad2a93bf74eda9a9e835c43e9b7f39c0",
    "m1.test_cache":"4ae1b4a55e5647372decabf1ad91a3355094eb14ae93354ba3b2fc2005112b28",
    "m1.test_diagnostic":"a5cdbdac4352e2d89bfc372abc194ddca95defa6d245abd358301794c85a5e8f",
    "m1.test_kernel_audit":"dc41f07460b96b5271b619884d04b8249defeba040f0ec6c4af748cae2f26d1b",
    "m1.test_pseudo":"5e699dd5ce2814715449c144d2e329f6b31b1f0d40572004f3b673e300de5a3f",
    "platform_lab.test_replay_memory":"4ef31e9ec0b8ffd2073d4b9ac1b1d632f01a4b751f9360d29d06b33a8a61cea9",
}

# Ordered catalogue, never passed to subprocess. Mixed suites stay here even
# when their private or tool-dependent classes would skip on a fresh checkout.
LIST_ONLY = {
    "local": (
        ("Sparse-file test with synthetic data, no firmware", "entry_transport.test_armvirt"),
        ("Temporary Git history and bash", "build_replay.test_proposal"),
        ("Local PyAV with libx264", "entry_optical.test_video"),
        ("Pinned public metadata for optional classes", "upstream_mini.test_check"),
        ("Two synthetic tests writing temporary files inside their package",
         "entry_telemetry.test_decode entry_telemetry.test_pair"),
    ),
    "private": (
        ("Archived Android and rescue data", "android_return.test_review board_storage.test_slot_audit "
         "memory_history.test_report memory_history.test_provenance memory_history.test_capacity"),
        ("Historical FDT, boot records and source snapshots", "boot_contract.test_topology "
         "entry_optical.panel.test_android entry_optical.panel.test_panel platform_irq.test_power"),
        ("Sealed entry images and local captures, LLVM 22 utilities for binary checks",
         "entry_board.test_labels entry_cpu.test_audit entry_cpu.test_profile entry_transport.test_transport "
         "bootstrap_trace.test_board_profile bootstrap_trace.test_early bootstrap_trace.test_sparse "
         "bootstrap_trace.test_verify"),
        ("Saved ArmVirt frames and PyAV for video", "entry_optical.test_preflight entry_optical.test_profiles"),
        ("Archived trial captures, see trial4/README.md", "trial4.test_native trial4.test_result"),
        ("Workspace and historical Apple build inputs", "build_replay.catalog"),
        ("Pinned XNU sources and OPD_MIG_ROOT", "build_replay.test_mig"),
        ("Pinned OPD_RAMFB_RUNS and OPD_SOURCE_CHAIN", "source_checks.test_ramfb"),
        ("Local recovery manifest and APFS inputs", "offline.root_contract.test_pid1 "
         "offline.root_contract.test_inventory pid1_trace.test_dyld_layout"),
        ("Pinned PID 1 captures and fileset, see pid1_trace/README.md", "pid1_trace.historical "
         "pid1_trace.test_reason pid1_trace.test_first_user pid1_trace.test_identity"),
        ("OPD_TRUST_MATERIALS, OPD_DESKTOP_MEDIA and OPD_ROOT_PATH_CAPTURES as applicable",
         "root_path.test_root root_path.test_media root_path.test_canonical root_path.test_decoders "
         "board_storage.test_window pid1_trace.test_login pid1_trace.test_boot_config root_path.test_cache_supply"),
        ("Frozen checkout, OPD_TRUST_BUILD and OPD_TRUST_CHAIN, local cryptography and pyasn1",
         "trust_inputs.test_policy trust_inputs.test_review"),
    ),
    "compiler": (
        ("Clang with arm64e support, optional historical compiler receipts",
         "build_replay.test_object_cache build_replay.test_pac"),
        ("Clang 22, historical FDT and local source cache",
         "board_timing.test_optional boot_contract.test_dram boot_contract.test_regions"),
        ("Clang 22, LLVM and sanitizers for synthetic fixtures, optional PyAV",
         "optical_lab.test_lab optical_lab.test_rolling optical_lab.test_compact"),
        ("Pinned build cache, local configuration and compiler diagnostics", "policy_restore.test_restore"),
        ("Clang 22 and sealed maps", "entry_windows.test_boundary"),
        ("Clang 22 with sanitizers, upstream snapshot and touch header",
         "entry_optical.panel.test_timing entry_optical.panel.test_touch"),
        ("LLVM utilities and OPD_SOURCE_CHAIN for the private replay", "source_checks.test_compare"),
    ),
    "qemu": (
        ("Diskless TCG, AArch64 binutils, 64 MiB", "pid1_trace.test_el0"),
        ("Diskless TCG, Clang/LLD 22, archived platform inputs and linked kernels",
         "platform_irq.test_delivery platform_irq.test_idle platform_irq.test_deadline platform_irq.test_dispatch"),
    ),
}
SCRIPTS = {"build_replay.catalog","pid1_trace.historical","pid1_trace.test_reason",
           "pid1_trace.test_first_user","pid1_trace.test_identity","pid1_trace.test_el0"}
GROUPS = ("host",*LIST_ONLY)


def command(name):
    """Some legacy tests use sibling imports. Set cwd instead of changing sys.path."""
    package,_,short = name.rpartition(".")
    local = package in ("m1","graphics_stack")
    cwd = package if local else "."
    args = ["python3","-B","-m"]
    if name not in SCRIPTS:
        args.extend(("unittest","-v"))
    args.append(short if local else name)
    return cwd,args


def inventory():
    for name in HOST:
        yield "host",name,"Linux Python 3.11+, repository and temporary scratch"
    for group,batches in LIST_ONLY.items():
        for requirements,names in batches:
            for name in names.split():
                yield group,name,requirements


def quick_coverage(script):
    """Compare explicit quick.sh selectors. No command is sourced or executed."""
    listed = {name for _,name,_ in inventory()}
    named = set()
    for line in script.splitlines():
        if line.strip().startswith("run_group "):
            args = line.split()
            if args[2:5]==["python3","-B","-m"]:
                named.update(args[7:] if args[5:7]==["unittest","-v"] else args[5:6])
    return dict(explicit=len(named),unmapped=sorted(named-listed))


def outcome(proc):
    """Do not count an empty loader or a skipped case as a passed module."""
    result = re.findall(r"^Ran (\d+) tests? in [^\n]+$", proc.stdout, re.M)
    count = int(result[0]) if len(result)==1 else 0
    success = proc.returncode==0 and count>0 and proc.stdout.rstrip().endswith("\nOK")
    return dict(status="pass" if success else "incomplete", cases=count, exit=proc.returncode)


def execute(name,root):
    if name not in HOST or sys.platform!="linux":
        raise ValueError("outside reviewed Linux subset")
    cwd,args = command(name)
    path = root/(name.replace(".","/")+".py")
    if not path.is_file() or path.resolve()!=path:
        return dict(status="missing_or_redirected")
    if hashlib.sha256(path.read_bytes()).hexdigest()!=HOST[name]:
        return dict(status="review_required")
    try:
        proc = subprocess.run(args,cwd=root/cwd,env={"PATH":"/usr/bin:/bin","LC_ALL":"C.UTF-8",
                              "PYTHONDONTWRITEBYTECODE":"1","PYTHONNOUSERSITE":"1"},
                              stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT,text=True,timeout=40)
    except subprocess.TimeoutExpired:
        return dict(status="timeout")
    except OSError:
        return dict(status="unavailable")
    return outcome(proc)


def report(root, *, run=False, group=None, only=None):
    if run and group not in (None,"host") or only is not None and only not in HOST:
        raise ValueError("only reviewed host modules can be selected for execution")
    rows = []
    for category,name,requirements in inventory():
        if group and group!=category or only and name!=only or run and category!="host":
            continue
        cwd,argv = command(name)
        line = shlex.join(argv)
        if cwd!=".":
            line = f"(cd {cwd} && {line})"
        row = dict(group=category,module=name,command=line,requires=requirements,status="listed")
        if run:
            row.update(execute(name,root))
        rows.append(row)
    if not rows:
        raise ValueError("empty selection")
    groups = {key:dict(Counter(r["status"] for r in rows if r["group"]==key))
              for key in GROUPS if any(r["group"]==key for r in rows)}
    script = root/"build_replay/quick.sh"
    quick = quick_coverage(script.read_text()) if script.is_file() and script.resolve()==script else None
    return dict(mode="host" if run else "list",groups=groups,commands=len(rows),quick=quick,
                passed_cases=sum(r.get("cases",0) for r in rows if r["status"]=="pass"),rows=rows)


def main():
    cli = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    cli.add_argument("--run-host",action="store_true")
    cli.add_argument("--group",choices=GROUPS)
    cli.add_argument("--only",choices=sorted(HOST),help="one reviewed host module")
    cli.add_argument("--json",action="store_true")
    opt = cli.parse_args()
    try:
        result = report(ROOT,run=opt.run_host,group=opt.group,only=opt.only)
    except ValueError as exc:
        cli.error(str(exc))
    if opt.json:
        print(json.dumps(result,indent=2))
    else:
        for row in result["rows"]:
            print(f'[{row["group"]} {row["status"]}] {row["command"]}  # {row["requires"]}')
        print(json.dumps({k:v for k,v in result.items() if k!="rows"}))
    return int(opt.run_host and any(row["status"]!="pass" for row in result["rows"]))


if __name__=="__main__":
    sys.exit(main())
