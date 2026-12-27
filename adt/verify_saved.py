"""Replay the saved QEMU-only ADT, boot_args and RAM logs without executing any guest."""
import argparse
import json
from pathlib import Path
import struct
import subprocess

from adt import OUT, ENTRY, PAGE, LINK, MACHINE, OPTIONS, check, digest, fixture_info, load_image
from run import audit_kernel, ramlog, validate_tables


def validate(folder, kernel=None, expected=None):
    def read(n):
        return json.loads((folder/(n+".json")).read_text())
    report=read("result")
    audit=read("audit")
    layout=read("layout")
    platform=read("platform")
    check(not report["boot_demonstrated"] and report["physical_handoff"]=="HOLD", "wrong scope")
    check(report["status"]!="HOLD","not a completed run")
    fixture=report["synthetic_fixture"]
    if fixture:
        check(kernel is None and report["status"] in ("FIXTURE_ADT_MMU_PASS","FIXTURE_ADT_RAMLOG_PASS"),"wrong mode")
        kernel=(OUT/"slice/log-lab.macho" if report.get("synthetic_log")
                else ENTRY/"slice/startup.macho")
        check(fixture_info(kernel)==audit,"fixture audit")
    else:
        check(kernel and expected and report["sha256"]==expected,"missing kernel or digest mismatch")
        check(audit_kernel(kernel,require_standalone=report["c_instruction_executed"])==audit,"kernel audit")
        check(report["status"] in ("QEMU_XNU_ARM_VM_INIT_ENTRY_PASS","QEMU_XNU_ADT_ARM_INIT_ENTRY_PASS"),"wrong mode")
    for name,h in report["files"].items():
        check(name==Path(name).name and digest((folder/name).read_bytes())==h,"evidence drift "+name)
    check(platform["machine"]==MACHINE and platform["options"]==OPTIONS and
          digest((folder/"virt.dtb").read_bytes())==platform["fdt_sha256"],"configuration changed")
    data=kernel.read_bytes()
    check(digest(data)==report["sha256"],"wrong image")
    pa,args,buf=load_image(data,audit,None,fixture,False)
    check(pa==int(layout["kernel_pa"],16) and args==int(layout["args_pa"],16),"argument address drift")
    blob=(folder/"boot_args.bin").read_bytes()
    tree=(folder/"qemu.adt").read_bytes()
    base=int(audit["image_base"],16)
    check(digest(tree)==report["adt_va_sha256"]==layout["adt_sha256"] and len(tree)==layout["tree_bytes"] and
          digest(blob)==layout["boot_args_sha256"] and len(blob)==0x480,"ADT or arguments")
    check(struct.unpack_from("<QI",blob,0x60)==(base+args+PAGE-pa,len(tree)),"ADT address")
    cmd=[OUT/"host/check",folder/"boot_args.bin",folder/"qemu.adt",str(report["cntfrq_hz"])]
    check(subprocess.check_output(cmd,text=True)==(folder/"host-check.txt").read_text(),"host reader drift")
    buf[args-pa:args-pa+len(blob)]=blob
    buf[args+PAGE-pa:args+PAGE-pa+len(tree)]=tree
    check(digest(buf)==report["loaded_sha256"],"mapped bytes changed")
    b={k:int(v,16) for k,v in read("before_tcr").items()}
    tables=validate_tables((folder/"bootstrap.bin").read_bytes(),b["x25"],pa+LINK-base,b["x24"])
    check(all(report[k]==v for k,v in tables.items()),"mapping mismatch")
    d={k:int(v,16) for k,v in read("c_target").items()}
    check(d["x0"]==base+args-pa and d["pc"]==int(audit["arm_init_va"],16) and
          d["TCR_EL1"]==int(audit["boot_tcr"],16) and d["SCTLR"]&0x1005==0x1005,"virtual entry")
    for file in folder.glob("*-ramlog.json"):
        record=json.loads(file.read_text())
        if record.get("kdebug")=="EARLY_RECORDS":
            raw=(folder/(record["stage"]+"-kdebug.bin")).read_bytes()
            check(ramlog.decode_kd(raw,record["state"]["_kd_early_index"])==record["events"],"Kdebug drift")
    for file in folder.glob("*-panic.json"):
        record=json.loads(file.read_text())
        raw=(folder/(record["stage"]+"-panic.bin")).read_bytes()
        check(raw.endswith(bytes(1)) and record["text"]==raw[:-1].decode("utf-8","replace"),"panic text drift")
    if report.get("synthetic_log"):
        check(fixture and report["negative_control"].startswith("VA/PA mismatch"),"missing wrong-PA refusal")
        check(len(read("fixture_early-ramlog")["events"])==2 and
              read("fixture_trap-panic")["text"]=="fixture stack text","fixture log incomplete")
    if not fixture and report["c_instruction_executed"]:
        check(report["secure_dt_input_match"] and report["platform_args_match"] and
              report["c_stages"][-1]=="_arm_vm_init","incomplete C evidence")
        symbols=read("symbols")
        for name in report["c_stages"]:
            check(symbols[name]==read(name.lstrip("_"))["pc"],"C address mismatch "+name)
    print(folder.name,report["status"])


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--kernel",type=Path)
    cli.add_argument("--sha256")
    opt=cli.parse_args()
    validate(opt.folder,opt.kernel,opt.sha256)
