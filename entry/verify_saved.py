"""Independent replay of the captured integer registers and page-table dump."""
import argparse
import json
from pathlib import Path
import re
import struct

from entry import HERE, LINK, PAGE, WINDOW, ADDR_MASK, check, digest, load_image, validate_tables, audit_kernel, fixture_info


def replay(path, kernel, expected):
    root=path.resolve()
    check(root.parent==HERE, "unexpected location")
    def read(file):
        return json.loads((root/file).read_text())

    report=read("result.json")
    fixture=report["synthetic_fixture"]
    negative=report["negative_control"]
    if fixture:
        check(kernel is None, "fixture cannot be accepted as a kernel")
        kernel=HERE/"slice/startup.macho"
        audit=fixture_info(kernel)
    else:
        check(expected and expected==report["sha256"] and not negative,"kernel hash or invalid negative test")
        audit=audit_kernel(kernel)
    data=kernel.read_bytes()
    check(digest(data)==report["sha256"] and audit==read("audit.json"),"input or audit mismatch")
    check(report["physical_handoff"]=="HOLD" and report["boot_demonstrated"] is False,"scope")
    for file,h in report["files"].items():
        check(Path(file).name==file and digest((root/file).read_bytes())==h,"evidence drift "+file)
    def state(label):
        raw=(root/(label+".txt")).read_text()
        obj={k:int(v,16) for k,v in read(label+".json").items()}
        for name in ("PC","SP","X00","X01","X20","X22","X23","X24","X25","X30"):
            k=name.lower() if name[0]!="X" else "x"+str(int(name[1:]))
            check(obj[k]==int(re.search(r"\b"+name+r"=([0-9a-fA-F]+)",raw)[1],16),"QMP "+k)
        return obj

    pa0,pa,window,top=struct.unpack_from("<4Q",(root/"boot_args.bin").read_bytes(),8)
    base=int(audit["image_base"],16)
    check(pa0==base and window==WINDOW,"unexpected boot args")
    pa-= PAGE if negative else 0
    text_pa=pa+LINK-base
    args=int(report["args_pa"],16)
    check(pa<args and args+0x480<=top<=pa+WINDOW,"argument bounds")
    expected_pa,expected_args,image=load_image(data,audit,None,fixture,negative)
    check(pa==expected_pa and args==expected_args and digest(image)==report["loaded_sha256"]
          and image[args-pa:args-pa+0x480]==(root/"boot_args.bin").read_bytes(),"staged image mismatch")
    e=state("entry")
    f=state("first_cpu")
    b=state("before_tcr")
    c=state("after_tcr")
    check(e["pc"]==pa+int(audit["entry_va"],16)-base and e["x0"]==args and not e["SCTLR"]&0x1005,
          "entry")
    check(f["pc"]==pa+int(audit["first_cpu_va"],16)-base and f["x0"]==args, "first CPU")
    check(b["pc"]==pa+int(audit["tcr_write_va"],16)-base and b["x20"]==args and b["TCR_EL1"]==0 and
          b["x1"]==int(audit["boot_tcr"],16) and c["TCR_EL1"]==b["x1"] and c["pc"]==b["pc"]+4
          and c["ESR_EL1"]==0 and not c["SCTLR"]&0x1005,"MSR transition")
    arm=int(audit["arm_init_va"],16)
    if negative:
        check(b["x30"]+PAGE==arm and report["status"]=="FIXTURE_PHYS_BASE_MISMATCH_REFUSED",
              "wrong physical base accepted")
    else:
        check(b["x30"]==arm and b["x22"]==LINK and b["x23"]==text_pa and b["x24"]==WINDOW-(LINK-base),
              "C target or window")
        values=validate_tables((root/"bootstrap.bin").read_bytes(),b["x25"],text_pa,b["x24"])
        check(all(report[k]==v for k,v in values.items()),"table mismatch")
        if report["mmu_enabled_at_stop"]:
            d=state("arm_init_target")
            check(d["pc"]==arm and d["x0"]==args+base-pa and d["TCR_EL1"]==c["TCR_EL1"]
                  and d["SCTLR"]&0x1005==0x1005 and d["ESR_EL1"]==0
                  and d["TTBR0_EL1"]&ADDR_MASK==b["x25"] and d["TTBR1_EL1"]&ADDR_MASK==b["x25"]+PAGE,
                  "MMU transition")
            check(report["status"]==("FIXTURE_MMU_TARGET_PASS" if fixture else "QEMU_XNU_ARM_INIT_ENTRY_PASS"),
                  "scope mismatch")
        else:
            check(report["status"]==("FIXTURE_TCR_PASS" if fixture else "QEMU_XNU_TCR_PASS"),"scope mismatch")
    print(report["status"],root.name)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder",type=Path)
    p.add_argument("--kernel",type=Path)
    p.add_argument("--sha256")
    o=p.parse_args()
    replay(o.folder,o.kernel,o.sha256)
