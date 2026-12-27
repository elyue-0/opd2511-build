"""Exercise interrupted observations and false CPU records entirely in memory."""
import json
from pathlib import Path
import re
import sys

from stage import OUT
from trace import assess, check, core, locate, record, sites, validate_site


def controls(root):
    check(root.parent == OUT and root.name.startswith("trace-"),"expected local trace")
    folder = root/"0"
    for mode in ("0","1"):
        actual = assess(root/mode)
        check(actual == json.loads((root/mode/"trace.json").read_bytes()),"record drift")
    # Truncate only the analysis. The source remains untouched.
    for end, following, status in (
        ("GetMemoryMap.call","GetMemoryMap.return",None),
        ("EBS.call","EBS.return",None),
        ("EBS.return","retain.SnapshotReady.call","0x0"),
        ("retain.DAIF","retain.ScreenImage.call","0x0"),
        ("store.0","readback.0","0x0"),
        ("readback.6","after-write.SnapshotReady.call","0x0"),
    ):
        info = locate(folder,end)
        check((info["last"],info["next"],info["ebs_return"]) == (end,following,status),end)
    check(locate(root/"1","EBS.return")["ebs_return"]=="0x8000000000000002","failed exit")
    print("7 interrupted timelines verified")
    a,b = record(folder,"pre"),record(folder,"post")
    after = (folder/"post.bgrx").read_bytes()
    rows = [json.loads(line) for line in (folder/"steps.jsonl").read_text().splitlines()]
    plan = list(sites(folder))
    index = {name:i for i,(name,_,_) in enumerate(plan)}
    for name,reg,mask,error in (
        ("GetMemoryMap.return",0,1,"EFI_STATUS"),
        ("final.B22MapOk.return",0,1,"refused"),
        ("EBS.call",1,1,"map key"),
        ("EBS.return",0,1,"EFI_STATUS"),
        ("retain.Arch.return",0,1,"refused"),
        ("retain.B22ArchSame.return",0,1,"refused"),
        ("retain.DAIF",8,0x80,"IRQ or FIQ"),
        ("retain.DAIF",33,0x40,"post DAIF"),
        ("retain.ScreenImage.return",0,1,"refused"),
        ("retain.stack",20,16,"SP sample"),
        ("retain.B22MapOk.return",0,1,"refused"),
        ("retain.OpdMapHash.return",0,1,"descriptor hash"),
        ("retain.RegionPages.return",0,1,"refused"),
        ("recheck.SnapshotReady.return",0,1,"refused"),
        ("before-write.RawMatches.return",0,1,"refused"),
        ("store.0",25,4,"pixel store"),
        ("readback.6",9,1,"pixel mismatch"),
        ("after-write.RawMatches.return",0,1,"refused"),
    ):
        i = index[name]
        _,pc,rule = plan[i]
        row = rows[i].copy()
        # Keep both views consistent to test the semantic gate, not the transport.
        value = core(row)[reg] ^ mask
        raw = bytearray.fromhex(row["gdb"])
        size = 4 if reg == 33 else 8
        raw[reg*8:reg*8+size] = value.to_bytes(size,"little")
        row["gdb"] = raw.hex()
        label = "PSTATE" if reg == 33 else f"X{reg:02d}"
        row["hmp"] = re.sub(r"\b"+label+r"=[0-9a-fA-F]+",f"{label}={value:x}",row["hmp"])
        try:
            validate_site(a,row,name,pc,rule,i >= index["EBS.return"],b.post_daif,b.final_hash,b,after)
        except ValueError as exc:
            if str(exc) != name+" "+error:
                raise
        else:
            raise ValueError("accepted false "+name)
    print("18 inconsistent CPU records rejected")


if __name__ == "__main__":
    controls(Path(sys.argv[1]).resolve())
