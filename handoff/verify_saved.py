"""Replay the two recorded QMP observations without executing either image."""
import json
from pathlib import Path
import re
import sys

from observe import FW, FW_SHA256, HERE, records, require, sha, validate


def replay(snapshot):
    observation=json.loads((snapshot/"verification.json").read_text())
    folder=snapshot.parent
    negative=int(folder.name)
    image=folder/"esp/EFI/BOOT/BOOTAA64.EFI"
    map_file,=folder.glob("workspace/Build/**/OUTPUT/QemuRamWitness.map")
    serial=snapshot/"serial.log"
    regfile=snapshot/"registers.txt"
    pre=snapshot/"before.bin"
    post=snapshot/"after.bin"
    require(sha(image)==observation["efi_sha256"],"image drift")
    require(sha(FW)==observation["firmware_sha256"]==FW_SHA256,"firmware drift")
    require(observation["evidence"]=={p.name:sha(p) for p in (pre,post,regfile,serial,map_file)},"evidence drift")
    require(observation["physical_handoff"]=="HOLD" and observation["xnu_entered"] is False,
            "wrong scope")
    regs=regfile.read_text()
    text=serial.read_text()
    require(text.count("B28 EBS_ATTEMPT_ONCE")==1 and text.rstrip().endswith("B28 EBS_ATTEMPT_ONCE"),
            "unexpected serial transition")
    (pa,nonce),=re.findall(r"^B28 RAM_ARMED ([A-F0-9]{16}) ([A-F0-9]{16})$",text,re.M)
    (ghash,)=re.findall(r"^B28 GATE FF [0-9A-F]{4} ([0-9A-F]{16})$",text,re.M)
    offsets={int(x,16) for x in re.findall(r"^(\w+) +\w+ +0 +RamProbe$",map_file.read_text(),re.M)}
    require(len(offsets)==1 and int(nonce,16)==int((folder/"nonce").read_text()),"probe map or nonce")
    result=validate(pre.read_bytes(),post.read_bytes(),int(pa,16),int(nonce,16),negative,
                    offsets.pop(),int(ghash,16),regs)
    require(all(observation[k]==v for k,v in result.items()),"verification summary drift")
    if not negative:
        r=records(post.read_bytes())
        for reg,expected in [("X01",r[5]),("X02",r[2]),("X03",48*4096),("X09",r[15]),
                             ("X10",r[14]+0x480),("X11",5),("X12",r[23])]:
            require(int(re.search(r"\b"+reg+r"=([0-9a-fA-F]+)",regs)[1],16)==expected,reg+" mismatch")
    print(result["status"],snapshot)
    return nonce


if __name__=="__main__":
    base=Path(sys.argv[1]).resolve()
    require(base.parent==HERE and base.name.startswith("run-"),"bad run root")
    nonces=set()
    for mode in ("0","1"):
        reports=sorted((base/mode).glob("observe-*/verification.json"))
        require(reports,"no complete observation for mode "+mode)
        for report in reports:
            nonces.add(replay(report.parent))
    require(len(nonces)==2,"run identity collision")
