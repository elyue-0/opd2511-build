"""Negative controls on decoded instruction records only. No PE writes or execution."""
import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from board_entry_memory import entry_paths as e


def exercise(image, result, profile):
    sites = result["sites"]
    ins, text = e.disassemble(image)
    darwin, call = e.entry_blob(ins,text)
    thunk, worker = e.worker(ins)
    slots = e.dispatches(ins,thunk,darwin)
    flow, post = e.exit_pair(ins,worker,slots,darwin)
    cases = 0

    def reject(test):
        nonlocal cases
        try:
            test()
        except ValueError:
            cases += 1
        else:
            raise AssertionError("invalid input accepted")

    def negative(pc, record, check):
        changed = ins.copy()
        e.need(changed[pc]!=record, "unchanged negative")
        changed[pc] = record
        reject(lambda:check(changed))

    def returned(changed):
        e.exit_pair(changed,worker,slots,darwin)

    def checked(changed):
        e.context(changed,sites,post,darwin,profile)

    def edge(changed):
        e.gate(changed,flow,post,darwin,call)

    ebs = flow["exit"]
    negative(ebs-8, "ldr x1, [x19, #0x130]",returned)
    negative(ebs+4, "mrs x0, DAIF",returned)
    negative(ebs+8, ins[ebs+8].replace("cbnz","cbz"),returned)
    negative(ebs+12, "msr DAIFSet, #0x3",returned)
    negative(ebs+16, "yield",returned)
    negative(ebs+36, "mov x1, x19",returned)
    negative(ebs+28, "blr x8",returned)
    negative(e.target(ins[ebs+8]), "ret",returned)
    negative(sites["final_map"]+4, "blr x8",returned)
    negative(sites["raw_stored"]-8, "cmp x9, #0xc0",edge)
    negative(sites["final_daif"]+4, "cmp x8, #0x300",edge)
    negative(sites["ctr"]+12, "sub x9, x9, #0x8",checked)
    negative(sites["profile"]+60, "movk w10, #0x1, lsl #16",checked)
    negative(sites["post_verify"]-4, "mov w1, #0x1",checked)
    negative(sites["enter"]+12, "mov x19, x1",checked)
    negative(sites["verify_body"]+68, "mov w1, #0x0",checked)
    negative(sites["worker"], "mov w9, #0x9000000",lambda x:e.uart(x,"Board"))
    reject(lambda:e.uart(ins,"Board" if profile=="Qemu" else "Qemu"))
    reject(lambda:e.entry_blob(ins,bytes(len(text))))
    # Change each argument independently in the decoded records.
    args = result["args"][0][1]
    entry = result["args"][1][1]
    top = result["payload_cache_bytes"]-e.PREFIX
    for i,record in enumerate(("mov x0, xzr","mov x1, xzr","ldr x2, [x19, #0x6950]",
                               "mov w3, #0x4000","mov x4, x8","mov x5, x8")):
        writes = [p for p in range(sites["setup"],call,4)
                  if ins[p].split()[1] in (f"w{i},",f"x{i},")]
        negative(writes[-1],record,lambda x:e.arguments(x,call,args,entry,top))
    print(f"PASS {profile} static paths and {cases} rejected records, {result['pe_sha256']}")


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pe",type=Path,required=True)
    parser.add_argument("--pe-sha256",required=True)
    parser.add_argument("--kernel",type=Path,required=True)
    parser.add_argument("--sha256",required=True)
    parser.add_argument("--target",choices=("Board","Qemu"),required=True)
    args = parser.parse_args()
    result = e.audit(**vars(args))
    image = args.pe.read_bytes()
    e.need(e.sha(image)==args.pe_sha256, "PE changed")
    exercise(image,result,args.target)
