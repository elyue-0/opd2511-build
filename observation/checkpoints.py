"""Locate observation sites from an ArmVirt build's PE code and linker map."""
import re
import struct
import subprocess

from verify import check


def executable(image):
    pe, = struct.unpack_from("<I", image, 60)
    check(image[pe:pe+6] == b"PE\0\0\x64\xaa", "AArch64 PE")
    n, = struct.unpack_from("<H", image, pe+6)
    p = pe+24+struct.unpack_from("<H", image, pe+20)[0]
    section, = [i for i in range(p,p+40*n,40) if image[i:i+8].rstrip(b"\0") == b".text"]
    size, va, raw_size, offset = struct.unpack_from("<4I", image, section+8)
    check(0 < size <= raw_size and offset+raw_size <= len(image), "text bounds")
    return va, image[offset:offset+size]


def sites(folder):
    """Only accept this known code shape. Neither linked nor guest addresses are constants."""
    img = folder/"QemuObservation.efi"
    symbols = {name:int(rva,16) for rva,name in re.findall(
        r"^([0-9a-f]+) +\w+ +0 +(\w+)$", (folder/"link.map").read_text(), re.M)}
    asm = subprocess.check_output(["llvm-objdump-22","-d","--no-show-raw-insn",img],text=True)
    ins = {int(addr,16):" ".join(line.split()).split(" //")[0]
           for addr,line in re.findall(r"^ +([a-f0-9]+):\s+(.+)$",asm,re.M)}

    def locate(fn, limit, query):
        return [pc for pc,op in ins.items() if symbols[fn] <= pc < symbols[limit] and op == query]

    def worker(op):
        return locate("Worker","Post",op)

    def post(op):
        return locate("Post","ScreenImage",op)

    def snap(op):
        return locate("SnapshotReady","PostHold",op)

    def call(seq,name):
        target = symbols[name]
        branch, = {op for op in ins.values() if op.startswith(f"bl {target:#x} ")}
        return seq(branch)

    # A call/return pair localizes a nonreturn as well as a false result.
    def gate(tag, pc, result="bool"):
        yield tag+".call",pc,""
        yield tag+".return",pc+4,result

    yield "worker",symbols["Worker"],"ctx"
    capture, = call(worker,"Capture")
    def during_map(op):
        return locate("Capture","Object",op)
    get, = during_map("blr x9")
    check(ins[get-32] == "ldr x9, [x0, #0x38]", "GetMemoryMap site")
    valid, = call(during_map,"B22MapOk")
    yield "final.Capture.call",capture,""
    yield "GetMemoryMap.call",get,"map"
    yield "GetMemoryMap.return",get+4,"map_status"
    yield from gate("final.B22MapOk",valid)
    yield "final.Capture.return",capture+4,"bool"
    for name in ("Arch","B22ArchSame","ScreenImage","SameGop","RegionPages","RawMatches","OpdMapHash"):
        pc, = call(worker,name)
        yield from gate("final."+name,pc,"hash" if name=="OpdMapHash" else "bool")
    ebs, = worker("blr x8")
    check(ins[ebs-8] == "ldr x8, [x8, #0xe8]" and ins[ebs-4] == "ldr x1, [x20, #0xd8]" and
          ins[ebs+4] == "str x0, [x20, #0xe0]", "EFI exit call site")
    yield "EBS.call",ebs,"key"
    yield "EBS.return",ebs+4,"status"
    if folder.name == "1":
        pc, = worker("wfe")
        yield "rejected",pc,""
        return
    snapshots = call(post,"SnapshotReady")
    reads = call(post,"RawMatches")
    check(len(snapshots) == len(reads) == 4, "snapshot count")
    timer, = post("mrs x10, CNTFRQ_EL0")
    store, = post("str w8, [x25, x23]")
    check(ins[store+4] == "dsb sy" and ins[store+8] == "ldr w9, [x25, x23]" and
          ins[store+12] == "cmp w9, w8", "pixel readback sequence")
    irq, = snap("tst x8, #0xc0")
    stack, = snap("tst x20, #0xf")
    for i,label in enumerate(("retain","recheck","before-write","after-write")):
        yield label+".SnapshotReady.call",snapshots[i],"ctx"
        for name in ("Arch","B22ArchSame","ScreenImage","B22MapOk","OpdMapHash","RegionPages"):
            pc, = call(snap,name)
            if name == "ScreenImage":
                yield label+".DAIF",irq,"mask"
            if name == "B22MapOk":
                yield label+".stack",stack,"sp"
            yield from gate(label+"."+name,pc,"hash" if name=="OpdMapHash" else "bool")
        yield label+".SnapshotReady.return",snapshots[i]+4,"bool"
        yield from gate(label+".RawMatches", reads[i])
        if i == 0:
            yield "retained",timer,""
        if i == 2:
            # Blue locator covers the first six pixels. Observe the first changed
            # pixel too, without inserting any store or modifying any register.
            for x in range(7):
                yield "store."+str(x),store,"pixel"
                yield "readback."+str(x),store+12,"readback"
    pc, = post("wfe")
    yield "post",pc,""
