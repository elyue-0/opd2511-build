"""QEMU-only Apple device tree and DarwinBoot-compatible handoff layout."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
ENTRY=HERE.parent/"entry"
OUT=HERE/"out"
OUT.mkdir(exist_ok=True)
sys.path.insert(0,str(ENTRY))
from entry import check, digest, emit, PAGE, WINDOW, BLOCK, LINK, load_image, fixture_info, LOW_DRAM, WINDOWS

if "UNIXNU_ROOT" in os.environ:
    SCRIPTS=Path(os.environ["UNIXNU_ROOT"]).resolve()/"scripts"
else:
    saved=OUT/"unixnu-root"
    check(saved.is_file(), "Run adt/build.sh or set UNIXNU_ROOT")
    SCRIPTS=Path(saved.read_text().strip())/"scripts"
for name,h in (
    ("unixnu/devicetree.py","7dff66a152ee856d02b68e0cfc72638d9ff9f591006c84c700d34bb71ac7674d"),
    ("unixnu/util.py","4ea3213a727fc52760791b48ea45699ce074b4f8dc8bc5c7131b54ef277a95c5")):
    check(digest((SCRIPTS/name).read_bytes())==h,"upstream source drift: "+name)
sys.path.insert(0,str(SCRIPTS))
from unixnu.devicetree import read_fdt, node, registers

MACHINE="virt,accel=tcg,secure=off,virtualization=off,gic-version=3"
OPTIONS=["-cpu","max","-m","1024","-smp","1","-nodefaults","-display","none","-monitor","none",
         "-serial","none","-nic","none","-no-reboot","-icount","shift=0,align=off,sleep=off"]
# Explicit TCG model: one counted instruction per virtual ns. This is not a
# measurement of an external CPU clock or a property of the target tablet.
VIRTUAL_CLOCK=1_000_000_000


def platform(out, options=OPTIONS):
    view=out/"virt.dtb"
    cmd=["qemu-system-aarch64","-machine",MACHINE+f",dumpdtb={view}",*options]
    subprocess.run(cmd,check=True,timeout=8)
    root=read_fdt(view.read_bytes())
    def one(pred):
        (v,)=tuple(n for n in root.walk() if pred(n) and n.enabled())
        return v
    cpu=one(lambda n:n.strings("device_type")==["cpu"])
    ram=one(lambda n:n.strings("device_type")==["memory"])
    gic=one(lambda n:"arm,gic-v3" in n.strings("compatible"))
    pclk=one(lambda n:n.name=="apb-pclk" and "fixed-clock" in n.strings("compatible"))
    (dram,)=registers(ram)
    dist,redist=registers(gic)
    expected=int(options[options.index("-m")+1])<<20
    check(expected in WINDOWS and dram==(0x40000000,expected) and registers(cpu)==[(0,0)],"unexpected QEMU memory or CPU")
    check(dist==(0x08000000,0x10000) and redist==(0x080a0000,0xf60000),"unexpected GIC")
    check(root.strings("compatible")==["linux,dummy-virt"],"wrong platform")
    info={"qemu":subprocess.check_output([cmd[0],"-version"], text=True).splitlines()[0],
          "machine":MACHINE,"options":options,"fdt_sha256":digest(view.read_bytes()),
          "ram":dram,"gic":[dist,redist],"cpu_fdt_compatible":cpu.strings("compatible")[0],
          "apb_hz":pclk.scalar("clock-frequency"),"virtual_clock_hz":VIRTUAL_CLOCK,
          "clock_model":"1 ns/instruction" if "-icount" in options else "nominal guest CPU frequency, no icount"}
    emit(out/"platform.json",info)
    return info


def make_tree(info, cntfrq, *, volatile=False, method_source=None):
    check(0<cntfrq<1<<32 and info["apb_hz"]>0,"clock")
    u32=lambda n:struct.pack("<I",n)
    u64=lambda n:struct.pack("<Q",n)
    dram,size=info["ram"]
    (gd,gs),(rd,rs)=info["gic"]
    cpu=node("cpu0",[("state",b"running\0"),("reg",u32(0)),("device_type",b"cpu\0"),
                     ("compatible",info["cpu_fdt_compatible"].encode()+b"\0"),
                     ("timebase-frequency",u32(cntfrq)),("bus-frequency",u32(info["apb_hz"])),
                     ("clock-frequency",u32(info["virtual_clock_hz"]))])
    intc=node("intc",[("compatible",b"arm,gic-v3\0"),("reg",struct.pack("<4Q",0,gs,rd-gd,rs))])
    cells, bank, services = [], [], []
    if volatile:
        from platform_lab.volatile import qemu_inputs
        bank, options_node = qemu_inputs(SCRIPTS.parent)
        services = [options_node]
        cells = [("#address-cells",u32(2)),("#size-cells",u32(2))]
    if method_source is not None:
        from platform_lab.source_method import extract
        check(volatile, "algorithm input requires volatile platform")
        bank = [*bank, extract(method_source)]
    return node("device-tree",[("model",b"qemu-entry-fixture\0"),("compatible",b"linux,dummy-virt\0"),*cells],[
        node("chosen",[("random-seed",os.urandom(256)),("dram-base",u64(dram)),("dram-size",u64(size)),
                       ("darwinboot-memory-size",u64(WINDOW)),*bank],[node("memory-map"),node("manifest-properties")]),
        node("cpus",children=[cpu]),node("defaults",[("vmm-present",u32(1))]),
        *services,node("product",[("product-name",b"QEMU virt\0"),("model",b"linux,dummy-virt\0")]),
        node("arm-io",[("device_type",b"qemu-virt\0"),*cells,("ranges",struct.pack("<3Q",0,gd,rd+rs-gd))],[intc])])


def bind(data,meta,fixture,out,info,cntfrq,*,volatile=False,method_source=None):
    tree=make_tree(info,cntfrq,volatile=volatile,method_source=method_source)
    if volatile:
        from platform_lab.volatile import verify_adt
        emit(out/"volatile.json",verify_adt(tree,method=method_source is not None))
    base=int(meta["image_base"],16)
    dram,size=info["ram"]
    pa,args,mem=load_image(data,meta,None,fixture,False,dram_size=size)
    check(dram<=pa and pa+WINDOW<=dram+size,"window outside QEMU RAM")
    tree_pa=args+PAGE
    end=((tree_pa+len(tree)+PAGE-1)&-PAGE)
    top=(end+16383)&-16384
    check(top-pa<=WINDOW-BLOCK and args%16384==0 and len(tree)<PAGE*3, "DarwinBoot layout")
    mem.extend(bytes(top-pa-len(mem)))
    off=args-pa
    kva=base+tree_pa-pa
    struct.pack_into("<Q",mem,off+32,top)
    struct.pack_into("<QI",mem,off+0x60,kva,len(tree))
    mem[tree_pa-pa:tree_pa-pa+len(tree)]=tree
    (out/"boot_args.bin").write_bytes(mem[off:off+0x480])
    (out/"qemu.adt").write_bytes(tree)
    verify(out,cntfrq)
    emit(out/"layout.json",dict(args_pa=hex(args),adt_pa=hex(tree_pa),adt_va=hex(kva),top_pa=hex(top),
         tree_bytes=len(tree),adt_sha256=digest(tree),boot_args_sha256=digest(mem[off:off+0x480]),cntfrq=cntfrq,
         kernel_pa=hex(pa),kernel_base=hex(base),window=WINDOW,guest_memory_only=True))
    return pa,args,mem,tree


def host_command(out,cntfrq,dram,*,ram=False,origin="noble"):
    cmd=[OUT/"host/check",out/"boot_args.bin",out/"qemu.adt",str(cntfrq)]
    if dram!=LOW_DRAM:
        cmd.append(str(dram))
    if ram:
        from platform_lab import ram as inputs
        restore = origin=="restore"
        expected = (768<<20,368<<20) if restore else (512<<20,128<<20)
        check(dram==4<<30 and (inputs.window_for(origin),inputs.size_for(origin))==expected,
              "unexpected host RAMDisk profile")
        cmd.append("--restore-apfs" if restore else "--blank-apfs")
    else:
        check(origin=="noble","RAM origin without fixture")
    return cmd


def verify(out,cntfrq,*,ram=False,origin="noble"):
    platform_info=json.loads((out/"platform.json").read_text())
    cmd=host_command(out,cntfrq,platform_info["ram"][1],ram=ram,origin=origin)
    result=subprocess.run(cmd,capture_output=True,text=True,timeout=5)
    check(result.returncode==0 and result.stdout.startswith("XNU_SECURE_DT_HOST_PASS"),
          "SecureDT check failed: "+result.stderr)
    (out/"host-check.txt").write_text(result.stdout)
    print(result.stdout.strip(),flush=True)


def selftest():
    out=Path(tempfile.mkdtemp(dir=OUT,prefix="adt-test-"))
    print(out,flush=True)
    info=platform(out)
    f=ENTRY/"slice/startup.macho"
    # This is the same counter frequency as the tested QEMU TCG configuration.
    # Actual launches below cross-check CNTFRQ_EL0 through GDB.
    cntfrq=62500000
    _,_,_,tree=bind(f.read_bytes(),fixture_info(f),True,out,info,cntfrq)
    for name,change in (("missing-chosen",tree.replace(b"chosen\0",b"absent\0")),
                        ("missing-dram",tree.replace(b"dram-size\0",b"wrongsize\0")),
                        ("no-running",tree.replace(b"running\0",b"waiting\0"))):
        bad=out/(name+".adt")
        bad.write_bytes(change)
        test=subprocess.run([OUT/"host/check",out/"boot_args.bin",bad,str(cntfrq)],
                           capture_output=True,text=True,timeout=5)
        check(test.returncode==3,name+" accepted or crashed")
        print("refused",name,test.stderr.strip())
    print("HOST_FIXTURE_PASS")


if __name__=="__main__":
    selftest()
