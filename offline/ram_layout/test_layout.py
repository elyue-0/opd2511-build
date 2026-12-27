"""Offline layout regressions against the archived high ArmVirt chain.

python3 -B -m offline.ram_layout.test_layout -v

Uses no kernel or disk image. Only the old 256 MiB aperture has a captured
allocation and translation proof here. Larger-window cases test arithmetic,
the real DarwinBoot placement routine and the real XNU SecureDT reader.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest

from chain.run import records, reservation, validate_tables
from platform_lab.vfs import MINIMAL, STORAGE
from offline.ram_layout.layout import (ALIGN, BANKS, BLOCK, LARGE_WINDOW, LINK, PAGE, WINDOW,
                                      RESTORE_BYTES, RESTORE_WINDOW, bind, original_tree,
                                      plan, verify)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RUN = ROOT/"chain/test-7xf_yqz0"
REPORT = "f5fc8be72d1e5be3e72d9e01a17ae582cc1c774b49b89112a1f590caec050a83"


def locked(raw, sha):
    if hashlib.sha256(raw).hexdigest()!=sha:
        raise ValueError("input drift")
    return raw


def host_reader(work):
    # Reuse the platform compatibility preamble, without importing its CLI.
    xnu = Path((ROOT/"adt/out/unixnu-root").read_text().strip())/"refer/xnu"
    for name,digest in (
        ("gen/device_tree.c","8dccf6192ddaf4c77e504912a44883447a2eae23e3c7f149e0b0997042903614"),
        ("pexpert/arm64/boot.h","479a74f100116358a0e425d8deefc62c5bcbee72e49e69721c9e2d9c53465cd3"),
        ("pexpert/device_tree.h","4778156e16addc5cd631be849e6cb72c2eed7c6de6346e3638e5e5756a31e37c")):
        raw = locked((xnu/"pexpert"/name).read_bytes(),digest)
        (work/Path(name).name).write_bytes(re.sub(rb"(?m)^#include .*\n",b"",raw))
    consumer = locked((xnu/"iokit/bsddev/IOKitBSDInit.cpp").read_bytes(),
                      "5983503bde9fa5af3d400770efa25856805ad0cbd9c91964c93785e974085f8a")
    vm = locked((xnu/"osfmk/arm64/arm_vm_init.c").read_bytes(),
                "9e17da181e72144d27df4ce256988226bfef0e41c0744fc9ef6466f0844c2a32")
    if (b'getProperty("RAMDisk")' not in consumer or
        b'ml_static_ptovirt(ramdParms[0]) >> 12, (unsigned int) (ramdParms[1] >> 12)' not in consumer or
        b"first_avail_phys = avail_start = args->topOfKernelData" not in vm):
        raise ValueError("XNU consumer changed")
    d = ROOT.parent/"darwin-validation-v1/upstream/DarwinBootPkg/Driver"
    boot = locked((d/"DarwinBoot.c").read_bytes(),
                  "0b207e6b2ea04746389a5ad44544b9e2fb5bf13cc1633da370db6c44936e844b").decode()
    window = locked((d/"WindowSize.h").read_bytes(),
                    "da8adaa7b22d06d8957f8fce0d9fd09d76b2705a5a3066a1165c557debf1c8c6").decode()
    pre = locked((ROOT/"adt/host-check.c").read_bytes().partition(b"int main(")[0],
                 "da1f84671d42c325bfd974ea80cbf01beb1797bc4310e3f569de4be2e3abc21f").decode()
    start = boot.index("STATIC\nVOID\nPlaceImage (")
    code = (pre + window + """
#define STATIC static
#define VOID void
#define CONST const
#define EFI_PAGE_SIZE 4096ULL
#define SIZE_16KB 16384ULL
#define ALIGN_VALUE(a,n) (((a)+(n)-1)&~((n)-1))
typedef uint64_t UINT64;
typedef uint32_t UINT32;
typedef size_t UINTN;
""" + boot[boot.index("#define MAX_SEGMENTS"):boot.index("} LAYOUT;")+9]
        + "\n"+boot[start:boot.index("\n}",start)+2]+"""
_Static_assert(offsetof(boot_args,topOfKernelData)==32 && offsetof(boot_args,memSizeActual)==0x478, "ABI");
int main(void){
    uint64_t in[3],disk[2];
    boot_args a;
    if(fread(in,sizeof in,1,stdin)!=1 || fread(&a,sizeof a,1,stdin)!=1) return 1;
    size_t len=a.deviceTreeLength;
    uint32_t dt[3072];
    if(!len || len>sizeof dt || fread(dt,len,1,stdin)!=1 || fgetc(stdin)!=EOF) return 2;
    SecureDTInit(dt,len);
    memcpy(disk,get(lookup("/chosen/memory-map"),"RAMDisk",sizeof disk),sizeof disk);
    if(!DarwinWindowSizeValid(in[2]) || a.memSize!=in[2] || a.memSizeActual!=in[2] ||
       num(lookup("/chosen"),"darwinboot-memory-size",8)!=in[2]) return 3;
    KERNEL k={.Base=a.virtBase, .End=a.virtBase+(in[0]-a.physBase)};
    LAYOUT l;
    PlaceImage(a.physBase,&k,len,ALIGN_VALUE(in[1],EFI_PAGE_SIZE),0,0,0,&l);
    if(l.Args!=in[0] || l.Tree-a.physBase+a.virtBase!=(uintptr_t)a.deviceTreeP ||
       l.Ramdisk!=disk[0] || disk[1]!=l.TrustCache-l.Ramdisk ||
       l.Used>in[2]-0x200000 || a.topOfKernelData!=a.physBase+l.Used) return 4;
    return 0;
}
""")
    binary = work/"check"
    subprocess.run(["clang-22","-I",work,"-x","c","-std=gnu11","-O2","-Werror",
                    "-fsanitize=undefined","-fno-sanitize-recover=all","-o",binary,"-"],
                   input=code.encode(),env=dict(os.environ,TMPDIR=str(work)),check=True)
    return binary


def put(data, off, fmt, *values):
    out = bytearray(data)
    struct.pack_into("<"+fmt,out,off,*values)
    return bytes(out)


def expanded(blob, tree, window=LARGE_WINDOW):
    # Host input variant only. It cannot enlarge the captured EFI allocation.
    off = tree.index(b"darwinboot-memory-size"+bytes(10))+36
    return (put(put(blob,24,"Q",window),0x478,"Q",window),
            put(tree,off,"Q",window))


class LayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        report = json.loads(locked((RUN/"result.json").read_bytes(), REPORT))
        def captured(name):
            return locked((RUN/name).read_bytes(), report["files"][name])
        cls.blob,cls.tree = captured("boot_args.bin"),captured("qemu.adt")
        cls.wide,cls.wtree = expanded(cls.blob,cls.tree)
        cls.args = int(report["args_pa"],16)
        cls.pa = struct.unpack_from("<Q",cls.blob,16)[0]
        cls.after = captured("after.bin")
        cls.snap = json.loads(captured("before_tcr.json"))
        cls.bootstrap = int(cls.snap["x25"],16)
        cls.tables = captured("bootstrap.bin")
        cls.report = report
        tmp = tempfile.TemporaryDirectory(dir=HERE)
        cls.addClassCleanup(tmp.cleanup)
        cls.host = host_reader(Path(tmp.name))

    def test_captured_ownership_and_tables(self):
        self.assertEqual(self.pa,BANKS[4<<30]+(LINK&(BLOCK-1)))
        self.assertEqual(self.args,int(self.snap["x20"],16))
        self.assertEqual([int(self.snap[k],16) for k in ("x22","x23","x24")],[LINK,self.pa,WINDOW])
        p = plan(self.blob,self.tree,self.args,PAGE,bootstrap=self.bootstrap)
        self.assertEqual(reservation(self.after,p.pa,p.used),self.report["reservation"])
        self.assertEqual(records(self.after)[14:16],(self.pa-ALIGN,WINDOW+ALIGN))
        result = validate_tables(self.tables,self.bootstrap,self.pa,WINDOW)
        self.assertTrue(all(self.report[k]==v for k,v in result.items()))
        self.assertEqual(result["l2_blocks_each"],128)
        self.assertEqual(p.rd_pa,0x110800000)
        self.assertEqual(p.limit-p.rd_pa,0x7604000)

    def read(self,b,t,n,w):
        return subprocess.run([self.host],input=struct.pack("<3Q",self.args,n,w)+b+t).returncode

    def test_xnu_and_darwinboot(self):
        for b,t,w in ((self.blob,self.tree,WINDOW),(self.wide,self.wtree,LARGE_WINDOW)):
            p = plan(b,t,self.args,1,window=w)
            for n in [1,PAGE,PAGE+1,ALIGN,ALIGN+1,p.limit-p.rd_pa] + ([128<<20] if w==LARGE_WINDOW else []):
                with self.subTest(size=n,window=w):
                    out,tree,v = bind(b,t,self.args,n,window=w)
                    self.assertEqual(original_tree(tree,window=w),t)
                    self.assertEqual(verify(out,tree,self.args,n,window=w),v)
                    self.assertEqual(self.read(out,tree,n,w),0)
                    self.assertLessEqual(v.top,p.limit)
                    self.assertEqual(v.top%ALIGN,0)
                    self.assertEqual(v.rd_bytes,(n+PAGE-1)&-PAGE)
            with self.assertRaises(ValueError):
                bind(b,t,self.args,p.limit-p.rd_pa+1,window=w)

    def test_storage_and_minimal_inputs(self):
        self.assertEqual(self.report["kernel_sha256"],MINIMAL)
        folder = ROOT/"chain/test-5dbunzfm"
        storage = json.loads(locked((folder/"result.json").read_bytes(),
            "ba30e40cf1e86be65b9cd3b8eff18c91c9232493ea9e0c5f1b5a10ca2a826725"))
        self.assertEqual(storage["kernel_sha256"],STORAGE)
        self.assertEqual(storage["args_pa"],self.report["args_pa"])
        def captured(name):
            return locked((folder/name).read_bytes(),storage["files"][name])
        for name in ("boot_args.bin","boot_args.input"):
            for b,t in ((captured(name), captured("qemu.adt")),
                        (locked((RUN/name).read_bytes(), self.report["files"][name]),self.tree)):
                for n,w in ((128<<20,LARGE_WINDOW),(RESTORE_BYTES,RESTORE_WINDOW)):
                    before,dt = expanded(b,t,w)
                    out,dt2,v = bind(before,dt,self.args,n,window=w)
                    self.assertEqual(self.read(out,dt2,n,w),0)
                    self.assertEqual(v,verify(out,dt2,self.args,n,window=w))
                    self.assertEqual(out[40:0x68]+out[0x6c:],before[40:0x68]+before[0x6c:])

    def test_restore_window(self):
        w,n = RESTORE_WINDOW, RESTORE_BYTES
        self.assertEqual((w,n),(768<<20,368<<20))
        b,t = expanded(self.blob,self.tree,w)
        out,tree,p = bind(b,t,self.args,n,bootstrap=self.bootstrap,window=w)
        self.assertEqual((p.pa,p.rd_pa,p.rd_bytes),(0x108004000,0x110800000,n))
        self.assertEqual((p.top,p.used,p.limit),(0x127800000,0x1f7fc000,0x137e04000))
        self.assertEqual((p.pa-ALIGN,p.pa+w,w//BLOCK),(0x108000000,0x138004000,384))
        self.assertEqual(original_tree(tree,window=w),t)
        self.assertEqual(self.read(out,tree,n,w),0)
        self.assertEqual(p,verify(out,tree,self.args,n,window=w))
        # The exact size also fits within the old 512 MiB arithmetic limit.
        # Its original admission rules and remaining headroom are unchanged.
        sm = plan(self.wide,self.wtree,self.args,n,window=LARGE_WINDOW)
        self.assertEqual(sm.limit-p.top,0x604000)
        with self.assertRaises(ValueError):
            plan(self.blob,self.tree,self.args,n)
        for wrong in (n-1,n+1,n-PAGE,n+PAGE,128<<20,w,0):
            with self.assertRaises(ValueError):
                bind(b,t,self.args,wrong,window=w)
            with self.assertRaises(ValueError):
                verify(out,tree,self.args,wrong,window=w)
        offset = tree.index(b"RAMDisk"+bytes(25))+36
        for bad in (put(tree,offset+8,"Q",n-PAGE), put(tree,offset,"Q",p.rd_pa+1),
                    put(tree,offset,"Q",p.rd_pa+PAGE)):
            with self.assertRaises(ValueError):
                verify(out,bad,self.args,n,window=w)
        for other in (WINDOW,LARGE_WINDOW,766<<20,770<<20):
            with self.assertRaises(ValueError):
                verify(out,tree,self.args,n,window=other)
        for addr in (p.pa-ALIGN,p.rd_pa,p.top-1,p.pa+w-1):
            with self.assertRaises(ValueError):
                plan(b,t,self.args,n,window=w,reserved=[(addr,1)])
        for wrong in (self.blob,self.wide,put(b,16,"Q",self.pa+PAGE),put(b,0x478,"Q",LARGE_WINDOW)):
            with self.assertRaises(ValueError):
                bind(wrong,t,self.args,n,window=w)
        off=t.index(b"dram-size"+bytes(23))+36
        for wrong in (self.tree,self.wtree,put(t,off,"Q",1<<30),put(t,off,"Q",34<<30)):
            with self.assertRaises(ValueError):
                bind(b,wrong,self.args,n,window=w)
        with self.assertRaises(ValueError):
            reservation(self.after,p.pa,p.used)

    def test_aperture_is_explicit(self):
        n = 128<<20
        for b,t,win in ((self.blob,self.tree,WINDOW),(self.blob,self.wtree,LARGE_WINDOW),
                        (self.wide,self.tree,LARGE_WINDOW),(self.wide,self.wtree,WINDOW),
                        (self.wide,self.wtree,384<<20)):
            with self.assertRaises(ValueError):
                bind(b,t,self.args,n,window=win)
        b,t,p = bind(self.wide,self.wtree,self.args,n,window=LARGE_WINDOW)
        self.assertEqual((p.top,p.used),(0x118800000,0x107fc000))
        with self.assertRaises(ValueError):
            verify(b,t,self.args,n)
        with self.assertRaises(ValueError):
            reservation(self.after,p.pa,p.used)

    def test_overlaps_and_malformed_inputs(self):
        p = plan(self.blob,self.tree,self.args,PAGE)
        for n in (0,-1,True,1<<64,1<<44):
            with self.assertRaises(ValueError):
                plan(self.blob,self.tree,self.args,n)
        for start,size in ((p.pa-ALIGN,1),(p.pa,1),(p.args,PAGE),(p.rd_pa,1),(p.top,1),
                           (p.pa+WINDOW-1,1),(-1,1),((1<<64)-1,1)):
            with self.assertRaises(ValueError):
                plan(self.blob,self.tree,self.args,PAGE,reserved=[(start,size)])
        self.assertEqual(p,plan(self.blob,self.tree,self.args,PAGE,
                                reserved=[(p.pa-ALIGN-PAGE,PAGE),(p.pa+WINDOW,PAGE)]))
        for bad in (p.pa-PAGE,p.args-33*PAGE,p.args,p.rd_pa,self.bootstrap+1):
            with self.assertRaises(ValueError):
                plan(self.blob,self.tree,self.args,PAGE,bootstrap=bad)
        for bad in (p.args-PAGE,p.args+ALIGN,p.args-ALIGN,p.pa):
            with self.assertRaises(ValueError):
                plan(self.blob,self.tree,bad,PAGE)

    def test_property_and_argument_drift(self):
        b,t,p = bind(self.blob,self.tree,self.args,PAGE)
        offset = t.index(b"RAMDisk"+bytes(25))+36
        for loc in (self.bootstrap,p.pa,p.tree_pa,p.args,p.rd_pa-1,p.top,p.limit,LINK):
            changed = put(t,offset,"Q",loc)
            self.assertNotEqual(self.read(b,changed,PAGE,WINDOW),0)
            with self.assertRaises(ValueError):
                verify(b,changed,self.args,PAGE)
        for changed in (put(t,offset+8,"Q",PAGE-1),put(t,offset-4,"I",8),t[:-1],
                        t.replace(b"RAMDisk",b"RAMdisc"),t+b"\0"*4,t[:offset+16]+t[offset-36:]):
            with self.assertRaises(ValueError):
                verify(b,changed,self.args,PAGE)
        for i in (0,8,16,24,32,0x60,0x68,0x470,0x478):
            changed = put(b,i,"B",b[i]^1)
            with self.assertRaises(ValueError):
                verify(changed,t,self.args,PAGE)


if __name__=="__main__":
    unittest.main()
