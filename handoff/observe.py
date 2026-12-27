"""QEMU QMP RAM snapshots before EBS and after a synthetic receiver, never a board."""
import concurrent.futures
import hashlib
import json
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
FW = HERE.parents[1]/"edk2-clangpdb/Build/ArmVirtQemu-AArch64/DEBUG_CLANGPDB/FV/QEMU_EFI.fd"
FW_SHA256 = "8e7f8a8c2e9408395f5b25a6879cc793b326ee2ba42df235ef054634a8cdc575"
MASK = (1 << 64) - 1
RAM_SIZE = 0x480 + 192


def require(cond, msg):
    if not cond:
        raise ValueError(msg)


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


class QMP:
    def __init__(self, sock):
        self.sock = sock
        self.stream = sock.makefile("rb")
        self.seq = 0
        require("QMP" in self.get(), "QMP handshake")
        self.call("qmp_capabilities")

    def get(self):
        return json.loads(self.stream.readline(1 << 20))

    def call(self, op, **args):
        self.seq += 1
        cmd = {"execute":op,"id":self.seq,"arguments":args}
        self.sock.sendall(json.dumps(cmd).encode("ascii")+b"\r\n")
        for _ in range(64):
            ret = self.get()
            if "event" in ret:
                continue
            require(ret.get("id")==self.seq and "return" in ret, repr(ret))
            return ret["return"]
        raise ValueError("QMP event flood")

    def freeze(self):
        self.call("stop")
        require(self.call("query-status")["status"] == "paused", "pause failed")

    def dump(self, addr, out):
        require(0x40000000 <= addr <= 0x80000000 - RAM_SIZE and addr % 4096 == 0, "bad witness PA")
        self.call("pmemsave", val=addr, size=RAM_SIZE, filename=str(out))
        raw = out.read_bytes()
        require(len(raw) == RAM_SIZE, "short witness")
        return raw


def records(raw):
    return struct.unpack_from("<24Q", raw, 0x480)


def validate(before, after, pa, nonce, negative, expected_offset, ghash, regs):
    require(before[:0x480] == after[:0x480], "boot args changed")
    a,b = records(before), records(after)
    require(a[0] == 1 and a[1] == nonce and a[6] == negative and a[7] == MASK
            and not any(a[10:]), "pre-snapshot has live output or wrong nonce/mode")
    require(a[1:7] == b[1:7] and a[8:10] == b[8:10], "witness identity changed")
    alloc, image, size, entry = b[2:6]
    require(pa == alloc + 39*4096 and 0x40000000 <= alloc <= 0x80000000 - 48*4096, "allocation")
    require(0x40000000 <= image <= 0x80000000 - size and size <= 0x200000 and
            (image + size <= alloc or alloc + 48*4096 <= image), "image overlap")
    require(entry == image + expected_offset and entry + 88 <= image + size, "probe RVA")
    require(struct.unpack_from("<I",before)[0] == 0x20002 and
            struct.unpack_from("<3Q",before,16)==(alloc,48*4096,alloc+40*4096) and
            struct.unpack_from("<Q",before,0x478)==(48*4096,),"boot args layout")
    require(b[10] == ghash and b[10] and b[8] & 0x1005 == 0x1005, "pre-EBS state")
    require((b[11] ^ b[12]) == (MASK if negative else 0), "map key control")
    out = {"stage":b[0],"ebs_status":hex(b[7]),"map_hash":hex(ghash),"args_pa":hex(pa),
           "nonce":hex(nonce),"entry_pa":hex(entry),"entry_rva":hex(expected_offset)}
    if negative:
        require(b[0] == 3 and b[7] == 0x8000000000000002 and not any(b[13:]), "invalid-key control")
        return dict(out, status="QEMU_INVALID_KEY_REFUSED")
    require(b[0] == 5 and b[7] == 0 and b[14] == pa and b[15] == entry, "no receiver record")
    require(b[16] == 4 and b[17] & 0x3c0 == 0x3c0 and b[18] == b[8] & ~0x1005 and b[19] == b[9],
            "unexpected receiver EL, DAIF, SCTLR or TCR")
    for sp in [b[13]+alloc,b[20]]:
        require(alloc+40*4096 <= sp < alloc+48*4096 and sp%16 == 0,"SP outside owned stack")
    require(b[21:24] == (0x20002,alloc,MASK ^ nonce), "receiver ABI or wrong run")
    register = lambda name:int(re.search(r"\b"+name+r"=([0-9a-fA-F]+)",regs)[1],16)
    require(register("PC") in (entry+0x50,entry+0x54) and register("X00")==pa and
            register("SP")==b[20], "QMP CPU disagrees with RAM")
    return dict(out, status="QEMU_DARWINENTER_RAM_WITNESS_PASS", el=b[16]>>2, daif=hex(b[17]),
                x0=hex(b[14]), pc=hex(register("PC")), sp=hex(b[20]),
                sctlr_before=hex(b[8]),sctlr_after=hex(b[18]), tcr=hex(b[19]))


def run(folder):
    negative = int(folder.name)
    nonce = int((folder/"nonce").read_text())
    map_file, = folder.glob("workspace/Build/**/OUTPUT/QemuRamWitness.map")
    offsets = {int(x,16) for x in re.findall(r"^(\w+) +\w+ +0 +RamProbe$",map_file.read_text(),re.M)}
    require(len(offsets)==1, "probe not in map")
    offset=offsets.pop()
    esp = folder/"esp"
    image = esp/"EFI/BOOT/BOOTAA64.EFI"
    expected = sha(image)
    require("QEMU_RAM_PROBE_ONLY".encode("utf-16le") in image.read_bytes(), "not witness")
    result = Path(tempfile.mkdtemp(prefix="observe-",dir=folder))
    print(result,flush=True)
    serial = result/"serial.log"
    with tempfile.TemporaryDirectory(prefix="q-",dir=HERE) as d:
        sock = Path(d)/"q"
        cmd = ["qemu-system-aarch64","-machine","virt,accel=tcg","-cpu","cortex-a57","-m","1024",
               "-smp","1","-display","none","-monitor","none","-serial","stdio","-nic","none",
               "-device","ramfb","-bios",str(FW),"-drive",f"if=none,format=raw,file=fat:{esp},id=e,readonly=on",
               "-device","virtio-blk-device,drive=e","-qmp",f"unix:{sock},server=on,wait=off"]
        (result/"args.json").write_text(json.dumps(cmd))
        with serial.open("xb") as out:
            proc = subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
        try:
            limit = time.monotonic()+90
            def wait_line(marker):
                while proc.poll() is None and time.monotonic()<limit:
                    require(serial.stat().st_size<1<<24, "serial overflow")
                    text=serial.read_text(errors="replace")
                    require("\nB28 HOLD " not in text, "guest refused")
                    if "\nB28 "+marker+"\n" in text:
                        return text
                    time.sleep(.03)
                raise ValueError("guest timeout/exit at "+marker)
            prelog = wait_line("DWELL_BEGIN")
            require("QEMU_RAM_PROBE_ONLY" in prelog and "EBS_ATTEMPT_ONCE" not in prelog,"late pre capture")
            pa, token = re.findall(r"^B28 RAM_ARMED ([A-F0-9]{16}) ([A-F0-9]{16})$",prelog,re.M)[0]
            pa=int(pa,16)
            require(int(token,16)==nonce, "pre token")
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(8)
                client.connect(str(sock))
                q=QMP(client)
                q.freeze()
                pre=q.dump(pa,result/"before.bin")
                q.call("cont")
                log=wait_line("EBS_ATTEMPT_ONCE")
                h=int(re.findall(r"^B28 GATE FF [0-9A-F]{4} ([0-9A-F]{16})$",log,re.M)[0],16)
                for _ in range(50):
                    time.sleep(.06)
                    q.freeze()
                    post=q.dump(pa,result/"after.bin")
                    if records(post)[0] >= (3 if negative else 5):
                        break
                    q.call("cont")
                regs=q.call("human-monitor-command",**{"command-line":"info registers"})
                (result/"registers.txt").write_text(regs)
                q.call("quit")
                require(proc.wait(timeout=8)==0, "QMP quit error")
            require(sha(image)==expected and serial.read_text(errors="replace")==log and
                    log.count("B28 EBS_ATTEMPT_ONCE")==1 and log.rstrip().endswith("B28 EBS_ATTEMPT_ONCE"),
                    "image drift or serial after attempt")
            report=validate(pre,post,pa,nonce,negative,offset,h,regs)
            bad=bytearray(post)
            bad[0x480] = 2
            for what, params in [
                ("uncommitted", (pre,bad,pa,nonce,negative,offset,h,regs)),
                ("wrong nonce", (pre,post,pa,nonce ^ 1,negative,offset,h,regs)),
                ("reversed", (post,pre,pa,nonce,negative,offset,h,regs))]:
                try: validate(*params)
                except ValueError: pass
                else: raise ValueError("accepted "+what)
            report.update(physical_handoff="HOLD",xnu_entered=False,screen_continuity_tested=False,
                          scope="QEMU only; synthetic receiver with no ADT, kernel or disk",
                          efi_sha256=expected,firmware_sha256=sha(FW),
                          evidence={p.name:sha(p) for p in (result/"before.bin",result/"after.bin",
                                   result/"registers.txt",serial,map_file)})
            (result/"verification.json").write_text(json.dumps(report,indent=2)+"\n")
            print(json.dumps(report),flush=True)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=8)


if __name__=="__main__":
    require(sha(FW)==FW_SHA256,"QEMU firmware drift")
    base=Path(sys.argv[1]).resolve()
    require(base.parent==HERE and base.name.startswith("run-"),"bad run root")
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        list(pool.map(run,[base/"0",base/"1"]))
