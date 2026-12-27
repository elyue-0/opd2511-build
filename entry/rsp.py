"""Local-only minimal AArch64 QEMU gdbstub client."""
import re
import socket


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


class RSP:
    def __init__(self, sock):
        self.sock = sock
        self.sock.settimeout(8)
        caps = self.request("qSupported:multiprocess+;qXfer:features:read+")
        check("qXfer:features:read+" in caps, "target XML unavailable")
        self.xml = {}
        self.regnums = {}
        self.feature("target.xml")
        check(self.regnums["pc"] == 32 and self.regnums["x0"] == 0, "unexpected gdb architecture")

    def byte(self):
        b = self.sock.recv(1)
        check(len(b) == 1, "gdb disconnected")
        return b[0]

    def request(self, command):
        payload = command.encode("ascii")
        self.sock.sendall(b"$" + payload + b"#%02x" % (sum(payload) & 255))
        check(self.byte() == ord("+") and self.byte()==ord("$"),"gdb framing")
        raw=bytearray()
        total=0
        while len(raw) < 1 << 20:
            b=self.byte()
            if b==ord("#"): break
            total+=b
            if b==ord("}"):
                b=self.byte()
                total+=b
                b^=32
            raw.append(b)
        else:
            raise ValueError("gdb packet too long")
        check(int(bytes((self.byte(), self.byte())),16)==(total&255),"gdb checksum")
        self.sock.sendall(b"+")
        reply=raw.decode("ascii")
        check(re.fullmatch(r"E[0-9a-fA-F]{2}",reply) is None, f"gdb {command!r}: {reply}")
        return reply

    def feature(self, name):
        data=""
        while len(data)<(1<<20):
            rep=self.request(f"qXfer:features:read:{name}:{len(data):x},7c0")
            check(rep[:1] in ("l","m"),"target description")
            data+=rep[1:]
            if rep[0]=="l":
                break
        self.xml[name]=data
        for inc in re.findall(r'<xi:include\s+href="([^"]+)"',data):
            self.feature(inc)
        for line in re.findall(r'<reg\s+[^>]+>',data):
            attr=dict(re.findall(r'(\w+)="([^"]+)"',line))
            i=int(attr["regnum"]) if "regnum" in attr else max(self.regnums.values(),default=-1)+1
            self.regnums[attr["name"]]=i

    def read(self, name):
        rep=self.request(f"p{self.regnums[name]:x}")
        check(len(rep) in (8,16),f"unexpected register {name}: {rep}")
        return int.from_bytes(bytes.fromhex(rep),"little")

    def write64(self, name, value):
        raw=value.to_bytes(8,"little").hex()
        check(self.request(f"P{self.regnums[name]:x}={raw}")=="OK","register write")
        check(self.read(name)==value,"register readback")

    def memory(self, address, count):
        raw=bytes.fromhex(self.request(f"m{address:x},{count:x}"))
        check(len(raw)==count,"short memory read")
        return raw

    def step(self):
        status=self.request("s")
        check(status[:3] in ("S05","T05"),"step failed: "+status)

    def until(self, pc):
        check(self.request(f"Z1,{pc:x},4")=="OK","breakpoint")
        status=self.request("c")
        check(status[:3] in ("S05","T05") and self.read("pc")==pc, "unexpected stop "+status)
        check(self.request(f"z1,{pc:x},4")=="OK","breakpoint removal")
