"""Offline check of the pinned ArmVirt ramfb driver and optional Ubuntu ROM.

No QEMU process, guest, network request, disk extraction or package install.
"""
import argparse
from hashlib import sha256
from io import BytesIO
import json
import lzma
import os
from pathlib import Path
import stat
import struct
import subprocess
import tarfile
import uuid

ROOT = Path(__file__).resolve().parents[1]
FD = ROOT.parent/"edk2-clangpdb/Build/ArmVirtQemu-AArch64/DEBUG_CLANGPDB/FV/QEMU_EFI.fd"
FD_SHA = "8e7f8a8c2e9408395f5b25a6879cc793b326ee2ba42df235ef054634a8cdc575"
LZ = uuid.UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf")
DRIVER = uuid.UUID("dce1b094-7dc6-45d0-9fdd-d7fc3cc3e4ef")
PE_SHA = "b9970562e612ad7d45d670826074d34ca6495783415f5041d53d1316e9180ad5"
ROM = "vgabios-ramfb.bin"
ROM_SHA = "547afbe25102dd113e6c6c20a84d135e252ad2ba0d35521c097abbe16b85c29a"
DEB = "seabios_1.16.3-2_all.deb"
DEB_SHA = "cac4e59a66c834d19cae751c22ab3a0391c22f78010fd11aa2e3fe630e6bc0e0"
TOOLS = ("qemu-system-arm","qemu-system-data","qemu-system-common","seabios")
ENV = {"LC_ALL":"C","PATH":"/usr/bin:/bin"}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def read(path, size):
    # Read only a size-bounded regular file, never a device or a pipe.
    fd = os.open(path,os.O_PATH | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_size==size,"file type or size")
        with open(f"/proc/self/fd/{fd}","rb") as f:
            require(os.path.samestat(st,os.fstat(f.fileno())),"file identity")
            data = f.read(size+1)
        require(len(data)==size,"file length")
        return data
    finally:
        os.close(fd)


def driver(fd):
    """Decode just this sealed FD's LZMA guided section and QemuRamfbDxe FFS."""
    require(sha256(fd).hexdigest()==FD_SHA,"unreviewed ArmVirt FD")
    marker = bytes([2])+LZ.bytes_le+struct.pack("<HH",24,1)
    require(fd.count(marker)==1,"guided section")
    start = fd.index(marker)-3
    end = start+int.from_bytes(fd[start:start+3],"little")
    require(0<start<start+24<end<=len(fd),"compressed section length")
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE,memlimit=32<<20)
    fv = decoder.decompress(fd[start+24:end],max_length=8<<20)
    require(decoder.eof and not decoder.unused_data and len(fv)==4222544,"FVMAIN extent")
    require(fv.count(DRIVER.bytes_le)==1,"driver GUID")
    offset = fv.index(DRIVER.bytes_le)
    size = int.from_bytes(fv[offset+20:offset+23],"little")
    ffs = fv[offset:offset+size]
    require(size==len(ffs)==21622 and ffs[18]==7,"FFS driver")
    sections = {}
    i = 24
    for kind in (0x13,0x10,0x15):
        n = int.from_bytes(ffs[i:i+3],"little")
        require(4<n<=size-i and ffs[i+3]==kind,"FFS section geometry")
        sections[kind] = ffs[i+4:i+n]
        i = (i+n+3)&~3
    require(i==(size+3)&~3 and sections[0x15].decode("utf-16le")=="QemuRamfbDxe\0","driver name")
    pe = sections[0x10]
    require(sha256(pe).hexdigest()==PE_SHA,"unexpected executable")
    e, = struct.unpack_from("<I",pe,60)
    require(pe[:2]==b"MZ" and pe[e:e+6]==b"PE\0\0\x64\xaa" and
            struct.unpack_from("<H",pe,e+24)[0]==0x20b and
            struct.unpack_from("<H",pe,e+24+68)[0]==11,"AArch64 EFI boot service driver")
    require(pe.count(b"etc/ramfb\0")==1 and ROM.encode() not in pe,"unexpected interface")
    return dict(fd_sha256=FD_SHA,driver="QemuRamfbDxe",guid=str(DRIVER),pe_bytes=len(pe),
                machine="AArch64",subsystem="EFI_BOOT_SERVICE_DRIVER",pe_sha256=PE_SHA,
                fw_cfg="etc/ramfb")


def verify_rom(data):
    require(len(data)==28672 and data[:2]==b"\x55\xaa" and data[2]*512==len(data)
            and sum(data)%256==0 and sha256(data).hexdigest()==ROM_SHA,"unrecognized ROM")
    return dict(bytes=len(data),sha256=ROM_SHA)


def package(raw):
    # An exact noble/main package is required before invoking dpkg-deb.
    require(len(raw)==174648 and sha256(raw).hexdigest()==DEB_SHA,"unrecognized package")
    tar = subprocess.check_output(["/usr/bin/dpkg-deb","--fsys-tarfile","-"],
                                  input=raw,timeout=10,env=ENV)
    with tarfile.open(fileobj=BytesIO(tar),mode="r:") as archive:
        matches = [m for m in archive if m.name=="./usr/share/seabios/"+ROM]
        require(len(matches)==1 and matches[0].isreg() and matches[0].size==28672,"package member")
        return verify_rom(archive.extractfile(matches[0]).read(28673))


def installed():
    cmd = ["/usr/bin/dpkg-query","-W","-f=${Package}\\t${Version}\\t${Status}\\n",*TOOLS]
    proc = subprocess.run(cmd,capture_output=True,text=True,timeout=5,env=ENV)
    require(proc.returncode in (0,1),"cannot read package status")
    rows = [line.split("\t") for line in proc.stdout.splitlines()]
    return {p:next((version for name,version,status in rows if p==name and status=="install ok installed"),
                   None) for p in TOOLS}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--fd",type=Path,default=FD)
    cli.add_argument("--deb",type=Path,help="existing official noble package, in-memory inspection only")
    cli.add_argument("--rom",type=Path,help="existing copy of the exact noble ROM")
    opt = cli.parse_args()
    report = dict(mode="OFFLINE_FIRMWARE_INSPECTION",guest_started=False,installed=installed(),
                  firmware=driver(read(opt.fd,3145728)),sources={})
    for directory in ("/usr/share/qemu","/usr/share/seabios"):
        target = Path(directory)/ROM
        if not target.exists():
            report["sources"][directory] = "absent"
            continue
        try:
            report["sources"][directory] = verify_rom(read(target,28672))
        except (OSError,ValueError):
            report["sources"][directory] = "present but unverified"
    cache = Path("/var/cache/apt/archives")/DEB
    if opt.deb or cache.exists():
        report["sources"]["package"] = package(read(opt.deb or cache,174648))
    if opt.rom:
        report["sources"]["explicit"] = verify_rom(read(opt.rom,28672))
    print(json.dumps(report,indent=2))


if __name__=="__main__":
    main()
