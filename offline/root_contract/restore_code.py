"""Verify original recovery CodeDirectories and membership, read-only on host.

Exact 26C5035r components only. Inspect Apple-signed binary pages, detached
CMS and the original v1 rtsc file. No trust-cache construction, device tree
mutation, certificates installed, re-signing, or guest policy changes.
"""
import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID
from offline.apfs_fixture import inputs, packages
from offline.root_contract import inventory as inv

check = inputs.check
# Apple PKI, Apple Inc. Root. Fingerprint also published in
# https://support.apple.com/en-us/126047 . The following two pins restrict this
# test further to the exact intermediate and signer in the reviewed fixture.
ANCHOR = "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024"
ISSUER = "76843e4c6e3acb216134a57ba8aff512e394672b3966b996da80f009ee7b4645"
SIGNER = "3c5177de4c8b3122bf25130740555ed6dbf82e099298580409a1d205da86067d"
FILES = {
    "/sbin/launchd": (2725, 2, b"com.apple.xpc.launchd",
                      "33cb5981d59aa60db3c27fd309a9aa95bf77ae1bef8369beffa3e9ba37f926bc"),
    "/usr/lib/dyld": (3012, 7, b"com.apple.darwin.ignition",
                      "30fb98fa50c144d3242f7461f06be7c1db353391afd4fe2c316ca821732ff58f"),
}


def cache(raw):
    # Exact DER header for the 23,323-byte IM4P/rtsc/1 from the inventory.
    check(len(raw)==23323 and raw[:23]==bytes.fromhex("30825b171604494d345016047274736316013104825b04"),
          "unexpected restore cache envelope")
    version,uuid,count=struct.unpack_from("<I16sI",raw,23)
    check(version==1 and count==1058 and len(raw)==47+22*count, "native v1 entry size")
    entries=list(struct.iter_unpack("<20sBB",raw[47:]))
    check(all(a[0]<b[0] for a,b in zip(entries,entries[1:])) and
          all(typ in (1,2) and flags==0 for _,typ,flags in entries), "invalid cache ordering or flags")
    check(sha256(raw).hexdigest()==inv.COMPANION_SHA, "unreviewed companion")
    return {entry:i for i,entry in enumerate(entries)},uuid.hex()


def fingerprint(cert):
    return sha256(cert.public_bytes(Encoding.DER)).hexdigest()


def cms_verify(blob, cd):
    certs=pkcs7.load_der_pkcs7_certificates(blob)
    by_id={fingerprint(c):c for c in certs}
    check(len(certs)==3 and set(by_id)=={ANCHOR,ISSUER,SIGNER}, "unexpected code signing chain")
    ca,issuer,leaf=[by_id[key] for key in (ANCHOR,ISSUER,SIGNER)]
    check(ca.subject==ca.issuer==issuer.issuer and issuer.subject==leaf.issuer,"certificate chain")
    check(all(c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and
              c.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign for c in (ca,issuer)),
          "invalid CA purpose")
    check(not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and
          leaf.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature and
          list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)==
          [ExtendedKeyUsageOID.CODE_SIGNING], "not a dedicated code signer")
    with tempfile.TemporaryDirectory(dir=inputs.LAB) as tmp:
        root=Path(tmp)/"anchor.pem"
        body=Path(tmp)/"directory"
        signer=Path(tmp)/"verified.pem"
        root.write_bytes(ca.public_bytes(Encoding.PEM))
        body.write_bytes(cd)
        # OpenSSL 3.0 defaults to an email EKU for CMS. The code signing EKU,
        # CA capabilities and all certificate identities are required above.
        # Restrict path building to the pinned Apple anchor and require the
        # actual SignerInfo certificate after chain and signature verification.
        result=subprocess.run(["/usr/bin/openssl","cms","-verify","-binary","-inform","DER",
                               "-CAfile",str(root),"-no-CApath","-no-CAstore","-purpose","any",
                               "-signer",str(signer),"-content",str(body)],input=blob,
                              capture_output=True,timeout=15)
        check(result.returncode==0 and result.stdout==cd,"detached CMS verification failed")
        actual,=x509.load_pem_x509_certificates(signer.read_bytes())
        check(fingerprint(actual)==SIGNER,"wrong CMS signer")


def signed_parts(data):
    magic,total,count=struct.unpack_from(">3I",data)
    check(magic==0xfade0cc0 and count in (3,6) and 12+count*8<total==len(data),"signature superblob")
    parts={}
    cursor=12+count*8
    for j in range(count):
        slot,off=struct.unpack_from(">II",data,12+8*j)
        check(slot not in parts and off==cursor and off+8<=total,"signature slot")
        _,n=struct.unpack_from(">II",data,off)
        check(8<=n<=total-off,"signature extent")
        parts[slot]=data[off:off+n]
        cursor+=n
    check(cursor==total and set(parts) in ({0,2,0x10000},{0,2,5,7,9,0x10000}) and
          parts[0x10000][:4]==bytes.fromhex("fade0b01"),"signature components")
    return parts


def verify_slice(data, sub, path, entries):
    _,kind,ident,_=FILES[path]
    magic,cpu,abi,ft,ncmds,length,_,res=struct.unpack_from("<8I",data)
    check((magic,cpu,abi,ft,res)==(0xfeedfacf,0x100000c,sub,kind,0)
          and 0<ncmds<=256 and 32+length<len(data),"unexpected Mach-O")
    sig=[]
    info=[]
    pos=32
    for _ in range(ncmds):
        cmd,n=struct.unpack_from("<II",data,pos)
        check(n>=8 and n%8==0 and pos+n<=32+length,"load command")
        if cmd==0x19:
            sections=struct.unpack_from("<I",data,pos+64)[0]
            check(n==72+80*sections,"section table")
            for j in range(sections):
                name,seg,_,size,off=struct.unpack_from("<16s16sQQI",data,pos+72+80*j)
                if name.rstrip(b"\0")==b"__info_plist":
                    check(seg.rstrip(b"\0")==b"__TEXT" and size>0,"embedded property list")
                    info.append((off,size))
        if cmd==0x1d:
            check(n==16, "LC_CODE_SIGNATURE")
            sig.append(struct.unpack_from("<II",data,pos+8))
        pos+=n
    (at,n),=sig
    check(pos==32+length and pos<at<len(data) and at+n==len(data),"signature bounds")
    (start,size),=info
    check(pos<=start<start+size<=at,"property list extent")
    length=struct.unpack_from(">I",data,at+4)[0]
    check(12<=length<=n,"signature declared length")
    # dyld has nonzero bytes in the LC allocation after the declared
    # SuperBlob. These are not part of the CMS. Bind the full tail separately.
    tail=data[at+length:]
    if path=="/usr/lib/dyld":
        pins={0x80000002:"c66bd17681ba459ec5769b1581ce208f2aa1776e1e9d7ec1244355567fd75bd4",
              0x8000000c:"71acfc05098ac1192afd9719cdaf485a41804263b61c7c664ed080ec2a8aebbd"}
        check(len(tail)==13804 and sha256(tail).hexdigest()==pins[sub],"unknown dyld tail")
    else:
        check(len(tail)==13806 and not any(tail),"launchd signature allocation")
    parts=signed_parts(data[at:at+length])
    parts[1]=data[start:start+size]
    cd=parts[0]
    cmagic,total,version,flags,hashoff,idoff,special,count,limit,hs,kind,platform,shift=struct.unpack_from(
        ">9I4B",cd)
    check((cmagic,total,version,flags,idoff,limit,hs,kind,platform,shift)==
          (0xfade0c02,len(cd),0x20400,0,88,at,32,2,27,14), "CodeDirectory profile")
    stride=1<<shift
    check(special==max(i for i in parts if i<0x10000) and
          count==(limit+stride-1)//stride and hashoff+hs*count==len(cd) and
          cd[idoff:hashoff-hs*special]==ident+b"\0","identifier or hash bounds")
    for slot in range(1,special+1):
        start=hashoff-slot*hs
        want=sha256(parts[slot]).digest() if slot in parts else bytes(hs)
        check(cd[start:start+hs]==want,"signed metadata mismatch")
    for page in range(count):
        start=hashoff+page*hs
        check(cd[start:start+hs]==sha256(data[page*stride:min((page+1)*stride,limit)]).digest(),
              "signed code page mismatch")
    cms_verify(parts[0x10000][8:],cd)
    full=sha256(cd).digest()
    slot=entries.get((full[:20],kind,0))
    check(slot is not None,"CodeDirectory absent from the reviewed recovery cache")
    return dict(cpu_subtype=hex(sub),identifier=ident.decode(),signed_pages=count,
                signed_bytes=limit,extra_allocation_bytes=len(tail),code_directory_sha256=full.hex(),cache_row=slot,
                cms_signature_and_path=True)


def analyze(binary, path, entries):
    check(struct.unpack_from(">II",binary)==(0xcafebabe,2),"fat Mach-O")
    prior=48
    slices=[]
    for j,want in enumerate((0x80000002,0x8000000c)):
        cpu,sub,off,size,align=struct.unpack_from(">5I",binary,8+j*20)
        check((cpu,sub,align)==(0x100000c,want,14) and prior<=off and off%16384==0
              and 0<size<=len(binary)-off and not any(binary[prior:off]),"fat slice")
        slices.append(verify_slice(binary[off:off+size],sub,path,entries))
        prior=off+size
    check(prior==len(binary) and sha256(binary).hexdigest()==FILES[path][3],"unexpected executable")
    return slices


def contents():
    vol_sha,label,vol_id=inputs.VOLUMES["restore"]
    vol=inputs.LAB/("volume-"+vol_sha[:16])/"volume.apfs"
    n=inputs.SIZES["restore"]
    meta=dict(size=n,label=label,volume_uuid=vol_id)
    with tempfile.TemporaryDirectory(dir=inputs.LAB) as d,inv.regular(vol,n) as (stream,size):
        check(size==n and file_digest(stream,"sha256").hexdigest()==vol_sha,
              "recovery volume identity")
        tools=packages.unpack(Path(d),True)
        result={}
        with inputs.opened_root(stream.fileno(),tools,meta) as (root,_):
            for path,(ino,*_) in FILES.items():
                node=root
                for component in path.strip("/").split("/"):
                    node,=[e for e in node.sub_file_entries if e.name==component]
                    check(not node.symbolic_link_target,"unexpected link")
                check(node.identifier==ino and 0<node.size<=4<<20, "recovery file identity")
                blob=node.read_buffer(node.size)
                check(len(blob)==node.size and sha256(blob).hexdigest()==FILES[path][3],"unexpected file")
                result[path]=blob
            del node,root
    return result


def review(ramdisk,receipt):
    report=inv.inventory(inputs.APPLE,ramdisk=ramdisk,receipt=receipt)
    check(report["unconfirmed_roles"]==["RestoreKernelCache"],"component provenance")
    inv.pid1.digest_member(ramdisk,inputs.SIZES["restore"]+27,ramdisk=True)
    payload=inputs.regular(receipt.parent/Path(inv.COMPANION).name,23323)
    entries,uuid=cache(payload)
    result={path:analyze(blob,path,entries) for path,blob in contents().items()}
    return dict(build=report["build"],origin=inputs.VOLUMES["restore"][0],cache_version=1,cache_uuid=uuid,
                cache_rows=len(entries),cache_sha256=inv.COMPANION_SHA,files=result,root_sha256=ANCHOR,
                signer_sha256=SIGNER,scope="Local original bytes, CMS signature and path, no revocation check. "
                "No IM4M, personalization, guest cache load, AMFI acceptance or EL0 execution inferred.")


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ramdisk",required=True,type=Path)
    ap.add_argument("--receipt",required=True,type=Path)
    print(json.dumps(review(**vars(ap.parse_args())),indent=2))
