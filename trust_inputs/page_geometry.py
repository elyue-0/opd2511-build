"""Assess the original four Mach-O slices against the frozen XNU page geometry.

Compiles only the pinned C shape checks on the host, runs negative scalar
controls and replays the two observed MACF denials. No guest image is created.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from offline.root_contract.restore_code import FILES
from pid1_trace import entry_profile, first_user, historical, identity
from pid1_trace.test_reason import controls
from platform_lab import trust_trace
from root_path.volume import open_tree
from root_path.macho import commands, split_signature, SUBTYPES
from .policy import LAB, PINS, ROOT, COMMANDS, GUEST, check, read, calls

SOURCE = "bsd/kern/ubc_subr.c"
HEADER = "osfmk/kern/cs_blobs.h"
ABI_SHA = "ed4b33c5b140b8c63302604063a8588806f82df0d8a934ddec60eaf53a9cfd5a"
RECEIPT = "48d0cc41272346588c6be588ee10f281febe318187d501dbbd998b4fbf64db23"
TRACE = "3d1bda079700e098fd9a370cb9855b2baab1b284c2f3166a85b7c422c9584578"
DRIVER = r"""
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <endian.h>
#define ntohll be64toh
#define PAGE_SHIFT 12
#define PAGE_MASK 4095
/* CONSTANTS */
/* DIRECTORY */
_Static_assert(offsetof(CS_CodeDirectory, codeLimit64)==56, "limit ABI");
_Static_assert(offsetof(CS_CodeDirectory, execSegBase)==64, "exec ABI");
struct shape { unsigned csb_hash_pageshift,csb_hash_firstlevel_pageshift; int64_t csb_base_offset; };
struct digest { unsigned cs_size,cs_digest_size; };
static int gate(const CS_CodeDirectory *cd, const struct shape *blob, const struct digest *md, uint64_t *out) {
    uint64_t limit, count;
    /* PREDICATE */
    *out=count;
    return 0;
}
int main(int argc,char **argv) {
    CS_CodeDirectory cd;
    if(argc!=2 || fread(&cd,1,sizeof(cd),stdin)!=sizeof(cd)) return 2;
    struct shape s={cd.pageSize,0,strtoll(argv[1],NULL,10)};
    struct digest md={cd.hashSize,32};
    uint64_t out=0;
    if(gate(&cd,&s,&md,&out)||!out) return 3;
    printf("%llu\n",(unsigned long long)out);
    /* Test copies of scalar fields only. No image or signature is written. */
    struct shape bad=s;
    bad.csb_base_offset++;
    if(gate(&cd,&bad,&md,&out)!=ENOTSUP) return 4;
    bad=s; bad.csb_hash_firstlevel_pageshift=1;
    if(gate(&cd,&bad,&md,&out)!=ENOTSUP) return 5;
    bad=s; bad.csb_hash_pageshift=13;
    if(gate(&cd,&bad,&md,&out)!=ENOTSUP) return 6;
    CS_CodeDirectory m=cd; m.nCodeSlots=htonl(ntohl(cd.nCodeSlots)+1);
    if(gate(&m,&s,&md,&out)!=ENOTSUP) return 7;
    m=cd; m.codeLimit=0;
    if(gate(&m,&s,&md,&out)!=ENOTSUP) return 8;
    m=cd; m.codeLimit64=htobe64(1);
    if(gate(&m,&s,&md,&out)!=ENOTSUP) return 9;
    m=cd; m.scatterOffset=htonl(1);
    if(gate(&m,&s,&md,&out)!=ENOTSUP) return 10;
    return 0;
}
"""


def build(path, lab):
    """Keep the shared structural checks verbatim, up to memory allocation."""
    tree = lab/"check-devices/xnu"
    ubc = read(tree/SOURCE, 400000, PINS["source"][SOURCE]).decode()
    abi = read(tree/HEADER, 120000, ABI_SHA).decode()
    constants = [line for line in abi.splitlines() if line.strip().startswith(
        ("CS_SUPPORTSSCATTER =", "CS_SUPPORTSCODELIMIT64 =", "CS_HASH_MAX_SIZE ="))]
    check(len(constants) == 3, "XNU constants")
    start = abi.index("typedef struct __CodeDirectory {")
    stop = abi.index(";", abi.index("} CS_CodeDirectory", start)) + 1
    body = ubc[ubc.index("\tif (PAGE_SHIFT != 12 || blob->csb_hash_pageshift != 14"):]
    end = "\tcount = (limit + PAGE_MASK) >> PAGE_SHIFT;"
    common = body[:body.index(end)]
    check(ubc.count(common) == 2 and "return ENOTSUP;" in common, "shared eager/lazy preconditions")
    code = DRIVER.replace("/* CONSTANTS */", "enum {\n"+"\n".join(constants)+"\n};")
    code = code.replace("/* DIRECTORY */", abi[start:stop]).replace("/* PREDICATE */", common+end)
    subprocess.run(["/usr/bin/clang-22", "-std=gnu17", "-Wall", "-Wextra", "-Werror", "-x", "c", "-", "-o", path],
                   input=code.encode(), check=True, timeout=20)
    return dict(xnu_input=PINS["source"][SOURCE], shared_predicate_sha256=sha256(common.encode()).hexdigest(),
                compiled_host_source_sha256=sha256(code.encode()).hexdigest())


def mapping(data, extent, limit, pages):
    segments = []
    pos = 32
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        cmd, size = struct.unpack_from("<II", data, pos)
        if cmd == 25:
            name, vm, vsz, a, fs, highest, initial = struct.unpack_from("<16s4Q2I", data, pos+8)
            if fs:
                check(vm % 4096 == a % 4096 == vsz % 4096 == 0 and a+fs <= len(data) and
                      initial == highest and vsz >= fs, "segment extent/protections")
                segments.append((name.rstrip(b"\0"), a, fs, highest))
            else:
                check(highest == initial == 0, "unexpected anonymous segment")
        pos += size
    check([s for s in segments if s[-1] & 4] == [(b"__TEXT", 0, extent, 5)] and
          extent <= limit//4096*4096 and all(a+n == b for (_, a, n, _), (_, b, _, _) in zip(segments, segments[1:])),
          "executable pages outside signed range")
    name, a, fs, prot = segments[-1]
    check(name == b"__LINKEDIT" and prot == 1 and a <= limit//4096*4096 and
          pages*16384 <= a+fs == len(data), "last partial slot outside read-only LINKEDIT")


def inspect(path, subtype, data, start, prior, tool):
    _, bound, _ = commands(data, subtype, path, FILES[path][1])
    directory = split_signature(data[bound:])[0]
    check(sha256(directory).hexdigest() == prior["code_directory_sha256"] and
          prior["cpu_subtype"] == hex(subtype) and prior["cms_signature_and_path"] is True,
          "pinned CMS receipt mismatch")
    fields = struct.unpack_from(">9I4B", directory)
    offset, pages, limit = fields[4], fields[7], fields[8]
    check(fields[2] == 0x20400 and fields[-4:] == (32, 2, 27, 14) and
          limit == bound == prior["signed_bytes"] and pages == prior["signed_pages"], "CD geometry")
    base, extent, flags = struct.unpack_from(">3Q", directory, 64)
    check(base == 0 and extent % 16384 == 0 and flags == int(path == "/sbin/launchd"), "execution scope")
    n = int(subprocess.run([tool, str(start)], input=directory, capture_output=True, check=True, timeout=5).stdout)
    check(n == (limit+4095)//4096 and 0 < n < 1024, "eager subpage count")
    parts = []
    for i in range(pages):
        page = data[i*16384:min(limit, (i+1)*16384)]
        check(sha256(page).digest() == directory[offset+i*32:offset+(i+1)*32], "signed block")
        parts.extend(page[k:k+4096] for k in range(0, len(page), 4096))
    check(len(parts) == n and all(len(s) == 4096 for s in parts[:-1]) and
          b"".join(parts) == data[:limit] and 0 < len(parts[-1]) < 4096, "subpage partition")
    mapping(data, extent, limit, pages)
    return dict(subtype=hex(subtype), signed_16k_blocks=pages, signed_bytes=limit,
                executable_full_4k_pages=extent//4096, signed_range_4k_pages=n,
                signed_bytes_in_partial_4k=len(parts[-1]), last_16k_outside_limit_4k_pages=4*pages-n,
                executable_overlap_with_partial_or_beyond_limit=False, scalar_rejections=7)


def cache_state(raw, member, stages):
    names = historical.named(member, set(trust_trace.NAMES))
    observed = []

    class SavedFields:
        def __init__(self, stage):
            self.snapshot = json.loads(raw(stage+"-translations.json"))
            regs = json.loads(raw(stage+".json"))
            check(int(regs["TTBR1_EL1"], 16) & 0x0000fffffffff000 == int(self.snapshot["root"], 16),
                  "cache register disagreement")
            self.descriptors = {}

        def read(self, va, size, name):
            value = historical.replay_read(self.snapshot, name, va, size, self.descriptors, 0x140000000)
            return value.to_bytes(size, "little")

    for stage in ("init_fallback", "_panic"):
        state = trust_trace.state(SavedFields(stage), names)
        check(state == stages[stage]["trust"]["state"] and not any(
            state[key] for key in ("num_static_trust_caches", "num_engineering_trust_caches",
                                   "num_loadable_trust_caches")), "unexpected cache population")
        observed.append(state)
    check(observed[0] == observed[1], "cache population change")
    return observed[0]


def denial(lab, chain, profiles):
    folder = chain/"test-6_b7wuta"
    doc = json.loads(read(folder/"result.json", 1 << 20, TRACE))

    def raw(key):
        return read(folder/key, 8 << 20, doc["files"][key])

    data, symbols, _ = historical.image(lab/GUEST/"kernel.macho")
    check(doc["kernel_sha256"] == sha256(data).hexdigest() and doc["timebase"] == "native19"
          and doc["root_follow"]["stop"] == "_panic" and doc["physical_handoff"] == "HOLD", "guest scope")
    for key in ("boot_args.input", "boot_args.bin"):
        check(sha256(raw(key)[0x6c:0x46c]).hexdigest() == COMMANDS["native19"], "unexpected argument field")
    follow = doc["root_follow"]
    stages = follow["stages"][:follow["stages"].index("tc_mac_01_ret")+1]
    results = first_user.mac_results(stages, follow["samples"])
    # Verify the same exec and panic frame chain before comparing image identities.
    terminal = controls(folder, TRACE)
    observed = identity.observe(raw, data, historical.LINK, profiles)
    for path, info in observed["files"].items():
        regs = json.loads(raw(info["stage"]+"_ret.json"))
        check(results[path] == int(regs["x0"], 16) == 1 and info["cpu_subtype"] == "0x80000002",
              "unrecognized MAC result")
    # Match the reviewed denial edge in the actual XNU image. The alternate
    # edge has a later call to the geometry helper. Nothing executes here.
    outer = historical.Mach(data, 0, 12)
    member = historical.Mach(data, outer.files[historical.KERNEL][1], 2)
    preparation = "_cs_native4k_prepare_measured"
    target = historical.named(member, {preparation})[preparation]
    func = symbols["_ubc_cs_blob_add"]
    start = func-historical.LINK
    check(identity.RET == func+0x128 and
          calls(data[start+0x79c:start+0x7a0], func+0x79c, target) == 1, "preparation call changed")
    # Reviewed return path includes the nonzero EPERM case, cleanup and
    # normal return. A stack-guard failure would instead terminate earlier.
    for offset, n, digest in (
        (0x128, 40, "05605ba5795e6af54a7b225e3df264e34fb0c83803e51c53a1cfebf66153e78e"),
        (0x658, 112, "4bb76b71082fdf9346e61d8d1e4a819c996b6525df95ccbbb1b96beed3eec244"),
    ):
        check(sha256(data[start+offset:start+offset+n]).hexdigest() == digest, "denial branch drift")
    return dict(capture_sha256=TRACE, observed_subtype="0x80000002", observed_mac_results=results,
                cache_state_at_fallback_and_panic=cache_state(raw, member, follow["samples"]),
                terminal_reason=terminal["reason"]["code_name"],
                reviewed_error_path_precedes_page_preparation=True, preparation_execution_observed=False)


def review(chain=ROOT/"chain", lab=LAB):
    prior = json.loads(read(lab/"restore-code-I0AZih3n.json", 30000, RECEIPT))
    with tempfile.TemporaryDirectory() as tmp, open_tree() as (tree, meta):
        tool = Path(tmp)/"geometry"
        result = build(tool, lab)
        check(meta["sha256"] == prior["origin"], "APFS receipt")
        images, profiles = {}, {}
        for path, (inode, _, _, digest) in FILES.items():
            node = tree.find(path)
            check(node.identifier == inode, "executable inode")
            binary = tree.read(path, node, binary=True)
            check(sha256(binary).hexdigest() == digest, "unrecognized executable")
            profiles[path] = entry_profile.identify(binary, path)
            rows = []
            for j, subtype in enumerate(SUBTYPES):
                cpu, actual, start, size, align = struct.unpack_from(">5I", binary, 8+20*j)
                check((cpu, actual, align) == (0x100000c, subtype, 14) and start % 16384 == 0, "fat slice")
                item = inspect(path, subtype, binary[start:start+size], start, prior["files"][path][j], tool)
                rows.append(item)
            images[path] = rows
    rows = [row for pair in images.values() for row in pair]
    counts = {field: sum(row[field] for row in rows) for field in (
        "signed_16k_blocks", "signed_range_4k_pages", "executable_full_4k_pages", "scalar_rejections")}
    check(tuple(counts.values()) == (256, 1018, 640, 28), "signed range totals")
    return dict(result, images=images, counts=counts, original_apfs=meta["sha256"],
                observed_denial=denial(lab, chain, profiles), policy_verified=False,
                physical_handoff="HOLD", boot_demonstrated=False, guest_executed_by_checker=False,
                scope="CodeDirectory geometry, XNU scalar input predicate and recorded MACF denial")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--chain", type=Path, default=ROOT/"chain")
    print(json.dumps(review(**vars(cli.parse_args())), indent=2, sort_keys=True))
