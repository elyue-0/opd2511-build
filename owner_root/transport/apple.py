"""Apple Clang object build from public Git blobs and two fresh B35 compile records.

The caller can add a separately verified C policy input. No upstream Python
recipes or kernel images are loaded. Outputs stay in the disposable run tree.
"""
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
from struct import unpack_from
import subprocess
import sys

PINS = {
    "vr": ("UniXNU/VerifiedRoot", "974f043d0c71ba2e60331483a41c6c6d35274ee3",
           "05cf2c67a9772d0374e19c04711d5b6d84ee31ac"),
    "driver": ("UniXNU/VirtioMmioBlock", "4e1013eb8c45077b57f8d38d61b389fe899ea1c3",
               "438248e3da4e6faf1b3fe3a8e223003600e1992b"),
    "family": ("apple-oss-distributions/IOStorageFamily", "7edb88fbae296fb7c8ce2f64e115e116e566d51c",
               "2fd0d0ff2f43b5125fa982ee6410d1da33d44352"),
}
FAMILY = ("IOBlockStorageDevice.cpp", "IOBlockStorageDevice.h", "IOStorageDeviceCharacteristics.h",
          "IOStorageProtocolCharacteristics.h", "IOStorageControllerCharacteristics.h", "IOMedia.h",
          "IOStorage.h")
POLICY = {"_verified_root_key", "_verified_root_manifest", "_verified_root_manifest_bytes", "_opd_root_rule"}
DRIVER = "NativeVirtioBlock-bound"
BASE = "IOBlockStorageDevice"
SLOTS = {275: "17doLockUnlockMediaEb", 283: "17reportLockabilityEPb",
         286: "22reportPollRequirementsEPbS0_", 293: "9doDiscardEyy"}


class AppleBuildError(RuntimeError):
    """Only the fixed stage name is suitable for a public failure report."""
    def __init__(self, stage):
        super().__init__(stage)
        self.public_code = stage


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def public_blobs(out, env, name, names):
    repo, commit, tree = PINS[name]
    here = out / ("git-" + name)
    here.mkdir(mode=0o700)
    git_env = dict(env, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1")

    def git(*args, fetch=False):
        return subprocess.check_output(
            ["/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-c", "credential.helper=", *args],
            env=dict(git_env, GIT_ALLOW_PROTOCOL="https" if fetch else "file"), cwd=here, timeout=150)

    git("init", "-q")
    git("fetch", "-q", "--no-tags", "--depth=1", "https://github.com/"+repo+".git", commit, fetch=True)
    require(git("rev-parse", "FETCH_HEAD").decode().strip() == commit, "public source revision")
    require(git("rev-parse", commit+"^{tree}").decode().strip() == tree, "public source tree")
    git("fsck", "--full", "--no-reflogs")
    return {f: git("cat-file", "blob", commit+":"+f) for f in names}


def adapted_driver(raw):
    # XNU 12377 exports the typed allocation API and the size-based protection
    # wrapper. Keep the original NODEV and authenticated-null headers on Apple.
    text = raw.decode()
    for old, new in [
        ('#include "verified_root.h"', '#include "binding.h"\n'
         'static_assert(__is_same(decltype(vr_open), decltype(opd_root_open)), "binding ABI");'),
        ("#include <vm/vm_kern.h>", "#include <vm/vm_kern_xnu.h>"),
        ("vm_map_protect(kernel_map, verifiedStorage, verifiedStorage + verifiedStorageBytes,\n"
         "      VM_PROT_READ, TRUE)", "vm_protect(kernel_map, verifiedStorage, verifiedStorageBytes,\n"
         "      TRUE, VM_PROT_READ)"),
        ("if (vr_open(", "if (opd_root_open("),
    ]:
        require(text.count(old) == 1, "driver source anchor")
        text = text.replace(old, new)
    return text


def virtio_only(text):
    """Limit the experiment to VirtIO providers. Preserve the upstream UUID and block checks."""
    for left, right, digest_hex, replace in (
        ("// Provided by NativeUfs", "int native_verified_block_volume_device(",
         "ee32f40357bc7fc73fc4b0237ad341f9c79e91de7cae4e7b436537dca02463e4", ""),
        ("      if (!block) {\n        if (native_ufs_block_authenticates)",
         "      authenticated = block->authenticatesVolume",
         "0810969fa51cdcc2e3e841791e74412737cc278fc82b314635c3af1540abb47d",
         "      if (!block) continue;\n"),
    ):
        require(text.count(left) == 1, "storage provider anchor")
        start = text.index(left)
        end = text.index(right, start)
        require(sha256(text[start:end].encode()).hexdigest() == digest_hex, "storage provider change")
        text = text[:start] + replace + text[end:]
    require("native_ufs_block_authenticates" not in text and
            text.count("block->authenticatesVolume(") == 2 and
            text.count("if (opd_root_open(") == text.count("if (vr_verify_block(") == 1 and
            text.count("if (!authenticated || matches != 1)") == 2, "verification gates")
    return text


def materialize(out, env):
    inc = out/"include"
    storage = inc/"IOKit/storage"
    storage.mkdir(parents=True)
    files = public_blobs(out, env, "family", FAMILY)
    for f, data in files.items():
        (storage/f).write_bytes(data)
    verified = public_blobs(out, env, "vr",
                            ("include/verified_root.h", "src/verified_root.c", "adapters/xnu_crypto.c"))
    for f, data in verified.items():
        (inc/Path(f).name if f.endswith(".h") else out/Path(f).name).write_bytes(data)
    driver = public_blobs(out, env, "driver", ("NativeVirtioBlock.cpp",))
    (out/(DRIVER+".cpp")).write_text(adapted_driver(driver["NativeVirtioBlock.cpp"]))
    for name in ("binding.h", "binding.c"):
        src = Path(__file__).resolve().parents[1]/name
        require(src.is_file() and not src.is_symlink(), "binding source")
        (out/name).write_bytes(src.read_bytes())
    # Use the actual macOS SDK header. UniXNU selects the macOS storage layout
    # on the iOS 27 kernel platform after TargetConditionals has been read.
    sdk = subprocess.check_output(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"],
                                  env=env, text=True).strip()
    target = Path(sdk)/"usr/include/TargetConditionals.h"
    (inc/"TargetConditionals.h").write_bytes(target.read_bytes())
    (out/"storage-abi.h").write_text(
        "#include <TargetConditionals.h>\n#undef TARGET_OS_OSX\n#define TARGET_OS_OSX 1\n"
        "#if !XNU_TARGET_OS_OSX || !defined(__arm64e__) || !__has_feature(ptrauth_calls)\n"
        '#error "Expected an authenticated macOS XNU build"\n#endif\n')
    return {DRIVER: out/(DRIVER+".cpp"), BASE: storage/(BASE+".cpp"),
            "verified_root": out/"verified_root.c", "xnu_crypto": out/"xnu_crypto.c",
            "binding": out/"binding.c"}


def optional(path):
    return ("/iPhoneOS.platform/Developer/SDKs/" in path and
            path.endswith(("/usr/local/include/iBoot", "/PrivateHeaders/AppleFeatures"))
            and not Path(path).exists())


def command(clang, rec, src, dst, uni):
    """Replay the B35 target and kernel flags, with separate source and outputs."""
    args = rec["arguments"]
    require(args.count(rec["file"]) == args.count("-o") == 1 and "-c" in args, "compile record")
    require(Path(args[0]).name.startswith(("clang", "cc", "c++")), "unexpected compiler")
    out = dst.parent
    cmd = [str(clang), "-I", str(out/"include"), "-I", str(out),
           "-I", str(uni/".cache/xnu-work/osfmk")]
    i = 1
    while i < len(args):
        arg = args[i]
        i += 1
        if arg == rec["file"]:
            cmd.append(str(src))
        elif arg == "-o":
            cmd.extend(("-o", str(dst)))
            i += 1
        elif arg in ("-MF", "-MT", "-MQ", "-MJ", "-serialize-diagnostics"):
            i += 1
        elif arg in ("-MD", "-MMD", "-MP"):
            continue
        elif arg in ("-I", "-isystem", "-iquote", "-idirafter") and optional(args[i]):
            i += 1
        elif arg.startswith("-I") and optional(arg[2:]):
            continue
        elif arg == "-Xclang" and args[i].startswith("-W"):
            i += 1
        elif arg.startswith("-W"):
            continue
        else:
            require(not arg.startswith(("@", "-fplugin", "-fno-ptrauth", "-DNATIVE_VERIFIED_"))
                    and arg not in ("-load", "-plugin", "-add-plugin", "-wrapper"), "unexpected option")
            cmd.append(arg)
    cmd += ["-mgeneral-regs-only", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
            "-MD", "-MF", str(dst.with_suffix(".d"))]
    if src.suffix == ".cpp":
        cmd += ["-include", str(out/"storage-abi.h"), "-Wno-c99-designator",
                "-Wno-reorder-init-list", "-Wno-deprecated-enum-enum-conversion",
                "-Wno-unnecessary-virtual-specifier", "-Wno-missing-designated-field-initializers"]
        if dst.stem == DRIVER:
            cmd += ["-DNATIVE_VERIFIED_BLOCK=1"]
        else:
            cmd += ["-Wno-deprecated-declarations"]
    return cmd


def metadata(data):
    magic, cpu, subtype, kind, count, size = unpack_from("<6I", data)
    require((magic, cpu, subtype, kind) == (0xfeedfacf, 0x100000c, 0xc0000002, 1),
            "Apple kernel arm64e MH_OBJECT required")
    pos, end = 32, 32+size
    require(end <= len(data) and count <= size//8, "command bounds")
    sections, versions, tables = [None], [], []
    for _ in range(count):
        cmd, n = unpack_from("<II", data, pos)
        require(8 <= n <= end-pos and not n % 8, "load command")
        if cmd == 0x32:
            require(n >= 24, "build version")
            versions.append(unpack_from("<II", data, pos+8))
        elif cmd == 2:
            require(n == 24, "symbol table")
            tables.append(unpack_from("<4I", data, pos+8))
        elif cmd == 25:
            require(n >= 72 and n == 72+80*unpack_from("<I", data, pos+64)[0], "section table")
            for k in range(pos+72, pos+n, 80):
                sect, seg, addr, length, off, _, reloc, nr = unpack_from("<16s16sQQ4I", data, k)
                require(reloc+8*nr <= len(data), "relocations")
                sections.append((sect.rstrip(b"\0"), addr, length, off, reloc, nr))
        pos += n
    require(pos == end and versions == [(2, 27 << 16)] and len(tables) == 1, "iOS 27.0 deployment")
    return sections, tables[0]


def symbols(data, table):
    sym, n, start, length = table
    require(sym+n*16 <= len(data) and start+length <= len(data), "symbol bounds")
    result = []
    for i in range(n):
        name, kind, sec, desc, value = unpack_from("<IBBHQ", data, sym+i*16)
        require(name < length, "symbol name")
        stop = data.index(b"\0", start+name, start+length)
        result.append((data[start+name:stop].decode(), kind, sec, desc, value))
    return result


def inspect(data, stem, sections, table):
    syms = symbols(data, table)
    definitions = {name: (sec, val) for name, t, sec, desc, val in syms
                   if t & 0xef == 0x0f and not desc & 0x80}
    imports = {name for name, t, _, desc, val in syms if t == 1 and not desc & 0x40 and val == 0}
    needed = {
        DRIVER: ({"_native_verified_block_root_authorized", "_native_verified_block_manifest_sha384",
                  "_native_verified_block_volume_device"},
                 {"_vm_protect", "_opd_root_open", "_vr_verify_block", "_vr_xnu_crypto"} |
                 (POLICY-{"_opd_root_rule"})),
        BASE: ({"__ZTV20IOBlockStorageDevice"}, {"___cxa_pure_virtual"}),
        "binding": ({"_opd_root_open", "_opd_open_for_rule"}, {"_vr_open", "_opd_root_rule"}),
        "verified_root": ({"_vr_open", "_vr_open_header", "_vr_verify_block"}, set()),
        "xnu_crypto": ({"_vr_xnu_crypto"}, {"_SHA256_Init", "_SHA256_Update", "_SHA256_Final",
                                            "_rsa_make_pub", "_rsa_verify_pkcs1v15"}),
        "policy": (POLICY, set()),
    }
    defs, refs = needed[stem]
    require(defs <= definitions.keys() and refs <= imports, "strong interfaces "+stem)
    if stem == "policy":
        require(definitions.keys() == POLICY and not imports, "policy must only define constants")
    if stem == DRIVER:
        require(not {"_vr_open", "___cxa_pure_virtual"} & imports, "unexpected direct entry")
    auth = {}
    for si, (_, va, length, off, rel, nr) in enumerate(sections[1:], 1):
        for n in range(nr):
            loc, desc = unpack_from("<II", data, rel+n*8)
            if desc >> 28 != 11:
                continue
            require(desc >> 24 == 0xbe and loc+8 <= length and off+loc+8 <= len(data),
                    "invalid authenticated relocation")
            name = syms[desc & 0xffffff][0]
            word, = unpack_from("<Q", data, off+loc)
            require(word >> 63 and (si, va+loc) not in auth, "authentication bit or duplicate")
            auth[si, va+loc] = (name, word)
    row = dict(sha256=sha256(data).hexdigest(), bytes=len(data), subtype=hex(unpack_from("<I", data, 8)[0]),
               auth_relocations=len(auth), definitions=len(definitions), imports=len(imports))
    if stem == DRIVER:
        # Record named PAC relocation targets and discriminators independently of their offsets.
        targets = Counter((name, word >> 32) for name, word in auth.values())
        ufs = [k for k in targets if k[0] == "_native_ufs_block_authenticates"]
        row["ufs_auth"] = sum(targets.pop(k) for k in ufs)
        row["other_auth_sha256"] = sha256(repr(sorted(targets.items())).encode()).hexdigest()
    if stem == "xnu_crypto":
        sec, va = definitions["_vr_xnu_crypto"]
        require(all((sec, va+i) in auth for i in (0, 8)), "crypto function pointer authentication")
    if stem in (BASE, DRIVER):
        cls = BASE if stem == BASE else "NativeVirtioBlock"
        sec, va = definitions[f"__ZTV{len(cls)}{cls}"]
        rows = [auth[sec, va+16+8*i] for i in range(326)]
        require(all(word >> 48 == 0x8001 and not (word & 0xffffffff) for _, word in rows),
                "virtual method pointer authentication")
        require(all(rows[i][0] == "__ZN20IOBlockStorageDevice"+sym for i, sym in SLOTS.items()),
                "macOS virtual method positions")
        pure = sum(name == "___cxa_pure_virtual" for name, _ in rows)
        require(pure == (14 if stem == BASE else 0), "abstract method count")
        tags = b"".join(word.to_bytes(8, "little") for _, word in rows)
        row.update(methods=len(rows), pure=pure, dispatch_sha256=sha256(tags).hexdigest())
    return row


def compile_objects(rd, uni, env, policy_source=None):
    """Build five comparison/consumer objects and optionally a verified policy."""
    stage = "setup"
    try:
        require(sys.platform == "darwin" and os.geteuid() != 0, "macOS runner")
        rd, uni = Path(rd).resolve(strict=True), Path(uni).resolve(strict=True)
        require(rd in uni.parents, "XNU workspace")
        out = rd/"opd-objects"
        out.mkdir(mode=0o700)
        local = {key: env[key] for key in ("HOME", "PATH", "DEVELOPER_DIR") if key in env}
        local.update(TMPDIR=str(out), LC_ALL="C", ZERO_AR_DATE="1")
        clang = subprocess.check_output(["/usr/bin/xcrun", "--sdk", "iphoneos", "--find", "clang"], text=True, env=local).strip()
        version = subprocess.check_output([clang, "--version"], text=True, env=local).splitlines()[0]
        require(version == "Apple clang version 21.0.0 (clang-2100.1.1.101)", "Apple toolchain required")
        stage = "sources"
        units = materialize(out, local)
        if policy_source is not None:
            stage = "policy"
            policy = Path(policy_source)
            require(policy.is_file() and not policy.is_symlink() and policy.name == "policy.c",
                    "invalid policy input")
            units["policy"] = out/"policy.c"
            units["policy"].write_bytes(policy.read_bytes())
        stage = "recipes"
        obj = uni/"build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
        records, receipts = {}, {}
        for ext, relative in ((".cpp", "iokit/DEVELOPMENT/IOPlatformExpert.cpo"),
                              (".c", "osfmk/DEVELOPMENT/startup.o")):
            original = obj/relative
            metadata(original.read_bytes())
            recipe = Path(str(original)+".json")
            rec = json.loads(recipe.read_text().strip().rstrip(","))
            require(Path(rec["directory"]).resolve(strict=True) == original.parent.resolve(strict=True),
                    "unexpected working directory")
            records[ext] = rec
            receipts[ext] = dict(sha256=digest(recipe), object_sha256=digest(original))
        rows = {}
        for stem, src in units.items():
            stage = "policy" if stem == "policy" else "compile"
            rec = records[src.suffix]
            dst = out/(stem+".o")
            args = command(clang, rec, src, dst, uni)
            if stem == DRIVER:
                # Capture the original provider selection as a control. It is never linked.
                original = out/"reference.o"
                control = args[:]
                for flag, path in (("-o", original), ("-MF", original.with_suffix(".d"))):
                    require(control.count(flag) == 1, "reference destination")
                    control[control.index(flag)+1] = str(path)
                with (out/"reference.log").open("xb") as sink:
                    subprocess.run(control, cwd=rec["directory"], env=local, stdout=sink,
                                   stderr=subprocess.STDOUT, timeout=180, check=True)
                data = original.read_bytes()
                rows["reference"] = inspect(data, stem, *metadata(data))
                rows["reference"]["source_sha256"] = digest(src)
                text = virtio_only(src.read_text())
                src.rename(out/"reference.cpp")
                src.write_text(text)
            (out/(stem+".json")).write_text(json.dumps(args, indent=2))
            log = out/(stem+".log")
            with log.open("xb") as sink:
                result = subprocess.run(args, cwd=rec["directory"], env=local, stdout=sink,
                                        stderr=subprocess.STDOUT, timeout=180)
            if result.returncode and stem != "policy":
                print(log.read_text(errors="replace")[-2500:], file=sys.stderr)
            require(not result.returncode, "compilation failed "+stem)
            stage = "policy" if stem == "policy" else "inspect"
            raw = dst.read_bytes()
            rows[stem] = inspect(raw, stem, *metadata(raw))
            rows[stem].update(path=dst.relative_to(rd).as_posix(), source_sha256=digest(src))
        stage = "inspect"
        require(rows[DRIVER]["dispatch_sha256"] == rows[BASE]["dispatch_sha256"]
                == rows["reference"]["dispatch_sha256"],
                "base and transport PAC mismatch")
        return dict(status="OBJECT_PASS", objects=rows, recipes=receipts, compiler=version,
                    source_pins=PINS, policy_present=policy_source is not None,
                    link_qualified=False, physical_handoff="HOLD")
    except Exception as cause:
        raise AppleBuildError(stage) from cause
