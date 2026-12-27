"""Optional WSL references for the static recovery chain inventory. No guest access."""
import fcntl
import os
from pathlib import Path
import re
import subprocess

from build_host.isa_compat import toolchain
from root_path.volume import check

OTOOL = toolchain.B32/"b32-iqsjf6mo/install/CommandLineTools/usr/bin/otool"
LLVM = Path(toolchain.LLVM)
ITEM = re.compile(rb"^(\S+)\s+.*?\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(bind|rebase)\b")
WEAK = b" (weak import)"


def validate():
    toolchain.pinned(OTOOL, toolchain.OTOOL)
    toolchain.pinned(LLVM, toolchain.OBJDUMP)
    return dict(otool_sha256=toolchain.OTOOL, llvm_sha256=toolchain.OBJDUMP)


def metadata(output, blocks, imports):
    # LLVM 22 --dyld-info cannot walk format 12. --chained-fixups can
    # independently decode the start records and the entire import table.
    starts = [int(v) for v in re.findall(rb"page_start\[\d+\] = (\d+)", output)]
    check(starts == [v for _, entries in blocks.values() for v in entries], "LLVM page starts")
    check(re.findall(rb"  page_size = (\S+)", output) == [b"0x4000"]*len(blocks)
          and re.findall(rb"  pointer_format = (\d+)", output) == [b"12"]*len(blocks),
          "LLVM chained geometry")
    names = re.findall(rb"  name_offset = \d+ \((.*?)\)\n", output)
    weak = re.findall(rb"  weak_import = (\d+)", output)
    check(names == [i.name for i in imports] and [int(v) for v in weak] == [int(i.weak) for i in imports],
          "LLVM import names or flags")


def match(output, expected):
    lines = output.splitlines()
    check(lines and re.fullmatch(rb"/proc/self/fd/[0-9]+:", lines[0]), "otool input label")
    if not expected:
        check(len(lines) == 1, "unexpected otool records")
        return
    check(len(lines) == len(expected)+3 and lines[1] == b"dyld information:", "otool record count")
    seen = set()
    for line in lines[3:]:
        m = ITEM.match(line)
        check(m is not None, "otool row")
        address = int(m[2], 16)
        check(address in expected and address not in seen, "otool record placement")
        seen.add(address)
        segment, word, imp = expected[address]
        check(segment == m[1] and word == int(m[3], 16) and (m[4] == b"bind") == (imp is not None),
              "otool segment, record or kind")
        if imp is not None:
            check(line.endswith(WEAK) == bool(imp.weak)
                  and line.removesuffix(WEAK).split()[-1] == imp.name, "otool bind name or weak flag")


def compare(data, blocks, imports, expected):
    result = subprocess.run([LLVM, "--macho", "--chained-fixups", "-"], input=data,
                            capture_output=True, check=True, timeout=20)
    check(not result.stderr, "LLVM diagnostics")
    metadata(result.stdout, blocks, imports)
    # otool needs a seekable name. Use an immutable, RAM-backed descriptor
    # for this slice only, with no temporary executable in the checkout.
    fd = os.memfd_create("opd-recovery-review", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    try:
        check(os.write(fd, data) == len(data), "short memory copy")
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW |
                    fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        os.lseek(fd, 0, os.SEEK_SET)
        result = subprocess.run([OTOOL, "-dyld_info", f"/proc/self/fd/{fd}"], pass_fds=(fd,),
                                capture_output=True, check=True, timeout=20)
        check(not result.stderr, "otool diagnostics")
        match(result.stdout, expected)
    finally:
        os.close(fd)
