"""Review a single libSystem initialization route in the original restore binaries.

This module reads on-disk Mach-O metadata and specific public ABI constants.
It never runs an initializer, follows a runtime pointer or reads process memory.
"""
from hashlib import sha256
import json
import struct

from . import dyld_binding as binding
from .dyld_binding import SYSTEM, check

PTHREAD = "/usr/lib/system/libsystem_pthread.dylib"
KERNEL = "/usr/lib/system/libsystem_kernel.dylib"
DISPATCH = "/usr/lib/system/libdispatch.dylib"
PINS = {
    SYSTEM: "ef006f67762178b0eda25c699488c46b959a53516a45c16ec5a88e3f3c9ca43d",
    PTHREAD: "65f1d6ca8fb99209509862189dfbadac21ba13173ac0a43badc2a4dbf1bcf501",
    KERNEL: "f6a8903669a49d22b35bf181f6de346368fc37666b1985ca277f808dc8e4ba01",
    DISPATCH: "0c6f8f74ae17309c5f6304185980b4c10c3c53251abaa80c4bd2e4cbd79976a8",
}
INIT = "_libSystem_initializer"
INIT_PTH = "___pthread_init"
INIT_QUEUE = "_libdispatch_init"
REGISTER = "__pthread_bsdthread_init"
TRAP = "___bsdthread_register"
WORKQUEUE = "_pthread_workqueue_setup"
QUEUES = "__dispatch_root_queues_init_once"
NAMES = {INIT, INIT_PTH, INIT_QUEUE, REGISTER, TRAP, WORKQUEUE, QUEUES}


def direct(pc, op):
    check(op >> 26 == 0x25, "expected direct call")
    return pc + 4*(((op & 0x3ffffff) ^ 0x2000000)-0x2000000)


def page_reference(pc, op, reg):
    check(op & 0x9f00001f == 0x90000000 | reg, "expected constant page")
    pages = ((op >> 29) & 3) | (((op >> 5) & 0x7ffff) << 2)
    return (pc & -4096) + (((pages ^ 0x100000)-0x100000) << 12)


def immediate(op, reg, *, high=False):
    base = 0x72a00000 if high else 0x52800000
    check(op & 0xffe0001f == base | reg, "unexpected ABI scalar")
    return ((op >> 5) & 0xffff) << (16 if high else 0)


class Symbols:
    """Use the original symbol and indirect symbol tables to identify call targets."""
    def __init__(self, data):
        self.data = data
        pos, sections, commands = 32, {}, {}
        for _ in range(struct.unpack_from("<I", data, 16)[0]):
            op, n = struct.unpack_from("<II", data, pos)
            if op in (2, 0xb):
                check(op not in commands and n == {2: 24, 0xb: 80}[op], "symbol table command")
                commands[op] = pos
            if op == 25 and bytes(data[pos+8:pos+24]).rstrip(b"\0") == b"__TEXT":
                for i in range((n-72)//80):
                    record = struct.unpack_from("<16s16sQQ7I", data, pos+72+i*80)
                    raw, seg, addr, size, off, _, _, _, flags, start, stride = record
                    key = raw.rstrip(b"\0")
                    if key in (b"__text", b"__auth_stubs", b"__const", b"__init_offsets"):
                        check(key not in sections and seg.rstrip(b"\0") == b"__TEXT" and
                              addr == off and 0 < off < off+size <= len(data), "file-backed section")
                        sections[key] = (off, size, flags, start, stride)
            pos += n
        self.sections = sections
        text, length, *_ = sections[b"__text"]
        off, count, strings, size = struct.unpack_from("<4I", data, commands[2]+8)
        ind, slots = struct.unpack_from("<II", data, commands[0xb]+56)
        check(0 < count < 100000 and off+count*16 <= len(data) and
              strings+size <= len(data) and ind+slots*4 <= len(data), "symbol table bounds")
        names, imports, definitions = {}, {}, {}
        for j in range(count):
            idx, typ, section, _, value = struct.unpack_from("<IBBHQ", data, off+16*j)
            check(idx < size, "symbol name offset")
            name = bytes(data[strings+idx:strings+min(size, idx+64)]).split(b"\0", 1)[0]
            if section == 1 and typ & 0xee == 0xe:
                check(text <= value < text+length, "text symbol outside section")
                definitions[value] = name
            if name.decode("ascii", errors="replace") in NAMES:
                key = name.decode("ascii")
                if typ == 1 and section == 0:
                    imports[j] = key
                else:
                    check(typ & 0xee == 0xe and section == 1 and key not in names, "local symbol")
                    names[key] = value
        self.ranges = {key: (v, min([a for a in definitions if a > v]+[text+length]))
                       for key, v in names.items()}
        self.stubs = {}
        if b"__auth_stubs" in sections:
            base, length, flags, start, stride = sections[b"__auth_stubs"]
            check(flags & 255 == 8 and stride == 16 and not length % stride and
                  start+length//stride <= slots, "indirect import stubs")
            for j in range(length//stride):
                symbol, = struct.unpack_from("<I", data, ind+4*(start+j))
                if symbol in imports:
                    key = imports[symbol]
                    check(key not in self.stubs, "duplicate stub")
                    self.stubs[key] = base + j*stride

    def words(self, name, delta, count=1):
        base, end = self.ranges[name]
        check(0 <= delta < delta+count*4 <= end-base, "function extent")
        return struct.unpack_from("<"+str(count)+"I", self.data, base+delta)

    def call(self, name, offset, target, *, local=False):
        dest = self.ranges[target][0] if local else self.stubs[target]
        check(direct(self.ranges[name][0]+offset, self.words(name, offset)[0]) == dest,
              "initialization call target")

    def constant(self, delta, width, store):
        page, load, write = self.words(REGISTER, delta, 3)
        base = page_reference(self.ranges[REGISTER][0]+delta, page, 8)
        check(load & 0xffc003ff == {8: 0xfd400100, 16: 0x3dc00100}[width] and write == store,
              "registration constant copy")
        start, size, *_ = self.sections[b"__const"]
        pos = base + ((load >> 10) & 4095)*width
        check(start <= pos < pos+width <= start+size, "registration literal bounds")
        return struct.unpack_from("<QQ" if width == 16 else "<II", self.data, pos)


def describe(images):
    system, client, wrapper, dispatch = (images[p] for p in (SYSTEM, PTHREAD, KERNEL, DISPATCH))
    off, size, *_ = system.sections[b"__init_offsets"]
    check(size == 4 and struct.unpack_from("<I", system.data, off)[0] == system.ranges[INIT][0],
          "libSystem initializer")
    system.call(INIT, 132, INIT_PTH)
    system.call(INIT, 240, INIT_QUEUE)
    client.call(INIT_PTH, 908, REGISTER, local=True)
    client.call(REGISTER, 148, TRAP)
    dispatch.call(QUEUES, 184, WORKQUEUE)

    selector, svc = wrapper.words(TRAP, 0, 2)
    check(selector & 0xffe0001f == 0xd2800010 and svc == 0xd4001001, "Darwin selector")
    version, queue = client.constant(28, 16, 0x3d800260)
    tsd, ret = client.constant(40, 8, 0xfd000e60)
    join, quantum = client.constant(60, 8, 0xfd001a60)
    check(client.words(REGISTER, 16)[0] == 0xaa0003f3 and
          client.words(REGISTER, 56)[0] == 0xb9002268 and
          client.words(REGISTER, 76)[0] == 0xb9003a68 and
          client.words(REGISTER, 136)[0] == 0xaa1303e3, "registration descriptor offsets")
    arg4, arg5 = client.words(REGISTER, 140, 2)
    check(version == immediate(arg4, 4) == immediate(client.words(REGISTER, 20)[0], 1) and
          queue == immediate(arg5, 5), "registration version and dispatch arguments")
    check(client.words(REGISTER, 152, 2) == (0x7100041f, 0x540000eb) and
          client.words(REGISTER, 168, 2) == (0x6a20011f, 0x54000401), "positive feature check")
    lo, hi = client.words(REGISTER, 160, 2)
    features = immediate(lo, 8) | immediate(hi, 8, high=True)
    return dict(selector=(selector >> 5) & 65535, declared_bytes=version,
                required_if_positive=hex(features), dispatch_queue_offset=queue,
                tsd_offset=tsd, return_to_kernel_offset=ret,
                mach_thread_self_offset=immediate(client.words(REGISTER, 52)[0], 8),
                joinable_offset_bits=join, wq_quantum_expiry_offset=quantum,
                unclassified_word_at_56=immediate(client.words(REGISTER, 72)[0], 8),
                initializer_calls=[INIT_PTH, INIT_QUEUE], registration_route=[INIT_PTH, REGISTER, TRAP],
                separate_dispatch_route=[QUEUES, WORKQUEUE])


def review(media):
    raw = binding.canonical.customer.trust.read(media/"review-full.json", 1 << 20, binding.canonical.RESTORE)
    receipt = json.loads(raw)
    check(receipt["volume"]["sha256"] == binding.volume.SHA and receipt["build"] == "26C5035r",
          "unexpected receipt")
    graph, _ = binding.graph.walk([binding.INIT], receipt["images"].get, include_weak=False)
    check(len(graph) == 57 and PINS.keys() <= graph.keys(), "selected strong dependencies")
    libs, images = {}, {}
    with binding.volume.open_tree() as (tree, meta):
        for path, digest in PINS.items():
            node = tree.find(path)
            check(node is not None and node.identifier == graph[path]["inode"], "program inode")
            data = tree.read(path, node, binary=True)
            check(sha256(data).hexdigest() == digest, "provider digest")
            libs[path] = binding.inspect(data, path, graph[path])
            images[path] = Symbols(binding.selected(data, path))
    for path, row, name, target in ((SYSTEM, 21, INIT_PTH, PTHREAD), (SYSTEM, 72, INIT_QUEUE, DISPATCH),
                                    (PTHREAD, 9, TRAP, KERNEL), (DISPATCH, 175, WORKQUEUE, PTHREAD)):
        lib = libs[path]
        item = lib.imports[row]
        check(item.name == name.encode("ascii") and not item.weak and not item.addend and
              libs[target].exports[item.name] == binding.symbols.Export(0), "required import name")
        if path == SYSTEM:
            check(item.ordinal == 0 and ("reexport", target) in lib.paths, "libSystem re-export")
        else:
            check(item.ordinal > 0 and lib.paths[item.ordinal-1][0] != "weak"
                  and lib.paths[item.ordinal-1][1] == target, "import target")
    return dict(apfs_sha256=meta["sha256"], receipt_sha256=binding.canonical.RESTORE,
                files_sha256=PINS, **describe(images))
