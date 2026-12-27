"""Read the one reviewed APFS volume with the pinned, offline Noble reader."""
from contextlib import contextmanager
import hashlib
import mmap
import os
from pathlib import Path
import plistlib
import stat
import struct
import tempfile
import uuid

from offline.apfs_fixture import inputs, packages, preflight
from offline.root_contract import inventory

check = inputs.check
SHA, LABEL, UUID = inputs.VOLUMES["restore"]
BYTES = inputs.SIZES["restore"]
IMAGE = inputs.LAB / ("volume-" + SHA[:16]) / "volume.apfs"
DAEMONS = "/System/Library/LaunchDaemons"
VERSION = "/System/Library/CoreServices/SystemVersion.plist"
INIT = "/sbin/launchd"
LOADER = "/usr/lib/dyld"
PROXY = "/usr/libexec/xpcproxy"


def metadata(view):
    """Follow the latest checkpoint to its sole volume through a leaf OMAP.

    Only the geometry of this fixture is supported. Apple's File System Reference,
    2020-06-22, sections Container, Object Maps, Volumes, and B-Trees.
    """
    result = preflight.inspect_container(view)
    bs = preflight.BS
    xid = result["checkpoint_xid"]
    check(result["sequential"] and xid == 8, "recovery checkpoint")

    def block(addr):
        check(0 < addr < result["container_blocks"], "object outside APFS image")
        return view[addr*bs:(addr+1)*bs]

    nx = block(int(result["nxsb_block"], 16))
    omap, = struct.unpack_from("<Q", nx, 160)
    count, oid = struct.unpack_from("<IQ", nx, 180)
    check(count == 1 and oid and not any(nx[192:184+100*8]), "unexpected volume set")
    obj = block(omap)
    check(preflight.header(obj) == (omap, xid, 0x4000000b, 0), "container OMAP")
    flags, snapshots, tree_type, _, tree = struct.unpack_from("<4IQ", obj, 32)
    check((flags, snapshots, tree_type) == (1, 0, 0x40000002), "unsupported OMAP")
    node = block(tree)
    check(preflight.header(node) == (tree, xid, tree_type, 11), "OMAP tree")
    flags, level, keys, offset, length = struct.unpack_from("<HHIHH", node, 32)
    stop = bs - 40
    check((flags, level, keys, offset) == (7, 0, 1, 0) and length >= 4 and
          struct.unpack_from("<6IQQ", node, stop) == (18, bs, 16, 16, 16, 16, 1, 1),
          "expected a single root leaf")
    k, v = struct.unpack_from("<HH", node, 56)
    start, end = 56 + length + k, stop - v
    check(start + 16 <= end <= stop - 16 and
          struct.unpack_from("<QQ", node, start) == (oid, xid), "wrong volume mapping")
    flags, size, addr = struct.unpack_from("<IIQ", node, end)
    check(flags == 0 and size == bs, "unexpected volume extent")
    volume = block(addr)
    check(preflight.header(volume) == (oid, xid, 13, 0) and volume[32:40] == b"APSB\0\0\0\0",
          "volume superblock")
    name = volume[704:960].split(b"\0", 1)[0].decode("ascii")
    volume_id = str(uuid.UUID(bytes=volume[240:256]))
    role, reserved, snapshot = struct.unpack_from("<HHQ", volume, 964)
    group = uuid.UUID(bytes=volume[1008:1024])
    check((name, volume_id) == (LABEL, UUID) and not (role or reserved or snapshot or group.int),
          "unexpected role, volume group or root snapshot")
    return dict(sha256=SHA, size=BYTES, label=name, volume_uuid=volume_id, role=role,
                volume_group_id=str(group), root_to_xid=snapshot, checkpoint_xid=xid,
                block_size=bs, block_count=result["container_blocks"], volume_block=addr)


def path_parts(path):
    parts = path.split("/")
    check(parts[0] == "" and 1 < len(parts) < 32 and
          all(n and n not in {".", ".."} and "\0" not in n for n in parts[1:]),
          "noncanonical absolute path")
    return parts[1:]


def decode_inline(raw, size):
    """Narrow decmpfs type 9 literal form on this exact image."""
    check(len(raw) == size + 17 and struct.unpack_from("<4sIQB", raw) == (b"fpmc", 9, size, 0xcc),
          "not the reviewed inline representation")
    return raw[17:]


class Tree:
    def __init__(self, root):
        self.root = root
        self.directories = {}
        self.methods = {}

    def children(self, node):
        check(stat.S_ISDIR(node.file_mode), "expected a directory")
        if node.identifier not in self.directories:
            items = list(node.sub_file_entries)
            table = {e.name: e for e in items}
            check(len(items) == len(table) <= 4096, "ambiguous directory")
            self.directories[node.identifier] = table
        return self.directories[node.identifier]

    def find(self, path):
        node = self.root
        for name in path_parts(path):
            child = self.children(node).get(name)
            if child is None:
                return None
            check(child.parent_identifier == node.identifier and not child.symbolic_link_target
                  and not stat.S_ISLNK(child.file_mode), "unexpected link or parent at " + path)
            node = child
        return node

    def read(self, path, node, *, binary=False):
        check(stat.S_ISREG(node.file_mode) and 0 < node.size <= (96 << 20 if binary else 1 << 20),
              "file type or size at " + path)
        if binary:
            check(node.owner_identifier == node.group_identifier == 0 and
                  stat.S_IMODE(node.file_mode) in (0o555, 0o755), "executable ownership at " + path)
        attr = node.get_extended_attribute_by_name("com.apple.decmpfs")
        check(attr is not None and 16 <= attr.size <= 3802, "decmpfs header at " + path)
        attr.seek_offset(0, os.SEEK_SET)
        raw = attr.read_buffer(attr.size)
        check(len(raw) == attr.size and raw[:4] == b"fpmc", "short decmpfs header")
        method, size = struct.unpack_from("<IQ", raw, 4)
        check(size == node.size, "decmpfs logical size")
        self.methods[path] = method
        if method == 9 and not binary:
            return decode_inline(raw, size)
        check(method == 4 and len(raw) == 16 and
              node.has_extended_attribute_by_name("com.apple.ResourceFork"),
              "unsupported recovery data at " + path)
        node.seek_offset(0, os.SEEK_SET)
        data = node.read_buffer(size)
        check(len(data) == size, "short read at " + path)
        return data

    def plist(self, path):
        node = self.find(path)
        check(node is not None, "missing " + path)
        obj = plistlib.loads(self.read(path, node))
        check(isinstance(obj, dict), "invalid plist at " + path)
        return obj

    def services(self):
        doc = self.plist(VERSION)
        check((doc["ProductName"], doc["ProductVersion"], doc["ProductBuildVersion"]) ==
              ("macOS", "27.3", "26C5035r"), "SystemVersion mismatch")
        check(self.find("/usr/appleinternal/sbin/launchd.development") is None and
              stat.S_ISDIR(self.find("/dev").file_mode), "init search or devfs mount point")
        jobs = []
        for name in sorted(self.children(self.find(DAEMONS))):
            doc = self.plist(DAEMONS + "/" + name)
            check(name == doc["Label"] + ".plist", "service label mismatch")
            program = doc.get("Program") or doc["ProgramArguments"][0]
            check(self.find(program) is not None, "missing service program")
            jobs.append(dict(label=doc["Label"], program=program, disabled=doc.get("Disabled", False),
                             run_at_load=doc.get("RunAtLoad", False)))
        check(len(jobs) == 9 and [j["program"] for j in jobs if j["disabled"]] ==
              ["/usr/libexec/locate.updatedb"], "unexpected daemon set")
        return jobs


@contextmanager
def open_tree(path=IMAGE):
    with inventory.regular(path, BYTES) as (stream, size), tempfile.TemporaryDirectory() as tmp:
        st = os.fstat(stream.fileno())
        check(size == BYTES and stat.S_IMODE(st.st_mode) == 0o400 and st.st_uid == os.getuid()
              and st.st_nlink == 1, "unrecognized APFS file")
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as view:
            check(hashlib.sha256(view).hexdigest() == SHA, "pinned APFS digest")
            meta = metadata(view)
        tools = packages.unpack(Path(tmp), True)
        with inputs.opened_root(stream.fileno(), tools, meta) as (root, reader):
            tree = Tree(root)
            try:
                yield tree, dict(meta, reader=reader)
            finally:
                tree.directories.clear()
                tree.root = None
                del root
