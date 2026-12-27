"""Cold-build callbacks for a disposable Apple checkout. No host selection or launch."""
from hashlib import file_digest
import json
import os
from pathlib import Path
import stat
import struct
import tempfile

from . import configure as cfg
from . import derive as d
from .derive import canonical, checked, digest, need

BEFORE = 'cc3eb492499e411b2e68e09598c315aa4e771ea1570cee19e21a2d67a1eab6eb'
AFTER = 'fe0cdfa03a30830a33c18b3b25f8201c5e4827914cef453721de35228387158e'
HEADERS = '81a319c9f9509a743b35ffedfc9f7f6a8835674dbbdbc5f3b7c780566554d0cb'
GROUPS = 'b1259cf8aa8c80f57508a9ca69026566a5e46eeb0af8fd015d04aff38099becb'
OBJECTS = '73a8ad9338c296db8ad6269066f643cad69c757944b8fac28258706d82620bdc'
PUBLIC = '934af647cd26ceeb33873d27db16a8a12f9f73da54c30c227a6b63c0fccc367b'
OBJECT_ROOT = 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
FLAGS = ('_cs_system_enforcement_enable', '_cs_process_enforcement_enable', '_cs_library_val_enable')
DISPATCH = {
    'kern_priv.o': {'_priv_check_cred', '_mac_priv_check', '_mac_priv_grant'},
    'IOUserClient.cpo': {'_mac_iokit_check_open_service', '_mac_iokit_check_open'},
    'mac_process.o': {'_mac_proc_check_launch_constraints'},
    'ubc_subr.o': {'_mac_vnode_check_signature', '_cs_native4k_hash_cache_version'},
    'kern_cs.o': set(FLAGS),
}


def _layout(source, objroot):
    source, objroot = Path(source).absolute(), Path(objroot).absolute()
    uni = source.parent.parent
    rd = uni.parent
    need(source == rd / 'unixnu/.cache/xnu-work' and objroot == uni / OBJECT_ROOT,
         'wrong cold-build layout')
    need(source.resolve(strict=True) == source and objroot.resolve() == objroot and
         not any(rd.is_relative_to(p.resolve()) for p in (d.LAB, d.ROOT, d.UPSTREAM)),
         'redirected or non-disposable source')
    checked(uni / 'scripts/build-xnu-4k-baseline.sh', cfg.SCRIPT)
    checked(uni / 'scripts/prepare-xnu-source.py', PUBLIC)
    return source, uni, objroot, rd / 'policy-restore-v1.json'


def _manifest(source, expected):
    tree = d.inventory(source)
    headers = {key: val for key, val in tree.items() if key.startswith('EXTERNAL_HEADERS/TrustCache/')}
    need(len(headers) == 5 and canonical(headers) == HEADERS, 'Apple TrustCache header inventory')
    need(len(tree) == 6129 and canonical(tree) == expected, 'native source inventory')
    return {key: val for key, val in tree.items() if key not in headers}, headers


def _receipt(source):
    info = source.stat()
    return dict(status='HOLD', stage='SOURCE_PREPARED', source_sha256=AFTER, base_sha256=BEFORE,
                headers_sha256=HEADERS, apple=d.APPLE, invalidated=1086,
                workspace=canonical([str(source), info.st_dev, info.st_ino]),
                user_space_authorized=False, physical_handoff='HOLD')


def _write(path, data):
    mode = stat.S_IMODE(path.stat().st_mode)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        output.write(data)
    os.chmod(output.name, mode)
    os.replace(output.name, path)


def prepare(source, upstream, objroot, *, report):
    """Apply only the signed-policy restoration to an existing private cold copy."""
    need('policy_restore' not in report, 'duplicate preparation')
    report['policy_restore'] = dict(stage='HOLD', status='HOLD')
    source, uni, objroot, marker = _layout(source, objroot)
    upstream = Path(upstream).absolute()
    need(upstream == uni.parent / 'xnu' and upstream.resolve(strict=True) == upstream,
         'expected the pinned Apple checkout')
    need(not os.path.lexists(marker) and not os.path.lexists(objroot) and
         (not objroot.parent.exists() or not any(objroot.parent.iterdir())), 'cold object root required')
    base, headers = _manifest(source, BEFORE)
    pins = json.loads(checked(Path(__file__).with_name('restored.json'), d.RESTORED))
    overlay = d._profile(base, source, uni, upstream)
    outputs = d.validate(base, overlay, pins)
    need(canonical({**outputs, **headers}) == AFTER, 'native postimage identity')
    for path in overlay:
        need((source / path).lstat().st_nlink == 1, 'shared source file')
        checked(source / path, base[path])
    # Reserve the workspace before any write. Never roll back a partial stage
    # to the previous policy. A failed preparation must be discarded.
    with marker.open('xb') as handle:
        for path, data in overlay.items():
            _write(source / path, data)
        _manifest(source, AFTER)
        result = _receipt(source)
        handle.write(json.dumps(result, sort_keys=True).encode())
    report['policy_restore'] = result
    return result


def generated(objroot):
    paths, groups = set(), {}
    for group in cfg.PARTS:
        folder = objroot / group / 'DEVELOPMENT'
        need(folder.resolve(strict=True) == folder, 'redirected configuration')
        for name in ('Makefile', 'meta_features.h', cfg.PROFILE, 'ioconf.c'):
            checked(folder / name)
        if group in ('bsd', 'security'):
            checked(folder / 'config_macf.h')
        names, groups[group] = cfg.generated(folder, group)
        paths.update(f'{group}/DEVELOPMENT/{file}' for file in names)
    need(canonical(groups) == GROUPS, 'generated policy configuration drift')
    need(len(paths) == 1086 and canonical(sorted(paths)) == OBJECTS, 'object group or path drift')
    return paths


def link_inputs(objroot, expected):
    items = checked(objroot / 'link.filelist').decode().splitlines()
    need(len(items) == 1086 and all(s.strip() for s in items), 'cold link count')
    names = set()
    for item in items:
        path = objroot / item.strip()
        need(path.is_relative_to(objroot) and '..' not in path.parts, 'foreign object')
        names.add(path.relative_to(objroot).as_posix())
    need(names == expected, 'cold link set mismatch')
    return sorted(names)


def _symbols(data):
    """Read nlist_64 records from a real little-endian arm64e MH_OBJECT."""
    magic, cpu, subtype, kind, count, size = struct.unpack_from('<6I', data)
    need((magic, cpu, subtype & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, 1) and
         0 < count <= size // 8 and 32 + size <= len(data), 'expected arm64e object')
    cursor, sections, table = 32, [None], None
    for _ in range(count):
        cmd, n = struct.unpack_from('<2I', data, cursor)
        need(n >= 8 and n % 8 == 0 and cursor + n <= 32 + size, 'object command')
        if cmd == 0x19:
            nsects, = struct.unpack_from('<I', data, cursor + 64)
            need(72 + nsects * 80 == n, 'object sections')
            for i in range(nsects):
                pos = cursor + 72 + 80 * i
                sections.append(struct.unpack_from('<16s16sQQI12xI', data, pos))
        elif cmd == 2:
            need(n == 24 and table is None, 'object symbol table')
            table = struct.unpack_from('<4I', data, cursor + 8)
        cursor += n
    need(cursor == 32 + size and table is not None, 'missing object table')
    offset, count, strings, length = table
    need(32 + size <= offset <= offset + 16 * count <= strings <= strings + length <= len(data),
         'object string boundaries')
    names, values = set(), {}
    for i in range(count):
        key, kind, sect, _, value = struct.unpack_from('<IBBHQ', data, offset + i * 16)
        if kind & 0xe0:
            continue
        need(key < length, 'object symbol offset')
        end = data.index(b'\0', strings + key, strings + length)
        name = data[strings + key:end].decode()
        names.add(name)
        if name in FLAGS and (kind & 0x0e) == 0x0e:
            need(name not in values and 0 < sect < len(sections), 'ambiguous enforcement flag')
            _, seg, start, extent, pos, bits = sections[sect]
            need(seg.startswith(b'__DATA') and bits & 0xff == 0 and
                 start <= value <= start + extent - 4 and 32 + size <= pos <= pos + extent <= offset,
                 'invalid initialized policy section')
            values[name], = struct.unpack_from('<I', data, pos + value - start)
    return names, values


def _inspect(path, data):
    need(not any(marker in data for marker in d.RETIRED), 'retired policy reference ' + path.name)
    symbols, values = _symbols(data)
    need(DISPATCH[path.name] <= symbols, 'mandatory policy interface ' + path.name)
    if path.name == 'kern_cs.o':
        need(values == dict.fromkeys(FLAGS, 1), 'global enforcement defaults')
        return [values[key] for key in FLAGS]


def _objects(objroot, paths, barrier):
    entries, initial = {}, None
    for rel in paths:
        file = objroot / rel
        st = file.lstat()
        need(file.resolve(strict=True) == file and stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
             st.st_size >= 32 and st.st_mtime_ns >= barrier, 'unclean object ' + rel)
        with file.open('rb') as handle:
            magic, cpu, _, kind, count, size = struct.unpack('<6I', handle.read(24))
            need((magic, cpu, kind) == (0xfeedfacf, 0x100000c, 1) and
                 0 < count <= size // 8 and 32 + size < st.st_size, 'invalid object ' + rel)
            handle.seek(0)
            if file.name in DISPATCH:
                need(st.st_size <= 128 << 20, 'oversized policy object')
                data = handle.read()
                values = _inspect(file, data)
                if values is not None:
                    initial = values
                entries[rel] = digest(data)
            else:
                entries[rel] = file_digest(handle, 'sha256').hexdigest()
    need(initial == [1, 1, 1], 'missing enforcement evidence')
    return dict(groups=8, objects=len(entries), initial_values=initial,
                object_manifest_sha256=canonical(entries),
                policy_objects={p: sha for p, sha in entries.items() if Path(p).name in DISPATCH})


def verify(source, objroot, *, report):
    """Verify provenance and resulting objects. The runner owns native tool and link checks."""
    saved = report.get('policy_restore')
    report['policy_restore'] = dict(stage='HOLD', status='HOLD')
    source, _, objroot, marker = _layout(source, objroot)
    need(saved == _receipt(source) == json.loads(checked(marker)), 'missing cold preparation')
    _manifest(source, AFTER)
    paths = link_inputs(objroot, generated(objroot))
    detail = _objects(objroot, paths, marker.stat().st_mtime_ns)
    result = dict(saved, **detail, stage='OBJECTS_VERIFIED')
    report['policy_restore'] = result
    return result
