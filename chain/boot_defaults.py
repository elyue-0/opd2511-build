"""Read the three signing-policy initializers from a paused, owned ArmVirt test.

The two stops precede final startup policy configuration. Neither a working trust
cache nor an exec decision can be inferred from the three initial integers.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
import struct

from policy_restore import final_image as fi
from policy_restore.native import FLAGS

STAGES = ('arm_init_target', 'arm_vm_init')
WORD = struct.pack('<I', 1)
PREFIX = 'enforcement-'


def need(ok, what):
    if not ok:
        raise ValueError(what)


@dataclass(frozen=True)
class Word:
    name: str
    virtual: int
    physical: int
    file_offset: int


def review(kernel, expected):
    """Reject old kernels before launching even the DTB generation subprocess."""
    audit = fi.audit(kernel, expected_sha256=expected, mode='standalone')
    need(audit['static_match'] and audit['initial_values'] == [1, 1, 1],
         'standalone fails the enforced static checks')


def inputs(data, expected, base, pa, payload):
    need(sha256(data).hexdigest() == expected, 'kernel changed after audit')
    image = fi.Mach(data, 0, 2)
    _, sections, *_ = fi.parse(data)
    symbols, *_ = fi._symbols(image, sections)
    start, end = sections[fi.CONST]
    file_start, length = image.sections[fi.CONST]
    words = []
    for name in FLAGS:
        key, va = symbols[name]
        offset = file_start + va - start
        rel = va - base
        need(key == fi.CONST and start <= va <= end-4 and not va % 4
             and offset + 4 <= file_start + length and 0 <= rel <= len(payload)-4,
             'enforcement word outside __const or payload')
        need(data[offset:offset+4] == payload[rel:rel+4] == WORD,
             'policy initializer differs from loaded bytes')
        words.append(Word(name, va, pa + rel, offset))
    return tuple(words)


def filename(stage, index, transport):
    return f'{PREFIX}{stage}-{index}-{transport}.bin'


def targets(words):
    need(tuple(w.name for w in words) == tuple(FLAGS) and
         all(len({getattr(w, attr) for w in words}) == 3
             for attr in ('virtual', 'physical', 'file_offset')), 'invalid enforcement locations')
    return words


def capture(out, stage, words, g, q):
    """Do not resume the VM or write guest memory. Save exactly 24 B per stop."""
    need(stage in STAGES and q.call('query-status')['running'] is False, 'expected stopped VM')
    for i, w in enumerate(targets(words)):
        v = out / filename(stage, i, 'virtual')
        p = out / filename(stage, i, 'physical')
        need(not (v.exists() or p.exists() or v.is_symlink() or p.is_symlink()), 'stale enforcement evidence')
        with v.open('xb') as stream:
            stream.write(g.memory(w.virtual, 4))
        q.call('pmemsave', val=w.physical, size=4, filename=str(p))
        need(p.read_bytes() == v.read_bytes() == WORD, 'enforcement observation differs from initializer')
    need(q.call('query-status')['running'] is False, 'unexpected resume')


def observation(out, words):
    files = {filename(s, i, t) for s in STAGES for i in range(3) for t in ('virtual', 'physical')}
    need({p.name for p in out.iterdir() if p.name.startswith(PREFIX)} == files, 'incomplete enforcement evidence')
    for n in files:
        p = out/n
        need(not p.is_symlink() and p.is_file() and p.stat().st_size == 4 and
             p.read_bytes() == WORD, 'enforcement evidence drift')
    return dict(stops=list(STAGES), words=[
        dict(name=w.name, file_offset=w.file_offset, physical=hex(w.physical),
             virtual=hex(w.virtual), value=1) for w in targets(words)],
        reads=len(files), bytes=4*len(files), checks=['Mach-O', 'payload', 'RSP', 'QMP'],
        scope='early standalone initializers only', runtime_trust='UNVERIFIED',
        effective_policy_observed=False, pid1='HOLD', physical_handoff='HOLD')


def verify(out, report, kernel, expected, base, pa, payload, *, required=False):
    declared = 'early_enforcement' in report
    need(declared or not required, 'missing required early enforcement observation')
    if not declared:
        need(not any(p.name.startswith(PREFIX) for p in out.iterdir()), 'unreported enforcement evidence')
        return
    need(report['fileset'] is False and report['adt_supplied'] is True and
         report['synthetic_fixture'] is False and 'advance' not in report and
         report['status'] == 'QEMU_EBS_XNU_ARM_VM_INIT_ENTRY' and
         report['c_stages'][-1] == '_arm_vm_init', 'unexpected enforcement profile')
    review(kernel, expected)
    current = observation(out, inputs(fi._read(kernel), expected, base, pa, payload))
    need(json.dumps(current, sort_keys=True) == json.dumps(report['early_enforcement'], sort_keys=True),
         'enforcement summary changed')
