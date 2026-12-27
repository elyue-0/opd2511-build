"""Derive a private XNU source tree. No kernel build, patch export or in-place mode."""
from hashlib import sha1, sha256
from itertools import groupby
import json
import os
from pathlib import Path
import stat
import subprocess

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT.parent / 'm1-work'
BASE = LAB / 'check-devices/xnu'
UPSTREAM = ROOT.parent / 'b33-xnu-work/b33-49gdmrso/UniXNU'
APPLE = 'ac9718fb1af618d5ce8678d0dc6e8a58f252216f'
APPLE_TREE = 'cba06fba7c9d041633c55cfa3e3130fc367a5a1b'
FROZEN = '0edb47820a4ce547f32e4da09ef1244e91d196039da9d7abc83a3c7216abcc51'
LOCK = 'a910560709363121a5bc6eca09b3a1cc086f6d9523ba8fbb8fdd7127ec5b95e5'
M1 = 'adc4cfba30fb8868acb5404899ab8cf050a43718452247887360a91902996237'
RESTORED = 'cf8d0df349e69afe89aeda139fd9b3df5c492cd5c8a5d93cc5cb654d9b1afdac'
ORDER = (172, 167, 153, 152, 151, 136, 118, 98, 57, 53, 52, 51, 15)
RETIRED = (b'native_sandbox_grant', b'cs_text_fixup', b'cs_timebase_fixup', b'kCompatRules', b'kAmfiRules')
STOCK = ('bsd/kern/kern_priv.c', 'security/mac_base.c', 'bsd/kern/decmpfs.c')
CS = 'bsd/kern/kern_cs.c'
MASTER = 'config/MASTER'
LIMIT = 12 << 20


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def canonical(mapping):
    return digest(json.dumps(mapping, sort_keys=True, separators=(',', ':')).encode())


def checked(path, pin=None):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        props = os.fstat(f.fileno())
        need(stat.S_ISREG(props.st_mode) and props.st_size <= LIMIT, 'unbounded input ' + path.name)
        data = f.read(LIMIT + 1)
    need(len(data) == props.st_size and (not pin or digest(data) == pin), 'input drift ' + path.name)
    return data


def inventory(folder):
    def fail(exc):
        raise exc
    files = {}
    need(folder.is_dir() and not folder.is_symlink(), 'invalid source root')
    for here, dirs, names in os.walk(folder, onerror=fail):
        parent = Path(here)
        if parent == folder and '.git' in dirs:
            dirs.remove('.git')
        need(not any((parent / d).is_symlink() for d in dirs), 'redirected source folder')
        for name in names:
            path = parent / name
            files[path.relative_to(folder).as_posix()] = digest(checked(path))
    return files


def _apple(repository, *args):
    return subprocess.check_output(['/usr/bin/git', '--no-replace-objects', *args], cwd=repository,
                                   env=dict(LC_ALL='C', PATH='/usr/bin:/bin', GIT_ALLOW_PROTOCOL='',
                                            GIT_NO_LAZY_FETCH='1', GIT_CONFIG_NOSYSTEM='1',
                                            GIT_CONFIG_GLOBAL=os.devnull, GIT_OPTIONAL_LOCKS='0',
                                            GIT_TERMINAL_PROMPT='0'), timeout=10)


def _rows(repository, uni):
    locks = json.loads(checked(ROOT / 'b35/locks.json', LOCK))
    checked(ROOT / 'm1/derived.json', M1)
    need(locks['pins']['xnu'] == dict(repo='apple-oss-distributions/xnu', commit=APPLE, tree=APPLE_TREE)
         and _apple(repository, 'rev-parse', 'HEAD', 'HEAD^{tree}').decode().splitlines() == [APPLE, APPLE_TREE],
         'Apple revision drift')
    for index in ORDER:
        row = locks['patches'][index - 1]
        need(row['index'] == index and row['role'] == 'unixnu', 'reviewed patch identity')
        data = checked(uni / row['path'])
        need(len(data) == row['size'] and
             sha1(b'blob %d\0' % len(data) + data).hexdigest() == row['sha'], 'patch drift')
        yield index, data


def _hunks(data):
    path = None
    lines = None
    for row in data.splitlines(keepends=True):
        if row.startswith(b'+++ b/'):
            path, number = row[6:].decode().rstrip('\n'), 0
        elif row.startswith(b'@@ '):
            if lines is not None:
                yield path, number, lines
                number += 1
            need(path and row.count(b'@@') >= 2, 'bad reviewed hunk')
            lines = []
        elif row.startswith((b'--- ', b'diff --git ', b'index ')):
            if lines is not None:
                yield path, number, lines
                lines = None
        elif lines is not None:
            need(row[:1] in (b' ', b'+', b'-'), 'bad reviewed hunk line')
            lines.append(row)
    if lines is not None:
        yield path, number, lines


def _restore(data, lines):
    """Exact postimage only. Later context edits are accepted only with unique spans."""
    current = b''.join(s[1:] for s in lines if not s.startswith(b'-'))
    original = b''.join(s[1:] for s in lines if not s.startswith(b'+'))
    if current and data.count(current) == 1:
        return data.replace(current, original)
    for changed, span in groupby(lines, lambda s: s[:1] != b' '):
        if changed:
            rows = list(span)
            before = b''.join(s[1:] for s in rows if s[:1] == b'+')
            after = b''.join(s[1:] for s in rows if s[:1] == b'-')
            need(before and data.count(before) == 1, 'missing or ambiguous reviewed span')
            data = data.replace(before, after)
    return data


def _strict_cs(source):
    """Keep diagnostic controls. Never allow a startup setting to lower enforcement."""
    begin = b'__startup_func\nstatic void\ncs_init(void)\n{\n'
    end = b'STARTUP(CODESIGNING, STARTUP_RANK_FIRST, cs_init);'
    need(source.count(begin) == source.count(end) == 1, 'startup shape')
    prefix, rest = source.split(begin)
    body, suffix = rest.split(end)
    # Only the native panic-on-error and debug-logging controls are retained.
    panic = body[body.index(b'\t\tint panic = 0;'):body.index(b'\n\t}\n\n')]
    debug, = [line for line in body.splitlines() if b'&cs_debug,' in line]
    guard = b'''#if CONFIG_ENFORCE_SIGNED_CODE != 1 || CONFIG_ENFORCE_LIBRARY_VALIDATION != 1 || CONFIG_MACF != 1
#error "This user-space profile requires process signing, library validation and MACF"
#endif
#if DEBUG
#error "Use the reviewed non-DEBUG configuration for this profile"
#endif

'''
    check = b'''\tif (cs_system_enforcement_enable != 1 || cs_process_enforcement_enable != 1 ||
\t    cs_library_val_enable != 1) {
\t\tpanic("Mandatory code policy unavailable");
\t}
'''
    return (prefix + guard + begin + check + b'#if !SECURE_KERNEL\n\t{\n' + panic +
            b'\n\t}\n' + debug + b'\n#endif\n}\n' + end + suffix)


def _profile(base, source, uni, repository):
    overlay = {}
    for index, raw in _rows(repository, uni):
        for path, n, rows in _hunks(raw):
            # Restore exec selection and page authentication, retain additional
            # deny-only policy and respect the original M1 exit-source decision.
            if index == 118 and not (path == 'bsd/kern/kern_exec.c' and n < 4 or
                                     path == 'bsd/kern/ubc_subr.c' and n == 0):
                continue
            if path not in overlay:
                overlay[path] = checked(source / path, base[path])
            overlay[path] = _restore(overlay[path], rows)
    mapping = b'options\t\tCONFIG_ENFORCE_SIGNED_CODE  # <config_enforce_signed_code>\n'
    mark = b'options\t\tCONFIG_ENFORCE_LIBRARY_VALIDATION'
    master = checked(source / MASTER, base[MASTER])
    need(master.count(mark) == 1 and mapping not in master, 'signing map drift')
    overlay[MASTER] = master.replace(mark, mapping + mark)
    overlay[CS] = _strict_cs(checked(source / CS, base[CS]))
    for name in STOCK:
        need(overlay[name] == _apple(repository, 'cat-file', 'blob', APPLE + ':' + name), 'Apple stock drift ' + name)
    return overlay


def validate(base, overlay, pins):
    need(len(base) == 6124 and canonical(base) == FROZEN, 'M1 source inventory drift')
    changes = {path: digest(data) for path, data in overlay.items()}
    need(len(changes) == 14 and changes == pins['files'] and
         all(path in base and base[path] != pin for path, pin in changes.items()), 'overlay drift')
    full = {**base, **changes}
    need(canonical(full) == pins['tree'], 'profile inventory drift')
    return full


def derive(destination):
    """A fresh private source tree only. No unreviewed intermediate file is emitted."""
    pins = json.loads(checked(Path(__file__).with_name('restored.json'), RESTORED))
    base = inventory(BASE)
    need(canonical(base) == FROZEN, 'M1 source inventory drift')
    checked(LAB / 'check-devices/derived.json', M1)
    overlay = _profile(base, BASE, UPSTREAM, BASE)
    full = validate(base, overlay, pins)
    destination.mkdir(mode=0o700)
    for name, pin in full.items():
        out = destination / name
        src = BASE / name
        data = overlay[name] if name in overlay else checked(src, pin)
        need(not any(marker in data for marker in RETIRED), 'unexpected dependency on retired policy ' + name)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open('xb') as f:
            f.write(data)
        out.chmod(0o755 if src.stat().st_mode & 0o111 else 0o644)
    need(inventory(destination) == full, 'staged inventory drift')
    return pins
