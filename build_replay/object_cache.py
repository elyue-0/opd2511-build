"""Private, Linux-only object reuse for peripheral_contracts' pinned B31 recipe.

Run Clang's preprocessor every time. Its decision on transitive includes,
forced headers, VFS redirects and system headers is part of the key. Reuse
does not skip the caller's object, dependency or negative control checks.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import tempfile


FORMAT = "opd2511-b31-object-v1"
LIMIT = 32 << 20


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':')).encode()


def private(directory):
    directory = Path(directory).absolute()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = directory.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077,
         'expected private cache directory')
    return directory.resolve()


@contextmanager
def locked(path):
    # Each key has a stable lock inode. Never lock the file replaced at publish.
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid()
             and not st.st_mode & 0o077, 'unsafe cache lock')
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def dependencies(stage, data, target):
    # -MT below supplies this exact target. Only one make rule is expected.
    text = data.decode().replace('\\\n', ' ')
    head, sep, tail = text.partition(':')
    need(head == target and sep and '\n' not in tail.strip(), 'unexpected dependency rule')
    names = shlex.split(tail.replace('$$', '$'))
    need(names and len(names) == len(set(names)), 'ambiguous dependency list')
    return {name: file_digest(stage / name) for name in names}


def relative(stage, arg):
    value = str(arg)
    for prefix in ('-I', ''):
        if value.startswith(prefix + str(stage) + '/'):
            return prefix + str(Path(value[len(prefix):]).relative_to(stage))
    return value


def recipe(stage, flags, src, env, compiler_sha, depfile):
    compiler, *args = [relative(stage, arg) for arg in flags]
    # Reject ambient variables and keep the observed HOME/TMPDIR relationship
    # explicit. All other tool and include paths remain part of the identity.
    need(set(env) == {'PATH', 'LC_ALL', 'TMPDIR', 'HOME'} and
         env['TMPDIR'] == env['HOME'] == str(stage), 'unexpected compiler environment')
    target = str(depfile.with_suffix('.o').relative_to(stage))
    command = [compiler, *args, '-Werror=date-time', '-MD', '-MT', target,
               '-MF', relative(stage, depfile)]
    source = str(src.relative_to(stage))
    pre = subprocess.run([*command, '-E', source], cwd=stage, env=env, capture_output=True)
    if pre.returncode:
        depfile.with_suffix('.log').write_bytes(pre.stderr)
        raise ValueError('preprocessor failed: ' + str(depfile.with_suffix('.log')))
    # Includes in inactive branches and header search shadowing are accounted
    # for by re-evaluating the real preprocessor. Hash every selected file too,
    # even if an edit changed only a comment and left tokens unchanged.
    deps = dependencies(stage, depfile.read_bytes(), target)
    need(source in deps, 'source absent from dependencies')
    if '-ivfsoverlay' in args:
        need(args.count('-ivfsoverlay') == 1, 'unexpected overlay set')
        overlay = args[args.index('-ivfsoverlay') + 1]
        deps[overlay] = file_digest(stage / overlay)
    inputs = dict(format=FORMAT, compiler_sha256=compiler_sha,
                  command=[*command, '-c', source], source=source,
                  env=dict(env, HOME='<stage>', TMPDIR='<stage>'), dependencies=deps,
                  preprocessed_sha256=digest(pre.stdout), stderr_sha256=digest(pre.stderr))
    return digest(canonical(inputs)), inputs


def pack(key, inputs, obj, log):
    manifest = canonical(dict(key=key, inputs=inputs, size=len(obj),
                              object_sha256=digest(obj), log_sha256=digest(log)))
    data = manifest + b'\n' + obj + log
    need(len(data) <= LIMIT, 'oversized cache entry')
    return data


def read(path, key, inputs):
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid()
         and not st.st_mode & 0o077 and 0 < st.st_size <= LIMIT, 'unsafe cache entry')
    data = path.read_bytes()
    header, sep, body = data.partition(b'\n')
    need(sep and len(header) < 2 << 20, 'invalid cache header')
    size = json.loads(header)['size']
    need(type(size) is int and 0 < size <= len(body), 'invalid object length')
    obj, log = body[:size], body[size:]
    need(pack(key, inputs, obj, log) == data, 'cache identity or content drift')
    return obj, log


def publish(path, data):
    # A killed compiler never leaves a hit. The lock serializes two processes
    # that would otherwise race to compile an identical translation unit.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def identity(path):
    st = os.stat(path)
    return st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns, st.st_mtime_ns


class ObjectCache:
    def __init__(self, directory, stage, env, compilers, expected_sha, validate):
        self.root = private(directory)
        self.stage = stage
        self.env = dict(env)
        self.identity = {str(p): identity(p) for p in compilers}
        self.compilers = {p: file_digest(Path(p)) for p in self.identity}
        need(set(self.compilers.values()) == {expected_sha}, 'compiler mismatch')
        self.validate = validate
        self.results = {}

    def build(self, flags, src, obj):
        stage, env = self.stage, self.env
        name = str(obj.relative_to(stage))
        dep = obj.with_suffix('.d')
        log_path = obj.with_suffix('.log')
        compiler = str(flags[0])
        need(identity(compiler) == self.identity[compiler], 'compiler changed')
        sha = self.compilers[compiler]
        key, inputs = recipe(stage, flags, src, env, sha, dep)
        path = self.root / (key + '.cache')
        with locked(self.root / (key + '.lock')):
            state = 'compiled'
            if path.is_symlink():
                raise ValueError('redirected cache entry')
            if path.exists():
                try:
                    data, log = read(path, key, inputs)
                    self.validate(data)
                    state = 'hit'
                except (ValueError, TypeError, KeyError):
                    # Corrupt regular files are replaceable in our private cache.
                    # Never follow or replace a link or an unexpected file type.
                    st = path.lstat()
                    need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid()
                         and not st.st_mode & 0o077, 'unsafe cache entry')
                    state = 'repaired'
            if state != 'hit':
                initial = dep.read_bytes()
                proc = subprocess.run([*inputs['command'], '-o', name], cwd=stage, env=env,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                log = proc.stdout
                log_path.write_bytes(log)
                need(proc.returncode == 0, 'compile failed: ' + str(log_path))
                need(initial == dep.read_bytes() and
                     all(file_digest(stage / p) == h for p, h in inputs['dependencies'].items()),
                     'input changed while compiling')
                data = obj.read_bytes()
                self.validate(data)
                need(identity(compiler) == self.identity[compiler], 'compiler changed')
                publish(path, pack(key, inputs, data, log))
            else:
                obj.write_bytes(data)
                log_path.write_bytes(log)
        need(identity(compiler) == self.identity[compiler], 'compiler changed')
        self.results[name] = dict(state=state, key=key, inputs=len(inputs['dependencies']),
                                  object_sha256=digest(data))
        return log.count(b'warning:')
