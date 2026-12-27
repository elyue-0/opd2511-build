"""Bounded public diagnostics. Never include compiler text or arbitrary exception strings."""
from collections import Counter
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import sys
from traceback import walk_tb

from build_replay.catalog import ROOT, digest
from . import HOOKS, providers

MARKER = re.compile(r'\b(?:fatal )?error:|^ld: |^Undefined symbols for architecture|^make(?:\[\d+\])?: \*\*\*', re.I)
COORD = re.compile(r'([^:\s]+):([1-9][0-9]{0,6})(?::([1-9][0-9]{0,5}))?: (?:fatal )?error:')
MISSING = re.compile(r'^\s*"([^"]+)", referenced from:')
CATEGORIES = (
    ('file not found', 'HEADER_MISSING'), ('no such file or directory', 'INPUT_MISSING'),
    ('undeclared identifier', 'UNDECLARED'), ('static assertion', 'STATIC_ASSERT'),
    ('unknown type name', 'TYPE_MISSING'), ('incompatible', 'ABI_OR_TYPE'),
    ('__ptrauth', 'PTRAUTH'), ('too many arguments', 'ARITY'),
    ('implicit declaration', 'DECLARATION'), ('duplicate symbol', 'DUPLICATE_SYMBOL'),
    ('undefined symbols', 'UNRESOLVED'), ('symbol(s) not found', 'UNRESOLVED'),
    ('linker command failed', 'LINK'), ('-werror', 'WARNING_FATAL'),
    ('no space left', 'DISK_FULL'), ('***', 'MAKE'))
REASONS = {
    'unexpected bootstrap result': 'BOOTSTRAP_LINK_SET',
    'cold compile action drift': 'KERNEL_ACTIONS',
    'incomplete policy verification': 'POLICY_OBJECTS',
    'missing policy receipt': 'POLICY_RECEIPT',
    'linked policy initializers': 'POLICY_GLOBALS',
    'retired policy reference': 'RETIRED_POLICY',
    'CMS profile drift': 'ENVELOPE_FORMAT',
    'Apple PAC probe failed': 'PAC_PROBE',
    'unsupported Xcode, SDK or Apple Clang for this replay': 'TOOLCHAIN_VERSION',
    'aggregate link audit failed': 'LINK_RECEIPTS',
    'policy or binary audit modules changed': 'POLICY_MODULES',
    'diskless configuration drift': 'CONFIG_PROFILE',
    'patch replay risk': 'PATCH_LIST',
}
KNOWN_SYMBOLS = HOOKS | providers.WFI | set.union(*providers.PROVIDES.values())


@contextmanager
def private_output(path):
    """Capture native children as well as Python. Nothing goes to Actions command processing."""
    with path.open('xb') as output:
        saved = [os.dup(fd) for fd in (1, 2)]
        try:
            sys.stdout.flush()
            sys.stderr.flush()
            for fd in (1, 2):
                os.dup2(output.fileno(), fd)
            yield
        finally:
            sys.stdout.flush()
            sys.stderr.flush()
            for fd, original in enumerate(saved, 1):
                os.dup2(original, fd)
                os.close(original)


def location(uni, line):
    match = COORD.search(line)
    if not match:
        return
    # Only known source roots and real files. Absolute host paths and
    # anything outside this job's tracked public source trees are discarded.
    raw, number, column = match.groups()
    for folder in ('.cache/xnu-work', 'drivers/ArmCpu', 'drivers/ArmDTPlatform',
                   'refer/corecrypto-2023', 'refer/libpthread', '.cache/libpthread-work'):
        root = uni / folder
        rel = raw.split('/'+folder+'/')[-1]
        while rel.startswith(('../', './')):
            rel = rel.split('/', 1)[1]
        if not re.fullmatch(r'[a-zA-Z0-9_+./-]{1,200}\.(?:cpp|c|h|hpp|S|s|inc|defs)', rel):
            continue
        path = root/rel
        if not path.is_absolute() or rel.startswith('/') or '..' in Path(rel).parts:
            continue
        if path.resolve() == path and path.is_file():
            return dict(file=folder+'/'+rel, line=int(number), column=int(column or '0'))


def scan(path, uni):
    categories = Counter()
    positions = []
    symbols = set()
    errors = 0
    with path.open('r', errors='replace') as f:
        for line in f:
            symbol = MISSING.match(line)
            if symbol:
                symbols.add(symbol[1])
            if not MARKER.search(line):
                continue
            errors += int('error:' in line.lower())
            reason = next((tag for word, tag in CATEGORIES if word in line.lower()), 'OTHER')
            categories[reason] += 1
            if len(positions) < 16 and (where := location(uni, line)):
                positions.append(dict(where, category=reason))
    return dict(error_count=errors, classes=dict(categories), coordinates=positions,
                unresolved_count=len(symbols), known_unresolved=sorted(symbols & KNOWN_SYMBOLS),
                log_sha256=digest(path))


def failure(work, phase, exc):
    item = dict(kind='CHECK_FAILED', reason=REASONS.get(str(exc), 'SEE_CHECK_LOCATION'))
    for cls in (FileNotFoundError, ModuleNotFoundError, subprocess.CalledProcessError, OSError,
                ValueError, RuntimeError, KeyError, TypeError, SystemExit):
        if isinstance(exc, cls):
            item['kind'] = cls.__name__
            break
    if isinstance(exc, subprocess.CalledProcessError):
        item['returncode'] = exc.returncode
    for frame, lineno in walk_tb(exc.__traceback__):
        file = Path(frame.f_code.co_filename)
        if file.is_relative_to(ROOT) and frame.f_code.co_name not in ('need', 'require'):
            rel = file.relative_to(ROOT).as_posix()
            if re.fullmatch(r'(?:build_replay|m1|b35|policy_restore|offline)/[\w/-]+\.py', rel):
                item['check'] = dict(file=rel, line=lineno)
    path = work / 'orchestration.log'
    if phase == 'cold bootstrap':
        path = work / 'build/bootstrap.log'
    elif phase in ('collection', 'standalone'):
        path = work / 'm1-evidence' / (phase + '.log')
    elif phase.startswith('provider ') and phase[9:] in providers.ARCHIVES:
        path = work / 'build/provider-logs' / (phase[9:] + '.log')
    if not path.is_file():
        path = work / 'orchestration.log'
    if path.is_file() and path.resolve() == path:
        item.update(scan(path, work / 'build/unixnu'))
    return item
