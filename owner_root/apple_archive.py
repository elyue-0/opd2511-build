"""Read-only AppleArchive identity measurements for two exact Apple CDN members."""
import argparse
from hashlib import sha256, sha384
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zlib

from .apple_policy import ARCHIVE, URL, NoRedirect, require

# ZIP64 stored data (no local header), 26C5035r Customer #193.
# The transport hashes below were measured separately from the signed values.
INPUTS = {
    'SystemOS': (2005804121, 2483027968, 2929536646,
                 '00f80636bede8b709d0f6342ebefef3ec25ac43b3db03e544f4ccf692ada736d',
                 '3c2f23be814fcac03898b401970a02410473a5e1e16cdefe0bc99fe62a709fb04a9eeda20d2f9719d712afbea3edc2f0'),
    'OS': (4790822099, 11408506880, 1389903047,
           'b7dbb5c6c3ee18ba43fcccb2e865aee008e4388f634bcfbd611b93bf9907d434',
           '1a322f67ef7f1e0ef62a99230b9f7e8836b07962bd90bb73c4600b8e7c490569cdc09817c056249586dec151296c78ef'),
}


def receive(path, spec):
    offset, size, crc, expected, release = spec
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}))
    a, b, c = sha256(), sha384(), 0
    with path.open('xb') as out:
        for pos in range(0, size, 32 << 20):
            span = min(32 << 20, size-pos)
            first = offset+pos
            last = first+span-1
            hdr = {'Range': f'bytes={first}-{last}', 'Accept-Encoding': 'identity'}
            for attempt in range(3):
                try:
                    with opener.open(urllib.request.Request(URL, headers=hdr), timeout=100) as response:
                        require(response.geturl() == URL and response.status == 206 and
                                response.headers['Content-Range'] == f'bytes {first}-{last}/{ARCHIVE}',
                                'range identity')
                        block = response.read(span+1)
                    break
                except OSError:
                    if attempt == 2:
                        raise
                    time.sleep(2**attempt)
            require(len(block) == span and out.write(block) == span, 'member length')
            a.update(block)
            b.update(block)
            c = zlib.crc32(block, c)
        require(out.tell() == size and c == crc and a.hexdigest() == expected, 'member integrity')
    path.chmod(0o400)
    return dict(member_bytes=size, member_sha256=a.hexdigest(), zip_crc32=c,
                outer_sha384=b.hexdigest(), outer_matches_signed_dgst=b.hexdigest() == release)


def context_observation(rc, data):
    if rc:
        return {'context_exit': rc}
    if data == b'absent\n':
        return {'context_exit': 0, 'identifier_present': False}
    match = re.fullmatch(rb'identifier ([0-9]{1,12}) ([01])\n', data)
    require(match and (match[2] == b'0' or int(match[1]) == 48), 'unexpected context observation')
    return dict(context_exit=0, identifier_present=True, identifier_bytes=int(match[1]),
                identifier_matches_signed_dgst=match[2] == b'1')


def read_one(out, name, binary, support):
    meta = dict(phase='storage', clear_volume_verified=False, authorization_granted=False)
    try:
        with tempfile.TemporaryDirectory(dir=out) as directory:
            folder = Path(directory)
            spec = INPUTS[name]
            if shutil.disk_usage(folder).free < spec[1] + (2 << 30):
                meta['phase'] = 'insufficient_free_space'
                return meta
            path = folder/'window.aea'
            meta['phase'] = 'transfer'
            meta.update(receive(path, spec))
            meta['phase'] = 'identify'
            if binary:
                probe = subprocess.run([binary, path, spec[4]], stdin=subprocess.DEVNULL,
                                       capture_output=True, timeout=180)
                meta.update(context_observation(probe.returncode, probe.stdout))
            if support:
                # Only the exit code of the documented identification verb is exported.
                probe = subprocess.run(['/usr/bin/aea', 'id', '-i', path], stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180)
                meta['aea_id_exit'] = probe.returncode
            meta['phase'] = 'observed'
    except Exception as exc:
        meta['error_class'] = type(exc).__name__
    return meta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('roles', nargs='+', choices=list(INPUTS))
    args = parser.parse_args()
    require(sys.platform == 'darwin' and os.uname().machine == 'x86_64' and os.geteuid() != 0 and
            os.environ.get('GITHUB_REPOSITORY') == 'elyue-0/opd2511-build' and
            os.environ.get('GITHUB_REF') == 'refs/heads/codex/opd2511-m3-or-ci', 'Intel runner')
    os.umask(0o077)
    out = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)/'opd2511-archive-identity'
    out.mkdir(mode=0o700)
    result = dict(revision=os.environ['GITHUB_SHA'], build='26C5035r', scope='archive identification only',
                  plaintext_requested=False, boot_authorized=False, members={})
    env = {k: os.environ[k] for k in ('HOME', 'TMPDIR', 'DEVELOPER_DIR', 'PATH') if k in os.environ}
    os.environ.clear()
    os.environ.update(env, LC_ALL='C')
    binary = out/'identifier'
    compile_result = subprocess.run(['/usr/bin/xcrun', '--sdk', 'macosx', 'swiftc',
                                     Path(__file__).with_name('ArchiveID.swift'), '-o', binary],
                                    capture_output=True, timeout=180)
    result['swift_build_exit'] = compile_result.returncode
    if compile_result.returncode:
        binary = None
    cli = Path('/usr/bin/aea')
    support = False
    if cli.is_file():
        option = subprocess.run([cli, '-h'], stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        support = bool(re.search(rb'\bid\b', option.stdout+option.stderr))
    result['aea_id_available'] = support
    if binary or support:
        for role in dict.fromkeys(args.roles):
            row = result['members'][role] = read_one(out, role, binary, support)
            print('M3_OR_ARCHIVE', role, row['phase'], 'IDENTIFICATION_ONLY', flush=True)
            (out/'archive.json').write_text(json.dumps(result, sort_keys=True, indent=2)+'\n')
    else:
        (out/'archive.json').write_text(json.dumps(result, sort_keys=True, indent=2)+'\n')
    return 0 if all(result['members'].get(name, {}).get('context_exit') == 0 for name in args.roles) else 2


if __name__ == '__main__':
    sys.exit(main())
