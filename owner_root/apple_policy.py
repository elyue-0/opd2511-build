"""Prepare a private, ephemeral App policy on an Intel Mac. Never emit the key, media or policy."""
from hashlib import sha256, sha384
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import tempfile
import time
import urllib.request
import zlib

from . import embedded
from .transport.apple import public_blobs, require

BUILD = '26C5035r'
URL = ('https://updates.cdn-apple.com/2026FallSeed/53df7654-4865-4259-8dae-30177b76f104/'
       'UniversalMac_27.3_26C5035r_Restore.ipsw')
ARCHIVE = 27206093542
APP_START = 1972692465
APP_END = 2005804050
LOCAL_HEADER = '95935d3dbea2c3206d8c9765495c6088bb44089e75aa8041ffa762b7aa7d9f67'
COMPRESSED = '3475f3eec5982adb06139263b91b4536b84875d44707c5909ddae5b240e0a965'
TOOLS = ('tools/manifest.py', 'tools/verify_image.py', 'src/verified_root.c',
         'include/verified_root.h', 'tests/openssl_provider.c')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('unexpected redirect')


def measured_app(member):
    require(len(member) == APP_END-APP_START and sha256(member[:47]).hexdigest() == LOCAL_HEADER,
            'archive member header')
    packed = member[47:]
    require(sha256(packed).hexdigest() == COMPRESSED, 'compressed pin')
    decoder = zlib.decompressobj(-15)
    image = decoder.decompress(packed, embedded.APP_BYTES+1)
    require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
            and len(image) == embedded.APP_BYTES and zlib.crc32(image) == 2521687139
            and sha256(image).hexdigest() == embedded.APP_SHA256
            and sha384(image).hexdigest() == embedded.APP_SHA384, 'App release pin')
    return image


def fetch_app():
    # Fetch only the exact published ZIP member, directly from Apple with TLS verification.
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}))
    headers = {'Range': f'bytes={APP_START}-{APP_END-1}', 'Accept-Encoding': 'identity'}
    for attempt in range(3):
        try:
            with opener.open(urllib.request.Request(URL, headers=headers), timeout=90) as response:
                require(response.geturl() == URL and response.status == 206 and
                        response.headers['Content-Range'] == f'bytes {APP_START}-{APP_END-1}/{ARCHIVE}',
                        'unexpected content range')
                member = response.read(APP_END-APP_START+1)
            return measured_app(member)
        except OSError:
            if attempt == 2:
                raise
            time.sleep(2**attempt)


def invoke(args, env, *, data=None):
    proc = subprocess.run(args, env=env, input=data if data is not None else b'',
                          capture_output=True, timeout=120, check=False)
    require(proc.returncode == 0, 'command failed')
    return proc.stdout


def make(work, out, env, prefix, image, report):
    """No model/distribution signing. Only the 54,525,952 byte App window qualifies."""
    require(len(image) == embedded.APP_BYTES and sha256(image).hexdigest() == embedded.APP_SHA256
            and sha384(image).hexdigest() == embedded.APP_SHA384, 'image digest')
    target = work/'app.raw'
    target.write_bytes(image)
    target.chmod(0o400)
    report.update(image_bytes=len(image), image_sha256=embedded.APP_SHA256,
                  app_signed_digest_match=True, phase='provider')
    vr = work/'vr'
    lib = work/'verify.dylib'
    cc = ['xcrun', '--sdk', 'macosx', 'clang', '-dynamiclib'] if sys.platform == 'darwin' else ['cc', '-shared']
    invoke([*cc, '-fPIC', '-O2', '-std=c11', '-I', vr/'include', '-I', prefix/'include',
            vr/'src/verified_root.c', vr/'tests/openssl_provider.c',
            '-L', prefix/'lib', '-lcrypto', '-o', lib], env)
    openssl = prefix/'bin/openssl'
    require(invoke([openssl, 'version'], env).startswith(b'OpenSSL 3.'), 'OpenSSL 3 needed')
    report['phase'] = 'key_generation'
    public = work/'public.pem'
    policy = work/'app-policy'
    py = [sys.executable, '-I', '-B']
    # An ephemeral lab key stays in pipes and process memory only. No worktree, logs,
    # environment, CLI argument or runner file receives private key contents.
    secret = bytearray(invoke([openssl, 'genpkey', '-algorithm', 'RSA', '-pkeyopt',
                               'rsa_keygen_bits:3072'], env))
    try:
        invoke([openssl, 'pkey', '-pubout', '-out', public], env, data=secret)
        mod = invoke([openssl, 'rsa', '-pubin', '-in', public, '-modulus', '-noout'], env)
        require(re.fullmatch(rb'Modulus=[0-9A-Fa-f]{768}\s*', mod), 'public modulus')
        anchor = b'VROOTKEY'+bytes.fromhex(mod.decode().split('=', 1)[1])+b'\x01\x00\x01'
        (work/'independent.bin').write_bytes(anchor)
        report['phase'] = 'manifest'
        invoke([*py, vr/'tools/manifest.py', '--image', target, '--public-key', public,
                '--private-key', '/dev/stdin', '--volume-uuid', embedded.APP_UUID,
                '--generation', '1', '--output', policy], env, data=secret)
    finally:
        secret[:] = b'\0'*len(secret)
    report['phase'] = 'verify'
    require((policy/'trusted-key.bin').read_bytes() == anchor, 'inconsistent owner')
    result = work/'verify.json'
    invoke([*py, vr/'tools/verify_image.py', '--image', target, '--manifest', policy/'manifest.bin',
            '--volume-uuid', embedded.APP_UUID, '--minimum-generation', '1',
            '--trusted-key', work/'independent.bin', '--library', lib, '--output', result], env)
    record = json.loads(result.read_bytes())
    require(record['blocks_verified'] == 13312 and record['image_sha256'] == embedded.APP_SHA256 and
            record['image_bytes'] == embedded.APP_BYTES and record['volume_uuid'] == embedded.APP_UUID and
            record['generation'] == 1 and record['real_c_signature_and_block_verification'] is True,
            'verification result')
    envelope = (policy/'manifest.bin').read_bytes()
    text = embedded.emit_verified_app(envelope, anchor, sha256(anchor).hexdigest())
    report['phase'] = 'embedded'
    candidate = work/'verified.c'
    candidate.write_text(text, encoding='ascii')
    candidate.chmod(0o400)
    require(not os.path.lexists(out/'policy.c'), 'refuse to replace policy')
    candidate.rename(out/'policy.c')
    report.update(phase='ready', allowed_use='relocatable_App_object_only', blocks=13312,
                  ephemeral_policy_verified=True, policy_c_sha256=sha256(text.encode()).hexdigest())


def main():
    require(sys.platform == 'darwin' and os.uname().machine == 'x86_64' and os.geteuid() != 0,
            'Intel non-root Mac required')
    require(os.environ.get('GITHUB_REPOSITORY') == 'elyue-0/opd2511-build' and
            os.environ.get('GITHUB_REF') == 'refs/heads/codex/opd2511-m3-or-ci', 'CI identity')
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    temp = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    out = temp/'opd2511-owner-policy'
    out.mkdir(mode=0o700)
    report = dict(phase='prerequisites', build=BUILD, role='App', revision=os.environ['GITHUB_SHA'],
                  boot_authorized=False, executable_authorized=False, ephemeral_policy_verified=False)
    try:
        prefix = Path(subprocess.check_output(['brew', '--prefix', 'openssl@3'], text=True).strip())
        require(prefix.is_absolute() and (prefix/'bin/openssl').is_file(), 'OpenSSL')
        env = {k: os.environ[k] for k in ('HOME', 'PATH', 'TMPDIR', 'DEVELOPER_DIR') if k in os.environ}
        env.update(PATH=str(prefix/'bin')+':'+env['PATH'], LC_ALL='C', PYTHONDONTWRITEBYTECODE='1')
        os.environ.clear()
        os.environ.update(env)
        with tempfile.TemporaryDirectory(dir=out) as folder:
            work = Path(folder)
            report['phase'] = 'sources'
            for name, data in public_blobs(work, env, 'vr', TOOLS).items():
                source = work/'vr'/name
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(data)
            report['phase'] = 'archive'
            make(work, out, env, prefix, fetch_app(), report)
    except Exception as exc:
        report['error_class'] = type(exc).__name__
        report['ephemeral_policy_verified'] = False
        if (out/'policy.c').is_file():
            (out/'policy.c').unlink()
    with (out/'app.json').open('x') as output:
        json.dump(report, output, indent=2, sort_keys=True)
        output.write('\n')
    print('M3_OR_APP_POLICY', report['phase'], 'KERNEL_HOLD')
    return 0 if report['ephemeral_policy_verified'] else 2


if __name__ == '__main__':
    sys.exit(main())
