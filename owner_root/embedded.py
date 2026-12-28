"""Generate only the lab App constants for an ephemeral relocatable object."""
from hashlib import sha256
from uuid import UUID

APP_BYTES = 54525952
APP_UUID = 'F2AEA010-C8EB-4AF8-92A9-4B90781CD668'
APP_SHA256 = '797bb1e07e354e80e75d3be2658d8f586b343dbdc05cb93cb880e772ab0d23d1'
APP_SHA384 = ('2d165ef8f6180c18318833b8a12d104ab177fd75ff4dadf96a5032a59dc834e3'
              '0a214eb225e75355c45a7640bc9fb91e')
MANIFEST_BYTES = 544 + APP_BYTES//4096 * 32


def c_bytes(data):
    return '{\n' + ''.join('  '+','.join(f'0x{x:02x}' for x in data[i:i+24])+',\n'
                            for i in range(0, len(data), 24)) + '}'


def emit_verified_app(envelope, independent_anchor, expected_anchor_sha256):
    """Serialize after real verification. Never use an envelope as the source of authority."""
    if (len(envelope) != MANIFEST_BYTES or len(independent_anchor) != 395 or
            sha256(independent_anchor).hexdigest() != expected_anchor_sha256):
        raise ValueError('App policy bounds or independent key changed')
    fields = [str(APP_BYTES)+'ULL', '1ULL', c_bytes(UUID(APP_UUID).bytes), c_bytes(bytes.fromhex(APP_SHA256)),
              c_bytes(bytes.fromhex(expected_anchor_sha256))]
    return ('#include "binding.h"\n'
            'const struct opd_rule opd_root_rule = {\n' + ',\n'.join(fields) + '\n};\n'
            'const uint8_t verified_root_key[VR_KEY_BYTES] = ' + c_bytes(independent_anchor) + ';\n'
            'const uint8_t verified_root_manifest[] = ' + c_bytes(envelope) + ';\n'
            'const uint64_t verified_root_manifest_bytes = sizeof(verified_root_manifest);\n')
