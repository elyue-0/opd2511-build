"""Read-only CMS profile check for the public M1 recipient. No payload decryption."""
from hashlib import sha256

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from pyasn1.codec.der import decoder, encoder
from pyasn1.type import univ
from pyasn1.type.base import noValue
from pyasn1_modules import rfc5652

from build_replay.catalog import ROOT, regular, require
from build_replay.enforced.receipt import CMS_HEADER

CERT = ROOT/'m1/recipient.pem'
PEM_SHA256 = '1f339e6fed49dec270f3371525a82dfc9a09b588ff07a38786293a2536915a4a'
CERT_SHA256 = 'b56987f3a5ac591e3c0264757b8b68e967872f6c9974b21eb0093eb56d448f8f'


def certificate():
    pem = regular(CERT).read_bytes()
    require(sha256(pem).hexdigest() == PEM_SHA256, 'PUBLIC_RECIPIENT_CHANGED')
    cert = x509.load_pem_x509_certificate(pem)
    require(cert.fingerprint(hashes.SHA256()).hex() == CERT_SHA256 and
            isinstance(cert.public_key(), RSAPublicKey) and cert.public_key().key_size == 3072,
            'UNEXPECTED_RECIPIENT_CERTIFICATE')
    return cert


def decode(raw, spec, check=None):
    value, tail = decoder.decode(raw, asn1Spec=spec)
    # DER re-encoding in pyasn1 0.4.8 materializes optional empty sequences.
    if check is not None:
        check(value)
    require(not tail and encoder.encode(value) == raw, 'NONCANONICAL_OR_TRAILING_DER')
    return value


def recipient(ed, cert):
    require(int(ed['version']) == 0 and
            all(ed.getComponentByName(name, instantiate=False) is noValue
                for name in ('originatorInfo', 'unprotectedAttrs')), 'UNEXPECTED_CMS_FIELDS')
    recipients = ed['recipientInfos']
    require(len(recipients) == 1 and recipients[0].getName() == 'ktri', 'EXPECTED_ONE_KEY_TRANSPORT_RECIPIENT')
    key = recipients[0]['ktri']
    require(int(key['version']) == 0 and key['rid'].getName() == 'issuerAndSerialNumber',
            'EXPECTED_ISSUER_AND_SERIAL')
    identity = key['rid']['issuerAndSerialNumber']
    require(encoder.encode(identity['issuer']) == cert.issuer.public_bytes() and
            int(identity['serialNumber']) == cert.serial_number, 'WRONG_RECIPIENT')
    algo = key['keyEncryptionAlgorithm']
    require(str(algo['algorithm']) == '1.2.840.113549.1.1.1' and bytes(algo['parameters']) == b'\x05\x00'
            and len(key['encryptedKey']) * 8 == cert.public_key().key_size, 'UNEXPECTED_KEY_TRANSPORT')


def envelope(raw, expected, plaintext, cert):
    require(sha256(raw).hexdigest() == expected and expected != plaintext['sha256'], 'CIPHERTEXT_DIGEST')
    size = plaintext['bytes']
    require(type(size) is int and size > 0, 'INVALID_PLAINTEXT_SIZE')
    padded = (size // 16 + 1) * 16
    require(len(raw) == 566 + padded, 'CIPHERTEXT_EXTENT')
    # The pinned M1 profile has a four-octet length at all five containers.
    for offset, tag in ((0, 0x30), (17, 0xa0), (23, 0x30), (512, 0x30), (560, 0x80)):
        require(raw[offset:offset+2] == bytes([tag, 0x84]) and
                int.from_bytes(raw[offset+2:offset+6], 'big') == len(raw)-offset-6, 'CMS_EXTENT')
    require(sha256(raw[6:17] + raw[29:128] + raw[518:544]).hexdigest() == CMS_HEADER, 'CMS_PROFILE')
    outer = decode(raw, rfc5652.ContentInfo())
    require(outer['contentType'] == rfc5652.id_envelopedData, 'EXPECTED_ENVELOPED_DATA')
    ed = decode(bytes(outer['content']), rfc5652.EnvelopedData(), lambda item: recipient(item, cert))
    content = ed['encryptedContentInfo']
    algo = content['contentEncryptionAlgorithm']
    require(content['contentType'] == rfc5652.id_data and
            str(algo['algorithm']) == '2.16.840.1.101.3.4.1.42' and
            len(decode(bytes(algo['parameters']), univ.OctetString())) == 16 and
            len(content['encryptedContent']) == padded, 'EXPECTED_AES256_CBC_CONTENT')
    return dict(bytes=size, sha256=plaintext['sha256'], encrypted_bytes=len(raw), encrypted_sha256=expected,
                recipients=1, certificate_sha256=CERT_SHA256)
