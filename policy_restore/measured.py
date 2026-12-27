"""Bind the two measured layouts to their respective strict intakes. No guest or device access.

Only the exact five-root output of each profile is eligible in ArmVirt. A match is
an inventory assertion. It conveys no signing, trust or hardware approval.
"""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import stat

from . import measure_pair as m
from .derive import canonical, need

APFS = '413d4610e93230d8d84853f4080f8498171bc68b013d1796f60d8adad45217af'
PAIR = '2f28925eb377af34ed1d100b537dfba3510d75a49addab127f54bb7e45b54840'
MAP = '12398f31376190b761dff55af50ea7d4f89af8772fea2a49e1eb413476ddf855'
REVIEW = 'd25e8c1f1a416e474d318802f39f5c1a5191a78b19421e47a0682461638f96a5'
# Four directory-specific fields in emitter receipts can change when a new
# private work directory is created. All other fields remain bitwise bound
# in canonical JSON. Never use a receipt path to open a file.
RECORDS = {
    'apfs': '412b6623b3348df3ab3f5998b1f3c61cf3d8c575fc8cabae76015b92205e0067',
    'pair': '2b81626d58e434824de6078779fb0e9caabe51e1853e2c8357b4123bc9a59b91',
}
PROOFS = {
    'input.json': '690c15a7dd330bf23206231f1c11ae89ae4e714d2b5acf9704f83af5d9e7663c',
    'measurements.json': '64ed6f9aed8705f4b5988a11570ae9e26520eb83e8a1a9c6073d96ee6a9dbcbf',
    'review.json': REVIEW,
    'apfs/summary.json': 'fb183c3da511810ed1ce9fe89f14027c971be2142d740cffd7aea6632a1c0546',
    'apfs/kernel.json': '3050ffae7696f5479ab1945c31c7b7445a2259f454e21bbb272bdd2db334418c',
    'pair/summary.json': 'de0fe8d63cd904ba37091f7a63aef96e5e4f5f6f180a7ea5feaa5adc71313502',
    'pair/kernel.json': '13fa3aa82949c8f01960d6efdf69b572ab278acf2de33ebcf6d0891ed1490487',
    'apfs/kernel.map.json': MAP,
    'pair/kernel.map.json': MAP,
}
HOLDS = ['declared_kpi_incomplete', 'omitted_personalities', 'stack_import_difference',
         'unowned_stock_executable_bytes']


@dataclass(frozen=True)
class Profile:
    build: m.Build
    apfs: str
    pair: str
    proofs: dict
    records: dict

    @property
    def mapping(self):
        return self.proofs['apfs/kernel.map.json']


ORIGINAL = Profile(m.ORIGINAL, APFS, PAIR, PROOFS, RECORDS)
COLD_APFS = '0ab113383b32baa458a4d354d8d8b78f0da33b8449c51ab63daec4f1938447fc'
COLD_PAIR = 'fd0e0defea45eb5c861f60776e2542f4d0973d8240c78602abbf30798f1297a9'
COLD_MAP = 'a0aef7f6be82d48d66d1211bcc5508b8a1ebd0aaaaa99010607eb1e30ca8ba4d'
COLD_PROOFS = {
    'input.json': m.DELAYED.inputs,
    'measurements.json': 'cad2374449375ca940cf430229054340da456133dc16978f50a4f1734aecb9d9',
    'review.json': 'd31a29c62fa46fdd08fb90b406a78c0724b16937f142efc5fbad89bb7808b140',
    'apfs/summary.json': '91325242f3e21c0b5509734d7e82bac2512e429c31b37e814bd82516ca0b4399',
    'apfs/kernel.json': 'b844293ba21da2eed5332cf49017b4067f88a19aff61175950af1f6bdea29e65',
    'pair/summary.json': '5671b6ef810293d51f3a12c040c08fbb4a219173a1bc77c4769468c7173cf51f',
    'pair/kernel.json': '1febbb198e7f95487fd589efe0ac6e0045a140013b98c7af767b216e8df3025c',
    'apfs/kernel.map.json': COLD_MAP,
    'pair/kernel.map.json': COLD_MAP,
}
DELAYED = Profile(m.DELAYED, COLD_APFS, COLD_PAIR, COLD_PROOFS, {
    'apfs': '9cd630a52ef11046508b7a7175428201b86922eb196262223d30d35761e3a533',
    'pair': 'a4446843d3f8ba199922ab212732c9173ccf57085a581488a47cfcdf79b970b2',
})


def select(pin):
    need(pin in (APFS, COLD_APFS), 'unreviewed strict fileset digest')
    return ORIGINAL if pin == APFS else DELAYED


def scope(x, profile=ORIGINAL):
    need(profile is ORIGINAL or profile is DELAYED, 'unregistered layout')
    build = profile.build
    need(x['scope'] == 'plaintext_static_review' and x['revision'] == build.revision and
         x['report_sha256'] == build.receipt and x['native_sha256'] == x['products']['noctf'] == build.noctf and
         x['stock_sha256'] == m.p.sec.KC_SHA and x['native_failed'] == [] and
         type(x['intake']['attempt']) is int and x['intake'] == dict(run_id=build.run, attempt=1,
                                                                     metadata_sha256=build.metadata), 'unreviewed origin')
    need(x['holds'] == HOLDS and x['status'] == x['pid1'] == x['physical_handoff'] == 'HOLD' and
         x['boot_demonstrated'] is x['user_space_authorized'] is x['code_signature_qualified'] is False and
         x['runtime_abi'] == 'NOT_TESTED' and x['signature_validation'] == 'NOT_PERFORMED',
         'invalid scope or unreviewed hold')
    need(set(x['filesets']) == {'apfs', 'pair'}, 'unreviewed layouts')
    for role, pin in [('apfs', profile.apfs), ('pair', profile.pair)]:
        row = x['filesets'][role]
        policy = row['kernel_policy']
        need((row['sha256'], row['mapping_sha256'], row['bytes']) == (pin, profile.mapping, 142573568) and
             row['registered_closure_exact'] is True and policy['static_match'] is True and
             policy['startup_registered'] is True and policy['failed'] == [] and
             all(type(v) is int for v in policy['initial_values']) and policy['initial_values'] == [1, 1, 1],
             'unexpected layout or initial policy')
    need(sha256(m.rendered(x).encode()).hexdigest() == profile.proofs['review.json'], 'static review drift')


def provenance(path, data, *, profile=ORIGINAL):
    need(profile is ORIGINAL or profile is DELAYED, 'unregistered layout')
    path = Path(path).absolute()
    need(path.parts[-2:] == ('apfs', 'kernel.macho') and path.resolve(strict=True) == path and
         path.is_file() and len(data) == 142573568 and
         sha256(data).hexdigest() == profile.apfs == m.digest(path),
         'wrong laboratory specimen')
    root = path.parent.parent
    for folder in (root, path.parent, root/'pair'):
        need(folder.is_dir() and not folder.is_symlink() and stat.S_IMODE(folder.stat().st_mode) == 0o700,
             'redirected or public layout folder')
    rows = {}
    for name, pin in profile.proofs.items():
        src = root/name
        if name.endswith('/kernel.json') and m.digest(src) != pin:
            role = src.parent.name
            receipt = m.p._json(src)
            expected = dict(native=src.parent/m.p.NATIVE, output=src.parent/'kernel.macho',
                            map=src.parent/'kernel.map.json', kernelcache=m.p.STOCK)
            need(all(receipt.pop(k) == str(v) for k, v in expected.items()) and
                 canonical(receipt) == profile.records[role], 'unreviewed emitter receipt')
        else:
            rows[name] = m.p._json(src, pin)
    m.validate(rows['input.json'], profile.build)
    scope(rows['review.json'], profile)
    need(rows['measurements.json']['outputs'] == dict(apfs=profile.apfs, pair=profile.pair) and
         rows['measurements.json']['map_sha256'] == profile.mapping and
         m.digest(root/'pair/kernel.macho') == profile.pair and
         all(m.digest(root/name/m.p.NATIVE) == profile.build.noctf for name in ('pair','apfs')),
         'incomplete source or companion layout')
    return dict(scope='ARMVIRT_STRICT_MEASUREMENT_ONLY', run_id=profile.build.run, attempt=1,
                review_sha256=profile.proofs['review.json'], map_sha256=profile.mapping,
                static_holds=HOLDS.copy(),
                physical_handoff='HOLD', user_space_authorized=False)
