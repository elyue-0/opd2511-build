"""Validate the saved third-trial chain and selected local backup images offline.

No device APIs. The optional before/after files are offline observations from
one future trial and cannot in themselves authenticate when or how they were
collected, authorize a boot, or certify unobserved partitions.
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import re
import stat

TRIAL=Path('/mnt/e/OPD2511/panel-d68e303d-once')
RESCUE=Path('/mnt/e/OPD2511-rescue/current/verified-20261224-222134-deb704d9')
BACKUP='95cf4b9d2e6b4ac5efa874df82a529e890a09f6eed7415a7f3051c91a40c813d'
PINS={
    'baseline':'11b31d745df96fc2521f7ccfc278aa677e2313b1db752e338227983513428d3e',
    'attempt':'7ee4e60cb3d3ee81acb0ffbc2ab7caad941012a151560070db4fcd3cc4693f7d',
    'boot-result':'cc01e9adb8ae8d12907b0f71467e84164022adc440d1d0e2d4876f9ea224478f',
    'after':'16b61c310a1b836deeaf80afd4c0ae6d8b99aa30c68196817f69d577a04d0c2a',
    'result':'225771b84d2f00662142d3226901fa49884ad0e7c5a17f8fe42be4ffd31b2840',
}
SLOTTED='abl boot init_boot vendor_boot recovery vbmeta vbmeta_system vbmeta_vendor dtbo xbl xbl_config xbl_ac_config uefi uefisecapp'.split()
NAMES={f'{part}_{slot}' for part in SLOTTED for slot in ('a','b')}|{'efisp'}
PROPS={'ro.product.model':'OPD2511','ro.product.device':'OP6546L1','ro.boot.slot_suffix':'_a',
       'ro.boot.verifiedbootstate':'green','sys.boot_completed':'1'}
OTHER={'ro.build.display.id','ro.boot.prjname','ro.build.fingerprint'}


def need(condition,field):
    if not condition:
        raise ValueError(field)


def distinct(pairs):
    result={}
    for k,v in pairs:
        need(k not in result,'duplicate JSON field')
        result[k]=v
    return result


def load(path,digest=None):
    st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_size<1024**2,'regular metadata file')
    data=path.read_bytes()
    if digest is not None:
        need(sha256(data).hexdigest()==digest,'metadata digest '+path.name)
    return json.loads(data,object_pairs_hook=distinct)


def inventory(obj,reference=None):
    need(isinstance(obj,dict) and set(obj)=={'properties','root','hashes','serial_sha256'},'Android observation fields')
    valid=lambda s: isinstance(s,str) and re.fullmatch('[a-f0-9]{64}',s)
    need(valid(obj['serial_sha256']),'serial digest')
    p=obj['properties']
    need(type(p) is dict and p.keys()==(PROPS.keys()|OTHER) and all(p[k]==v for k,v in PROPS.items())
        and all(isinstance(p[k],str) and p[k].strip() for k in OTHER),'Android property scope')
    need(isinstance(obj['root'],str) and obj['root'].startswith('uid=0(root) '),'reader identity')
    h=obj['hashes']
    need(type(h) is dict and h.keys()==NAMES and all(valid(v) for v in h.values()),'partition hash scope')
    if reference is not None:
        for key in ('serial_sha256','properties','hashes'):
            need(obj[key]==reference[key],'Android comparison '+key)
    return obj


def history(folder):
    m={k:load(folder/(k+'.json'),v) for k,v in PINS.items()}
    b,a,t,s,r=[m[k] for k in PINS]
    need(b['status']=='ANDROID_BASELINE_VERIFIED' and s['status']=='ANDROID_RETURN_VERIFIED'
        and a['status']=='ATTEMPT_CONSUMED_BEFORE_TRANSPORT' and a['trial']==s['trial']==3
        and t['status']=='FASTBOOT_TRANSPORT_ACCEPTED_NOT_EBS_PROOF','historical status')
    need(a['baseline_sha256']==s['baseline_sha256']==PINS['baseline']
        and t['attempt_sha256']==s['attempt_sha256']==PINS['attempt']
        and s['boot_result_sha256']==PINS['boot-result'],'historical record links')
    need({item['efi_sha256'] for item in m.values()}=={b['efi_sha256']}
        and r['physical_attempts']==1 and r['remaining_attempts']==0 and r['xnu_tested'] is False,
        'expired historical attempt')
    return inventory(s['android'],inventory(b['android']))


def images(root,ref):
    manifest=load(root/'manifest.json',BACKUP)
    need(manifest['schema']==1 and manifest['status']=='complete'
        and manifest['kind']=='current_modified_baseline_not_stock','backup provenance')
    need(len(manifest['device'])==6 and manifest['device'].items()<=ref['properties'].items(),'backup identity')
    sizes=manifest['selected_sizes']
    need(sizes.keys()==NAMES and len(manifest['verified'])==len(NAMES)
        and {r['partition'] for r in manifest['verified']}==NAMES,'backup selection')
    total=0
    for item in manifest['verified']:
        n=item['partition']
        need(item['file']==n+'.img' and item['bytes']==sizes[n] and item['sha256']==ref['hashes'][n],
             'manifest vs Android '+n)
        p=root/item['file']
        info=p.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_size==item['bytes'],'backup type or size '+n)
        h=sha256()
        with p.open('rb') as stream:
            for block in iter(lambda:stream.read(2**20),b''):
                h.update(block)
        need(h.hexdigest()==item['sha256'],'backup data '+n)
        total+=info.st_size
    return total


def main():
    par=ArgumentParser(description=__doc__)
    par.add_argument('--trial3',type=Path,default=TRIAL)
    par.add_argument('--backup',type=Path,default=RESCUE)
    par.add_argument('--before',type=Path)
    par.add_argument('--after',type=Path)
    args=par.parse_args()
    ref=history(args.trial3)
    if args.after and not args.before:
        par.error('supply --before with --after')
    if args.before:
        before=inventory(load(args.before)['android'],ref)
    if args.after:
        need(not args.before.samefile(args.after),'distinct records')
        inventory(load(args.after)['android'],before)
    print(json.dumps(dict(trial3='VERIFIED_EXPIRED',properties=len(ref['properties']),
        selected_partitions=len(NAMES),verified_backup_bytes=images(args.backup,ref),
        backup='current_modified_baseline_not_stock',same_serial_digest=True,slot='_a',
        extra_observations_compared=bool(args.before)+bool(args.after),
        gpt_checked=False,full_disk_checked=False,physical_authorization=False),indent=2))


if __name__=='__main__':
    main()
