"""Correlate native channel measurements with the independent moving ROI and original binary."""
from argparse import ArgumentParser
from binascii import crc_hqx
from hashlib import sha256,file_digest
from itertools import groupby
from pathlib import Path
import csv
import io
import json
import struct

from bootstrap_trace import board_profile, verify
from entry_board import guarded_checkpoint as pin
import entry_transport
from trial4 import native, planes
from trial4.framing import HASH, VIDEO, check

ROOT=Path(__file__).resolve().parents[2]/'round4'
RAW='97c177a2feeee8a25c723af225d345078e990a39d9250ff1205f05d110f0f716'
RGB='a924e8799e550dcfa35e1e7c02283ad2c7f24ffc207cb41956921cccf669d6f7'
IMAGE='0df485e8f873ad8500c4a1c994cfe3d11ddba88f7cd745d2e769ad4879fda382'
PACKAGE=VIDEO.parents[1]/'evidence/entry-d6681808-review/transport'
LOCATOR='7780b25d1392c90e0fbbe858b420b8da73acc3aa560660b350b4d5b901717271'
STRICT='f719be054f044892acbb2fdedc331228319fe08d24c485fec13b0e1a44b94392'


def sealed(path,digest):
    check(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<8<<20,'regular evidence file')
    data=path.read_bytes()
    check(sha256(data).hexdigest()==digest,'file changed '+path.name)
    return data


def observations(row):
    sums=struct.unpack('<196H',bytes.fromhex(row['sums_le16']))
    check(max(sums)<=49*255,'moving-ROI intensity overflow')
    levels=[y/49 for y in sums]
    lo,hi=min(levels),max(levels)
    for _ in range(10):
        split=(lo+hi)/2
        lower=[v for v in levels if v<split]
        higher=[v for v in levels if v>=split]
        if not lower or not higher:
            break
        lo,hi=sum(lower)/len(lower),sum(higher)/len(higher)
    # Some Python versions use compensated float sums. Only the serialized
    # threshold was rounded. Decisions must be invariant to that rounding.
    check(abs(split-float(row['threshold']))<1e-5,'moving-ROI split disagreement')
    white=''.join(str(int(y>split)) for y in levels)
    raw=''.join(str(int(b)^((k//14+k%14)&1)) for k,b in enumerate(white))
    check(white==row['cells_white_1'] and raw==row['unmasked'],'moving-ROI bits')
    packet=int(raw[:192],2).to_bytes(24,'big')
    return packet.hex(),raw[-4:],crc_hqx(packet,65535)==0


def moving(raw,frames,stable):
    rows=list(csv.DictReader(io.StringIO(raw.decode('ascii'))))
    check(len(rows)==len(frames)==planes.COUNT,'moving-ROI frame count')
    decoded=[]
    for row,(idx,pts,_,_) in zip(rows,frames,strict=True):
        check(idx==int(row['frame']) and pts==int(row['pts']),'moving-ROI chronology')
        decoded.append(observations(row))
    check(len({r['y_sha256'] for r in rows})==len(rows),'duplicate Y-plane ROI')
    groups=[]
    for mark,indices in groupby(range(len(decoded)),decoded.__getitem__):
        ids=list(indices)
        if mark[2]:
            groups.append(dict(start=ids[0],end=ids[-1],count=len(ids),raw=mark[0],tail=mark[1],
                               start_pts=frames[ids[0]][1],end_pts=frames[ids[-1]][1]))
    spans=[(g['start'],g['end']) for g in groups]
    check(spans==[(250,359),(362,589),(591,622),(624,1055),(1057,1237)],'unexpected CRC clusters')
    for group,k in zip(groups,(0,0,1,2,2),strict=True):
        check((group['raw'],group['tail'])==(stable[k]['raw'],stable[k]['trailer']),'different packet')
    for row in stable:
        for idx in range(row['first_frame'],row['last_frame']+1):
            check(decoded[idx]==(row['raw'],row['trailer'],True),'fixed and moving ROI disagreement')
    return dict(valid=sum(g['count'] for g in groups),distinct_y_rois=len(rows),crc_groups=groups,
                invalid_after_first=[i for i in range(groups[0]['start'],len(rows)) if not decoded[i][2]],
                scope='Interior only. No color or edge code inferred from this reader.')


def linked(observed,package):
    transfer=entry_transport.verify(package,profile=entry_transport.GUARDED)
    trace=verify.audit(pin)
    dedicated=board_profile.review(pin)
    sta=observed['stable']
    labels=[hex(sta[k]['fields']['tile_id']) for k in (1,2)]
    check(transfer['transport']['sha256']==IMAGE and transfer['board']['sha256']==trace['board_pe_sha256']
          ==dedicated['board_sha256']==pin.BOARD,'board binding')
    check(transfer['kernel']['sha256']==trace['kernel_sha256']==dedicated['kernel_sha256']
          ==observed['layout']['kernel_sha256']==pin.KERNEL,'kernel binding')
    check(labels==trace['board_labels']==[transfer['board']['panel_id'],transfer['board']['log_id']]
          and labels[1]==dedicated['log_id'],'on-screen and embedded labels')
    check(dedicated['logger_sha256']==trace['logger_sha256']==observed['layout']['logger_sha256']
          and trace['control_flow']['no_cold_fallthrough'] is True
          and trace['control_flow']['reject_possible_after_store'] is True,'linked logger path')
    return dict(transfer=transfer['transport'],board=transfer['board'],kernel=transfer['kernel'],
                logger_sha256=trace['logger_sha256'],cold_flow=trace['control_flow'],
                board_branch=dedicated['board_only'],armvirt_label=trace['armvirt']['tag'])


def review(root=ROOT,video=VIDEO,package=PACKAGE):
    check(video.is_file() and not video.is_symlink() and video.stat().st_size==209450034,'MP4 length')
    with video.open('rb') as stream:
        check(file_digest(stream,'sha256').hexdigest()==HASH,'original video')
    folder=root/'main/optical'
    refusal=sealed(folder/'strict.err',STRICT).decode().splitlines()[-1]
    calibration=json.loads(sealed(root/'a10/d6681808-once/review.json',RGB))
    check('frame 591' in refusal and 'excess center dispersion' in refusal and
          calibration['source_sha256']==HASH and calibration['status']=='NO_ACCEPTED_INTERVAL'
          and calibration['verified_paired_payloads'] is False,'RGB status')
    locator=json.loads(sealed(folder/'locate.json',LOCATOR))
    check(locator['source_sha256']==HASH and tuple(locator['quad'])==planes.QUAD and
          locator['frames_seen']==planes.COUNT,'locator scope')
    runs=[(p['marker'],p['first_frame'],p['last_frame']) for p in locator['runs']]
    k=runs.index(('orange',591,622))
    check(runs[k-2:k+3]==[('cyan',561,589),('other',590,590),('orange',591,622),
                           ('other',623,623),('yellow',624,997)],'selected interval drift')
    observed=native.review(folder/'native.samples')
    frames=list(planes.load(folder/'native.samples',native.SAMPLES))
    raw=sealed(root/'a11/optical/pass1/raw.csv',RAW)
    comparison=moving(raw,frames,observed['stable'])
    binding=linked(observed,package)
    return dict(status='COLD_ENTRY_OPTICAL_CORROBORATION',physical_authorization_remaining=0,
                calibrated_rgb=False,prior_rgb_error=refusal,independent_rgb=calibration['status'],
                video_sha256=HASH,linked=binding,native=observed,moving_luma=comparison,
                raw_pc_read=False,terminal_wait_verified=False,arm_init_verified=False,
                boot_to_userspace=False,authorization=False,
                scope='Evidence from one operator-supplied recording and pinned bytes. The two '
                      'readers share a camera source. No independent CPU trace or full RAM capture.')


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,default=ROOT)
    parser.add_argument('--video',type=Path,default=VIDEO)
    parser.add_argument('--package',type=Path,default=PACKAGE)
    args=parser.parse_args()
    print(json.dumps(review(args.root,args.video,args.package),indent=2))
