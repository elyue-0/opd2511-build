"""Independent, retrospective channel-domain measurement of the original MP4.

This does not implement the preregistered RGB calibration rule. It never
repairs a code, changes a frame, fills a transition or grants boot approval.
"""
from argparse import ArgumentParser
from binascii import crc_hqx

from itertools import chain
from math import atan2, degrees, hypot, pi
from pathlib import Path
import json

from entry_optical.sequence import reviewed
from entry_telemetry import decode
from telemetry_ladder import optical, takeover
from trial4.framing import HASH, check
from trial4.planes import ROUND, load

SAMPLES='cd7cdb64e717e136c930cc88012e5d182d70a0e777a570ffacb1a5126f2c0594'
INTERIOR=tuple(16*y+x for y in range(1,15) for x in range(1,15))
EDGE=tuple(tuple(16*y+x for x,y in d) for d in takeover.phase.EDGES)
SIDES=tuple(chain.from_iterable(EDGE))
PERIMETER=tuple(sorted(set(range(1,256))-set(INTERIOR)))
CORNER=tuple(sorted(set(PERIMETER)-set(SIDES)))
# The entire coarse orange plateau. Equal frame count of the following new color.
# The preceding coarse cyan run ends before the first unresolved exposure.
RANGES=((561,589),(591,622),(624,655))
CENTER=tuple(i for i in range(81) if abs(i%9-4)<=2 and abs(i//9-4)<=2)


def angle(rgb):
    r,g,b=rgb
    y=.2126*r+.7152*g+.0722*b
    return atan2((r-y)/1.5748,(b-y)/1.8556)


PALETTE={name:angle(rgb) for name,rgb in {**optical.PALETTE,'yellow':(255,255,0)}.items()}


def color(patch,index):
    """All 25 measured chroma pairs must fall in one palette sector.

    The signed direction is compared with limited-range BT.709 about (128,128).
    Report actual radial and angular margins. No RGB transfer or clipping.
    """
    off=ROUND*index
    labels=set()
    radius,margin,worst=999,999,0
    for u,v in zip(patch[off+81:off+106],patch[off+106:off+131],strict=True):
        x,y=u-128,v-128
        r=hypot(x,y)
        phi=atan2(y,x)
        order=sorted((abs((theta-phi+pi)%(2*pi)-pi),key) for key,theta in PALETTE.items())
        (err,label),(runner_up,_)=order[:2]
        check(r>=112/4 and runner_up>err,'weak or ambiguous chroma')
        labels.add(label)
        radius=min(r,radius)
        margin=min(margin,degrees(runner_up-err)/2)
        worst=max(worst,degrees(err))
    check(len(labels)==1,'mixed chroma')
    return labels.pop(),radius,margin,worst


def border(patch):
    locator=color(patch,0)
    check(locator[0]=='origin','blue locator')
    marker=color(patch,255)[0]
    check(marker in ('green','cyan','violet','orange','yellow'),'unexpected color')
    ring=PERIMETER if marker in ('green','yellow') else CORNER
    labels=[color(patch,i) for i in ring]
    check(all(q[0]==marker for q in labels),'color change within patch')
    return marker,locator,labels


def band(patch,cell,wide):
    off=cell*ROUND
    y=patch[off:off+81] if wide else [patch[off+k] for k in CENTER]
    return min(y),max(y)


def intervals(obs):
    """Union of observed luma envelopes. Overlap means no threshold can split the samples."""
    components=[]
    for lo,hi in sorted(obs):
        if not components or lo>components[-1][1]:
            components.append([lo,hi])
        else:
            components[-1][1]=max(components[-1][1],hi)
    check(len(components)==2 and components[1][0]>components[0][1]+1,'no unique two-band split')
    return components


def read_bands(frames,mask,wide):
    values=[[band(p,cell,wide) for cell in mask] for _,_,_,p in frames]
    bounds=intervals(chain.from_iterable(values))
    levels=[[int(lo>=bounds[1][0]) for lo,hi in rows] for rows in values]
    check(all(row==levels[0] for row in levels),'changing binary frames')
    check(min(levels[0].count(0),levels[0].count(1))>=19,'degenerate payload')
    return dict(zip(mask,levels[0],strict=True)),bounds


def read_grid(phase,bits):
    """Bit extraction is complete before checking any CRC, label or register."""
    grid=[[bits.get(y*16+x,phase) for x in range(16)] for y in range(16)]
    grid[0][0]='origin'
    rawinner=''.join(str(bits[i]^((i%16+i//16)&1)) for i in INTERIOR)
    data=int(rawinner[:-4],2).to_bytes(24,'big')
    check(crc_hqx(data[:22],65535)==int.from_bytes(data[22:],'big'),'independent record CRC')
    label=int.from_bytes(data[18:22],'little')
    edges=[]
    if phase=='yellow':
        fields=decode.decode_grid(grid,label)['entry']
        first=None
    else:
        result=takeover.decode_grid(grid,label)
        fields=result[result['payload_source']]
        first=result.get('return_daif')
        if phase!='green':
            edges=[''.join(str(bits[i]) for i in side) for side in EDGE]
            check(len(set(edges))==1 and all(int(v[::2],2)==result['code'] for v in edges),
                  'edge value mismatch')
    return dict(marker=phase,raw=data.hex(),trailer=rawinner[-4:],crc16=data[-2:].hex(),
                edge_pairs=edges,first_return_daif=first,fields=fields)


def read(frames,wide=True):
    check(len(frames)>=8 and frames[-1][1]-frames[0][1]>=36000,'short sample')
    check(len(set(a[2] for a in frames))==len(frames),'duplicate native rasters')
    check(all(b[0]==a[0]+1 and 0<b[1]-a[1]<=6000 for a,b in zip(frames,frames[1:])),
          'discontinuous stable exposures')
    samples=[border(p) for _,_,_,p in frames]
    marker=samples[0][0]
    check(all(b[0]==marker for b in samples),'unstable border')
    mask=INTERIOR if marker in ('green','yellow') else INTERIOR+SIDES
    bits,narrow=read_bands(frames,mask,False)
    broad=None
    if wide:
        second,broad=read_bands(frames,mask,True)
        check(bits==second,'wide vs narrow')
    result=read_grid(marker,bits)
    def stats(values):
        return dict(chroma_pairs=len(values)*25,min_radius=round(min(v[1] for v in values),3),
                    min_margin_deg=round(min(v[2] for v in values),3),
                    max_angle_error_deg=round(max(v[3] for v in values),3))
    return dict(result,first_frame=frames[0][0],last_frame=frames[-1][0],count=len(frames),
                first_pts=frames[0][1],last_pts=frames[-1][1],
                luma_5x5=narrow,luma_9x9=broad,binary_cells_per_frame=len(mask),
                distinct_native_patches=len(frames),locator=stats([b[1] for b in samples]),
                marker_color=stats([v for b in samples for v in b[2]]))


def transition(frame):
    """Record one ambiguous frame without treating it as a valid code."""
    n,pts,digest,p=frame
    bands=[band(p,cell,False) for cell in INTERIOR]
    observed=dict(index=n,pts=pts,sample_sha256=digest,used_as_record=False)
    try:
        levels=intervals(bands)
    except ValueError:
        return observed|dict(binary_split=False)
    raw=''.join(str(int(lo>=levels[1][0])^((k%16+k//16)&1))
                for k,(lo,hi) in zip(INTERIOR,bands,strict=True))
    packet=int(raw[:-4],2).to_bytes(24,'big')
    return observed|dict(binary_split=True,luma_5x5=levels,raw=packet.hex(),trailer=raw[-4:],
                         crc_ok=crc_hqx(packet,65535)==0)


def confirm(rows):
    profile=reviewed('d6681808')
    a,b,c=rows
    check([r['marker'] for r in rows]==['cyan','orange','yellow'],'phase order')
    check([r['fields']['tile_id'] for r in rows]==[profile.orange,profile.orange,profile.yellow],
          'linked IDs')
    check(all(r['fields']['hz']==19_200_000 and r['fields']['mpidr']==0x80000000 for r in rows),
          'CPU or frequency')
    check(b['fields']['daif']==c['fields']['daif']==0x3c0,'mask values')
    check(a['fields']['map_hash']!=b['fields']['map_hash'],'duplicate maps')
    check(all(v['first_frame']==u['last_frame']+2 and 0<v['first_pts']-u['last_pts']<=9000
              for u,v in zip(rows,rows[1:])),'missing or long transition')
    return profile.layout(c['fields']['bootstrap_pagetables'])


def review(path):
    all_frames=list(load(path,SAMPLES))
    check(all(0<q[1]-p[1]<=6000 for p,q in zip(all_frames[561:655],all_frames[562:656])),
          'non-monotonic or missing PTS')
    rows=[read(all_frames[a:b+1],wide=i>0) for i,(a,b) in enumerate(RANGES)]
    shared=intervals(chain.from_iterable(r['luma_5x5'] for r in rows))
    layout=confirm(rows)
    outliers=[transition(all_frames[i]) for i in (590,623)]
    return dict(status='NATIVE_CHANNEL_OBSERVATIONS',source_sha256=HASH,samples_sha256=SAMPLES,
                scope='Retrospective YCbCr analysis. No color correction, threshold repair or retries.',
                prior_rgb_calibration_passed=False,physical_handoff='HOLD',authorization_remaining=0,
                exact_park_pc_observed=False,arm_init_observed=False,time_base='1/90000',
                shared_5x5_luma=shared,stable=rows,transitions=outliers,layout=layout)


if __name__=='__main__':
    ap=ArgumentParser(description=__doc__)
    ap.add_argument('samples',type=Path)
    args=ap.parse_args()
    print(json.dumps(review(args.samples),indent=2))
