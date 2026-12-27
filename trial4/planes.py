"""Read the Y, Cb and Cr center samples from each stored frame. No RGB conversion or edits."""
from pathlib import Path
from hashlib import sha256
from argparse import ArgumentParser
import json
import struct

from entry_optical.video import _original,_stream,_frames,_metadata
from telemetry.optical import project
from trial4.framing import HASH,VIDEO,check,measure

QUAD=(2008,1125,2008,771,2358,776,2355,1134)
COUNT=1238
ROUND=81+25+25
FRAME=ROUND*256
SAMPLE=struct.Struct('<Iq32s')
SIZE=(SAMPLE.size+FRAME)*COUNT


def collect(path, target):
    locked=measure(path)
    check(tuple(locked['stored_quad'])==QUAD,'reference geometry drift')
    pos=project(3840,2160,QUAD)
    centers=[pos((x+.5)/16,(y+.5)/16) for y in range(16) for x in range(16)]
    check(len(set(centers))==256,'sampling overlap')
    output=sha256()
    meta=None
    with _original(path,HASH) as src, _stream(src) as (v,s,tb,av), target.open('xb') as stream:
        check(s.codec_context.name=='hevc' and str(tb)=='1/90000','stream mismatch')
        s.codec_context.thread_count=5
        for i,f in _frames(v,s,tb):
            if meta is None:
                meta=_metadata(f)
            check(_metadata(f)==meta==locked['metadata'] and i<COUNT,'stream header drift')
            planes=f.planes
            check(len(planes)==3 and f.format.name=='yuv420p','plane format')
            info=[(memoryview(p),p.line_size,k!=0,2 if k else 4) for k,p in enumerate(planes)]
            patch=bytearray()
            for x,y in centers:
                for view,stride,shift,radius in info:
                    j=(x>>shift)-radius+stride*((y>>shift)-radius)
                    for _ in range(2*radius+1):
                        patch.extend(view[j:j+2*radius+1])
                        j+=stride
            check(len(patch)==FRAME,'patch geometry')
            data=SAMPLE.pack(i,f.pts,sha256(patch).digest())+patch
            output.update(data)
            stream.write(data)
        check(i+1==COUNT and stream.tell()==SIZE,'frame count')
        return dict(geometry=locked,frames=i+1,codec=s.codec_context.name,sampling='Y9x9 Cb5x5 Cr5x5',
                    source_size=path.stat().st_size,bytes=SIZE,sha256=output.hexdigest(),pyav=av.__version__,
                    duration_ticks=s.duration,time_base=str(tb),libavcodec=av.library_versions['libavcodec'])


def load(path,expected):
    check(path.is_file() and not path.is_symlink() and path.stat().st_size==SIZE,'sample archive')
    data=path.read_bytes()
    check(sha256(data).hexdigest()==expected,'sample digest')
    last=None
    for index in range(COUNT):
        offset=index*(FRAME+SAMPLE.size)
        n,pts,digest=SAMPLE.unpack_from(data,offset)
        patch=data[offset+SAMPLE.size:offset+SAMPLE.size+FRAME]
        check(n==index and sha256(patch).digest()==digest and (last is None or last<pts),'record order')
        last=pts
        yield n,pts,digest.hex(),patch


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('out',type=Path)
    parser.add_argument('--video',type=Path,default=VIDEO)
    args=parser.parse_args()
    print(json.dumps(collect(args.video,args.out),indent=2))
