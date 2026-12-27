"""Freeze the camera view using only the long green phase from trial four.

The 4K source uses a rotation flag. Work in its original stored orientation.
The four fitted chroma-band centers are 15 cells apart. Extrapolate to
the outer boundaries, then start at the independently seen blue corner.
"""
from statistics import linear_regression,median
from entry_optical.video import _original,_stream,_metadata,_raster
from pathlib import Path
import json

VIDEO=Path('/mnt/e/OPD2511/panel-d6681808-once/VID20261227231548.mp4')
HASH='832f7f903daa0296e416000437512d922d97ceb49b5b83bf90988b8b0ca90684'
PTS=1350449


def check(ok,why):
    if not ok:
        raise ValueError(why)


def geometry(pixel):
    def center(read,lo,hi):
        # Select the middle of a chromatic band by its distribution.
        values=[]
        for pos in range(lo,hi):
            r,g,b=read(pos)
            if g>=140 and g-max(r,b)>=100:
                values.append(pos+.5)
        check(10<=len(values)<=42 and max(values)-min(values)<=42,'green band')
        return median(values)
    def fit(points):
        m,c=linear_regression(*zip(*points))
        errors=[abs(m*p+c-z) for p,z in points]
        check(abs(m)<.06 and median(errors)<2 and max(errors)<6,'unstable framing')
        return m,c
    left,right=[fit([(y+.5,center(lambda x:pixel(x,y),a,b)) for y in range(812,1082)]) for a,b in ((1980,2044),(2320,2390))]
    top,bottom=[fit([(x+.5,center(lambda y:pixel(x,y),a,b)) for x in range(2050,2310)]) for a,b in ((740,805),(1092,1160))]
    def extend(a,b):
        return [u+(u-v)/30 for u,v in zip(a,b)]
    l,r=extend(left,right),extend(right,left)
    t,b=extend(top,bottom),extend(bottom,top)
    def cross(a,b):
        y=(a[1]*b[0]+b[1])/(1-a[0]*b[0])
        return [round(a[0]*y+a[1]),round(y)]
    quad=sum((cross(a,b) for a,b in ((l,b),(l,t),(r,t),(r,b))),[])
    return dict(stored_quad=quad,centerlines=[left,right,top,bottom],source_pts=PTS,
                scope='One green frame. No orange or yellow data used to fit the grid.')


def measure(path=VIDEO):
    with _original(path,HASH) as src, _stream(src) as (v,s,tb,av):
        check(tb.denominator==90000 and tb.numerator==1,'time base')
        v.seek(PTS,stream=s,backward=True)
        f=next(q for q in v.decode(s) if q.pts>=PTS)
        check(f.pts==PTS and (f.width,f.height)==(3840,2160),'source frame')
        (w,h,pixel),digest=_raster(f,digest=True)
        return dict(geometry(pixel),metadata=_metadata(f),frame_rgb=digest,original=HASH)


if __name__=='__main__':
    print(json.dumps(measure(),indent=2))
