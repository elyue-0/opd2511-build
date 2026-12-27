"""Joint shutter, contrast, registration, compression on generated test planes only."""
from collections import Counter
from itertools import product
import json
from statistics import median

from . import codec, compact, reader, rolling, synthetic as sim

PHASE_MS = (0,1,3,6,9,15)
CRF = 36
FPS = 30
SHUTTER_MS = 8
SWEEP_MS = 4


def _dispersion(samples,side):
    """Report the first failed cell after rejection. Never adjust or reclassify it."""
    refs = []
    for row,anchor in ((0,reader.TOP[side]),(11,reader.BOTTOM[side])):
        refs.append([median(v for col,b in enumerate(anchor) if b == bit
                            for v in samples[row*6+col]) for bit in (0,1)])
    for i,points in enumerate(samples):
        y,x = divmod(i,6)
        black,white = [((11-y)*a+y*b)/11 for a,b in zip(*refs)]
        lo,hi = min(points),max(points)
        if hi-lo > .30*(white-black):
            return dict(side=side,row=y,column=x+6*side,dark=black,bright=white,lo=lo,hi=hi,
                        fraction=(hi-lo)/(white-black))
    raise AssertionError("no dispersion found after rejection")


def profile(tiles, shortened, hold_ms, offset_ms):
    """Both uncompressed and decoded streams must independently meet every test."""
    period = rolling.HZ//FPS
    hold, offset, width, sweep = (v*rolling.MS for v in (hold_ms,offset_ms,SHUTTER_MS,SWEEP_MS))
    times = range(offset,len(tiles)*hold,period)
    exact, quantize, sequence = ((compact.exact,compact.decode,compact.sequence) if shortened
                                else (sim.exact,reader.quantize,reader.sequence))
    expected = [exact(t) for t in tiles]
    canonical = sequence(sim.timeline(expected))["records"]
    frames, errors = [[],[]], [Counter(),Counter()]

    diagnostics = [[],[]]

    def span(t):
        edge = (t+hold//2)//hold
        dt = t-edge*hold
        if 0 < edge < len(tiles) and 2*abs(dt) < width+abs(sweep):
            return edge-1,edge,dt
        return t//hold,t//hold,dt

    def observe(frame,i,version):
        reader.require(frame.pts == i,"misordered synthetic PTS")
        a,b,_ = span(times[i])
        def inspect(samples,side):
            try:
                return quantize(samples,side)
            except ValueError as exc:
                if str(exc) == "sample dispersion":
                    diagnostics[version].append(dict(index=i,stable=a == b,**_dispersion(samples,side)))
                raise
        try:
            pair = codec.read(frame,inspect)
        except ValueError as exc:
            errors[version][str(exc)] += 1
            return
        reader.require(all(r in (expected[a][s],expected[b][s]) for s,r in enumerate(pair)),
                       "undetected synthetic lane corruption")
        frames[version].append(reader.Exposure(i,times[i]*1000000//rolling.HZ,*pair))

    def make(av,i):
        a,b,dt = span(times[i])
        def row_at(y):
            x = y//sim.PITCH
            relative = (y+.5)/(12*sim.PITCH)-.5
            gain = min(1,max(0,.5+(dt+sweep*relative)/width))
            return [v+(w-v)*gain for v,w in zip(tiles[a][x],tiles[b][x])]
        frame = codec.camera_frame(av,tiles[a],i,row_at=row_at if a != b else None)
        observe(frame,i,0)
        return frame

    for i,frame in enumerate(codec._transfer(len(times),CRF,make)):
        observe(frame,i,1)

    def outcome(stream,bad,positions):
        reader.require(len(stream)+sum(bad.values()) == len(times),"missing generated frame")
        timeline = None
        if not bad:
            try:
                result = sequence(stream)
            except ValueError as exc:
                timeline = str(exc)
            else:
                reader.require(result["records"] == canonical and result["physical_handoff"] == "HOLD",
                               "incorrect accepted synthetic stream")
        return dict(dispersion=positions,read=len(stream),rejected=dict(bad),timeline_failure=timeline,
                    complete=not bad and timeline is None)

    return dict(hold_ms=hold_ms,offset_ms=offset_ms,frames=len(times),
                direct=outcome(frames[0],errors[0],diagnostics[0]),hevc=outcome(frames[1],errors[1],diagnostics[1]))


def experiment():
    import av
    rows = []
    for fmt,fixtures in (("LAB1",sim.fixtures()),("LAB2",compact.fixtures())):
        for run,hold,offset in product((1,2),(400,401),PHASE_MS):
            report = profile(fixtures[run],fmt == "LAB2",hold,offset)
            rows.append(dict(format=fmt,run=run,**report))
    return dict(status="SYNTHETIC_EXPERIMENT_ONLY",physical_handoff="HOLD",
                real_capture_used=False,boot_demonstrated=False,pyav=av.__version__,fps=FPS,
                shutter_ms=SHUTTER_MS,sweep_y_ms=SWEEP_MS,crf=CRF,sequences=len(rows),
                frames=sum(r["frames"] for r in rows),undetected_accepted_changes=0,profiles=rows)


if __name__ == "__main__":
    print(json.dumps(experiment(),indent=2))
