"""In-memory HEVC round trip with generated test planes only, no media input or output."""
from fractions import Fraction
import json

from . import synthetic as sim
from .reader import Exposure, quantize, require, sequence


def camera_frame(av, tile, idx, *, row_at=None):
    """Limited-range synthetic YUV420P. One 336px square inside a neutral surround."""
    frame = av.VideoFrame(384, 384, "yuv420p")
    frame.pts, frame.time_base = idx, Fraction(1, 30)
    frame.color_range = frame.colorspace = frame.color_trc = frame.color_primaries = 1
    yplane, u, v = frame.planes
    ybuffer = bytearray([128])*yplane.buffer_size
    size = sim.PITCH
    # Integer shifts are unknown to the reader. No stabilization or resampling.
    x0, y0 = 24+idx%5-2, 24+(idx//5)%5-2
    for y in range(12*size):
        start = (y0+y)*yplane.line_size+x0
        ramp = y//28-6
        row = tile[y//size] if row_at is None else row_at(y)
        values = [round(139 + 85*cell) + ramp + (-4 if i < 6 else 4)
                  for i,cell in enumerate(row)]
        ybuffer[start:start+12*size] = b"".join(bytes([value])*size for value in values)
    yplane.update(ybuffer)
    for plane in (u,v):
        plane.update(bytes([128])*plane.buffer_size)
    return frame


def read(frame,decode=quantize):
    require(frame.width == frame.height == 384 and frame.format.name == "yuv420p" and
            frame.color_range == frame.colorspace == 1 and not frame.is_corrupt,
            "synthetic stream format")
    # HEVC may reconstruct limited-range excursions above code 235. Use
    # the standard BT.709 decoder conversion into bounded 8-bit RGB.
    rgb = frame.reformat(format="rgb24", src_colorspace="ITU709", src_color_range="MPEG",
                         dst_color_range="JPEG", threads=1)
    plane = rgb.planes[0]
    pixels = memoryview(plane)
    def measure(x, y):
        k = y*plane.line_size + 3*x
        r,g,b = pixels[k:k+3]
        return (r+2*g+b)/4
    rails = []
    for side in (0,1):
        blocks = []
        for row in range(12):
            for col in range(side*6, side*6+6):
                x0, y0 = 24+col*sim.PITCH, 24+row*sim.PITCH
                # Nearest stored pixel centers for offsets -1/8, 0, 1/8.
                samples = [round((.5+p)*sim.PITCH-.5) for p in sim.POINTS]
                blocks.append([measure(x0+i, y0+j) for j in samples for i in samples])
        rails.append(decode(blocks, side))
    return tuple(rails)


def _transfer(count, crf, make_frame):
    import av
    enc = av.CodecContext.create("libx265", "w")
    dec = av.CodecContext.create("hevc", "r")
    enc.width = enc.height = 384
    enc.time_base, enc.framerate = Fraction(1,30), Fraction(30)
    enc.pix_fmt = "yuv420p"
    enc.color_range = enc.colorspace = enc.color_trc = enc.color_primaries = 1
    enc.thread_count = dec.thread_count = 1
    enc.options = {"preset":"ultrafast", "crf":str(crf),
                   "x265-params":"pools=none:frame-threads=1:log-level=error:repeat-headers=1:bframes=0:keyint=30"}
    for i in range(count):
        for packet in enc.encode(make_frame(av,i)):
            yield from dec.decode(packet)
    for packet in enc.encode():
        yield from dec.decode(packet)
    yield from dec.decode(None)


def experiment(run, crf=28):
    import av
    stream = []
    for i,frame in enumerate(_transfer(120,crf,lambda av,i: camera_frame(av,run[i//12],i))):
        require(frame.pts == i, "missing or reordered PTS")
        pair = read(frame)
        require(pair == sim.exact(run[i//12]), "undetected HEVC change")
        stream.append(Exposure(i,i*1000000//30,*pair))
    require(len(stream) == 120, "truncated synthetic stream")
    return dict(status="SYNTHETIC_EXPERIMENT_ONLY", pyav=av.__version__, codec="HEVC", crf=crf,
                real_capture_used=False, physical_handoff="HOLD", decoded=len(stream),
                result=sequence(stream))


if __name__ == "__main__":
    runs = sim.fixtures()
    print(json.dumps([experiment(runs[run], crf) for run in (1,2) for crf in (28,36)], indent=2))
