"""Read one local, digest-bound MP4/MOV in presentation order. No device I/O."""
import argparse
from contextlib import contextmanager
from fractions import Fraction
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re

from entry_optical import sequence as seq
from telemetry.decode import require


def _closed_io(*_):
    raise ValueError("external video references are forbidden")


def _metadata(frame):
    size = frame.width, frame.height
    require(0 < size[0] * size[1] <= 8192*4320 and max(size) <= 8192, "video dimensions")
    require(not frame.interlaced_frame and not frame.is_corrupt and not frame.decode_error_flags,
            "interlaced or corrupted frame")
    require(frame.format.name in ("yuv420p", "yuvj420p") and frame.colorspace in (1,5,6)
            and frame.color_range in (1,2) and frame.color_trc in (1,2,6,13)
            and frame.color_primaries in (1,2,5,6), "need SDR 8-bit 4:2:0 with tagged range and matrix")
    return dict(width=size[0], height=size[1], layout=frame.format.name,
                matrix=frame.colorspace, transfer=frame.color_trc,
                primaries=frame.color_primaries, range=frame.color_range,
                display_rotation_ignored=frame.rotation)


def _raster(frame, *, digest):
    """Decode native-resolution RGB, retaining the recorded orientation."""
    rgb = frame.reformat(format="rgb24", src_colorspace="ITU709" if frame.colorspace==1 else "ITU601",
                         src_color_range="MPEG" if frame.color_range==1 else "JPEG",
                         dst_color_range="JPEG", threads=1)
    plane, = rgb.planes
    w,h,stride = rgb.width,rgb.height,plane.line_size
    require((w,h) == (frame.width,frame.height) and stride >= w*3, "RGB geometry")
    pixels = memoryview(plane)
    def sample(x,y):
        i = y*stride + 3*x
        return pixels[i:i+3]
    value = None
    if digest:
        # Exclude FFmpeg row padding from the canonical decoded-raster digest.
        hasher = sha256()
        for y in range(h):
            hasher.update(pixels[y*stride:y*stride+3*w])
        value = hasher.hexdigest()
    return (w,h,sample), value


@contextmanager
def _stream(src):
    try:
        import av
    except ImportError as exc:
        raise ValueError("PyAV is required for MP4/MOV (tested with av 19.1.0)") from exc
    options = {"protocol_whitelist":"file", "enable_drefs":"0", "fflags":"-genpts"}
    with av.open(src, "r", format="mov", container_options=options, io_open=_closed_io) as video:
        require(len(video.streams.video) == 1, "one video stream required")
        stream = video.streams.video[0]
        require(stream.codec_context.name in ("h264","hevc"), "expected AVC or HEVC")
        require(0 < stream.codec_context.width*stream.codec_context.height <= 8192*4320, "unreasonable stream dimensions")
        stream.codec_context.thread_count = 2
        tb = Fraction(stream.time_base)
        require(tb > 0, "invalid time scale")
        yield video, stream, tb, av


def _frames(video, stream, tb):
    previous = None
    for index, frame in enumerate(video.decode(stream)):
        require(index < 36000 and frame.pts is not None and frame.time_base == tb,
                "missing original frame PTS, changed time scale or excessive frame count")
        require(previous is None or frame.pts > previous, "non-increasing presentation order")
        previous = frame.pts
        yield index, frame


def _measure(src, quad, interval, profile):
    with _stream(src) as (video, stream, tb, av):
        frames, runs = [], []
        info = None
        index = -1
        for index, frame in _frames(video, stream, tb):
            if interval and index < interval[0]:
                continue
            meta = _metadata(frame)
            if info is None:
                info = meta
            require(info == meta, "changing video format or geometry")
            raster, digest = _raster(frame, digest=interval is not None)
            view = seq.oriented(*raster,quad)
            if interval:
                try:
                    reading = seq.read_marker(*view,profile)
                except ValueError as exc:
                    raise ValueError(f"frame {index} at PTS {frame.pts} rejected: {exc}") from exc
                frames.append(seq.Exposure(index,frame.pts,digest,reading))
                if index == interval[1]:
                    break
            else:
                try:
                    marker = seq.locate(*view)
                except ValueError:
                    marker = "other"
                if not runs or marker != runs[-1]["marker"]:
                    runs.append(dict(marker=marker,first_frame=index,first_pts=frame.pts))
                runs[-1].update(last_frame=index,last_pts=frame.pts)
        require(info and index >= 0, "no selected frames")
        meta = dict(codec=stream.codec_context.name, stream_index=stream.index, video=info,
                    time_base=str(tb), quad=list(quad), pyav=av.__version__,
                    libraries=av.library_versions)
        if interval:
            require(index == interval[1], "end of video before requested interval")
            return meta | seq.summarize(frames, tb, profile)
        return seq.NO_CLAIM | meta | dict(status="LOCATOR_ONLY", runs=runs, frames_seen=index+1,
            scope="Only coarse corner colors and timestamps. No payload, identity or CRC decision.")


@contextmanager
def _original(path, digest):
    path = Path(path)
    require(not path.is_symlink() and path.is_file() and path.suffix.lower() in (".mp4",".mov"),
            "expected a regular local MP4 or MOV file")
    require(0 < path.stat().st_size <= (16 << 30), "video file size")
    require(isinstance(digest,str) and re.fullmatch("[a-fA-F0-9]{64}",digest), "bad video digest")
    with path.open("rb") as src:
        require(file_digest(src,"sha256").hexdigest() == digest.lower(), "video digest mismatch")
        src.seek(0)
        yield src
    with path.open("rb") as src:
        require(file_digest(src,"sha256").hexdigest() == digest.lower(), "video changed during inspection")


def single_frame(path, digest, frame_index):
    """One presentation frame for non-chronological diagnostics only."""
    require(type(frame_index) is int and 0 <= frame_index < 36000, "frame index")
    with _original(path, digest) as src, _stream(src) as (container, stream, tb, av):
        for index, frame in _frames(container, stream, tb):
            if index != frame_index:
                continue
            info = _metadata(frame)
            raster, raster_hash = _raster(frame, digest=True)
            return raster, dict(source_sha256=digest.lower(), video=info,
                codec=stream.codec_context.name, time_base=str(tb), frame=index, pts=frame.pts,
                rgb_sha256=raster_hash, pyav=av.__version__, libraries=av.library_versions)
        raise ValueError("frame past end of video")


def inspect(path, digest, quad, *, interval=None, profile=None):
    if interval is not None:
        require(len(interval)==2 and all(type(i) is int for i in interval)
                and 0 <= interval[0] < interval[1] < min(36000,interval[0]+600), "invalid frame range")
        require(profile is not None, "missing independently reviewed board profile")
    with _original(path, digest) as src:
        result = _measure(src, quad, interval, profile)
    return result | dict(source_sha256=digest.lower())


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("video", type=Path)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--candidate", choices=tuple(seq.CANDIDATES), required=True)
    cli.add_argument("--quad", required=True, type=float, nargs=8,
                     help="outer corners clockwise from blue in original stored raster")
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--locate", action="store_true")
    mode.add_argument("--interval", nargs=2, type=int, metavar=("FIRST","LAST"),
                      help="inclusive zero-based decoded frame indices")
    args = cli.parse_args()
    try:
        profile = seq.reviewed(args.candidate)
        result = inspect(args.video, args.sha256, args.quad, interval=args.interval, profile=profile)
    except (ValueError,OSError,EOFError,OverflowError) as exc:
        cli.error(str(exc))
    if args.locate:
        result["declared_candidate_only"] = args.candidate
    print(json.dumps(result,indent=2))
    return 3 if args.locate else 0


if __name__ == "__main__":
    raise SystemExit(main())
