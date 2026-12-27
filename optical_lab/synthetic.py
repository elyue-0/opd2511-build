"""In-memory photometric stress fixtures. Generates no image and reads no real observation."""
from dataclasses import dataclass
from functools import lru_cache
import math
from pathlib import Path
import subprocess
import tempfile

from .reader import Exposure, join, quantize, rail, require, sequence

HERE = Path(__file__).resolve().parent
PITCH = 28  # simulated camera pixels per eight panel pixels
POINTS = (-.125, 0., .125)


def fixtures():
    """Build the freestanding component and run only the sanitized host executable."""
    with tempfile.TemporaryDirectory() as temp:
        d = Path(temp)
        common = ["clang-22", "-std=c11", "-Wall", "-Wextra", "-Werror"]
        subprocess.run([*common, "--target=arm64e-apple-macos26", "-ffreestanding", "-mgeneral-regs-only",
                        "-fno-builtin", "-fno-stack-protector", "-Oz", "-c", HERE/"lab.c", "-o", d/"lab.o"],
                       check=True)
        nm = lambda *opts: subprocess.check_output(["llvm-nm-22", *opts, d/"lab.o"], text=True).strip()
        require(not nm("-u") and nm("-g", "-j") == "_lab_fixture", "unexpected freestanding symbols")
        subprocess.run([*common, "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                        HERE/"lab.c", HERE/"fixture.c", "-o", d/"fixture"], check=True)
        lines = subprocess.check_output([d/"fixture"], text=True).splitlines()
    result = {1: [], 2: []}
    for line in lines:
        tag, number, ordinal, bits = line.split()
        run = result[int(number)]
        require(tag == "SYNTHETIC" and int(ordinal) == len(run) and len(bits) == 144 and
                set(bits) == {"0", "1"}, "fixture envelope")
        run.append(tuple(tuple(map(int, bits[i:i+12])) for i in range(0, 144, 12)))
    require(len(result[1]) == len(result[2]) == 10, "fixture count")
    return result


def exact(tile):
    return tuple(rail([v for row in tile for v in row[6*s:6*s+6]], s) for s in (0, 1))


@dataclass(frozen=True)
class Model:
    name: str
    black: tuple = (24, 24, 24)
    white: tuple = (230, 230, 230)
    sigma_px: float = 0
    shift_px: tuple = (0, 0)
    noise: int = 0
    ramp: int = 0
    half_bias: int = 0
    motion_px: int = 0


MODELS = (
    Model("ideal"),
    Model("raised floor", (150,130,120), (244,238,244), 2.5, (2,-1), 3, 8, 4, 1),
    Model("opposite half offsets", (50,55,45), (185,190,180), 3, (2,2), 4, 16, 25, 1),
    Model("red channel saturated", (125,100,105), (270,242,235), 2, (1,-2), 2, 5, 0, 1),
    Model("collapsed contrast", (120,120,120), (180,180,180)),
    Model("strong defocus", sigma_px=10),
    Model("half-cell displacement", shift_px=(14,0)),
)


@lru_cache(maxsize=64)
def footprint(sigma_px, dx, dy):
    """Separable Gaussian integration over all twelve square cells per axis."""
    def axis(shift):
        positions = []
        for cell in range(12):
            for offset in POINTS:
                center = cell+.5+offset+shift/PITCH
                if sigma_px:
                    z = PITCH/(math.sqrt(2)*sigma_px)
                    cdf = [.5*(1+math.erf((i-center)*z)) for i in range(13)]
                    positions.append(tuple((i, b-a) for i, (a, b) in enumerate(zip(cdf, cdf[1:]))
                                           if b-a > 1e-10))
                else:
                    positions.append(((int(center), 1.),) if 0 <= center < 12 else ())
        return positions
    wx, wy = axis(dx), axis(dy)
    return tuple(tuple((12*y+x, a*b) for x,a in sx for y,b in sy) for sy in wy for sx in wx)


def samples(tile, model, frame):
    """Camera-domain centers only. Unknown surrounding pixels use neutral 50% intensity."""
    dx, dy = model.shift_px
    dx += ((frame % 3)-1)*model.motion_px
    dy += ((frame//3 % 3)-1)*model.motion_px
    weights = footprint(model.sigma_px, dx, dy)
    scene = [v-.5 for row in tile for v in row]
    rails = [[[] for _ in range(72)] for _ in range(2)]
    rgb = tuple(zip(model.black, model.white))
    for i, links in enumerate(weights):
        y, x = divmod(i, 36)
        side = x//18
        gray = .5 + sum(scene[k]*v for k,v in links)
        gradient = model.ramp*(y/35-.5) + (2*side-1)*model.half_bias
        # Deterministic bounded synthetic sensor noise. No random reseeding or image correction.
        error = ((i*37 + frame*59 + i*frame*13) % (2*model.noise+1)) - model.noise
        r,g,b = (min(255, max(0, round(lo+(hi-lo)*gray+gradient+error))) for lo,hi in rgb)
        rails[side][y//3*6+(x//3 % 6)].append((r+2*g+b)/4)
    return rails


def read(tile, model, frame):
    a, b = samples(tile, model, frame)
    return quantize(a, 0), quantize(b, 1)


def timeline(rails, *, split=False, repeats=12):
    frames = []
    def push(pair):
        i = len(frames)
        frames.append(Exposure(i, i*1000000//30, *pair))
    for i,pair in enumerate(rails):
        if i and split:
            push((rails[i-1][0], pair[1]) if i%2 else (pair[0], rails[i-1][1]))
        for _ in range(repeats):
            push(pair)
    return frames


def evaluate(run, model, *, repeats=12):
    stream, errors = [], {}
    for k,tile in enumerate(run):
        truth = exact(tile)
        for j in range(repeats):
            i = k*repeats+j
            try:
                pair = read(tile, model, i)
                join(*pair)
            except ValueError as exc:
                errors[str(exc)] = errors.get(str(exc), 0) + 1
                continue
            # Ground truth is only consulted after the decoder returned its decision.
            require(pair == truth, "undetected synthetic corruption")
            stream.append(Exposure(i, i*1000000//30, *pair))
    complete = False
    if not errors and repeats >= 10:
        complete = sequence(stream)["status"] == "SYNTHETIC_EXPERIMENT_ONLY"
    return dict(scenario=model.name, samples=repeats*len(run), read=len(stream),
                complete=complete, rejected=errors, undetected_corruptions=0)
