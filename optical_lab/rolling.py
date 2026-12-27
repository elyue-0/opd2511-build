"""Synthetic LAB1 temporal sampling. No camera, decoded media, images or board access."""
from collections import Counter
from itertools import product
import json

from . import reader, synthetic as sim

HZ = 60_000
MS = HZ // 1000
PHASES = 50


def sample(old, new, dt, exposure, sweep, axis, decode=reader.quantize):
    """Integrate a rectangular shutter around dt for each point, in 1/60000 s.

    sweep is the effective relative timing across the 96-pixel tile. A nonzero
    slope can come from camera readout, panel scanout, or both. Use one linear
    axis at a time, never inferred from a real device. The first and last tile
    rows use the same interpolation as the other ten, including the STOP pair.
    """
    reader.require(axis in ("x", "y") and exposure > 0, "invalid synthetic shutter")
    # Samples span (cell+1/2)+[-1/8,0,1/8] cells. Three equally timed
    # points on the orthogonal axis complete the nine samples per cell.
    luma = []
    for cell in range(12):
        weights = [min(1, max(0, .5+(dt+sweep*(8*cell+p-48)/96)/exposure))
                   for p in (3,4,5)]
        luma.append([[24+206*(a+(b-a)*w) for w in weights]*3
                     for a,b in product((0,1), repeat=2)])
    def lane(s):
        points = [luma[x if axis == "x" else y][2*old[y][x]+new[y][x]]
                  for y in range(12) for x in range(6*s,6*s+6)]
        return decode(points,s)
    return lane(0), lane(1)


def _profile(tiles, fps, hold_ms, exposure_ms, sweep_ms, axis, *, exact, decode, sequence):
    """Count complete timelines, retaining the first cause of rejection per phase."""
    reader.require(fps in (30,60) and hold_ms in (400,401) and exposure_ms in (1,4,8,12)
                   and sweep_ms in (-4,0,4) and axis in ("x","y"), "outside planned sweep")
    period, hold, width, skew = HZ//fps, hold_ms*MS, exposure_ms*MS, sweep_ms*MS
    truth = [exact(t) for t in tiles]
    ref = sequence(sim.timeline(truth))["records"]
    rejected, splits = Counter(), Counter()
    accepted = []

    def exposures(offset):
        for i,t in enumerate(range(offset, len(tiles)*hold, period)):
            edge = (t+hold//2)//hold
            dt = t-edge*hold
            if 0 < edge < len(tiles) and 2*abs(dt) < width+abs(skew):
                pair = sample(tiles[edge-1],tiles[edge],dt,width,skew,axis,decode)
                # Compare to truth only after both lanes return. A wrong
                # positive must fail the test instead of becoming a reject.
                if any(r not in (truth[edge-1][s], truth[edge][s]) for s,r in enumerate(pair)):
                    raise AssertionError("undetected synthetic rail change")
            else:
                # All exposure samples are wholly inside this plateau.
                pair = truth[t//hold]
            yield reader.Exposure(i,t*1_000_000//HZ,*pair)

    for phase in range(PHASES):
        try:
            decoded = sequence(exposures(phase*period//PHASES))
        except ValueError as exc:
            rejected[str(exc)] += 1
            continue
        if decoded["records"] != ref or decoded["physical_handoff"] != "HOLD":
            raise AssertionError("unexpected accepted synthetic records")
        accepted.append(phase)
        splits[decoded["split_exposures"]] += 1
    return dict(fps=fps, hold_ms=hold_ms, exposure_ms=exposure_ms, sweep_ms=sweep_ms, axis=axis,
                read=len(accepted), phase_indices_read=accepted, first_rejections=dict(rejected),
                split_count_histogram=dict(splits))


def profile(tiles, fps, hold_ms, exposure_ms, sweep_ms, axis):
    return _profile(tiles,fps,hold_ms,exposure_ms,sweep_ms,axis,
                    exact=sim.exact,decode=reader.quantize,sequence=reader.sequence)


def experiment(fixtures, run_profile=profile):
    rows = []
    for run,tiles in fixtures.items():
        for args in product((30,60), (400,401), (1,4,8,12), (-4,0,4), ("x","y")):
            rows.append(dict(run=run, **run_profile(tiles,*args)))
    return dict(status="SYNTHETIC_EXPERIMENT_ONLY", physical_handoff="HOLD",
                real_capture_used=False, boot_demonstrated=False, phases_per_point=PHASES,
                ticks_per_second=HZ, sequences=len(rows)*PHASES, read=sum(r["read"] for r in rows),
                undetected_accepted_changes=0, profiles=rows)


if __name__ == "__main__":
    print(json.dumps(experiment(sim.fixtures()), indent=2))
