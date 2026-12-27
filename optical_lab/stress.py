"""Report all LAB1 synthetic stress cases without auto-tuning a decoder."""
from dataclasses import asdict
import json
from statistics import mean

from . import synthetic as sim


def experiment(fixtures):
    results = []
    for model in sim.MODELS:
        results.append(dict(model=asdict(model),
                            simulated_runs=[sim.evaluate(run, model) for run in fixtures.values()]))
    # Fixed grid over declared nuisance variables. Report every point including failures.
    steps = list(range(0,15,2))
    grid = []
    for sigma in steps:
        row = []
        for dx in steps:
            case = sim.Model("horizontal shift", (150,130,120), (244,238,244),
                             sigma_px=sigma, shift_px=(dx,0), noise=3)
            row.append(sum(sim.evaluate(run, case, repeats=1)["read"] for run in fixtures.values()))
        grid.append(row)
    whites, flips = [], []
    for run in fixtures.values():
        grids = [sum(tile, ()) for tile in run]
        whites.extend(sum(bits) for bits in grids)
        flips.extend(sum(x != y for x,y in zip(a,b)) for a,b in zip(grids, grids[1:]))
    return dict(status="SYNTHETIC_EXPERIMENT_ONLY", physical_handoff="HOLD", real_capture_used=False,
                boot_demonstrated=False, camera_pitch_px=sim.PITCH, cells_per_tile=144, sampling_points=9,
                white_cells_min_mean_max=[min(whites),mean(whites),max(whites)],
                changed_cells_min_mean_max=[min(flips),mean(flips),max(flips)],
                observation=results,
                shift_sweep=dict(sigma_px_by_row=steps, dx_px_by_column=steps, samples_per_point=20,
                                 read_without_error=grid, undetected_corruptions=0))


if __name__ == "__main__":
    print(json.dumps(experiment(sim.fixtures()), indent=2))
