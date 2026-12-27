"""Exercise both the original and the phase-coded frame core on the host only."""
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from ebs_ladder.test_host import harness, OUT
from physical_ladder.stage_ladder import FRAME, frame_source


def main():
    if frame_source(phase=False) != FRAME.read_text():
        raise ValueError("legacy frame changed")
    OUT.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=OUT, prefix="legacy-") as tmp:
        harness(Path(tmp))
    with tempfile.TemporaryDirectory(dir=OUT, prefix="phase-") as tmp:
        harness(Path(tmp), source=HERE/"test_phase_host.c", frame=frame_source(phase=True))


if __name__ == "__main__":
    main()
