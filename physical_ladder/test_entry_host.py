"""Exercise all worker and firmware-return values in the real B27 rewrite."""
import tempfile
from pathlib import Path
from test_phase_host import HERE, OUT, harness, frame_source


def main():
    OUT.mkdir(exist_ok=True,parents=True)
    with tempfile.TemporaryDirectory(dir=OUT,prefix="entry-") as name:
        tmp=Path(name)
        source=tmp/"return_tile.c"
        source.write_text('#define TEST_RETURN_TILE 1\n'+(HERE/"test_phase_host.c").read_text())
        (tmp/"ReturnTile.inc").write_bytes((HERE/"ReturnTile.inc").read_bytes())
        harness(tmp,source=source,frame=frame_source(phase=True))


if __name__=="__main__":
    main()
