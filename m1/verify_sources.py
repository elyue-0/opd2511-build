"""Local check with the B33 source references. Only writes into a new directory."""
import json
import sys
from pathlib import Path

from minimal import armcpu, b35, configuration, derive


def main(uni, board, xnu, cpu, out):
    out.mkdir()
    src = out / "xnu"
    driver = out / "ArmCpu"
    for repo, target, expected in [
        (xnu, src, b35.LOCK["pins"]["xnu"]["commit"]),
        (cpu, driver, json.loads((Path(__file__).resolve().parents[1] /
                                  "b36/providers.json").read_text())["ArmCpu"]["commit"]),
    ]:
        b35.run(["git", "clone", "--local", "--no-checkout", repo, target])
        b35.git(target, "checkout", "--detach", expected)
    before = b35.patch_all({"unixnu": uni, "canoe-kernel": board}, src, out)
    b35.need(before == "c7d86f9e38fd951d039dd35ab57136bcea120d8613c03f341ca746935714d012",
             "B42 input drift")
    configuration(uni, board)
    changed = derive(uni, board, src)
    result = {"source_changes": changed, "armcpu_blob": armcpu(driver)}
    (out / "derived.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print("M1_DERIVED", b35.jsonsha(result), flush=True)


if __name__ == "__main__":
    main(*(Path(s).resolve() for s in sys.argv[1:]))
