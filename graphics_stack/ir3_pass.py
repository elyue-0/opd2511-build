"""Use only the pinned C pass from mesa-a8xx. Leave the Mesa build and tree intact."""
from pathlib import Path
import subprocess
import tempfile

from locks import require, sha, verified

REV = "12821ca8b24ce73929d1df7d1c84206568437843"
PATCHES = {
    "0013-nir-add-a-pass-that-turns-small-constant-table-looku.patch":
        "ff163fa32cd0c770804121edc88cd8460be3f1f97b20b4c225fa780186a6c2ee",
    "0015-nir-lower_small_const_arrays-handle-tables-that-are-.patch":
        "741a850fff681752fafc425fc9b7e4e9c8d7b0da82bbb7ea660634372e4cd959",
}
UNIT = "src/compiler/nir/nir_lower_small_const_arrays.c"
PASS_SHA = "7425ccebc8ec616c46af9d38256ead805d57c022b3ef98e488b98e1fecd87d5e"
DECL = b"bool nir_lower_small_const_arrays(nir_shader *shader, unsigned max_len);"
TAG = b"air-to-nir-v35-opd2511-gen8-checked-"
REVISION = TAG + b"sc15-"


def extract(patches):
    data = [verified(patches / name, digest) for name, digest in PATCHES.items()]
    require(b"+" + DECL in data[0].splitlines(), "NIR declaration drift")
    with tempfile.TemporaryDirectory(dir="/tmp") as temp:
        env = {"PATH": "/usr/bin:/bin", "HOME": temp, "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_CEILING_DIRECTORIES": str(Path(temp).parent)}
        for patch in data:
            subprocess.run(["git", "apply", "--no-index", "--include=" + UNIT, "-"],
                           input=patch, cwd=temp, env=env, check=True, timeout=10)
        return verified(Path(temp) / UNIT, PASS_SHA)


def stage_pass(staged, patches):
    code = extract(patches)
    pipeline = Path("src/ir3_pipeline.cpp")
    cabi = Path("src/air_to_nir_cabi.cpp")
    anchor = b'#include "air_to_nir_internal.hpp"\n'
    require(staged[pipeline].count(anchor) == 1 and
            staged[pipeline].count(b"nir_lower_small_const_arrays(nir, 16);") == 1,
            "NIR pipeline contract")
    require(staged[cabi].count(TAG) == 4 and REVISION not in staged[cabi], "AIR revision contract")
    staged[cabi] = staged[cabi].replace(TAG, REVISION)
    staged[pipeline] = staged[pipeline].replace(anchor, anchor + b'extern "C" ' + DECL + b"\n")
    staged[Path("src") / Path(UNIT).name] = code
    return dict(repo="joonhoekim/mesa-a8xx", revision=REV, patches=PATCHES, unit=UNIT, sha256=sha(code))
