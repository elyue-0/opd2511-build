"""Keep the third-party provider outside the reusable XNU build cache."""
import json
import os
from pathlib import Path
import subprocess
import sys
from cache import digest
from minimal import HERE, b35

PATHS = ("refer/corecrypto-2023", "build/corecrypto-2023")


def prepare(root, command):
    uni = root / "unixnu"
    hold = root.parent / "local-provider"
    if command == "detach":
        hold.mkdir()
        for path in PATHS:
            (uni / path).rename(hold / path.split("/")[0])
    elif command == "attach":
        for path in PATHS:
            (hold / path.split("/")[0]).rename(uni / path)
    elif command == "rebuild":
        pins = json.loads((HERE.parent / "b36/providers.json").read_text())
        key = "corecrypto-2023"
        b35.LOCK["pins"][key] = pins[key]
        b35.checkout(uni / "refer", key)
        env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "DEVELOPER_DIR") if k in os.environ}
        env.update(b35.config_for(uni, root / "board"), ZERO_AR_DATE="1", LC_ALL="C",
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        for flags in ([], ["--namespace"]):
            subprocess.run([sys.executable, uni / "scripts/build-corecrypto-14.py", *flags],
                           cwd=uni, env=env, check=True)
    else:
        raise ValueError(command)
    if command != "detach":
        providers = json.loads((root / "b36-result.json").read_text())["providers"]
        item = providers["corecrypto-namespace"]
        archive = uni / item["path"]
        b35.need(item["status"] == "PASS" and archive.is_file(), "provider missing")
        report = json.loads((uni / PATHS[1] / "build-report-namespaced.json").read_text())
        b35.need(report["failures"] == 0 and digest(archive) == report["archive_sha256"], "provider drift")
        print("M1_LOCAL_PROVIDER", command, digest(archive), flush=True)


if __name__ == "__main__":
    prepare(Path(sys.argv[1]).resolve(), sys.argv[2])
