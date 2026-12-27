"""Recover an audited, non-flashable kernel on the build recipient's machine."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from kernel_audit import audit_kernel, require


def read(z, name, limit):
    matches = [p for p in z.infolist() if p.filename.rsplit("/", 1)[-1] == name]
    require(len(matches) == 1 and matches[0].file_size <= limit, "ambiguous or oversized " + name)
    return z.read(matches[0])


def recover(archive, key, dest, mode, expected, revision):
    require(not dest.exists(), "output exists")
    require(key.is_file() and not key.is_symlink() and not key.stat().st_mode & 0o077,
            "key must be a private file")
    with ZipFile(archive) as z:
        report = json.loads(read(z, "result.json", 1 << 20))
        require(report["revision"] == revision, "wrong orchestration commit")
        result = report["links"][mode]
        require(result["status"] == "PASS" and result["build_rc"] == 0, "build not qualified")
        require(result["static"]["sha256"] == expected, "wrong job digest")
        data = read(z, mode + ".der", 256 << 20)
        require(hashlib.sha256(data).hexdigest() == result["encrypted_sha256"], "ciphertext drift")
    with TemporaryDirectory(dir=dest.parent) as tmp:
        kernel = Path(tmp) / "kernel"
        subprocess.run(["openssl", "smime", "-decrypt", "-binary", "-inform", "DER", "-inkey",
                        key, "-out", kernel], input=data, check=True)
        require(hashlib.sha256(kernel.read_bytes()).hexdigest() == expected, "kernel digest mismatch")
        actual = audit_kernel(kernel, require_standalone=mode != "collection")
        require(actual == result["static"], "local and runner audits disagree")
        if mode == "entrylog":
            from diagnostic import verify
            require(verify(kernel, actual) == result["entrylog"], "diagnostic code drift")
        with dest.open("xb") as f:
            f.write(kernel.read_bytes())
        print(json.dumps(actual, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("key", type=Path)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--mode", choices=("standalone", "collection", "entrylog"), required=True)
    parser.add_argument("--expected", required=True, help="SHA-256 from the job log")
    parser.add_argument("--revision", required=True, help="40-character CI commit")
    recover(**vars(parser.parse_args()))
