"""Negative controls on disposable copies of a saved QEMU firmware run."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile

from verify_saved import verify


def reject(folder, kernel, sha256, file, change, reason):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for src in folder.iterdir():
            if src.is_file() and not src.is_symlink():
                shutil.copyfile(src, work/src.name)
        path = work/file
        obj = json.loads(path.read_text())
        change(obj)
        path.write_text(json.dumps(obj))
        if file != "result.json":
            # Exercise semantic checks even if the enclosing file digest agrees.
            report = work/"result.json"
            top = json.loads(report.read_text())
            top["files"][file] = hashlib.sha256(path.read_bytes()).hexdigest()
            report.write_text(json.dumps(top))
        try:
            verify(work, kernel, sha256)
        except ValueError as exc:
            if str(exc) != reason:
                raise
        else:
            raise ValueError("accepted false evidence in "+file)
        print("rejected", file, reason)


def run(folder, kernel, sha256):
    def promote_entry(doc):
        doc["status"] = doc.pop("entry_status")

    verify(folder, kernel, sha256)
    for file, change, reason in (
        ("result.json", promote_entry, "firmware continuation scope"),
        ("result.json", lambda d: d.update(uefi_used=False), "firmware continuation scope"),
        ("result.json", lambda d: d.update(status="PASS"), "continuation result drift"),
        ("sync_sp0.json", lambda d: d.update(ESR_EL1="0x0"), "fault mismatch"),
        ("_panic.json", lambda d: d.update(ESR_EL1="0x0"), "different data abort"),
    ):
        reject(folder, kernel, sha256, file, change, reason)


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder",type=Path)
    p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--sha256",required=True)
    a=p.parse_args()
    run(a.folder,a.kernel,a.sha256)
