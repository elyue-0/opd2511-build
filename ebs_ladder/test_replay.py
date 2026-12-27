"""Negative controls on temporary, rehashed copies of the captured evidence."""
import json
from pathlib import Path
import shutil
import sys
import tempfile

from replay import OUT, PIXELS, command, sha, verify, verify_all


def controls(root):
    verify_all(root)
    for case,file,offset,reason in (
        ("normal/0","violet.end.bgrx",PIXELS[0],"violet.end unexpected write set"),
        ("normal/0","exit.bgrx",PIXELS[6]+3,"exit unexpected write set"),
        ("normal/0","returned.bgrx",0,"returned unexpected write set"),
        ("normal/0","mapped.bin",8,"final map signature"),
        ("normal/0","cyan.begin.bin",34*8,"cyan gate"),
        ("normal/1","rejected.bgrx",PIXELS[6],"rejected unexpected write set"),
        ("normal/1","exit.bin",27*8,"EBS ABI"),
        ("partial-violet/0","violet.end.count",0,"violet readback"),
        ("partial-violet/0","restored.bgrx",PIXELS[6],"restored unexpected write set"),
        ("partial-cyan/0","parked.bgrx",PIXELS[23],"parked unexpected write set"),
    ):
        with tempfile.TemporaryDirectory(dir=OUT) as tmp:
            src,dst=root/case,Path(tmp)/case
            dst.mkdir(parents=True)
            info=json.loads((src/"result.json").read_text())
            header=Path("Opd2511B22Pkg/Application/Mode.h")
            (dst/header).parent.mkdir(parents=True)
            for name in (*info["files"],header):
                shutil.copyfile(src/name,dst/name)
            (dst/"args.json").write_text(json.dumps(command(dst,debug=True)))
            def flip(path,pos):
                raw=bytearray(path.read_bytes())
                raw[pos]^=1
                path.write_bytes(raw)
            flip(dst/file,offset)
            if file.endswith(".bgrx") and offset%4!=3:
                # Both raw sources agree on the bad pixel.
                flip((dst/file).with_suffix(".ppm"),len(b"P6\n800 600\n255\n")+3*(offset//4)+2)
            info["files"]={k:sha(dst/k) for k in info["files"]}
            (dst/"result.json").write_text(json.dumps(info))
            try:
                verify(dst)
            except ValueError as exc:
                if str(exc)!=reason:
                    raise
            else:
                raise ValueError("accepted "+file)
            print("rejected",case,file,reason)


if __name__=="__main__":
    controls(Path(sys.argv[1]).resolve())
