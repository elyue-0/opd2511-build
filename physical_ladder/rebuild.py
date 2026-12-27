"""Rebuild two reviewed PEs in temporary storage. No device or guest is used.

Both builds have independent debug databases. Verify each CodeView record
against its PDB. For a board release require identical complete EFI bytes.
The VM twin retains its path for loader tracing.
"""
from hashlib import sha256
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from debug_fields import verify_image
from audit import audit, check, legacy, sha
from stage_ladder import HERE, OUT, stage, coded, takes_over
from test_pair import source_check


def checked_names(work):
    labels=json.loads((work/"ids.json").read_bytes())
    check(set(labels)=={"board","virt"} and all(type(n) is int and n>>28==high
          for n,high in ((labels["board"],13),(labels["virt"],4))), "profile names")
    return labels


def verify_rebuild(source):
    check(source.parent==OUT and re.fullmatch(r"run-[A-Za-z0-9_]{8}",source.name),"archive location")
    source_check(source)
    original=audit(source)
    check(all(json.loads((source/"review.json").read_bytes())[k]==v for k,v in original.items()),"archive drift")
    with tempfile.TemporaryDirectory(dir=OUT,prefix="run-") as scratch:
        fresh=Path(scratch)
        stage(fresh,phase=coded(source),takeover=takes_over(source))
        if (source/"board-release").is_file():
            (fresh/"board-release").write_text("GenFw --zero\n")
        new,old=checked_names(fresh),checked_names(source)
        header=fresh/"Opd2511B22Pkg/Application/witness.inc"
        contents=header.read_text()
        for key,num in new.items():
            token=f"0x{num:08X}U"
            check(contents.count(token)==1,"label substitution")
            contents=contents.replace(token,f"0x{old[key]:08X}U")
        header.write_text(contents)
        (fresh/"ids.json").write_text(json.dumps(old,indent=2)+"\n")
        recipe=(HERE/"build.sh").read_text()
        body=recipe[recipe.index("export EDK2="):recipe.index("umask 077")]+recipe[recipe.index("export WORKSPACE="):]
        subprocess.run(["bash","-euc",'set -o pipefail; ws="$1"; out="$2"; umask 077\n'+body,
                        "rebuild",OUT.parents[1],fresh],env=dict(os.environ,TMPDIR=scratch),
                       check=True,stdout=subprocess.DEVNULL)
        reproduced=audit(fresh)
        result={}
        for name in ("Board","Qemu"):
            a,load_a=verify_image(source,name,legacy.BIN)
            b,load_b=verify_image(fresh,name,legacy.BIN)
            check(load_a==load_b and original["sites"][name]==reproduced["sites"][name],
                  "unexpected PE difference "+name)
            release=name=="Board" and (source/"board-release").exists()
            if release:
                check(a==b, "release is not byte reproducible")
            result[name]=dict(reviewed=sha(legacy.binary(source,name)),total_bytes=len(a),
                              codeview_differences=sum(x!=y for x,y in zip(a,b)), full_match=a==b,
                              debug_fields_cleared_sha256=sha256(load_a).hexdigest(),
                              release=release, independently_checked_pdb=True)
        return result


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive",type=Path)
    print(json.dumps(verify_rebuild(parser.parse_args().archive.resolve()),indent=2))
