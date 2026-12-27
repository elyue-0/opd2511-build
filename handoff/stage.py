"""Stage only the QEMU variant from locally pinned B28 and DarwinBoot sources."""
from pathlib import Path
import hashlib
import secrets
import shutil
import sys

here = Path(__file__).resolve().parent
ws = here.parents[1]
previous = ws/'b28-board-scanout-continuity-v1'
darwin = ws/'public-loader-v1/sources/darwin/DarwinBootPkg/Driver'
run = Path(sys.argv[1])
d = run/'Opd2511B22Pkg'
app = d/'Application'
app.mkdir(parents=True)
def verify(path, digest):
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError('source drift '+str(path))

verify(previous/'SHA256SUMS', '1d7bd930b23af259ce2b49d7f0dab222866fd62930cc1c0c18e89b946fd6c7a8')
for line in (previous/'SHA256SUMS').read_text().splitlines():
    digest, rel = line.split(maxsplit=1)
    if rel.startswith('./Opd2511B22Pkg/') and not Path(rel).name.startswith('Board.'):
        verify(previous/rel, digest)
        p = run/rel
        p.parent.mkdir(exist_ok=True,parents=True)
        shutil.copyfile(previous/rel,p)
for name,digest in [('BootArgs.h','1d6b172a306bf5d3fc409d22bd7e674d166e5fde92652c4135de5c79f3eddd16'),
                    ('Entry.S','bfd5ad44c9b1d2e3e8d63d3925069906b0af864877f4d078d1c559efdf2f7007')]:
    verify(darwin/name, digest)
    shutil.copyfile(darwin/name,app/name)
for name in ('RamProbe.S','probe.inc'):
    shutil.copyfile(here/name,app/name)
nonce=secrets.randbits(64)
(run/'nonce').write_text(str(nonce))
(app/'Mode.h').write_text(f'#define PROBE_NONCE 0x{nonce:016X}ULL\n#define PROBE_NEGATIVE {int(sys.argv[2])}\n')
def replace(path, old, new):
    text=path.read_text()
    if text.count(old)!=1:
        raise ValueError('anchor mismatch: '+old)
    path.write_text(text.replace(old,new))

replace(d/'Opd2511B22Pkg.dsc','  Opd2511B22Pkg/Application/Board.inf','')
replace(app/'Qemu.inf','  Stack.S','  Stack.S\n  Entry.S\n  RamProbe.S')
replace(app/'Qemu.inf','QemuEbsContinuity','QemuRamWitness')
p=app/'Common.c'
s=p.read_text()
s=s[:s.index('STATIC VOID PostHold(')] + s[s.index('STATIC BOOLEAN SnapshotReady('):]
s=s[:s.index('/* Read-only architectural counter;')] + '#include "probe.inc"\n' + s[s.index('STATIC VOID EFIAPI Worker(B22_CONTEXT *C){'):]
p.write_text(s)
replace(p, 'if(!Trace("DWELL_BEGIN")||Bs->Stall(10000000U)', 'if(!ReserveProbe(C)||!Trace("DWELL_BEGIN")||Bs->Stall(3000000U)')
replace(p, 'Line(L"B28_QEMU_ONLY");','Line(L"QEMU_RAM_PROBE_ONLY");')
replace(p, ''' if(C->Bs->ExitBootServices(C->Image,C->Map.Key)!=EFI_SUCCESS)PostHold("HOLD EBS_FAILED");
 if(!Trace("EBS_SUCCESS"))PostHold("HOLD EBS_TRACE");''',''' {
  volatile UINT64 *R=RAM(C);
  EFI_STATUS Status;
  UINTN Key=PROBE_NEGATIVE ? ~C->Map.Key : C->Map.Key;
  R[10]=C->MapHash;R[11]=C->Map.Key;R[12]=Key;
  Stage(R,2);
  Status=C->Bs->ExitBootServices(C->Image,Key);
  R[7]=Status;
  Stage(R,3);
  if(Status!=EFI_SUCCESS||PROBE_NEGATIVE)Stop();
 }''')
