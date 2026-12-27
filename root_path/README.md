# Restore root and PID 1

The saved 26C5035r runs stop while loading `/sbin/launchd`. The mounted
root supplies every absolute non-weak Mach-O dependency found in that file's
transitive graph. Both captures contain the AMFI failures for launchd and
dyld and terminate at EL1. Resolving a path on the host cannot authorize a
guest process.

## Reproduce

Run in the original WSL build-ci checkout. The Noble reader packages,
original restore image, cache, and captures remain outside Git. No privileged
mount, network, runner, or guest is needed. The reader opens only the pinned
regular APFS file in read-only mode. The existing CMS helper uses short-lived
private temporary files for the verification inputs.

```sh
cache=../m1-work/restore-inputs-jMztvhRm/141-22079-021.dmg.trustcache
python3 -B -m root_path --restore-cache "$cache"
python3 -B -m unittest -v root_path.test_root
```

If the capture directory moved, supply `--captures /path/to/chain` to the
CLI and `OPD_ROOT_PATH_CAPTURES=/path/to/chain` for the tests. The CLI accepts
`--image` for an identical private, mode 0400 copy. The tests skip fixture
checks when the corresponding inputs are absent. Use `--details` to include
path-by-path imports, signatures checked, missing external metadata, and
cache matches. No executable bytes, CDHashes or cache payloads are emitted.

With the separate `trust_inputs` reader and four original customer cache
files, compare membership under each declared role. These are independent
read-only comparisons, with matching CDHash and hash type. No cache is
created, patched or loaded. Ticket validation belongs to `trust_inputs`.

```sh
python3 -B -m root_path --restore-cache "$cache" --compare-caches ../round4/a06 --details
```

## Measurements

The [APFS structures](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf)
resolve from the selected XID 8 checkpoint through a single-entry container
object map to the volume superblock at block 1319. Volume
`0523ef47-5136-4374-9186-0a14fcbb735f` has role 0, no group, and a zero
root-to-XID field. The RAM disk contains 94,208 blocks of 4 KiB. Both
captures show `offline-apfs-load=1 rd=md0`, a matching RAMDisk tuple,
successful md0s1 and devfs mounts, and two PID 1 signature failures. They
use the same 19.2 MHz counter. One asks for a 24 MHz software timebase.

All 215 executable files examined use decmpfs type 4. The system version
and nine LaunchDaemon plists use the inline literal form of type 9. Slots
for both types were populated at the interrupt, mount return and launchd
fallback. Slot registration alone does not establish a successful decode.
The typed header follows [XNU decmpfs.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/decmpfs.h).

| Graph starting points | Files | Slices | Primary code pages | Restore | Static | BaseSystem | System cryptex | App cryptex |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| launchd, non-weak edges only | 57 | 114 | 3,133 | 114 | 10 | 5 | 3 | 0 |
| launchd, including available weak paths | 60 | 120 | 3,482 | 120 | 10 | 5 | 3 | 0 |
| Above plus xpcproxy and non-disabled daemon programs | 215 | 430 | 37,144 | 430 | 22 | 11 | 3 | 0 |

Columns count primary directories per cache. Only 10 of the 114 non-weak
slices occur in any compared customer cache. For the recovery environment
the original RestoreTrustCache has all 114. Testing just launchd and dyld
against the static system cache would miss the other dependencies. The two
alternate SHA-256 directories of libxar are checked separately against
their pages and the original recovery cache, bringing the broader set to
432 directory matches. OpenSSL verifies the detached CMS against each
primary directory and the pinned Apple path. Revocation, the alternate
directory's CMS binding, and guest acceptance remain outside this check.

The weak dependency on `/usr/lib/libobjc-env.dylib` is absent. The optional
Combine framework's two resource slots lack external CodeResources files
at the inspected paths. The broader graph has 65 absent weak paths and
42 Info.plist plus 146 CodeResources slots without external files.
The strong-only graph has no such gaps. A missing weak path is counted
separately, and a subsequent required reference to it fails. Load commands
are examined for both subtypes. Runtime dlopen requests, symbol binding,
the disabled locate script, and actual daemon execution remain untested.

The two RunAtLoad entries name kernelmanagerd and restored_external.
This image is a restore environment. The upstream [Iceland storage implementation](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/package/IcelandSourceStorage.cpp)
expects separate OS, SystemOS and App images with distinct UUIDs, plus
persistent storage. Those inputs and their trust roles cannot be inferred
from the restore image. No physical UFS operation is admitted here.
