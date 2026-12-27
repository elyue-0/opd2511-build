# Image4 evidence for the 26C5035r ArmVirt failure

The [later startup observation](../platform_lab/STARTUP.md) ties the missing DT property directly to both exec denials in one session.

The two guest traces reached the trust runtime with both AMFI and AppleImage4
interface pointers populated. The next recorded line reports a zero-length
external trust-cache segment. In both runs the live device tree lists only
RAMDisk under /chosen/memory-map. Continuous message-ring bytes lead from that
point through the distinct launchd and dyld rejections to the PID 1 panic in
EL1. The current experiment stays on **HOLD**.

## Reproduce offline

Run these checks in the existing WSL build-ci tree. They require Python 3.12,
cryptography (tested with 41.0.7), pyasn1 (0.4.8), the existing m1-work stock
kernel inputs and recovery evidence, and the private capture directories. The
eight unmodified inputs listed in members.json and central-index.json are
kept outside Git. The latter is a receipt of the ZIP directory, with one record
per member. The original Apple URL is pinned by the existing
[range receipt](../offline/root_contract/inventory.py) for this release.

```sh
export OPD_TRUST_MATERIALS=../round4/a06
python3 -B -m trust_inputs.review --materials "$OPD_TRUST_MATERIALS"
python3 -B -m unittest -v trust_inputs.test_review
```

In another worktree pass the original capture directory as --chain to review,
and set OPD_TRUST_CHAIN to the same directory for the tests. The CLI also
accepts --stock, --restore-cache and --code-report. It reuses the pinned
[code-signature audit](../offline/root_contract/restore_code.py) report from the
checkpoint, checking its SHA-256 and four entries in the original rtsc.
It does not repeat CMS validation or boot a guest. Exit zero means that these
observations reproduced. The report always keeps execution_authorized false.

## Signed scope

The ZIP directory has 1,801 unique names. The eight newly inspected members
total 497,376 bytes. The full IPSW was never downloaded or verified in this
check. The four apticket files are from the macOS Customer paths. Each has a
single leaf certificate, a signed set, and object measurements bound to the
matching BuildManifest identity.

| Model | Erase | Update | macOS Customer | Signed macOS objects | Signed Cryptex objects |
| --- | ---: | ---: | ---: | ---: | ---: |
| Mac17,11, k114cap | 61 | 127 | 193 | 41 | 9 |
| VirtualMac2,1, vma2macosap | 65 | 131 | 197 | 12 | 9 |

The index values are zero-based. The two Erase identities share the chosen
RestoreRamDisk and RestoreTrustCache measurements. Both mark these components
for personalization. The two customer identities omit the restore disk,
restore cache and restore kernel. Neither the object codes rdsk, rtsc and rkrn
nor the corresponding Erase or Update digest values occur in the inspected
signed sets. A global ticket for the installed OS supplies no evidence of a
personalized restore ticket. The original KernelCache IM4P matches krnl only
for Mac17,11. The guest runs a separately linked XNU fileset.

| Original component | Tag | Rows | launchd and dyld slices matched |
| --- | --- | ---: | ---: |
| RestoreTrustCache | rtsc | 1,058 | 4 of 4 |
| StaticTrustCache | trst | 18,568 | 4 of 4 |
| Ap,BaseSystemTrustCache | bstc | 1,108 | 2 of 4 |
| Cryptex1,SystemTrustCache | trcs | 144 | 0 of 4 |
| Cryptex1,AppTrustCache | trca | 87 | 0 of 4 |

The last four are v2 modules. Their complete IM4P bytes match both the
BuildManifest role and the corresponding signed object digest for each model.
Matching a CDHash is a separate observation. It never grants permission to
substitute a customer module for the recovery cache.

## What the signatures establish

The checker uses pyasn1 to require an exact DER round trip before using
cryptography to check each root self-signature, leaf signature, and original
signed SET. It checks private tags against their names, rejects duplicate
properties, and evaluates the critical Image4 role extension
1.2.840.113635.100.6.1.15 for every manifest and object. The macOS certificates
require ECID to be absent. [Apple explains the role of certificate
constraints](https://support.apple.com/en-us/guide/security/sec1f90fbad1/web).

Each root occurs twice in the locked Apple kernelcache.decompressed. The
[OpenCore published certificate](https://github.com/acidanthera/OpenCorePkg/blob/e1340b5896d29744b5693e4a92a1ed8c8b47b848/Library/OcAppleKeysLib/OcAppleKeysLib.c)
independently matches the 1,382 bytes of Apple X86 Secure Boot Root CA G1.
The Extra Content Global root has only same-archive corroboration here.

Both macOS signed sets have tstp 0x6ae59d65, or 2026-10-31 07:48:53 UTC when
interpreted as Unix seconds. The X86 root validity interval is in March 2017.
The macOS leaf intervals are in April 2023 and January 2023 respectively.
Neither validity interval covers the signed value. The Cryptex tickets omit
tstp. No independent timestamp, current certificate path, revocation status,
anti-rollback policy or native Image4 execution decision has been established.

## Boot contract

The pinned XNU startup calls trust_cache_runtime_init and then
load_static_trust_cache before lockdown. In bsd/sys/trust_caches.h the
device-tree range describes the external segment. In
[bsd/kern/kern_trustcache.c](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_trustcache.c)
the static path relies on an earlier trusted boot stage and consumes module
bytes. The dynamic interface rejects static types.
compare_static_module can compare a read-only observation to the original
trst octets. It never emits a boot segment or modifies a device tree.

The [VMA2 header](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/EXTERNAL_HEADERS/image4/coprocessor/vma2.h)
describes a personalized default environment. VirtualMac2,1 declares at least
two CPUs, 4,096 MiB and host OS 13.0.0. [Apple's hardware-model
contract](https://developer.apple.com/documentation/virtualization/vzmachardwaremodel)
requires a supported configuration on the host. A generic ArmVirt guest has no
such demonstrated binding. [Image4 execution evaluation](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/EXTERNAL_HEADERS/image4/trust_evaluation.h)
requires the actual payload. This host audit leaves the guest trust policy,
boot identity and all cache bytes untouched.
