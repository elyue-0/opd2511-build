# Apple build inputs and recovery

## Recover the historical reports

Run from the checkout root with Python 3.11 or newer.

```sh
python3 -B -m build_replay.receipts \
  --evidence /mnt/e/OPD2511/evidence --supplement ../round4/a12/runner
python3 -B -m build_replay.catalog
```

The first command requires six intact ZIPs named `{link,prelink,peripherals}-<run>.zip`.
A second directory can supply absent ZIPs. An invalid or redirected primary file fails.
All paths are local. The two commands read no private keys and contact no services.
The second command additionally needs the already available local kernels, pre-CTF
input and source snapshots described in the [catalog](README.md).

[artifacts.json](artifacts.json) records selected fields from GitHub's run-artifact
API for repository 1513029916, branch `codex/opd2511-m1`, both attempts numbered 1.
The digest is over the complete ZIP bytes before opening any member. Preserve those
bytes when copying an artifact. Repacking an extracted tree changes this digest.

| Run and job | Link artifact | Prelink artifact | Peripheral artifact | Earliest reported expiry, UTC |
| --- | ---: | ---: | ---: | --- |
| [52076903323](https://github.com/elyue-0/opd2511-build/actions/runs/52076903323/job/161024293261) | 17963556832 | 17962954158 | 17963353327 | 2027-01-03 07:59:27 |
| [52109868284](https://github.com/elyue-0/opd2511-build/actions/runs/52109868284/job/161130136028) | 17976693560 | 17976313709 | 17976518010 | 2027-01-03 12:51:14 |

The frozen workflow sets seven days per upload. The server snapshot records individual
expiry times. Expiry is a risk to retrieving a missing ZIP. It does not invalidate a
verified local copy. The [GitHub artifact API](https://docs.github.com/en/rest/actions/artifacts)
provides the artifact ID, run, digest and expiry. A download redirect lasts one minute.
Request a fresh redirect after timeout. HTTP 410 means that archive is gone. Reuse the
verified local file when present. Preserve no temporary download URL or credential.
[Repository read access and sign-in](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts)
are required. Recheck every artifact ID against the exact attempt, branch, repository,
revision, byte count and digest before accepting any replacement.

The ordinary run supplies two kernel receipts and the diagnostic run supplies three.
Each prelink ZIP must contain the identical same-run link report and its own encrypted
collection input. The ordinary collection and standalone metadata, including pre-CTF
hashes, agree across runs. The four independent board reports agree on source, size,
exports and imports. Their command and object digests differ in all four cases.
The GPU and Wi-Fi logs contain different temporary directories. Comparing reports
cannot establish binary identity. Only logs and receipts were uploaded for those
objects. The six archives contain neither board object bytes nor a restorable compiler
workspace. No artifact implies a signed boot image, a valid trust chain or a device boot.

## Qualify local inputs before deciding on a Runner

```sh
python3 -B -m build_replay.runner
python3 -B -m unittest -v build_replay.test_runner build_replay.test_receipts
```

The first command is an offline WSL replay of the frozen recipe. The full Git history
must include 1505c6d. It checks the tracked inputs of the Apple job against that commit,
including both active cache handlers, and reconstructs the v2 key from the Git trees,
the historical format IDs and the verified Apple version lines. A pending source change
needs separate review. The frozen comparison deliberately rejects such changes.

The defaults use sibling directories of this checkout. Use `--help` to relocate them.

| Input | Verification scope |
| --- | --- |
| `b33-xnu-work/b33-49gdmrso/UniXNU` | Compare all 2,706 tracked file contents and executable bits to the pinned Git tree in `m1-work/peripherals/cache/UniXNU`. Confirm 23 submodule references and four driver pins. Generated build products are excluded. |
| `upstream-references/canoe-kernel` | Match all 153 blobs and sizes from `b33-xnu-bootstrap-v1/data/board-lock.json`. Recover the locked tree ID using the recorded modes and an isolated temporary Git index. Seven staged scripts lack their executable bit. The report names each difference. The snapshot remains read-only. |
| `b35/locks.json` | Compare all four series and 185 patch blobs to those sources and the ordered lists in both B33 and `m1-work/check-devices`. The catalog checks the resulting source inventory independently. |
| B33 recovered headers | Check 17 DriverKit, four DriverKit crypto and five TrustCache header blobs with their pinned manifests. These are public build headers. No runtime trust cache is created. |
| Local Git objects | Verify the pinned commit to tree mapping for XNU, libplatform, libdispatch, AvailabilityVersions, ArmCpu and RamBlock. ArmDTPlatform, SoftwareAES, IOStorageFamily, libpthread and corecrypto-2023 provider trees are outside the local check. |
| Configuration | Check all 58 recorded values after mapping only the absolute `UNIXNU_OS_PROFILE` prefix. Recheck the source differential, three reversible Intel edits and the B42 C++ flag edit. |
| Host and compiler | Run the 25 archive controls and ten mock readv checks with clang++-22. Compile the unmodified PAC probe with the pinned B31 Clang binary. Other compiler errors fail the check. |

The current B31 Clang 24 build rejects the four-argument authenticated-null qualifier
in [the exact B40 probe](../b40-intel/pac_probe.c). Ubuntu Clang 22.1.8 produced the
same diagnostic. `FROZEN_RECIPE_CHECKED_OFFLINE` means the historical inputs were checked.
The report keeps `canonical_pac_probe.accepted`, `local_xnu_rebuild_qualified` and
`apple_runner_checked` false on this machine. No qualifier was changed. Use the audited
historical binaries for local link and ABI checks. A change requiring fresh Apple object
code still needs an actual Apple toolchain.

## Full build and recovery boundary

The [Intel workflow](../.github/workflows/opd2511-xnu.yml) remains authoritative. The
following command is a separate probe for a provisioned, non-root Intel macOS host.
It requires the exact Xcode and iPhoneOS SDK versions and the environment variables
`RUNNER_TEMP` and `DEVELOPER_DIR`. It performs no installation, restore, link or upload.

```sh
python3 -B -m build_replay.runner --live-apple
```

1. Select `/Applications/Xcode_26.6.app/Contents/Developer`. Match Xcode build 17F113,
   SDK build 23F81a and Apple Clang 21.0.0 (clang-2100.1.1.101). The compile target
   is `arm64e-apple-ios27.0`, with macOS XNU configuration and 4 KiB pages. Host C++
   tests use the macOS SDK. Check Python 3.11+, CMake, Ninja, unifdef, Git, make,
   OpenSSL, llvm-objcopy and Xcode's clang, ld, ld-classic, mig, iig, nm, ar and lipo.
   The probe checks the public encryption certificate and the PAC object target.
   A changed absolute path or tool version can require a cold key even on a valid host.
2. Derive the Intel-host scripts using [prepare.py](../b40-intel/prepare.py) in fresh
   scratch space. Include B41/B42. The recorded host checks and PAC probe must pass.
   Recreate the versioned cache input stream exactly. Use neither a prefix restore
   nor another runner's absolute root. The job records for both historical runs show
   the first restore succeeded, the retry and cold population were skipped and the
   restored input verification succeeded. Future availability is unknown. GitHub
   [can evict inactive caches](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching)
   independently of workflow artifacts.
3. A complete restore requires **both** `b40-intel-work` and `b40-intel-work.json`.
   Verify the exact root, key, every recorded byte, symlink and executable bit with
   [cache.py](../m1/cache.py). Its checks include all 1,086 unique file-list objects,
   the firehose and UFS archives, ArmCpu, ArmDTPlatform, libpthread, detached provider
   receipt and absence of a previous linked kernel. An invalid exact hit requires
   investigation. Never overwrite a seal to accept a different tree.
4. On a real miss, isolate partial restores. Starting from the pinned public checkouts,
   rebuild B35 with its 185 patches and restored headers. B36 expects a complete
   bootstrap object set at its specific unresolved-provider link stop. A different
   compile failure cannot qualify. Apply the B42 provider recipe derivation, build
   B36 providers and B39 storage. Detach the local provider before sealing the base
   with its paired JSON. The GitHub ZIPs cannot replace these operations.
5. After verification, attach the detached local provider on the cold path or rebuild
   the pinned provider on the warm path. [provider.py](../m1/provider.py) checks the
   result against both recorded digests. The B42 peripheral job is an independent
   four-object check. Run M1 tests, derive M1, rebuild ArmCpu and link the collection.
   Standalone and entrylog need ld-classic. Entrylog additionally needs an ordinary
   standalone pass. Preserve each per-mode receipt even if another mode fails.
6. Require the requested successful modes explicitly. The current aggregate can accept
   a single successful link. The current archive upload also permits a warning when
   paths are empty. Check ZIP identity, structure and paired reports before reuse.
   The local catalog requires existing authorized plaintext copies. It cannot recover
   missing plaintext from encrypted archives on its own.

The live Mac probe is unexecuted in this WSL session. Its platform rejection and the
offline parts have local test coverage. Neither command contacts a device or starts CI.

## Push range and requested link outcomes

The [current workflow on the development branch](https://github.com/elyue-0/opd2511-build/blob/codex/opd2511-m1/.github/workflows/opd2511-xnu.yml)
has three separate selectors. GitHub checks push paths, the workflow decides whether
to link, then [diagnostic.requested](../m1/diagnostic.py) consults only `HEAD^..HEAD`.
A local counterfactual using two historical tips reproduces a missing logger.

```sh
python3 -B -m build_replay.plan --before 968501d --after 14ac1af --require-entrylog
```

This exits 2. The 70-file difference includes the logger edit at 1505c6d. The last
commit changes other files, so this hypothetical single push would select the ordinary
links and omit the logger. The successful recorded logger run was a different event.
A base-only change under B35 through B42 can also change the cache key without matching
the active push filter. A peripheral-only multi-commit push currently requests the kernel.

The [GitHub push filter rules](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#git-diff-comparisons)
use direct tip comparisons on an existing branch and different ancestry rules on new
branches. The current documentation limits the visible diff to 3,000 files. A timed-out
comparison or more than 1,000 commits can force a run. The offline planner assumes delivery
and does not emulate server truncation or timeout.

On 2026-12-27, GitHub's default-branch file lookup returned [main/README.md](https://github.com/elyue-0/opd2511-build/blob/main/README.md)
and HTTP 404 for this workflow on that branch. The development branch returned workflow
blob `8ab1c750134aafdd3d3232a7bd76d7043cdc0430`.
[Manual trigger availability](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch)
depends on the workflow existing on the default branch. Recheck that condition before
relying on a manual run. Even if delivered, the frozen manual selector omits the logger.

[push-range.patch](proposals/push-range.patch) is review material only. It changes no
active workflow or M1 code. To test it locally without applying it to this checkout, run

```sh
git apply --check build_replay/proposals/push-range.patch
python3 -B -m unittest -v build_replay.test_proposal
```

The temporary repository permits only file transport. It tests a two-commit shallow
checkout, a missing previous tip retrieved from a local mirror, a logger edit followed
by documentation, reverted inputs, mixed and peripheral-only changes, a new ref, manual
input validation, malformed and missing old tips, and partial link outcomes. It tests
the actual shell and Python selections from the patch. No GitHub Actions job is created.

The proposal expands the eight base paths, compares the old and new tip trees even
after a shallow fetch, and fails on an unverifiable boundary. On a new ref with no
previous tip it conservatively includes the extra diagnostic. The manual boolean
defaults to false. The link subprocess alone receives the explicit selection.
The proposed summary includes the requested logger and requires every selected link
to pass. The existing missing-ld-classic behavior for ordinary collection-only jobs
is retained. A standalone or logger consumer must still require its own mode receipt.
The patch does not change artifact retention, grant permissions or restore a cache.
A workflow change would require a new review of the frozen planner and recipe pins.
