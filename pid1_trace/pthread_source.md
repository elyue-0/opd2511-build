# Source evidence for the strict pthread provider

The native receipt for run 52137415235 records Apple
[libpthread-539.100.4 at 1f4f5265](https://github.com/apple-oss-distributions/libpthread/tree/1f4f5265b319111142f1bf3a27d4484ef5a98314)
as the provider input. UniXNU applies a separate address-type patch, then
renames colliding kernel symbols before archiving the component. The
`519.120.4` label in the [strict binary](PTHREAD_ENFORCED.md) comes from
a literal in the [startup wrapper](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/patches/xnu-12377/source-pthread-bootstrap.patch#L17-L29).
The `pthread519_` namespace prefix is also a recipe constant. Neither string
identifies the Apple checkout.

## Reproduce the evidence

Run from a checkout whose Git history includes `b81cb0c1`, with the
original sibling paths `b33-xnu-work`, `m1-work` and `round4` available.

```sh
python3 -B -Werror -m pid1_trace.pthread_source
OPD_PTHREAD_SOURCE=1 python3 -B -Werror -m unittest -v pid1_trace.pthread_source_test
```

The reader only uses local Git object and tree queries. It disables all Git
transport protocols, lazy fetch and replacement objects. It reads recipe
text without executing it. The full test set includes detached negative
controls. Without the variable, two basic checks run. The sorted JSON,
including final LF, has SHA-256
`e0864b1a06d0a5fc4fba0f799d5610ef5ebf6ef305ee9ad463f5595b78af1307`.

## How the evidence connects

1. The frozen native result has SHA-256
   `604ba5ee14382858119fb420e550602829330cb2b52bb9cb8b097526a2c4e2f5`.
   It records revision `b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7` and the
   same revision on recheck. The reader validates 11 project Git blobs,
   the pinned UniXNU commit and tree and seven UniXNU cache files against
   their Git object identifiers. The [B36 provider manifest](https://github.com/elyue-0/opd2511-build/blob/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/b36/providers.json#L38-L43)
   specifies Apple tree `2174b64c664eb8b474dd387f826ae57d6f8d18a9`. The
   [OS profile](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/profiles/os/macos-27.3-26C5035r/profile.toml#L209-L214)
   and the result's libpthread pin name the same commit.
2. [B35 checkout](https://github.com/elyue-0/opd2511-build/blob/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/b35/bootstrap.py#L40-L57)
   checks commit, tree, object integrity and clean checkout. The
   [strict runner](https://github.com/elyue-0/opd2511-build/blob/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/build_replay/enforced/runner.py#L137-L154)
   exports that pin as `UNIXNU_LIBPTHREAD_COMMIT`. The
   [provider build](https://github.com/elyue-0/opd2511-build/blob/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/build_replay/enforced/providers.py#L132-L147)
   requires the private provider report to match this revision, three
   sources, the audited target and an empty missing-kernel-name list.
3. Reconstructing the 185-entry XNU patch order reproduces the WSL list
   byte for byte and its recorded SHA-256. Entry 31 provides the startup
   wrapper. The [separate provider patch](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/patches/libpthread/explicit-kernel-address.patch)
   makes four integer-zero substitutions in `kern_support.c`, seven queue
   address casts in `kern_synch.c` and one address cast in `kern_trace.h`.
   The [archive recipe](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/scripts/build-libpthread-kernel.py#L77-L108)
   combines `kern_init.c`, `kern_support.c`, `kern_synch.c` and the startup
   wrapper. The [link recipe](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/scripts/build-xnu-4k-baseline.sh#L784-L791)
   force-loads this archive. The strict runner checks provider digests
   before both links and after the pair.
4. The recorded standalone digest matches the actual kernel bytes.
   `N_SO`, `N_OSO` and `N_FUN` associate the startup source with
   `libpthread_kernel.a(source_pthread_bootstrap.o)` and the linked
   bootstrap function address. Registration and syscall 366 match the
   [ABI review](PTHREAD_ABI.md). The additional synchronization symbols
   and namespaced symbols provide independent evidence of linked code.

## Remaining limit

The recorded library digest is
`db631c14e98e83a471249b097b6ee1523c6442fc9b2ede2aeff41cd87a75056e`.
The startup object is recorded as 7,056 bytes with SHA-256
`deb398f782823c0817bb7d8e51625707a776fcdebc0fef0f09b5579c8ea972fd`.
The reviewed evidence lacks the full Apple checkout, patched source tree,
provider report, archive and per-Apple-object source digests. The binary
retains an archive-member debug record for the wrapper alone. The XNU
object manifest cannot substitute for those Apple provider records.
Consequently the source selection is supported by the recorded build
and recipe, while an independent byte-level source-to-object attribution
remains open. No guest execution or change in boot status follows.
