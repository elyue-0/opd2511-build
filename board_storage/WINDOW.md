# Read-only App transfer through the upstream window

This regression compiles two upstream methods with Clang 22 and checks them
against a complete App APFS image in host memory. It separates read-request
semantics from board setup and volume policy. Storage admission remains HOLD.

```sh
export OPD_DESKTOP_MEDIA=../round4/a07
python3 -B -m board_storage.window --media "$OPD_DESKTOP_MEDIA"
python3 -B -m unittest -v board_storage.test_window
```

Use the same `141-22106-021.dmg`, `Cryptex1,AppVolume` and saved
`media.json` from the [App verification](../root_path/DESKTOP.md).
The test requires the existing offline decoder source and both upstream
reference directories. The CLI accepts `--source` and `--reference` for
relocated files with identical contents. The JSON SHA-256 is
`2acb4c553165635986912adedef85baece861763e7aaa888d74c902a3a0b5de0`.

## What runs

The saved OPD2511 source copy agrees byte for byte with the pinned
[Iceland implementation](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/package/IcelandUfs.cpp)
and its [window specification](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/package/IcelandUfsApi.h).
Only the original constants, spec, fields, `configure` and
`doAsyncReadWrite` compile into the temporary host program. AddressSanitizer
and UndefinedBehaviorSanitizer run with recovery disabled. The harness
supplies its own descriptor, synchronous memory reads, lock tracking,
status names and completion callback. Any backend write would abort.
The harness never registers a driver, opens a controller or calls the
upstream volume authenticator. Its test offset has no board meaning.

The 54,525,952-byte input spans 106,496 virtual blocks of 512 bytes and
13,312 memory sectors of 4 KiB. The source method satisfies a whole-image
request with 476 backend reads capped at 28 sectors each. The host compares
all transferred bytes to the original and its locked digest. It rechecks
the sealed APFS tree, 2,136 extents and all 4,824 logical data hashes
against the prior signed-root measurement. The separate Image4 and CMS
results come from the pinned earlier review.

A further 160 requests cover all eight start alignments near both ends
and lengths around the transfer cap. Six invalid or inactive requests,
including an output request, return errors before any backend read or
completion. Six accepted requests encounter an injected memory-read or
descriptor-copy failure on chunk 1, 2 or 3. They complete once after
unlocking and report the error with exactly the successfully copied
prefix. A successful submission return alone does not prove a read.

## Remaining board constraints

Real UFS, DMA, interrupts, queue concurrency, stop races and IOKit ABI
remain untested. This path uses no storage manifest, Data seed or
persistent overlay. The [upstream manifest producer](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/scripts/unixnu/userdata.py)
packages raw window images. Its destination wording is incompatible
with the [board consumer](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/package/IcelandSourceStorage.cpp)
and the [historical board layout](SLOT_AUDIT.md). The latter has no
dedicated `unixnu` partition. Its Android user data must remain intact.
The native controller also schedules a log heartbeat before its partition
check and has writable services. Running it cannot be assumed read-only.
The regression makes no hardware, boot, or persistent-storage claim.
