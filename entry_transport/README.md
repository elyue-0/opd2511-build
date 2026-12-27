# Board entry transport

The two-file envelope binds the reviewed EFI diagnostic and the Mach-O inside it to the Android host's exact outgoing bytes. Verification is local. It cannot authorize a device operation, establish firmware acceptance, or demonstrate M2.

## Offline reproduction

From the repository root in WSL, choose output directories that do not exist. The checkpoint and current build tree are read-only inputs. The default profile preserves the frozen D9F319BC result. The revision requires an explicit `--profile guarded-v1` before the command. Neither profile accepts the other image, even when renamed or padded.

```sh
frozen=/mnt/e/OPD2511/evidence/checkpoint-20261227-2130/entry-d9f319bc
python3 -B -m entry_transport build "$frozen/BoardEntryLogger.efi" ../entry-envelope-review
python3 -B -m entry_transport verify ../entry-envelope-review
guarded=../m1-work/entry-integration/run-vGojFqqA/workspace/Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64
python3 -B -m entry_transport --profile guarded-v1 build "$guarded/BoardEntryLogger.efi" ../guarded-envelope-review
python3 -B -m entry_transport --profile guarded-v1 verify ../guarded-envelope-review
OPD2511_TRANSPORT_PE="$frozen/BoardEntryLogger.efi" OPD2511_GUARDED_PE="$guarded/BoardEntryLogger.efi" \
  python3 -B -m unittest -v entry_transport.test_transport
```

The result contains only `boot.img` and `manifest.json`. Keep measurements and logs in the parent directory. The verifier reads the image first and derives a canonical manifest, including the two checked label sites. It rejects modified padding, header residue, alternate images, extra files and claimed approvals. A failed write leaves an incomplete directory that must fail verification. For tests outside the original workspace, specify both PEs as above to include all real-image tests.

All byte ranges are relative to `boot.img`, end exclusive.

| Field | Frozen | Guarded v1 |
| --- | --- | --- |
| Header, version 0 | [0, 2048) | [0, 2048) |
| Board PE | [2048, 26264064) | [2048, 26267136) |
| Mach-O inside PE | [20480, 26259280) | [23552, 26262352) |
| Zero padding | 1,536 | 512 |
| Panel / log | 0xd9f319bc / 0xb9f319bc | 0xd6681808 / 0xb6681808 |
| Request | `download:0190c800` | `download:0190d000` |
| Total bytes | 26,265,600 | 26,267,648 |

- The frozen image SHA-256 is `275d9f602696a093d1ceb369684ce512d062d55c68d3218f86cc971b02558548`.
- The guarded image SHA-256 is `0df485e8f873ad8500c4a1c994cfe3d11ddba88f7cd745d2e769ad4879fda382`.
- PE `SizeOfImage` is 26,329,088 bytes after section mapping. The transfer buffer, the loaded image, and the loader's own later allocations have different sizes and lifetimes.
- The host supplies empty ramdisk, second stage and command line fields. Android legacy address fields are compatibility defaults. Do not derive OPD2511 physical ranges from them. In particular, the default ramdisk and second addresses fall inside the nominal kernel span at this size, with **zero** corresponding bytes. The board's actual interpretation still requires evidence.

## Client cross-check

[Fastboot defaults and input selection](https://android.googlesource.com/platform/system/core/+/refs/heads/main/fastboot/fastboot.cpp) and the [AOSP packing routine](https://android.googlesource.com/platform/system/core/+/refs/heads/main/fastboot/bootimg_utils.cpp) explain a nonzero value in otherwise unused header padding. The host copies a [packed v2 structure](https://android.googlesource.com/platform/system/tools/mkbootimg/+/refs/heads/main/include/bootimg/bootimg.h) even for version zero. Offset 1652 contains the inactive DTB offset 0x01100000. No DTB is appended. Generic boot image generators may emit different bytes.

Two locally installed Windows clients with valid Google LLC Authenticode signatures were checked independently. Each sent the third trial PE, both pinned PE revisions, and both sealed envelopes to a single-use [Fastboot TCP](https://android.googlesource.com/platform/system/core/+/refs/heads/main/fastboot/README.md) receiver bound exclusively to 127.0.0.1. It issued a deliberate FAIL after receiving the data. Each client exited with status 1. No boot request followed. For each revision, all four raw and prepackaged transfers matched that revision's output byte for byte. Both previous PE captures measured 20,480 bytes, consistent with trial 3. The historical log recorded length only, so its original transport hash and exact client version remain unknown.

| Windows version | SHA-256 of signed executable |
| --- | --- |
| 36.0.0-13206524 | `04a4105ecbd9407e1dd65d6e7301b62ae96fdbd64ece3ce8cddb8059193abbeb` |
| 37.0.0-14910828 | `dd55fef77ab2753b6423f37f39d91cb00ce53ab4539a2431577f07c4abcaa32a` |

The following commands check the six original and four revision captures without running either client. Replay hashes the exact recorded receiver and transcripts, checks the corresponding raw downloads, and compares them against each candidate. Keep each `candidate/` directory together with its own set of captures.

```sh
python3 -B -m entry_transport.replay ../round4/a01
python3 -B -m entry_transport.replay --profile guarded-v1 ../round4/a01/guarded
```

## Board review boundary

The [fourth-trial host review](FOURTH.md) records one subsequent guarded-v1 transfer, a reported 768 MiB download limit and the two distinct Android comparison intervals. Its single authorization was consumed. The host logs cannot establish kernel execution.

The [OPD2511 public loading review](PUBLIC_LOAD.md) checks 19 upstream firmware jobs against the source each job actually used. The largest complete CI image was 3,731,456 bytes. No reviewed report establishes a successful one-shot OPD2511 transfer and EFI entry above 25 MiB.

The historical B28 launcher enforces a 2 MiB input limit in its host-side `check_efi`. Its launch authorization has expired. [UniXNU-opd2511's v4 packing notes](https://github.com/zhang1240/UniXNU-opd2511/commit/674a02621b1ec7f7b4d2b09138b6cdb824083065) concern the stock-style boot image path. The [95 MiB calculation](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/docs/boot-image.md) derives a disk budget from a 96 MiB partition. Neither number measures the available RAM download capacity.

`entry_transport.capacity(text)` accepts a single saved `max-download-size` output in decimal or hexadecimal. Pass `profile="guarded-v1"` for the revised image. The comparison uses the entire selected transfer including header and padding. Even an exact match establishes only the arithmetic. Missing, conflicting, stale or unbound evidence cannot establish admission. A bootloader can impose additional image, buffer and EFI mapping constraints after accepting a download. Retain HOLD until the board-specific conditions and independent authorization are addressed.

## Saved host receipts

`entry_transport.preflight` reads a previously collected JSON document. It has no collector or transport path. It defaults to `guarded-v1`. Use an independent digest of the expected target and the start time of the same bootloader connection. The optional directory comparison reads the client files without loading them.

```sh
python3 -B -m entry_transport.preflight receipt.json --profile guarded-v1 \
  --target-sha256 "$TARGET_DIGEST" --since-ms "$SESSION_START_MS" --client-dir "$HOST_TOOL_DIR"
python3 -B -m unittest -v entry_transport.test_preflight
```

The input is a UTF-8 object up to 32 KiB. Duplicate keys are invalid at every level.

| Field | Required value |
| --- | --- |
| `schema` | `OPD2511_GETVAR_V1` |
| `image_sha256` | SHA-256 of the complete selected envelope |
| `client_files` | Three lowercase SHA-256 hex digests keyed by `fastboot.exe`, `AdbWinApi.dll`, `AdbWinUsbApi.dll`. Each set must match one reviewed Windows build. |
| `samples` | Chronological array of separate process records, at most one per variable |

Each sample includes exactly `name`, `target_sha256`, `started_ms`, `completed_ms`, `exit_code`, `stdout`, `stderr`. Use integer Unix milliseconds and the separate, unedited output streams. The time window starts at the later of the supplied session start and two minutes before review. Two minutes is a host freshness policy. Overlapping, stale, future, duplicate or cross-target samples are invalid. No raw serial is needed. The binding and clock are trusted inputs supplied independently of the receipt. This format cannot authenticate self-reported records.

The expected values are `product=canoe`, `is-userspace=no`, `current-slot=a`, `unlocked=yes`, `secure=yes`, `slot-successful:a=yes`, `slot-unbootable:a=no`. The reported `max-download-size` must cover the selected wire bytes and lie within the host's 32-bit request range. A mismatched slot never triggers a slot change.

| Exit | Meaning |
| ---: | --- |
| 0 | All eight supplied values match the expected profile. Physical handoff remains HOLD. |
| 1 | Invalid or ambiguous record, unbound host, process error or failed integrity check |
| 2 | Unknown values, including missing, empty or explicitly unsupported variables |
| 3 | A reported value conflicts with the expected profile. Remaining unknowns are preserved. |

[AOSP DisplayVarOrError](https://android.googlesource.com/platform/system/core/+/a3b721a32242006b59cb12bd62c9133632af3a2d/fastboot/fastboot.cpp#967) prints failed lookups on stderr. The [normal command exit](https://android.googlesource.com/platform/system/core/+/a3b721a32242006b59cb12bd62c9133632af3a2d/fastboot/fastboot.cpp#2652) may still return zero. The verifier requires an unambiguous result line followed by the completion time. A bare INFO prefix or a matching substring alongside an error cannot supply a value. The [host request size limit](https://android.googlesource.com/platform/system/core/+/a3b721a32242006b59cb12bd62c9133632af3a2d/fastboot/fastboot_driver.h#61) is separate from any board limit.

Windows reported valid Google LLC Authenticode signatures on both executables and their respective DLLs. The retained `preflight/authenticode.json` SHA-256 is `d146a4143583ee9a7d2339cc1f42012c5acfc390f8d73c3fa837f06655a78353`. [SDK release history](https://developer.android.com/tools/releases/platform-tools) and pinned AOSP sources document client behavior. The exact source revisions used to build those signed binaries were not established.

A [public Qualcomm-family CmdBoot implementation](https://github.com/SHIFTPHONES/android_bootable_bootloader_edk2/blob/7d391d8b1059ed48259728cab004ca6f16ee3de2/QcomModulePkg/Library/FastbootLib/FastbootCmds.c#L2866-L2874) checks active slot metadata before loading the image. Its [slot handling](https://github.com/SHIFTPHONES/android_bootable_bootloader_edk2/blob/7d391d8b1059ed48259728cab004ca6f16ee3de2/QcomModulePkg/Library/BootLib/PartitionTableUpdate.c#L1538-L1558) can request a [conditional partition attribute update](https://github.com/SHIFTPHONES/android_bootable_bootloader_edk2/blob/7d391d8b1059ed48259728cab004ca6f16ee3de2/QcomModulePkg/Library/BootLib/PartitionTableUpdate.c#L250-L260). OPD2511 firmware behavior is unconfirmed. Neither the absence of a host flash action nor equality of selected partition contents establishes GPT metadata invariance.

## ArmVirt file loading

The [M3 read contract](ARMVIRT.md) covers the independent virtual FAT16 path, including short, excess and partially failed reads from a sparse read-only disk. Its 768 MiB guest window and the tablet’s reported Fastboot buffer are independent.
