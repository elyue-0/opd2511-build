# Frozen entry transport

The two-file envelope binds the reviewed EFI diagnostic and the Mach-O inside it to the Android host's exact outgoing bytes. Verification is local. It cannot authorize a device operation, establish firmware acceptance, or demonstrate M2.

## Offline reproduction

From the repository root in WSL, choose an output directory that does not exist. The checkpoint and current build tree are read-only inputs.

```sh
frozen=/mnt/e/OPD2511/evidence/checkpoint-20261227-2130/entry-d9f319bc
python3 -B -m entry_transport build "$frozen/BoardEntryLogger.efi" ../entry-envelope-review
python3 -B -m entry_transport verify ../entry-envelope-review
OPD2511_TRANSPORT_PE="$frozen/BoardEntryLogger.efi" python3 -B -m unittest -v entry_transport.test_transport
```

The result contains only `boot.img` and `manifest.json`. Keep measurements and logs in the parent directory. The verifier reads the image first and derives a canonical manifest, including the two checked label sites. It rejects modified padding, header residue, alternate images, extra files and claimed approvals. A failed write leaves an incomplete directory that must fail verification. For tests outside the original workspace, specify the frozen PE as above to include all real-image tests.

| Byte range in boot.img, end exclusive | Length | Meaning |
| --- | ---: | --- |
| [0, 2048) | 2,048 | Fastboot header page, version 0 |
| [2048, 26264064) | 26,262,016 | Board PE, panel 0xd9f319bc and log 0xb9f319bc |
| [20480, 26259280) | 26,238,800 | Diagnostic Mach-O within the PE |
| [26264064, 26265600) | 1,536 | Zero fill to the next 2048-byte page |

- The transfer request is `download:0190c800` for 26,265,600 bytes. The complete SHA-256 is `275d9f602696a093d1ceb369684ce512d062d55c68d3218f86cc971b02558548`.
- PE `SizeOfImage` is 26,329,088 bytes after section mapping. The transfer buffer, the loaded image, and the loader's own later allocations have different sizes and lifetimes.
- The host supplies empty ramdisk, second stage and command line fields. Android legacy address fields are compatibility defaults. Do not derive OPD2511 physical ranges from them. In particular, the default ramdisk and second addresses fall inside the nominal kernel span at this size, with **zero** corresponding bytes. The board's actual interpretation still requires evidence.

## Client cross-check

[Fastboot defaults and input selection](https://android.googlesource.com/platform/system/core/+/refs/heads/main/fastboot/fastboot.cpp) and the [AOSP packing routine](https://android.googlesource.com/platform/system/core/+/refs/heads/main/fastboot/bootimg_utils.cpp) explain a nonzero value in otherwise unused header padding. The host copies a [packed v2 structure](https://android.googlesource.com/platform/system/tools/mkbootimg/+/refs/heads/main/include/bootimg/bootimg.h) even for version zero. Offset 1652 contains the inactive DTB offset 0x01100000. No DTB is appended. Generic boot image generators may emit different bytes.

Two locally installed Windows clients with valid Google LLC Authenticode signatures were checked independently. Each sent the previous PE, the frozen PE, and the sealed envelope to a single-use [Fastboot TCP](https://android.googlesource.com/platform/system/core/+/refs/heads/main/fastboot/README.md) receiver bound exclusively to 127.0.0.1. It issued a deliberate FAIL after receiving the data. Each client exited with status 1. No boot request followed. All four frozen and sealed captures matched the output byte for byte. Both previous PE captures measured 20,480 bytes, consistent with trial 3. The historical log recorded length only, so its original transport hash and exact client version remain unknown.

| Windows version | SHA-256 of signed executable |
| --- | --- |
| 36.0.0-13206524 | `04a4105ecbd9407e1dd65d6e7301b62ae96fdbd64ece3ce8cddb8059193abbeb` |
| 37.0.0-14910828 | `dd55fef77ab2753b6423f37f39d91cb00ce53ab4539a2431577f07c4abcaa32a` |

To check the retained captures without running either client, use `python3 -B -m entry_transport.replay ../round4/a01`. It checks the six records plus the archived receiver by digest, verifies the associated raw downloads, and compares the frozen and sealed captures to the regenerated image.

## Board review boundary

The historical B28 launcher enforces a 2 MiB input limit in its host-side `check_efi`. Its launch authorization has expired. [UniXNU-opd2511's v4 packing notes](https://github.com/zhang1240/UniXNU-opd2511/commit/674a02621b1ec7f7b4d2b09138b6cdb824083065) concern the stock-style boot image path. The [95 MiB calculation](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/docs/boot-image.md) derives a disk budget from a 96 MiB partition. Neither number measures the available RAM download capacity.

`entry_transport.capacity(text)` accepts a single saved `max-download-size` output in decimal or hexadecimal. The comparison uses all 26,265,600 bytes. Even an exact match establishes only the arithmetic. Missing, conflicting, stale or unbound evidence cannot establish admission. A bootloader can impose additional image, buffer and EFI mapping constraints after accepting a download. Retain HOLD until the board-specific conditions and independent authorization are addressed.
