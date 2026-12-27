# Memory observations in the ArmVirt recovery trace

The 768 MiB guest window cannot accept an additional byte under the recorded
profile. The FAT image and the loader both enforce the exact 528,465,920-byte
payload. Its upper endpoint is also the first VM root. Even a hypothetical
480 KiB append at that address would cover 15 distinct TTBR1 pages seen
across this trace and one TTBR0 base. The data leave free memory unknown.

## Reproduce

From the checkout containing the PID 1 observations in `765288c`, run

```sh
python3 -B -m memory_history.guest_lifetime chain/test-6_b7wuta --media ../round4/a07 | sha256sum
python3 -B -m unittest -v memory_history.test_guest_lifetime
```

Omit `--media` for the VM trace alone. For the tests, `OPD_VM_CAPTURE` and
`OPD_DESKTOP_MEDIA` select relocated folders. The full output has SHA-256
`f0ab79d926b9caca15c9784cecac4356713413c6e19475d334f409a1eadb8c68`
both in the workspace and against an isolated copy of the trace.

The reader pins `result.json` and verifies the 252 files it uses against
that manifest. It reads the two separate, pinned [media](../root_path/DESKTOP.md)
and [index](../root_path/CANONICAL.md) JSON receipts when requested.
It never resolves the old EFI path or opens an image. It reuses the EBS record,
bootstrap mapping, [window](../offline/vm_aperture.py) and [RAMDisk](../offline/ram_layout/layout.py)
checks. It independently replays the recorded translation addresses, descriptor
slots and leaf reads. The complete [saved-chain verification](../chain/verify_saved.py)
remains a separate step for kernel, firmware and image identity.

## Recorded guest physical ranges

All ends are exclusive. Rows overlap by design. For example, the stack
belongs to the EFI context and the bootstrap dump belongs to the kernel span.

| Observation | Start | End | Bytes | Evidence boundary |
| --- | --- | --- | ---: | --- |
| EFI context | 0x4632f000 | 0x4635f000 | 196,608 | 48 pages around EBS |
| EFI stack | 0x46357000 | 0x4635f000 | 32,768 | Last 8 context pages, final SP inside |
| Loaded EFI | 0x4635f000 | 0x4636c000 | 53,248 | Loaded span, separate from file length |
| Ramfb allocation | 0x46ca0000 | 0x46fa0000 | 3,145,728 | Firmware allocation |
| Visible pixels | 0x46ca0000 | 0x46e74c00 | 1,920,000 | 3,200 bytes per row and 600 rows |
| EFI reservation for XNU | 0x108000000 | 0x138004000 | 805,322,752 | Includes 16 KiB prefix |
| Initial block mappings | 0x108000000 | 0x138000000 | 805,306,368 | 384 blocks for each translation base |
| XNU managed extent | 0x108004000 | 0x138004000 | 805,306,368 | Last 16 KiB beyond initial mappings |
| Contiguous payload | 0x108004000 | 0x127800000 | 528,465,920 | Includes kernel, arguments, ADT, padding and RAMDisk |
| Kernel span | 0x108004000 | 0x1107fc000 | 142,573,568 | Includes alignment and KC holes |
| Bootstrap dump | 0x108ddb000 | 0x108dfd000 | 139,264 | Includes initial roots through `arm_vm_init` entry |
| Boot arguments | 0x1107fc000 | 0x1107fc480 | 1,152 | Input copy |
| ADT | 0x1107fd000 | 0x1107ff8a4 | 10,404 | Three pages sampled at `chrp_image` |
| RAMDisk | 0x110800000 | 0x127800000 | 385,875,968 | Original recovery input in writable guest RAM |
| Initial VM roots | 0x127800000 | 0x127802000 | 8,192 | TTBR0 then TTBR1 at `vm_return` |

The EBS records do not establish a reclamation time for the context or
loaded image. The framebuffer has two 32-byte endpoint reads at each of
`_trust_cache_runtime_init` and `_bsd_init`. The trace leaves the intervening
pixel bytes and the allocation tail unmeasured by those reads. It gives no
license to repurpose padding, KC holes or unobserved guest pages.

## Distinct addresses across stops

| First and last stop | Stops | TTBR0 base | Different TTBR1 pages | Most at one stop | Descriptor slots | Distinct data byte addresses |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| `vm_return` to `_bsd_init` | 48 | 0x127800000 | 13 | 10 | 69 | 30,184 |
| `_IOKitInitializeTime` to `init_bootstrap` | 49 | 0x127800000 | 13 | 7 | 48 | 22,489 |
| `init_task` to `_panic` | 22 | 0x1284ff000 | 13 | 13 | 44 | 20,049 |
| Whole trace | 119 | Two values | 21 | 13 | 106 | 44,166 |

The new TTBR0 base is a register observation at EL1. No reads follow
that table and no EL0 execution follows from it. TTBR1 stays at
`0x127801000` at the recorded stops. The 3,291 chunks include 1,581,637
bytes counting repeated reads. Their leaf mappings cover 15,003,648 distinct
bytes, but only 44,166 distinct data byte addresses were read. Separately,
106 descriptor slots cover 848 bytes across 21 table pages.

The highest sampled TTBR1 page ends at `0x128530000`. A dynamic page
at `_panic` ends higher at `0x1297de000`. The JSON lists the first and
last sampled stop and number of hits for each table, dynamic, ADT and
display page. None of these establish a page's complete lifetime.

## Two independent size ceilings

The arithmetic span from payload end to bootstrap end is 276,824,064 bytes.
The loader requires a full 2 MiB margin below the managed end, giving a
smaller 274,743,296-byte bound. Independently the 640 MiB ESP has
141,328,384 bytes after `IMAGE.BIN`. Neither bound accounts for runtime demand.

The sensitivity check treats each row as one dense input, rounded up once
to 16 KiB. Positive differences are arithmetic only. The two index forms
are alternatives. The expanded form counts the measured PBZE output alone,
excluding any concurrent decoder buffers and the compressed source.

| Hypothetical extra bytes | Raw bytes | ESP difference | Loader difference |
| --- | ---: | ---: | ---: |
| Four original root objects and four original caches | 478,874 | +140,836,864 | +274,251,776 |
| Same with measured App | 55,004,826 | +86,310,912 | +219,725,824 |
| Same with App and original `msys` | 134,023,031 | +7,290,880 | +140,705,792 |
| Same with App and expanded `msys` | 281,963,360 | −140,640,256 | −7,225,344 |

All three App rows at the old payload end intersect the historical
addresses of 21 TTBR1 table pages, seven dynamic pages and two TTBR0
bases. These observations span different stops. This inventory gives no
evidence that these inputs belong together or need to be resident in the
guest. App contains neither launchd nor dyld. The OS, SystemOS and BaseSystem
archive members each exceed the entire 768 MiB span by declared size alone.
The receipts establish no decoded size for those three images on this guest.
No trust decision, boot result or board allocation follows from this comparison.
