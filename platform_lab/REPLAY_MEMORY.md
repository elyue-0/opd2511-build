# Offline recovery payload RSS

The two verifiers still load the fileset and read the complete APFS volume independently. The first verifier releases its checked payload immediately before invoking the continuation. During replay only, `ram.restore` appends up to 1 MiB at a time, checks EOF, computes SHA-256 over the complete appended bytes and checks the NXSB signature. Any exception during this operation rolls back the append and propagates the error. The original file type, permissions, owner, single-link, size and descriptor identity checks apply to both readers. Live `ram.attach` still obtains an immutable, checked volume from `source`.

Use an independently restored [M3 input directory](../archive_budget/M3.md) for the optional measurement. The script runs two payload reconstructions only. It skips the full verifier and never starts QEMU.

```sh
python3 -B -m unittest -v platform_lab.test_replay_memory
python3 -B -m platform_lab.test_replay_memory --measure "$base"
```

A WSL Linux comparison used three fresh Python 3.12 processes and the same test script. For the first two rows, copy that test into a temporary Git export of the version before this change (`platform_lab/ram.py` blob `9099f8e`). Use `--keep-first` only for row one. Linux `ru_maxrss` is a cumulative high-water mark for the measured host process.

| Reader and lifetime | Peak through first reconstruction, KiB | Peak through second reconstruction, KiB |
| --- | ---: | ---: |
| Whole volume, keep first payload | 946,200 | 1,601,552 |
| Whole volume, release first payload | 946,128 | 1,085,360 |
| Chunked volume, release first payload | 569,332 | 708,648 |

All six reconstructed 528,465,920-byte payloads matched the archived SHA-256 `be71d96abdbf01ff2fd9ce6465ab967f8de081d8deb36ac9247651ebf29fac1d`. The measured reduction was 892,904 KiB (about 872 MiB). This result describes these two reconstruction stages only. The guest configuration remains 4 GiB.
