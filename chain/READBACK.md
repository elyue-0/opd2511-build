# ArmVirt payload readback on the Linux host

Run these controls from the Git root. Neither command starts QEMU. The benchmark is optional and uses about 1 GiB of peak RSS in the legacy subprocess.

```sh
python3 -B -m unittest -v chain.test_readback
python3 -B -m chain.test_readback --benchmark
```

At both `pre-EBS` and `entry`, the host still requests `pmemsave` for exactly `len(buf)` bytes starting at the same guest address. Each comparison reads the returned file into one reusable 1 MiB bytearray and compares its contents against a view of the current host reference. A short read advances by the actual byte count. A premature EOF, mismatch anywhere, extra tail, or I/O exception prevents acceptance. The final one-byte EOF check covers exact chunk multiples. Successful comparisons discard only the temporary QMP dump so the second stop requires a fresh file.

The original in-memory reference includes the expected GOP argument update. Late kernel, CPU and root observers still use its complete addressable range. The host hashes the final reference and retains its exact size after those observations, then drops its local references to the payload and kernel bytes before computing the saved file inventory. The immutable kernel bytes have a single cached SHA-256. Hashes of actual files are still recomputed whenever requested, using streaming SHA-256. The pre-GOP ESP manifest and final payload digest remain separate. No guest command line, output schema, trust observation option, or firmware setting changed.

## Isolated measurement

On WSL Linux with Python 3.12.3, two fresh interpreter subprocesses each compared a 528,465,920-byte sparse file twice. Both used identical resident bytearrays with nonzero markers at the start, a chunk boundary, the midpoint and the final byte. The fixture size is the recorded M3 payload size from `chain.esp.PAYLOAD`. Linux `ru_maxrss` reports the process high water mark in KiB.

| Stage | Prior whole-file comparison | Streaming comparison |
| --- | ---: | ---: |
| Reference prepared | 538,788 | 538,916 |
| After both full comparisons | 1,054,756 | 539,940 |
| Through file hash | 1,054,756 | 539,940 |

The reduction at comparison was 514,816 KiB (502.75 MiB). Both returned SHA-256 `f0dc7310cee7c32113563193f15ac4e862ae5b1bf97a97eb69bd14663d53a249`. The measurement excludes VM memory, the kernel fileset, APFS attachment and other stages of a live run. File cache and read order affect elapsed times.

Two archived inputs were also compared directly, the 142,573,568-byte M3 kernel and the 1,920,000-byte `entry.bgrx` capture. Each matched its reference and rejected an in-memory last-byte change. The original files remained unchanged. The [relocated M3 replay](../archive_budget/M3.md) used a separate copy of the archive inputs and the new `chain/run.py` in place of the file at `765288c`. It returned the same JSON bytes as the baseline, SHA-256 `996b18b0802dec86814fdf80945fba75b50be925372ecfe2047e527721a5f8d8`. This verifies the saved evidence path and streaming hashes. The direct comparisons exercise the readback helper. A new full guest run was outside these controls.
