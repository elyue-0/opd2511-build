# B37 — exact link contract and source storage composite

B35 bootstrap produced real XNU compilation objects but stopped at the link.
B36 adds public source providers. B37 records the **full**, non-bootstrap
OPD2511 link contract and prepares a separate real composite storage step.
No workflow trigger is added here.

## Run source-only audit

```sh
python3 b37/audit.py --unixnu /path/to/pinned/UniXNU --board /path/to/pinned/board --out contract.json
```

Optional `--firmware-manifest` reads a private local filename-to-bytes-and-SHA256
mapping. Do not upload the private result or firmware. No upstream code is executed.
15 exact source blobs are checked; seven external archive inputs plus firehose
and the pthread bootstrap object are identified. The board recipe's GMU/ZAP
firmware pins are not to be changed merely to satisfy a check. The board forbids
static firmware embeds exceeding 16 KiB, whereas the GPU recipe uses .incbin.
The board Data volume UUID remains a placeholder.

## Future combined native runner (not scheduled by this commit)

Reuse the same B35/B36 run directory and select a native arm64 macOS runner
with the B35 toolchain, plus an available `llvm-objcopy`. After B36 writes its
result, run:

```sh
python3 -u b37/storage_archive.py "$RUNNER_TEMP/b36-work"
```

This invokes the pinned board's real composite storage build. It validates the
source checkout identities, recorded B35 link file list, derivative C++ recipe
when present, archive copy, four member identities/target deployment, and five
required definitions. It refuses stale outputs. No archive is substituted for a
different target; standalone RamBlock/AES and the non-namespaced corecrypto
archive are not additional full-link inputs.

No native B37 compile has been performed yet. Static verification is not ABI
qualification, a complete transitive import audit, nor a final kernel link.
The full legacy-display composite requires a distinct private-ABI/dependency
review; Adreno needs a different firmware ingestion design and matching board
firmware evidence. Do not fabricate missing definitions, bypass root checks, or
use a synthetic compatibility stub to claim a full link. No device execution,
boot image, prelink, or handoff is authorized by this step.

Host checks: source snapshot identity, exact archive inventory, rejection of a
modified configuration, rejection of malformed metadata, and over-limit embed
detection; native-only entry refused on Linux. Full link remains HOLD.
