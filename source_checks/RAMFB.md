# Ordinary ArmVirt framebuffer transition

**Before arm_init, observe scanout from the host.** Stop at the ordinary
kernel's first TCR write at guest PA `0x88654f2a8` to compare the completed
bootstrap pool, the physical frame and the displayed image. MMU and
caches are off, DAIF is masked, and VBAR still points to the low
vectors. SP already holds the future kernel VA. A stack-using diagnostic
routine here would require additional preparation. The later interval
from the high VBAR write to the completed SCTLR and ISB sequence is
unsuitable for introducing guest memory accesses.

At the first `_arm_init` instruction the guest can read the boot argument
that holds the framebuffer PA. Neither active translation root maps
that frame. Use QMP physical reads and screendumps at this stop. The
first measured point suitable for a guest-VA read of the complete plane
is the synchronized mapping return in `_initialize_screen`. Resolve the
VA from X0 or the later published `_vinfo.v_baseaddr` and check the
descriptors before access. Never adopt an address from a different run.

See the [delayed-stack 3392 × 2400 experiment](PANEL.md) for the separate full-size virtual raster and text decoder.

## Evidence boundaries

The comparison is confined to a diskless, single-CPU QEMU virt machine
and the historical ordinary standalone XNU. There is no EFI or bootloader
in the new runs. The 280-byte [assembly helper](ramfb.S) locates the
virtual `etc/ramfb` item and supplies the archived geometry via fw_cfg
DMA. It then branches to the original entry with the original argument
pointer. The helper's only configuration operation targets the virtual
display. The observer uses GDB breakpoints, a write watchpoint, single
steps and QMP observations. It issues no register or guest memory writes.

The guest starts with a sparse 34 GiB address space so all recorded PAs
stay unchanged. A private 512 MiB memory cgroup with zero swap limits
host use. The observer reads only selected pages, frames and fields.
The guest has no disk or network. No new kernel, trust cache or
signature is produced. The run stops in `_gc_enable` before any attempt
to establish userspace.

The ordinary kernel, ADT and boot_args reconstruct the historical
payload SHA-256
`77b4e53965a15e939fdafc5cee4554da357e0a08c6dc26149d86129bddb0758c`.
The old `test-gsws3hdj` receipt independently pins those inputs and the
34-page table dump. The direct entry inherits reset values for SCTLR,
TCR, TTBR0 and VBAR that differ from the earlier UEFI entry. The
observer compares the common fields at nine stops, including the same
SCTLR, TCR, TTBR0, TTBR1 and VBAR at the first C instruction and five
later stops. QEMU 8.2.2 logged the same missing `vgabios-ramfb.bin`
option ROM warning as the old capture. Live screen pixels are checked
against guest RAM at each raster sample.

## What changed and when

The frame begins at guest PA `0x46ca0000`. The visible 800 × 600
BGRX frame uses 1,920,000 bytes. Its 469 mapped 4 KiB pages extend to
`0x46e75000` exclusive, including 1024 bytes of page padding.

| Stop | Observed result |
| --- | --- |
| `0x88654f2a8` before TCR | Completed pool matches the old 139,264 bytes. The low vectors are at `0x88654e000` |
| `0x88654f34c` after VBAR | High vector address `0xfffffff007548000` is in VBAR with MMU still off |
| `0x88654f418` before SCTLR | The debugger can read the green marker at its physical address |
| `0x88654f41c` before ISB | SCTLR.M is set. The same debugger VA request returns E14. Both roots exclude the frame |
| `0x88654f420` after ISB and `0xfffffff007c2bc04` at arm_init | Identity and KVA bootstrap mappings exclude all 469 framebuffer pages. The host still sees the same frame |
| During arm_vm_init | Switching TTBR1, then TTBR0, then TCR does not establish the mapping at any sampled point |
| `0xfffffff007513624` | The call to ml_io_map_unmappable carries PA, rounded size 0x1d5000 and flags 7. The reserved KVA has no alias yet |
| `0xfffffff007522c24` then `0xfffffff007522c28` | The first STR changes the mapped page count from zero to one |
| `0xfffffff007522d94` | All 469 consecutive pages exist before TLBI VMALLE1IS. The capture steps through TLBI and the subsequent DSB ISH and ISB |
| `0xfffffff007513628` | Mapping returned in X0. The physical frame and the returned VA agree on the marker. The console VA remains unpublished |
| `0xfffffff0075136c8` then `0xfffffff0075136cc` | STR publishes the new VA in the console structure |
| `0xfffffff007515f64` | The old display survives up to gc_enable entry |
| `0xfffffff007516308` | A write watchpoint at (352, 252) catches STP Q0,Q0. One step changes eight green pixels to black and leaves every other byte unchanged |

The debugger's E14 is a failed host translation request. It does not
establish a synchronous guest exception. Each full scan walks TTBR1
tables and either the bootstrap TTBR0 or the empty early VM TTBR0.
The watchpoint measures a selected marker, with no claim about other
earlier stores. The old archive proves two mapped endpoints at its later
panic. The new traces add full mapping coverage and the store boundary.
All conclusions apply to this virtual configuration only.

## Reproduce

Run at the repository root. The private input tree for the previous
source comparison and the ordinary archive must be present. The
offline commands need neither QEMU nor a new compilation.

```sh
runs=../round4/a04/fb-early
(cd "$runs" && sha256sum -c SHA256SUMS)
OPD_RAMFB_RUNS="$runs" OPD_SOURCE_CHAIN=chain \
  python3 -B -m unittest -v source_checks.test_compare source_checks.test_ramfb
python3 -B -m source_checks.ramfb "$runs/run-04" \
  --replay b565b93ff83da44d7f9e15a7ea7ae269022a51e6b58724d014c38184ccdc8d05
```

A fresh capture requires AArch64 GNU binutils, QEMU and fdtget.
The output directory must be new. Use `--archive PATH` if the old
`test-gsws3hdj` directory is elsewhere.

```sh
systemd-run --user --scope --quiet -p MemoryMax=512M -p MemorySwapMax=0 \
  python3 -B -m source_checks.ramfb "$runs/new-capture" --capture
```

Capture immediately replays its own observations. Each record includes
the compiler output digest, command, register samples, referenced table
and frame digests, compressed observations and memory statistics.
Keep the complete directory and independently record the printed
result digest. Input SHA-256 identities and debugger samples serve
different purposes. An address, pixel or digest by itself cannot
establish a physical-device milestone.

| Capture | Published KVA | Peak host bytes |
| --- | --- | --- |
| Archived UEFI test, late sample | 0xfffffff01b000000 | Unmeasured here |
| run-02 | 0xfffffff033600000 | 223473664 |
| run-03 | 0xfffffff03fe00000 | 201207808 |
| run-04 | 0xfffffff054a00000 | 202317824 |
