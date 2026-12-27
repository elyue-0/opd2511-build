# OPD2511 UFS dependency audit

**Storage admission remains HOLD.** The offline check joins the archived
Android device tree with selected public declarations and driver consumers.
It never opens a controller, partition or raw disk. It performs no register
access, driver compilation or device programming.

```sh
python3 -B -m board_storage.ufs_topology
python3 -B -m unittest -v board_storage.test_ufs_topology
```

[The source manifest](ufs_sources.json) pins 26 public inputs by repository,
revision, original path and SHA-256. The keys are the cache filenames in
`../round4/a07/ufs`. The default FDT is the frozen
`/mnt/e/OPD2511-rescue/live-opd2511-20261225.dtb`. For relocated copies
use `--sources` and `--fdt` or set `OPD_UFS_SOURCES` and `OPD_UFS_FDT`
for the tests. The audit also uses the existing locked UniXNU FDT reader and
the two local XNU reference trees. The deterministic JSON SHA-256 is
`0b23708655d7774d790c9f860946912de52d4d822b0d8bb0494fc909ca29d29f`.

## Scope of the board match

All four public Iceland overlays in the manifest include the same
[MTP overlay](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/qcom/canoe-mtp-overlay.dtso).
Only [25926](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/oplus/iceland-25926-canoe-overlay.dtso)
matches the saved model string. The captured root lacks `oplus,project-id`.
Its eight MSM ID pairs form a strict subset of the twelve in this public
overlay. The model match cannot establish an exact project or build.

The [base DTSI](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/qcom/canoe.dtsi#L2907-L3000)
disables both the host and [PHY](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/qcom/canoe.dtsi#L2196-L2218).
The [MTP declarations](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/qcom/canoe-mtp.dtsi#L80-L133)
enable them and add supplies and reset references. The audit checks only the
selected source blocks. It resolves their labels through saved FDT symbols,
checks provider status, argument widths and pinned header constants, and
compares the resulting ordered cells to consumer properties. The restricted
parser handles the reviewed declarations without compiling a device tree.

| Dependency | Confirmed in the capture | Engineering consequence |
| --- | --- | --- |
| Clock and power | Two lanes per direction, nine clocks per host and PHY, distinct GCC power domains | Preserve independent host and PHY lifetimes. The three fixed symbol-clock declarations cannot establish negotiated lane speed. |
| Operating points | Two nine-field vectors. Only core, UniPro core and ICE core have nonzero entries at 100 and 403 MHz | These are declared operating points. Other clock rates and the live point remain unobserved. |
| Supplies | Five host references and four PHY references resolve to eight RPMh regulators. VCCQ and its proxy share L4D | Account for the shared vote. Both active and sleep vote sets are declared. Actual retention remains unmeasured. |
| Reset | GCC host reset, host-provided PHY reset and an active-low TLMM device reset | A naive node dependency sort cycles. Both Linux drivers register the host reset provider before acquiring the PHY. |
| Bandwidth | Two interconnect paths span UFS to DDR and CPU to UFS configuration | Bus availability needs separate verification from clock availability. |
| Translation | The host depends on apps SMMU and declares fastmap, coherent DMA and a 4 KiB low IOVA reservation | The dependency property is separate from the eight regulator votes. Neither coherence nor the SMMU handoff property establishes the post-EBS translation or DMA ownership. |
| Interrupts | The SPI and GIC ITS references resolve through separate properties | Equal numeric values for an ITS device ID and a stream ID have separate meanings. Delivery remains unverified. |

The [OPPO regulator consumer](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/regulator/rpmh-regulator.c#L2072-L2082)
decodes the two vote bits. The [OPPO UFS suspend and resume paths](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/ufs/host/ufs-qcom.c#L1942-L2075)
branch on link and PM state, lane clocks, regulator votes and power domains.
The [vendor initialization path](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/ufs/host/ufs-qcom.c#L3941-L3972)
and [Linux initialization path](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/drivers/ufs/host/ufs-qcom.c#L1620-L1650)
agree on reset-provider ordering. The upstream [common binding](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/Documentation/devicetree/bindings/ufs/qcom%2Cufs-common.yaml)
covers shared properties. The [SM8650-family schema](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/Documentation/devicetree/bindings/ufs/qcom%2Csm8650-ufshc.yaml#L12-L70)
does not select this single-compatible FDT. Its eight-clock list omits the
captured host's fifth clock, `core_clk_ice`. The comparison provides no
basis for transplanting an adjacent SoC's description.

## XNU support boundary

Three [OPD2511 reference](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/tree/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511)
files match the corresponding Iceland sources byte for byte. The
[board patch](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/patches/xnu-12377/iceland-board-ufs-pac.patch#L226)
documents legacy doorbell mode and an unchanged SMMU. Its
[read retry](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/patches/xnu-12377/iceland-board-ufs-pac.patch#L778-L798)
covers a single Hibern8 recovery attempt. The other two files supply
[NativeUfs](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/package/IcelandSourceStorage.cpp#L392)
and the [block window](WINDOW.md). The JSON lists the exact IOKit PM,
mapping and interrupt tokens absent from these three files only. This
limited source scan cannot rule out platform services elsewhere.

The next evidence needed for an actual driver includes resource ownership
at handoff, a guaranteed DMA mapping contract, verified clock and power
lifetimes, interrupt delivery, and suspend/resume behavior. The static
results confer no authority to probe the device or use the reference
storage path.
