# Canoe interconnect dependencies on OPD2511

The offline checker ties the board's archived FDT and Android inventory to 9 modules from the saved vendor_boot image. It also checks 15 source files against [bus_inputs.json](bus_inputs.json) and reuses the separate clock and UFS source locks. Start in the WSL build-ci checkout with the original archives available. The optional --sources, --clock-files and --ufs flags select copies of the caches under ../round4/a09/paths, ../round4/a09/clocks and ../round4/a07/ufs.

~~~sh
python3 -B -m board_timing.bus_dependencies --full > report.json
python3 -B -m board_timing.bus_dependencies --path ufs-ddr
python3 -B -Werror -m unittest -v board_timing.test_bus_dependencies
~~~

The [Canoe provider](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/interconnect/qcom/canoe.c) supplies the link graph. The checker compares object layouts, compiled links and relocations to the source. A separate test traverses the graph in reverse, counting shortest paths to the requested destination. On this graph each of the 18 declared routes has exactly one shortest path. Equal-length alternatives and cycles have their own synthetic control. This only constrains the static graph. The [Linux core](https://github.com/oppo-source/android_kernel_common_oppo_sm8850/blob/f2684f691d2d585064cdb3aa5c1087b53943b946/drivers/interconnect/core.c) also needs registered providers at runtime.

| Client | Declared paths | Voters and requests |
| --- | ---: | --- |
| Display | 13 | Three HLOS paths, nine hardware CRM paths and one software CRM path. Each initialized hardware slot has idle and active handles. |
| SPI touch controller | 3 | HLOS QUP core, configuration and memory. Initial average and peak values are 51,000, 140,000 and 76,800 kB/s respectively. |
| UFS | 2 | HLOS ufs-ddr and cpu-ufs. Initial peaks are 7,643,136 and 819,200 kB/s with zero initial average. The 32 populated table entries were checked against all 720 compiled bytes. |

The 13 providers describe 228 nodes and 95 bus clock manager objects. These routes involve 61 objects. Ten nodes and seven managers are shared by multiple clients. Display, touch and UFS share bcm_acv, bcm_cn0, bcm_mc0, bcm_sh0 and bcm_sh1. Display and touch also share bcm_cn1. Touch and UFS also share bcm_sn0. The keepalive declarations cover bcm_cn0, bcm_mc0, bcm_sh0 and bcm_sn0. A single consumer going idle cannot establish that removing an aggregate vote is safe.

Only smmu_sde_unsec has an early mapping declaration among the four IOMMU client specifiers. Neither a shared domain nor an identity mapping follows from this. The inherited 3392 by 2400 GOP plane has a 13,568-byte stride and occupies 32,563,200 bytes of a 45,088,768-byte splash reservation. Keep the remaining 12,525,568 bytes reserved. The archived inventory contains 32 expected names. Binding, active bandwidth, scanout, firmware ownership and release conditions remain unknown. Physical handoff stays **HOLD**.
