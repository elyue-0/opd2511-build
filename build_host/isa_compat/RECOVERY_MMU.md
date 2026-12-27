# 恢复卷启动中的 EL1 观测边界

**最新严格五根集合的 28 组采样都读到三个策略字为 1，覆盖至 `_panic`。** 这说明了给定停点的字段值和所在内核页的属性。不能据此确认签名判断结果、用户地址空间中的映射或任一条用户指令已经执行。PID 1 和真机准入保持 HOLD。

~~~sh
python3 -B -Werror -m unittest -v build_host.isa_compat.test_recovery_mmu
python3 -B -Werror -m build_host.isa_compat.recovery_mmu
~~~

单测只使用合成的寄存器与高半区描述符。回放读取工作区 `build-ci/chain` 已保存的寄存器、TTBR1 读数与清单，复用[高位物理地址和权限检查](COLLECTION_MMU.md)。只解读 TTBR0 寄存器的数值，绝不以此遍历表或读取用户页。汇总 JSON 的 SHA-256 为 `992ddf816aa01440fea3695a3c4e65ffa6467868d0f6ac0218e5639d528266bb`。

## 三次运行分开计数

| 记录 | 配对停点 | 策略字组 | 首次变化后 TTBR0 基址 | 末个配对点 |
| --- | ---: | ---: | --- | --- |
| 最新严格 `test-nmw420yp`，集合 `413d4610…` | 131 | 28 | `0x128526000` | `_panic` |
| 先前失败 `test-vh31_rc_`，集合 `413d4610…` | 121 | 18 | `0x128523000` | `tc_mac_00_ret` |
| 历史五根 `test-ljj0hj6t`，集合 `8b7da3bc…` | 128 | 未采集 | `0x128529000` | `_panic` |

最新 `result.json` 摘要为 `b7cab2b432546e20ebc712a754d7b67356a3d5936124f9f13a0965719329608f`。本次使用的 265 个分件均匹配该报告清单。历史记录使用的 259 个分件亦匹配原清单。先前失败的 `failure.json` 摘要为 `afc058fad71190b0b99bc33aa0b5b16036cb600a40fd265dcb61dfc8eb5731cb`，原报告没有分件摘要。本次为其 246 个读取文件另记摘要清单，只能检查今后漂移。失败记录的 `_panic.json` 只供独立寄存器对照，缺失 `_panic-translations.json`，未计入配对停点，也未用最新样本补齐。

## 页表和策略字段

三次的记录都从 `vm_return` 开始计算。TTBR1 全程为 `0x127801000`。TTBR0 从 `0x127800000` 开始，最后一次看到原值的停点是 `init_bootstrap`，下一停点 `init_task` 首次显示不同值。最新和先前严格记录的对应索引均为 107、108，历史为 105、106，起点计为 0。三个记录 TCR_EL1 均为 `0x80022a5192511`，A1=0、AS=0。新的 TTBR0 值中 ASID 均为 1。最新原始寄存器为 `0x1000128526000`，应与上表基址区分开来。

最新样本 `_panic` 的内核 PC 为 `0xfffffff00c200c6c`，保存的路径落在 L3 页，PA 为 `0x10d200c6c`，EL1 只读可执行。所有配对点都检查内核 PC 及 `_cpu_ttep` 读数和属性。该组独立证据不判断 panic 原因。

[策略采样器](../../platform_lab/policy_sample.py)依次读取 `cs_system_enforcement_enable`、`cs_process_enforcement_enable` 和 `cs_library_val_enable`。最新与先前严格样本的三个物理位置均为 `0x108e19260`、`0x108e19264`、`0x108e19268`。同一运行中路径和槽位稳定，最新的 L3 描述符槽是 `0x1278060c8`，先前失败样本为 `0x1278070c8`。跨运行不可直接套用表地址。

* 最新记录中从 `_atm_init` 到 `_arm_vm_prot_finalize` 的 8 组观察均为 EL1 可写、禁止执行。自 `_bsd_init` 到 `_panic` 的 20 组均为 EL1 只读、禁止执行。两侧的叶项仅 AP 只读位不同。先前失败记录分别为 8 组和 10 组。
* `vm_finalize_ret` 没有读这三个字。其权限变化只能定位到 `_arm_vm_prot_finalize` 与 `_bsd_init` 两个观察点之间。即使 `_cpu_ttep` 所在页在返回时已经只读，也不能将其观测时点移用于策略字所在页。
* 历史五根记录没有对应字段读数，已保留的 TTBR1 路径也未覆盖严格样本使用的同一虚拟页或物理页。无法据此确定旧集合内这三个字段的运行时值和对应映射。
