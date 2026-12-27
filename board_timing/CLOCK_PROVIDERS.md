# OPD2511 设备时钟和中断查询

**保持 HOLD。** 查询使用同一份 OPD2511 归档 FDT、原厂 vendor_boot 里的七个模块和固定版本的 OPPO 源码。它不执行模块，也不接触设备。结果只给出驱动声明可能使用的输入与路径。不能据此推断当前父时钟、频率、中断到达、固件所有权或可关断资源。

## 离线复查

从集成后的工程根目录运行。依赖 [UFS 输入](../board_storage/ufs_sources.json) 和 [RPMh 输入](RPMH.md)。[附加清单](clock_inputs.json) 中每个相对路径的首段数字是仓库数组下标，后面是该提交内的路径。默认目录依次是 `../round4/a07/ufs`、`../round4/a09/rpmh/1`、`../round4/a09/clocks`，可用 `--ufs`、`--rpmh-files`、`--sources` 改写。归档路径和摘要继承自 UFS 与 Android 供电工具。

```sh
python3 -B -m board_timing.clock_providers --consumer ufsphy_mem --clock rx_sym0_mux_clk
python3 -B -m board_timing.clock_providers --consumer mdss_dsi0 --clock esync_clk
python3 -B -m board_timing.clock_providers --consumer qupv3_se19_spi --clock se-clk
python3 -B -m board_timing.clock_providers --full
python3 -B -m unittest -v board_timing.test_clock_providers
```

`load()` 读取摘要固定的材料，`inspect(model, full=True)` 返回声明、分支、终点、可能的共享资源、中断域和模块摘要。查询一个设备时使用 FDT 符号或绝对路径，时钟名取自该节点的 `clock-names`。NT36536 设备本身没有时钟引用，查询时选择父 SPI19 和 QUP4。方括号里的数字是原始选择器编码，保留非连续取值。该解析器面向固定版本的 C 声明和 AArch64 ELF 重定位，输入变动后需要重新核对。

## 被遗漏的父时钟

12 个节点共 58 条时钟引用，遍历到 60 个控制器对象。GCC、DISPCC、DISPCC_MX 和 TCSRCC 四张 OF 表合计 282 个槽位，原厂模块中有 258 个指向相符对象的指针和 24 个空位。对涉及的 13 张父选择表和 8 张频率表同时核对声明、二进制内容和使用它们的时钟对象指针。49 行频率使用[原版 RCG 数据结构](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/clk/qcom/clk-rcg.h#L11-L21)重建，另核对每张表的结尾。选择器、驱动枚举值、OF 绑定号和频率表行号各自独立。

* 三组设备共有 40 个时钟名存在通往 `xo.lvl` 的候选路径。普通和常开投票保持区分。显示主副节点的两个附加 RPMh 终点为 `C8A_E0` 和 `C9A_E0`。五个只有门控声明的时钟保留为未知上游，包括 TCSR 的 UFS 参考使能。它们没有合并成一个共享源。
* UFS 的 AXI、UniPro 和 ICE 三条分支在 100 MHz 工作点均指向选择器 6 的 `gcc_gpll0_out_even` 三分频，在 403 MHz 工作点均指向选择器 5 的 `gcc_gpll4` 二分频。两路 RX 和一路 TX 各自与 PHY 共用符号时钟复用器。[选择器 0 和 2](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/clk/qcom/gcc-canoe.c#L323-L353)分别通向 PHY 符号输入及 XO。[固定时钟的 1000 Hz 声明](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/qcom/canoe.dtsi#L1448-L1467)不提供链路实测速率。参见[UFS 工作点表](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/clk/qcom/gcc-canoe.c#L1599-L1644)。
* SPI19 在 GCC 中取编号 128 的 WRAP4 S0 分支，[该分支](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/clk/qcom/gcc-canoe.c#L1399-L1411)实际复用[WRAP1 S4 的 18 行表](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/clk/qcom/gcc-canoe.c#L897-L917)。若请求达到 12 MHz 上限，且 GENI 按此静态表枚举，过采样 1 或 2 时首个精确匹配均为 48 MHz，后续分频分别为 4 或 2。该行选择 `gcc_gpll0_out_even`，与 UFS 低工作点共用父链。[SPI 驱动](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/spi/spi-msm-geni.c#L697-L723)与[GENI 匹配函数](https://github.com/oppo-source/android_kernel_common_oppo_sm8850/blob/f2684f691d2d585064cdb3aa5c1087b53943b946/drivers/soc/qcom/qcom-geni-se.c#L618-L657)给出算法。[硬件版本](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/spi/spi-msm-geni.c#L2283-L2302)会影响过采样，[DFS](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/clk/qcom/clk-rcg2.c#L2481-L2507)可替换静态表。运行中实际表、父链及线速均未知。
* DSI0 的 ESYNC 与 OSC 的 OF 编号同为 0，分别属于 DISPCC 和 DISPCC_MX。[ESYNC](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/clk/qcom/dispcc-canoe.c#L261-L273)和[OSC](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/clk/qcom/dispcc-canoe.c#L348-L359)都可能经过 MX 的 PLL2，回到声明 32000 Hz 的 sleep_clk。[DISPCC 的 iface](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/qcom/canoe.dtsi#L1528-L1557)引用 GCC 编号 14，该槽位没有可调用的时钟对象。[GCC 探测逻辑](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/clk/qcom/gcc-canoe.c#L4009-L4044)将其列入保持使能的集合。EFI 切换时的门控状态缺乏观测。
* 两个 PHY 的 `pll-label` 为 `dsi_pll_3nm`，`cell-index` 分别为 0 和 1。[PHY 调用](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/display-drivers/msm/dsi/dsi_phy.c#L491-L506)、[PLL 分派](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/display-drivers/msm/dsi/dsi_pll.c#L289-L316)及[3nm 输出注册](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/display-drivers/msm/dsi/dsi_pll_3nm.c#L921-L1025)将每个 PHY 的本地 0、1 号映射到对应 byte、DSI 输出。原厂 msm_drm 有三套同名对象，核对各代 10 个重定位目标后确认互不别名。显示节点的直接 phandle 引用与[字节和像素时钟的候选父源](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/clk/qcom/dispcc-canoe.c#L217-L231)可以按输出名关联。后者依赖[公共时钟框架的按名查找条件](https://github.com/oppo-source/android_kernel_common_oppo_sm8850/blob/f2684f691d2d585064cdb3aa5c1087b53943b946/drivers/clk/clk.c#L499-L514)，实际注册和选择未知。专用 byte 与 pixel 操作也不能仅凭公共频率表中唯一的一行推断线速。

## 中断编号的边界

| 来源 | 所属域和编号 | 对应 GIC INTID |
| --- | --- | --- |
| UFS 主机 | GIC SPI 265 | 297 |
| MDP | GIC SPI 83 | 115 |
| SPI19 控制器 | GIC SPI 856 | 888 |
| TLMM 汇总 | GIC SPI 208 | 240 |
| 触控 GPIO 的 PDC 父路径 | TLMM 158 → PDC 104 → GIC SPI 615 | 647 |

DSI 控制器挂在 [SDE 的 32 路单单元域](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/display-drivers/msm/sde/sde_core_irq.c#L588-L608) 下。FDT 中的两组值按该域分别拆为 `[[4],[0]]`、`[[5],[0]]`。[DSI 中断请求](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/display-drivers/msm/dsi/dsi_ctrl.c#L3222-L3254)取索引 0，对应本地 4 和 5。第二个 0 是单独的说明符。

触控原始标志保留为 `0x2002`。核对[Canoe 的 93 项唤醒表](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/pinctrl/qcom/pinctrl-canoe.c#L2664-L2682)及原厂模块后，PDC 输入 104 落入[起点 98、父 SPI 起点 609、长度 32 的区间](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/qcom/canoe.dtsi#L435-L448)。[PDC 映射](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/irqchip/qcom-pdc.c#L379-L397)按偏移得到 615。层级建立时，[PDC 域标识](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/irqchip/qcom-pdc.c#L523-L539)满足[父域处理条件](https://github.com/oppo-source/android_kernel_common_oppo_sm8850/blob/f2684f691d2d585064cdb3aa5c1087b53943b946/include/linux/soc/qcom/irq.h#L28-L34)，[GPIO 驱动](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/pinctrl/qcom/pinctrl-msm.c#L1699-L1716)跳过直连线路。[唤醒能力检查](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/pinctrl/qcom/pinctrl-msm.c#L1599-L1640)仍取决于硬件位。SPI19 传输完成与触摸事件属于不同的中断。这里只说明静态路径，无法判断处理程序是否已安装或哪条线路实际触发。
