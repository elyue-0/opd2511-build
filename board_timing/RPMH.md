# OPD2511 供电依赖与启动期保留范围

**物理操作保持 HOLD。** 工具读取已归档的 Android 设备树、启动镜像、平台登记记录和 EFI 内存图。只输出声明的依赖，所有当前投票、实际电压、资源所有权与可释放判断均保持未知。

## 复查与复用

在 WSL 工程根目录使用 Python 3、系统 liblz4 和 LLVM 22。保留 [A07 的 26 份固定输入](../board_storage/ufs_sources.json) 及 [五份补充文件的摘要](rpmh_source.py)。补充目录默认为 `../round4/a09/rpmh/1`，其下为 OPPO vendor 仓库的原始相对路径。可用 `--ufs`、`--extra` 和 `--fdt` 指向同一组文件的其他副本。运行过程无需网络。

```sh
python3 -B -m board_timing.rpmh
python3 -B -m board_timing.rpmh --resource L1D_E0 --resource L3D_E0
python3 -B -m board_timing.rpmh --consumer ufsphy_mem --consumer mdss_dsi0
python3 -B -m board_timing.rpmh --consumer qupv3_se19_spi --consumer qupv3_4
python3 -B -m board_timing.rpmh --full
python3 -B -m unittest -v board_timing.test_rpmh
```

`Supplies.resolve()` 接受已启用节点的符号或绝对路径，沿调节器父引用和声明的时钟提供者收集可能的依赖。遇到超出本次核对范围的 RPMh 时钟会停止。查询触控时，预设配置还包含 SPI 和 QUP 两级父设备。查询显示时，预设配置取主副显示节点、两路 DSI 控制器及 PHY 与 MDP 的并集。合并后的依赖范围用于保留现有资源。仅凭该范围不能确定哪些通道正在工作。

## 启动后应保留的资源

| 使用者 | 电源和时钟依赖 | 缺失的运行时证据 |
| --- | --- | --- |
| UFS 控制器与 PHY | [八个直接调节器](../board_storage/UFS_TOPOLOGY.md) 加上 GCC 的 cx.lvl、mx.lvl，时钟包括 xo.lvl、C8A_E0 | 当前操作点、投票、链路状态、SMMU 与控制权 |
| 显示 | L1D_E0、L3D_E0、L4B_E0、L11B_E0、L12B_E0、L13B_E0、cx.lvl、mx.lvl、mmcx.lvl，时钟包括 xo.lvl、C9A_E0 | 实际扫描通道、面板上电序列和交接状态 |
| 触控 | SPI19 和 QUP 的时钟经 GCC 关联 cx.lvl、mx.lvl、xo.lvl | NT36536 节点没有直接供电属性，芯片实际供电与复位仍待验证 |

另保留两条显示固定电源的启动声明。display_panel_avdd 为 5.5 V，display_panel_vdd 为 1.1 V。两者均为 GPIO 调节器，具有 boot-on 和自身代理引用。未确认当前使能状态或具体面板归属。

* [L1D_E0](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/qcom/canoe-regulators.dtsi#L730-L769) 共有 12 条启用消费者供电引用，UFS PHY 的 PLL 和两路 DSI 控制器共用它。[L3D_E0](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/qcom/canoe-regulators.dtsi#L789-L828) 共有 6 条，UFS PHY 的 QREF 和两路 DSI PHY 共用它。两者还有 USB 或相机消费者。L3D 声明为 880,000 微伏，不能由 vdda-0p9 这个名字反推出 900,000 微伏。
* 两个资源各有同时覆盖运行与休眠的投票、仅运行态的常开投票、仅休眠态且初始使能为零的投票。[驱动按两个集合逐寄存器取最大值并合并有效位](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/regulator/rpmh-regulator.c#L738-L770)，随后处理 ARC、关闭模式和唤醒请求。单个休眠初值无法决定最终使能。ARC 以等级表示，解析器把它与微伏分开。
* L4D_E0 有两个独立的 UFS 引用。VCCQ 和 VCCQ 代理即使指向同一调节器，也各自保留。整个图里共 115 条直接供电引用、2 条投票父依赖、9 条启动代理和 56 条[过流监测引用](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/regulator/qti-ocp-notifier.c#L57-L87)。监测代码获取调节器名称后释放引用。另有 22 条空映射单独报告。代理自引用不作为父依赖递归。
* [Canoe 时钟表](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/clk/qcom/clk-rpmh.c#L902-L925) 将 UFS ref_clk 和显示 div_clka9 分别映射到 C8A_E0 和 C9A_E0。两者是[可选资源](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/clk/qcom/clk-rpmh.c#L1013-L1024)。XO 普通输出与 AO 输出共同依赖 xo.lvl。[同资源时钟合并状态掩码](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/clk/qcom/clk-rpmh.c#L225-L236)，AO 输出覆盖运行及唤醒，普通输出另含休眠。这里只说明提供者关系，未测得时钟使能或频率。

## 来源与边界

[APPS RSC 的 drv@2](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/qcom/canoe.dtsi#L1180-L1214) 指向 PSCI 的 cluster-pd2，[TCS 类型](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/include/dt-bindings/soc/qcom,rpmh-rsc.h#L8-L14) 对应运行 3、休眠 2、唤醒 2、控制 0、快速路径 1。Android 平台设备清单列出了全部 83 个调节器资源，iomem 列出了 drv-2。四份 EFI 图均未覆盖这一驱动窗口。[命令数据库](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/qcom/canoe.dtsi#L3971-L3975) 位于 0x81c60000 起的 128 KiB no-map 保留区，四份 EFI 图都将其包含在更大的保留区。没有实际内容，无法完成[名称、地址、附加信息与从设备标识的对应](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/soc/qcom/cmd-db.c#L179-L267)。

公开调节器声明与四个 Canoe/CanoeP 原厂基础 DTB 的 83 个资源和 94 个投票节点逐字段一致。与运行时设备树相比，L14B 的最大和初始电压从 3.2 V 变为 2.8 V，LS1B 至 LS4B 增加常开声明。核对外部符号修正表、片段目标和实际属性后，原厂 DTBO 1、2、3、4 都能解释六处变化，8 仅覆盖 LS3B 与 LS4B。没有据此确定唯一启动覆盖文件。四个基底和运行时树的 DSI 共轨关系一致。

原厂 vendor_boot 中的 cmd-db、proxy-consumer、qcom_rpmh、rpmh-regulator、clk-rpmh 均列入 modules.load。工具从原始 ELF 重定位确认 RPMh 调节器模块引用命令数据库、投票接口和同步回调。原厂代理模块的同步回调存在通往释放函数的调用，后者引用 regulator_disable 和 regulator_put。公开实现的[同步回收路径](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/drivers/regulator/proxy-consumer.c#L358-L388)与此一致。实际回调是否发生、固件是否仍持票、其他处理器投票与板端电源轨状态均未观测。不要据此撤销任何启动投票。
