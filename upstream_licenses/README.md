# OPD2511 公开源码许可和重建输入

核验于 2026-12-27 UTC。基于 [B35 源码锁](../b35/locks.json)、[B36 组件锁](../b36/providers.json)、[M1 派生记录](../m1/derived.json)、[板级引用](../board/sources.json)、[UFS 公共来源](../board_storage/ufs_sources.json)、[外设锁](../peripherals/pins.json)及[图形源码锁](../graphics_stack/sources.json)。[review.json](review.json) 记录 21 个公开仓库提交、许可文档 Git blob 和文件级核对结果。各链接指向固定版本，缺少根许可时指向该次仓库快照。

**适用范围**为可复现构建准备与来源追踪。组件出现在输入锁中，可能只是生成工具、接口参考或独立测试的输入。没有逐件清点最终链接内容，不判定许可证相容性或完整产品的再分发资格。

## 内核及构建依赖

| 固定来源与原文 | 工程采用情况 | 分发前待核 |
|---|---|---|
| [xnu ac9718fb1](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/APPLE_LICENSE)，APSL 2.0 | B35 使用 xnu-12377.121.6。B35 列有 185 条补丁记录，M1 派生清单另列 23 个源码路径及 ArmCpu blob。前者是输入清单计数，不等于 M1 最终改动数量。 | 对实际交付包检查改动范围、修改日期、源代码可得性和外部部署范围。 |
| [IOStorageFamily 7edb88fba](https://github.com/apple-oss-distributions/IOStorageFamily/blob/7edb88fbae296fb7c8ce2f64e115e116e566d51c/APPLE_LICENSE)，APSL 2.0 | B36 组件源 | 许可文本与 XNU 的 APPLE_LICENSE 为同一 Git 对象。按实际纳入的文件核查第三方声明。 |
| [libplatform b7ed7cf5c](https://github.com/apple-oss-distributions/libplatform/blob/b7ed7cf5cf7dd12b98672435db2225a860f199d8/LICENSE)、[libdispatch 701f4d1a2](https://github.com/apple-oss-distributions/libdispatch/blob/701f4d1a24ae9c6863901bbbb22624b7d1b87321/LICENSE)，Apache 2.0 | B35 辅助来源 | 两份 LICENSE 为同一 Git 对象。对照第 4 节检查条款副本、修改标志、适用声明及 NOTICE。 |
| [AvailabilityVersions 149b1777f](https://github.com/apple-oss-distributions/AvailabilityVersions/tree/149b1777f3e8c2133042d8e188f72e3adf6a7110)、[libpthread 1f4f5265b](https://github.com/apple-oss-distributions/libpthread/tree/1f4f5265b319111142f1bf3a27d4484ef5a98314) | 分别见 B35 与 B36 | 这两个固定版本根目录未见标准许可文件，具体采用文件的通知尚需核实。 |
| [UniXNU 0531d414f](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/LICENSE)，BSD-2-Clause-Patent | B35 构建体系及源码补丁来源 | 保留自身版权、条件与免责文本。上游补丁涉及的 Apple 原始文件仍按各自来源记录。 |
| [ArmCpu 13a27d44b](https://github.com/UniXNU/ArmCpu/blob/13a27d44b1693cfe9073af6ab6264f8a307eccf7/LICENSE)、[ArmDTPlatform 8491e9868](https://github.com/UniXNU/ArmDTPlatform/blob/8491e9868afb0571385a875a9c1a4cb3f0dadd18/LICENSE)、[RamBlock 847e72070](https://github.com/UniXNU/RamBlock/blob/847e7207056bd9d2b93543b43cc272fdf6ebf57d/LICENSE)，BSD-2-Clause-Patent | B36 独立仓库。M1 的 ArmCpu 另有[本地修改](../m1/armcpu-wfi.patch)。 | 已核验 [ArmCpu.LICENSE](../platform_irq/ArmCpu.LICENSE) 与所锁版本字节一致。另两份许可证的版权归属分别核对。 |

[APSL 第 1 节](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/APPLE_LICENSE#L29-L65) 定义受覆盖代码、修改和外部部署范围。[第 2.1 至 2.4 节](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/APPLE_LICENSE#L82-L146) 是准备分发材料时的核对依据。保留适用原始通知，核对 Exhibit A 和改动日期。若修改属于该条款定义的外部部署，检查接收方获取相应修改源码的方式和期限，覆盖部署持续期与首次部署起十二个月中较长者。仅提供可执行版本时，另查代码和文档中的获取说明。还需查阅第 3 节相关授权。此清单没有确认实际交付方式是否触发这些条款。

[UniXNU 的条件与专利条款](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/LICENSE#L1-L38) 区分源代码中的通知和二进制随附材料中的通知。BSD-2-Clause-Patent 应按完整原文记录。不能只用普通二条款 BSD 的名称代替。

## Linux 设备树与板级资料

- [OPPO-Pad-5-Pro-macOS 1c42c75a3](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/tree/1c42c75a3682133055f0293b48e55ff4772922c9) 是构建板级来源。公开 [sm8850.dtsi](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/sm8850/dts/sm8850.dtsi) 标记 BSD-2-Clause-Patent。[opd2511.dts](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/dts/opd2511.dts) 未检出 SPDX，仓库根目录及两个 DTS 文件目录也未见独立 LICENSE。包含关系不能单独解决该文件授权问题。
- [UFS 审核说明](../board_storage/UFS_TOPOLOGY.md)中的 26 个公开文件用于离线依赖核对。[android_kernel_modules_and_devicetree_oppo_sm8850 9c00d7602](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/tree/9c00d76025550b3e60b25ea1e210cf3160540f6c) 下的 5 份 Qualcomm 设备树声明 BSD-3-Clause，4 份 OPLUS 覆盖文件未检出 SPDX，参见[Qualcomm 样例](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/qcom/canoe-mtp-overlay.dtso)和[OPLUS 样例](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/oplus/iceland-25926-canoe-overlay.dtso)。这四份文件的适用条款仍需查证。
- [android_kernel_oppo_sm8850 6e9dd7c9b](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/COPYING) 的四个驱动源文件标记 GPL-2.0-only。五份绑定头中三份可在 GPL-2.0-only 和 BSD-2-Clause 间选择，一份标记 GPL-2.0-only，一份保留 GPL-2.0 原文。[android_kernel_common_oppo_sm8850 f2684f691](https://github.com/oppo-source/android_kernel_common_oppo_sm8850/blob/f2684f691d2d585064cdb3aa5c1087b53943b946/COPYING) 的两份中断头标记 GPL-2.0 OR MIT，GPIO 头标记 GPL-2.0 OR BSD-2-Clause。
- [linux a79543c10](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/COPYING) 的三份 UFS 绑定 YAML 各有 GPL-2.0-only OR BSD-2-Clause 表达式，两份驱动源码分别标记 GPL-2.0-only 和 GPL-2.0-or-later。公开内核根目录的 COPYING 与两份 OPPO 内核仓库所列文件相同。逐文件记录原始 SPDX，不能把[系统调用说明](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/LICENSES/exceptions/Linux-syscall-note)扩展到任意驱动和设备树。固定的许可文本包括 [GPL-2.0](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/LICENSES/preferred/GPL-2.0)、[BSD-2-Clause](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/LICENSES/preferred/BSD-2-Clause)、[BSD-3-Clause](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/LICENSES/preferred/BSD-3-Clause) 和 [MIT](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/LICENSES/preferred/MIT)。

## 图形驱动与生成输入

| 来源 | 已核验的声明和使用位置 | 仍需核实 |
|---|---|---|
| [Adreno740 0bd6c5e45](https://github.com/UniXNU/Adreno740/blob/0bd6c5e4528833401bd635224862c3f111587866/LICENSE)、[AdrenoPM4 282606b52](https://github.com/UniXNU/AdrenoPM4/blob/282606b528b2595bc4274ea7490b62b323f35a5f/LICENSE)、[ArmSmmu4K caa70b011](https://github.com/UniXNU/ArmSmmu4K/blob/caa70b01196ddc4c19f464076478aece48e1e389/LICENSE) | 三个独立仓库根许可均为 MIT。[Adreno740.LICENSE](../peripheral_contracts/Adreno740.LICENSE) 与固定提交完全一致。外设锁为板级 GPU 单元列出这三个依赖。 | 按实际纳入的部分保留版权和许可文本。各项目的通知内容不完全相同。 |
| [AdrenoFirmware 20ad3d7ac](https://github.com/UniXNU/AdrenoFirmware/blob/20ad3d7aca14bd46aecab6335c780f5413fa054b/LICENSE) | 外设锁列出的另一源码依赖。根许可原文为 BSD-2-Clause-Patent。 | 本次只查公开许可元数据。未检查任何固件内容或其分发条件。 |
| [板级 GPU 包](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/tree/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/adreno840) | 外设锁内七项的 Git 对象匹配。其中六项为 BSD-2-Clause-Patent，NativeAdrenoGpuContext.h 为 MIT。 | 没有把此结果扩展到该目录的其他文件。 |
| [NativeMetal 5620c1960](https://github.com/zhangxucheng018/NativeMetal/tree/5620c1960cfd2d2fb6588a87cbf409ea61e52134) | 42 个直接锁定输入中 27 个标记 MIT，另有 14 份 Rust 源码和一个 JSON 不带 SPDX。[工作区](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/Cargo.toml)声明 MIT、0.1.0、Edition 2024。[backend-xnu-adreno](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/rust/backend-xnu-adreno/Cargo.toml)、[metal-plan](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/rust/metal-plan/Cargo.toml)继承工作区许可，[schema](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/schema/rust/Cargo.toml)独立声明 MIT。 | 该提交未见根 LICENSE。Cargo 声明只按对应包使用，另查配套通知和第三方生成物。 |
| [mesa 85fda3b36](https://gitlab.freedesktop.org/mesa/mesa/-/raw/85fda3b36405bcaea8bffc64aa4f2651dc90770d/docs/license.rst) | Mesa 许可说明要求逐件查验。工程直接使用的四份 Freedreno 文件均标记 MIT。另有[固定生成清单](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/manifests/mesa_pin.json)指向同一 Mesa 提交及 Git 树。 | 20 份生成输入中两份标记 MIT，16 份文件引用[独立版权文本](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/pm4-a740/third_party/mesa-registers/xml/freedreno_copyright.xml)。11 个生成头均未检出 SPDX。交付前核查生成源、生成器与随附版权文本的对应关系。 |

[图形测试说明](../graphics_stack/README.md)将 NativeMetal 与 Mesa 用于独立的宿主编译和 ABI 对照。没有从这些实验推断 M1 已链接图形包或 GPU 可工作。

## 构建平台和可重放检查

[项目构建工作流](../.github/workflows/opd2511-xnu.yml#L16-L66) 指定 macos-26-intel、x86_64、Xcode 26.6、iPhoneOS SDK 和 Python 3.11 以上，使用 arm64e-apple-ios27.0 交叉目标。工作流可复用现有 llvm-objcopy，也可临时安装 LLVM。Runner 镜像、具体 SDK 构建号、Apple Clang 与 llvm-objcopy 版本需要从每次实际构建记录确认。图形对照另用 WSL、Python 3.12、Mako、fdtget、Clang 和 LLVM 22、Rust 1.89。未核准 SDK、系统内容或成品的再分发，也未将版本锁匹配当成二进制复现结果。

在包含上述各项目录的主工作树执行以下命令。独立工作树可给命令追加 `--repo ../build-ci` 指向现有元数据。

~~~sh
python3 -B -m upstream_licenses.check
python3 -B -m upstream_licenses.check --public-root ..
~~~

第一条核对 21 组版本来源、两份本地许可副本、派生记录数量和工作流平台。第二条额外只读现有公开缓存，校验摘要后统计 112 个输入，即板级 9、UFS 26、NativeMetal 42、Mesa 4、寄存器生成输入 20、生成头 11。缺少缓存时可只做第一项。检查器没有网络访问，不执行第三方源码，不发布文件。Git blob ID 只用于比对公开对象。root_license_unassigned 表示没有给整个仓库指定统一许可，包含有独立说明的 Mesa。未检出 SPDX 不能单独证明某个文件未授权或可任意分发。
