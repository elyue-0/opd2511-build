# 26C5035r 触控驱动的公开源码基线

截至 2026-12-27 UTC，**工程采用的八项 Apple 源码提交与 macOS 26.5 发行树完全一致**。本次查到的最高公开版本标签为 xnu-12377.121.6、IOHIDFamily-2238.120.5 和 macos-265。未找到 macOS 27.3 26C5035r 对应的公开发行树或 xnu-13432.60.57 标签，不能据此确认目标内核集合的二进制接口。

[锁定的 UniXNU 配置](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/profiles/os/macos-27.3-26C5035r/profile.toml#L1-L18) 将此方案标为 macos-27.3-26C5035r，配置项 darwin 为 25.5.0，XNU 和 DriverKit 均选 12377.121.6。配置注释提到目标原厂内核为 13432.60.57。该数字是 UniXNU 的说明，本次没有通过 Apple 同版本源码或实际内核集合验证。[该配置下的 IOHIDFamily 来源](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/profiles/os/macos-27.3-26C5035r/profile.toml#L172-L186)也明确采用 macOS 26.5。只看 Apple 仓库的 main 会拿到更早版本，核对应以发行标签解引用后的提交为准。

## Apple 发行树与接口变化

| 项目 | [macos-264](https://github.com/apple-oss-distributions/distribution-macOS/tree/9c3c91eadd7417bc51c2d6c7bdaf8ce7dd902101) | [macos-265](https://github.com/apple-oss-distributions/distribution-macOS/tree/83390100289cedfe669c31a96c94326d31afa1ed) | 本地记录 |
|---|---|---|---|
| XNU | [12377.101.15](https://github.com/apple-oss-distributions/xnu/tree/5c306bec31e314fa4d8bbdafb2f6f5a6b7e7b291) | [12377.121.6](https://github.com/apple-oss-distributions/xnu/tree/ac9718fb1af618d5ce8678d0dc6e8a58f252216f) | [B35](../b35/locks.json) |
| IOHIDFamily | [2238.100.59](https://github.com/apple-oss-distributions/IOHIDFamily/tree/777ccd9698845aadf711e32d843c8c9b777431d9) | [2238.120.5](https://github.com/apple-oss-distributions/IOHIDFamily/tree/e31e90a24c27ad6cbe981650d12a1a4124065b03) | [触控引用清单](../touch_input/provider_sources.json) |
| IOGraphics | 76285384 | [IOGraphics-600，76285384](https://github.com/apple-oss-distributions/IOGraphics/tree/76285384ff0ce63965a21b8023bf6d7e447fcc19) | 同一份图形类型头 |
| 其他五项 | libplatform 为 2512ffd8 | libplatform 为 b7ed7cf5 | AvailabilityVersions、libdispatch、libpthread 和 IOStorageFamily 在两版之间保持不变，见 [B36](../b36/providers.json) 和 [完整记录](versions.json) |

逐路径比较两个发行版下 GitHub 返回的完整公开目录树，按文件 Git 对象 ID 判断内容是否改变。

- [IOHIDFamily 26.4 树](https://api.github.com/repos/apple-oss-distributions/IOHIDFamily/git/trees/777ccd9698845aadf711e32d843c8c9b777431d9?recursive=1)和[26.5 树](https://api.github.com/repos/apple-oss-distributions/IOHIDFamily/git/trees/e31e90a24c27ad6cbe981650d12a1a4124065b03?recursive=1)各有 189 个 .h 与 3 个 .iig，路径和内容全部相同。工程使用的 14 个 HID 头及 1 个图形头均与 26.5 公开对象对应。回退到 26.4 的 IOHIDFamily 没有补齐新的头文件。
- [XNU 26.4 的 iokit 树](https://api.github.com/repos/apple-oss-distributions/xnu/git/trees/79c72b769b6a752615574f4888f20fdf0c9d0ff0?recursive=1)和[26.5 的 iokit 树](https://api.github.com/repos/apple-oss-distributions/xnu/git/trees/0483f65786165fc228299eb25dd0fcc74f115d91?recursive=1)各有 164 个 .h 和 19 个 .iig。仅 [IOPM.h 第 797 行](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/iokit/IOKit/pwr_mgt/IOPM.h#L794-L800)多了一个电源设置键宏。移除该行后和[前版头](https://github.com/apple-oss-distributions/xnu/blob/5c306bec31e314fa4d8bbdafb2f6f5a6b7e7b291/iokit/IOKit/pwr_mgt/IOPM.h#L794-L799)逐行一致。这里没有观察到触控相关函数声明或虚表声明变化。比较范围不含实现、生成代码、构建配置差异或目标二进制。
- 两版 XNU 的 iokit/DriverKit 子树 ID 都是 `6d64e6bde0936e8021fb60ff342348f2e45af1df`。IOHIDFamily 的 HIDDriverKit 子树 ID 都是 `e1b4a5e8d6a0c99bd072031704b3f293824f6767`。两个仓库各自生成接口，Apple 的这两份发行树均没有独立的 DriverKit 或 HIDDriverKit 源码子模块。

## 为什么 17 个 DriverKit 头仍不足

1. [XNU 的 DriverKit 构建文件](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/iokit/DriverKit/Makefile#L18-L62)分开处理普通头与接口定义。该目录直接含 17 个 .h 和 18 个 .iig，后者经 IIG 生成头和实现。B33 的普通头清单与这 17 个 .h 一一对应。
2. [IOKit 的 IOHIDDevice.h](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/IOHIDFamily/IOHIDDevice.h#L28-L39) 还引用 `HIDDriverKit/IOHIDDevice.h`。公开的 [HIDDriverKit 目录](https://github.com/apple-oss-distributions/IOHIDFamily/tree/e31e90a24c27ad6cbe981650d12a1a4124065b03/HIDDriverKit)只有 IOHIDDevice、IOHIDEventService 和 IOHIDInterface 三个 .iig。[IOHIDDevice.iig](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/HIDDriverKit/IOHIDDevice.iig#L29-L45) 依赖 DriverKit 的 OSAction、IOService 接口以及 HIDDriverKit 的类型头。[项目配置](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/IOHIDFamily/IOHIDFamily.xcconfig#L53-L59) 专门设置 HIDDriverKit 框架名和 SDK 的 Kernel.framework 头目录。
3. [同一配置的模块版本](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/IOHIDFamily/IOHIDFamily.xcconfig#L88-L92)为 2.0.0。用这个数字无法区分 2238.100.59 与 2238.120.5，更无法验证 26C5035r 的 ABI。后续应分别核对合法目标 SDK 的生成声明、目标架构和编译宏，以及实际内核集合的提供者、导出与类布局。当前保留[原有触控停点](../touch_input/PROVIDERS.md)，不把接口定义改名当作生成头使用。

## UniXNU 的更新边界

[工程锁 0531d414](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/profiles/os/macos-27.3-26C5035r/profile.toml)与[主线快照 fed8ee0a](https://github.com/UniXNU/UniXNU/blob/fed8ee0afac76b60b02ef549c244bc39ec4dc63c/profiles/os/macos-27.3-26C5035r/profile.toml)的 profile.toml 为同一 Git 对象。两版的 [arm64e 清单](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/profiles/arch/arm64e/patches/xnu/series)由 90 项变为[100 项](https://github.com/UniXNU/UniXNU/blob/fed8ee0afac76b60b02ef549c244bc39ec4dc63c/profiles/arch/arm64e/patches/xnu/series)，[macOS 清单](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/profiles/os/macos-27.3-26C5035r/patches/xnu/series)由 81 项变为[77 项](https://github.com/UniXNU/UniXNU/blob/fed8ee0afac76b60b02ef549c244bc39ec4dc63c/profiles/os/macos-27.3-26C5035r/patches/xnu/series)。统计仅计算原始非空、非注释行，未应用补丁。ArmCpu 依赖也从 13a27d44 变为 3c8744fc。复用构建缓存应独立核对补丁清单和组件提交。更新 UniXNU 主线未提供同版 Apple HID 生成头的证据。

## 只读复核

在包含 B35、B36 和 touch_input 的工程根目录运行。独立工作树可加 `--repo ../build-ci`。第二条命令还核验既有缓存内的公开配置、板级锁、两份补丁清单和 DriverKit 普通头元数据。脚本不读取 SDK、内核集合或设备。

~~~sh
python3 -B -m upstream_licenses.versions
python3 -B -m upstream_licenses.versions --workspace ..
~~~

[固定版本记录](versions.json) 只包含目录 ID、版本、接口文件对象与计数。复核时不联网。若要更新 Apple 版本差异，需要重新核查发行标签指向的源码子模块，并比较两个版本的完整公开目录树。

## 严格原生构建 52137415235

[工作流固定提交 b81cb0c1](https://github.com/elyue-0/opd2511-build/blob/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/.github/workflows/opd2511-enforced.yml#L12-L38)与本地结果的 revision、recheck.revision 一致。结果限定为 `ENFORCED_NATIVE_LINKS_ONLY`。结果元数据与作业摘录分开核验。只有额外提供下文的 job.json 才报告主机及 Xcode 构建号。未读取内核或 SDK。

| 待核问题 | 可以确认的证据 | 不能据此确认 |
|---|---|---|
| 主机和工具 | 工作流使用 macos-26-intel 并要求 uname -m 为 x86_64。工具路径及编译探针均在 Xcode_26.6.app。compiler 与 probes.version 同报 Apple Clang 21.0.0，构建标识 clang-2100.1.1.101，摘要一致。 | 仅凭 result.json 无法确定主机补丁版本、系统构建号或 Xcode 构建号。作业摘录补充了这些信息。 |
| SDK | driver_recipe.absent_sdk_includes 记录两条位于 iPhoneOS26.5.sdk 之下且缺失的搜索路径。 | 路径名不证明实际采用的 sysroot、SDK 构建号、macOS 27 SDK 或 Kernel.framework 的 HID 生成头可用。 |
| 源码 | 结果直接记录 XNU ac9718fb 与 libpthread 1f4f5265，分别对应上表的 26.5 源码锁。另有 ArmCpu 13a27d44 和 ArmDTPlatform 8491e986，与组件表吻合。 | 配置、补丁及派生摘要只能作为本次输入指纹。结果没有逐一列出所有八个 Apple 提交，也没有列出 IOHIDFamily、IOGraphics 的实际参与版本。 |
| 接口头 | iokit/DriverKit 数量为 17，与公开普通头数量相符，工具路径包含 iig。 | 计数相同未证明本次每个文件的内容相同，不能证明已生成 HIDDriverKit/IOHIDDevice.h 或已将触控驱动纳入链接。 |
| 目标与链接 | bootstrap.macos_target 为真。6 个 provider 记录 arm64e，4 个编译探针、两种最终链接及 collection 预链接的静态报告均记录 CPU subtype 0xc0000002。三份静态报告的部署目标均为 iOS 27.0，TG0 和 TG1 均为 4096 字节。 | 架构、部署主版本 27 与页粒度不能充当 Darwin 26 KPI、macOS 27.3 驱动虚表、用户态页大小或目标内核集合 ABI 证明。 |

本次未复用对象缓存，cold.actions 为 1086。bootstrap 阶段单独保留链接未完成状态。最终 standalone、collection 两行的构建返回值均为 0，未定义符号数为 0。collection 行验证到该链接模式及其预链接静态报告为止，未核对目标 26C5035r 系统集合的提供者与导出。boot_demonstrated 为假，PID 1、桌面和真机交接仍为 HOLD。

在该版工作流所在的主工作树执行下列命令。独立工作树加 `--repo ../build-ci`。此模式不读取前述公开源码缓存。校验固定的 result.json SHA-256 `604ba5ee14382858119fb420e550602829330cb2b52bb9cb8b097526a2c4e2f5` 和工作流 Git 对象，输出直接记录的四个源码提交与构建指纹。缺失的版本输出 null。

~~~sh
python3 -B -m upstream_licenses.versions --enforced-result ../round4/main/enforced/52137415235/result.json
~~~

### 主机版本与 SDK 参考值

[GitHub Actions 运行 52137415235](https://github.com/elyue-0/opd2511-build/actions/runs/52137415235) 的 [enforced 作业 161218166308](https://github.com/elyue-0/opd2511-build/actions/runs/52137415235/job/161218166308) 对应工作流 ID 470527352。归档的 job.json 是本地筛选后的元数据与 16 行摘录，SHA-256 为 a50f4695d32b5ef31cc4c45e9393a08a87697e10ac05fb545841756f230625ef。此摘要标识这一份归档。检查器不会向 GitHub 拉取日志，也不声称核验了未收录的内容。

- 记录中的 run、job 和七个步骤均为完成且成功。五个工作流步骤按固定版本源文件核对，另有平台的启动与收尾步骤。作业摘要中的提交、构建状态和两种链接的 SHA-256 与固定 result.json 一致。三组上传记录按名称、尝试序号与上传 ID 配对，未打开附件。
- 宿主机为 **macOS 26.7.3（25G342）**，Runner 镜像 macos-26 的版本为 20261215.0952.1。工作流在 x86_64 上执行。[镜像发行说明](https://github.com/actions/runner-images/releases/tag/macos-26/20261215.0952)的标签没有末尾的 .1，核对应使用[清单正文中的完整镜像版本](https://github.com/actions/runner-images/blob/2cf85933a390f6aecda9e6221efb9e584e0544f2/images/macos/macos-26-Readme.md#L9-L11)。
- [工作流版本步骤](https://github.com/elyue-0/opd2511-build/blob/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/.github/workflows/opd2511-enforced.yml#L62-L71)的摘录给出 **Xcode 26.6（17F113）** 及 llvm-objcopy 的 Homebrew LLVM 20.1.8 版本输出。[Runner 的 Xcode 清单](https://github.com/actions/runner-images/blob/2cf85933a390f6aecda9e6221efb9e584e0544f2/images/macos/macos-26-Readme.md#L162-L166)也记录相同的 Xcode 构建。实际 Apple Clang 21.0.0（clang-2100.1.1.101）来自 result.json 中的编译器记录和编译探针。
- [官方镜像 SDK 表](https://github.com/actions/runner-images/blob/2cf85933a390f6aecda9e6221efb9e584e0544f2/images/macos/macos-26-Readme.md#L175-L227)为 Xcode 26.6 列出 iphoneos26.5、macosx26.5 和 driverkit25.5。安装清单只描述可用工具。它没有给出本次编译实际选择的 SDK 构建号。
- 第三方也给出 **23F81a**。此处的交叉对照值来自 [Xcode Releases](https://xcodereleases.com/) 的[公开索引](https://xcodereleases.com/data.json)，取 2026-06-25 发布的 Xcode 通用正式版 26.6、17F113 的 iOS 26.5 SDK 条目。同构建号还出现在 RC 2 和 Apple Silicon 专版中，故同时匹配日期、版本类型与产品名。采集时索引为 398749 字节，SHA-256 为 82284c3356c28d1b0961ae63e0e16971ed608796d9ec1a4c97d756173e84ea59。[公开对照摘录](host_sources.json)仅保留本次用到的字段和来源标识，离线回放核对该摘录，不重新获取或重建动态索引。
- 两份作业记录均未出现 23F81a。外部索引对应 third_party_sdk_reference_only，原始记录字段 selected_sdk_build 保留为 null。没有检查 SDK 文件、Apple guest ABI、目标系统内核集合、启动结果或设备状态。Runner 使用的 macOS 26.7.3 也不能证明目标系统版本。

### 严格构建的 SDK 预检约束

**成功步骤与固定源码共同表明，预检时 iphoneos 的 SDK 构建号必须为 23F81a。** 这条推论不依赖第三方索引。用上面两份固定记录、工作流及[七份已审查源码的 Git 对象](native_host.py)单独核验。检查器只比对源文件，不导入或运行构建脚本。

1. [工作流第 65 至 71 行](https://github.com/elyue-0/opd2511-build/blob/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/.github/workflows/opd2511-enforced.yml#L65-L71)执行 `build_replay.enforced --apple-build`。[入口](https://github.com/elyue-0/opd2511-build/blob/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/build_replay/enforced/__main__.py#L4-L10)要求该选项，调用 run()。[run 调用 compile_job](https://github.com/elyue-0/opd2511-build/blob/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/build_replay/enforced/runner.py#L157-L187)，[compile_job 第 131 行](https://github.com/elyue-0/opd2511-build/blob/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/build_replay/enforced/runner.py#L124-L154)在编译前无条件调用 host.live_apple。
2. [预检](https://github.com/elyue-0/opd2511-build/blob/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/build_replay/runner.py#L135-L168)要求 `xcrun --sdk iphoneos --show-sdk-build-version` 输出去除首尾空白后等于 23F81a，另要求 Xcode 26.6、17F113 和上述 Apple Clang 标识。macosx 只检查宿主 SDK 中 assert.h 是否存在。任一版本不符时 [require 会抛出 ValueError](https://github.com/elyue-0/opd2511-build/blob/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/m1/kernel_audit.py#L15-L17)，run 记录失败并退出 2。本作业 links 步骤成功，结果到达 archive。
3. 单独启动 [build_replay.runner](https://github.com/elyue-0/opd2511-build/blob/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/build_replay/runner.py#L171-L184)且缺少 --live-apple 时会走 WSL 分支。该分支和单独运行单元测试均不能提供此推论。enforced 直接调用函数，没有这条跳过路径。[工作流第 72 至 93 行](https://github.com/elyue-0/opd2511-build/blob/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/.github/workflows/opd2511-enforced.yml#L72-L93)在 links 被跳过时不上传 status，执行失败时仍可能上传 status。仅凭 status 附件存在无法推断版本通过。
4. 追加 --derive-sdk 可生成 sdk_preflight_inference。它只说明预检命令必须满足的条件。无法证明各次编译的 sysroot、SDK 文件内容、原厂内核集合或 Apple guest ABI。若当前源码已变化，请在固定提交对应的源码树复核，不沿用推论。

~~~sh
python3 -B -m upstream_licenses.versions \
  --enforced-result ../round4/main/enforced/52137415235/result.json \
  --job /mnt/e/OPD2511/evidence/enforced-52137415235/job.json --derive-sdk
python3 -B -m unittest -v upstream_licenses.test_native_host
~~~

单元测试使用这两份归档元数据和固定版本的工作流。归档缺失时会明确跳过依赖归档的用例。本轮实际运行 19 项，未跳过。反例覆盖作业错配、步骤跳过、缺失或失败，预检调用、比较值或异常路径被改动，以及主机构建号错误、编译器混淆、同构建号候选版、SDK 标识替换及链接摘要冲突。

## 413d4610 与 8b7da3bc 的 ADT 和版本依赖

**在这五份 ArmVirt 样本里，没有观察到两个内核集合的组件版本要求发生变化。** 启动时的内存与根盘条件不同。不能把历史恢复卷的结果当作严格构建得到的结果。

| 固定样本 | 集合 SHA-256 前缀 | 最终 ADT SHA-256 前缀 | 最终字节数 | 窗口 | RAMDisk | 计时配置 |
|---|---|---|---:|---:|---|---|
| test-8ptae97v | 413d4610 | 67fe849ca62e | 10352 | 256 MiB | 无 | native19 |
| test-6_b7wuta | 8b7da3bc | 7145ec3d5201 | 10404 | 768 MiB | 有 | native19 |
| test-ljj0hj6t | 8b7da3bc | b3db34d51ddd | 10404 | 768 MiB | 有 | native19 |
| test-mcuwef85 | 8b7da3bc | 71f6b959eeaa | 10404 | 768 MiB | 有 | native19 |
| test-ukjspwvx | 8b7da3bc | ea9e383d9e87 | 10404 | 768 MiB | 有 | scaled24 |

[离线核对程序](sample_versions.py)以五份 result.json 的完整 SHA-256 定位实验。从各自清单核对 layout.json 和 qemu.adt 的摘要、最终字节数与虚拟地址读回摘要，严格样本还核对运行号、尝试序号、审查记录和映射摘要。每次仅解析本地已保存的 QEMU ADT。表中数量取最终布局的 tree_bytes。初始 volatile_platform.adt_bytes 没有计入恢复样本增加的 52 字节 RAMDisk 属性。

五份 ADT 的 30 个不同属性路径中，27 个值逐字节相同。差异仅有 /chosen/random-seed、/chosen/darwinboot-memory-size 和 /chosen/memory-map/RAMDisk。所有样本均有 4 GiB 客体内存、19.2 MHz 的 timebase-frequency。最后一例另有命令行参数 timebase-hz=24000000。仅后四例带有 offline-apfs-load=1 和 rd=md0。五份 ADT 都没有名称含 version 的属性，也没有 26C5035r、25.5.0、27.3.0、12377.121.6 或 13432.60.57 的文本。程序保留 adt_kpi_version 为 null。

### 哪些版本可以在样本间对照

- 本地 Git 在 [B42 原始提交](https://github.com/elyue-0/opd2511-build/tree/f7c51ab62e29886ec230e2493fc509680a3e8a8a/b42)、[普通构建](https://github.com/elyue-0/opd2511-build/tree/8ae7f35cf5b0754d7cc13f57c0aa614e3c6f4971/b42)和[严格构建](https://github.com/elyue-0/opd2511-build/tree/b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7/b42)下的 b42 树均为 8676396f93875bac18921c45063e594fb920374a。b35/locks.json 和 b36/providers.json 的 Git 对象也分别相同。这只能确认这三个源码输入。
- 两份预链接审查记录中的 inputs 对象相同，覆盖五根和双根两种配方。表中只核对五根集合。历史 KPI 记录和[严格 KPI 记录](../policy_restore/receipts/52137415235/kpi-real.json)在 JSON 层面仅 fileset_sha256、native_sha256 不同。原厂输入均为 d1003b51…，版本检查共 81 条，其中 63 条 KPI 依赖。记录中列出的 IOKit、Libkern 和 Private 三组的本地版本均为 25.5.0，原厂版本均为 27.3.0。保留[原有接口声明缺口](../policy_restore/KPI.md)。
- [原厂消费者记录](../policy_restore/PRIVATE_ABI.md)中三个模块和[独立的 IOHIDFamily 检查](../touch_input/FAMILY.md)均给出 SDK 构建号 26C5035p。恢复系统为 26C5035r。原厂内核部署标识为 macOS 27.3，本地为 iOS 27.0。宿主的 iphoneos 预检值 23F81a 属于另一项证据。
- **触控有独立的依赖条件。** 两个五根集合的 18 项闭包中都有 CoreAnalyticsFamily，均缺 IOHIDFamily 和 IOReportFamily。五根闭包中对 com.apple.kpi.private 的最高请求为 18.0.0。原厂 IOHIDFamily 自身直接请求 22.0，同时要求 IOReportFamily 1.0。22.0 仍在历史诊断版本范围内，单凭这个数字不能判断 ABI 失败。触控报告中的 M1 是 f9c8e4f5…，与这里两份预链接输入均不同，19 条触控依赖检查不能代替对严格集合的实际模块验证。

从原有 WSL 工程运行，默认工作区是当前仓库的父目录。需要已保存的 build-ci/chain、build-ci 的三次 Git 提交、两份严格记录、round4/a06 的三份历史或部署记录和 round4/a10 的触控报告。程序打印完整 ADT 和集合摘要，不读取内核、磁盘或固件。已归档记录的版本判断在本次复用，未重新测量二进制。退出成功只表示五份记录之间的对照完成，准入仍为 HOLD。

~~~sh
python3 -B -m upstream_licenses.sample_versions --workspace ..
python3 -B -m unittest -v upstream_licenses.test_sample_versions
~~~
