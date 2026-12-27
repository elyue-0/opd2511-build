# OPPO Pad Mini 公开发布核对

截至 2026-12-27 UTC，[最新稳定版 v0.5.3](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/releases/tag/v0.5.3) 发布于 12 月 26 日，对应 [55fb0749](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/commit/55fb07490db20b89239cc6276666e7a757519d38)。采集时 [main 的 a174c819](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/compare/55fb07490db20b89239cc6276666e7a757519d38...a174c8193a38f5a7b406ce035a2725fff44bfc2a) 又多了四个提交。**发布包重建应锁定标签、该标签的 UniXNU 和子模块，不能用主线覆盖。** [同标签升级指南](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/docs/UPGRADE_GUIDE.md#L43-L78) 标题仍指向 v0.5.2，第 78 行还引用 ec9c337。下表以实际清单、依赖锁和发布说明为准。

## 首装边界

- [机型与先决条件](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/docs/FIRST_TIME_INSTALL.md#L3-L62) 限于 OPD2515 / OP6548L1（SM8845P）。上游以 OPD2515_16.0.8.310(CN01) 为参考，依赖其特定启动环境、已解锁且具备管理员权限的 Android 和自有设备的本地输入。参考基线的可获得性受厂商政策影响。12+512 GB 机型推荐 306 GiB 数据种子，12+256 GB 推荐 96 或 128 GiB。首装文档涉及清空数据和改变存储布局，不能用来授权 OPD2511 的临时启动或安装。
- [构建要求](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/docs/BUILD_FROM_SOURCE.md#L35-L44) 覆盖 Apple Silicon、macOS 15 以上、完整 Xcode（macOS 和 iPhoneOS SDK）、Python 3.11 以上，首装建议至少 55 GiB 临时空间。Windows/Linux 可完成根内容构建。约 184 MiB 本机启动镜像需要 Apple 工具链，上游[个人构建工作流](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/.github/workflows/private-personal-build.yml#L45-L69) 默认选择 macos-26。此处仅核对清单，未调用 Runner。
- [根内容构建](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/docs/FIRST_TIME_INSTALL.md#L249-L259) 固定 macOS 27.3 26C5035r，OS、SystemOS、AppOS 生成 16.395 GiB SHNGROOT v2，文档要求核对六项摘要。公开 Release 不提供可直接复用的预编译内核、完整启动镜像、信任缓存或个人数据种子。[发布清单](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/releases/SHA256SUMS.txt) 与[构建来源](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/docs/BUILD_FROM_SOURCE.md#L3-L14) 说明这些输入的分工。
- [默认构建](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/scripts/build_and_audit.sh#L14-L45) 选择 Turnip，可显式选择 NativeMetal。首装文档另列从源构建 NativeAdrenoMetal 的 Rust 1.98.0 与 rust-src。[本机更新构建环境](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/docs/BUILD_FROM_SOURCE.md#L307-L321) 还要求核查服务账户下的工具链、Xcode 27 和 macOS 27 SDK。不要把首装宿主机最低版本视为所有增量构建都可用的保证。

## 四个正式版本与开发分支

每行关联该版本实际发布的 manifest.json 与 GuangYiDing/UniXNU 的完整 Git 提交。最后一列仅比较该 fork 直接记录的 20 个子模块 Git 对象指针，不代表主仓所有源码改动。

| 版本 | 项目提交 | UniXNU | 最低更新器 | 随行包数 | 相邻版本的子模块变化 |
|---|---|---|---:|---:|---|
| [v0.5.0](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/releases/download/v0.5.0/manifest.json) | d5e45ff2 | [ec9c337](https://github.com/GuangYiDing/UniXNU/tree/ec9c337f7ae85b74a8133d693ce1a0081dcaa4af) | 2.0.0 | 1 | 比较基线 |
| [v0.5.1](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/releases/download/v0.5.1/manifest.json) | 8b534e70 | [d040838](https://github.com/GuangYiDing/UniXNU/tree/d04083801401a720873e8facd3d19a2195b94182) | 2.0.0 | 1 | AdrenoMetal |
| [v0.5.2](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/releases/download/v0.5.2/manifest.json) | 64989a4e | [3af1880](https://github.com/GuangYiDing/UniXNU/tree/3af18800f86683b054043c6ef3f87f511f7dd3d2) | 2.0.0 | 1 | AdrenoMetal、RamBlock |
| [v0.5.3](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/releases/download/v0.5.3/manifest.json) | 55fb0749 | [29bda12](https://github.com/GuangYiDing/UniXNU/tree/29bda127675797754559704bbfac1e1219ca5abe) | 2.1.0 | 5 | ArmCpu、RamBlock |
| [main 快照](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/a174c8193a38f5a7b406ce035a2725fff44bfc2a/scripts/setup_build.sh#L17-L24) | a174c819 | [cfc16f5](https://github.com/GuangYiDing/UniXNU/tree/cfc16f52ce438a632572fd707b1ebb9f0b0bec3b) | 未发布 | 未发布 | AdrenoMetal |

[搭建脚本](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/scripts/setup_build.sh#L2-L65) 的 UniXNU 锁针对上层工程。已有 checkout 的 HEAD 不符时只给提示，复用缓存前应自行核对。v0.5.3 另列可选 GBL 依赖 121a168。[板级 unixnu.lock](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/board/opd2515/unixnu.lock#L1-L28) 单独锁定 9 个 Git 来源，包括 XNU ac9718fb、edk2 cfb93724、IOHIDFamily 与 IOStorageFamily，本地输入不在其中。v0.5.2 和 v0.5.3 的 AdrenoMetal 都指向 c8365c7d，main 转向 240e8d12。项目版本、UniXNU 包装层、Git 子模块和板级锁应分别记录。

## 更新模式和相容性

1. [v0.5.3 发布说明](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/releases/tag/v0.5.3) 对 v0.5.0 至 v0.5.2 用户保留两份 EFI、根内容和个人数据。升级前需先更新 OPDTouchControl 并使 opd-updaterd 达到 2.1.0。完整升级会重建含图形和相机相关输入的运行时载荷。v0.1.0 至 v0.4.0 用户还需同步两份 EFI 和全部五个随行套件。存量升级必须避免初始化数据卷。以上为上游声明，本次没有验证设备行为。
2. [清单生成脚本](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/scripts/build_ota_manifest.py#L358-L412) 区分 oss_only（开放组件）和 source_build（源码构建），完整源码或附加多文件套件会把更新器门槛提升至 2.1.0。四份实发清单均为 schema 2、stable、source_build、abi_epoch 1、breaking_level none。v0.5.3 包含 OPDTouchControl、OPDPenBridge、OPDCamera、OPDUnlock、opd-hw-check。仅更新随行组件不会完成内核升级。本机工具链可用时支持设备端增量构建，也可由 Mac 构建新载荷供本地更新。公开清单的源码包为完整归档，增量复用发生在构建目录。
3. [本机构建检查](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/scripts/ota_local_build.py#L258-L310) 涉及 LLVM、dtc、UniXNU、本地输入与 26C5035r kernelcache。四份清单的 required_firmware 为空，source_build 仍声明 GPU 和 Wi-Fi 两种本地输入锁。清单声明不能代替这些输入的实际校验。[配置缓存](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/scripts/ota_local_build.py#L693-L739) 同时匹配源码包 SHA-256、UniXNU HEAD、本地 TOML 和生成配置摘要。已跟踪文件有改动或状态未知时不复用，未跟踪文件未纳入该状态检查。先清除旧成功标记，配置成功才重建标记。[编译前](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/scripts/ota_local_build.py#L821-L861) 还递归同步子模块、检查图形运行时并清除无法按 C 语言环境解析的 XNU 版本日期。
4. [双槽模板](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/releases/efi/unixnu.toml.template#L12-L47) 的默认与回退项均为 macos-stable，max_failures 为 2，平台是 qcom-sm8845。stable 和 next 各有内核路径，共用 scratch-data.img。[准备脚本](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/scripts/prepare_esp_upgrade.py#L377-L453) 默认选 next，写入 stable 的准备工作需显式升格。内核、ADT、vroot、trustcache、gpuaddon 构成一组。回退内核不能恢复共享个人数据或分区表。
5. [旧版升级指南对根摘要的说明](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/docs/UPGRADE_GUIDE.md#L45-L49) 区分每机签名结果和确定性根内容。v0.5.0 仅列签名后文件摘要 51a95d31…，v0.5.1 至 v0.5.2 还列根内容 01a06753…，v0.5.3 前者为空、后者保留。根内容相同只说明兼容性检查有共同输入，不能证明签名、启动信任或 PID 1 已获准运行。

## 离线复核与限制

[tracking.json](tracking.json) 固化标签解析结果、五份 setup_build.sh 的 Git 对象、UniXNU 完整提交、首版 Git 子模块清单与四次差异，以及审阅文本的 Git 对象 ID。v0.5.0 至 v0.5.2 为带注释的标签，已分别解析到提交，v0.5.3 直接指向提交。子模块差异来自采集时对五份公开 UniXNU Git 树的完整查询，未依赖残缺的 Mini tree.json。离线检查重放固定记录，不能察觉快照之后的远端变化。更新快照时需要重新读取公开版本与 Git 树并审核变化。

仓库根目录运行以下命令。检查器只读既有文本，无需联网或额外安装包。

~~~sh
python3 -B -m upstream_mini.check --metadata ../round4/main/upstream/mini --manifests ../round4/a05/mini
python3 -B -m unittest -v upstream_mini.test_check
~~~

输入为 commits.json、releases.json、四份按版本加前缀的 manifest.json，以及 v0.5.3-SHA256SUMS.txt。回放检查清单文本的 SHA-256、字节数及 GitHub 发布元数据，另比对最新校验文本与标签内的 Git 对象。清单字段引用的附件只交叉核对名称、来源、大小和声明摘要。未取二进制、固件、签名或设备数据，未执行上游脚本。公开脚本表明发布方使用 Ed25519，检查器只确认签名附件记录存在，**未进行发布方签名验证**。

- [v0.5.3 的清单](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/releases/download/v0.5.3/manifest.json) 引用 8 件，含 2 EFI、5 个 tar.gz 随行包、1 个源码包。[SHA256SUMS.txt](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/releases/download/v0.5.3/SHA256SUMS.txt) 列出 11 件，包括 tar.zst 手工分发包。两者交集仅为两个 EFI，总计覆盖 21 件中的 17 件。其余为 NOTICE、清单、清单签名和校验文本自身。两种压缩格式不可交换摘要。
- 四个版本的 UniXNU.efi（115712 字节）、DarwinBoot.efi（60928 字节）各自声明同一摘要。清单保留 min_efi_version 原文 0x3d,0x3e-74ed59f，两项 required 均为 false。旧版本迁移仍依照对应发布说明，不从此字段推导跨设备二进制相容性。
- OPD2511 可复用版本锁、输入指纹、增量失效和独立候选验证的设计。Mini 的内存布局、平台参数、硬件接口、分区及授权状态均不能外推到 SM8850P。此次公开资料核对不改变 OPD2511 的 M2、M3 判定或真机准入。
