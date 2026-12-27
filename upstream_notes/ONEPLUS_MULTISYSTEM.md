# 一加平板 2 Pro 系列的多系统更新与版本兼容

核对日期为 2026-12-27 UTC。上游在 16:10:14 UTC 发布[首个正式版 v1.0.0][v1]，对应北京时间 12 月 28 日 00:10:14。[标签对象][tag]指向 [4c19514f][tree]，该提交的 [VERSION][version] 为 1.0.0。下文采用这次发行的文档和 GitHub 公告，功能和升级结果均为上游声明。

**从 v0.17.0 升到 v1.0.0 才是这组公告中首个明确可全程在平板上完成的跨版本更新。** 还要有可用的项目更新入口。v1.0.0 使用 [macOS 27.3.1（26C91）][osbuild]。项目能随发行包更新 macOS，Apple 的“软件更新”仍不受支持。[发行记录][changes]和[功能表][support]分别说明了两条渠道。

## 从已装版本判断升级条件

| 用户当前情况 | 上游说明与边界 |
| --- | --- |
| v0.17.0，已有“安装与更新” | [12 月 26 日公告][v17]说明新功能从下一版开始可用。[v1.0.0 说明][changes]预计下载约 140 MiB。[安装指南][update]拆成更新安装环境和更新项目两步。第一步约 96 MiB，重启后才进入第二步。同一 macOS 版本的第二步约 45 MiB。只完成第一步，项目仍未升级。 |
| v0.17.0，但电脑安装后从未在平板更新，菜单缺少该项 | [同版指南][update]仍要求借助一次电脑。上次安装尚未完成时也不显示检查新版本的按钮，两种情况原因不同。 |
| v0.16.0 | 仍需一次电脑配合。该版已换到 27.3.1，所以升级项目本身通常无需再下载完整系统。[v0.16.0 公告][v16]和[v1.0.0 升级说明][changes]可相互核对。 |
| v0.15.0 或在平板安装的 v0.14.x | 仍需一次电脑配合。[v0.17.0 公告][v17]和[v1.0.0 指南][os]把 27.3（26C62）到 27.3.1（26C91）的版本变更单列。项目建议预留约 13 GiB 下载量，更新保留用户文件、账户、应用和设置。 |
| 电脑安装的早期版本或缺少旧安装记录 | [v0.15.0 公告][v15]区分同为 v0.14.x 的两种安装来源。[v1.0.0 指南][scan]说明从电脑安装或升级至 v0.16.0 起才具备对应扫描记录，缺记录时按更换系统处理。仅凭版本号无法保证小包更新。 |
| v0.12.x 及以前 | [v0.13.0 公告][v13]明示当时切换到 26C62 需要重装。v1.0.0 公告对早期版本只作概述，未逐版列出从这些旧布局直接升级的测试结果。不能据此保证跨多代直升会保留数据，也不能把 v0.13.0 的限制套到全部后续版本。 |

早期文案容易误读。[v0.14.0][v14]已经介绍平板维护菜单，但 [v0.14.1][v141] 和 [v0.15.0][v15] 随即说明旧安装环境不能自行升到该次新版本。直到 [v0.17.0 的更新记录][checknew]才明确增加联网获取下一版安装环境的功能。

[更换 macOS 版本][os]要求平板端有**两段各至少 24 GiB 的连续空闲空间**。仅看剩余总量无法判断。电脑端更新要求约 20 GiB，可不连续。文档还提示旧系统未必能再打开新版应用迁移过的照片或邮件资料库。

## 发行包与下载量

[12 月 18 日的 v0.12.3][meta12] 在本次查询时未列出发行附件。[v0.13.0][meta13] 与 [v0.13.1][meta131] 各有六件。[v0.14.0][meta14] 起至本次正式版的六次发布各有七件，新增独立的 `installer.img`。以下按 [v1.0.0 的发行记录 499738250][meta1] 统计，排除 GitHub 自动生成的源码压缩包。用途来自[同版预构建包说明][packages]。

| 文件 | 字节数 | 作用 |
| --- | ---: | --- |
| `installer.img` | 100,663,296 | 独立安装环境，96 MiB |
| `erhai-prebuilt-boot.tar.zst` | 447,364 | 项目启动组件和多系统菜单 |
| `erhai-prebuilt-kernel.tar.zst` | 8,511,372 | 内核及驱动组件 |
| `erhai-prebuilt-userland.tar.zst` | 5,239,480 | 图形、无线网络、旋转等用户空间组件 |
| `erhai-prebuilt-host-tools.tar.zst` | 754,614 | 组装系统盘使用的辅助工具 |
| `prebuilt-manifest.json` | 4,335 | 项目版本和组件版本清单 |
| `PREBUILT-SHA256SUMS` | 557 | 另外六件的文件摘要 |
| 合计 | 115,621,018 | 约 110.26 MiB |

约 110 MiB 是附件总量。每次升级实际需要的文件还取决于既有安装环境及系统版本。上游[用户问答][distribution]另列从 Apple 获取的系统文件，GitHub 没有发布完整的 macOS 系统盘。

对照 [v0.17.0 的发行记录 498441892][meta17]，七件同名附件中只有 host-tools 的公开摘要保持相同。两版安装环境长度相同，公开摘要不同。需要按发行版核对整套文件，仅靠文件名或大小无法判定兼容。这里只比较 GitHub 所列元数据，未下载或校验二进制。

## 多系统与功能条件

- **适用机型**　 [支持表][models]列出 OPD2413、OPD2409、OPD2415，内存 8、12、16 GB，存储 256、512 GB。三款共用下载的安装环境。[电脑端组装的整包][modelbundle]仍按机型和容量区分。OPD2511 不在适用清单内。
- **布局与数据**　 [四种布局][layout]均含 macOS，可选 Android、Ubuntu 或两者。全新安装时可调整空间，Android 至少 16 GiB，Ubuntu 至少 61 GiB，macOS 至少 64 GiB，计划在平板换系统版本时建议为 macOS 留 100 GiB 以上。[普通更新、重装与全新安装][actions]对数据的影响不同。普通更新保留个人数据，重装 macOS 清空该系统数据，全新安装清空全部系统的用户数据。
- **Ubuntu 单独交付**　 [三系统说明][ubuntu]明确只预留 Ubuntu 的空间，未装入时菜单不列该项。[Ubuntu v1.0.2][ubuntuv] 于 12 月 3 日独立发布，公告只明确从该项目 v1.0.1 升级无需重新分区。[Ubuntu 自身的布局说明][ubuntulayout]列出 Android 双系统和 Linux 为主两种选择，其默认容量不能套用到 macOS 三系统。两项目没有在上述公告中公布逐版配对测试表。
- **默认系统与更新**　 [菜单说明][menu]限定安装已完成且至少检测到两个可用系统才显示默认系统选项。更改倒计时另需 Ubuntu。上游[提醒保留 Android 的用户][android]避免安装 ColorOS 更新，以免影响 Android 或多系统菜单可用性。这项提醒针对该项目支持的机型。
- **外设与桌面**　 [显示规格][display]限定同时外接一台显示器，4K 120 Hz 依赖显示流压缩，合盖外显要求接电。[输入记录][pen]说明选择 144 Hz 时用笔会临时切至 120 Hz。[功能表][camera]将相机标为部分支持，前后摄像头一次只能用一个。[用户问答][limits]还列出睡眠时不后台更新、x86 应用及接力等限制。

对 OPD2511 的可用结论仅限于今后编写兼容说明时应分别记录项目版本、macOS 构建号、安装方式、更新入口、已安装系统和可用空间。本文没有在任何真机上复核结果，也不构成 OPD2511 的安装、升级或数据保留承诺。

[v1]: https://github.com/yzddmr6/onepluspad-2pro-macos/releases/tag/v1.0.0
[tag]: https://api.github.com/repos/yzddmr6/onepluspad-2pro-macos/git/tags/54b89aafbf1b1caea909db38ba2e88a7b48cdd01
[tree]: https://github.com/yzddmr6/onepluspad-2pro-macos/tree/4c19514fc7847b5dd0d81e6828c0347e28923fb3
[version]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/VERSION#L1
[osbuild]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/README.md#L214
[changes]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/CHANGELOG.md#L56-L67
[support]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/README.md#L85-L95
[v17]: https://github.com/yzddmr6/onepluspad-2pro-macos/releases/tag/v0.17.0
[update]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/docs/INSTALL.md#L149-L171
[v16]: https://github.com/yzddmr6/onepluspad-2pro-macos/releases/tag/v0.16.0
[os]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/docs/INSTALL.md#L192-L199
[v15]: https://github.com/yzddmr6/onepluspad-2pro-macos/releases/tag/v0.15.0
[scan]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/docs/INSTALL.md#L186
[v13]: https://github.com/yzddmr6/onepluspad-2pro-macos/releases/tag/v0.13.0
[v14]: https://github.com/yzddmr6/onepluspad-2pro-macos/releases/tag/v0.14.0
[v141]: https://github.com/yzddmr6/onepluspad-2pro-macos/releases/tag/v0.14.1
[checknew]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/CHANGELOG.md#L99-L102
[meta12]: https://api.github.com/repos/yzddmr6/onepluspad-2pro-macos/releases/487472659
[meta13]: https://api.github.com/repos/yzddmr6/onepluspad-2pro-macos/releases/488347022
[meta131]: https://api.github.com/repos/yzddmr6/onepluspad-2pro-macos/releases/488807933
[meta14]: https://api.github.com/repos/yzddmr6/onepluspad-2pro-macos/releases/490051578
[meta1]: https://api.github.com/repos/yzddmr6/onepluspad-2pro-macos/releases/499738250
[packages]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/docs/BUILD.md#L237-L267
[distribution]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/docs/FAQ.md#L32-L40
[meta17]: https://api.github.com/repos/yzddmr6/onepluspad-2pro-macos/releases/498441892
[models]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/README.md#L24-L30
[modelbundle]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/docs/BUILD.md#L108-L110
[layout]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/docs/INSTALL.md#L90-L103
[actions]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/docs/INSTALL.md#L138-L145
[ubuntu]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/docs/INSTALL.md#L221-L225
[ubuntuv]: https://github.com/yzddmr6/onepluspad-2pro-mainline/releases/tag/v1.0.2
[ubuntulayout]: https://github.com/yzddmr6/onepluspad-2pro-mainline/blob/c0285888fde6e0a6e980d8f86f8dc9eef89f9d1a/README.md#L84-L94
[menu]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/docs/INSTALL.md#L203-L209
[android]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/docs/INSTALL.md#L227-L231
[display]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/docs/CAPABILITIES.md#L117-L128
[pen]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/CHANGELOG.md#L91-L93
[camera]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/README.md#L134-L141
[limits]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/docs/FAQ.md#L106-L133
