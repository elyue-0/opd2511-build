# 从升级公告追到发布源码和构建记录

2026-12-27 UTC 核对。两家都公开了可定位到具体版本的源文件、构建配方和升级判断。**四个标签的公开材料都未提供整套发行附件经独立复编且逐字节一致的证据。** 一加还依赖指定的外部成品，Mini 把部分构建留给安装方。本文补充[一加多系统兼容表](ONEPLUS_MULTISYSTEM.md)和[Mini 发行清单核对](../upstream_mini/README.md)，聚焦两组相邻版本的实现差异。

## 发行标签与源码树

| 项目和版本 | 提交 | 根树对象 | 递归条目数 |
| --- | --- | --- | ---: |
| 一加 [v0.17.0][op17-release] | [`8ba1bacd308c`][op17-commit] | [`7ef04c43d404`][op17-tree] | 2933 |
| 一加 [v1.0.0][op-release] | [`4c19514fc784`][op-commit] | [`48309b7a7f14`][op-tree] | 2662 |
| Mini [v0.5.2][mini52-release] | [`64989a4ea8e8`][mini52-commit] | [`05cce8b7b389`][mini52-tree] | 620 |
| Mini [v0.5.3][mini-release] | [`55fb07490db2`][mini-commit] | [`2d66e4163aa0`][mini-tree] | 862 |

表中缩写链接到完整对象。四次 Git Trees 查询均为 `truncated=false`，条目数包含目录。Git 树描述提交中记录的内容，发行附件独立存放。以下 CI 结果只覆盖查询时公开可见、`head_sha` 等于**目标版提交**的运行。

## 一加 v0.17.0 → v1.0.0

**旧版能发现新版。** [v0.17.0 的选择函数][op-find]在返回的发行列表中跳过草稿，按三段整数选最高版本，并要求同时有校验文本和安装环境附件。它允许预发布，能识别 v1.0.0。上游的[模拟测试][op-fixture]覆盖数字比较、草稿和缺附件，仅证明有相应测试用例。

**安装环境和电脑各自怎样判定兼容。** [打包脚本][op-pack]先给四个包和清单计算摘要，传给安装环境构建，再将安装环境自身的摘要附入公开文本。[平板端][op-tablet]用环境随附的摘要检查四包，复用命中的缓存。[沿用原系统的判断][op-keep]还要求已装版本、扫描记录算出的系统标识、目标标识相同，且卷记录与已装系统相符。[电脑端][op-pc]还对照源码中的 VERSION、容器标签、组件及全部驱动组键值。[清单格式][op-meta]没有仓库提交和根树对象字段。

**版本指纹变化不等于驱动源码改写。** 本次逐项对照 [旧清单][op-man-old]、[新清单][op-man]和[旧校验文本][op-sha-old]与[新校验文本][op-sha]。每版四个归档的声明摘要都与本版校验文本一致。两版容器标签同为 `erhai-macos-build:72bd104aabefd5bd`，12 项组件中 8 项值变化，包含全部 22 个驱动组的指纹变化。例如 [旧][input-old]、[新][input-new]两版 `drivers/soc/input` 树对象均为 `4e3dfd3ee35ea9784b9fef5e1dcde9f5452d8f99`，但 `input` 从 `e85d65bb…` 变为 `6b1d937a…`。[输入驱动的版本函数][input-key]还计入板级设置，并通过 [driver_key][op-key] 纳入[共用编译输入][driver-key]包括头文件、配方和内核 ABI 补丁。不能从发行指纹反推某一驱动二进制必然变化。

**能找到的源码与外部依赖。** [v1.0.0 的 XNU][xnu]固定到 `ac9718fb`。[补丁序列][series]的 181 条路径均能在该树找到。另两件由 [ArmCpu][cpu] 和 [ArmDTPlatform][dt] 配方单独引用。[构建锁][kernel-build]同时指定[外部 builder][builder]、KDK 26.5.2、iPhoneOS 26.5 和 macOS 26.1 SDK 设置摘要、26C91 系统输入及 Ubuntu v1.0.2 安装环境来源。SDK 设置摘要不能代表整个 SDK，Ubuntu 输入锁也不保证用户安装的任意 Ubuntu 版本相容。[ErhaiStatus][status]引用 v1.2.1 的现成 ZIP。

[图形研究](../graphics_stack/README.md)中的一加配方对应 v0.17.0。v1.0.0 在主仓改为锁定 [TurnipMetal ccfdb606][turnip]，其 [Mesa][mesa] 和 [LLVM][llvm] 分别仍为 `41040220` 和 `21.1.8`，与[旧 Mesa 锁][mesa-old]和[旧 LLVM 锁][llvm-old]相符。核对新版时应沿外部仓库提交继续查锁。

**公开 CI。** [目标提交的 Actions 查询][op-actions]返回 0 条。该树中 [build-image][image-workflow]按 Dockerfile 发布 Linux 构建容器，[pr-check][pr-workflow]面向 dev 的 PR 运行宿主检查。两者都没有给出七件发行附件的构建回执。[归档器][archive]固定顺序、属主和时间，部分模式位仍取自输入文件。可复核归档规则，编译输出和附件逐字节复现仍待独立验证。

## OPPO Mini v0.5.2 → v0.5.3

**可以发现更新，仍可能被拒绝安装。** [旧版客户端常量][mini-const]为 2.0.1，区别于 [v0.5.2 清单][mini-old-man]要求的最低 2.0.0。[v0.5.3 清单][mini-man]要求 2.1.0。[旧版比较器][mini-check]会报告 `updaterTooOld`，且[检查结果][mini-response]分开计算 `updateAvailable` 与 `canInstall`。[新版控制中心][mini-bundle]包含[由 Swift 源码编译][mini-swift]的 [2.1.0 更新器][mini-new]。这解释了发行说明要求先更新控制中心的原因。

[过渡包测试][mini-test]验证只含控制中心的清单可将最低版本设为 2.0.1。[实发 21 件附件][mini-assets]仅列一对 `manifest.json` 和 `manifest.json.sig`，对应完整升级。单独提供控制中心归档并不能证明该标签还发布了第二份可自动过渡的清单。

**源码包与随行组件有不同来源。** [源码打包函数][mini-archive]从固定提交归档，排除 `releases/` 与 `assets/screenshots/`。实发清单记载源码包 10,715,141 字节，提交 `55fb0749…`。[随行组件默认路径][mini-prefab]读取提交中的已有压缩包，解出 tar 再以零时间戳 gzip 重压。另有[五套组件的源码构建脚本][mini-pack]和[按提交记录判断是否过期的逻辑][mini-time]。即使从提交中的归档重压得到一致结果，也只能验证重新包装。源码包本身未带被排除的原归档。

**公开 CI。** [目标提交下四次运行][mini-actions]包括两次 issue 分类、一次[发布通知][mini-note]和一次 [PR Gate][mini-run]。[后者的作业记录][mini-jobs]中 Hygiene 与 Summary 成功，Linux 和 macOS Gate C 均跳过。[汇总规则][mini-summary]允许这两项跳过。另有[个人构建配方][mini-private]限定私有仓库。公开运行没有证明该提交通过两套单元测试或完整产品重建。

**对 OPD2511 的记录建议。** 将项目版本、实际执行更新检查的客户端版本、目标清单最低版本分栏。再将源码树、传递依赖、构建环境、组件输入指纹、二进制摘要和执行过的 CI 作业分别保留。本次只核对公开文本和 Git 元数据，未下载镜像或二进制、未运行上游代码、未验证附件签名、未测试设备升级或数据保留。

[op17-release]: https://github.com/yzddmr6/onepluspad-2pro-macos/releases/tag/v0.17.0
[op17-commit]: https://api.github.com/repos/yzddmr6/onepluspad-2pro-macos/git/commits/8ba1bacd308cd8c9f370867ffa0f331450a854c4
[op17-tree]: https://api.github.com/repos/yzddmr6/onepluspad-2pro-macos/git/trees/7ef04c43d404a63f55e459d2b7cc20d0fa8f5c37?recursive=1
[op-release]: https://github.com/yzddmr6/onepluspad-2pro-macos/releases/tag/v1.0.0
[op-commit]: https://api.github.com/repos/yzddmr6/onepluspad-2pro-macos/git/commits/4c19514fc7847b5dd0d81e6828c0347e28923fb3
[op-tree]: https://api.github.com/repos/yzddmr6/onepluspad-2pro-macos/git/trees/48309b7a7f147e6664e284f584fb0fc41b2cf550?recursive=1
[mini52-release]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/releases/tag/v0.5.2
[mini52-commit]: https://api.github.com/repos/GuangYiDing/OPPO-Pad-Mini-macOS-Release/git/commits/64989a4ea8e8cab63a01ccf6b0073077da7ee955
[mini52-tree]: https://api.github.com/repos/GuangYiDing/OPPO-Pad-Mini-macOS-Release/git/trees/05cce8b7b3893809507f92922a58525d12cc68dd?recursive=1
[mini-release]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/releases/tag/v0.5.3
[mini-commit]: https://api.github.com/repos/GuangYiDing/OPPO-Pad-Mini-macOS-Release/git/commits/55fb07490db20b89239cc6276666e7a757519d38
[mini-tree]: https://api.github.com/repos/GuangYiDing/OPPO-Pad-Mini-macOS-Release/git/trees/2d66e4163aa05fb797dbcd1cd6d4aaa020f743e7?recursive=1
[op-find]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/8ba1bacd308cd8c9f370867ffa0f331450a854c4/tools/installer/tablet.py#L90-L125
[op-fixture]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/tests/installer/test_tablet.py#L1944-L1955
[op-pack]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/tools/build-support/prebuilt.py#L423-L453
[op-tablet]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/tools/build-support/tablet.py#L297-L318
[op-keep]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/tools/installer/tablet.py#L787-L805
[op-pc]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/tools/build-support/prebuilt.py#L747-L772
[op-meta]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/tools/build-support/prebuilt.py#L435-L445
[op-man-old]: https://github.com/yzddmr6/onepluspad-2pro-macos/releases/download/v0.17.0/prebuilt-manifest.json
[op-man]: https://github.com/yzddmr6/onepluspad-2pro-macos/releases/download/v1.0.0/prebuilt-manifest.json
[op-sha-old]: https://github.com/yzddmr6/onepluspad-2pro-macos/releases/download/v0.17.0/PREBUILT-SHA256SUMS
[op-sha]: https://github.com/yzddmr6/onepluspad-2pro-macos/releases/download/v1.0.0/PREBUILT-SHA256SUMS
[input-old]: https://github.com/yzddmr6/onepluspad-2pro-macos/tree/8ba1bacd308cd8c9f370867ffa0f331450a854c4/drivers/soc/input
[input-new]: https://github.com/yzddmr6/onepluspad-2pro-macos/tree/4c19514fc7847b5dd0d81e6828c0347e28923fb3/drivers/soc/input
[input-key]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/tools/build#L315-L316
[driver-key]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/tools/build-support/audio.py#L103-L133
[xnu]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/pins/kernel.lock.toml#L4-L7
[series]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/kernel/patches/xnu-12377.121.6/series
[cpu]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/tools/build-support/kernel.py#L259-L262
[dt]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/tools/build-support/kernel.py#L298-L304
[kernel-build]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/pins/kernel-build.lock.toml#L2-L49
[builder]: https://github.com/Droid-VM/macOS-DroidVM/tree/854aac22da246ae8ddacf253e19ad9b04c37d2dd
[status]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/pins/erhaistatus.lock.toml#L5-L9
[turnip]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/pins/turnipmetal.lock.toml#L5-L7
[mesa]: https://github.com/yzddmr6/TurnipMetal/blob/ccfdb6065efaf92800ea349ca9f4d16937202f92/pins/mesa.lock.toml
[llvm]: https://github.com/yzddmr6/TurnipMetal/blob/ccfdb6065efaf92800ea349ca9f4d16937202f92/pins/metal-compiler.lock.toml
[mesa-old]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/8ba1bacd308cd8c9f370867ffa0f331450a854c4/pins/mesa.lock.toml
[llvm-old]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/8ba1bacd308cd8c9f370867ffa0f331450a854c4/pins/metal-compiler.lock.toml
[op-actions]: https://api.github.com/repos/yzddmr6/onepluspad-2pro-macos/actions/runs?head_sha=4c19514fc7847b5dd0d81e6828c0347e28923fb3
[image-workflow]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/.github/workflows/build-image.yml#L1-L42
[pr-workflow]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/.github/workflows/pr-check.yml#L6-L25
[archive]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/tools/build-support/prebuilt.py#L88-L128
[mini-const]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/64989a4ea8e8cab63a01ccf6b0073077da7ee955/tools/tablet/OPDUpdater/OPDUpdaterCore.swift#L12-L16
[mini-old-man]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/releases/download/v0.5.2/manifest.json
[mini-man]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/releases/download/v0.5.3/manifest.json
[mini-check]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/64989a4ea8e8cab63a01ccf6b0073077da7ee955/tools/tablet/OPDUpdater/OPDUpdaterCore.swift#L916-L925
[mini-response]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/64989a4ea8e8cab63a01ccf6b0073077da7ee955/tools/tablet/OPDUpdater/OPDUpdaterSystem.swift#L1093-L1120
[mini-bundle]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/tools/tablet/OPDTouchControl/build_and_install.sh#L237-L247
[mini-swift]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/tools/tablet/OPDUpdater/build_and_install.sh#L21-L25
[mini-new]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/tools/tablet/OPDUpdater/OPDUpdaterCore.swift#L12-L16
[mini-test]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/tests/test_build_ota_manifest.py#L124-L141
[mini-assets]: https://api.github.com/repos/GuangYiDing/OPPO-Pad-Mini-macOS-Release/releases/498404379
[mini-archive]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/scripts/build_ota_manifest.py#L197-L234
[mini-prefab]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/scripts/build_ota_manifest.py#L326-L345
[mini-pack]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/scripts/package_companions.sh#L78-L157
[mini-time]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/scripts/companion_freshness.py#L278-L311
[mini-actions]: https://api.github.com/repos/GuangYiDing/OPPO-Pad-Mini-macOS-Release/actions/runs?head_sha=55fb07490db20b89239cc6276666e7a757519d38
[mini-note]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/actions/runs/51950078687
[mini-run]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/actions/runs/51949632090
[mini-jobs]: https://api.github.com/repos/GuangYiDing/OPPO-Pad-Mini-macOS-Release/actions/runs/51949632090/jobs
[mini-summary]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/.github/workflows/pr-ci.yml#L164-L194
[mini-private]: https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/55fb07490db20b89239cc6276666e7a757519d38/.github/workflows/private-personal-build.yml#L66-L86
[op-key]: https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/tools/build#L264-L272
