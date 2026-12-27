# OPD2511 公开的大文件启动证据

**截至 2026-12-27，在下述同型号公开材料中，未找到超过 25 MiB 的单次临时启动成功记录，也未找到这一尺寸的 PE 在真机进入 EFI 应用的可靠证据。** 这两个能力仍未知。没有据此判定硬件一定失败。

25 MiB 是 26,214,400 字节。本工程[两份封装](README.md)的传输长度分别是 26,265,600 和 26,267,648 字节。后者包含 26,265,088 字节的 PE，映射后占 26,329,088 字节。即使另一台 OPD2511 下载了恰好 25 MiB，也比后者少 53,248 字节。

## 同型号公开实验

核对了 [UniXNU 设备索引](https://unixnu.com/devices/models/opd2511)、zhang1240 的 [main](https://github.com/zhang1240/UniXNU-opd2511/commits/6219152635cf1aec95296ed3dad02e1856b3f69c)、[探针分支提交](https://github.com/zhang1240/UniXNU-opd2511/commit/68aa533bdec6502d655d4a2b1e35e6dec9b7aeed) 和 [19 次构建](https://github.com/zhang1240/UniXNU-opd2511/actions/workflows/build-uefi.yml)，以及 [qqraise 的源码历史](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/commits/1c42c75a3682133055f0293b48e55ff4772922c9)。本次检查只覆盖可查的提交、发布页、CI 作业、问题区和实验描述。未公开的上机结果无从判断。

[构建清单](public_ci.tsv)逐项记录任务编号、触发版本、实际板级源码、固件卷和镜像摘要。下表中的大小来自各次 `build-firmware` 日志的 [stat 和 sha256sum](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/.github/workflows/build-uefi.yml#L246-L259)。这两个命令在打包后、上传压缩包前执行。日志只证明 CI 生成了镜像。没有下载或运行二进制附件。

| 同一工作流的构建号 | 完整 boot.img 字节数 | 观察结果 |
| --- | ---: | --- |
| [1](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49504604698/job/152403539770)–[4](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49507237534/job/152412572205) | 未生成 | 跳过固件任务 |
| [5](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49508235946/job/152416096468)–[6](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49508314773/job/152416308011) | 未生成 | 构建要求 schema 2 的共享 SoC 与系统配置 |
| [7](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49510049278/job/152422263906)–[8](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49511245471/job/152426400161) | 未生成 | 只构建固件卷。上游记录的第 7 次 FD 大小为 [3,145,728 字节](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/uefi/BUILD.md#L124-L134) |
| [9](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49511637448/job/152427724574)–[10](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49511687520/job/152427926888) | 未生成 | 打包器缺少 Mu-Silicium 工作树参数 |
| [11](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49512921975/job/152432213214) | 未生成 | ARM64 头给出的长度与 shim 加固件卷不符 |
| [12](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49514669829/job/152438225803)、[13](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49523498457/job/152469052960) | 各 1,150,976 | Pakala 和 CanoePkg 两个版本的 SHA-256 不同。两次失败报告见下 |
| [14](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49527148705/job/152481700642) | 未生成 | 字面量池或填充隔开了 `_Payload` 与固件卷 |
| [15](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49529358667/job/152489408766) | 3,731,456 | [调整字面量池顺序](https://github.com/zhang1240/UniXNU-opd2511/commit/d3e4e9faa955f3b1ba6403b64c7a3020010dd621)后打包通过 |
| [16](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49532728554/job/152501123104) | 无记录 | 已取消 |
| [17](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49532985793/job/152501971793)、[18](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49536785569/job/152515195296) | 各 3,731,456 | 带显示标记的 BootShim 与主分支。未找到能绑定这两个摘要的上机成功记录 |
| [19](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49537243635/job/152516785649) | 3,731,456 | 自旋分支触发，实际使用了主分支的板级包 |

- **v1 / v2** 是实验版本号，两者均用 Android v4 头、零 ramdisk、gzip 压缩的 BootShim 加 FD，后附 DTB。[两次失败的汇总](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/docs/uefi-boot-path.md#L1-L22)混合提及临时启动与 fastbootd 写槽。可见现象是标志、黑屏、约 25 秒后进入 EDL，再回落到 B 槽。[第 12 次对应的记录](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/uefi/BUILD.md#L139-L145)明确写入过 `boot_a`。两次的镜像长度都远小于 25 MiB。单凭屏幕和 EDL 无法定位到 BootShim、SEC 或其他阶段，另一轮的具体传输方式也缺少独立记录。
- **后续版本**改用[无压缩内核字段](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/uefi/opd2511.toml#L55-L61)。工作流注释仍提 gzip 和 ramdisk，实际[打包命令](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/.github/workflows/build-uefi.yml#L229-L244)指定空 ramdisk。[v5 的约 73 秒回落与预计 150–200 秒](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/docs/uefi-boot-path.md#L275-L297)分别是转述和实验假设。没有看到绑定到具体镜像、控制变量完整的耗时对照。跨型号 lafa 的成功描述不能替代 OPD2511 记录。
- **第 19 次特别容易误判**。触发 SHA 为 `68aa533`，[探针源码](https://github.com/zhang1240/UniXNU-opd2511/blob/68aa533bdec6502d655d4a2b1e35e6dec9b7aeed/uefi/BootShim/BootShim.S#L82-L89)确有自旋。[同提交工作流](https://github.com/zhang1240/UniXNU-opd2511/blob/68aa533bdec6502d655d4a2b1e35e6dec9b7aeed/.github/workflows/build-uefi.yml#L37-L45)指定 `DEVICE_REF=main`，再从[实际检出的板级包复制 BootShim](https://github.com/zhang1240/UniXNU-opd2511/blob/68aa533bdec6502d655d4a2b1e35e6dec9b7aeed/.github/workflows/build-uefi.yml#L117-L150)。[作业日志](https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49537243635/job/152516785649)的第 327、350、406 行显示 main、对应仓库和 `6219152`。[主分支对应源码](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/uefi/BootShim/BootShim.S#L78-L87)执行 `br x5`。因此这个 CI 产物不能验证自旋对照。第 18 和 19 次使用了相同的板级、Mu-Silicium 和 UniXNU 提交，但 FD 和 boot.img 的摘要均不同。不能只看触发分支、[含 Mu SHA 的附件名](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/.github/workflows/build-uefi.yml#L262-L266)或相同大小判定镜像身份。
- [zhang1240 的发布页](https://github.com/zhang1240/UniXNU-opd2511/releases/tag/dtb-base-v1)给出 575,579 字节的 DTB。[qqraise 的发布页](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/releases)未见成品，其[板级移植状态](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/porting.toml#L24-L36)仍将固件交接列为计划，实际设备确认待办。[脚本](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/scripts/boot_macos.sh#L39-L55)在检查 dry-run 之前就会枚举设备并读取产品，请勿将此模式当作离线验证。此次只读源码。

## 固件加载的公开边界

**板端实际实现和动态上限尚未确定。** 以下源码给出核查问题和计量单位。没有证据将任一通用实现的版本、默认值或地址绑定到这台 OPD2511。

| 数值或观察 | 适用范围和限制 |
| --- | --- |
| 96 MiB 和 95 MiB | [上游计算](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/docs/boot-image.md#L54-L66)由 boot 分区 100,663,296 字节减三个 4 KiB 页后向下取整。它描述分区预算，还要扣掉内核等内容。 |
| 41,236,992 和 42,101,248 字节 | [槽 B 和 A 的 stock v4 内核字段](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/evidence/boot/2026-12-15-boot-header.txt#L12-L33)是磁盘内容。由此无法推出 Fastboot 缓冲区、临时启动可接受的头版本、PE 映射空间或分区不变性。 |
| 512 MiB、256 MiB 和 128 MiB | AOSP GBL 的[平台可覆盖默认分配](https://android.googlesource.com/platform/bootable/libbootloader/+/45b258bcfa59dec5b62c9ead9b992d2bf4600e8d/gbl/docs/gbl_buffer_usage.md#66)与 [EFI 侧申请值](https://android.googlesource.com/platform/bootable/libbootloader/+/45b258bcfa59dec5b62c9ead9b992d2bf4600e8d/gbl/efi/src/utils.rs#187)表明下载区默认 512 MiB。该版 [EFI 入口将它等分成两块](https://android.googlesource.com/platform/bootable/libbootloader/+/45b258bcfa59dec5b62c9ead9b992d2bf4600e8d/gbl/efi/src/fastboot.rs#369)，[max-download-size](https://android.googlesource.com/platform/bootable/libbootloader/+/45b258bcfa59dec5b62c9ead9b992d2bf4600e8d/gbl/libgbl/src/fastboot/vars.rs#372)返回一块的长度。只有使用完整默认分配时才据此算出 256 MiB。内核装载区另行申请，默认 128 MiB。16 MiB 的通用区承担临时数据等工作。 |
| 64 至 1,536 MiB | 一份公开 Qualcomm 系实现的[缓冲区常量](https://github.com/SHIFTPHONES/android_bootable_bootloader_edk2/blob/7d391d8b1059ed48259728cab004ca6f16ee3de2/QcomModulePkg/Library/FastbootLib/FastbootCmds.h#L73-L79)。[分配代码](https://github.com/SHIFTPHONES/android_bootable_bootloader_edk2/blob/7d391d8b1059ed48259728cab004ca6f16ee3de2/QcomModulePkg/Library/FastbootLib/FastbootCmds.c#L2522-L2565)以可分配空间的四分之三为起点尝试申请，非 NAND 情况取一半用于下载。分配本身也可能失败。没有来自 OPD2511 的 32 MiB 保底承诺。 |

AOSP GBL [临时启动入口](https://android.googlesource.com/platform/bootable/libbootloader/+/45b258bcfa59dec5b62c9ead9b992d2bf4600e8d/gbl/libgbl/src/fastboot/mod.rs#1749)取出下载对象，Android 分支用[内存 boot 分区](https://android.googlesource.com/platform/bootable/libbootloader/+/45b258bcfa59dec5b62c9ead9b992d2bf4600e8d/gbl/libgbl/src/fastboot/mod.rs#1063)走装载与校验。该版[内核加载器](https://android.googlesource.com/platform/bootable/libbootloader/+/45b258bcfa59dec5b62c9ead9b992d2bf4600e8d/gbl/libgbl/src/android_boot/load.rs#534)检查[架构属性及内存需求](https://android.googlesource.com/platform/bootable/libbootloader/+/45b258bcfa59dec5b62c9ead9b992d2bf4600e8d/gbl/libgbl/src/android_boot/kernel.rs#34)，其中包括 [AArch64 Image 头的标记](https://android.googlesource.com/platform/bootable/libbootloader/+/45b258bcfa59dec5b62c9ead9b992d2bf4600e8d/gbl/libboot/src/kernel.rs#31)。随后[平台可接管入口](https://android.googlesource.com/platform/bootable/libbootloader/+/45b258bcfa59dec5b62c9ead9b992d2bf4600e8d/gbl/libgbl/src/android_boot/mod.rs#801)，默认 [EFI 交接](https://android.googlesource.com/platform/bootable/libbootloader/+/45b258bcfa59dec5b62c9ead9b992d2bf4600e8d/gbl/efi/src/android_boot.rs#61)退出启动服务再跳转 Linux。单凭运行环境有 UEFI 或产品字符串相同，无法推出这条路径会自动用 EFI 服务装载并启动任意 PE。[变量分派](https://android.googlesource.com/platform/bootable/libbootloader/+/45b258bcfa59dec5b62c9ead9b992d2bf4600e8d/gbl/libgbl/src/fastboot/vars.rs#223)还将部分变量交由平台处理，包括这一版本未内置的 product 和 secure。未提供的值仍为未知。

公开 Qualcomm 系实现还可能[在认证前处理槽属性，随后在进入 BootLinux 前给出成功响应](https://github.com/SHIFTPHONES/android_bootable_bootloader_edk2/blob/7d391d8b1059ed48259728cab004ca6f16ee3de2/QcomModulePkg/Library/FastbootLib/FastbootCmds.c#L2865-L2900)。[槽更新条件](https://github.com/SHIFTPHONES/android_bootable_bootloader_edk2/blob/7d391d8b1059ed48259728cab004ca6f16ee3de2/QcomModulePkg/Library/BootLib/PartitionTableUpdate.c#L1538-L1558)说明为何需要单独的[前后 GPT 比较](../board_storage/SLOT_AUDIT.md)。既有分区内容摘要不能替代槽元数据。依据 [UEFI 2.11 第 7.4 节](https://uefi.org/specs/UEFI/2.11/07_Services_Boot_Services.html)，EFI 镜像装载和向其入口移交控制也是两个不同的可失败步骤。

**判据仍为 HOLD。** 若只讨论传输容量，需要同一连接、正确目标上实际报告的字节数，和整个封装逐字节比较。若要证明已发生临时启动，还需绑定同一镜像摘要、传输方式和独立的板端执行标记。真机 M2 更需要匹配内核版本的执行证据。上游 CI、下载回复、原厂 Android 分区、其他型号启动和 ArmVirt 均无法代替这些证据。

## 只读复查

[源码摘要](public_files.sha256)采用每份原始文本文件的 SHA-256。工作目录内的五个前缀分别对应 [canoe-uefi](https://github.com/zhang1240/UniXNU-opd2511/tree/6219152635cf1aec95296ed3dad02e1856b3f69c)、[canoe-kernel](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/tree/1c42c75a3682133055f0293b48e55ff4772922c9)、[probe](https://github.com/zhang1240/UniXNU-opd2511/tree/68aa533bdec6502d655d4a2b1e35e6dec9b7aeed)、[gbl](https://android.googlesource.com/platform/bootable/libbootloader/+/45b258bcfa59dec5b62c9ead9b992d2bf4600e8d/gbl/) 和 [qualcomm](https://github.com/SHIFTPHONES/android_bootable_bootloader_edk2/tree/7d391d8b1059ed48259728cab004ca6f16ee3de2)。保留原始换行，特别是混用 CRLF 与 LF 的实验文档。清单只要求列出的 23 份公开文本。探针与主分支的构建工作流均指向 Git blob `e6272d56710e7d91591b689d64793c9d33021758`，清单用一份副本覆盖这两个引用。无需执行上游代码。

```sh
manifest="$PWD/entry_transport/public_files.sha256"
(cd ../round4/a01/public/refs && sha256sum -c "$manifest")
awk -F '\t' '
NR > 1 && $6 != "-" && $5 != $6 { print "checkout differs", $1, $5, $6 }
NR > 1 && $8 != "-" {
    n++
    if ($8+0 > max) max=$8+0
    if ($8+0 > 25*1024*1024) above++
}
END { print "jobs", NR-1, "boot images", n, "max bytes", max, "above 25 MiB", above+0 }
' entry_transport/public_ci.tsv
```

构建清单中 `-` 表示没有对应的日志数据。预期是 19 次任务，6 份完整镜像，最大 3,731,456 字节，0 份超过 25 MiB，仅第 19 次有已知版本偏差。构建任务与源文件校验是两组独立证据。复核单条 GitHub Actions 日志时用清单中的 run 和 job 定位任务，按设备检出步骤、FD 摘要、boot.img 长度及摘要核对记录，避免读取上传包压缩后的长度。原始作业日志可能需要 GitHub 登录且有保留期限。

项目外的 `../round4/a01/public/jobs.json` 保留本次选择的行号与去除时间戳的公开结果，SHA-256 为 `71fe1a6960d17ab5a1ef3a0fe29293562739c302b4c472c2b38afd481c1a566c`。有检出记录的 14 次任务使用相同的 [UniXNU 提交](https://github.com/UniXNU/UniXNU/commit/46e733132a52b16fb92f12802cfbe244814e6f2b) 和 [Mu-Silicium 提交](https://github.com/Project-Silicium/Mu-Silicium/commit/08427148f2f344615b0106922aefdfaea6f1269c)。作业摘要可帮助发现抄录错误，无法独立认证上游日志或真机行为。
