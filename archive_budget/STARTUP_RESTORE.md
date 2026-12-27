# 两次 ArmVirt 观测的最小独立还原

在 WSL 的私有空目录中实测还原 1,412 份文件，共 626,349,971 字节。
这个数字不含可信 Git 导出、宿主工具链及一条本机生成的 ADT 路径。
只读取已经封存的文件。没有重新启动虚拟机、连接设备、下载或安装软件。

| 来源 | 项数 | 用途 |
| --- | ---: | --- |
| 21:30 的五个原始压缩包 | 15 | [原来十项](M3.md#独立还原)、恢复卷伴随文件、四个 Noble 包 |
| 23:50 的 `archives/vm-root.tar.gz` | 673 | `test-6_b7wuta` 与四个交接文件 |
| [启动链增量](M3_STARTUP.md) | 720 | `test-ljj0hj6t` 与四个交接文件 |
| 补充源码清单 | 4 | 三个头文件和一个 C 源文件，合计 75,666 字节 |

## 封存前

在可信源码仓库根目录用以下命令分别打印两份增量清单。
每份命令先核对所有输入再打印相对路径和 SHA-256。保留原路径及 Linux
单链接文件，避免递归打包交接目录。两份清单的 SHA-256 分别为
`ce0765eab046256b08fef509e6c80cc8e11ff1df7307ffce5dffbe55cb1c579d` 与
`d486f0515217a043180d5556ad44ba3bc16a5eb9b5843666691beca3fad49974`。

```sh
ws=/home/yue/workspace/opd2511
python3 -B -m archive_budget.m3_replay --delta-sums --startup "$ws"
python3 -B -m archive_budget.startup_restore --delta-sums "$ws"
```

四项补充源文件分别为

- `m1-work/check-devices/xnu/pexpert/pexpert/device_tree.h`
- `m1-work/check-devices/xnu/osfmk/mach/kern_return.h`
- `m1-work/check-devices/xnu/bsd/kern/kern_trustcache.c`
- `b33-xnu-work/source-cache/xnu-trustcache/EXTERNAL_HEADERS/TrustCache/Types.h`

## 独立回放

使用原 WSL Ubuntu Noble 的 Python 3.12、LLVM 工具、`dpkg-deb`、`gpgv`、
Ubuntu 归档公钥和已签名的 Noble 索引。可显式选择[归档的三份材料](NOBLE.md)，不依赖系统当前的索引与公钥。离线 APFS 读取器要求
`universe/binary-amd64/Packages` 原始摘要
`687ffc969e7700137677b9cfe2f614ee2d638052a91a7c9bf31f3f6a3040a99a`。
它在临时目录展开四个包，原样保留签名和字节检查。工具不更新索引。

将包含本工具的可信源码导出到 `$base/build-ci`，把上面两份共 724 项的
增量还原到 `$base` 下。`$base` 必须是当前用户拥有的 0700 私有绝对目录，
位于原工作区之外，无符号链接。以下命令从该导出运行。`--old` 也可使用
压缩包摘要相同的本机 WSL 副本。

```sh
cd "$base/build-ci"
python3 -B -m archive_budget.startup_restore --restore "$base" \
  --old /mnt/e/OPD2511/evidence/checkpoint-20261227-2130 \
  --prior /mnt/e/OPD2511/evidence/checkpoint-20261227-2350
python3 -B -m archive_budget.startup_restore --verify "$base"
# 如果已归档 Noble 材料，可以改用以下回放命令。
python3 -B -m archive_budget.startup_restore --verify "$base" \
  --noble-index "$base/round4/a03/noble-20240425"
python3 -B -m unittest -v archive_budget.test_startup_restore archive_budget.test_m3_replay
```

`--restore` 先核对旧压缩包与 `logs/vm-root.sha256` 的独立摘要，再只提取
列名的普通成员。它不覆盖已有文件。普通依赖选自 `board-cpu`、`integrated`、
`prior-traces`、`root-cache`、`virtual-root`。最后一组还提供
`m1-work/restore-inputs-jMztvhRm/141-22079-021.dmg.trustcache` 和
`m1-work/apfs-apt-noble-20240425/` 的四个已固定包。`build-ci/adt/out/unixnu-root`
写入本机还原的 UniXNU 路径。移动整个还原目录后该路径会失效。

`--verify` 用两个独立的 Python 进程执行启动分析和双链比较。
`pid1_trace.trace_pair --archive` 只从还原目录读取 EFI。保留报告内的原始路径字符串，
用于核对固件调试记录和捕获时的命令行。两次完整 `vm_aperture` 验证复用
[逐字节可逆的重定位](M3.md)。它们分别要求本地 EFI 打开事件并拒绝原目录回读。
所有输入会在回放后再次核对。Python 审计钩子仅观察进程内文件访问及子命令参数，
不能替代对源码导出的信任或操作系统隔离。

| 回放结果 | 完整标准输出 SHA-256 |
| --- | --- |
| `trust_inputs.startup` | `57e82ec5c96cee4dd3bde0907d0772a112ae9263ba39660d065585d7c0124027` |
| `pid1_trace.trace_pair --archive` | `1f908429ed22212e3c727b34419f1acede671da9d728d4ef54337e7ee8e100b0` |
| 内部旧链 `m3_replay` | `996b18b0802dec86814fdf80945fba75b50be925372ecfe2047e527721a5f8d8` |
| 内部启动链 `m3_replay --startup` | `ea76bcb5208e3cd3d4fc15968328fa00043ab21d937caef011e55cc9b7d40426` |

两次原始观测均停在 EL1。回放复现了相同策略拒绝，无法证明 EL0 已执行，
也不授予任何实际启动或信任装载权限。
