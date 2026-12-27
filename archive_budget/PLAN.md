# 2026-12-27 增量证据路径计划

在 WSL 工程仓库根目录运行以下命令。脚本从 `/mnt/e/OPD2511/evidence/checkpoint-20261227-2130/logs/` 读取八份 `*.paths`，所有工作区路径相对 `/home/yue/workspace/opd2511`。工作区只查目录与文件元数据，不打开镜像、EFI、日志或压缩包，不生成归档。

```sh
python3 -B -m unittest archive_budget.test_budget archive_budget.test_plan archive_budget.test_m3_replay
python3 -B -m archive_budget.plan --history
python3 -B -m archive_budget.plan --paths | sha256sum
```

不带参数时输出 JSON 汇总。`--history` 额外给出每个历史路径所在清单及现存类型。`--paths` 输出按 ASCII 排序的候选普通文件相对路径，每行一个，以 LF 结尾。应先核实退出码，再使用结果。

## 历史引用

实测旧清单共 204 行、200 个不同路径，当前 197 个目录、3 个普通文件均可定位。旧清单表达当时的选取范围，未逐文件证明归档包含关系、文件字节或可恢复性。建议保留原检查点及其原有摘要，按下列分组引用，重放时按原校验流程验证。增量路径清单需与原检查点及源码提交一起保存。

| 旧清单 | 优先复用的路径 |
| --- | --- |
| integrated | `m1-work/kernel`、`edk2-clangpdb/Build/ArmVirtQemu-AArch64/DEBUG_CLANGPDB/FV/QEMU_EFI.fd`、旧 `m1-work/entry-integration` |
| virtual-root | `m1-work/volume-bf50583775b5617c`、`m1-work/stock/ipsw/26C5035r`、既有恢复输入及 PID 1 记录 |
| root-cache | `m1-work/volume-58e6771d5fd8d149`、`m1-work/stock/pair-1weyw4v7`、`m1-work/root-prelink` |

旧 `build-ci/chain` 共 66 个不同测试根。`test-gsws3hdj`、`test-2_j88e0u`、`test-mcuwef85`、`test-ukjspwvx` 各出现两次。另有两个子目录与上级目录同时被选取，即 `m1-work/entry-integration/run-N2TnUjYj` 和 `b28-board-scanout-continuity-v1/evidence`。本轮仅对已明确点名的两次新 guarded 运行允许与旧 `entry-integration` 父目录重叠。不要整树重收旧运行、恢复卷、历史测试或整个 `round4`。

## 2026-12-27 15:29 UTC 路径快照

| 范围 | 文件数 | 逻辑字节 |
| --- | ---: | ---: |
| `m1-work/entry-integration/run-vGojFqqA` | 128 | 173,471,034 |
| `m1-work/entry-integration/run-W7Phipb9` | 48 | 79,244,997 |
| `build-ci/chain/test-6_b7wuta` | 669 | 33,772,769 |
| `build-ci/handoff/run-W3ZPE8/0` 指定 EFI、公开标记、Entry.S、链接映射 | 4 | 39,628 |
| `round4/main` | 10 | 373,855 |
| `round4/a06` | 5 | 506,092 |
| `round4/a07` | 7 | 1,007,078 |
| `round4/a08` | 11 | 22,192 |
| **合计** | **882** | **288,437,645** |

本次路径文本 SHA-256 为 `6099cda1452dccce27282c5646e3eded7368e66fad9a96f1656a962a4062b6eb`。该摘要只覆盖文件名及换行。表格按逻辑长度汇总，未估计压缩率、头部、目录或全部缓存体积。

- 两次 guarded 各保留 27 个包文件、11 个主机测试文件、审计脚本、输入与构建记录、两份最终 EFI。主运行另收 `vm-ywmdxtsu` 全 79 份原始记录。保留独立复编件，可供后续逐字节回验。
- 两次构建的 `workspace` 各收 `Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64/` 直接下属的 Board、Qemu 两份最终 EFI。主运行另收 `Opd2511B22Pkg/Application/Qemu/OUTPUT/QemuEntryLogger.map`，用于核对 DarwinEnter 链接地址。排除已计量的 755 份中间文件可减少 534,656,318 字节。未根据相同大小断定内容重复。
- M3 另保留实际 ESP 文件、点名运行公开的 20 字节十进制标记、入口汇编与链接映射、完整点名运行、A06 已有证据包及其摘要、A07 选定报告、A08 身份观测及控制记录。避免收进 A06 同目录散件、A07 原始卷与临时下载、A08 反汇编和目标文件。A06 包内清单及摘要仍需另行核验。
- 仅允许单链接普通文件。目录逐级禁止跟随符号链接，剪枝缓存、隐藏目录及范围外子树。三组大目录固定了所选文件的相对路径集合摘要，其余由 `AUX` 显式列出。两遍读取发现差异或必要路径缺失时无清单输出。新实验应另行审核后显式追加。
- 目录扫描不提供原子快照。实际封存前应复查路径类型、冻结输入、校验内容摘要和归档成员，并在独立位置验证可恢复性。下方演练覆盖两份 guarded 运行。M3 回验和公开标记的封存前核对见 [M3.md](M3.md)。未验证其他增量分组的完整恢复。

## guarded 离线重定位演练

2026-12-27 15:15 UTC，在独立的 WSL 临时目录，以 `git archive` 导出 `build-ci` 的 `4c16001666d63c1ded90c2d283c9af80ef2cb3dc`。将修订后 `--paths` 中仅两份 guarded 运行按工作区相对路径复制过去，保留两个运行目录权限 0700。主运行 128 份含 79 份 VM 记录，复编 48 份。另从本机旧工作区只读复制以下三个旧清单范围内的依赖。原八个归档没有解包。

| 旧清单 | 相对路径 |
| --- | --- |
| integrated | `m1-work/kernel/52109868284/mach.opd2511.entrylog` |
| integrated | `edk2-clangpdb/Build/ArmVirtQemu-AArch64/DEBUG_CLANGPDB/FV/QEMU_EFI.fd` |
| loader-abi | `darwin-validation-v1/upstream/DarwinBootPkg/Driver/BootArgs.h` |

初次还原缺少旧 ABI 头时，`entry_telemetry.kernel.admit` 在校验头文件时失败。补齐后，`chain.entry_poc.locate` 未能找到主运行的 `OUTPUT/QemuEntryLogger.map`。已纳入该文件 36,879 字节，SHA-256 为 `99731e9c03b550b79e6bc4881304bfd3cb8bba190cceaa3f073167b84173a760`。修订后重新从全新目录还原并执行下列命令。工作目录为导出源码的 `build-ci`，`base` 是其上级私有临时目录，预建空的 `home` 和 `tmp` 子目录。

```sh
env -i HOME="$base/home" PATH=/usr/bin:/bin TMPDIR="$base/tmp" LC_ALL=C.UTF-8 \
  python3 -B -m entry_board.guarded_checkpoint > "$base/replay.json"
```

- 176 条 guarded 增量路径文本的 SHA-256 为 `15751b08c5b316d297241990a2d32d8c3d55b832a5e8a15373444903d4deffdc`。
- 179 个普通文件共 282,101,571 字节，不含导出源码。按工作区相对路径以 C 排序后生成 GNU `sha256sum` 文本，其 SHA-256 为 `d184f6403c6023f5fa1396d85f22e0a482b0f9da0d762a83c64881b74073169a`。执行前后 179 项摘要均核对通过。
- 进程退出码为 0，标准错误为空。`replay.json` 为 3,352 字节，SHA-256 为 `fa47081cfbab1b2d403551d955b7b7e0814794f9b54c22246c1bb2c14dc0b2c8`。见证摘要为 `03f9ce774e12701f1a00540743afd819c9406d0cffc71d00071f9f40a553ee82`。历史 VM 中两次地图键与 77 个描述符匹配，观测到的最小服务栈剩余量为 163,600 字节。
- 本次验证使用原有记录和干净的进程环境，沿用系统工具链。没有启动 QEMU、运行固件或操作设备，未断言文件系统级沙箱隔离。
