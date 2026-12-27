# 2026-12-27 增量证据路径计划

在 WSL 工程仓库根目录运行以下命令。脚本从 `/mnt/e/OPD2511/evidence/checkpoint-20261227-2130/logs/` 读取八份 `*.paths`，所有工作区路径相对 `/home/yue/workspace/opd2511`。工作区只查目录与文件元数据，不打开镜像、EFI、日志或压缩包，不生成归档。

```sh
python3 -B -m unittest archive_budget.test_budget archive_budget.test_plan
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

## 2026-12-27 15:05 UTC 路径快照

| 范围 | 文件数 | 逻辑字节 |
| --- | ---: | ---: |
| `m1-work/entry-integration/run-vGojFqqA` | 127 | 173,434,155 |
| `m1-work/entry-integration/run-W7Phipb9` | 48 | 79,244,997 |
| `build-ci/chain/test-6_b7wuta` | 669 | 33,772,769 |
| `build-ci/handoff/run-W3ZPE8/0/esp/EFI/BOOT/BOOTAA64.EFI` | 1 | 14,848 |
| `round4/main` | 10 | 373,855 |
| `round4/a06` | 5 | 506,092 |
| `round4/a07` | 7 | 1,007,078 |
| `round4/a08` | 11 | 22,192 |
| **合计** | **878** | **288,375,986** |

本次路径文本 SHA-256 为 `89253a4072eec8fd64e1ab02e1627dda4efa7729931f6982ed7b16b4e2876f98`。该摘要只覆盖文件名及换行。表格按逻辑长度汇总，未估计压缩率、头部、目录或全部缓存体积。

- 两次 guarded 各保留 27 个包文件、11 个主机测试文件、审计脚本、输入与构建记录、两份最终 EFI。主运行另收 `vm-ywmdxtsu` 全 79 份原始记录。保留独立复编件，可供后续逐字节回验。
- 两次构建的 `workspace` 各只收 `Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64/` 直接下属的 Board、Qemu 两份最终 EFI。仅已计量的 756 个构建中间件就省下 534,693,197 字节。未根据相同大小断定内容重复。
- M3 另保留实际 ESP 文件、完整点名运行、A06 已有证据包及其摘要、A07 选定报告、A08 身份观测及控制记录。避免收进 A06 同目录散件、A07 原始卷与临时下载、A08 反汇编和目标文件。A06 包内清单及摘要仍需另行核验。
- 仅允许单链接普通文件。目录逐级禁止跟随符号链接，剪枝缓存、隐藏目录及范围外子树。三组大目录固定了所选文件的相对路径集合摘要，其余由 `AUX` 显式列出。两遍读取发现差异或必要路径缺失时无清单输出。新实验应另行审核后显式追加。
- 目录扫描不提供原子快照。实际封存前应复查路径类型、冻结输入、校验内容摘要和归档成员，并在独立位置验证可恢复性。此计划未证明以上步骤完成。
