# M3 启动观测的独立归档与回验

`--startup` 单独选择 `test-ljj0hj6t`。省略该选项时仍按[原回验说明](M3.md)选择
`test-6_b7wuta`。两组可放在同一还原目录，程序不会自动回退或合并两次观测。

## 生成增量清单

在包含本工具的 Linux 仓库根目录执行。传入规范绝对路径，输出路径相对于该工作区。
源文件全部通过校验后才会打印首行。下列示例只打印清单及其摘要。

```sh
set -o pipefail
ws=/home/yue/workspace/opd2511
python3 -B -m archive_budget.m3_replay --delta-sums --startup "$ws"
python3 -B -m archive_budget.m3_replay --delta-sums --startup "$ws" | sha256sum
python3 -B -m archive_budget.m3_replay --delta-sums --startup "$ws" | cut -c67- | sha256sum
```

`build-ci/chain/test-ljj0hj6t/` 恰好包含 715 项捕获和 `result.json`。
报告的原始 SHA-256 为 `83b722d4aad7205d297c409075c80b93de83fcb047deeb6e6c17f8370c283fd2`。
另收 `build-ci/handoff/run-Mmamdu/0/` 下四个固定文件，与旧版交接文件相对名相同。
其中 `nonce` 仅限这份报告内已公开的 20 字节十进制合成运行标记。
程序独立核对其文件摘要与数值。不要对其他目录递归收集同名文件。

| 选项 | 增量项 | 合计字节 | 加入共享依赖后 | 观测点 | 读取段 | TTBR1 采样表页 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 默认 | 673 | 33,812,397 | 683 | 119 | 3,291 | 21 |
| `--startup` | 720 | 34,232,118 | 730 | 128 | 3,470 | 20 |

| `--startup` 核对对象 | SHA-256 |
| --- | --- |
| GNU SHA-256 清单 | `ce0765eab046256b08fef509e6c80cc8e11ff1df7307ffce5dffbe55cb1c579d` |
| 纯路径清单，每项以 LF 结尾 | `0bab21535289866038aeeb776d109fd964b33d0944c8024231fc5a1bb14aae75` |
| 独立回验标准输出 | `ea76bcb5208e3cd3d4fc15968328fa00043ab21d937caef011e55cc9b7d40426` |

## 还原验证

将可信 Git 导出放在独立目录 `$base/build-ci`，包含
`99b2b9f` 的[启动观测校验器](../platform_lab/STARTUP.md)。
按原相对路径还原增量，再复用[原来的十份依赖](M3.md#独立还原)。
两条链共用同一组十份普通文件，保留原有权限和单链接约束。
工具从当前代码仓库运行，参数传入 `$base`。
校验器从还原目录运行，原报告及其路径仅用于逐字节核对。

```sh
python3 -B -m archive_budget.m3_replay --startup "$base" | sha256sum
python3 -B -m archive_budget.m3_replay "$base" | sha256sum
python3 -B -m unittest archive_budget.test_m3_replay archive_budget.test_plan archive_budget.test_budget
```

在 `dcc805294c33f0024a1bc04e5fcacdfe356e77ff` 的独立 Git 导出中已回验两组。
前后增量清单一致，旧版输出逐字节复现
`996b18b0802dec86814fdf80945fba75b50be925372ecfe2047e527721a5f8d8`。
新版包含 15 个启动观测点，未更改设备树或提供缓存。两份证据均止于 EL1，
均未观测到 EL0。回验未启动 QEMU，真实设备准入保持 `HOLD`。
