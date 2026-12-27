# 严格 ArmVirt 无盘记录的最小清单

`test-8ptae97v` 记录严格配置的 QEMU fileset 到达 `_bsd_init` 入口。
状态为 `QEMU_BSD_INIT_ENTRY`，`boot_demonstrated=false`，
`user_space_authorized=false`，真机交接为 `HOLD`。
本工具只验证归档内容和范围，不能据此认定 BSD 初始化完成、挂载恢复卷、
PID 1 运行或真机成功。它不执行回放、启动 QEMU 或接触设备。

## 固定范围

| 对象 | 件数 | 字节数 |
| --- | ---: | ---: |
| `build-ci/chain/test-8ptae97v/` 的全部子记录和原始 `result.json` | 317 + 1 | 27,398,865 |
| `build-ci/handoff/run-WMt51Q/0/esp/EFI/BOOT/BOOTAA64.EFI`，仅用于该次 QEMU | 1 | 14,848 |
| 同一 `0/` 内的 `nonce`，公开观测标记的十进制 ASCII 值，无换行 | 1 | 19 |
| 合计（不含校验清单） | 320 | 27,413,732 |

- 原始 `result.json` 的 SHA-256 为 `23096062efb6aaff22f373ef9c6e98774f7575e0f51b5e891c346ceb6f488eaa`。
- `bsd.sha256` 为 38,539 字节，SHA-256 为 `0c4f7c2d89899dccaca91e2d5df54d2c4e6256397e603be27593a8733306760f`。
  格式沿用[先前的两次观测](ENFORCED_REPLAY.md)，按工作区相对路径排序，每行为小写摘要、两个空格、ASCII 路径和 LF。
- 清单仅含摘要和相对路径。完整记录保留原始 QEMU 日志、工作区路径和模拟显示取样，按本地私有证据保存。
  不追加宿主文件、真机影像、个人资料或密钥。内核只核对报告中的摘要字段。
  真实内核、原始卷、固件、工具及其他回放依赖均不在清单内，也无需给出其路径。

## 生成、还原和检查

从工具所在 Git 工作树根目录运行，Linux / WSL、Python 3.11 以上。
`SOURCE` 为含原始 `build-ci/` 的上级工作区。已有导出时直接用最后两条核对。
证据应静止不变。将清单保存到独立导出目录之外。

~~~sh
set -euo pipefail
umask 077
SOURCE=$(cd .. && pwd -P)
DEST=$(mktemp -d)
mkdir "$DEST/only"
python3 -B -m archive_budget.bsd_inventory "$SOURCE" --delta-sums > "$DEST/bsd.sha256"
python3 -B -m archive_budget.bsd_inventory "$SOURCE" --check "$DEST/bsd.sha256"
cut -c67- "$DEST/bsd.sha256" |
    (cd "$SOURCE" && tar -cf - --no-recursion --verbatim-files-from -T -) |
    tar -xC "$DEST/only"
python3 -B -m archive_budget.bsd_inventory "$DEST/only" --isolated --check "$DEST/bsd.sha256"
(cd "$DEST/only" && sha256sum --strict --quiet --check "$DEST/bsd.sha256")
~~~

`--delta-sums` 先核对固定报告、观测范围和整份清单摘要，再逐个核验文件及总字节数。
全部通过才输出第一行。`--check` 从已核准的报告重算清单，比对传入文本的完整字节，不用其中的路径打开文件。
普通模式允许工作区其他项目、其他实验，以及本次 handoff 已有的 `workspace/`、`Opd2511B22Pkg/`、
`build.log` 三个构建项，不递归它们。记录目录和 ESP 拒绝任意多余条目。
`--isolated` 将同一要求扩展到导出根目录及每个子目录，连额外的空目录也会拒绝。
路径逐级打开且不跟随符号链接。每件证据必须是单链接普通文件，摘要相同的采样也要分别保留。

## 独立的恢复卷观测

`--recovery` 仅选择 `test-nmw420yp`，不要求默认记录同时存在。它和默认观测使用同一
fileset 摘要，但 EFI、公开标记和记录目录各自独立。顶层 `QEMU_BSD_INIT_ENTRY`
只对应公共入口。后续 `root_follow` 记录根卷已挂载，71 个阶段最后止于 `_panic`，
`trust_trace` 计数为 1 次 MAC、3 次查询，`el0_observed=false`。
`startup_trace` 有 17 个观测点，未更改设备树或提供缓存。
本次有完整结果的观测与较早的 `test-vh31_rc_` 失败现场分开保留。

| 对象 | 件数 | 字节数 |
| --- | ---: | ---: |
| `build-ci/chain/test-nmw420yp/` 的全部子记录和原始 `result.json` | 730 + 1 | 34,383,282 |
| `build-ci/handoff/run-ck3DYH/0/esp/EFI/BOOT/BOOTAA64.EFI` | 1 | 14,848 |
| 同一 `0/` 内的 `nonce` | 1 | 19 |
| 合计（不含校验清单） | 733 | 34,398,149 |

- 原始 `result.json` 的 SHA-256 为 `b7cab2b432546e20ebc712a754d7b67356a3d5936124f9f13a0965719329608f`。
- `recovery.sha256` 为 87,800 字节，SHA-256 为 `30c77a9bbb2fd18e6254d1d8fd673bf51f964ce146fe99c1dbb1c44571efbf60`。
- 原始恢复卷不在表中。工具只比较观测报告中的卷摘要，不打开卷。

沿用上面的 `SOURCE` 和 `DEST`，另建空目录放这份观测。

~~~sh
mkdir "$DEST/recovery"
python3 -B -m archive_budget.bsd_inventory "$SOURCE" --recovery --delta-sums > "$DEST/recovery.sha256"
cut -c67- "$DEST/recovery.sha256" |
    (cd "$SOURCE" && tar -cf - --no-recursion --verbatim-files-from -T -) |
    tar -xC "$DEST/recovery"
python3 -B -m archive_budget.bsd_inventory "$DEST/recovery" --recovery --isolated --check "$DEST/recovery.sha256"
(cd "$DEST/recovery" && sha256sum --strict --quiet --check "$DEST/recovery.sha256")
~~~

## 回归与新增记录

~~~sh
OPD_BSD_SOURCE="$SOURCE" python3 -B -Werror -m unittest -v archive_budget.test_bsd_inventory
~~~

未设置 `OPD_BSD_SOURCE` 时只运行合成测试。实录测试只读指定工作区。
已分别用真实清单独立还原 320 件和 733 件，重新生成的清单逐字节一致，GNU sha256sum 全部通过。
向私有副本增加一件清单外文件后，隔离模式退出码为 1，标准输出为 0 字节。

后续新记录应增加独立的 `Capture`，保留原始固定值。逐项复核子记录类型、单件大小、
测量范围、外部编号和两项 handoff 绑定，再固定新清单摘要。当前单件上限为 2 MiB。
命令行不接受自定义报告摘要，不从未经核准的目录自动发现记录。
