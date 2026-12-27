# WSL 增量编译与 M3 内存预算

在仓库根目录运行以下只读检查。已有重任务时加 `--busy`，两项新增并发建议都将为零。若已掌握单个编译任务的峰值，可用 `--job-mib` 调整预估。

```sh
python3 -B -m build_host.budget
python3 -B -m build_host.budget --busy
python3 -B -m build_host.budget --job-mib 1536
python3 -B -m unittest -v build_host.test_budget
```

**全体工作树合计只选一项。** 默认假定没有其他重任务。工具不检查进程，也不锁定资源。由同一调度者在启动前重读一次，统一分配名额。运行 M3 的批次不并行启动独立编译。其他代理可以继续低内存工作，所有新负载仍应计入余量。

* `cached_compile` 给出一批已有缓存的独立编译任务上限，最多四个。可调的 Ninja 任务可参考 `ninja_jobs`。[WSL 对象探针](../offline/wsl_objects.py) 固定开四个工作线程，只有 `fits_fixed_four` 为真才有对应的资源预算。探针使用单独的 B31 工具链，版本显示不代表其可用。
* `m3_restore` 仅涵盖当前 [恢复卷路径](../chain/run.py) 的单个来宾和它自带的 [EDK2 准备阶段](../handoff/build.sh)。`max_guests` 为 1 时，先完成两个 EDK2 工位，再启动单 vCPU 来宾。已经在运行的来宾另计，不能据此重复启动。

## 计算依据

* 主机取 `/proc/meminfo` 的 MemAvailable，舍弃交换空间。读取调用者及可见祖先的 cgroup v2 配额，有限的 `memory.max`、`memory.high` 各减去该级 `memory.current`，与主机可用值取最小。该算法保守地不回收组内已计费缓存。CPU 取有效 cpuset 及 CPU 配额的下限，分数配额向下取整且至少一个。磁盘按仓库所在文件系统的 `df` 空间估计，不代表 Windows 宿主磁盘或其他挂载点。工具仅调用系统路径的版本查询和 `df`。
* [来宾内存](../entry/entry.py) 按完整 4096 MiB 计。[恢复卷](../offline/ram_layout/layout.py) 的 368 MiB 已在 768 MiB 引导窗口内，无须另加到来宾。按 [RAMDisk 放置](../platform_lab/ram.py) 与 [ESP 布局](../chain/esp.py)，主机载荷为 528465920 字节，向上取整 504 MiB。旧配方 `whole` 校验时同时保有这一份缓冲和一份读回副本。配方 `stream_1mib` 用 1 MiB 读回缓冲，预算把减少的 503 MiB 暂留作余量，仍按完整读回文件估计临时磁盘占用。
* 以下是调度假设，未经峰值实测。主机保留 768 MiB，QEMU、内核文件、Python 及辅助对象另估 768 MiB，每个编译工位默认 1024 MiB。M3 取准备阶段与运行阶段中较大者，默认要求至少 6640 MiB 可用。磁盘预留 2048 MiB，每工位估 256 MiB。临时 ESP 640 MiB 与读回文件 504 MiB 可共存，另留 512 MiB 给构建和记录，默认要求至少 3704 MiB 可用。
* 不检查缓存或输入文件，默认其已就绪且输出位于同一文件系统。首次全量编译、稀疏来宾、完整链接及并发归档需另估。实际峰值可能更高，快照无法保证后续资源充足。若配方关键字段变化或配额不可读，工具会退出并要求复核。

## 分组回归

在集成仓库根目录运行。前两条命令仅列清单，后两条显式选择纯宿主测试。

```sh
python3 -B -m build_host.regress
python3 -B -m build_host.regress --group compiler --json
python3 -B -m build_host.regress --run-host --only handoff.test_modules
python3 -B -m build_host.regress --run-host --json
```

| 组 | 依赖和运行边界 |
|---|---|
| `host` | Linux、Python 3.11+、仓库源码和临时文件。只有 `--run-host` 可执行 |
| `local` | 另需 Git、PyAV、公开快照、稀疏文件或在包内创建临时文件。仅列命令 |
| `private` | 已封存材料、私有工作区或历史产物。仅列命令 |
| `compiler` | 本机编译器、链接器、检测器或源码缓存。仅列命令 |
| `qemu` | 将启动本机 TCG 的单元测试。仅列命令，运行前另外核算资源 |

目录按整个测试模块可能触发的依赖归组。清单的 `requires` 列标出交叉依赖。涉及恢复卷和桌面材料时参见 [恢复卷核对](../root_path/README.md)、[桌面依赖](../root_path/DESKTOP.md) 和 [签名与启动材料](../trust_inputs/POLICY.md)。光学实验的样本生成会调用编译器，列在 `compiler`。临时文件中的 ArmVirt 读取测试与实际运行来宾的测试分开。仅显示命令不代表输入可用或测试通过。

目录与 [quick.sh](../build_replay/quick.sh) 中显式命名的模块做只读比对，`quick.unmapped` 显示尚未归组的名称。四项 M1 测试逐个点名。程序不会调用脚本、自动发现测试或读取材料目录。当前清单覆盖 `14ac1af..2fcfb48` 的 78 个变更测试模块，新增模块须单独审阅。

每条允许执行的命令都使用新的 Python 进程和固定的最小环境，顺序运行。文件缺失、重定向、测试入口摘要变化、超时、空集合、跳过或失败都不会计为通过。独立任务继续运行，最终有任一模块不完整则返回 1。摘要仅覆盖点名的测试文件，仍需使用可信仓库及其导入依赖。

单独进程能隔开先前导入的模块，也可能掩盖同进程导入冲突。保留 [handoff.test_modules](../handoff/test_modules.py) 的专项检查，它将旧入口与新 TCG 辅助模块置于同一解释器，用两种顺序重放 `5200d7b` 解决的冲突。其他模块组合仍需各自验证。
