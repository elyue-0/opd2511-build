# 从四代检查点独立复验两次严格内核观测

使用可信仓库中的本工具、Python 3.12、Git、llvm-nm-22 和现有的只读
standalone 内核。运行时在原工作区之外创建新的私有临时目录，退出时清理。
无需安装软件、启动虚拟机、解密内核、访问私钥或连接设备。

## 用法

将 CURRENT 设为新检查点的绝对路径，CURRENT_SHA256 设为此前独立记录的
新检查点 SHA256SUMS 文件摘要。KERNEL 提供外置的 52137415235 standalone
绝对路径，SHA-256 必须为
cfdf60db7c5ddf056f651dfd85c1b7fff9ff85806ac883d7767d6b71b1ee7121。
内核不会被复制到临时目录或打入归档。

~~~sh
base=/mnt/e/OPD2511/evidence
python3 -B -m archive_budget.strict_restore \
  --old "$base/checkpoint-20261227-2130" \
  --prior "$base/checkpoint-20261227-2350" \
  --startup "$base/checkpoint-20261228-0022" \
  --current "$CURRENT" --current-sha256 "$CURRENT_SHA256" \
  --kernel "$KERNEL"
~~~

可加 --bundle 后接新检查点清单中完整 Git bundle 的相对路径。
工具会在临时裸仓库中读取它。默认从工具所在的可信 Git 仓库导出代码。
两种方式均固定验证器提交 98414657f28b2c417c78432301b478ffb39c2d10 和
树 ceaefe3062fc266064462decfe52dd3c55a122ff。导出前不运行包内脚本。

--current-sha256 允许封存前暂缺。此时返回值只报告读到的新清单摘要，
无法独立确认新清单本身。181 项的独立内容摘要、外部内核和旧检查点固定
摘要仍会逐项核验。只核实本工作依赖的文件，其他包需按各自检查点说明复验。

## 文件边界

| 检查点 | 默认使用方式 |
| --- | --- |
| 21:30 | 从 board-cpu、integrated、prior-traces 中只提取三个 UniXNU 文件、ArmVirt 固件及主机 SecureDT 核验器 |
| 23:50 | 复核 vm-root 压缩包、清单及全部 673 个成员 |
| 00:22 | 复核 startup 压缩包、清单及 720 个增量成员与 4 个补充源码 |
| 本轮 | 严格提取 59 项初值观测及 122 项无显示继续执行观测 |

新包名为 archives/enforced-armvirt.tar.gz 或顶层同名文件，外层清单中
只能有一项。内部应直接保留两份 [增量清单](ENFORCED_REPLAY.md) 的路径及
普通文件，含两对独立的 EFI 与公开运行标记。拒绝额外项、重复名、链接、
稀疏成员和非零尾部。以完整相对路径排序的 181 项合并清单 SHA-256 为
61a42771243085a75ff5811f0bf257049f8916300ce907a73a4ac69f3452ebbd。
该值独立于压缩时间及归档顺序。

默认临时提取 186 个证据文件，共 6,809,533 字节。另可加 --with-history
在同一临时目录按 [旧记录还原方法](STARTUP_RESTORE.md) 一并还原并核对
1,412 个旧文件，共 626,349,971 字节。其中五项已经计入 186 个文件，
两组合计 1,593 个唯一文件，共 629,509,502 字节。此模式也只运行两次
新的离线回放，不执行旧的用户空间分析。

## 回放结果

| 原始观测 | 严格核验器标准输出 SHA-256 |
| --- | --- |
| test-6bpxziwq | 39ef76a4873f4ac29b5846d7b0c78b6da911f222d384e6bd7333c5ff20b02424 |
| test-5rt9skmo | 65cf2b3a67689597008b5787dc905e7b910535adfa051140cd1bc8fe3b4bfdcd |

两个进程分别确认本地 EFI、固件、公开标记与外置内核的读取。第一条只证明
两个早期停点的初值。第二条重现 arm_vm_init 返回后到 Image4 接口缺失的
14 个停点，结论仍是 HOLD。上述证据不能证明有效运行时信任、PID 1 启动或
真机可用性。

## 测试

~~~sh
OPD_STRICT_CURRENT="$CURRENT" OPD_STRICT_SUMS="$CURRENT_SHA256" \
OPD_STRICT_HISTORY="$base" OPD_ENFORCED_KERNEL="$KERNEL" \
  python3 -B -Werror -m unittest -v archive_budget.test_strict_restore
~~~

可选 OPD_STRICT_BUNDLE 指定新检查点中的 Git bundle，OPD_STRICT_OLD
指定 21:30 的等摘要 WSL 镜像。省略 OPD_STRICT_CURRENT 只做合成负控。

## 五根集合的独立复验

[measured_restore.py](measured_restore.py) 只依赖 21:30 和 01:33 两代检查点、已授权的本地映射目录、原始 ADT 和 368 MiB 恢复卷。仍须保留中间两代检查点用于其他记录。运行前在 WSL 的 build-ci 中设置以下路径。

~~~sh
base=/mnt/e/OPD2511/evidence
work=$(realpath ../m1-work)
python3 -B -m archive_budget.measured_restore \
  --old "$base/checkpoint-20261227-2130" \
  --current "$base/checkpoint-20261228-0133" \
  --mapping "$work/enforced/52137415235/mapping-00xaopgp" \
  --tree "$work/next-platform/tree.adt" \
  --volume "$work/volume-bf50583775b5617c/volume.apfs"
~~~

01:33 的 SHA256SUMS 摘要锁定为 38ff44b16dcc5abdabffd54b9d6f2a5f6739c4d018694db7d239d22bd14e521b。
验证包中 1,057 件证据及 21:30 中的 5 项共享输入。每组记录分别在新的目录内从 Git bundle 导出 8659820 的源码，核对树对象。取证脚本仅在临时副本中可逆地重定位六个路径字符串和两个相关摘要。映射目录的 13 个文件和 tree.adt 在原处读取。仅恢复组需要额外提供权限为 0400 的原始卷。不要把这些输入、临时目录或设备信息提交到 Git。

冻结版 offline/vm_aperture.py 不认识严格观测的 9 个装载和退出停点，在 tc_load 拒绝了后段记录。恢复组额外使用本版本的单个离线检查文件，替换前后均固定 SHA-256。它复用 policy_restore.recovery.scope 和 platform_lab.loader_trace 的完整调用、返回、策略与退出原因检查。先核对从 init_task 到 panic 的 23 个停点顺序，再检查每个停点的 EL1t、相同 TTBR0、ASID、对齐、范围、TTBR1 页表和所采内核页的别名关系。历史记录仍使用原先规则。所有取证都在主机上进行，无需运行 guest 或读取用户页。

| 记录 | 新增文件 | 快照 | 读取分段 | 规范化地址证明 SHA-256 |
| --- | ---: | ---: | ---: | --- |
| 无盘 test-8ptae97v | 322 | 49 | 1,025 | 21fb6bfe4fc0c250b69a6082a24d584d2637f01403fcc80e115a5792c9a21ee1 |
| 恢复 test-nmw420yp | 735 | 131 | 3,591 | 94aa51ba41d2555c9358ede7c8c83160302ee267e613726b683b24ba6d046e78 |

程序核对上表的快照数、读取分段数和摘要。内存峰值及临时空间计数可能随主机变化。恢复卷挂载及 PID 1 终止的结论见 [严格恢复观测](../policy_restore/MEASURED.md)。这项验证只说明上述保存记录可在隔离目录复验，运行时信任、EL0 和物理交接依然未获证明。
