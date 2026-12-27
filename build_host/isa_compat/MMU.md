# ArmVirt 中 arm_vm_init 返回时的地址空间

**严格 standalone 的新记录证明 EL1 正在用换过的内核映射执行。** 返回时 PC 等于调用时的 X30，SP 恢复到原值并保持 16 字节对齐，VBAR 未变。两张根表都换了物理地址。把返回 PC 分别送入原始 Bootstrap 表和返回后的描述符记录，得到同一物理指令地址，叶项从 2 MiB 可写块变为 4 KiB 只读页。后续 13 个停点均保持新根。最终停于 `image4 interface not available @kern_trustcache.c:592`，PID 1 与真机准入保持 HOLD。

## 离线回放

~~~sh
python3 -B -Werror -m unittest -v build_host.isa_compat.test_mmu
python3 -B -Werror -m build_host.isa_compat.mmu
~~~

测试只生成内存中的结构。第二条命令固定读取工作区 `build-ci/chain` 下的三次归档、`b8-admission-v1/evidence/bootenv.json` 及 `m1-work/check-devices/xnu/osfmk/arm64` 两份源码，使用各次独立的 result.json 摘要和分件摘要。无需内核文件或虚拟机。JSON 输出 SHA-256 为 `3196e55ff3a945693dfd000960366335c65cee5852e24e4081a3a4d171381534`。

[已有回放](../../chain/verify_saved.py)及[后续停点验收](../../adt/verify_advance.py)检查内核字节、调用、读数与现场页表路径。此处独立检查粒度、根表尺寸、地址界限、跨表物理连续性和权限，并枚举初始映射的全部有效槽位。负测包括在 PA 保持一致时改动上层 PXNTable 或叶项 PXN、清除 AF、丢失只读属性、改变地址宽度、使用过界根页、改变返回 SP，以及在原块尾追加映射。任何一项都应被拒绝。

## 严格 standalone 的时间线

| 时刻 | SCTLR_EL1 | TCR_EL1 | 硬件解释 |
| --- | --- | --- | --- |
| 固件阶段 | `0x30d0198d` | `0x580803510` | M、C、I 开启，IPS 为 48 位，EPD1 禁用上半区表遍历 |
| XNU 物理入口 | `0x30d00988` | `0x580803510` | M、C、I 全关 |
| 写入 Bootstrap TCR 后 | `0x30d00988` | `0x80022a5192519` | 目标格式已变，MMU 仍关 |
| arm_init 及 arm_vm_init 入口 | `0xfc54793d` | `0x80022a5192519` | M、C、I 开启，TTBR0 和 TTBR1 均为 39 位 VA，L1 起步 |
| vm_return 至最后停点 | `0xfc54793d` | `0x80022a5192511` | 仅 T0SZ 从 25 改为 17，下半区为 47 位 VA，L0 起步，首级 256 项 |

两种 XNU 格式均为 TG0=0、TG1=2，对应 4 KiB，T1SZ=25，内核 VA 为 39 位，L1 首级 512 项。IPS=2 允许 40 位 PA，DS=0。这里的 40 位是配置可表达的宽度。本次 `max,lpa2=off` 来宾 RAM 只有 `[0x40000000,0x80000000)`。两根引导表各有一个有效 L1 槽和 128 个 L2 块，覆盖 PA `[0x48000000,0x58000000)`，上半区别名为 `[0xfffffff007000000,0xfffffff017000000)`。镜像起点比块起点高 16 KiB。EFI 保留区结束于 `0x58004000`，末尾 16 KiB 不在初始映射内。

| 记录 | TTBR0 / TTBR1 入口 | TTBR0 / TTBR1 返回 | 返回 VA → PA | 返回起各停点 PC |
| --- | --- | --- | --- | --- |
| 严格 `test-5rt9skmo`，`cfdf60db…` | `481b7000 / 481b8000` | `49a24000 / 49a25000` | `fffffff007c2ab00 → 48c2ab00` | L3 页 6 个，L2 块 8 个 |
| [历史普通 standalone](../../offline/root_contract/linked_devices.py) `test-7c068xha`，`2b42848e…` | `481b7000 / 481b8000` | `49a28000 / 49a29000` | `fffffff007c2c678 → 48c2c678` | L3 页 6 个，L2 块 13 个 |
| [较早严格记录](../../chain/ENFORCEMENT.md) `test-6bpxziwq`，`cfdf60db…` | `481b7000 / 481b8000` | 未采集 | 未采集 | 仅到函数入口 |

表中地址为十六进制。普通记录另带 `vc-text=1 -v` 等显示选项及额外停点，不能把根页偏移和停点数量差异归因于策略配置。每条 PC 路径均检查旧 TTBR0 的恒等映射、旧 TTBR1、按镜像布局计算的 PA 以及新 TTBR1 的一致性。新表的 PC 样本均 AF=1、PXN=0、UXN=1，EL1 只读，EL0 不可读。记录的 `_cpu_ttep` 等于新 TTBR1，自身所在页禁止取指。4 KiB 页上的连续提示位不构成整组邻页的证据。采样无法证明每一次 TLB 命中、完整新表内容或两个停点之间的每一次切换。

本机已打补丁的参考源码 `arm_vm_init.c` 第 2332–2350、2558–2568 行依次分配并清零 invalid_tte 和 cpu_tte，将 cpu_ttep 用作内核根，invalid_ttep 用作下半区根，再设置 TCR_EL1_USER。`proc_reg.h` 第 1187 行有仅替换 T0SZ 的宏。两份本地源码按摘要固定，仅供解释顺序。本次看到的新 TTBR0 恰为 layout.top_pa，TTBR1 高一页。未采集返回后的 TTBR0 表内容，不能证明出现了用户进程映射。

**历史设备 B8 单列。** 当时固件 SCTLR 为 `0x30d0198d`、TCR 为 `0x480803514`，T0SZ=20、TG0=0，IPS 和 MMFR0.PARange 均对应 44 位，TGran4=0，EPD1=1。该记录没有两个 TTBR 值，也没有 XNU 地址空间切换证据。ArmVirt 的物理窗口、根地址和计数均不得据此用于真机。
