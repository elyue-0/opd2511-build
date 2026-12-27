# OPD2511 恢复卷用户态指令集核对

**两段入口前缀未发现已确认缺失的扩展。完整兼容性未知。** 仅核对 26C5035r 恢复卷中的两个文件和各自首个 arm64e 切片 `0x80000002`。不采用第二个切片、共享缓存、桌面系统或其他库代替样本。保留 PID 1 与真机准入为 `HOLD`。

## 离线复验

在集成仓库根目录运行。第一条命令只做解析器测试，第二条明确使用本机已封存的输入。普通测试发现不会触发私有样本回放。

~~~sh
python3 -B -Werror -m unittest -v build_host.isa_compat.test_inventory
python3 -B -Werror -m build_host.isa_compat.verify_samples
~~~

已测 WSL 环境中回放约 2.7 秒，峰值 RSS 约 403 MiB。标准输出为可复核的 JSON，归档读包验证消息走标准错误。2026 年 12 月 27 日首次验证的 JSON 摘要为 `d1001350e1f9306748e9784fe294ff30b355515cb97c01c7fff7119499bcd031`。此命令不下载、挂载或执行任何镜像，不输出二进制、反汇编清单或个人标识。

* [原厂内核与 Android 归档读取器](../../board_timing/android_power.py)核对 phase 0 的 `cpuinfo.txt`、系统版本和 stock boot 的 IKCONFIG。[已有 CPU 解析器](../../entry_cpu/profile.py)复核两组 MIDR 字段。B8 使用原始 `bootenv.json` 及原裁定摘要。
* 另需本机缓存 `../round4/a09/oppo/2/arch/arm64/kernel/cpuinfo.c`、`../m1-work/check-devices/xnu/osfmk/arm/commpage/commpage.c` 和 `osfmk/arm64/proc_reg.h`。三者均有单独文件摘要。[OPPO 的 arm64 实现](https://github.com/oppo-source/android_kernel_common_oppo_sm8850/blob/f2684f691d2d585064cdb3aa5c1087b53943b946/arch/arm64/kernel/cpuinfo.c#L219-L248)来自公开参考提交，文件的 Git 对象为 `9a9a25cbca74e8153e3a27f5feb43d0fbe8c9016`。未证明该提交与出厂内核字节一致。
* [只读 APFS 读取器](../../root_path/volume.py)复核 368 MiB 卷和离线工具包。[入口核对](../../pid1_trace/entry_profile.py)锁定完整文件、首个切片、入口指令摘要和 CodeDirectory 身份。本工具不评估证书信任或系统授权。使用本机已锁定的 Ubuntu LLVM 22.1.8 的 `/usr/bin/llvm-objdump-22`，通过标准输入解码内存中的切片。
* 若版本、摘要或覆盖统计变化，先审查差异。错误会终止回放。输出 `STATIC_ISA_INVENTORY_ONLY` 只表示静态核对完成。

## 必经前缀与潜在路径

| 口径 | dyld | launchd |
| --- | ---: | ---: |
| 入口至首个条件或间接转移，含终点 | 21 | 14 |
| 从入口出发，取直接分支与可能的正常调用返回 | 97,661 | 36,806 |
| 从所有函数起点、桩和入口出发，同样取直接分支 | 167,967 | 93,175 |
| 指令节全部 4 字节词 | 170,383 | 96,709 |
| 上一行中所有起点遍历未覆盖的词 | 2,416 | 3,534 |
| LLVM 未解码的词，全部 / 所有起点遍历 | 65 / 9 | 16 / 1 |

假设映像按所识别的入口开始并且之前的指令没有异常。内核首先交给 dyld 的 `LC_UNIXTHREAD`。顺着一个直接 B 到首条 CBNZ 共 20 条基础指令和一次 PACIBSP。到达 launchd 的 `LC_MAIN` 是单独的条件，顺着一次直接 BL 进入桩，首条 BRAA 前有 12 条基础指令和一次 PACIBSP。PACIBSP 使用 HINT 编码。BRAA 是带指针认证的控制转移。两个前缀所涉及的指针认证对应 Android 公布的 `paca`，这不足以证明 XNU 的 arm64e ABI 环境已准备好。

其余三种计数均为静态覆盖，不断言执行顺序或必选路径。程序核对 RX 指令节边界和空的 LC_DATA_IN_CODE，复核 3,383 与 1,475 个 LC_FUNCTION_STARTS、572 个 launchd 认证桩。条件分支保留两个可能方向，调用保留可能的正常返回，间接目标不展开，未知编码停止。这样既可能包含永不执行的分支，也可能遗漏通过函数指针或跳转表到达的代码。未覆盖区可能含数据、填充或代码。分类只关注本样本的已审查类别，`other` 为剩余集合。

## CPU 能力的证据边界

* OPPO 参考表中有 96 个 arm64 名称，运行记录中有 55 个。八行均是系统共同披露，未取得逐核寄存器或进程的原始辅助向量。处理器 0 至 5 与 6 至 7 的 MIDR 字段可区分，无法据此分配不同的用户态指令集。
* 从所有起点遍历，launchd 的已映射类别对应 `asimd atomics fp lrcpc paca`。dyld 还覆盖 `bti dit ecv sb sha1 sha2 sha512`，这些名称均出现在运行记录中。计数只描述指令类别。计时器、线程寄存器和缓存操作仍依赖 OS 环境。
* 运行记录没有 `mte mte3 poe`。原厂内核编译时开启 MTE 与 POE。dyld 所有起点遍历有 17 个 MTE 相关匹配，不能从内核构建选项推导出 EL0 可用性或芯片物理缺失。
* 同一遍历有 206 个 TCHANGE 匹配、284 个 TINDEX 访问和 664 个未命名系统寄存器操作。按[本地 LLVM 参考定义](https://github.com/llvm/llvm-project/blob/58c46bae21181fb4240cf964461bea738d96d50e/llvm/lib/Target/AArch64/AArch64InstrInfo.td#L12605-L12614)，TCHANGE 归入 FEAT_S1POE2。普通 `poe` 不能证明第二版特性。现有资料无法确认这些分支是否选择、实际硬件含义或兼容性。
* dyld 的 5 个 SVE、1 个 LSUI 和 1 个 CMPBR 匹配全在未覆盖区。仅凭全节扫描不能把它们列为启动必需项。两份样本仍有未解码和显式 UDF 编码，无法由指令计数推出完整可运行性。

### 按处理器选择实现

冻结 XNU 中的 commpage.c 按寄存器字段决定若干特性。B8 样本直接提供 AdvSIMD、DIT、ECV 和 AT 的原始字段值，分别为 1、1、2、1，其中 AT 对应 LSE2。B8 未记录 ISAR0、ISAR1、ISAR2 与 PFR1。该源码的 PAuth 条件读取 ISAR1.API。Android 的 `paca` 无法补齐此字段，也不能代表 XNU 已发布某个用户态能力位。JSON 分别给出字段、源码条件和未知项。

较早的 [dyld-1378 公开实现](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/DyldProcessConfig.cpp#L224-L277)区分进程、系统和处理器特性，并据此选择函数变体。[恢复卷记录](../../pid1_trace/DYLD_BINDING.md)中的 dyld 为 27200.1。旧实现可以说明为什么应单列可选特性，不能证明本次样本一定有特定的回退路径。后续需要来自正常、已授权执行的能力披露与入口记录，方能裁定真实选择情况。

另见 [arm64e 编译与解码边界](TOOLS.md)，其中区分了 B31、B32、系统 LLVM 及 Apple 回执的证据范围。

[ArmVirt 的 EL1 地址空间切换](MMU.md)单独核对严格 standalone 返回点、历史普通配置与 B8 固件证据。
