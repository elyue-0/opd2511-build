# arm64e 编译与解码边界

**B32 的 `otool -tvV` 即使没有解码任何一条指令，也可能返回 0。**
本机六组公开标准样本均在标准输出报告 `can't create arm64 llvm disassembler`。同一批对象上，B32 的 `lipo -archs`、`nm -g`、`otool -hv` 能识别 arm64e、全局符号与用户态 ABI。使用已锁定的 Ubuntu LLVM 22.1.8 `llvm-objdump`，逐条核对偏移、助记符与寄存器均通过。此结论只适用于本次记录的二进制和执行环境。

## 离线复验

在集成仓库根目录使用 Python 3.11 或更新版本。测试不读取归档，也不调用编译器。第二条命令只读本地 B31、B32、B33 缓存与系统 LLVM。第三条命令另需 [ISA 核对结果](README.md)、原有只读卷缓存和 Apple 链接回执。

~~~sh
python3 -B -Werror -m unittest -v build_host.isa_compat.test_toolchain
python3 -B -Werror -m build_host.isa_compat.toolchain
python3 -B -Werror -m build_host.isa_compat.toolchain --inventory ../round4/a02/isa/samples.json
~~~

若聚合文件不存在，可将 `python3 -B -Werror -m build_host.isa_compat.verify_samples` 的标准输出重定向到新的空闲文件，并将其路径交给 `--inventory`。该参数要求聚合文件的摘要完全匹配。仅编译的 JSON 输出 SHA-256 为 `6261a65e4e5a60a24b01f1387378655bdb0dd3a9585f1dc22069809abb64994e`，附归档时为 `51d96ead281824d4a3d8293f958fe2d8cb1dbc4687b94f51b9c2c318685f65b7`。回放无需联网，不运行上游安装器、链接器或生成的对象。

## 目标和依赖

已用本地 Git 树比对 [UniXNU 公开配方](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/scripts/linux/setup-toolchain.py)、[Clang 包装脚本](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/scripts/linux/clang) 和同目录的 XNU builtin 补丁。回放检查文件及编译器、工具和构建回执的 SHA-256。B31 构建的 Clang 24.0.0git 来自 LLVM `58c46ba` 和该补丁。B32 回执复用同一编译器，为 cctools-port 1030.6.3 / ld64 956.6 提供宿主工具。各项依赖的完整提交、标签与工具摘要见 JSON。B31 的安装未含独立 llvm-objdump。B32 回执原本未覆盖 otool，本次另锁定它的摘要。

| 单独给 Clang 的目标 | 默认 CPU | 报告的 FEAT 名称数 | 20 项默认汇编并可由 LLVM 22 解码 |
| --- | --- | ---: | ---: |
| arm64e-apple-macosx27.3 | apple-m1、+v8.4a | 47 | 16 |
| arm64e-apple-macos26.0 | apple-m1、+v8.4a | 47 | 16 |
| arm64e-apple-ios27.0 | apple-a12、+v8.3a | 23 | 13 |

B31 与 Ubuntu Clang 22.1.8 的裸目标结果相同。上游包装脚本默认 macOS 26.0，历史 B33 环境却设有 `DARWIN_TRIPLE=arm64-apple-ios17.0` 和 `UNIXNU_XNU_ARCH=arm64e`。这里只比较无 SDK、无 `-mkernel`、无额外 CPU 参数的汇编目标，未复刻 B33 或 Apple XNU 编译命令。合成对象均须为 `MH_OBJECT`、子类型 `0x80000002`，且平台与最低系统版本匹配。内核 ABI 的 `0xc0000002` 另见 [B34 核验](../../build_replay/pac.md)。

- 三个目标均接受基础 MOV、PACIBSP、BRAA、AUTDA、RETAB、LDADD、CASAL、LDAPR、BTI C、浮点和向量加法等样本。接受 HINT 空间中的 BTI 助记符不能证明硬件已提供对应能力。
- 三者均拒绝 CNTVCTSS_EL0 读取、IRG、STG、PTRUE 四个样本。iOS 目标另拒绝 SB、DIT 读取和 SHA512H。每项单独编译，拒绝时须匹配诊断且未生成对象。
- 另以固定的 `-march=armv8.6-a+memtag+sha3+sve` 汇编全部 20 条公开控制指令，六组均可解码。此选项仅用于辨认工具支持范围，不适用于据此修改内核或系统构建设置。

## 与恢复卷的关系

[恢复卷 dyld-27200.1](../../pid1_trace/DYLD_BINDING.md) 与 launchd 的首个 arm64e 切片都只有一条 `LC_BUILD_VERSION`，平台为 macOS，最低版本与 SDK 均为 27.3。工具表只含 [TOOL_LD](https://github.com/llvm/llvm-project/blob/58c46bae21181fb4240cf964461bea738d96d50e/llvm/include/llvm/BinaryFormat/MachO.h#L565) 27200.0.0，无法反推 Apple Clang 版本。两次历史链接回执 `52076903323`、`52109868284` 记录 Xcode 26.6、17F113、Apple Clang 21.0.0 (clang-2100.1.1.101)、SDK build 23F81a 及独立的 Homebrew LLVM 20.1.8。回执中的 x86_64 是宿主默认目标。没有证据表明这组 Apple 工具编译了本次恢复卷。

入口前缀分别为 20 条基础指令加一个 PAuth HINT，以及 12 条基础指令加一个 HINT 和一个认证转移。LLVM 22 在从入口沿直接分支扩展的两个集合中均没有报告未知字。以全部函数起点与桩扩展时，dyld 和 launchd 各有 9 和 1 个未知字。扩大到所有受检节后分别有 65 和 16 个。更宽集合可能含非代码。dyld 的函数起点集合另有 664 个语义未确认的系统寄存器操作、284 个 TINDEX 类、206 个 S1POE2 类及 17 个 MTE 类。助记符已识别、语义未确认和解码失败分列，未尝试解释未知编码，也没有证明这些路径会执行。

后续可随已有 Apple Runner 作业单独比对。用 `python3 -B -m build_host.isa_compat.toolchain --source branch` 输出一条自写样本，其他名称见 `--help`。分别对相同目标记录 Apple Clang 版本、`-###` 输出、`-x assembler -c` 诊断、对象头及实际解码行。若目标版本或汇编器不支持，保留原始诊断。无需链接、签名、启动或向 Runner 提供恢复卷。即使全部样本通过，Apple 的用户态 ABI、运行时特性选择、PID 1 和真机准入仍需独立证据。
