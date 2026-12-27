# 在 Apple 构建机上只编译并检查 VZ 元数据探针

输入为 [Probe.swift](../../pid1_trace/vz_host/Probe.swift) 在提交 `6862147` 的 5,389 字节版本，SHA-256 为 `fc757a21a9c6471cb950e57db4176b4ee63bea163e2bf172cb5fa997baa5d153`。更改源码后先审查接口与用途，再更新摘要。工具不接受镜像路径。两种架构均在独立的临时目录中编译，不启动产物，不加载恢复镜像，不创建或启动虚拟机。

在集成仓库根目录用 Python 3.11 或更新版本列出命令，运行十项纯宿主测试。

~~~sh
python3 -B -m build_host.vz_compile
python3 -B -Werror -m unittest -v build_host.vz_compile.test_compile
~~~

首条命令只输出 `PLAN_ONLY`。测试只验证参数、二进制解析和失败处理。它们使用内存样本和临时文件，无法证明 SDK 编译成功。

## 真实 SDK 记录

[作业 52151065547](https://github.com/elyue-0/opd2511-build/actions/runs/52151065547) 在 Intel 主机完成了本探针的两个目标，详见 [JSON 回执](52151065547.json)。Xcode 26.6 17F113，macOS SDK 26.5 25F70，Swift 6.3.3。arm64 对象及临时链接结果分别为 102,968 和 126,480 字节，x86_64 分别为 91,432 和 86,184 字节。两目标引用的恢复接口符合下文约束。Intel 编译在 Probe.swift 第 65 行第 25 列保留一项警告，未采集警告正文。两个产物均未执行，未加载 IPSW。

首次[尝试](https://github.com/elyue-0/opd2511-build/actions/runs/52150840194)在测试的临时根目录比较处失败，未进入编译。WSL 已用别名路径复现，修订版统一解析 SDK 根路径并验证位于外部的头文件仍被拒绝。独立 [SDK 作业](../../.github/workflows/opd2511-sdk.yml) 只在指定分支的该工作流变更或手工触发时运行。其余代码改动不会排队重编 XNU。

同次作业通过实际 Kernel.framework 的单目录包含检查确认三份 SDK 头文件。该步骤只核对可见性和摘要，未构建 NativeHidInput。另有一份 [Apple Metal 编译输入的离线验证](../../graphics_stack/IR3.md#apple-compiler-input)。唯一上传的二进制是本工程原创的测试着色器库。

## 复用既有 Apple 构建

沿用已选择的 Xcode 26.6 和检出的仓库。以下片段可放在既有 Apple 作业的必要产物归档之后，单独保留检查结果。无需新增作业、下载工具或恢复 XNU 对象缓存。现有 XNU 作业不执行此片段。

~~~sh
set -euo pipefail
export DEVELOPER_DIR=/Applications/Xcode_26.6.app/Contents/Developer
python3 -B -m build_host.vz_compile --apple-build | tee "$RUNNER_TEMP/vz-compile.json"
~~~

本地也可在已配置完整 Xcode 的 Mac 上直接运行最后一行管道左侧命令。默认使用 `/Applications/Xcode.app/Contents/Developer`。非 macOS 主机或任一环节失败时退出非零，JSON 保持 `HOLD`，并记录阶段和可获取的源码位置。只保存 JSON，临时对象、链接结果与模块缓存均由本次调用清理。

[Apple 的多架构构建说明](https://developer.apple.com/documentation/apple-silicon/building-a-universal-macos-binary)允许 Intel Mac 交叉编译 arm64。这里分别构建 `arm64-apple-macosx13.0` 和 `x86_64-apple-macosx13.0`。两次均使用 macOS SDK、Swift 5 语言模式和 `-parse-as-library`，由源码中的 `@main` 提供入口。对象的未解析导入应同时包含宿主 VZ 接口，只有 arm64 应引用恢复镜像类。只构建 Intel 默认目标会漏掉后者。

[静态链接器](https://developer.apple.com/library/archive/documentation/DeveloperTools/Conceptual/DynamicLibraries/100-Articles/OverviewOfDynamicLibraries.html)对每个对象完成链接，Foundation 与 Virtualization 由系统动态提供。临时链接使用 [Apple 链接器选项](https://github.com/apple-oss-distributions/ld64/blob/main/doc/man/man1/ld-classic.1) 禁止自动生成临时签名。检查器拒绝包含 `LC_CODE_SIGNATURE` 的输出。它还核对薄 Mach-O 的 CPU 类型、子类型、文件类型、macOS 13.0 最低版本、入口、两项框架依赖和 `lipo -archs` 结果。双架构全部通过才会输出 `SDK_COMPILE_AND_LINK_ONLY`。此状态没有签名授权、宿主可运行性、恢复卷、PID 1 或真机准入含义。

## SDK 审查依据

| Swift 接口 | 现有代码所需的契约 |
| --- | --- |
| [宿主可用性](https://developer.apple.com/documentation/virtualization/vzvirtualmachine/issupported) | 从 macOS 11 开始提供 Bool 值。编译过程不查询实际可用性。 |
| [读取本地恢复镜像](https://developer.apple.com/documentation/virtualization/vzmacosrestoreimage/image%28from%3A%29) 和 [支持状态](https://developer.apple.com/documentation/virtualization/vzmacosrestoreimage/issupported) | 读取方法从 macOS 12 起支持 async throws，支持状态从 macOS 13 起可用，因此部署目标为 13.0。 |
| [配置](https://developer.apple.com/documentation/virtualization/vzmacosrestoreimage/mostfeaturefulsupportedconfiguration)与[硬件模型](https://developer.apple.com/documentation/virtualization/vzmacosconfigurationrequirements/hardwaremodel) | 配置可为空，成功取出配置后的硬件模型为非可选值。 |
| [最少 CPU](https://developer.apple.com/documentation/virtualization/vzmacosconfigurationrequirements/minimumsupportedcpucount) 与[宿主上限](https://developer.apple.com/documentation/virtualization/vzvirtualmachineconfiguration/maximumallowedcpucount) | 两者均为 Int。 |
| [最少内存](https://developer.apple.com/documentation/virtualization/vzmacosconfigurationrequirements/minimumsupportedmemorysize)与[宿主上限](https://developer.apple.com/documentation/virtualization/vzvirtualmachineconfiguration/maximumallowedmemorysize) | 两者均为 UInt64。 |

[实际读取恢复镜像](https://developer.apple.com/documentation/virtualization/vzmacosrestoreimage)还要求应用具备相应 entitlement。该命令不请求或设置 entitlement，也不检查宿主是否具备运行来宾的条件。
