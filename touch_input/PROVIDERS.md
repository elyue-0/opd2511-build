# 触控四对象的六个强引用

只检查公开源码、归档记录与 Mach-O 对象。原有内核、模块、Apple CI、固件和设备均未修改。以下数字是与同一组 M1 外部符号名称对照的结果，无法证明 KEXT 导出、链接或运行时 ABI。准入仍为 `HOLD`。

| 强引用 | 正式来源 | 本次证据和缺口 |
|---|---|---|
| `_iceland_power_log` | [IcelandPlatformPower.cpp 原始日志实现](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/power/IcelandPlatformPower.cpp#L210-L221) | 完整源文件和独立保留的原始函数均交叉编译为 arm64e 对象。独立归档只有一个强定义。 |
| `_native_hid_input_allocate` | [NativeHidInput.cpp 的组合设备分配器](https://github.com/UniXNU/ShengHidInput/blob/57ad33add7ec79c129c0c657307e009c2f09ff3a/NativeHidInput.cpp#L581-L584) | 依赖 Apple 生成的 HIDDriverKit 声明。 |
| `_native_hid_touch_allocate` | [同一源文件的单独触控分配器](https://github.com/UniXNU/ShengHidInput/blob/57ad33add7ec79c129c0c657307e009c2f09ff3a/NativeHidInput.cpp#L581-L584) | 即使运行时未选单独设备，此对象仍有强引用。 |
| `__GLOBAL__sub_I_NativeHidInput.cpp` | [IcelandHidProbe.cpp 引用](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/touch/IcelandHidProbe.cpp#L22-L26) 及 [构建配方的初始化处理](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/touch/build_touch.py#L163-L169) | 来自 C++ 翻译单元静态初始化。尚未取得目标对象，无法确认外部可见性、初始化顺序或元类注册。 |
| `_iceland_touch_fw` | [上游固件封装对象](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/touch/build_touch.py#L39-L61) | 需要经过授权并核验的对应设备固件。未读取镜像、未生成固件对象。 |
| `_iceland_touch_fw_size` | 同一封装对象中的 32 位长度 | 配方计算长度为 258,176 字节。历史解析仅验证 258,048 字节主体。尾部 128 字节的含义和资格未确认。 |

## 日志提供者的范围

使用 B31 Clang、B33 XNU 导出头和固定 B42 触控编译宏，保持原有栈保护。原版完整电源模块还引用背光、电池、电源键和多个启动探针，触控组未满足的强引用由 6 增至 14。保留原头文件、原声明和原日志函数体，单独封装为 `libOPDTouchLog.a` 后剩 5 个。两种对象中日志函数的 47 条指令相同，12 项重定位对应的相对偏移、类型和目标一致。编译器生成的局部字符串名由实际字符串内容比对。两个提供者互斥，测试拒绝重复强定义。

独立日志对象的四个强导入为 `_IOLog`、`_vsnprintf`、`___stack_chk_guard`、`___stack_chk_fail`，均能在固定 M1 符号表找到。`_opd2513_log_putc` 仍是上游声明的可选弱导入。未添加占位实现。

## 剩余条件

[锁定的 IOHIDFamily](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/IOHIDFamily/IOHIDDevice.h#L28-L39) 原版头第 38 行直接引用 `HIDDriverKit/IOHIDDevice.h`。本地 B33 头树缺该生成头。使用指定提交的 14 个公开 IOHIDFamily 头及 [Apple 公开 IOGraphicsTypes.h](https://github.com/apple-oss-distributions/IOGraphics/blob/76285384ff0ce63965a21b8023bf6d7e447fcc19/IOGraphicsFamily/IOKit/graphics/IOGraphicsTypes.h) 做无 SDK 诊断，预处理在此停止。初次头文件尚不全时直接编译还触发过开发版 Clang 的断言，因此正式检查先执行预处理，失败后不再发起该 C++ 编译。

后续需有权使用、与目标匹配的 macOS SDK，其中 `System/Library/Frameworks/Kernel.framework/Versions/A/Headers` 下要包含生成的 HIDDriverKit 声明和图形头。SDK 只解决头文件来源。仍需检查原版静态初始化、目标 IOHIDFamily 接口、实际内核集合及模块准入。上游的 [26C5035r 构建约束](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/touch/build_touch.py#L73-L84) 针对特定内核集合，不能移作当前 M1 的 ABI 证明。本工具不执行任何目标绑定或修改。

固件差异由已归档的 `touch-parser.json` 及固定配方推算。历史报告列出 80 字节前缀、258,048 字节主体和 128 字节尾部，部件 CRC 匹配且主体与 FDT 一致，`signed_image_qualified=false`。配方只去除前缀。应先由合法的目标固件来源和格式证据确认所需字节范围与身份校验，不能自行删尾、拼接或把主体 CRC 当作签名资格。

## 离线复查

在工程根目录执行，`--out` 指向新目录。可选 `--sdk` 接收本地 SDK 根目录。省略时仅用固定公开头复查停点。

```sh
python3 -B -m touch_input.providers --out ../round4/a10/touch_input/providers/recheck
python3 -B -m unittest -v touch_input.test_providers
```

程序复用 `touch_input.facts`、`peripheral_contracts` 及其同级缓存。归档默认位于 `/mnt/e/OPD2511/evidence`，可用 `OPD_BUILD_EVIDENCE` 指定。新增公开源码缓存默认为同级 `round4/a10/touch_input/providers/refs`，可用 `OPD_TOUCH_PROVIDER_REFS` 指定。各文件按 `provider_sources.json` 的 Git blob 核验。[NativeHidInput.cpp](https://github.com/UniXNU/ShengHidInput/blob/57ad33add7ec79c129c0c657307e009c2f09ff3a/NativeHidInput.cpp) 在缓存根目录，IOHIDFamily 的 `IOHIDFamily/*.h` 和 `IOHIDSystem/IOKit/hidsystem/*.h` 分别映射到 `IOKit/hid` 与 `IOKit/hidsystem`，图形头保持 `IOKit/graphics`。公开头文件须保留 Git 原始字节。数据不足时不生成替代头文件。

`providers.json` 记录各阶段证据。检查流程执行完成只表示取得诊断结果，需另看 `hid.status`、`linked` 和 `admission`。回归使用两个独立目录比较完整对象、日志对象、归档及报告字节，同时验证重复强定义拒绝、固件长度和 SDK 缺失状态。
