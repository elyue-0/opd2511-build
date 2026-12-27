# IOHIDDevice 公开提供者与依赖边界

原始 `26C5035r` 内核集合的 370 个 fileset 成员中，只有 `com.apple.iokit.IOHIDFamily` 提供 [上轮交叉编译](DECLARATIONS.md) 产生的 76 项 IOHIDDevice 强引用。76 项均为具备定义的外部节符号，未设置弱定义标志。M1 与原始集合的基础内核均不提供这些名字。

## 定义和结构

- 使用 `offline.check_security_kc` 检查冻结 SHA-256、fileset、Mach-O、预链接元数据和公开符号。IOHIDFamily 为 arm64e，UUID 为 `80a0d112-be32-37ac-a58e-70e2e290c596`，模块版本 2.0.0，兼容版本下限 1.0.0b1。原始元数据声明 macOS 27.3、SDK 构建号 26C5035p 和 Xcode 27A225b。现有诊断对象以 arm64e iOS 27.0 为部署目标，两端构建环境未对齐。
- 只解析公开源码重新生成的 `NativeHidInput.o` 中 334 个方法槽的符号重定位。与同次编译器布局逐项比较，类名和方法名均对应。10 项为本类覆盖，252 项来自内核，72 项来自 IOHIDDevice。这 72 项再逐一比较参数个数，四对重载可区分。其他 4 项为基类构造、析构、元类变量和虚函数表。测试在内存中对调两项 `getReport` 重载名称，验证检查器拒绝错误顺序。
- 原厂 IOHIDFamily 中，从虚函数表的公开符号至同节下一个公开符号的间隔为 2,696 字节。该上界与源码侧 334 个方法槽及 3 项元数据占用的空间相等。原厂模块外部及本地重定位计数均为零。未读取原厂方法表内容或代码。公开元数据没有逐位置的方法对应关系，也未提供可独立复核的实例大小。源码侧 208 字节基类大小与上轮配方记录相符，二进制 ABI 仍为 `HOLD`。

## 依赖检查

六对象为历史四个触控对象、独立日志实现和未修改的 NativeHidInput。扣除组内提供者后，需要 401 个不同强符号。下面只计算名称集合，无任何链接或绑定。

| 对照范围 | 尚未命中的强符号 | 解释 |
|---|---:|---|
| 冻结 M1 外部定义 | 79 | 76 项 IOHIDDevice、本地初始化入口、两个固件符号 |
| M1 与原厂 IOHIDFamily 名称并集 | 3 | 仅用于定位缺口，原厂模块没有装入 M1 |
| 原厂基础内核与原厂 IOHIDFamily 名称并集 | 7 | 另缺两个内存分配相关名称、一个 KEXT 加载方法和一个模块信息变量 |

M1 命中的 322 项名称中，116 项无法在任何 M1 KPI 集合中找到，其中 112 项为保留方法。其余 4 项与上表最后一行新增的 4 项一致。KPI 总集还包含内部接口，命中仅为可见性上界。

原厂 IOHIDFamily 依赖 CoreAnalyticsFamily 和 IOReportFamily，三者还声明七组内核接口。19 条版本约束均符合声明范围。原厂 KPI 为 27.3.0，M1 为 25.5.0。三者合计 745 个不同强引用在 M1 外部符号表都能找到，其中 196 个保留方法在所有 M1 KPI 集合中均未列出。下表按模块独立计数，重叠项不能相加。

| 模块 | 强引用 | 原厂声明接口命中 | M1 声明接口命中 | M1 未列出的保留方法 |
|---|---:|---:|---:|---:|
| IOHIDFamily | 734 | 734 | 538 | 196 |
| CoreAnalyticsFamily | 417 | 417 | 281 | 136 |
| IOReportFamily | 360 | 360 | 232 | 128 |

## 从锁定的 XNU 追溯清单差异

使用 GNU make 只展开 [XNU config/Makefile 中的原始变量定义](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/config/Makefile#L26-L51)，对比 arm64 架构在 iPhoneOS 和 MacOSX 两个参数下的文件选择。MacOSX 多选中五份清单。缺口与原厂 KPI 的名称、归属及目标逐项对照，以下三份清单命中全部 196 项模块依赖缺口。

| 平台清单 | 原厂三模块去重后 | 六对象直接缺口 |
|---|---:|---:|
| [IOKit](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/config/IOKit.arm64.MacOSX.exports) | 152 | 80 |
| [Libkern](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/config/Libkern.arm64.MacOSX.exports) | 40 | 32 |
| [Private](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/config/Private.arm64.MacOSX.exports) | 4 | 0 |

另外两份 BSDKernel 和 Unsupported 均无命中。六对象的四个非保留名称仍未覆盖。历史 B42 触控编译宏同时含 `XNU_TARGET_OS_OSX` 和 `XNU_PLATFORM_iPhoneOS`。本检查只对照可核验的文件选择与冻结 M1 结果，未推断完整构建时的 make 变量值。后续应在正式 macOS 目标构建中验证平台选择、合法依赖及模块检查。未修改任何导出清单或内核。

这组结果只支持继续核对合法的模块依赖、目标 ABI 和导出策略。未检验模块签名、可加载性或实际输入行为，未变更任何检查。

## Apple 公开实现复查

仅补取 [原始 IOHIDDevice.cpp](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/IOHIDFamily/IOHIDDevice.cpp#L24-L68)。校验 Git blob `4f51b33fb7717ffbb2b6e7226e5b724318c0ecfd`、SHA-256 和原文件 APSL 2.0 许可声明。原件保存在外部只读输入缓存。

完整文件预处理先缺 [IOHIDSystem.h](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/IOHIDSystem/IOKit/hidsystem/IOHIDSystem.h)，该文件在锁定树中可得。另将原文件的头部条件行原样交给同一编译器，确认 `TARGET_OS_IOS=1` 和 `TARGET_OS_VISION=0` 会引入 `IOKit/coreanalytics/CoreAnalyticsHub.h`。锁定的 XNU 与 IOHIDFamily 源码树都未包含此头。该条件会独立阻止编译，未继续批量取其他头。未提供替代头、改写目标宏或生成可链接的完整提供者。

## 复查命令

从工程根目录使用同级 `round4/a10/touch_input/sdk/audit3`、`sdk/apple-iohid-tree.json`、`family/src/IOHIDFamily/IOHIDDevice.cpp` 与已有 `m1-work/stock/ipsw/26C5035r/kernelcache.decompressed`。输出目录须尚不存在。检查离线执行，不读取固件或设备。

```sh
python3 -B -m touch_input.hid_family ../round4/a10/touch_input/family/recheck
python3 -B -m unittest -v touch_input.test_hid_family touch_input.test_declarations
```

`result.json` 中的 `provider.unique_strong_matches` 保存完整命中名称，`six_objects`、`family_dependencies` 和 `table` 分别给出组外引用、声明依赖和公开符号间隔。返回码 0 只表示完成审计。
