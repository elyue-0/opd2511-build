# HID 声明与 arm64e 编译复核

[上一轮提供者检查](PROVIDERS.md) 的预处理停点已在 WSL 解除。公开接口足够编译完整的 [NativeHidInput.cpp](https://github.com/UniXNU/ShengHidInput/blob/57ad33add7ec79c129c0c657307e009c2f09ff3a/NativeHidInput.cpp#L1-L12)。当前结论限离线对象。Apple SDK 实况、目标模块装载与实际输入仍未验证。

## 声明来源和边界

锁定的 [IOHIDFamily 内核头](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/IOHIDFamily/IOHIDDevice.h#L28-L39) 包含 `HIDDriverKit/IOHIDDevice.h`。这一版公开 Git 树中，HIDDriverKit 目录提供 [IOHIDDevice.iig](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/HIDDriverKit/IOHIDDevice.iig#L30-L44)，没有预生成的对应头。试验把同一份 [IOHIDDeviceTypes.h](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/IOHIDFamily/IOHIDDeviceTypes.h) 按原字节放入两个引用路径，配合锁定的 [XNU DriverKit 源文件](https://github.com/apple-oss-distributions/xnu/tree/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/iokit/DriverKit)，由 B32 的 iig-port 生成头。仅编译使用声明的原版 C++，不编译生成的实现，不改变上游源码的 API 选择。

先在不提供生成头的条件下复核预处理失败。然后以 DriverKit 为 IIG 解析目标，以 `arm64e-apple-ios27.0` 为内核对象目标，开启 `-nostdlibinc`。WSL 使用 B33 既有 UniXNU Linux 目标条件宏实现和公开 IOGraphics 头。生成头、编译器、目标条件宏和 366 项编译输入均检查摘要。编译器保留一条警告，位于第 581 行，宏展开后未显式初始化 `kt_zearly`。两个独立目录中的头、对象、输入清单和结果逐字节一致。

- 对象 SHA-256 为 `5fdfe7fe553f9878485056859efa080ce9bb80c587b35e0ad40af3f2c122bc4e`。两个分配器均为强定义。初始化入口 `__GLOBAL__sub_I_NativeHidInput.cpp` 只在本对象可见。
- 连同原始触控四对象及独立日志对象，按冻结 M1 的导出名称检查，尚缺 79 项强引用。其中 76 项属于 IOHIDDevice，其余为该初始化入口与两个固件符号。未读取固件，未链接、导出私有符号或更改模块检查。
- 编译器报告 IOHIDDevice 大小 208 字节，NativeHidInput 大小 376 字节。IOService 有 272 个方法槽，IOHIDDevice 和 NativeHidInput 各有 334 个。计数排除两项前置元数据和一项尾部 vcall offset。IOHIDDevice 大小及基类和派生接口的槽数与 [26C5035r 配方](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/touch/build_touch.py#L73-L84) 使用的记录维度相符。`same_as_b31_dump` 另比对三个类的大小、对齐与有序方法文本摘要。编译器文本差异可能改变摘要。实际目标系列、方法语义、导出集合与模块资格仍需独立验证，始终保持 `abi_qualified=false`。

## 离线复查

沿用 [提供者检查的公开缓存](PROVIDERS.md#离线复查) 及同级 `round4/a10/touch_input/providers/run2/IcelandPowerLog.o`。将固定的 Apple IIG 源文件放在同级 `round4/a10/touch_input/sdk/raw/HIDDriverKit/IOHIDDevice.iig`。新输出目录必须尚不存在。

```sh
python3 -B -m touch_input.hid_declarations ../round4/a10/touch_input/sdk/recheck
python3 -B -m unittest -v touch_input.test_declarations touch_input.test_providers
```

## 实际 SDK 目录核对

[作业 52151065547](https://github.com/elyue-0/opd2511-build/actions/runs/52151065547) 在 macOS SDK 26.5 25F70 的 Kernel.framework 头目录中，用 arm64e 预处理器逐一确认了 IOHIDDevice.h、IOHIDDeviceTypes.h 和 IOGraphicsTypes.h。两份 HID 头分别为 17,704 和 9,142 字节，图形头为 76,905 字节，摘要见 [SDK 回执](../build_host/vz_compile/52151065547.json)。这消除了目录存在性的疑问。头文件正文编译、原生对象和 ABI 闭合仍待以下完整探针复核。

## 待后续 Apple 构建复核

历史 B42 记录确认 Xcode 26.6、17F113 与 iPhoneOS SDK 26.5，未记录实际 macOS SDK 头目录。该次 B42 并未运行下列探针。可在后续同版本原生任务完成 B36 与既有外设检查后，于工程根目录单独运行以下探针。使用已有公开缓存时将 `--fetch-public` 替换成 `--refs` 和目录。显式联网模式只取 15 项固定提交和 Git blob 的公开来源。

```sh
python3 -B -m touch_input.apple_probe "$RUNNER_TEMP/b40-intel-work" \
  "$RUNNER_TEMP/board-checks/hid-compile.log" --fetch-public
```

探针只写入一份摘要 JSON。临时目录里使用实际 SDK 的 TargetConditionals.h 链接和原生编译记录。分别检查不追加与追加 Kernel.framework 头路径时，每个头的 `__has_include`、完整源文件的预处理结果及 `-H` 实际来源。缺少内核头时另记同名接口在其他 SDK 目录的存在性，不使用用户态框架代替。公开 IOKit 头、SDK 生成头、SDK 图形头和目标条件头的实际来源均须核实后才编译。失败记录阶段，返回非零。临时对象、SDK 文件和布局原文不进入摘要。
