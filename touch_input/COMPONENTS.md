# IOHIDFamily 原版组件的独立编译

基于 [原厂公开符号核验](FAMILY.md)，本次在 WSL 使用相同的 B31 Clang、B33 XNU 导出头及 Apple IOHIDFamily 提交 `e31e90a2`。没有 SDK 文件、固件、模块加载、设备 I/O 或链接操作。

## 可复编范围

| 原始单元 | 范围 | 强定义 | 导入名称在 M1 命中 | 在 M1 任一 KPI 命中 |
|---|---|---:|---:|---:|
| [IOHIDEventSource.cpp](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/IOHIDFamily/IOHIDEventSource.cpp) | 完整类，含工作循环的保留与释放 | 23 | 83 | 43 |
| [IOHIDDebug.c](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/IOHIDFamily/IOHIDDebug.c) | 完整日志分类实现 | 1 | 1 | 1 |
| [IOHIDDevice.cpp](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/IOHIDFamily/IOHIDDevice.cpp#L86-L270) | 完整异步报告队列、基类元数据和选定的原版方法 | 68 | 341 | 219 |
| [IOHIDInterface.cpp](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/IOHIDFamily/IOHIDInterface.cpp#L667-L750) | 接口元数据、报告转发和选定的原版方法 | 51 | 301 | 189 |

四个单元均沿用既有警告策略，包括对 `kt_zearly` 初始化警告的原有分类，分别保留 1、0、11、3 条。两个方法单元只拼接原文件的指定行段，完整保留选中函数体及相关宏，并通过源文件和拼接结果摘要约束。没有创建替代定义。可用范围仅限编译和依赖分析，不能把这些片段和原版完整类同时放进构建。

143 个强定义全部在原厂 IOHIDFamily 公开外部名称中命中。此前的 76 项 IOHIDDevice 需求中，28 项可以由本次编译的原版方法和元数据提供同名强定义，48 项仍缺。考虑新引入的依赖后，仅这四个对象与 M1 对照仍缺 98 个强导入，其中 97 个名字也在原厂 IOHIDFamily 中出现，余下一个是 `___dso_handle`。上述两个计数针对不同集合。

原版 IOHIDDevice 方法单元和原版 NativeHidInput 各自生成了 334 个方法槽。按源对象的符号重定位比较，324 个继承槽位的完整修饰名和次序相同，10 个差异对应派生类覆盖。检查不读取原厂方法表内容，无法证明目标二进制的逐槽 ABI。

## 生成声明与未完成项

- 使用锁定的 [IOHIDInterface.iig](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/HIDDriverKit/IOHIDInterface.iig) 和 B32 iig-port 生成头及实现。真实接口的 `setReport` 和 `getReport` 两组重载通过类型断言。将同步接口的报告 ID 从 32 位换成 64 位会被编译器拒绝。
- 生成的实现因第 1116 行 `ret` 赋值后未使用而未通过严格构建。另一次诊断只让这一类告警保留为警告，并验证只有该条警告。诊断对象的 24 项强定义未计入 143 项。其 9 个实现方法已有 7 个能从原始方法段编译，还缺 `GetElementValues_Impl` 和 `GetSupportedCookies_Impl`。
- 完整接口文件在当前配方下引用五项未声明属性，名称保存在 `missing_properties`。B31 还无法识别原文的 `-Wxnu-typed-allocators` 诊断组。完整 IOHIDDevice 另需 `IOKit/IOReporter.h` 和 `IOKit/coreanalytics/CoreAnalyticsHub.h`。锁定源码与 Apple 公开仓库的检索均未找到同版声明。XNU 的 [coreanalytics_shim.cpp](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/libkern/coreanalytics/coreanalytics_shim.cpp#L42-L51) 仅引用服务匹配名称，不能用它替代类定义。
- 公开来源均与锁定树的 Git blob 对照。原版 IOHIDDebug.c 声明 APSL 2.0。其同版依赖 [IOHIDDebug.h](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/IOHIDFamily/IOHIDDebug.h) 未单独标注许可。所有外部原件、派生文件和对象只留在本地缓存，未加入仓库。未作分发许可判断。

## 离线执行

使用既有同级 `round4/a10/touch_input` 下的 `family/src`、`family/audit5`、`sdk/audit3` 和 `sdk/apple-iohid-tree.json`。原始文件按 Apple 仓库相对路径存放，所需文件见 `hid_components.verify_inputs`。输出目录须尚不存在。

```sh
python3 -B -m touch_input.hid_components ../round4/a10/touch_input/components/recheck
python3 -B -m unittest -v touch_input.test_hid_components touch_input.test_hid_family
```

两个独立目录生成的对象、头、实现文件、412 项编译输入清单和报告均逐字节相同。报告的 `strict` 和 `with_diagnostic` 分别保存原配方与另加诊断单元的统计。返回成功仅说明核验过程完成，`admission` 保持 `HOLD`。
