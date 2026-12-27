# 26C5035r 选中服务与早期注册的只读复核

严格文件集 413d4610 在已留存的无盘 UEFI 轨迹 8ptae97v 中进入了 BSD。两个被省略的匹配声明在这次运行中没有阻止这一进度。进入 BSD 未证明服务已经发布，也未证明恢复卷、信任输入或 PID 1 已获准使用。文件集审查和真机准入均保持 HOLD。

## 复核范围

在 WSL 开发工作树根目录运行下列命令。需要同级 m1-work、round4 以及 build-ci/chain 中的原始只读输入。脚本不启动虚拟机。检查完整且证据仍受限时主命令返回 2，有输入漂移或校验失败时返回 1。单元测试成功返回 0。

~~~sh
python3 -B -m policy_restore.coverage
python3 -B -O -m unittest -v policy_restore.coverage_test
~~~

固定 Apple 作业 52137415235、源代码树和构建回执、原厂完整 KC、两个文件集及严格独立内核。文件集映射目录为 m1-work/enforced/52137415235/mapping-00xaopgp/apfs，复核回执位于 round4/main/enforced/52137415235/fileset-review.json。coverage.py 固定每份输入摘要，经各场 result.json 的清单核对下属记录。输出只列结构、身份与观测，未导出内存、密钥或镜像。

## 原厂声明

完整 KC 的 391 个条目提供 1,518 个匹配声明。五个根的闭包含 18 个条目，含 11 个可执行 KEXT。原 19 条匹配在新旧文件集中均保留 17 条。XnuPrelink dde468a0 的 fileset_emit.py 第 140–143 行按根列表省略依赖的匹配字典。IOCryptoAcceleratorFamily 的原字典为空，不另算一项。

| IOClass | 提供者与条件 | 用户客户端 | 匹配保留 | 原厂直接依赖者数 | 本闭包的直接依赖者 |
| --- | --- | --- | --- | --- | --- |
| Image4 | IOPlatformDevice 名称 defaults | Image4UserClient | 否 | 4 | AMFI、APFS |
| AppleImage4 | IOPlatformDevice 名称 defaults | AppleImage4UserClient | 是 | 4 | AMFI、Image4 |
| CoreAnalyticsHub | IOResources 资源 IOKit | CoreAnalyticsUserClient | 否 | 19 | AMFI、APFS |
| AppleMobileFileIntegrity | IOResources 资源 IOBSD | AppleMobileFileIntegrityUserClient | 是 | 14 | 无 |

四项在原卷各有一个匹配发布者。原卷没有一项直接将这四个类名之一写作 IOProviderClass。此计数不涵盖继承或动态查找。表中的依赖者取自 OSBundleLibraries。两个 defaults 匹配分属不同 IOMatchCategory。六条轨迹的 ADT 均含 /defaults，单凭节点无法证明 IOPlatformDevice 或指定客户服务已经发布。

选中 KEXT 指向上述四个模块的跨模块导入共 33 个槽。APFS 和 AMFI 分别有 11、9 个槽指向 Image4，各有 2 个指向 CoreAnalyticsFamily。Image4 另有 9 个指向 AppleImage4。AMFI 虽声明直接依赖 AppleImage4，本范围内直连槽数为零，不能排除其他动态调用。另有 5 个注册函数导入槽。三份 KC 逐项比对调用模块、段内偏移、目标提供者、目标外部符号和链字段，38 项一致。静态导入未证明执行。

## 注册与匹配的时间关系

严格派生树与 Apple ac9718fb 的 libsa/bootstrap.cpp 第 162、505–558 行和 security/mac_base.c 第 365–376 行一致。早期加载按 AppleSecurityExtension 分类和标识符进行。Image4、AppleImage4、AMFI 均保留此分类，仅 AMFI 有映射器显式的早期初始化字段。libkern/img4/interface.c 第 12–17 行设置 img4if。项目派生的 libkern/image4/image4_v2.c 第 17–22 行设置另一张接口表。二者不能互代。

| 轨迹 | 受审对象 | 条件 | 证据终点 |
| --- | --- | --- | --- |
| 5rt9skmo | 严格独立内核 cfdf60db | 1 GiB、10 个 ADT 节点、无文件集 | 信任缓存初始化及 panic 时 img4if 和 amfi 均空，kern_trustcache.c 第 592 行 |
| 8ptae97v | 严格文件集 413d4610 | 4 GiB、11 个 ADT 节点 | 到达 _bsd_init |
| 6_b7wuta、ljj0hj6t、mcuwef85、ukjspwvx | 历史文件集 8b7da3bc | 4 GiB、11 个 ADT 节点、旧策略基线 | 到达 _bsd_init，仅供历史对照 |

每条文件集轨迹按次序记录了 _ConfigureIOKit、_img4_interface_register、_amfi_interface_register、_trust_cache_runtime_init、_StartIOKitMatching、_bsd_init。各 PC 均与对应内核符号吻合。两个注册点的返回地址减四和首参数分别归属 AppleImage4、AMFI 自身的代码段与常量段，信任缓存初始化日志包含两条相应的策略加载记录。

六条轨迹各有两个检查点，分别从保存的 TTBR1 页表路径复算两个指针，共核对 24 次读取。五条文件集轨迹的 img4if 与先前 AppleImage4 传入值一致，amfi 落在 XNU 常量段，两者在这两个采样点一致。严格独立内核缺少文件集且内存与 ADT 条件不同，无法用它隔离某一条匹配声明的因果作用。

## 保留问题

缺少 Image4 与 CoreAnalyticsHub 的目录声明，相关服务与客户端发布仍缺直接证据。Apple 的 libkern/coreanalytics/coreanalytics_shim.cpp 第 43–62、197 行分别负责查找服务与注册函数，osfmk/kern/core_analytics.c 第 106–123 行在事件处理路径请求该服务。缺少目录声明可能影响后续查找，目前没有证据表明它阻塞了此次 BSD 入口。没有取得版本二接口注册或用户客户端实际打开的运行证据。

原审查中的 KPI 声明、缺失匹配、栈导入差异和未归属的原卷可执行字节仍需分别评估。本文不做签名、授权、完整 ABI、后续启动或板端成功声明。
