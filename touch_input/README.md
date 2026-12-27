# OPD2511 触点与 HID Report 3 离线核验

本目录核对归档硬件资料、公开源码与内存中的合成坐标包。没有 SPI、固件、设备、IOHID 服务或启动接口。输出保持 `HOLD`。在 WSL 工程根目录运行以下命令。

```sh
python3 -B -m touch_input.facts
python3 -B -Werror -m unittest -v touch_input.test_input touch_input.test_report_reader
```

## 可复核输入

- OPPO 公开的 [Canoe SPI 别名](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/qcom/canoe.dtsi#L89)、[25926 覆盖树](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/oplus/iceland-25926-canoe-overlay.dtso#L3-L17) 和 [触控节点](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/oplus/tp/iceland-oplus-tp-25926.dtsi#L24-L138) 给出 SPI19、NT36536 与坐标范围。比较 16 项数值属性和 4 项布尔属性，均与本机冻结 FDT 相同。该触控节点同时支持 25926、25927、25978，此处没有断言当前硬件的项目编号。程序仅取目标节点中的已知字段，未展开文件包含。
- [Android 绑定](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/evidence/panel/2026-12-15-touch-binding.txt#L3-L14) 与 [输入轴记录](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/evidence/panel/2026-12-15-touch-proc.txt#L116-L141) 支持手指范围 0 至 23999 和 0 至 33919。手指压力未标定。触控笔不走本报告生成器。
- [OPD2511 构建配置](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/touch/build_touch.py#L34-L114) 选择源码 API。工程锁定的 [UniXNU-sheng 子模块](https://github.com/UniXNU/UniXNU-sheng/tree/57c106525f340cb869d4f6f98501bc7a1fcbc054/drivers) 指向 [ShengHidInput 57ad33ad](https://github.com/UniXNU/ShengHidInput/blob/57ad33add7ec79c129c0c657307e009c2f09ff3a/NativeHidInput.cpp#L290-L381)。本地 `git ls-tree` 检查固定 gitlink。测试只提取公开的报告描述符、状态字段、坐标变换、报告打包及提交后状态赋值，未实例化 I/O Kit 或替代传输结果。
- 现有四份 arm64e 对象是 `GeniSpi`、`IcelandNvtProtocol`、`IcelandTouchProbe` 与 `IcelandHidProbe`。历史报告依然为 `OBJECT_CONTRACT_ONLY`，合计六个强依赖未满足，包括 NativeHidInput 初始化入口、两个分配函数、电源日志和两项固件符号。新增两个 C 模块分别用 B31 Clang 与 Clang 22 以 `arm64e-apple-ios27.0`、`-mkernel`、`-nostdlibinc` 编译，无未定义符号。只验证了交叉编译和主机算法，未验证原生 macOS 构建、内核链接或 HID 事件送达。

默认输入为同级 `round4/a10/touch_input/refs`、`round4/a09/oppo/0` 对应的 canoe.dtsi、`m1-work/peripheral-compat-nrzpaevt`。可分别用 `OPD_INPUT_REFS`、`OPD_CANOE_DTS`、`OPD_TOUCH_OBJECTS` 指定。也可以将 `OPD_NATIVE_HID_CPP` 指向上述固定提交的原始 NativeHidInput.cpp，程序将核对 Git blob 并提取对应行。原版旋转头文件沿用 `entry_optical/panel` 的 `OPD_TOUCH_ROTATION`。所有测试均不联网。

## 报告和边界

1. `opd2511_inspect_packet` 对照 [原版 65 字节读取器](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/touch/IcelandNvtProtocol.c#L358-L389) 的返回码和活跃触点。另列出抬起、手掌、悬停、未知项、重复 ID 和越界坐标。返回 1 只代表可对照，不能据此决定提交或全抬起。末五字节语义未知，未假设校验算法。解析器把面积同时填到压力字段，测试核对这一行为，不产生压力报告。
2. `opd2511_report3` 接收 `entry_optical/panel/touch.h` 已经标定的完整帧和上一份已确认送达的状态。报告依次装入抬起、保留、新按下的触点，抬起使用原位置。每条 6 字节，最多 10 条，报告 ID 与末尾记录数各占一个字节。两个状态的 ID 并集不会超过 10。失效和空闲均不修改输出。调用方须串行处理，每次只保留一个待确认请求，确认成功后才使用 `after_delivery`。空帧只有在采集层能确认全抬起时才可传入。
3. 相对于 [原版共享坐标发布](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/touch/IcelandTouchProbe.cpp#L96-L166) 再由 HID 层取整两次，新函数从原始十分之一像素直接向 0 至 32767 舍入一次。两轴共 57,920 种计数逐一比较。按最近计数逆变换再除以 10，长轴最大原始计数误差由 2 降到 1，像素格差异由 3,647 降到 114。短轴误差由 2 降到 0，像素格差异由 2,294 降到 0。这是数学模型，尚无 WindowServer 坐标实测，不应将本函数再串入原版的二次缩放路径。
4. 主机 ASan 和 UBSan 覆盖 2,560 种槽位及首字节组合、四种显示旋转、失败不产生抬起、重复计划与抬起后重新锁定旋转。以精确端点隔离量化差异，全部 1,048,576 种前后编号集合的 62 字节报告或空闲状态与原版一致。每组采用确定性倒序，未枚举所有坐标组合或所有排列。
5. [默认噪声过滤](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/touch/IcelandTouchNoise.h#L36-L114) 在至少 7 点时抬起或丢弃，随后冷却 120 毫秒。[移动节流](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/touch/IcelandTouchProbe.cpp#L423-L485) 还会推迟总数未变但编号已变的帧，默认 7,500 微秒。这两段判断已直接编译验证。十点报告容量无法证明实际十指可用。安装方向、噪声表现、通信异常恢复和系统手势均待独立验证。

## 单次提交与送达确认

[delivery.c](delivery.c) 将坐标旋转锁定、报告计划与已确认状态串起来。由同一个串行调用方维护一个清零且已完成标定的流。只有显示观察者可以并发调用已有的旋转通知接口。调用方在已知全部抬起的边界开始，须保证所有异步回调结束前流仍然有效且不会被重新初始化。

| 操作或结果 | 调用方应执行的动作 |
| --- | --- |
| opd2511_stage 返回 READY | 只使用本次 ticket 和计划中的 62 字节。每个编号最多一次。 |
| 返回 BUSY | 保留待处理的输入。等待先前的请求得到确认，再按顺序处理。 |
| 返回 IDLE 或 INVALID | 不提交。读失败不能解释为全抬起。进入 FAULT 后停止接收。 |
| opd2511_resolve 收到 DELIVERED | 仅当前编号可推进已送达的触点集。 |
| 收到 NOT_SENT | 只有确认原请求绝无送达的可能时才使用。opd2511_retry 校验旧编号，沿用原字节并分配新编号。 |
| 超时、结果未知、过期或重复回执 | 不提交也不重发。原请求若仍在等待则继续阻塞。编号耗尽后拒绝回绕。 |

提交抬起时，坐标层先解除旋转锁定。确认抬起之前，入口拒绝将后续帧送入坐标层，所以等待期间的旋转只会影响下一次已允许的按下。已送达状态中的抬起位置仍取自最后一次确认。没有自动重发、超时推断、内置队列或跨流恢复协议。

合成测试在四个方向共检查 32 次提交尝试，另测编号耗尽。两种编码器都通过独立描述符读取器核对五指全换、十槽占满、编号重排、旋转延迟、抬起及重新按下。截断、重复编号、漏报抬起或损坏的后半帧不会部分更新读端状态。无法从该报告识别所有丢帧，完整性仍由采集与传输层负责。

B31 Clang 与 Clang 22 各自产生四个 arm64e 对象。delivery 只导入同组的 map_contacts 和 report3，其他三个对象没有未定义符号。LLD 22 的临时链接文件头为 ARM64_ALL，检查九个导出符号及未定义符号为零。测试只涵盖本地调用约定和合成回执，未运行 IOHID、未加载驱动、未接触硬件。
