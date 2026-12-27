# OPD2511 第四次实验的传输与 Android 回验

**档案记录了一次传输和一条启动请求，重试 0 次，剩余授权 0 次。** 首次由 Android 请求切换模式时未发送镜像。后续由操作者手动进入 Fastboot，使用 D6681808 / B6681808 诊断版本。这里只检查离线主机记录和 Android 快照。

## 2026 年 12 月 27 日的时间线

以下均为 UTC+08:00 的主机记录时间，表中时间截至毫秒。跨记录间隔用原有精度计算。

| 时间 | 归档文件 | 可支持的观察 |
| --- | --- | --- |
| 19:21:59.197 | `port.json` | 上次的历史 PnP 记录号 160，事件 ID 1010 |
| 23:07:40.155 | `scope.json` | 本轮开始时尚未尝试传输 |
| 23:08:31.299–32.532 | `baseline.json` | 首次模式切换的 Android 前置快照 |
| 23:12:34.022 | `transition.json` | 只请求一次模式切换，绑定 baseline |
| 23:13:54.063 | `android-return.json` | 回到 Android，未观察到 Fastboot，发送 0 字节，启动请求 0 条 |
| 23:13:54.236–55.453 | `after.json` | 切换后重新采集。该快照同时是后续传输的前置依据 |
| 23:15:23.951 / 33.852 | `owner-port.json` | 记录了手动进入后设备到达及主机观察到它的时间 |
| 23:15:38.974 | `manual.json` | 操作者就绪，引用 after 的原始文件摘要和上述到达时间 |
| 23:15:39.010–39.210 | `getvar.json`、`getvar-checked.json` | 8 次独立查询，耗时 200 ms。重放结果与保存的检查结果一致 |
| 23:15:56.933 | `attempt.json` | 传输前先消耗单次授权，绑定 after、getvar、封装和诊断标识 |
| 23:15:57.667 | `boot-result.json` | 绑定 attempt。发送 25,652 KiB 和启动各一次 OKAY，客户端退出 0，报告总时长 0.696 秒 |
| 23:16:08.017 | `host-removal.json` | Windows Kernel-PnP/Device Management 事件 ID 1010，记录号 192。记录中的匹配结果引用了之前的 160 |
| 23:19:16.727 | `return-context.json` | 引用 attempt、boot-result 和 after。Android 报告的启动原因是 `reboot,userrequested` |
| 23:19:16.902–18.097 | `returned.json` | 传输后的 Android 回验快照 |

从消耗授权到记录 192 是 11.0839152 秒，从客户端完成到记录 192 是 10.3499672 秒。起点分别是主机写下尝试记录和客户端完成的时间。移除事件不提供 EFI 或内核阶段标记，也无法单独解释设备移除的原因。

## 核对范围

- Windows Fastboot 36.0.0-13206524 的主机回执与已核验客户端文件集合相符。在手动到达至消耗授权之间重放 getvar。匹配值为 `product=canoe`、`is-userspace=no`、`current-slot=a`、`unlocked=yes`、`secure=yes`、`slot-successful:a=yes`、`slot-unbootable:a=no` 和 `max-download-size=805306368`。这是本次实际报告的 768 MiB 下载容量。无法据此确定 EFI 映射空间或可用内核窗口。
- 封装摘要匹配[修订版](README.md)的 26,267,648 字节。控制台显示的 `25652 KB` 与这个长度一致。[AOSP Fastboot 的计数](https://android.googlesource.com/platform/system/core/+/a3b721a32242006b59cb12bd62c9133632af3a2d/fastboot/fastboot_driver.cpp#222)使用整数除以 1024，主机文本没有提供 USB 线上每个字节的独立摘要。两条 OKAY 只描述协议结果。
- Android 比较两对原始观察，分别是 `baseline → after` 与 **`after → returned`**。每对 8 项属性、29 项所选分区内容摘要及 Android 内部序列摘要均一致，槽为 `_a`。复用 [Android 清单规则](../android_return/review.py)，不调用备份或设备读取路径。两份 android-pair 汇总本身内容相同且缺少端点摘要，无法单靠汇总区分两对观察。GPT 由[槽元数据审计](../board_storage/SLOT_AUDIT.md)单独处理。这些观察不覆盖整盘、所有 Android 功能或其他未采样状态。
- 在 Fastboot 记录内部比对目标，在 Android 快照内部比对序列。两套标识的摘要不同。现场记录了两种模式的端口核对结果和 PnP 身份相符的结论，档案没有完整的原始端口与 Windows 实例数据供独立重算。验证器只核对记录之间的一致性，不打印这些标识、其摘要或设备属性原文。

## 只读重放

从项目根目录运行。参数是已经归档的目录。成功时只输出精简的时间线和计数，失败时不回显输入内容。

```sh
python3 -B -m entry_transport.fourth /mnt/e/OPD2511/panel-d6681808-once
python3 -B -m unittest -v entry_transport.test_fourth entry_transport.test_preflight
```

[验证器](fourth.py)只读取 `FILES` 列出的 17 份 JSON，用固定顺序、文件名、字节长度和原始字节计算整体 SHA-256，避免在仓库中逐项发布个人标识的摘要。它还检查是否出现多份同前缀的尝试或结果文件。归档校验只能检测相对于本次取样的变化，不能认证原始采集环境或排除未记录的活动。未读取视频、分区镜像、GPT 原始数据或救砖备份。该命令没有授权、重试和设备访问功能。
