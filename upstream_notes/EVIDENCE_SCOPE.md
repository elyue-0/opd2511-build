# OPD2511 三次观测的证据范围 / Evidence scope

**真机 M2 有冷入口的强光学证据。严格构建在 ArmVirt 测到早期变量初值。历史 ArmVirt 恢复环境在 PID 1 进入用户态前停止。** 三次使用不同内核，不能拼接为一次连续启动。

| 环境 / Environment | 内核 / Kernel | 测得的停点 / Observed stop | 不能据此认定 / Not established |
| --- | --- | --- | --- |
| [OPD2511 第四次真机实验](../trial4/README.md) | CI `52109868284` 诊断核 `08f716fa…` | EFI `D6681808` 后出现 XNU `B6681808` 黄框。结合机器码，支持 `__start → _start_first_cpu` 通过 Bootstrap 页表检查，止于开启 MMU 和进入 `arm_init` 之前。 | 无板端 PC 采样。黄框不能区分正常等待与末次像素回读失败后的等待。 |
| [严格配置 ArmVirt](../chain/ENFORCEMENT.md) · `test-6bpxziwq` | CI `52137415235` 的 `standalone`，`cfdf60db…` | UEFI、EBS 成功，已执行 C 代码。七个 C 阶段观测点最后到达 `_arm_vm_init` 首条指令，EL1t，MMU 已启用。两个入口均读到 `1, 1, 1`。 | 未测到该函数完成、后续 `cs_init` 结果、实际策略生效、运行时信任或 PID 1。未在真机验证此核。 |
| [历史诊断配置 ArmVirt](../platform_lab/STARTUP.md) · `test-ljj0hj6t` | 恢复环境 `fileset`，`8b7da3bc…` | 挂载恢复 APFS 和 devfs。找到 `chosen/memory-map` 节点，未取得 `TrustCache` 属性。`launchd` 与 `dyld` 各三次查询返回 56，各自 MAC 返回 1。PID 1 在 EL1 因安全策略被终止并触发 panic。 | 未观察到恢复 `launchd` 在 EL0 执行。无法判定补齐单一属性即可启动，也无法推断严格配置在此处的结果。 |

**内核文件 SHA-256 / Kernel digests**（按表中顺序）

- `08f716faee828e879e0ea7f797e2475310988c4dc8da132ffd8cd3a8a5e75f51`
- `cfdf60db7c5ddf056f651dfd85c1b7fff9ff85806ac883d7767d6b71b1ee7121`
- `8b7da3bcbc524d070564c74a03084d75c1ad35ff51c1ea22d12a01f783a60ab8`

**严格构建的关联依据 / Provenance.** 本地 `round4/main/enforced/52137415235/` 中，`intake.json` 记录加密包匹配，`report_sha256` 与 `final_image.json` 的 `receipt_sha256` 相同。后者对 `standalone`、`collection`、`noctf` 三件产物的静态检查均通过，未定义符号均为零，`runtime_checked=false`。两份报告的 `products.standalone.sha256` 与本地 `chain/test-6bpxziwq/result.json` 的 `kernel_sha256` 一致。只有该产物对应本次动态观测。

**取样范围 / Sampling.** 在 `arm_init` 和 `arm_vm_init` 入口，同一虚拟机的 RSP 虚拟地址与 QMP 物理地址读数一致。每次读取 `_cs_system_enforcement_enable`、`_cs_process_enforcement_enable` 和 `_cs_library_val_enable` 三个 32 位初值，两处合计 12 份、48 字节。`effective_policy_observed=false`，`runtime_trust=UNVERIFIED`，`boot_demonstrated=false`。真机原 RGB 校准失败，两种事后读法共用同一原片，重合的 93 帧逐包一致。

**授权 / Authorization.** 第四次真机传输一次，重试零次，授权已用尽。Android 已返回，`after → returned` 的 29 项分区摘要及 6 个 LUN 的 GPT 仅证明所选端点一致。严格构建仍为 `physical_handoff=HOLD`、`user_space_authorized=false`。后续任何真机动作须另获机主明确授权。
