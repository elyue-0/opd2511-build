# ArmVirt 的启动信任观察 · 26C5035r

**当前 M3 在首次启动进程时被策略拒绝。** 轨迹 `test-ljj0hj6t` 同时记录了静态加载入口、两次原生 SecureDT 调用的参数与返回、错误日志、文件系统挂载、两次签名策略检查和六次信任查找。共 715 份带摘要的子记录，顶层 result.json 的 SHA-256 是 `83b722d4aad7205d297c409075c80b93de83fcb047deeb6e6c17f8370c283fd2`。观察器只在 QEMU 内设置可移除的硬件断点，用独立的物理页表回读和虚拟地址内容进行核对。没有写入 guest 指令、寄存器、信任缓存或任何持久化卷。

## 一个启动过程中的实际顺序

| 发生位置 | 原始观测 | 范围 |
| --- | --- | --- |
| `_atm_init`，随后 `_kdebug_init` | Early Kdebug 从 21 条增至 22 条，末条为 `ktrace` | `_kdebug_trace_start` 的 w0 为 0，返回后早期缓冲关闭 |
| 注册 AppleImage4 及 AMFI 后 | `trust_cache_rt` 指向原始 runtime storage，静态初始化位为 0 | 指针存在只表示绑定 |
| `_load_static_trust_cache` | 入口初始化位 0，调用 SecureDT 前置 1 | 说明实际走到初始化逻辑 |
| 首次查询 | `SecureDTLookupEntry` 的参数为 `chosen/memory-map`，w0 为 1 | kSuccess，找到了节点 |
| 第二次查询 | `SecureDTGetProperty` 的参数为 `TrustCache`，w0 为 `0xffffffff` | kError，未取得属性。相同启动的 ADT 在这个节点只含 RAMDisk |
| 读取属性返回至静态加载器返回 | 从消息缓冲区偏移 9,911 到 9,983 之间恰好新增一条记录 | XNU 报告外部信任缓存段长度为零 |
| BSD、exec、致命信号 | 已加载位、静态、工程及可加载数量均保持 0 | 连续拼接到 panic 共 22,593 字节，SHA-256 `0007037c890fd99c3e9fd30392b4349ebac1764403c76ee986f4f986a52d4c28` |

原生调用契约见 Apple 开源 [kern_trustcache.c](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_trustcache.c) 和 [device_tree.h](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/pexpert/pexpert/device_tree.h)。回放还核对已封存源文件、已链接机器码的四段指纹、调用目标、EL1 寄存器、返回栈位置和页表翻译。

恢复 APFS 与 devfs 挂载完成。首个 arm64e 切片在原始恢复缓存中对应的行号及 guest 返回如下，行号从 0 开始。

| 程序 | 归档缓存行号 | 类型 1 / 2 / 3 的查询返回 | MAC 返回 |
| --- | ---: | --- | --- |
| /sbin/launchd | 755 | 56 / 56 / 56 | 1 |
| /usr/lib/dyld | 41 | 56 / 56 / 56 | 1 |

56 为 KERN_NOT_FOUND，类型 3 的具体含义未知。两次检查对应同一个 image_params、不同 vnode。最终 `ip_mac_return=1`，另有待处理的 `ip_cs_error`。PID 1 在 EL1 以 SIGKILL panic 停止，namespace 9 和 code 8 对应 OS_REASON_EXEC 与 EXEC_EXIT_REASON_SECURITY_POLICY。没有观察到恢复 launchd 的用户态指令。

[宿主材料审查](../trust_inputs/README.md)中已核验的客户系统签名对象不覆盖该恢复卷及其信任缓存。来宾使用单独链接的 M1 集合。缺少合法适用的受信启动过程和恢复授权。不得仅凭表中命中、文件存在、平台名称或证书格式构造加载授权。当前测量无法证明补齐某一项就一定能启动。另见[历史策略审计](../trust_inputs/POLICY.md)及[隔离构建](../policy_restore/README.md)。

## 复核

在原本地私有工作区执行。先完整验证捕获，再关联早期记录和 PID 1。两种运行不共享物理指针值的假设。

```sh
K=../m1-work/root-prelink/apfs-w08yv6tg/kernel.macho
H=8b7da3bcbc524d070564c74a03084d75c1ad35ff51c1ea22d12a01f783a60ab8
python3 -B offline/vm_aperture.py chain/test-ljj0hj6t --kernel "$K" --sha256 "$H"
python3 -B -m trust_inputs.startup
python3 -B -m unittest -v trust_inputs.test_startup
```

新轨迹回放共 128 个翻译观测点、3,470 段读取、20 个不同的观测页表页。先前 `test-6_b7wuta` 的 119 个观测点、3,291 段读取、21 个不同页表页的回放输出保持逐字节相同。两次仅核对抽样映射，不读取用户页。单元负例包含错误的调用目标、顺序、静态初始化、装载状态、节点和属性返回、混用另一次 ADT、破损的消息记录。

如有新的测量需求，在原有无盘 ArmVirt 环境执行下面的观察命令。完整捕获的退出码为 2，顶层结果必须逐项复核。先前的 `test-d0nniya8` 由于最初的观察器未将 `_atm_init` 加入符号表而提前停止，不能作为来宾失败依据。当前宿主缺少 `vgabios-ramfb.bin`，保留原始警告。ArmVirt GOP 像素、控制台与帧缓存读回均独立验证通过。

```sh
python3 -B chain/run.py --fileset --scanout --high --timebase native19 \
  --kernel "$K" --sha256 "$H" --poc-entry --volatile-platform \
  --method-source ../m1-work/next-platform/tree.adt --page-trace \
  --no-contiguous-hint --cpu-trace --root-trace --irq-trace --apfs-probe \
  --ram-fixture --ram-origin restore --md-trace --init-trace --trust-trace --startup-trace
```

该命令使用历史诊断配置。它没有接入未来的强制策略构建，也不提供真实设备启动、信任初始化或桌面运行凭据。
