# ArmVirt 的 vgabios-ramfb.bin 警告

工程固定的 AArch64 UEFI 固件包含自己的 RAMFB 显示驱动。当前日志说明宿主没有找到另一个 VGA 扩展 ROM。这个警告本身不足以解释 PID 1 阻塞，也不能用来判断真机显示状态。

## 只读核对

```sh
python3 -B -m build_host.ramfb
python3 -B -m unittest -v build_host.test_ramfb
```

检查器只查询 dpkg、两个常见数据目录、指定版本的 APT 缓存文件及工程固定固件。已有离线副本可以用 `--deb PATH` 核对官方包，或用 `--rom PATH` 核对原始 ROM。用 `--fd PATH` 可指定已搬迁的同一固件。程序不联网、不启动 QEMU、不安装软件，也不把包成员解出到磁盘。当前目录及所有可能的 QEMU 搜索路径不在检查范围。

## 代码路径

[QEMU 8.2.2 的 RAMFB 初始化](https://github.com/qemu/qemu/blob/v8.2.2/hw/display/ramfb.c#L129-L145) 要求 fw_cfg 支持 DMA。通过这一步后，代码调用 `rom_add_vga`，并继续为 `etc/ramfb` 注册写回调。ROM 打开失败时，[加载器](https://github.com/qemu/qemu/blob/v8.2.2/hw/core/loader.c#L1021-L1033) 向标准错误报告问题并走失败返回。RAMFB 初始化没有检查该返回值。缺少 fw_cfg DMA 则会直接导致初始化失败，应另行处理。

[SeaBIOS 的 VGA 驱动](https://github.com/coreboot/seabios/blob/rel-1.16.3/vgasrc/ramfb.c#L113-L157) 和 [工程所用 EDK2 的 QemuRamfbDxe](https://github.com/tianocore/edk2/blob/2970e5699ba6267f3384ffab20f96647578aebc8/OvmfPkg/QemuRamfbDxe/QemuRamfb.c#L255-L279) 分别能配置该接口。ArmVirt 的 [固件卷清单](https://github.com/tianocore/edk2/blob/2970e5699ba6267f3384ffab20f96647578aebc8/ArmVirtPkg/ArmVirtQemuFvMain.fdf.inc#L166) 列出了后者。检查器对 [工程所选固件](../handoff/observe.py) 先核对固定摘要，再在内存解开 LZMA 引导段，依 FFS GUID 核对驱动名称、AArch64 PE32+ 类型、EFI 启动服务驱动子系统和 `etc/ramfb` 字符串。

| 项目 | 核对结果 |
|---|---|
| `QEMU_EFI.fd` | 3,145,728 字节，SHA-256 `8e7f8a8c2e9408395f5b25a6879cc793b326ee2ba42df235ef054634a8cdc575` |
| `QemuRamfbDxe` | FFS `dce1b094-7dc6-45d0-9fdd-d7fc3cc3e4ef`，PE 21,504 字节，SHA-256 `b9970562e612ad7d45d670826074d34ca6495783415f5041d53d1316e9180ad5` |

这项静态检查确认驱动被打包。它不表明每次启动都能正确配置 GOP。另一个 [既有 ArmVirt 实验](../source_checks/RAMFB.md) 在保留相同警告时仍完成了来宾内存和显示像素的比对。该实验通过专用汇编直接配置 fw_cfg，未执行 UEFI。

## 宿主依赖与可复用文件

本机 Ubuntu Noble 的 `qemu-system-arm`、`qemu-system-data` 和 `qemu-system-common` 均为 `1:8.2.2+ds-0ubuntu1.20`。本地 `apt-cache depends` 显示 `qemu-system-x86` 依赖 `seabios`，`qemu-system-arm` 没有该依赖。检查时未安装 `seabios`，两个系统数据目录及已查 APT 和用户缓存均未找到对应资源。

根据本机 APT 元数据核对了 [Ubuntu Noble 软件包](https://archive.ubuntu.com/ubuntu/pool/main/s/seabios/seabios_1.16.3-2_all.deb)。只在内存检查这份小包，未保留副本。

| 内容 | 字节数 | SHA-256 |
|---|---:|---|
| `seabios_1.16.3-2_all.deb` | 174648 | `cac4e59a66c834d19cae751c22ab3a0391c22f78010fd11aa2e3fe630e6bc0e0` |
| `usr/share/seabios/vgabios-ramfb.bin` | 28672 | `547afbe25102dd113e6c6c20a84d135e252ad2ba0d35521c097abbe16b85c29a` |

## 独立对照设计，尚未执行

保留原配方和所有日志。将来若需对照，可在单独实验中使用只含上述已核对只读 ROM 的私有目录，并仅在对照组设置 [QEMU 数据目录参数 `-L`](https://github.com/qemu/qemu/blob/v8.2.2/qemu-options.hx#L4120-L4126)。[文件查找](https://github.com/qemu/qemu/blob/v8.2.2/system/datadir.c#L31-L61) 会先检查直接文件名，两组工作目录应都没有同名文件。成功加入 ROM 可能改变 [fw_cfg 文件目录](https://github.com/qemu/qemu/blob/v8.2.2/hw/core/loader.c#L1056-L1076)，不能直接将对照组并入历史记录。

两组需串行、固定相同的 QEMU 版本、固件、来宾载荷、计时和显示参数。分别保留标准错误，比较 fw_cfg 目录、GOP 参数、各阶段像素、EBS 结果、内核停点和 PID 1 拒绝证据。若只有警告消失而其余观测一致，只能确认这些观测点等价。
