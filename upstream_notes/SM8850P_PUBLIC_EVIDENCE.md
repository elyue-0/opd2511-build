# 三个 SM8850P 项目的公开运行证据

核对至 2026-12-27 UTC，按 Git 提交锁定版本。**三者中能从公开日志直接核对 WindowServer 提交图形工作的设备是 OPD2513。** 两个面向 OPPO Pad 5 Pro 的仓库分别提供了 OPD2511 的 Android 采集记录和面向 macOS 的阶段性编译报告。在这三份快照中，未见能把 OPD2511 或 OPD2512 与可交互 macOS 桌面联系起来的同机记录。

下文区分三类证据。**记录**指有原始输出或任务结果可复核。**报告**指维护者描述了实测或构建结果。**声明**指功能表或计划列出的能力。未找到对应记录的功能可能仍可用。本次仅核对所列材料，未独立复现实验。

| 固定提交与日期 | 设备和环境 | 已有证据及其边界 |
| --- | --- | --- |
| [UniXNU/UniXNU-iceland 38dd2116][iceland]，12 月 27 日 | 一加平板 3 Pro，OPD2513 / OP6547L1，macOS 27.3 目标构建 26C5035r | **记录**含显示服务、触控扫描和 WindowServer 的 GPU 提交。**报告**另有开发版键盘与触控板实测。最新合并版的持续交互、刷新率和功耗仍需独立证据。 |
| [zhang1240/UniXNU-opd2511 62191526][zz]，12 月 15 日 | OPPO Pad 5 Pro，OPD2511 / OP6546L1，采集系统为 ColorOS 16 的 OPD2511_16.0.9.401(CN01) | **记录**来自 Android 和[离线测试任务][zCI]。[项目状态][zstatus]与[设备说明][zandroid]均写明 XNU 未编译，macOS 显示、触控等未验证。 |
| [qqraise/OPPO-Pad-5-Pro-macOS 1c42c75a][qq]，12 月 23 日 | OPD2511、OPD2512 为声明的目标，目标系统同为 26C5035r | **报告**明确给出构建进度和停止条件。**声明**中的桌面、输入、电源分别属于[第 4、5、6 阶段目标][qplan]。未见分机型的运行记录。 |

## Iceland 七个领域共用一份设备日志

[结构化进度表][icestatus]列出 13 个领域。7 条设备记录分别归入存储、显示、输入、GPU、网络、音频和诊断，全部引用 [12 月 2 日的 29df95c0][irev] 和同一份 `full-6subsys-v15-boot.log`，不能按引用次数计算独立实验。[当时的记录目录][icelog2]与[12 月 27 日的记录目录][icelog]中，该文件的 Git 对象均为 `1f59a799f0121852aa0edb503f7509e362047305`，大小均为 109,509 字节。后来[新增的显示和功耗改动][inew]没有改变这份记录。12 月 27 日[通过的 CI 任务][iCI]检查了进度表结构与改动范围。

| 问题 | 可从记录复核的内容 | 尚不能由此确认 |
| --- | --- | --- |
| 系统是否运行了图形服务 | [GPU 自检][lgpu]报 34/34，日志列出 [WindowServer 进程 166][lws]、[loginwindow 与安装进度进程][llogin]。[WindowServer 提交图形工作][lsubmit]后返回成功，完成标记为 7。[45 秒][lret]及 [54 秒][lret2]时累计提交和完成均为 7。 | 这些行支持图形服务运行并完成一次可识别的提交。34/34 也仅是 GPU 检查计数。没有显示用户已登录并操作 Finder 的连续记录，也无法由累计计数推算画面帧率。[维护者另报告][icgpu]窗口服务和安装进度界面由 NativeMetal 绘制。 |
| 是否已经验证多档刷新和背光 | [日志][lhid]记录 3392×2400 显示面及 NativeLegacyDisplay 发布。[进度表][icdisplay]区分 12 月 2 日的呈现记录与 12 月 6 日新增的直扫和双路背光实现。 | [功能表][iheadline]列出四档刷新、四层合成和外接显示。进度表仍待归档持续帧间隔、直扫与背光的专项日志，仅凭早期记录无法确认每档实际输出。 |
| 触控是否产生了用户事件 | [触控扫描][lscan]达到就绪状态，[十指数字化仪服务][lhid]已创建。后续 [HID 打开记录][lin]明确点名的是 NativeHidInput。[维护者报告][icinput]还涵盖 NativeHidTouch 的绑定。 | 这份日志中未找到相应的 NativeHidTouch 打开行、连续手指坐标或用户界面的响应记录。数字化仪可声明的触点数与实际多指手势需分别核验。 |

**键盘盖和触屏要分开看。** [PR 2][iPR2]报告开发版能使用键盘与触控板，部分多指手势依赖系统快捷键。[键盘盖文档][icpogo]记载 plus35 可合盖休眠及开盖唤醒，plus36 在菜单休眠后能用空格唤醒并恢复滚动，但首次开盖后第二次合盖未能休眠。[PR 10][iPR10]中的 1,000 次开合是主机模拟。plus37 的重复唤醒、锁屏、背光和休眠功耗仍列为[真机验收项][icrepeat]。

**电源状态有两种口径。** [README][iheadline]把电源、休眠和 67 W 快充归入已上机验证。[同一提交的电源记录][icpower]仅标为 `implemented`，所列六项证据均指向源码，限制栏仍称快充切换未启用，电池与充电运行日志待补。两份说明的覆盖版本可能不同，公开材料不足以确认 67 W 实际充电功率、稳定深睡或待机时长。

## 两个 OPPO 仓库各自能补齐什么

**zhang1240 的 Android 记录可用于确认一台 OPD2511 的硬件表现。** [设备说明][zmodel]强调同平台仍有不同板型。本工程已有的面板参数和触控算法见 `entry_optical/panel/README.md` 与 `touch_input/README.md`，这里仅核对记录能支持的结论。

- [显示模式列表][zlisted]枚举七档。另一个[时序文件][ztim]说明其中六条来自同一次采集的日志摘录，实际出现的只有 60 和 120 Hz。七档可枚举、两档有切换记录和 macOS 可稳定显示是三个不同结论。
- [触控绑定][zbind]明确关联 Novatek NT36536。[笔的输入描述][zpen]包含 0 至 16,383 的原始压力范围，也列出 `SupportPressure: 0`。这两字段来自不同层次，无法据此认定应用已收到连续压感。[待测项][zreport]仍包括触控报告率、笔协议和亮度曲线。显示刷新率不能当成触控采样率。
- 以上观测属于 Android，无法直接回答 macOS 的睡眠电流、充电功率或唤醒后触控恢复。OPD2512 也没有出现在这批原始采集中。

**qqraise 记录了针对 macOS 的编译进展。** [配置记录][qconf]列有设备树编译，[诊断与打包记录][qtest]报告 5 项主机测试通过，打包段仍把首次本地构建列作后续工作。[末次提交说明][qqcommit]给出了更具体的进度。作者报告 185 个 XNU 补丁顺利应用，XNU 初步构建阶段和前 10 个归档完成，随后因缺少该设备的触控固件停止。所查[固定文件树][qtree]未附这次完整编译日志，不能据此认定最终链接或运行已完成。

其[结构化记录][qqstatus]含 13 个领域。配置、诊断、打包标为已实现，另外 10 项标为计划中。[显示和 GPU][qdisp]、[触控][qinput]、[电源][qpwr]的 `completion` 字段列的是验收条件。[硬件差异表][qmatrix]仍待核对背光、触控和充电部件。OPD2511 的 Android 记录能为触控型号提供同型号旁证，无法替代 qqraise 两款目标机各自的验证。

本次仅核对固定提交下的公开文档、日志、GitHub 任务结果和相关 PR 的文字报告。未运行上游程序，未接触设备。上述证据不改变本工程的真机和桌面里程碑。

[iceland]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/README.md#L11-L15
[zz]: https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/README.md#L17-L36
[zCI]: https://github.com/zhang1240/UniXNU-opd2511/actions/runs/49536785575
[zstatus]: https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/README.md#L39-L49
[zandroid]: https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/pr/device-page-zh.md#L26-L36
[qq]: https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/README.md#L1-L19
[qplan]: https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/docs/PORTING_PLAN.md#L15-L17
[icestatus]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/porting.toml#L96-L298
[irev]: https://github.com/UniXNU/UniXNU-iceland/commit/29df95c0d7020fb5546a12851cb09461046d2e98
[icelog2]: https://github.com/UniXNU/UniXNU-iceland/tree/29df95c0d7020fb5546a12851cb09461046d2e98/evidence
[icelog]: https://github.com/UniXNU/UniXNU-iceland/tree/38dd211647c174e45a36867a1075b7069f570db6/evidence
[inew]: https://github.com/UniXNU/UniXNU-iceland/commit/ae02a6bd36e4ac1c51b136a111b86bbfbc12133a
[iCI]: https://github.com/UniXNU/UniXNU-iceland/actions/runs/52115659832/job/161148558454
[lgpu]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/evidence/full-6subsys-v15-boot.log#L309-L310
[lws]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/evidence/full-6subsys-v15-boot.log#L1112
[llogin]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/evidence/full-6subsys-v15-boot.log#L1161-L1175
[lsubmit]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/evidence/full-6subsys-v15-boot.log#L1507-L1508
[lret]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/evidence/full-6subsys-v15-boot.log#L1553
[lret2]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/evidence/full-6subsys-v15-boot.log#L1758
[icgpu]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/porting.toml#L166-L185
[lhid]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/evidence/full-6subsys-v15-boot.log#L314-L321
[icdisplay]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/porting.toml#L119-L140
[iheadline]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/README.md#L70-L85
[lscan]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/evidence/full-6subsys-v15-boot.log#L398-L402
[lin]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/evidence/full-6subsys-v15-boot.log#L1740-L1743
[icinput]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/porting.toml#L142-L164
[iPR2]: https://github.com/UniXNU/UniXNU-iceland/pull/2
[icpogo]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/package/pogo/README.md#L20-L34
[iPR10]: https://github.com/UniXNU/UniXNU-iceland/pull/10
[icrepeat]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/package/pogo/README.md#L42-L54
[icpower]: https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/porting.toml#L232-L256
[zmodel]: https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/docs/device.md#L130-L138
[zlisted]: https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/evidence/panel/2026-12-15-drm-dsi-modes.txt#L5-L17
[ztim]: https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/evidence/panel/2026-12-15-panel-timings.txt#L11-L19
[zbind]: https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/evidence/panel/2026-12-15-touch-binding.txt#L4-L9
[zpen]: https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/evidence/panel/2026-12-15-touch-proc.txt#L87-L142
[zreport]: https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/docs/panel.md#L161-L170
[qconf]: https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/porting.toml#L9-L23
[qtest]: https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/porting.toml#L155-L185
[qqcommit]: https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/commit/1c42c75a3682133055f0293b48e55ff4772922c9
[qtree]: https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/tree/1c42c75a3682133055f0293b48e55ff4772922c9
[qqstatus]: https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/porting.toml#L9-L185
[qdisp]: https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/porting.toml#L77-L101
[qinput]: https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/porting.toml#L103-L114
[qpwr]: https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/porting.toml#L142-L153
[qmatrix]: https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/docs/HARDWARE_DIFF.md#L18-L24
