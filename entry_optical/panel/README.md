# OPD2511 显示与触控静态核验

在 WSL 工程根目录执行。工具使用项目已固定的 UniXNU FDT 解析器、归档设备树、B8 历史启动记录及同级 `upstream-references` 源码缓存。所有输入先核对摘要。输出只列已选硬件字段，不保存启动参数、屏幕序列号或固件。运行成功说明各档案满足本轮交叉检查，`admission` 始终为 `HOLD`。程序没有设备访问、固件下载、寄存器读写或启动接口。

```sh
python3 -B -m entry_optical.panel.compare
python3 -B -m unittest -v entry_optical.panel.test_panel
```

## 面板选择与分辨率

本机存档中三个启动参数共同指向 XN251 与 NT36536。启用的主显示节点所列默认面板为 VTDR6130，另一个名为 primary0 的节点已禁用。解析器要求选择器一致，再沿实际的 phandle 解析控制器和 PHY。每路 DSI 对应 1696×2400 与四条 lane。DSC 1.2 每个切片为 848×20，横向共四片，输入为 24 bpp，压缩为 8 bpp。

下表列出每路水平脉宽、后肩、前肩，全屏共用的垂直脉宽、后肩、前肩及合并总尺寸。频率标签来自归档设备树的 DFPS 列表。同型号 [Android 日志第 13 至 18 行](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/evidence/panel/2026-12-15-panel-timings.txt#L13-L18) 给出了六次切换，60 和 120 Hz 的全部水平字段恰好等于表中每路数值的两倍，垂直字段相同。

| Hz | 每路水平 | 垂直 | 合并总尺寸 | 名义像素数每秒 |
|---:|---:|---:|---:|---:|
| 120 | 32 / 52 / 50 | 2 / 272 / 26 | 3660×2700 | 1,185,840,000 |
| 144 | 16 / 20 / 32 | 2 / 52 / 26 | 3528×2480 | 1,259,919,360 |
| 90 | 80 / 160 / 210 | 2 / 52 / 26 | 4292×2480 | 957,974,400 |
| 60 | 32 / 52 / 50 | 2 / 272 / 2726 | 3660×5400 | 1,185,840,000 |
| 50 | 80 / 160 / 210 | 2 / 52 / 2010 | 4292×4464 | 957,974,400 |
| 48 | 80 / 160 / 210 | 2 / 52 / 2196 | 4292×4650 | 957,974,400 |
| 30 | 32 / 52 / 50 | 2 / 272 / 8126 | 3660×10800 | 1,185,840,000 |

像素数按总宽、总高和标称刷新率相乘计算，不能用来确定当前显示模式或链路时钟。120、60、30 Hz 的结果相同。日志中的 `clk_rate` 字段与 FDT 的 `panel-clockrate` 数值均为 1,364,039,570。

## 仍需独立验证

- [IcelandDpuDirect.cpp](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/package/IcelandDpuDirect.cpp#L632-L670) 和 [OPD2511 分支同名文件](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/IcelandDpuDirect.cpp#L746-L763) 的已固定版本逐字节相同，只算一份源码证据。120 和 144 Hz 分支的参数与上表相符。保存寄存器时直接标记 120 Hz，回切时会恢复原快照，行窗等待失败也未停止写入。应先验证两路实际时序和锁存结果。
- 设备树 MDP 区间长度为 `0x1c8800`，上游映射长度按页向上取整，多出 2,048 字节。四个 REC 偏移较 VIG 偏移各多 4,096 字节。SDE 的 IOMMU 参数与交接匹配项均为 `0x800 / 0x2`。尚缺当前上下文、转换、所有权、缓存一致性和实际扫描输出证明。
- 历史 GOP 状态为 `HOLD / INFO_FIELDS`，只用于核对 BGRX8、行距和保留区。中心图块为 96 个 384 字节的行段，首像素为 `0xfd6e99c0`，末像素为 `0xfd82463c`，行距为 13,568 字节。两者之间还包括未写入的像素。
- 两个 KTZ8869 均为地址 `0x11`，位于不同的 GENI I²C 总线。设备树声明外部背光、亮度值反向、首帧后更新及双路错误引脚。上电、错误恢复与休眠时序未验证。
- NT36536 声明无闪存和由 LCD 触发加载固件。设备树中断引脚的 `drive-strength` 为 8，[上游初始化和恢复路径](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/package/touch/IcelandTouchProbe.cpp#L230-L375) 使用驱动编码 0，两者换算尚未核验。该源码还会加载内嵌固件，未确认可用于本机。触摸与笔坐标范围均为 24000×33920，对应 2400×3392，实际相对 GOP 的方向要通过独立标定确定。

## 双路时序判别

`timing.c` 是无外部依赖的 C11 判别器，仅接收已复制到普通内存的两份独立快照，不含 MMIO、延迟、时钟或切换操作。输入顺序见 `timing.h`。两路的 12 个字段须全部一致，DSI 的起止位置、脉冲和总尺寸须与 INTF 的周期、起止位置及预取点完全相符，然后才能匹配上述表格。未知、冲突或压缩后的水平计数均返回 0。非零值只代表对应的名义时序，不能证明实际帧率、面板点亮、物理链路编码或数据源独立性。

```sh
python3 -B -m unittest -v entry_optical.panel.test_timing
```

测试从上游代码截取纯算术表达式，在主机用存档的七档参数生成合成样本。上游驱动本身只提供 120 与 144 两个切换分支。其余五档只用于覆盖算式与判别器，均未在 macOS 上实测。主机测试开启 ASan 和 UBSan，覆盖全部 49 种双路组合、8,064 次单侧或双侧同步位翻转、缺失快照、未知前肩与压缩宽度。另用 Clang 22 交叉编译独立 arm64e Mach-O 对象并核对导出和未定义符号。

## 触控方向与手势连续性

`touch.c` 接收已解码的 NT36536 触点。它直接复用 [OnePlus Pad 2 Pro 的 TouchRotation.h](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/8ba1bacd308cd8c9f370867ffa0f331450a854c4/drivers/common/include/TouchRotation.h)，主机测试从 [OPD2511 分支的 IcelandNvtProtocol.c](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/touch/IcelandNvtProtocol.c#L358-L389) 提取坐标读取及其传输函数，用内存中的合成数据包验证。没有接入 SPI、触控固件、HID 发布或启动镜像。

```sh
python3 -B -m unittest -v entry_optical.panel.test_touch
```

测试读取同级 `round4/a10/panel/refs/TouchRotation.h`。其他工作区可设置 `OPD_TOUCH_ROTATION` 指向上面固定提交的原始头文件，SHA-256 为 `271c3a91b2d50f01b555c0203063b1517992f49c0bbafdd7959990954c8467da`。脚本不联网。所有编译只使用摘要核对过的上游输入。与时序测试相同，主机启用 ASan 和 UBSan，另核查 arm64e 对象的符号。

- 将 `opd2511_touch` 初始化为全零。未成功标定前不输出触点。物理方向需要按 `opd2511_targets` 的四角与中心顺序取得独立证据。调用者指定每轴容差，当前设计限制在 0 至 120 像素。要求四种交换轴后的镜像方式中只有一种通过。这是方向判定，未拟合非线性或偏移误差。
- 校准和重新校准只能在未共享状态且触点全部抬起时进行。显示观察者只传递已经生效的顺时针角度。只允许单个触控帧线程调用映射函数。拖动过程中新增手指继续用旧方向，全部抬起后的第一次接触采纳最新角度。
- 将上游读取原始返回值和触点数量一起传递。读失败、重复编号、无效坐标或未标定时返回 0，调用者必须丢弃本次输出。成功返回 1，坐标和范围以十分之一像素为单位。成功的零点帧表示全部抬起，未使用槽清零。上游读取器会跳过部分无效状态，所以这里不能证明原始包完整性。实际依赖还包括包格式验证、通信错误恢复和取消悬挂触点的策略。
- 主机合成用例覆盖四种安装方向、四种旋转、十个触点和边界值。该结果不证明本机实际方向、噪声抑制、十指并发能力、触控笔事件、输入延迟或任何硬件链路已经工作。

## Android 交叉核验

`panel.compare` 同时检查四份同型号公开档案和已固定的背光源码。执行 `python3 -B -m unittest -v entry_optical.panel.test_android` 可复核完整输入以及错误的中断号、触点范围、亮度引脚、时钟、EDID 校验和与保持校验和不变的错误几何。

[DRM 原始列表与 EDID](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/evidence/panel/2026-12-15-drm-dsi-modes.txt#L5-L47) 所列七种分辨率与刷新率组合和设备树完全一致。该次读取的 DPMS 为 Off，仅支持模式枚举结论。128 字节 EDID 校验和正确，物理大小为 27×19 厘米。依照 [Linux DRM 的详细时序字段定义](https://github.com/torvalds/linux/blob/v6.12/drivers/gpu/drm/drm_edid.c#L3340-L3353) 解出三个描述符。其有效分辨率均为 3392×2400，脉宽、前后肩和几何总尺寸分别命中设备树的 120、144、90 Hz 配置。三个描述符的像素时钟却均为 453,600,000 Hz，按总尺寸反算约为 45.902、51.843、42.615 Hz。不能将此 EDID 用作桌面刷新率来源。

[DSI 时钟记录](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/evidence/panel/2026-12-15-dsi-clocks.txt#L7-L18) 的 DSI0 byteclk 为 170,504,946。该数值乘以八与设备树的 panel-clockrate 相差 2。记录中的软件启用计数为零，无法证明当次采集时的实际链路速率和双路状态。

[触控绑定与中断记录](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/evidence/panel/2026-12-15-touch-binding.txt#L5-L14) 中 GENI SPI 对应 GICv3 888 Level，触控对应 msmgpio 158 Edge，均与本机树相符。[原始输入范围](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/evidence/panel/2026-12-15-touch-proc.txt#L116-L141) 的手指与笔均以 23999 和 33919 为坐标上界。手指触面主轴为 0 至 255，压力范围未知。上游读取器复用面积字节填充压力，不应将其对外声明为已校准的手指压力。笔压上界为 16383，X 倾角为 ±60，记录没有给出 Y 倾角。

设备树中两组背光 I²C 默认引脚分别为 8/9 和 12/13，均配置上拉和驱动强度 2。两份上游背光代码相同，[默认亮度及手动上限](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/power/IcelandBacklight.cpp#L79-L95) 分别为 1417、3542。本机树内默认值为 913，面板上限 4095。手动上限和面板上限的语义不同，不能套用该分支的亮度曲线、总线接管和唤醒默认值。
