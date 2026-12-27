# M3 回放的 Ubuntu Noble 索引快照

从原 WSL 主机已有文件制作。三份材料共 15,297,333 字节，
位于 `round4/a03/noble-20240425/`。加上[双链基础集合](STARTUP_RESTORE.md)，
1,415 份文件合计 641,647,304 字节。两者的清单分别计算，不含源码导出和宿主工具。
四个 DEB 已在 21:30 的 `virtual-root` 归档中。

| 文件 | 字节 | 验证方式 |
| --- | ---: | --- |
| `InRelease` | 255,850 | 原始明文签名消息，核对 SHA-256 并用 `gpgv` 验签 |
| `ubuntu-archive-keyring.gpg` | 3,607 | 完整的原始公共密钥环，核对 SHA-256 和实际签名者指纹 |
| `Packages.local.xz` | 15,037,876 | 本地压缩，核对 SHA-256、单一 XZ 流、解压上限以及签名内的原始索引长度和摘要 |

原始 `universe/binary-amd64/Packages` 为 73,379,142 字节，SHA-256 为
`687ffc969e7700137677b9cfe2f614ee2d638052a91a7c9bf31f3f6a3040a99a`。
本机使用 liblzma 5.4.5，单线程预设 6 和 CRC64。Python 与 `xz` 生成的压缩文件相同。
发布者清单中的 `Packages.xz` 为 15,037,908 字节，摘要不同。
本工具仅用 `Packages.local.xz` 携带该份已签名的原始索引。

## 封存与回放

原机器已生成三份文件。从可信源码根目录执行下面的清单核对与离线测试。
`--create` 仅供最初建立快照时使用，目标已存在会拒绝覆盖。

```sh
ws=/home/yue/workspace/opd2511
python3 -B -m archive_budget.noble_index --delta-sums "$ws"
python3 -B -m archive_budget.noble_index --verify "$ws"
python3 -B -Werror -m unittest -v archive_budget.test_noble_index
```

GNU 清单 SHA-256 为
`24b67b84b64e373f1c07d3994861b1e17e982d35c50067550bed2f1ae34eceb3`。
将三份文件按清单原相对路径还原到独立目录 `$base` 后执行

```sh
cd "$base/build-ci"
python3 -B -m archive_budget.noble_index --verify "$base"
python3 -B -m archive_budget.startup_restore --verify "$base" \
  --noble-index "$base/round4/a03/noble-20240425"
```

默认回放仍用主机上的原始 Noble 列表。指定 `--noble-index` 后，
回放子进程通过 `OPD_NOBLE_INDEX` 将绝对路径传给离线 APFS 读取器。
它拒绝缺件、链接、错误长度、修改的消息、不同签名者和错误的压缩内容。
Python 进程在此模式拒绝从系统 APT 列表或默认归档公钥路径打开文件。
主机仍需 Python 3.12、`gpgv`、`dpkg-deb` 和原有 LLVM 等宿主工具。
没有安装包或更新 APT 索引。

原始签名者指纹为 `F6ECB3762474EDA9D21B7022871920D1991BC93C`。
真实签名、原始索引和四个 DEB 的校验全部保留。验签使用宿主实时时钟。
该固定 Noble 发布消息日期为 2024-04-25，未声明 `Valid-Until`。
历史重放不证明新的更新、当前软件安全状态或其他平台授权。
负测中临时副本的 `Suite` 被改动，`gpgv` 必须返回失败。
实际空目录回放通过，双链报告的四个摘要保持不变。
