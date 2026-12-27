# 26C5035r 的内核、链接和恢复系统版本

复核日期为 2026-12-27 UTC。**严格构建 52137415235 的 standalone 同时记录 Darwin 25.5.0、iOS 最低版本 27.0 和 SDK 声明 27.0。** 恢复卷中的 launchd 和 dyld 声明 macOS 27.3。三类记录各有来源，尚不能据此判定运行时兼容或失败。

| 项目 | 版本及来源 | 证据边界 |
|---|---|---|
| 公开源码 | Apple 的 [macos-265 标签](https://api.github.com/repos/apple-oss-distributions/distribution-macOS/git/tags/6c7b902fe262b730b15ec8713e00698ec4aee70b)解引用到 [83390100](https://api.github.com/repos/apple-oss-distributions/distribution-macOS/git/trees/83390100289cedfe669c31a96c94326d31afa1ed)。其 xnu 子模块与 [xnu-12377.121.6 标签](https://api.github.com/repos/apple-oss-distributions/xnu/git/tags/9b6e7590204b89788e28b137ddfc897bb1292d8b)及 rel/xnu-12377 均指向 [ac9718fb](https://github.com/apple-oss-distributions/xnu/tree/ac9718fb1af618d5ce8678d0dc6e8a58f252216f)。 | Apple 主分支快照 f6217f89 对应较早的 12377.1.9。源码版本号和 Darwin 发行号分别指定。 |
| 内核发行号 | [UniXNU 配置](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/profiles/os/macos-27.3-26C5035r/profile.toml#L1-L24)将 darwin 设为 25.5.0。[B35](../b35/bootstrap.py#L122-L138) 经 [M1](../m1/minimal.py#L31-L41) 和 [严格配置检查](../build_replay/enforced/__init__.py#L77-L82)传递该值。[构建脚本](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/scripts/build-xnu-4k-baseline.sh#L857-L866)传给 make 的 RC_DARWIN_KERNEL_VERSION 为 25.5.0，RC_ProjectSourceVersion 为 12377.121.6。 | [Apple 的原规则](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/makedefs/MakeInc.kernel#L289-L308)只在前一变量未定义时查询 SDK 或 KDK 的 System.kext/Info.plist。该 Git 树无单独的 version.plist。[Info.plist 模板](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/config/System.kext/Info.plist#L21-L22)和 [OSRELEASE](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/libkern/libkern/version.h.template#L66-L70)都依赖[生成的 xnuVersion](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/doc/building/xnu_version.md)。B33 缓存值单独复核。 |
| 本地链接 | [脚本的平台选择](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/scripts/build-xnu-4k-baseline.sh#L15-L25)将 macosx 转为 XNU_TARGET_OS_OSX，另用 ios_version 设部署下限。A08 [读取器](../pid1_trace/pthread_enforced.py#L20-L48)核对 standalone 的版本整数、_osrelease、_version 及 LC_BUILD_VERSION。A06 [读取器](../policy_restore/private_abi.py#L154-L166)对新旧两份预链接输入要求相同的 iOS (minos, sdk) = (27.0, 27.0)，对原厂内核要求 macOS (27.3, 27.3)。 | [M1 基本检查](../m1/kernel_audit.py#L110-L128)只核对平台和最低版本。额外 SDK 字段来自 A08 独立记录和 A06 检查条件。Mach-O 声明无法识别实际 sysroot 的文件内容。[宿主预检](VERSIONS.md#严格构建的-sdk-预检约束)独立要求 iphoneos 构建号 23F81a。实际每次编译使用的头文件版本仍未验证。 |
| 恢复用户态 | A06 [恢复记录读取器](../policy_restore/private_abi.py#L272-L301)核对 [SystemVersion.plist](../root_path/volume.py#L21) 的 macOS 27.3、26C5035r 和初始两个程序的每个架构切片。两程序均声明 macOS 最低版本及 SDK 为 27.3。 | 恢复卷 215 对切片中存在更低部署下限。原厂部分模块的 SDK 构建号为 26C5035p。未据构建后缀推导运行时 ABI 或 PID 1 的失败原因。 |

## 有无更匹配的公开实现

本次检索了 Apple [155 个 xnu 标签](https://api.github.com/repos/apple-oss-distributions/xnu/git/matching-refs/tags/xnu-)、[发行分支](https://api.github.com/repos/apple-oss-distributions/xnu/branches?per_page=100)和 [66 个 macos 标签](https://api.github.com/repos/apple-oss-distributions/distribution-macOS/git/matching-refs/tags/macos-)。未见 xnu-13432 系列或 macos-27 系列。13432.60.57 的精确对应关系仍取自 UniXNU 的说明，未取得同版 Apple 公开源码。

[UniXNU 主线 fed8ee0a](https://github.com/UniXNU/UniXNU/tree/fed8ee0afac76b60b02ef549c244bc39ec4dc63c/profiles/os)仍只有一份 macOS 配置。[该配置](https://github.com/UniXNU/UniXNU/blob/fed8ee0afac76b60b02ef549c244bc39ec4dc63c/profiles/os/macos-27.3-26C5035r/profile.toml#L1-L24)和[构建脚本](https://github.com/UniXNU/UniXNU/blob/fed8ee0afac76b60b02ef549c244bc39ec4dc63c/scripts/build-xnu-4k-baseline.sh#L857-L866)与项目锁定版本的 Git 对象相同。另一个 [iPadOS 27 配置](https://github.com/UniXNU/UniXNU/blob/fed8ee0afac76b60b02ef549c244bc39ec4dc63c/profiles/os/ipados-27.0.1-24A446/profile.toml#L1-L13)也保留相同 XNU 和 Darwin 版本。[共享补丁](https://github.com/UniXNU/UniXNU/tree/fed8ee0afac76b60b02ef549c244bc39ec4dc63c/patches/xnu-12377)和 [macOS 补丁](https://github.com/UniXNU/UniXNU/tree/fed8ee0afac76b60b02ef549c244bc39ec4dc63c/profiles/os/macos-27.3-26C5035r/patches/xnu-12377)中的 darwin26-syscalls、darwin26-kpi、macos-machine-config、macos-darwin26-kpi 与 B35 第 93、94、97、101 项逐一同源。其余清单有变化，不能推断两份构建相同。当前未找到更贴合的公开基础版本。

## 本地复核

从 WSL 工程目录运行。只读既有源码、Git 对象和归档元数据，不运行上游脚本或打开镜像。线上标签与主线的检索范围以上述日期和固定链接为准。

~~~sh
python3 -B - <<'PY'
import json, subprocess, tomllib
from pathlib import Path
from upstream_licenses.check import locked, require
from upstream_licenses.sample_versions import FILES
from upstream_licenses.versions import PROFILE, RECEIPT, RUN
ws = Path('..').resolve()
repo, uni = ws/'build-ci', ws/'b33-xnu-work/b33-49gdmrso/UniXNU'
src = 'ac9718fb1af618d5ce8678d0dc6e8a58f252216f'
def git(*args):
    return subprocess.check_output(['git', '--no-replace-objects', *args], cwd=uni/'.cache/xnu-work')
make = git('show', src+':makedefs/MakeInc.kernel').splitlines()[288:308]
require(b'\n'.join(make) in (uni/'.cache/xnu-work/makedefs/MakeInc.kernel').read_bytes(), 'version rule')
require(not any(p.lower().split(b'/')[-1] == b'version.plist'
                for p in git('ls-tree','-r','--name-only',src).splitlines()), 'plist')
profile = tomllib.loads(locked(uni,PROFILE+'/profile.toml','9fd2f063654170dd4654e814e6c825e373941175').decode())
os = profile['os']
locked(uni,'scripts/build-xnu-4k-baseline.sh','e183de2e2050c651ac761e3e54fd0f4033ce29f1')
pins = json.loads(locked(repo,'b35/locks.json','3d6f23fdaca183749f34417c77edc2899bd7a094'))
require(pins['pins']['xnu']['commit'] == os['xnu_revision'] == src, 'Apple revision')
for index, pin in {93:'027efdb27041261e40ae76acbfd1539b8eb693e6',94:'04ff4dc513ac51e669670f1f2dda654469d26e3e',
                   97:'561a621b0a6491700c7ada9f815071e85783247d',101:'36c31c947cac7e9c8a4108d8e03e9b9fdda1f6ee'}.items():
    row = pins['patches'][index-1]
    require(row['index'] == index and row['sha'] == pin, 'B35 patch version')
    locked(uni,row['path'],pin)
result = json.loads(locked(repo,'policy_restore/receipts/'+RUN+'/result.json',RECEIPT))
a08 = json.loads(locked(ws,'round4/a08/pthread-enforced.json','5f649c6df4775ea571c956456af2d1c29585545d4e4ca96b3c262cf186e05d0e'))
a06 = json.loads(locked(ws,*FILES['deploy']))
require(a08['input_sha256'] == result['links']['standalone']['static']['sha256']
        and a06['native_sha256'] == result['links']['collection']['prelink_static']['sha256']
        and a06['receipt_sha256'] == RECEIPT, 'different products')
linked, user = a08['linked_identity'], a06['restore_metadata']
require(os['darwin'] == (uni/'build/xnu/obj/xnuVersion').read_text().strip() == linked['darwin_release'] == '25.5.0'
        and linked['platform'] == 2 and linked['minimum'] == linked['sdk'] == os['ios_version'] == '27.0', 'kernel')
require(user['build'] == profile['ipsw']['build'] == '26C5035r' and user['macos_sdk'] == profile['ipsw']['version'] == '27.3'
        and user['initial_programs'] == ['/sbin/launchd','/usr/lib/dyld']
        and user['initial_requirements'] == 'macOS 27.3 on both slices', 'recovery')
print(os['xnu_version'], linked['darwin_release'], linked['minimum'], linked['sdk'], user['build'], user['macos_sdk'])
PY
~~~
