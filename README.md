# FX-Protext

枫绪开发的 Android ARM64 内核防护模块。它在系统运行期间检查对块设备的写入请求，并针对三个容易误删的目录提供精确删除防护。需要支持 KernelPatch Module（KPM）的内核和管理器，不能当作普通 Magisk 或 KernelSU 模块 ZIP 安装。

[下载与更新](https://github.com/fxnbwd/FX-Protext/releases) · [更新记录](CHANGELOG.md) · [技术说明](kpm_v73/README.md) · [兼容性与测试](kpm_v73/COMPATIBILITY.md)

> **v1.0.6 是测试版。** 已通过 ARM64 用户态模拟回归，尚未真机验证。v1.0.5 在一加 13 上收到加载、嵌入、分区拦截、识卡和开机正常的反馈，该结果不代表其他版本或机型。

## 使用与更新

1. 先备份重要数据，确认有停用模块和恢复启动的办法。下载同一版本的 `.kpm` 和 `.kpm.sha256`。GitHub 自动生成的源码压缩包不是安装包。
2. 在下载目录核对校验值，例如在 Linux 上运行 `sha256sum -c FX-Protext-v1.0.6.kpm.sha256`。
3. 取消旧版自动加载并卸载旧版。等手机正常开机，确认 SIM 和移动数据正常后，在管理器的 KPM 页面临时加载 `.kpm`，**参数留空**。加载成功即启用拦截。
4. 查看管理器的 `ctl0 status` 或使用[只读诊断脚本](kpm_v73/check-load.sh)核对状态。若识卡、数据连接或系统服务异常，请立即停用并卸载。首次使用不要直接嵌入启动镜像。

## v1.0.7 与检测项「发现 APatch 的鉴权密钥」

ARM64 上 `__NR_truncate` 与 KernelPatch/APatch 的 `__NR_supercall` 同为 45。1.0.6 在 45 上挂了截断保护并读取 `arg0`，这使 supercall 探针页被读入内存，被检测器判为 `unexpected read`。1.0.7 不再注册 45（以及兼容槽位 92），截断保护改在 `vfs_truncate()` 完成，只读内核内存；`openat`/`openat2` 也补上了内核同序的入口校验。原理、字段对照与验证步骤见[泄漏分析](docs/LEAK-ANALYSIS.md)。

## 防护范围

| 类型 | 实际行为 |
| --- | --- |
| 分区写入 | 检查设备路径上的写打开。内核支持且相应入口已注册时，还检查块写入、空间分配和部分破坏性 `ioctl`。判断依据是操作和目标，不限于 `dd`。 |
| 目录删除 | 检查常见外部 `rm` 调用的目标和直接删除请求。只匹配 `/storage/emulated/0`、`/sdcard`、`/dev/input` 本身。一次调用包含多个目标时，命中任意一个就拒绝整次调用。 |
| 子项和相似路径 | `/storage/emulated/0/FXY`、`/sdcard/Download`、`/dev/input/event0` 和 `/sdcard-copy` 不会因该目录规则被拦截。 |

**目录规则不保护目录内的每个文件。** 通配符展开后的子项和程序自行遍历删除不在保证范围内。不要用真实分区或重要目录测试拦截。

`profile` 和 `scope` 表示分区保护范围。早期嵌入可能只提供 `scope=paths`，开机后不会自动升级为全块保护。`rm` 和 `rm_hooks` 单独表示删除入口注册情况，`rm=partial`、`entry-only` 或 `off` 均不能视为完整保护。详见[状态说明](kpm_v73/README.md#106-精确删除防护)。

模块可能影响 OTA、维护操作或基带服务，不覆盖 recovery、fastboot 和 bootloader。设备兼容性取决于加载器、内核接口和系统配置。

## 从源码构建

在 Linux 或 WSL 的仓库根目录执行。需要 Git、GNU Make 和 AArch64 交叉工具链。下面使用本版验证过的 [KernelPatch](https://github.com/bmax121/KernelPatch) 提交；使用前请确认加载端 ABI 兼容。

```sh
git clone https://github.com/bmax121/KernelPatch.git ../KernelPatch-sdk
git -C ../KernelPatch-sdk checkout --detach 78d3805bd3a6d62eb82a826f83489a479e72636d
export KP_DIR="$PWD/../KernelPatch-sdk" TARGET_COMPILE=aarch64-linux-gnu-
make -C kpm_v73 exact CFLAGS='-O2 -Wall -Wextra -Werror'
```

输出为 `kpm_v73/FX-Protext-exact.kpm`。继续在同一终端执行下列命令可运行离线测试，无需连接手机。测试还需要 `qemu-aarch64`、交叉工具链的静态 libc、支持 `-gbtf` 的主机 GCC、GNU binutils 和 Python 3。

```sh
make -C kpm_v73 check-exact
make -C kpm_v73 check-snapshot
```

## 反馈与许可

在 [Issues](https://github.com/fxnbwd/FX-Protext/issues) 中反馈时，请注明模块版本、机型、内核和管理器版本、加载方式及相关状态字段。请勿上传完整设备日志、序列号或访问令牌。

| 范围 | 许可证 |
| --- | --- |
| KPM 源码、构建脚本和测试 | [GNU GPL v2 或更高版本](LICENSE)（`GPL-2.0-or-later`） |
| 本页及根目录 [CHANGELOG.md](CHANGELOG.md) 的原创文字，不含代码示例或第三方材料 | [MIT + No Capture 1.1](LICENSES/MITNC-1.1.txt)（`LicenseRef-MITNC-1.1`），Copyright (c) 2026 枫绪 |

上述许可分别适用于不同内容。文档的 [No Capture](https://github.com/the-shop/mitnc/tree/v1.1) 条款针对特定主体，不是禁止商用，也不对 GPL 代码和 KPM 成品附加限制。
