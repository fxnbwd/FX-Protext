# 1.0.7 构建与验证记录（本机、无 root）

## 1. 工具链来源

设备上装着 Termux，但 `/data/data/com.termux` 属于 Termux 自己（`Permission denied`），本进程读不到它的 `$PREFIX`。因此没有借用 Termux 的安装目录，而是**从 Termux 官方仓库取同一套包，解压到工作区**，用普通应用权限运行：

- 源：`https://packages.termux.dev/apt/termux-main`（`dists/stable/main/binary-aarch64/Packages.gz`）
- 解析依赖后下载 16 个包（82 MB）：`clang 21.1.8`、`libllvm`、`lld`、`llvm`、`make 4.4.1`、`libcompiler-rt`、`libc++`、`ndk-sysroot` 等
- 解包到 `work/termux/usr/`（507 MB），直接运行：

```sh
export LD_LIBRARY_PATH=$PWD/work/termux/usr/lib
./work/termux/usr/bin/clang --version   # clang version 21.1.8
./work/termux/usr/bin/ld.lld --version  # LLD 21.1.8
```

`work/toolchain/bin/aarch64-linux-gnu-gcc` 只是把 Makefile 要的 GCC 驱动名转到
`clang --target=aarch64-linux-gnu -fuse-ld=lld`。

## 2. 编译

```sh
cd work/fx-protext-hardened/kpm_v73
make exact \
  KP_DIR=$PWD/../../kp-sdk \
  TARGET_COMPILE=$PWD/../../toolchain/bin/aarch64-linux-gnu-
# → FX-Protext-exact.kpm (73 104 B)，链接后自动重排 .kpm.info
#   FX-Protext-exact.kpm: .kpm.info name,version,... -> description,author,...,name (reordered)
```

产物：`dist/FX-Protext-v1.0.7.kpm`，SHA-256
`6bdc62bb5065d152fe0b36301222ed5fca0e13aae9087c84adbbecb6ca282bff`。

唯一告警是 `-fuse-ld=lld` 在 `-c` 阶段未使用，无影响。

## 3. 结构核对

| 项 | 结果 |
| --- | --- |
| ELF | `ET_REL` / AArch64 / little-endian，无 program header |
| 入口 | `.kpm.init → fxg_init`、`.kpm.ctl0 → fxg_ctl0`、`.kpm.exit → fxg_exit`（`R_AARCH64_ABS64` + addend 核对） |
| 元数据 | `name=FX-Protext` `version=1.0.7` `license=GPL v2` |
| 元数据顺序 | `description,author,license,version,name`（与 1.0.0–1.0.6 官方构建一致） |
| 导入 | 12 个，与 `KPM_IMPORTS` 白名单完全一致 |
| 重定位 | 仅 `CALL26` / `ADR_PREL_*` / `ADD_ABS_LO12_NC` / `LDST*_ABS_LO12_NC` / `ABS64`，无 GOT、无 TLS、无动态重定位 |

`tests/check_kpm.py` 结论：

```
installs : hook_syscalln(nr=56) hook_syscalln(nr=437) hook_syscalln(nr=None)
           hook_compat_syscalln(nr=None) hook_compat_syscalln(nr=437)
           hook_compat_syscalln(nr=5) hook_compat_syscalln(nr=8) hook_compat_syscalln(nr=322)
verdict  : clean 1.0.7 (syscall 45 untouched, truncate via VFS, info order shipped)
```

对照 1.0.6 的同一份检查：`install_optional(nr=45)` + `install_compat_optional(nr=92)` + `before_truncate` 仍在，判定 `LEAK`。

## 4. 用户态回归（本机直接跑，不需要 qemu）

测试文件是仓库自带的 ARM64 userspace mock，本来用 `qemu-aarch64` 模拟；这台机器本身就是 aarch64，改成 `--target=aarch64-linux-android24 --sysroot=work/termux` 链接后**原生执行**。

```sh
clang ... -Wl,-T,tests/kpm_smoke.lds -DTEST_DIRECT -DTEST_EXACT_RM \
      tests/kpm_smoke.c <module.o> -o .smoke && ./.smoke
```

结果：

```
PASS embedded paths: openat/openat2, compat creat, ordinary files, radio access, supercall slot untouched
PASS probe regression: syscall 45 untouched, truncate via VFS, no copy on pre-getname rejects
PASS direct standard: 8 kernel versions, load-file/boot-completed, no parameters, no BTF, enforcement and unload
```

其中第二条是本次新增的回归用例，断言：初始化期间不对 45/92 注册任何 hook；`vfs_truncate` 对 `/dev/block/by-name/boot` 返回 `-EACCES`、对普通文件放行；`openat(O_PATH|O_WRONLY)`、`__O_TMPFILE` 缺 `O_DIRECTORY`、`openat2(usize=8193)` 三种形态的用户态拷贝计数为 0；真实 `openat(O_WRONLY)` 仍读路径并拒绝。

## 5. 已知差异（不是本次改动引入）

`kpm_rm_smoke.c` 在 clang + bionic 下有 2 条断言失败（`RM(i, deny[j]) == -EACCES`、`check_commands`）。
用**上游 1.0.6 源码**在同一工具链下编译，失败行与返回值完全相同（`DENY-FAIL j=0..7 ret=1`），说明是该 mock 与 GCC/Linux 之外的组合差异（它假定 `has_syscall_wrapper` 与 `copy_kind` 的某种组合），与 1.0.7 的改动无关；本次没有改动 `rm` 相关代码路径。

## 6. 真机验证

环境：OnePlus PLQ110 / Android 16 / `6.6.66-android15`（安全补丁 2025-12-01）/ SukiSU Nova 的 KernelPatch 运行时。

加载方式：**KPM 安装 + 自启动**（不嵌入 boot.img，走 `/data/adb/ap/kpm/` 那条路径），重启一次生效。

结果：

- 管理器里那行恢复成 `FX-Protext` + `1.0.7 · 枫绪`，下面显示 `已加载 · 自启动`，描述行正常 —— 元数据完整，不再只有名字；
- 春秋 Native check 的异常项里**不再出现「发现 APatch 的鉴权密钥」**（重启后只剩 USB 调试、签发状态这两项与本模块无关的提示）；
- 重启全程无 bootloop、无卡第一屏、SIM/数据正常，卸载与重载均可复现。

![真机 1.0.7：版本号正常显示，检测项无 APatch 鉴权密钥](docs/img/device-1.0.7.jpg)

还没核对的一项：`ctl0 status` 的 `trunc` 字段（截图里没有），下个版本补一张 status 输出。


## 7. `.kpm.info` 字段顺序（管理器看不到版本号）

真机加载 1.0.7 后功能正常、检测项消失，但管理器那行只显示 `FX-Protext`，版本号为空。原因是链接器摆放元数据段的顺序不同：

```
官方 1.0.0 / 1.0.4 / 1.0.5 / 1.0.6（gcc）:
    description | author | license | version | name      ← 108 B
本机构建（clang）:
    name | version | license | author | description      ← 108 B，正好反序
```

KernelPatch 自身顺序无关（`kernel/patch/module/module.c` 的 `get_next_modinfo` + `next_string` 逐个字符串扫），所以加载成功；管理器取 `version=` 的方式依赖官方那个排列，于是只认到 `name`。

修法是把顺序摆回官方排列，不是改字段内容：`.kpm.info` 是 NUL 分隔的字节串，重排只是同一批字节换位置，段长恒为 108，其它 ELF 字段（偏移、符号、重定位）全不动。

- 实现：`tests/kpm_info_normalize.py`，接在 Makefile 每个 `.kpm` 链接步骤之后（`KPM_INFO_NORMALIZE`）。
- 幂等：对 1.0.6 官方产物运行的结果是 `already shipped order`，`cmp` 零字节差异。
- 断言：`tests/check_kpm.py` 新增 `info : description,author,license,version,name` 行，顺序不对直接判失败。
- 代码未动：加这一步前后产物的 `.text` 段 sha256 完全相同（28 760 B，`aa1a1964c8ecc24d…`）。
- 结果：`.kpm.info` 与官方 1.0.6 逐字节比对，108 B 里只有 1 个字节不同 —— 版本号 `6`→`7`。
