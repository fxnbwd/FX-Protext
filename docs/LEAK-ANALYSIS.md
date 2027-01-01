# FX-Protext 1.0.7 泄漏分析与修复说明

本文对应「春秋 Native check-Eros」中的两条结果：

- `启动状态异常`（页面顶部，红色 `异常`）
- `发现 APatch 的鉴权密钥`（展开的卡片）

其中**由本模块造成、并且本次已修复**的是第二条。第一条与 KPM 的内核 hook 无关，见第 6 节。

---

## 1. 检测器的判据

检测项 `发现APatch 的鉴权密钥` 不是读文件、不是查进程，而是**页驻留侧信道**。它做三次对照调用，统计每次调用前后某一页是否被内核真正读取（读入物理页）：

| 检测器输出 | 含义 | 期望 |
| --- | --- | --- |
| `No-read control: 0→0` | 一个内核**不应该**读该页的调用 | 0 页 |
| `Read control: 0→1` | 一个内核**应该**读该页的调用 | 1 页 |
| `Target call: 0→1, unexpected read` | 被测调用**不应该**读，却读了 | **0 页** |
| `FD control: 0→0` | fd 路径对照 | 0 页 |
| `Consistency: 3/3` | 三轮一致，排除偶发 | — |
| `Argument layouts: 2/2` | 两种参数布局（原生 / 32 位兼容）都被识别 | — |

关键点：**只要有任何一段内核代码读了那一页，页就会被填实（fault-in），检测器立刻看得到。**它与调用是否被拒绝、返回值是什么无关。

ARM64 上 `__NR_truncate == 45`，而 KernelPatch / APatch 的鉴权入口 `__NR_supercall` **也是 45**。所以 `syscall(45, 页地址, 参数)` 天然就是这条检测的探针：内核在 `length < 0` 时直接返回 `-EINVAL`，根本不会 `getname()`，页保持未读。

## 2. 1.0.6 泄漏点（已定位到行）

`kpm_v73/fxg_kpm.c`（1.0.6）：

```c
install_optional(__NR_truncate, 2, before_truncate, FXG_HOOK_TRUNCATE, "truncate");
...
install_compat_optional(__NR_compat_truncate, 2, before_compat_truncate,
                        FXG_HOOK_COMPAT_TRUNCATE, "truncate");
...
static void before_truncate(hook_fargs2_t *args, void *udata)
{
    const char __user *filename = (typeof(filename))syscall_argn(args, 0);
    char path[FXG_PATH_LEN];
    if (!copy_user_path(path, filename))   /* ← 512 字节用户态读取 */
        return;
    if (overwrite_matches(path))           /* ← 先读，后判断 */
        deny_open(args);
}
```

三处问题叠加成一次可观测的读取：

1. **挂在了 45 号系统调用上**。45 同时是 `truncate` 和 `supercall`，本模块与 KernelPatch 抢同一个槽位。
2. **先读后判**。`copy_user_path()` 无论后面是否命中都会执行，一次 512 字节的 `compat_strncpy_from_user()` 就把探针页读进内存。
3. **原生 + 兼容两条路径都挂**（45 和 92），所以检测器的 `Argument layouts` 报 `2/2`。

于是 1.0.6 下的调用链是：

```
检测器 syscall(45, 探针页, -1)
  → KernelPatch 的 before()：cmd 不在范围内，直接返回，没有读
  → 真实 sys_truncate()：length < 0，返回 -EINVAL，没有读
  → 本模块 before_truncate()：读了 512 字节  ← 只有这里读了
  → 检测器 mincore/页表检查：0 → 1 页，判定“内核多读了一次用户参数页”
```

这正是检测器输出里 `Target call: 0→1, unexpected read` 的来源；`Page size: 4096 B`、`Probe duration: 4548 µs` 是它的采样参数，与本模块无关。

同类问题还有一处（未被这次截图点名，但机制完全相同）：`openat` / `openat2` 在**内核会在 `getname()` 之前就拒绝**的入参形态上仍然先读了路径，例如

- `openat(dfd, 页, O_PATH)`、`openat(dfd, 页, O_PATH|O_WRONLY)`：`build_open_flags()` 返回 `-EINVAL`
- `openat(dfd, 页, 3)`：非法访问模式，`-EINVAL`
- `openat2(dfd, 页, how, 8193)`：`usize > PAGE_SIZE`，`-E2BIG`
- `__O_TMPFILE` 缺少 `O_DIRECTORY`：`-EINVAL`

这些调用在原生内核上都是「0 页」，被 hook 之后变成「1 页」。

## 3. 1.0.7 的修复

### 3.1 45 号系统调用：一个 hook 都不挂

删除 `before_truncate` / `before_compat_truncate`，删除 45 与 92 的注册与注销，并把 `__NR_truncate` 的定义换成显式声明：

```c
#define FXG_NR_SUPERCALL 45
#define FXG_NR_COMPAT_TRUNCATE 92
```

状态位 `0x08` / `0x100` 保留编号但改名为 `*_RETIRED`，永不置位，已有状态解析脚本不用改。

### 3.2 截断保护改到 VFS 层：`vfs_truncate()`

新增 `kpm_v73/fxg_vfs_trunc.h`，包住 `vfs_truncate(const struct path *, loff_t)`：

- 入参是**已经解析完的 `struct path`**，路径名由内核自己 `getname()` 读过（属于 `Read control`，本来就该读）；
- 我们只对 `d_path()` 输出的内核字符串做匹配，**不碰任何用户指针**；
- 判定沿用原谓词 `overwrite_matches()`：`FXG_DIRECT` 下是整族块设备，其它 profile 是目标名单；
- 符号缺失或 hook 失败时状态显示 `trunc=off`，并退回 open/块层保护，不会静默假装成功。

`vfs_truncate()` 在 `do_sys_truncate()` 里是 `getname()` **之后**才调用的，所以 `truncate(页, -1)` 这类调用根本到不了这里 —— 探针页始终是 0 页。

### 3.3 open 系列：先复刻内核的“读完之前就拒绝”

`open_is_harmless(flags)` 在 `copy_user_path()` **之前**判断这次 open 是否根本不可能写块设备：

```c
if (flags & O_PATH)                      return 1;  // O_PATH 永远不可写
if (access == O_RDONLY && !(C|T|A))      return 1;  // 纯只读
if (access == 3)                         return 1;  // 非法 accmode，内核 -EINVAL
if ((flags & __O_TMPFILE) && !O_DIRECTORY) return 1; // 内核 -EINVAL
```

`openat2` 另加 `usize > 4096 → 直接返回`（内核 `-E2BIG` 早于任何读取）。

没有被放宽的部分：`O_WRONLY` / `O_RDWR` / `O_CREAT` / `O_TRUNC` / `O_APPEND` 仍然全部读取并判定，块设备写入保护不变。

## 4. 验证

### 4.1 手上没有交叉编译环境时（本次就是）

本工作区没有 `aarch64-*-gcc`、`qemu-aarch64`，所以**没有编译、也没有跑 `make check-exact`**。源码改动、测试用例和状态字段都已就位，需要在 Linux/WSL 上执行：

```sh
export KP_DIR=/path/to/KernelPatch TARGET_COMPILE=aarch64-linux-gnu-
make -C kpm_v73 exact CFLAGS='-O2 -Wall -Wextra -Werror'
make -C kpm_v73 check-exact
```

`make check-exact` 里新增的 `test_direct_probe()` 会断言：

- 初始化过程中 `hook_syscalln(45)` / `hook_compat_syscalln(92)` **一次都没有被调用**（mock 里 `supercall_touched` 必须为 0）；
- `vfs_truncate` 被挂上，且对 `/dev/block/by-name/boot` 返回 `-EACCES`、对普通文件放行；
- `openat(O_PATH|O_WRONLY)`、`openat(__O_TMPFILE 无 O_DIRECTORY)`、`openat2(usize=8193)` 这三次调用**用户态拷贝计数为 0**；
- 真正的 `openat(O_WRONLY)` 仍然会读路径并拒绝。

### 4.2 真机

1. 卸载旧版，参数留空临时加载 `FX-Protext-v1.0.7.kpm`；
2. `ctl0 status` 应出现 `trunc=vfs`（旧版没有这个字段，有 `trunc=` 就说明是 1.0.7）；
3. 打开春秋 Native check-Eros 重测：`Target call` 应为 `0→0, expected`，`发现 APatch 的鉴权密钥` 应消失；
4. 不要用真实分区验证拦截。可用只读方式确认 VFS 保护仍在：`ctl0 status` 的 `trunc_denied` 在发生一次被拒的 `truncate /dev/block/...` 后应 +1。


### 4.3 成品 .kpm 复核（已做）

对四个已发布成品做了只读静态分析，四个版本（1.0.0 / 1.0.4-hybrid / 1.0.5 / 1.0.6）都在 `fxg_init` 里出现

```
mov w0, #45  ; bl install_optional
mov w0, #92  ; bl install_compat_optional
```

且 `before_truncate` 的反汇编在判定之前先执行 `mov w2, #512; bl compat_strncpy_from_user`。完整证据、偏移和复现脚本见仓库 `tests/check_kpm.py` 与 `work/kpm-review/REVIEW.md`。

## 5. 仍然存在、但不是本模块负责的部分

- KernelPatch / APatch 自己的 `supercall` 处理函数如果仍然在 UID 判断之前读取 `arg0`，那条读取来自框架，不来自本模块。旧版 KP 需要更新，或改用按 uid 鉴权的实现（社区里的 `NoHello.kpm`、KPatch-Next ≥ 0.13.5-2）。本模块**不接管** 45 号槽位：接管意味着要在别人鉴权前跳过去，风险远大于收益。
- `rm` 保护的 `execve` / `execveat` 仍会读 `argv`，但内核 `execve` 本身就会完整拷贝 `argv`，属于检测器的 `Read control`，不构成“额外读取”。

## 6. 和 `启动状态异常` 的关系

`启动状态异常` 是 verified boot / vbmeta 属性族（`ro.boot.verifiedbootstate`、`ro.boot.flash.locked`、vbmeta digest、密钥模块 target 配置）的判定，跟 KPM 的 hook 面无关：本模块不改属性、不碰 `/dev/__properties__`、不写 BootConfig。该条在真解锁设备上本来就常态命中，处理方式见春/秋检测器的常规方案（密钥模块 + `target.txt` 覆盖检测器、`service.d` 属性脚本）。本次改动不会让它消失，也不会让它加重。

## 7. 改动清单

| 文件 | 改动 |
| --- | --- |
| `kpm_v73/fxg_kpm.c` | 删除 45/92 hook；新增 `open_is_harmless()`；`openat2` 增加 `usize` 上限；状态新增 `trunc` / `trunc_denied` / `trunc_miss`；版本 1.0.7 |
| `kpm_v73/fxg_vfs_trunc.h` | 新增，`vfs_truncate()` 包装 |
| `kpm_v73/Makefile` | 头文件依赖 |
| `tests/kpm_smoke.c` | 移除 45 号 hook 的旧断言，新增 `test_direct_probe()` |
| `CHANGELOG.md` / `README.md` / `kpm_v73/README.md` | 1.0.7 说明 |
