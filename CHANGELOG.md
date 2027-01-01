# FX-Protext 更新记录

## v1.0.7 · 测试版

- 移除 45 号系统调用上的全部 hook。ARM64 上 45 同时是 `__NR_truncate` 和 `__NR_supercall`，模块在这里读取路径名会让 supercall 探针页被读入内存，被检测器标记为「发现 APatch 的鉴权密钥 / unexpected read」。兼容槽位 92 一并移除。
- 截断保护改挂 `vfs_truncate()`：入参是已解析的 `struct path`，只读内核内存，探针页保持未读。符号缺失时状态显示 `trunc=off`。
- `openat` / `openat2` / `open` 增加内核同序的入口校验（`O_PATH`、非法 accmode、缺 `O_DIRECTORY` 的 `__O_TMPFILE`、`openat2` 的 `usize > PAGE_SIZE`），在内核本来就不会 `getname()` 的调用上不再读取用户路径。
- 状态新增 `trunc`、`trunc_denied`、`trunc_miss`；hook 位图保留原有编号，`0x08`/`0x100` 不再置位。
- 修复管理器里「只有模块名、看不到版本号」。clang 把 `KPM_*` 元数据在 `.kpm.info` 段里的排列顺序打成了 gcc（1.0.0 – 1.0.6 官方构建）的**反序**，管理器按官方顺序取 `version=` 就取不到，于是名字在、版本空。链接后由 `tests/kpm_info_normalize.py` 把这五个 NUL 分隔的条目重排回官方顺序（纯字节排列，段长 108 字节不变，其它 ELF 字段一概不动）。
- `tests/check_kpm.py` 增加 `.kpm.info` 顺序断言：顺序不对直接判失败，防止换工具链后再退化。
- 该改动只影响元数据段：加上它前后两份产物的 `.text` 段逐字节相同（sha256 一致）。
- 已在本机构建并在真机验证（安装 + 自启动，重启一次生效）：检测器的「发现 APatch 的鉴权密钥」项不再出现，管理器正确显示 `1.0.7 · 枫绪`，重启无异常。原理见 [泄漏分析](docs/LEAK-ANALYSIS.md)，真机记录见 [构建与验证](BUILD-AND-VERIFY.md)。

## v1.0.6 · 测试版

- 增加 `/storage/emulated/0`、`/sdcard` 和 `/dev/input` 精确删除防护。只匹配目录本身，不按路径前缀拦截子项。
- 对可识别的外部 `rm`、Toybox、BusyBox 和 Toolbox 删除调用，在程序启动前检查目标。多目标命中时拒绝整次调用。
- 增加 `rm`、`rm_hooks` 和 `rm_denied` 字段，分别报告删除防护状态、已注册入口和拒绝次数。分区保护沿用 v1.0.5 策略。
- 已通过 ARM64 用户态模拟与只读诊断脚本测试，尚未真机验证。请先在开机后临时加载，参数留空。

## v1.0.5 · 历史基线

- 加载成功即拦截，取消手动模式和机型选择，只保留状态查询。
- 根据加载时机、设备信息及内核接口选择分区策略。早期嵌入或预检信息不足时使用有限路径保护。
- 收到一加 13 上加载、嵌入、分区拦截、SIM 识别及开机正常的反馈。

更早版本的策略差异和测试条件见[技术说明](kpm_v73/README.md#旧版与-sim-兼容性)。

本文原创文字：Copyright (c) 2026 枫绪，按 [MITNC-1.1](LICENSES/MITNC-1.1.txt) 授权。模块代码适用 [GPL-2.0-or-later](LICENSE)。
