# FX-Protext KPM

作者：枫绪。介绍：内核层危险格机指令防护KPM

这是一个可选的 KernelPatch Module（KPM）内核层。它不是普通 KernelSU/Magisk
模块中的 `.so`，也不会被标准 KernelSU 模块扫描器自动加载。只有设备的内核已经
集成 KernelPatch/KPM runtime，并且管理器提供 KPM 加载能力时，下面的
`.kpm` 文件才可加载。

## 1.0.7 鉴权槽位修复

**不要在 45 号系统调用上挂 hook。** ARM64 上它既是 `__NR_truncate` 也是 `__NR_supercall`；在这里读取 `arg0` 会让探针页被读入内存，检测器据此报出「发现 APatch 的鉴权密钥」（`Target call: 0→1, unexpected read`）。本版删除 45 与兼容槽位 92 的注册，截断保护改挂 `vfs_truncate()`，并且只读内核内存。`ctl0 status` 新增：

| 字段 | 含义 |
| --- | --- |
| `trunc=vfs` | `vfs_truncate()` 已挂上，45 号槽位未触碰 |
| `trunc=off` | 符号缺失或 hook 失败，`truncate(2)` 只受 open 与块层保护 |
| `trunc_denied` | 被 VFS 层拒绝的次数 |
| `trunc_miss` | `d_path()` 无法还原路径的次数（此时放行） |

`openat`/`openat2` 增加了与内核同序的入口校验：`O_PATH`、非法访问模式、缺 `O_DIRECTORY` 的 `__O_TMPFILE`、`openat2` 的 `usize > PAGE_SIZE` 均在内核 `getname()` 之前返回，因此不再读取用户路径。完整分析见[泄漏分析](../docs/LEAK-ANALYSIS.md)。

## 1.0.6 精确删除防护

`FX-Protext-v1.0.6.kpm` 是单个 ARM64 KPM，沿用 `1.0.5` 的分区和基带策略。**先卸载同名旧版，参数留空，开机后临时加载。** 本版尚未在真机验证。不要在手机上执行针对这些目录的删除测试。

请从 [GitHub Releases](https://github.com/fxnbwd/FX-Protext/releases) 获取成品和校验文件。下文的 `dist/` 表示本地发布目录，不随源码分发；历史文件名仅供对照。

| 删除目标 | 本规则的判定 |
| --- | --- |
| `/storage/emulated/0/`、`/sdcard/`、`/dev/input/` | 拒绝 |
| `/storage/emulated/0/dwonload/`、`/sdcard/Download/`、`/dev/input/event0` | 放行 |
| `/storage/emulated/00`、`/sdcard-copy`、`/dev/input2` | 放行 |

递归删除会先处理子项，因此在外部 `rm` 启动前检查参数，包括常见的 `toybox rm`、`busybox rm`、`toolbox rm`。不要求特定选项组合。多目标中有一个命中就拒绝整次调用，返回 `EACCES`。另检查直接删除目录项的请求。匹配区分大小写，忽略尾斜杠、重复斜杠和 `.` 分量，不用前缀匹配。相对路径或含 `..` 的路径仅在能解析、确认目标时拒绝。

**只保护这三个目录本身，不锁住内容。** 逐项删除子文件、通配符展开后的子项、程序内部自行遍历，均不能依赖此规则保护。多调用工具仅检查可识别的外部调用，不解析 shell 文本。检查 `argv[0..255]`，单次字符串读取缓冲区为 512 字节。无法读取或截断的参数、无文件名的 `execveat`、非 `AT_FDCWD` 目录描述符下的相对 `unlinkat` 不保证命中。

加载日志或 `ctl0 status` 中的 `rm` 独立于分区 `profile` 和 `scope`。早期嵌入也尝试注册，缺少可选入口不会关闭原有分区保护。

| 状态 | 含义 |
| --- | --- |
| `rm=exact` | 检测到的系统调用表上，预期入口和相对路径解析接口均已就绪。仅原生表时 `rm_hooks=0x7`，含兼容表时 `0xff` |
| `rm=partial` | 缺少部分入口或路径解析接口，不能假定递归删除一定会被拦截 |
| `rm=entry-only` | 只能检查直接删除目录项，无法在外部 `rm` 启动前阻止递归删除 |
| `rm=off` | 未注册删除入口 |

`rm_hooks` 从低位到高位依次为原生 `execve`、`execveat`、`unlinkat`，兼容 `execve`、`execveat`、`unlinkat`、`unlink`、`rmdir`。`ctl0 status` 中 `rm_denied` 单独统计命中次数，也计入总 `denied`。用 [check-load.sh](check-load.sh) 可只读查看加载时的状态，不必试删。

## 1.0.5 直接拦截版

`dist/FX-Protext-v1.0.5.kpm` 是单个 ARM64 KPM。先卸载同名旧版，清空管理器保存的所有参数，再选这个文件。**加载成功即拦截，无需另行启用。** 不提供仅观察、手动选机型或其他开关；任何非空加载参数都会被拒绝，包括旧版的 `mode=enforce`。只保留 `ctl0 status` 查询。

**首次请在正常开机、SIM 和移动数据正常时临时加载。** 先确认管理器能卸载。不要用真分区试写，不要为验证识卡而直接嵌入。若通信异常，停用并卸载。用户已反馈 `1.0.5` 在一加 13 上加载、嵌入、拦截、识卡及开机正常。以下分区策略也适用于 `1.0.6`，不代表新版已经真机验证。

| 日志或状态 | 实际防护 |
| --- | --- |
| `profile=standard` | 识别为普通机型。沿用 `1.0.0` 的设备路径和块层规则，不读取 BTF；可选入口依内核实际支持情况注册 |
| `profile=oplus-b` | 一加 13 或 `ossi` 候选设备，B 槽及动态预检通过。保留块层拦截，仅对下文列出的六个分区，按服务域、节点标签、设备和操作类型复核基带请求 |
| `profile=paths` | 早期嵌入、信息不完整或兼容性检查失败。仅拦截匹配的路径操作，保留非启动目标的普通读写打开；不注册全局块层入口 |

这些字段是结果，不是用户选项。`mode=enforce` 固定表示拦截。`scope=all-block` 表示已经注册块写入口，`scope=block-paths` 表示普通机型的块写入口不可用、仍检查设备族的写打开，`scope=paths` 表示下述有限路径检查。`ioctl=on` 表示原生块 ioctl 入口已注册，`compat-only` 表示只有兼容入口，`off` 表示两者均无。以 `hooks` 位图确认其他入口。

**早期嵌入的边界：** 默认 `pre-kernel-init`、`post-fs-data` 及未知事件不读机型文件，直接执行路径检查。对 `/dev/block/` 下的 15 个启动分区名称拦截写打开，包括普通读写打开；对常见设备路径还会拦截只写打开、创建、截断和追加。已有文件描述符、未匹配路径及块 ioctl 不在该范围内。**本次加载会一直保持这一范围，开机后不会自动升级。** 更早的 `paging-init` 不支持。必需的 `openat` 入口注册失败会明确返回加载失败。

在 `load-file` 或以 `boot-completed` 为初始加载事件时，模块检查可读的静态机型属性。`ossi` 不是零售型号，仅触发进一步核验。基带兼容规则要求活动 B 槽、Linux 6.1 或更新、内置 BTF 接口和布局匹配、SELinux 上下文可往返转换、六个真实分区名称和设备号匹配，以及所需块层入口齐全。不锁定 `6.6.163` 或某一份 BTF 摘要。`load-file` 本身不保证开机已完成。

`profile=paths` 时，`reason=early` 表示早期或未知事件；`identity`、`metadata`、`slot` 分别表示机型缺失、信息冲突或不完整、无法确认 B 槽；`layout`、`radio`、`hooks` 分别对应内核布局或接口、基带预检、块层入口不满足要求。遇到问题可用 [check-load.sh](check-load.sh) 只读查看加载日志，见[排查加载失败](#排查加载失败)。

## 旧版与 SIM 兼容性

**若嵌入后手机不识别 SIM，卸载重启后恢复，先保持卸载。不要重新嵌入原版来复现。**
`1.0.0` 的空参数策略会拒绝系统服务对块设备的读写打开和已有文件描述符的写入。
这可能干扰基带存储；没有故障当次的日志，不能确定具体服务或分区。

| 版本 | 空参数策略 | 防护范围 |
| --- | --- | --- |
| `1.0.0` 原版 | `mode=enforce;scope=all-block;ioctl=on` | 匹配设备族，并尝试注册全局块写、分配和块 ioctl 入口 |
| `1.0.1-targets` 兼容测试版 | `mode=enforce;scope=targets;ioctl=off` | 只按 `/dev/block/` 下的启动分区末段名称检查写打开和截断，不注册全局块层入口 |
| `1.0.2-rmt` 基带专用测试版 | `mode=enforce;scope=all-block;ioctl=on` | 保留全块检查，仅对指定 SELinux 域、设备标签和实际分区的普通读写设置例外 |
| `1.0.3-universal` 动态适配测试版 | `mode=observe;scope=all-block` | 默认只计数。全块模式在加载时解析 BTF，拦截须明确选择基带配置；可另选启动分区路径防护 |
| `1.0.4-hybrid` 混合测试版 | `mode=enforce;scope=all-block;ioctl=on` | 普通设备使用原版规则；一加 13 需要确认 B 槽并通过基带预检。两者均仅接受 `load-file` |

`1.0.1-targets` 兼容版只匹配 `boot`、`init_boot`、`vendor_boot`、`dtbo`、`vbmeta` 及其 `_a`、`_b` 后缀，共 15 个名称。
它不保护其他分区、数字编号设备节点、未匹配别名或已经打开的可写描述符，也不拦截块 ioctl。
以上版本内部名相同，不能同时加载。兼容版不需要助手，清空旧参数；仅接受 `mode=observe`、
`mode=enforce`、`scope=targets` 和 `ioctl=off`，其他非空参数会拒绝加载。
此版本只完成模拟验证。需要测试时仅在开机后临时加载，确认管理器可以卸载，检查识卡和移动数据。
临时加载正常不等于嵌入启动正常。

## 1.0.4-hybrid 混合测试版

文件：`dist/FX-Protext-v1.0.4-hybrid.kpm`。一个 ARM64 KPM，无助手。**只在系统已正常开机、SIM 和移动数据均正常后临时加载，不嵌入，不开机自启。** `load-file` 不能证明启动已完成。卸载旧版并清除旧版参数；首次在管理器参数栏填 `mode=observe`，留空会直接启用拦截。

| `ctl0 status` | 含义 |
| --- | --- |
| `profile=standard btf=unused`（字段顺序不限） | 普通机型，使用 `1.0.0` 的默认全块规则，不加载基带接口。`hooks` 反映可用入口，原版误拦系统服务的风险仍存在 |
| `profile=oneplus13-b btf=dynamic` | 一加 13，已选 B 槽兼容规则。仅允许下文六个分区中符合服务域、设备身份、标签及普通读写条件的基带请求，其他进程和破坏性操作无例外 |
| `profile=unresolved` | 没有识别出机型，仅观察。没有指定配置时拒绝启用拦截 |

`selection=auto` 表示自动判断。模块读取 product、odm、vendor、system 下可打开的 `build.prop`，不使用内核小版本判定机型。候选值为 `PJZ110`、`CPH2649`、`CPH2653`、`CPH2655`、`OnePlus 13` 或 `OnePlus13`，不按 `13` 前缀匹配。静态文件可能与运行时 `getprop` 不同，厂商定制值或未收录别名可能被归入普通机型。**一加 13 显示 `standard` 时不要开拦截。**

一加 13 分支读取 `/proc/bootconfig` 和 `/proc/cmdline` 中的活动槽位，需要 B 槽、Linux 6.1 及以上、兼容的内置 BTF、必要接口与下文的六分区预检。型号类别冲突、已打开的元数据读取失败、A 槽、槽位无法确认、预检或必需入口注册失败时拒绝加载，不回退到原版。加载失败时没有本模块的防护。此分支不接受 `targets=`、`scope=targets` 或 `ioctl=off`。

型号缺失时，只有独立核实设备型号后才可手动选择 `profile=standard`（非一加 13）或 `profile=oneplus13-b`（一加 13），都可与 `mode=observe` 用分号连接。手动配置不覆盖已识别的冲突，仍然要求一加 13 的 B 槽及预检，状态为 `selection=manual`。不沿用 `1.0.3` 的 `profile=oplus-b`。

先核对[正常状态的只读快照](COMPATIBILITY.md#基带快照核对)和 `ctl0 status`。`mode=observe` 只计数，一加 13 重点看 `rmt_write`、`rmt_miss`、`sid_unknown`。误判、异常计数或通信异常时卸载。没有访问记录不代表已验证。不要通过写入真实分区或重新嵌入来验证。临时加载无法证明故障启动时的识卡问题已解决。

## 排查加载失败

`1.0.5` 和 `1.0.6` 显示 `leave arguments empty` 时，清除管理器保留的旧参数。`1.0.4` 拒绝非 `load-file` 事件，`mode=observe` 也不会跳过一加 13 的兼容性预检。管理器只显示加载失败时，优先在本次启动内用 root 终端运行 [check-load.sh](check-load.sh)。无需重新加载模块、重启、移动 KPM 或写入设备节点。假设脚本在手机的 Download 目录：

```sh
su
sh /sdcard/Download/check-load.sh
```

脚本只输出筛选过的日志、型号、槽位、启动完成状态和环境信息。`loader=unscoped` 是加载器未注明模块名的错误，需要与前后记录一起判断。`load_log=no_matching_record` 表示两个日志来源都没有可读的匹配记录，不代表模块未尝试加载。`btf_file=readable` 仅表示终端能读到文件，不代表 KPM 已通过内置 BTF 检查。请同时记录使用的管理器、版本和加载参数，不要提供完整日志、设备序列号或密钥。

## 1.0.3-universal 动态适配测试版

文件：`dist/FX-Protext-v1.0.3-universal.kpm`。单个 ARM64 KPM，无需启动助手。仅在手机正常开机、识卡和移动数据正常后，使用支持 KPM 的管理器临时加载。**不要嵌入或设置开机加载。** 只接受 `load-file` 事件；某些管理器的自动任务也可能使用该事件，它本身不证明开机已完成。

| 管理器参数 | 实际行为 |
| --- | --- |
| 留空或 `mode=observe` | 仅观察全块规则，未启用拦截，未执行 OPlus 配置预检 |
| `mode=observe;profile=oplus-b` | 在同一套全块规则下执行 OPlus 配置预检，仍不拒绝请求 |
| `mode=enforce;scope=targets` | 仅拦截上面的 15 个启动分区名称匹配的路径，不需要 BTF，不检查全局块写或 ioctl |
| `mode=enforce;profile=oplus-b` | 全块拦截，仅适用于下节的六分区、服务域与节点标签均已核实的 B 槽设备 |

全块模式要求 Linux 6.1 或更新、兼容的内置 BTF 和所需入口。单独的 `mode=enforce`、重复设置、`ioctl=off` 或 `scope=targets` 与基带配置混用均被拒绝。检查失败不会自动改为路径防护。

`profile=oplus-b` 是使用者对当前配置的确认，**不会自动识别活动槽位**。先用[快照核对](COMPATIBILITY.md#基带快照核对)确认当前为 B 槽、SELinux Enforcing、服务与六个分区匹配。模块预检核对 SELinux 上下文能否往返转换，并通过 `/dev/block/by-name/` 检查实际分区名及设备号；它不能确认服务当前是否运行。访问时再检查实际服务域、设备标签和设备号。切换槽位或更新系统后须重新核实。

先在观察模式看 `ctl0 status` 的 `mode`、`scope`、`btf`、`profile`、`rmt_miss` 和 `sid_unknown`。`sid_unknown` 统计主体或节点 SID 缺失、上下文转换失败的次数，并非按请求去重。若有异常计数、识卡或移动数据异常，停止测试并卸载。计数为零不能证明无误拦。不要向真实分区写入测试。

## 1.0.2-rmt 基带专用测试版

这是单个 KPM，不依赖启动助手。设备正常识卡时的只读快照显示，`u:r:vendor_rmt_storage:s0`
以读写方式打开下列六个分区。它们不是给所有 root 进程开放的白名单。旧日志中
`/boot/modem_fs2` 写入被拒是排查线索，尚不能证明本次开机不识卡完全由它导致。

| 实际分区名 | 节点 SELinux 类型 |
| --- | --- |
| `modemst1`、`modemst2`、`fsg`、`fsc`、`oplusdycnvbk` | `vendor_modem_efs_partition_device` |
| `oplusstanvbk_b` | `vendor_custom_ab_block_device` |

- 只针对已核验的 ARM64 6.6.163 内核和当前 B 槽配置。加载时比对内核 BTF 的完整 SHA-256，
  必需接口、块层入口或 BTF 不匹配则拒绝加载，不回退到原版。**不自动检测槽位**，切换到 A 槽、
  变更 SELinux 策略或升级内核后需重新核实，不能当作通用版。
- 普通 `O_RDWR` 候选请求在 `blkdev_open` 核实设备号、分区号、分区名及标签；实际写入时
  再核实当前服务和已打开设备。其他进程仍走原有规则。`modem`、`modem_a/b`、`oplusstanvbk_a`、
  整盘均无例外。截断、创建、追加、`fallocate` 及原版列出的破坏性块 ioctl 不在例外内。
- 首次只在已正常开机的手机上临时加载，建议指定 `mode=observe`（仅计数，没有拦截），
  确认管理器能卸载。不要直接嵌入或设置开机加载。专用版仅接受 `mode=observe`、
  `mode=enforce`、`scope=all-block`、`ioctl=on`，不接受自定义例外。
- `ctl0 status` 新增 `rmt_open`、`rmt_write`、`rmt_miss`，分别是允许通过的打开、写入和
  基带服务在块打开或写入复核时未匹配的次数，不代表底层 I/O 成功。临时加载前已打开的
  设备可能只有 `rmt_write` 增加。若 `rmt_miss` 增加或识卡异常，停止测试，不转拦截或嵌入。
  **`rmt_miss=0` 不能排除误拦。** 模拟中，主体 SID 为零或无法转换时，请求可能被原规则拒绝，
  但尚未识别为基带服务，因此不计入 `rmt_miss`。
  `check-rmt.sh` 可在已获授权的 root 终端只读核对候选设备及当前打开状态，脚本不随 KPM 运行。

## 动态适配研究

针对 `1.0.0` 全块防护与基带存储冲突的问题，新增了独立的 BTF 检查器和基带快照核对工具。
运行 `make -C kpm_v73 check-offline` 可在 Linux 主机上复测这两项，不需要连接手机或构建 KPM。
另有 `check-replay` 用 ARM64 用户态模拟复用专用版的防护判断。GKI 6.1、6.6 和原设备的布局回放通过，不代表 KPM 在这些内核上已通过真机验证。
见[样本结果、依赖和判读方式](COMPATIBILITY.md)。前三个版本的加载条件和防护范围保持不变。

## 管理器复测

加载器按内部名称识别模块。请先取消旧版的开机加载并卸载旧版，确认列表中没有
`fxg-kill-dd` 或 `多项防格`，再临时加载 `FX-Protext`。

1. 先备份重要数据，确认能停用模块。首次复测只用 KPM 页面的临时加载功能，先不要设置开机加载。
   直接选新版 `.kpm` 即可，不需要固定到 `/data/local/tmp`，也不检查普通模块目录。
2. `1.0.5`、`1.0.6` 参数栏保持空白。拦截可能阻止 OTA、挂载维护或恢复操作。
3. 查看管理器的已加载列表或运行 `ctl0 status`。在已获授权的终端里也可在尝试后立即只读查看：

```sh
su
dmesg | grep -Ei 'FX-Protext|loaded version=|unknown symbol|load_module|load kpm|KP E|reloc' | tail -n 60
```

`loaded version=` 说明模块完成了初始化。新版应显示 `version=1.0.6`、`mode=enforce`，再核对 `profile`、`scope`、`rm` 和 `rm_hooks`。
`loading module` 或列出 `.kpm.init` 只说明加载器读到了文件。
`hooks` 是十六进制位图，只有被置位的入口注册成功；不能凭 `ioctl=on` 或 `scope=all-block` 推断所有路径均生效。
常用位：`0x2` 为 `openat`，`0x10`/`0x200` 为原生/兼容 `openat2`，`0x400` 为块写，
`0x800`/`0x1000` 为原生/兼容块 ioctl，`0x2000` 为块 `fallocate`，`0x4000` 为专用版 `blkdev_open`。
**不要在真实分区上写入或回滚字节来测试。** 下方的模拟测试不打开设备节点。

## 原版的保护范围

- 默认 `scope=all-block;ioctl=on`，在写打开入口匹配常见块设备族：`/dev/block/`、
  `mmcblk*`、`sd*`、`nvme*`、`dm-*`、`mapper/*`、`mtd*`、`ubi*`、`loop*` 和 `ram*`。
  因此 `dd`、`cat >`、`tee`、静态 busybox 或自己发 syscall 都不能靠换命令名绕过。
- `openat` 为必需入口。`openat2` 需同时确认内核实现和检查用户地址的拷贝函数可用。
  仅当能确认独立的 compat 调用表时才尝试注册 32 位系统调用。缺失的可选入口不会置位。
- 在符号可解析时额外 hook `blkdev_write_iter`、`blkdev_fallocate` 和
  块 ioctl 文件操作（5.16 前 `block_ioctl`，其后 `blkdev_ioctl`，兼容入口 `compat_blkdev_ioctl`）。
  这层是在路径解析之后工作的，能覆盖相对路径、
  厂商别名和已经拿到可写 fd 后的块设备写操作。
- 默认拒绝 `BLKROSET`、`BLKRRPART`、`BLKDISCARD`、`BLKSECDISCARD`、`BLKZEROOUT`、
  `BLKPG` 等破坏性块 ioctl；`observe` 模式只计数。
- `scope=targets` 只检查 `/dev/block/` 下的路径，不注册块层入口。默认精确匹配：`boot[_a|_b]`、`init_boot[_a|_b]`、
  `vendor_boot[_a|_b]`、`dtbo[_a|_b]`、`vbmeta[_a|_b]`。也可以用 `targets=` 覆盖名单。
- `observe` 模式只计数不拒绝；默认是 `enforce`。

## 明确边界

这是针对支持 KernelPatch runtime 的设备的内核 hook，不是跨所有厂商内核的通用签名驱动：

- `blkdev_write_iter`、`blkdev_fallocate`、`blkdev_ioctl` 是否存在且可 hook，取决于目标
  内核的符号导出、CFI/LTO 和 KernelPatch 版本；加载状态必须用 `ctl0 status` 的 `hooks=`
  实际确认。
- 父盘、未匹配的私有驱动 ioctl、`mmap` 脏页、内核内部 I/O，以及 recovery、fastboot、
  bootloader 不由这个 KPM 覆盖。
- 通过 `/dev` 路径的写打开由路径族规则兜底；没有路径、已经绕到父盘或由驱动自行提交的
  请求，需要目标设备专用的内核 hook 才能覆盖。
- KPM 是 ARM64 KernelPatch 运行时组件，不能声称适配全部内核。hook ABI、CFI/LTO、
  KernelPatch 版本和 SELinux 域必须先在目标机验证。

## 构建

需要与加载端匹配的 KernelPatch 源码树和 ARM64 交叉工具链。当前 WSL 已验证
`aarch64-linux-gnu-gcc`，官方示例同样使用可重定位 ELF 输出：

```sh
git clone https://github.com/bmax121/KernelPatch.git ../KernelPatch-sdk
git -C ../KernelPatch-sdk checkout --detach 78d3805bd3a6d62eb82a826f83489a479e72636d
make -B -C kpm_v73 \
  KP_DIR="$PWD/../KernelPatch-sdk" \
  TARGET_COMPILE=aarch64-linux-gnu-
file kpm_v73/FX-Protext-exact.kpm
readelf -h kpm_v73/FX-Protext-exact.kpm
readelf -S kpm_v73/FX-Protext-exact.kpm | grep -E 'kpm|rela|text|data'
```

默认目标和 `exact` 构建 `1.0.6`。`check-rm` 单测精确删除规则；`check-exact` 还验证普通设备、早期嵌入、动态兼容与失败回滚。保留 `direct` 和 `check-direct` 构建、验证 `1.0.5`。`original` 单独构建 `1.0.0`，输出 `FX-Protext.kpm`。历史构建目标用于回归，不是加载选项。

单独构建兼容版时使用 `make -B -C kpm_v73 boot-targets KP_DIR="$PWD/../KernelPatch-sdk" TARGET_COMPILE=aarch64-linux-gnu-`，
输出 `kpm_v73/FX-Protext-targets.kpm`。同一命令将 `boot-targets` 换为 `rmt` 可生成
`kpm_v73/FX-Protext-rmt.kpm`。`check` 验证 `1.0.6`、`1.0.5`、原版、兼容版和专用版。`universal` 单独构建 `kpm_v73/FX-Protext-universal.kpm`，`check-universal` 编译并验证动态适配版。
`hybrid` 构建 `kpm_v73/FX-Protext-hybrid.kpm`。`check-hybrid` 用同一成品分别运行原版策略和基带兼容测试，依赖与 `check-universal` 相同。

构建前必须确认 `KP_DIR` 对应加载端的 KPM ABI；不要拿不同 KernelPatch 版本的头文件和
runtime 混用。`.kpm`、`.o` 已加入[仓库根目录的 .gitignore](../.gitignore)，发布源码时不会把未验证的
二进制混进普通 ZIP。

## 模拟测试

本次使用 KernelPatch SDK `78d3805bd3a6d62eb82a826f83489a479e72636d`。
`check`、`check-exact` 和 `check-direct` 还需 `qemu-aarch64`、交叉工具链的静态 libc、支持 `-gbtf` 的主机 GCC 和 `objcopy`：

```sh
make -B -C kpm_v73 check KP_DIR="$PWD/../KernelPatch-sdk" \
  TARGET_COMPILE=aarch64-linux-gnu- CFLAGS="-O2 -Wall -Wextra -Werror"
```

检查 `strings` 按 ASCII 扫描时识别到的第一个名称是否为 `FX-Protext`。
将 `.kpm` 的导入与 Makefile 中的 `KPM_IMPORTS` 清单比对，发现未核对的符号即报错。
再直接将 `.kpm` 链接到用户态模拟运行时，验证加载失败、可选入口降级、拦截、观察、状态、
卸载和空参数重载。对照验证原版会拒绝模拟的 `modemst2` 读写打开，兼容版在模拟嵌入和
文件加载事件下不注册全局块层入口，放行基带路径并保留启动分区写打开检查。
专用版还验证 BTF 不匹配、缺少内核接口、注册失败回滚、六个已观测分区、错误标签、
设备号不一致、其他主体使用同一描述符、破坏性操作和观察计数。
模拟测试不能验证真机识卡、加载器、厂商内核 ABI 和实际拦截覆盖率。
