# FX-Protext 动态适配研究

**结论：可以从内核 BTF 动态确定所需字段的位置，但不能从 BTF 推断哪些基带访问应当放行。**
研究目标是保留 `1.0.0` 的全块检查和破坏性块 ioctl 规则，同时避免误拦正常的基带存储读写。
`1.0.3-universal` 测试版已在 KPM 内实现动态字段解析，主机检查器与模块共用类型清单。没有把 `libbpf`、启动助手或新分区例外加入 KPM。
`1.0.2-rmt` 仍校验原设备的内核版本和完整 BTF 摘要；下表不是它的可刷机型列表。

## 六份样本的结果

偏移单位为字节，分别从 `struct file` 和 `struct block_device` 起算。匹配指所检查的字段、类型或函数原型满足当前模型，允许位置变化。

| BTF 样本 | `f_flags` | `bd_partno` | 字段检查 | 函数检查 | 结论 |
| --- | ---: | ---: | --- | --- | --- |
| 手机 ARM64 6.6.163 | 88 | 49 | 匹配 | 匹配 | 相关结构存在三份同名定义，所读字段一致 |
| AOSP ARM64 GKI 5.15 | 64 | 1000 | 匹配 | 不匹配 | 缺 `security_current_getsecid_subj`；`blkdev_ioctl` 为四参数 |
| AOSP ARM64 GKI 6.1 | 64 | 1008 | 匹配 | 匹配 | 10 个字段中有 5 个位置与手机不同，模拟回放通过 |
| AOSP ARM64 GKI 6.6 | 88 | 49 | 匹配 | 匹配 | 两份相关同名定义一致，完整 BTF 与手机不同 |
| AOSP ARM64 GKI 6.12 | 48 | 缺失 | 不匹配 | 匹配 | 不能按旧模型确认非整盘分区 |
| WSL2 x86_64 6.18.58.1 | 40 | 缺失 | 不匹配 | 不匹配 | 对照样本；另有 SELinux 和块设备接口变化 |

同一版本系列不同编译配置的结果可能不同。5.15 样本中另有三参数 `block_ioctl`，原版会按版本选择入口；
表中检查的是基带例外研究使用的接口组合，不代表原版一定无法加载。6.12 样本的 `blkdev_get_no_open`
仍是单参数，WSL 样本则是两个参数，不能把两者归成同一种新布局。缺失的 `bd_partno` 不用相邻字节或猜测的位掩码替代。

## 1.0.6 精确删除防护验证

`FX-Protext-exact.kpm` 与 `1.0.5` 使用相同的 12 个加载器导入符号。旧 `direct` 目标重建后与原 `1.0.5` 成品的 SHA-256 相同。用户反馈旧版在一加 13 上加载、嵌入、识卡、开机及写入拦截正常。**新版仅在 ARM64 用户态模拟器中验证，没有在手机上执行删除、试写分区或加载模块。**

| 验证内容 | 结果 |
| --- | --- |
| 三个目录本身及重复斜杠、`.`、可解析的相对路径和 `..` | 匹配时返回 `-EACCES`，多目标在执行前整体拒绝 |
| `dwonload`、`Download`、`event0`、相似名称、其他程序和未确认的相对路径 | 放行，不会因前缀相同而拒绝 |
| `rm`、Toybox、BusyBox、Toolbox，原生与兼容参数，直接删除请求 | 检查两种系统调用传参方式、32 位地址、边界与截断、读取失败及卸载重载 |
| 部分入口失败、缺少路径解析或用户参数读取接口 | 按实际入口报告 `partial`、`entry-only` 或 `off`；保留旧有分区策略 |
| 原分区回归 | 八种模拟内核版本、早期嵌入、原始 BTF 六份样本及合成样本的结果与下节一致；在兼容基带请求的同时验证了目录拒绝和子项放行 |

按下节命令将 `check-direct` 换为 `check-exact`，把 `mock` 改为 `.scratch/FX-Protext-exact.kpm.smoke` 即可复测。另可使用 `make -C kpm_v73 check-snapshot` 测试加载日志过滤。目录保护的[适用范围和状态判读](README.md#106-精确删除防护)与分区策略独立。

## 1.0.5 直接拦截版验证

`1.0.4` 的实机日志在 `model unavailable` 后返回 `-22`。运行时 `ro.product.model=PJZ110`，静态 product 和 vendor 属性却都只有 `ossi`，旧版没有进入 BTF 检查。`1.0.5` 不再要求手动选型；`ossi` 仅触发进一步检查，不能单独授予基带例外。

同一个 `FX-Protext-direct.kpm` 分别链接到两套 ARM64 用户态模拟器，测试实际回调的拒绝结果和卸载后的入口清理，不访问手机。普通机型与基带分支都没有加载参数。`1.0.0` 至 `1.0.4` 独立重建后的 SHA-256 均与各自原文件相同。

| 测试 | 结果 |
| --- | --- |
| 普通机型，模拟 4.19、5.4、5.10、5.15、5.16、6.1、6.6、6.12 | 设备写打开与块写返回 `-EACCES`，零 BTF 查询；仅 `openat` 可用时报告 `scope=block-paths ioctl=off` |
| 模拟默认嵌入及 `post-fs-data` | 不读取属性或 BTF，直接执行 `scope=paths`；覆盖 15 个启动名称、显式写入、创建、截断、追加及普通文件对照，模拟的基带普通读写打开可通过 |
| 双 `ossi` + bootconfig `_b`，无 cmdline 槽位 | 手机 6.6.163、GKI 6.1、GKI 6.6 的原始 BTF 均通过。六个分区的模拟请求分别复核服务和设备，错误标签及六种破坏性 ioctl 被拒绝 |
| 缺失或冲突的机型、槽位不符、接口缺失、预检或块层注册失败 | 保留路径拒绝，未残留块层入口；必需 `openat` 失败时拒绝加载 |
| GKI 5.15、GKI 6.12、WSL 及十种异常合成 BTF | 在模拟的基带候选设备上退回路径拦截；同一文件重载为普通机型后仍可拦截块写 |
| 非空旧参数、尝试切换为观察、`paging-init` | 拒绝；保留只读 `status` |

**默认早期嵌入不会在开机后自动升级到全块策略。** 这里只验证模拟的初始化、入口和策略，不代表已经在这些内核上加载，也未验证冷启动、SIM 或移动数据。实际范围详见[使用说明](README.md#105-直接拦截版)。

```sh
make -B -C kpm_v73 check-direct KP_DIR="$PWD/../KernelPatch-sdk" TARGET_COMPILE=aarch64-linux-gnu- CFLAGS="-O2 -Wall -Wextra -Werror"
mock=.scratch/FX-Protext-direct.kpm.smoke
qemu-aarch64 "$mock" phone < "$PHONE_BTF"
qemu-aarch64 "$mock" gki-6.1 < "$GKI61_BTF"
qemu-aarch64 "$mock" gki-6.6 < "$GKI66_BTF"
qemu-aarch64 "$mock" reject < "$GKI515_BTF"
qemu-aarch64 "$mock" reject < "$GKI612_BTF"
```

## 1.0.4-hybrid 成品验证

混合版使用同一份 ARM64 可重定位文件，在 QEMU 用户态分别链接两组模拟运行环境。构建只需 KernelPatch SDK 和交叉编译器；手机和 GKI 的 BTF 仅是测试输入，并不编入成品。旧版本单独重建后，`1.0.0` 至 `1.0.3` 四份成品的 SHA-256 与各自的原文件相同。

| 验证内容 | 结果 |
| --- | --- |
| 普通机型模拟 4.19、5.4、5.10、5.15、5.16、6.1、6.6、6.12 | 空参数全块拦截，BTF 查询次数为零；旧版可选入口、观察、卸载和重载测试通过 |
| 模拟型号及槽位 | 一加 13、13R、通用属性、冲突、文件读取失败、B 槽、A 槽、槽位缺失、手动确认及切换配置符合预期 |
| 模拟一加 13 B 槽 + 手机、GKI 6.1、GKI 6.6 原始 BTF | 三份通过；六个分区的普通读写、错误标签拒绝、破坏性 ioctl 拒绝及注册失败回滚通过 |
| GKI 5.15、GKI 6.12、WSL 原始 BTF，以及十种异常合成 BTF | 一加 13 分支拒绝，随后改成模拟普通机型仍能启用原版拦截 |

这些是接口和策略测试，不是在八个内核上加载 KPM。型号文件、启动参数、真实 SELinux 策略、可用符号、基带服务读写和加载器均需真机确认。**不支持嵌入，未验证 SIM 恢复。**

```sh
make -B -C kpm_v73 check-hybrid KP_DIR="$PWD/../KernelPatch-sdk" TARGET_COMPILE=aarch64-linux-gnu- CFLAGS="-O2 -Wall -Wextra -Werror"
mock=.scratch/FX-Protext-hybrid.kpm.smoke
qemu-aarch64 "$mock" phone < "$PHONE_BTF"
qemu-aarch64 "$mock" gki-6.1 < "$GKI61_BTF"
qemu-aarch64 "$mock" gki-6.6 < "$GKI66_BTF"
qemu-aarch64 "$mock" reject < "$GKI515_BTF"
qemu-aarch64 "$mock" reject < "$GKI612_BTF"
```

## 1.0.3-universal 成品验证

同一份 ARM64 KPM 链接到用户态模拟环境，直接使用手机 6.6.163、GKI 6.1 和 GKI 6.6 的原始 BTF。模块自行解析字段，模拟读取函数只检查请求的地址和大小，不再替换偏移。三份样本均通过。GKI 5.15、6.12 和 WSL 的 BTF 均被全块模式拒绝。这里的服务身份、设备元数据、入口注册和 I/O 仍是模拟数据，**没有真机加载、识卡或冷启动验证**。

全块模式仅接收内核内置的小端原始 BTF，最多 16 MiB、524288 条类型记录。该实现还校验相关字段对齐、偏移上限和相互重叠情况。主机报告里的两项 `candidate` 对普通观察可选，指定 `profile=oplus-b` 时必须匹配并可用。启动分区路径模式不依赖 BTF。具体限制见[模式说明](README.md#103-universal-动态适配测试版)。

在仓库根目录复测合成样本及本地已有的原始 BTF：

```sh
make -C kpm_v73 check-universal KP_DIR="$PWD/../KernelPatch-sdk" TARGET_COMPILE=aarch64-linux-gnu-
qemu-aarch64 .scratch/FX-Protext-universal.kpm.smoke phone < "$PHONE_BTF"
qemu-aarch64 .scratch/FX-Protext-universal.kpm.smoke gki-6.1 < "$GKI61_BTF"
qemu-aarch64 .scratch/FX-Protext-universal.kpm.smoke gki-6.6 < "$GKI66_BTF"
```

## 如何复测

在仓库根目录运行。需要 64 位 Linux、Python 3.8+、GNU Make、支持 `-gbtf` 的 GCC 和提供 `btf__add_btf` 的 libbpf 开发包。
本次使用 WSL、GCC 15 和 libbpf 1.6.3。只跑快照模拟可用 `make -C kpm_v73 check-snapshot`，无需 libbpf。

```sh
make -C kpm_v73 check-offline
```

`check-offline` 使用合成 BTF、普通文件和模拟命令，不访问手机。`btf-probe` 单独构建检查器。
有目标内核的原始 BTF 或带 `.BTF` 的 ELF 时，以下命令用环境变量 `BTF` 指定已有文件：

```sh
.scratch/kpm-btf-probe "$BTF"
sh tests/kpm_btf_matrix.sh "$BTF" /sys/kernel/btf/vmlinux
```

- 单文件检查器：退出码 `0` 表示字段与必需函数均匹配，`1` 表示不匹配，`2` 表示参数或解析错误。`radio_policy`、`runtime`、`embedded_boot` 始终标为 `unverified`。
- 批量回归：先执行同一个检查器，再用 SHA-256 选择[已知样本的测试期望](../tests/kpm_btf_matrix.sh)。`PASS regression` 表示结果符合预期，包括正确拒绝；新样本显示 `UNBASELINED` 并保留其检查结果。测试不下载镜像，原始样本不随仓库分发。
- `layout` 检查小端、8 字节指针和 10 个字段。逐份核对同名结构中所需字段的类型、字节位置、边界和数组长度。字段缺失、位域、类型不符或相关偏移冲突均拒绝。
- `functions` 检查 13 个接口的返回类型、参数数量、指针层级及整数宽度和符号。保守要求兼容 ioctl 原型。两项 `candidate` 仅供研究，不参与通过判定。

## 1.0.2-rmt 跨布局回放

GKI 6.1、GKI 6.6 和手机 6.6.163 的 BTF 均通过回放。三份样本只对应两套相关布局：手机与 GKI 6.6 的 10 个字段位置相同。
差异在 `file.f_flags`、`file.f_inode`、`block_device.bd_partno`、`block_device.bd_dev` 和 `block_device.bd_meta_info`。

[测试对象](../tests/kpm_rmt_layout.h)按 `bpftool btf dump ... format raw` 独立核对的偏移构造。
[回放脚本](../tests/kpm_rmt_replay.sh)先要求字段和函数均匹配，再把检查器输出的字段名和偏移传给 ARM64 用户态测试。
模拟读取函数把原专用版请求的地址对应到同一字段，再按检查器给出的位置读取。缺字段、重复、偏移不符或读取宽度异常均使测试失败。
故意互换 6.1 和 6.6 样本时，两次都在解释模拟指针之前发现 `file.f_flags` 位置不符。

**这验证的是将布局转换与防护判断分开之后，既有判断能否复用。** 参与判断的是 `1.0.2-rmt` 中以 `1.0.0` 为基础的规则；加载时的内核版本、BTF 摘要和接口仍由测试桩模拟。没有在 6.1 内核上加载专用版，也没有将手机的基带配置认定为 GKI 的通用配置。

| 每份通过回放的样本 | 模拟结果 |
| --- | --- |
| 已知服务、正确标签、六个 B 槽配置中的分区 | 六次普通读写打开和六次写入复核均通过 |
| 不匹配的标签、缺失的设备身份、整盘、错误分区、设备号不一致 | 不授予基带例外 |
| 六种破坏性 ioctl、原生与兼容入口 | 12 次均拒绝；只读查询放行，`fallocate` 拒绝 |
| 打开时 6 处、写入时 10 处逐字段模拟读取失败 | 16 次均拒绝，后续正常请求通过；每次调用后模拟引用和上下文余额均为零 |
| 主体 SID 为零或无法转换 | 路径写打开和写入被拒，`rmt_miss` 仍为零 |

额外需要 [KPM 模拟测试环境](README.md#模拟测试)。`check-replay` 先跑原固定布局，再用两份合成布局验证回放和错配拒绝。以下环境变量指向本地已有样本；`gki-6.1`、`gki-6.6` 是预期布局名称，不参与检查器的字段查找。

```sh
make -C kpm_v73 check-replay KP_DIR="$PWD/../KernelPatch-sdk" TARGET_COMPILE=aarch64-linux-gnu-
sh tests/kpm_rmt_replay.sh gki-6.1 "$GKI61_BTF" gki-6.6 "$GKI66_BTF" gki-6.6 "$PHONE_BTF"
```

## 基带快照核对

已有新版 [check-rmt.sh](check-rmt.sh) 的纯文本输出时，在主机上运行：

```sh
python3 kpm_v73/review_rmt.py < "$SNAPSHOT"
```

[核对工具](review_rmt.py)按原设备 B 槽的六个分区检查单份快照，分别比较服务域、实际分区、节点和已打开描述符的标签、设备号及可见的八进制 `flags`。它不合并不同进程或不同时间的记录。`fdinfo` 只能显示当前标志，不能还原打开时已经清除的标志。

- `0` / `snapshot=consistent`：可见记录与参考配置一致。不是加载许可，不能证明内核兼容、冷启动正常或 SIM 可用。
- `1` / `snapshot=needs_review`：逐行列出差异或缺失项。旧快照缺 `flags` 也会报告；未观察到描述符不等于服务从未访问过该分区。
- `2` / `snapshot=invalid`：格式错误、设备归属有歧义、多个服务记录等，不能按单份参考配置比较。

`check-snapshot` 在普通文件上模拟完整 B 槽记录、槽位冲突、错误标签、异常打开标志、多服务及截断输入。此次使用 `sh` 和 `mksh` 均通过；没有采集新的真机快照。

## 识卡风险和下一步

1. **运行时。** BTF 不能证明目标是 ARM64、函数可供 KPM 调用、入口已注册或对象仍有效。真实加载前还需确认运行时 ABI、块设备引用的获取和释放、已打开文件的映射对象及并发变化。模拟中的引用平衡不能代替真机验证。
2. **基带策略。** [check-rmt.sh](check-rmt.sh) 仅采集正常开机后的可见元数据。`slot` 来自两个启动属性，冲突报 `conflict`；`partname_match` 比对分区名，`context_match` 单独比对设备标签。`domain_match` 比对服务域，不能用进程名或 UID 替代。按设备号关联实际打开的描述符后，再独立检查其节点标签。`unmatched_block_fds` 只统计未关联的可见块设备描述符，不披露其路径。
3. **启动时序。** `1.0.2-rmt` 的 ARM64 模拟显示，即使访问对象符合规则，主体 SID 为零或上下文转换失败时，原规则仍可能拒绝请求，且 `rmt_miss` 保持为零。此结果说明计数器的局限，不能据此认定本次不识卡的根因。开机后观察不到早期请求，也无法验证冷启动。

下一步需要对照其他厂商、槽位和服务的正常运行快照，以及已有故障启动日志中的访问时序。只有正常开机后的快照时，仍不能推断故障当次被拒的具体请求。
不因字段匹配就扩大例外，不把 A 槽视为已验证。`1.0.5` 在资料不足时报告有限路径防护和具体原因，不能将其视作已通过全块预检。
**发生过不识卡的设备不要重新嵌入旧版复现，也不要写真实分区测试。**
