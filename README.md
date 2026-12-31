# mtk-cmdq-root

> **感谢抖音·夜澜清楼 提供思路**
> 
> **感谢抖音·鎏年碎影 提供测试**

> 制作人：抖音「智能化小安」

**一个纯本地的 MTK 提权 + Root 工具，作者仅将其用于卸载第三方白名单应用。**

**本项目仅为个人研究学习成果开源，二次开发或使用造成的一切后果与作者无关。**
**获取 Root 权限后可能影响系统运行，不建议用本工具更改系统设置、应用、功能或卸载系统应用；因使用本工具带来的影响与作者无关。**

**关于 CVE-2020-0069**

根据联发科公布的信息，这个漏洞允许本地攻击者到达任意物理地址实现内存读写，并进一步实现提权。受影响的模块是联发科的命令队列驱动程序（Command Queue driver，简称 CMDQ 驱动）。攻击者可以利用驱动上的 IOCTL 分配 DMA（Direct Memory Access）缓冲区，并向 DMA 硬件发送命令来实现物理地址的读写。

本方案基于以上漏洞场景，利用加固版 CMDQ 驱动白名单规则在硬件层面的交叉重叠拿到确定性本地 Root，用于卸载白名单应用。

作者仅用于卸载第三方白名单应用，不建议使用者卸载系统应用、更改系统设置或功能。
实测仅覆盖 **MT8666 平台**；如果想直接体验卸载功能，不必自己编译，可以到 **Releases** 下载 `WhitelistUninstall-*.apk` 安装到车机使用（Releases 也提供编译好的命令行程序 `mtk-cmdq-root`）。

---

## 一、白名单应用为什么卸不掉

部分定制车机（MTK 平台）卸载受保护应用时会提示 **"xxx is auth app,not allow delete!"**。原因是厂商在 Java/PMS 层加了卸载保护：不在卸载白名单内的应用直接被拒（回调码 `-7`）；还有更前置的硬拦截——用户限制 `-3`、禁卸名单 `-4`、设备管理器 `-2`，任何"加白"手段都绕不过。

更有甚者，这类固件上 `pm uninstall` 会永久阻塞等回调，每杀一次客户端就泄漏一个 `system_server` Binder 线程，漏满后会卡死整个包管理服务。

## 二、解决方案

**利用加固版 CMDQ 驱动白名单规则在硬件层面的交叉重叠拿到确定性本地 Root，使用两种方案实现卸载或清除应用：**

- **方案一**：把卸载请求变成白名单内的"合规"请求，让系统走一次正常卸载（首选方案，免重启）。
- **方案二**：直接删 `/data/app` + 清桌面图标，靠重启让 PMS 自我收敛（需要重启一次车机）。

## 三、漏洞原理

CVE-2020-0069 的公开利用（往数值寄存器 `MOVE` 任意值再写目标地址）在加固驱动上已被三条措施堵死：指令白名单 `cmdq_core_check_instr_valid`、任务先拷入驱动 DMA 缓冲再校验（TOCTOU 无效）、任意负错误统一映射成 `-EFAULT`。

突破口是白名单两处规则在**硬件执行层**的交叉重叠：

- 数值参数 `vr = 0x05`（R5 槽）在白名单数值栏允许列表内 → 可用合法 `READ` 把任意 32 位数值装入 `R5`；
- 地址参数 `af = 0x05` 也在白名单地址栏允许列表 `{0x05, 0x11, 0x13, 0x14, 0x16, 0x17}` 中，而硬件把 `af` 解析到**同一个 R5 槽**作为访问地址。

组合起来就是 100% 合法过白名单的任意物理读写（目标地址写进自己的 DMA 页 → `READ` 装入 `R5` → `READ/WRITE af=0x05` 访问 `[R5]`）。每条指令都在白名单内，**确定性成立，不赌时序**。

## 四、怎么实现提权

1. **自动识别 EXEC 布局**：不同固件的 ioctl 参数结构与字段偏移不同。对每个候选组合，在独立子进程执行一段**只写自己 DMA 页的 4 条安全指令**并读回验证标记——错偏移只会 `EFAULT`，不会写坏系统内存。结果缓存 `.layout`，也支持手动指定适配新固件。
2. **定位 `modprobe_path`**：从设备树 `memory/reg` 读 DRAM 范围，按 4KB 对齐搜 `"ARMd"` 内核镜像头；`modprobe_path` 走缓存 / `kallsyms` / 已核验静态偏移 / 物理扫描多路定位，字符串二次核对后才写入，成功后缓存偏移加速下次。
3. **临时覆盖 → 触发 modprobe → 拉起本机回环 root 服务 → 立即恢复原值**。不用 setuid 文件是因为 `/data` 带 `nosuid`；回环服务只绑 127.0.0.1（端口冲突自动在 32 个端口内顺延），随机令牌由发起用户预生成并仅其可读（0600），重启即消失，也可 `stop` 手动关闭。
        <img width="735" height="193" alt="5bb490d2-8b58-4bfe-ad9c-b3fd47cad9ea" src="https://github.com/user-attachments/assets/42654ef9-c959-4298-ae64-fbcbf54a3120" />



## 五、卸载方案

### 方案一：`uninstall <包名>`（首选方案，不重启车机）

临时满足厂商白名单校验，调用系统真实卸载接口：

1. 备份并临时替换 `/back_up/allow_uninstall/` 的 `publicKey.cert` 与 `whitelist.json`；
2. 用自生成 RSA-1024 密钥（非任何厂商私钥）对目标包名签名，自动适配两种固件验签格式：`SHA512withRSA` 直签包名 / `SHA256withRSA` 签 `white_list=<包名>`；
3. 内嵌 Java `U` 类直连 `IPackageManager.deletePackageVersioned`，绕开 `pm`；
4. 无论成败立即恢复原文件（内存备份原内容/权限/属主，原地写回保留 inode；另有 flock、`alarm(30)` 与信号兜底）。

成功后 PMS 正常注销并发标准卸载广播，图标消失，无需重启。覆盖白名单类拦截（`-7`）。

### 方案二：`remove <包名> [--reboot]`（重启一次）

覆盖前置拦截（`-3`/`-4`/`-2`）与跨固件白名单格式差异。不改 `packages.xml`（会被 PMS 内存回写覆盖），删文件后靠重启的启动扫描自动收敛：

1. 删 `/data/app/<pkg>` 与 `<pkg>-*` 目录。边界：精确目录名、`lstat` 真实目录、`realpath` 不出 `/data/app/`、`FTW_DEPTH|FTW_PHYS|FTW_MOUNT` 不跟软链不跨挂载。CLI 内置黑名单仅 5 个核心包（`android`、`com.android.systemui`、`com.android.packageinstaller`、`com.android.settings`、`com.android.shell`），**桌面/输入法/车控包需调用方自行避开**；
2. 删 `/data/data/<pkg>`、`/data/user_de/0/<pkg>`；
3. 内嵌 Java `F` 类清桌面 DB 的目标行与历史孤儿图标行：先备份 DB（含 `-wal`/`-shm`）、`forceStop` 桌面、按 `rowid` 精准删行。此步必须做——PMS 的 `AppDirObserver` 不处理删除事件，重启后包没了但桌面私有 DB 图标行还在，产生灰图标/空占位；
4. 默认提示手动重启，`--reboot` 自动重启。

### 集成

先 `uninstall`；失败时区分「提权失败」与「Root 已拿到但卸载被拒」，仅后者确认后走 `remove --reboot`（方案二同样需要 Root）。方案一回调码写日志供诊断。

## 六、适用条件

| 条件 | 说明 |
|---|---|
| 必要条件 | 可打开的 `/dev/mtk_cmdq`，驱动支持 `ALLOC` / `FREE` / `READ_ADDRESS_VALUE` / `EXEC` |
| 已实测平台 | 仅 MT8666 平台（内核 `4.4.146`，Android 9，SELinux `permissive`） |
| 未测试可尝试 | 其它带 `/dev/mtk_cmdq` 的平台（布局探测或手动指定通过即可），先跑 `selftest` 确认 |
| 已知边界 | R5 是 32 位槽，寻址覆盖 4GB 以下物理地址；SELinux `enforcing` 下可能被策略拦截（不做绕过承诺） |

## 七、编译

仅需 Android NDK（实测 r26d），零第三方依赖：

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk-r26d
bash build.sh          # 或 make NDK=/path/to/ndk
# 产物：build/mtk-cmdq-root
```

> 仓库已提交预生成的 `src/u_jar_blob.h`（内嵌 Java 的 dex 字节数组）。若修改 `src/java/` 下的 `U.java` / `F.java`，先运行 `python tools/build_jar.py --sdk /path/to/android-sdk` 重新生成再编译 C。

## 八、使用

```bash
adb push build/mtk-cmdq-root /data/local/tmp/
adb shell && cd /data/local/tmp && chmod 755 mtk-cmdq-root

./mtk-cmdq-root selftest              # 纯安全自检（只读写自己申请的 DMA 页）
./mtk-cmdq-root selftest --probe      # 换固件后强制重探布局
./mtk-cmdq-root                       # 交互式 root shell
./mtk-cmdq-root -c "id"               # 单条 root 命令

./mtk-cmdq-root uninstall com.example.app          # 方案一（不重启）
./mtk-cmdq-root remove com.example.app --reboot    # 方案二（兜底，自动重启）
./mtk-cmdq-root remove com.example.app             # 方案二（稍后手动重启）

./mtk-cmdq-root reboot                # 以 root sync 后重启设备
./mtk-cmdq-root -w /data/local/tmp/work -p 19001 uninstall com.example.app   # 自定义工作目录与端口
./mtk-cmdq-root --exec-ioctl 0x41f07803 -P 16 -B 24 selftest   # 手动指定 EXEC 参数
./mtk-cmdq-root stop                  # 关闭后台 root 服务并清理令牌
```

### 安全须知（重要，使用前必读）

> - **仅限卸载第三方白名单应用**：作者开发本工具仅用于卸载第三方白名单应用。**严禁用于卸载系统应用、更改系统设置或系统功能**——Root 权限足以改动整台设备，误删关键应用或误改设置可能导致黑屏、功能异常甚至无法开机。
> - **内置黑名单范围很小**：命令行内置黑名单只硬拦截 5 个系统包（`android`、`com.android.systemui`、`com.android.packageinstaller`、`com.android.settings`、`com.android.shell`），**不会自动识别和拦截桌面（Launcher）、输入法、语音及车控应用**。执行任何命令前请务必核对包名，切勿凭猜测操作。
> - **先备份再卸载**：`remove` 直接删除应用目录与数据，**删除后不可恢复**。操作前请自行备份目标 APK 与重要数据。工具只处理 `/data/app` 及应用数据目录，不直接改写受 AVB/dm-verity 保护的只读系统分区文件。
> - **重启即失效**：后台 Root 服务在设备重启后自动消失、无持久化残留，重启后设备回到未提权状态。如需提前关闭，执行 `./mtk-cmdq-root stop`。

## 九、目录结构

```
├── src/
│   ├── mtk_cmdq_root.c       # 核心源码（单文件 C：提权 + Root 守护 + 双方案卸载）
│   ├── u_jar_blob.h          # 预生成内嵌 Java dex jar 字节数组
│   └── java/com/diplay/aid/
│       ├── U.java            # 方案一：直连 deletePackageVersioned 的 Binder 调用
│       └── F.java            # 方案二：桌面图标/孤儿行备份清理
├── tools/build_jar.py        # 重编 Java 并确定性生成 u_jar_blob.h
├── build.sh / Makefile       # NDK 交叉编译
├── LICENSE / NOTICE / SECURITY.md  # Apache-2.0 许可证、第三方声明与安全政策
└── docs/
    └── 原理与接口说明.md     # ioctl、白名单规则、卸载链路细节
```

## 十、FAQ

1. **为什么不需要 `mount` remount？** `/data` 本来就是 `rw`，以前失败只是没 root。
2. **别的芯片型号能不能用？** 源码不做型号限制，按能力探测（见第六节），但目前仅实测过 MT8666 平台；先跑 `selftest`，它只碰自己的 DMA 页，安全。
3. **临时替换白名单文件安全吗？** 原文件内容与权限/属主在内存中备份（不落磁盘副本），替换窗口仅几百毫秒，写入前先白盒加解密往返自检、写完用 `public_decrypt` 核对公钥通过才调 AIDL，无论成败立即原地写回恢复，另有 flock、`alarm(30)`、信号处理多重兜底。

## 许可证

Apache License 2.0。第三方参考与自生成密钥声明见 [`NOTICE`](NOTICE)，安全政策见 [`SECURITY.md`](SECURITY.md)，详细原理见 [`docs/原理与接口说明.md`](docs/原理与接口说明.md)。

---

## 免责声明（中文）

1. **仅限授权使用**：本项目仅作为 Android/Linux 驱动安全研究与学习资料提供。使用者只能在自己拥有所有权或已获得明确授权的设备上运行。严禁用于未经授权的车辆、他人设备或任何违法用途。
2. **风险自负（按现状提供）**：本项目依据 Apache License 2.0 按「现状（AS IS）」提供，不附带任何明示或默示担保。使用者自行承担全部运行风险与后果，包括但不限于系统死机、内核崩溃、数据丢失、应用误删、无法开机、功能异常或保修失效；作者与贡献者不承担任何直接或间接损失。
3. **内核与文件操作风险**：涉及临时修改内核 `modprobe_path` 与删除应用目录，虽有自动恢复与路径边界等保护，但无法保证在所有固件或异常断电场景下绝对安全。操作前请备份数据与安装包。
4. **无后门与无持久化**：后台服务只绑回环、使用发起用户专属随机令牌鉴权，无远程后门，重启后失效。建议自行从源码编译。
5. **与厂商无关**：与 Google、MediaTek（联发科）及任何整车厂商无官方关联。绕过厂商保护可能违反保修条款，责任自负。
