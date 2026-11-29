# CatCloud 系统架构与性能治理指南

本文档面向开发者与高级用户，阐述猫猫云梯（CatCloud）的三层解耦架构、持久化与便携隔离机制、三态内存预算、三级热加载、零僵尸进程回收以及安全自更新设计。

---

## 1. 三层解耦架构

CatCloud 采用 **转发引擎 × 智能控制大脑 × 轻量可销毁界面** 三层严格解耦设计，将所有状态管理、配置编译、测速编排、脱敏与平台抽象收敛在零 GUI 依赖的纯 Rust 核心库中：

```text
+-------------------------------------------------------------------+
|  Layer 3: Presentation Shells (可完全销毁 / 按需运行)                |
|  +-----------------------------+   +---------------------------+  |
|  | src-tauri + ui/ (React 19)  |   | crates/catcloud-cli       |  |
|  | - 主窗口 (关窗即 destroy)     |   | - 独立无头二进制 `catcloud` |  |
|  | - 悬浮胶囊 (独立轻量入口)     |   | - Linux 零 GTK/WebKit 依赖 |  |
|  | - 预烘焙多态系统托盘          |   | - 全命令 `--json` 机器接口  |  |
|  +--------------+--------------+   +-------------+-------------+  |
+-----------------|--------------------------------|----------------+
                  | Tauri IPC / Events             | Direct Rust API
                  v                                v
+-------------------------------------------------------------------+
|  Layer 2: Intelligent Control Brain (crates/catcloud-core)        |
|  - paths (便携/cli 向上寻址/原子写) / config (schema v2)            |
|  - storage (SQLite WAL 6 表 / 事务合并与原位更新)                   |
|  - sanitize (全链路统一脱敏器：日志、CLI、YAML、节点与中转复用)       |
|  - share_bundle (catcloud-share/v1 可勾选 .zip 安全导入导出)        |
|  - subscription (多格式解析 / 只读迁移 / 1->2->3 捕捉 / Adapter)    |
|  - preaccel (国内提速 mmrelay/v1 / 空 SNI / 防环 / 全局提速 / 校园网)|
|  - probe (隔离临时测速核 / 三档漏斗 / 9 内置 + 自定义探针注册表)      |
|  - strategy (无 eval AST 公式 / 4 模式 / 3 选 1 兜底与滞回回切)     |
|  - core_adapter (CoreAdapter / Mihomo 编译 / 端口防撞 / L1-L3 热载) |
|  - platform (Win / macOS / Linux 系统代理、守护、自启、UWP)         |
|  - process_guard (JobGuard / 三路逃逸自重启 / 按 data_dir 单实例锁)  |
|  - updater (HTTPS 白名单 / SHA256SUMS / 便携版同卷换轨与回滚)       |
|  - agent_docs (8 篇多语言随装权威手册树，zh-CN/en/ja/ru 幂等同步)    |
+---------------------------------+---------------------------------+
                                  | Bearer Auth REST / NDJSON Streams
                                  | + Child Process Supervision
                                  v
+-------------------------------------------------------------------+
|  Layer 1: Forwarding Engine (External Mihomo Core Binary)         |
|  - 主转发核心 (Auto GOMEMLIMIT 40/56/88 MiB + GOGC=25 + madvdontneed)|
|  - 临时沙箱测速核 (仅 127.0.0.1 / 无 TUN / redir-host / 32 MiB)    |
+-------------------------------------------------------------------+
```

### Cargo Workspace 布局

```text
CatCloud/
├── Cargo.toml                  # Workspace 根配置 (opt-level="s", lto="thin", strip="symbols")
├── rust-toolchain.toml         # stable 工具链声明 (MSRV 1.92+, Edition 2024)
├── package.json                # 单根前端与 Tauri CLI 编排 (pnpm 10.30.3)
├── crates/
│   ├── catcloud-core/          # 零 GUI 纯 Rust 业务核心
│   ├── catcloud-cli/           # 独立无头 CLI 二进制 (`catcloud`)
│   └── catcloud-service/       # Windows 一次性授权 TUN 提权助手服务 (`catcloud-service.exe`)
├── src-tauri/                  # Tauri v2 桌面壳（生命周期、托盘、快捷键、IPC）
├── ui/                         # 极轻 React 19 + Vite 7 + Tailwind CSS v4 前端（含轻量 i18n）
├── scripts/
│   ├── ci/                     # 公开仓脱敏门禁脚本
│   └── release/                # 官方 Mihomo 拉取、跨平台 Staging 与 latest.json 生成
└── docs/                       # 公开技术文档
```

### 外挂 Mihomo 内核解析优先级

为确保主程序与转发内核松耦合且支持免重启热替换，内核解析器按如下优先级查找 `mihomo`（Windows 为 `mihomo.exe`）：

1. 用户自定义显式路径（`config.json` 中 `core_runtime.custom_binary_path`）
2. 数据目录热替换内核（`<data_dir>/bin/mihomo(.exe)`，最高常规优先级）
3. 随包内置官方校验内核（`<exe_dir>/resources/bin/mihomo(.exe)`；当位于便携版 `cli/` 子目录时同步追加 `<parent>/resources/bin/mihomo(.exe)`，以及 macOS `.app` / Linux 系统包路径）
4. 缺失兜底指引（提供官方版本、SHA-256 校验与一键下载引导）

---

## 2. 三态内存硬预算与性能治理

CatCloud 严格区分三种桌面运行形态的内存口径，避免将「仅隐藏窗口的常驻 WebView」与「真正释放渲染进程的无窗托盘态」混淆：

| 运行形态 | 内存硬预算（总 Working Set） | CPU / GPU 目标 | 关键落地机制 |
|---|---|---|---|
| **纯无窗托盘省内存态** | **`<= 70 MB`**（Rust 大脑 `<= 20 MB` + Mihomo `<= 50 MB` + WebView `0 MB`） | 空载 CPU `< 0.3%`，GPU `0%` | 关闭主窗口（且悬浮胶囊未开启）时拦截关闭事件并调用异步 `WebviewWindow::destroy()` 彻底销毁 WebView2 进程树；托盘唤醒通过 `WebviewWindowBuilder::from_config` 异步重建（目标 `< 600 ms`，冷启动 `< 1.2 s`），并附带 `220 ms` 销毁冷却防 Windows `EBWebView` 用户目录锁竞争。 |
| **仅悬浮胶囊开启态** | **`<= 165 MB`** | 低占用 | 悬浮胶囊使用独立极简入口 `index.html#capsule`（300×64 透明无边框），仅承载核心状态与快捷切点；关闭胶囊即 `destroy()` 回落至 `<= 70 MB`。 |
| **完整主窗含动效态** | **`< 260 MB`**（优化目标 `< 220 MB`） | 稳态 CPU `< 1.5%` | 零 MUI / AntD / ECharts 依赖；10 分钟波形采用定长 `300` 点 `Float64Array` 环形缓冲与纯原生单 `<path>` SVG；前端仅同步内嵌简体中文词条，其余语言动态懒加载；像素吉祥物使用预裁剪精灵表与整数缩放 Canvas，页面不可见或关闭动效时 100% 清除定时器；首页内存卡片明确区分「代理内核内存」与「主界面壳子」。 |
| **临时沙箱测速瞬态** | **`+12 ~ 20 MB`**（测完即回落至 `0 MB`） | 短时突增 | 独立子进程显式注入 `GOMEMLIMIT=32MiB`、`GOGC=25`，关闭 TUN 与 GeoData，结束后立即终止并由 `JobGuard` 兜底回收。 |

### Mihomo 内存与吞吐平衡策略

- **三档自适应 `GOMEMLIMIT` + `GOGC=25`**：默认 `MemoryLimitTier::Auto` 按编译后的节点数与规则规模自动选择 **`40 MiB`**（小规模）/ **`56 MiB`**（中等规模：`>= 100` 节点或 `>= 1500` 规则）/ **`88 MiB`**（大规模：`>= 350` 节点或 `>= 5000` 规则），并保留手动显式档位 `48 / 64 / 96 MiB`；默认配合 **`GOGC=25`**（老配置 `schema_version < 2 && gogc == 35` 在升级载入时幂等温和收紧至 `25`，保留用户自定义值）与 `GODEBUG=madvdontneed=1` 积极归还空闲堆页。
- **`Global -> Rule` 堆回吐保护**：从全局模式切回规则模式后，若在非 TUN/非高并发且无活跃测速窗口下内核内存仍显著超预算（带配置代次取消守卫、8s 延迟与 10 分钟冷却），触发一次带回滚保护的轻量核心重启回收 Go 堆。
- **按需 GeoData 与统一 MMDB 口径**：默认 `geodata-mode: false`（采用轻量 `Country.mmdb` + `.mrs`；下载轻量地区库时统一原子落盘为 `Country.mmdb` 消除假绿）；显式开启 geodata 模式时强制配置 `geodata-loader: memconservative`，并关闭 `profile.store-selected` 与 `profile.store-fake-ip`。
- **有界流式缓冲与独立关键事件环**：控制口 `/logs`、`/traffic`、`/memory` 流式订阅采用固定上限环形缓冲（日志上限 2000 条），并额外维护容量 256 的独立关键事件环（仅收应用事件、告警/错误与核心生命周期事件），确保排障摘要永不被常规 TCP 流水冲空。

---

## 3. 数据隔离、单实例锁与持久化

### 运行时目录解析优先级

启动入口在初始化 Tauri 与 WebView 之前先完成 `AppPaths::resolve`：

1. CLI `--data-dir <PATH>`
2. 环境变量 `CATCLOUD_DATA_DIR`
3. 便携模式标记：`<exe_dir>/portable.flag` 文件存在或 `<exe_dir>/data/` 目录存在；当且仅当二者均不存在、且当前目录名忽略大小写为 `cli`、非盘符根且 `../portable.flag` 文件存在时，便携 CLI 自动共享 `<parent>/data/`（不凭 `../data` 单独劫持，且不改变主程序 `is_self_updatable_portable` 判定）
4. 操作系统标准用户数据目录（Windows `%APPDATA%\CatCloud` / macOS `~/Library/Application Support/CatCloud` / Linux `$XDG_DATA_HOME/catcloud`）

便携模式下，程序在首帧将 `WEBVIEW2_USER_DATA_FOLDER` 重定向至 `<data_dir>/webview2`（提权进程分离至 `webview2_elevated`），并通过 Tauri `AppDirectoryOverrides` 将配置、缓存与日志严格收敛到 `<data_dir>` 子树；同时在 `<data_dir>/agent_docs/` 下按 `.manifest_hash` 幂等同步 4 语种随装手册树。

### 按 `data_dir` 隔离的单实例锁

CatCloud 不采用全局单实例互斥，而是对规范化后的 `canonical_data_dir` 计算 SHA-256 取前 8 位十六进制作为 `instance_hash`：

- **Windows**：创建 `Local\CatCloud_SI_<hash>` Named Mutex 与 `Local\CatCloud_Wake_<hash>` Named Event；重复启动同目录实例时仅触发 Wakeup Event 唤醒主窗并退出，而指定不同 `--data-dir` 的测试/沙箱实例可并行共存。
- **Unix (macOS / Linux)**：在 `<data_dir>/run/instance.lock` 上施加 `flock` 文件锁。
- **平滑重启宽限**：携带 `--restarting` 启动的新实例最多等待 `12 s` 接管旧实例释放的锁，确保自重启与更新换轨无缝衔接。

### 原子配置与 SQLite WAL 存储

- **`data/config.json`**（当前 `CONFIG_SCHEMA_VERSION = 2`）：写入 `<file>.tmp.<pid>.<seq>` 后执行原子替换，配套带 SHA-256 完整性校验的导出/导入备份机制。
- **`data/catcloud.sqlite`**：启用 `journal_mode=WAL`、`foreign_keys=ON`、`busy_timeout=5000` 及 `PRAGMA user_version` 幂等迁移，持久化 6 张核心表：
  - `subscriptions`（订阅源、类型、流量统计、ETag、错误记录；支持原地改名、保留最新/整合去重更新与事务级双组合并）
  - `nodes`（归一化代理节点、地区码、倍率、443 原生标记、提速覆盖标记）
  - `probe_definitions`（内置 9 项与自定义 7 类探针定义）
  - `probe_results`（带时间戳的探测历史结果与解锁映射）
  - `multi_groups`（智能多选组模式、门禁、AST 公式、触发规则、3 选 1 兜底、跨池借道恢复态与独立分流开关）
  - `preaccel_relays`（国内提速中转、协议、优先级、到期时间与最近测速指标）

---

## 4. 三级热加载、QUIC 分层与选组态保活

CatCloud 围绕「外部改配置免重启、错误配置零断流」设计了 L1 / L2 / L3 三级热加载体系：

| 级别 | 触发变更类型 | 执行路径 | 现役连接影响 |
|---|---|---|---|
| **L1（毫秒级 REST）** | 代理模式切换、手动/策略切点、按组踢断旧连接 | 直调带 `Authorization: Bearer <32B-secret>` 鉴权的 Mihomo REST API | **0 断流**（仅 `force_close_old` 按需断开目标组旧流） |
| **L2（校验后热载）** | 规则、DNS、多选组、订阅更新、国内提速配置、YAML Merge Patch 覆写 | 文件监听触发 `300 ms` 防抖 + SHA-256 内容去重 → 配置编译 → 静态防环/空组/海外国内探针预检 → 可选 `mihomo -t -f` 校验 → 失败原子拒载，通过后原子写入 `<data_dir>/run/runtime.yaml` 并执行 `PUT /configs?force=true` | 失败 **0 断流**；成功热重载后**立即按 SQLite 持久化选组态重放 `PUT /proxies/{group}`**，消除 `store-selected: false` 下的选组重置问题 |
| **L3（核心轻量重启）** | 代理/控制/DNS 端口变更、TUN 栈切换、热替换 Mihomo 内核二进制 | 通过 `port_guard` 执行 TCP + UDP 双协议冲突检测（支持自动顺延），仅数百毫秒重启 Mihomo 子进程而不重启主界面 | 仅内核重连，桌面壳与状态保持不变 |

- **国内 QUIC 放行与 QQ/微信防 Fake-IP**：启用海外 QUIC（UDP 443）拦截时，编译器在 `AND,((NETWORK,UDP),(DST-PORT,443)),REJECT` 紧前面自动插入国内 UDP 443 直连放行（`GEOSITE,cn` / `GEOIP,CN` 及国内核心域），并将核心腾讯/QQ/微信域名无条件写入 `fake-ip-filter`；当缺失 `Country.mmdb` 时自动保留 QUIC Sniffer 以保障国内 IM 域名放行，确保既拦截海外 UDP 443 保障 AI 稳定，又不干扰国内通讯应用。
- **强重读承诺**：在 UI 中将代理总开关执行「关闭 → 开启」时，系统强制从磁盘重新加载 `config.json` 与 SQLite 并走完整 L2 预检链，保证外部编辑的配置最坏只需开关一次代理即可生效。

### Windows 一次性授权 TUN 提权助手服务（`CatCloudHelperService`）

为解决 Windows 下每次冷启动或开关虚拟网卡（TUN）均需整程序 UAC 重启的问题，CatCloud 引入极轻纯 Rust 独立服务二进制 `catcloud-service.exe`（`crates/catcloud-service`，统一随 MSI、NSIS 安装包及绿色便携版打包至 `resources/service/catcloud-service.exe`），仅在首次安装服务或内核版本同步时触发一次性 UAC 授权。授权完成后，桌面主程序与无头 `catcloud` CLI 始终以普通权限（Medium IL）运行，后续开关 TUN、冷启动自恢复及 L2/L3 热重载均免 UAC、免重启 GUI。

- **最小权限路由与兜底**：仅在 Windows 启用 TUN 且当前进程非管理员权限时，经 `MihomoAdapter` 服务后端委托 `CatCloudHelperService` 拉起托管内核；纯系统代理模式或已提权进程仍走本地子进程。系统同步保留「本次临时管理员重启」作为不愿安装系统服务时的次级兜底退路；Windows 底层全局国内提速（WinDivert）仍按需走原有提权流程。
- **5 层本地提权（LPE）纵深防护**：
  1. **受保护 `%ProgramData%\CatCloud\service\runtime\` 运行态隔离**：服务本体、经 PE 静态头校验与 Low IL 受限沙箱验真后原子就位的官方 `mihomo.exe` 及运行目录均由受保护 NTFS DACL 管控；其中 `runtime\` 采用管理员/系统专有访问控制（切断普通用户访问），杜绝 `wintun.dll` 劫持、`cache.db` 重解析点提权及高权污染用户便携目录。服务仅从非重解析点、非远程盘的用户目录按白名单流式同步校验 GeoData（单文件上限 `64 MiB`），内核 `stderr` 仅写入服务侧内存环形缓冲区，绝不以 `SYSTEM` 身份向用户目录写文件。
  2. **严格 YAML AST 净化管线**：每次 `StartCore` 与 `ReloadCore` 均通过 YAML AST 展开合并锚点并执行白名单净化——硬拒 `external-ui*`、`external-controller-unix|pipe|tls`、`external-doh-server`、`script`、`ebpf`、顶层 `tls`、本地文件路径 `ca`/`private-key` 及任意本地文件 `proxy-providers`/`rule-providers`，剥离 `geox-url`、强制关闭自动更新与 `profile.store-selected`，校验 `tun.device` 命名白名单，并由服务强制覆写内部临时控制端口与私有内部密钥。
  3. **服务侧 HTTP/WS 过滤代理**：对外在 `127.0.0.1:<client_port>` 暴露受控代理口，采用常量时间令牌校验，仅白名单转发只读查询、延迟测速、WebSocket 遥测流、选组切点、断开连接及受限 `PATCH /configs`（仅放行 `mode`、`log-level`、`tun.enable=false`）；一律返回 `403` 拦截 `PUT /configs`、`POST /upgrade*`、`POST /configs/geo`、`POST /restart`、`PUT /providers/*`，L2 热重载统一经鉴权 Named Pipe `ReloadCore` RPC 走同一净化管线。
  4. **Named Pipe `0x0012019b` + 32B 高熵令牌 + SCM PID 权威验真**：控制管道 `\\.\pipe\catcloud-helper-service-v1` 启用 `PIPE_REJECT_REMOTE_CLIENTS`、`first_pipe_instance` 与显式剔除 `FILE_CREATE_PIPE_INSTANCE` 的 DACL 掩码 `0x0012019b`；服务端通过 `ImpersonateNamedPipeClient` 校验连接方 SID，并对 `auth.json`（仅授权用户 SID 可读）中的 32 字节高熵令牌执行常量时间比对；客户端在发送首字节前调用 `GetNamedPipeServerProcessId` 并与 SCM `QueryServiceStatusEx` 权威比对服务端进程 PID，防范管道抢注。
  5. **事件驱动看门狗、特权剥离与独立 Job Object**：服务启动首行收紧 DLL 搜索目录（`LOAD_LIBRARY_SEARCH_SYSTEM32`），拉起 `mihomo.exe` 时清空冗余环境变量、剥离多余系统特权并绑定独立匿名 `JobObject`（`KILL_ON_JOB_CLOSE | DIE_ON_UNHANDLED_EXCEPTION | UILIMIT_ALL`）；同时通过内核句柄以事件驱动方式监听调用方桌面进程存活，一旦桌面端崩溃或强杀即瞬时优雅关闭 TUN 并终止托管内核，确保 0 孤儿进程与 0 残留虚拟网卡。
- **安装版与便携版卸载说明**：
  - **NSIS 安装包（`*-setup.exe`）**：常规交互卸载时，`NSIS_HOOK_PREUNINSTALL` 在优雅关闭主程序后，若检测到 `%ProgramData%\CatCloud\service\catcloud-service.exe` 将自动触发提权执行 `--uninstall` 并同步等待清理完成（静默卸载或覆盖升级 `/S`、`/UPDATE`、`/P` 自动跳过以保留既有授权；用户取消 UAC 不阻塞主程序卸载）。
  - **MSI 安装包（`*.msi`）与绿色便携版**：MSI 卸载不会自动拉起额外 UAC 清理后台服务。卸载 MSI 或删除便携目录前，可在应用 **「设置 → 常规与代理」** 中点击 **「卸载服务」**，或在终端执行 `catcloud service uninstall` 一键卸载 `CatCloudHelperService` 并清理 `%ProgramData%\CatCloud\service\`。

### 当前实现边界说明（本地 PAC 与配置覆写管线）

- **本地 PAC 模式**：配置模型（`system_proxy.pac`）与平台适配层支持校验、生成（`http://127.0.0.1:<pac.port>/proxy.pac`）、下发与读取系统 PAC URL；常规场景推荐直接使用系统代理配合 Mihomo 规则引擎分流。
- **配置覆写管线**：配置编译器当前完整支持并执行声明式 **YAML Merge Patch**（`override_mode: merge_patch`，遵循 RFC 7396 语义、支持 `<<` 锚点展开与 `16 MiB` 限体，校验失败原子拒载）；`override_mode: script` 相关字段作为 Schema 预留。

---

## 5. 零僵尸进程回收与安全自更新

### 跨平台确定性子进程回收（`JobGuard`）

- **Windows**：主进程启动即创建匿名 Win32 Job Object 并设置 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`，将主 Mihomo 内核与所有临时测速核心子进程全部纳管（若加入 Job 失败则立即终止该子进程）；主进程退出、崩溃或强杀后，操作系统内核在 `500 ms` 内自动终止全部托管子进程。自重启或更新后重拉时通过三路 Job 逃逸机制脱离当前 Job。
- **Linux**：子进程在 `pre_exec` 阶段执行 `setpgid(0, 0)` 独立进程组并注册 `prctl(PR_SET_PDEATHSIG, SIGKILL)`（附 `getppid()` 竞态校验）。
- **macOS**：通过独立进程组终止（`SIGTERM -> SIGKILL`）与 PID 追踪文件清理双保险，确保无孤儿残留。

### 下次启动安全自更新与便携版同卷换轨

CatCloud 更新器消费 `https://github.com/JuryBu/CatCloud/releases/latest/download/latest.json` 与 `SHA256SUMS.txt`：

1. **严格传输安全**：仅允许 HTTPS `:443`、无 userinfo、主机精确命中 5 个 GitHub 官方域名白名单（`github.com`、`api.github.com`、`objects.githubusercontent.com`、`release-assets.githubusercontent.com`、`raw.githubusercontent.com`），每跳重定向请求前强制校验且上限 5 跳。
2. **元数据与压缩包防护**：拒绝 `0.0.0` 版本号，强制比对 `SHA256SUMS.txt`（恒定时间比较），限制压缩包 `<= 64 MiB`、声明与真实解压流 `<= 192 MiB`、条目数 `<= 1000`，阻断符号链接与路径穿越。
3. **用户数据绝对保留白名单**：永远跳过 `data/`、`portable.flag`、`*.sqlite*`、`*.db*`、`*.local.*`、`.update_staging/`、`.update_backup/`。
4. **Windows 绿色便携版同卷换轨**：下次启动检测到校验通过的 `.update_staging/pending_apply.json` 后，将运行中的 `CatCloud.exe` 同卷重命名至 `.update_backup/`，原子替换新程序文件（将 `version.json` 置末作为提交标记），经 Job 逃逸启动新版本并清理备份；任意步骤失败立即逆序全量回滚，保持用户数据 100% 完好。
5. **安装版与 Linux 建议**：Windows/macOS 安装版通过 `tauri-plugin-updater` 验签暂存并在下次启动应用；Linux 桌面端静默自更新主推 `.AppImage`，`.deb` / `.rpm` 用户按发行版包管理器升级。
