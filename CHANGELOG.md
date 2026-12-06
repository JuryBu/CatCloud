# Changelog

All notable changes to **CatCloud** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Future post-beta iterations will be tracked here.

## [0.2.16] - 2026-12-07

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.16-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.16-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.16-windows-arm64-setup.exe` 或 `CatCloud-0.2.16-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.16-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.16-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 故障与断流风暴切线彻底排空旧连接、阻断失败测速历史高分误排与故障切备跨订阅源及提速优选
- **看门狗故障/断流风暴切线彻底排空旧连接**：
  - 修正看门狗在触发 `TotalOutage`（双源全挂）与 `RepeatedSessionStorm`（连续断流风暴）时不再强行覆写为保留存量连接，严格遵守分组 `ForceCloseOld` / `GracefulNewOnly` 切换策略；
  - 高吞吐保活守卫收敛至 `SustainedDegraded`（单源部分劣化），不再于高并发重试/传输期拦停已确认双源全挂的切线或阻断故障清旧连，同步如实记录是否已断开存量连接；
  - 分组切线清旧连接增加 `80ms` 二次扫尾以回收切换瞬间刚建成的旧流，并在旧节点出口独占且未被其他活跃单节点或分组复用时（含 IPv6/尾点规范化与失败闭环保护）同步排空对应旧出口的孤儿 `Inner` 多路复用隧道；同步统一空名称分组编译名解析与自动择优切线清旧连路径。
- **阻断最新测速失败节点凭历史高分霸榜误排**：
  - 保留前端卡片与快照对历史带宽参考值的展示不变，同时在公式评分与自动选优引擎中严格过滤最新结果已失败（`per_probe_ok == false`）的上传/下载探针回填速率（涵盖内置与自定义探针及失败主探针不回退原则）；
  - 同步对齐现役健康连通节点的乐观保护上下文，避免最新单次测速超时但历史回填有效的在用节点被误判低速切换。
- **故障切备严守健康与纯净度分层并新增提速优先与跨订阅源避撞**：
  - 看门狗故障切备先拉取带健康/硬门禁桶号的全量候选，再于同桶、同 Google 纯净度分层（Tier 0 > Tier 1 > Tier 2）与同传输类型内，优先选择可享受国内 443 提速或真国内入口专线的节点（将受迫裸直连节点 `entry_direct_verified` 延后兜底），并在双源全挂或断流风暴时优先切换至不同订阅源与不同入口主机的备用节点，降低同集群连环故障概率；同步将单轮备选探活上限扩展至 6 名并统一日志口径。

## [0.2.15] - 2026-12-06

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.15-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.15-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.15-windows-arm64-setup.exe` 或 `CatCloud-0.2.15-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.15-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.15-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 切中转精准清僵尸长连接、Hysteria2 改用拥塞感知 BBR、中转顺位对齐与失败清伪绿、沙箱测速穿透虚拟网卡与国内优化入口自动直连根修
- **切离故障国内中转精准排空僵尸长连接**：
  - 新增国内中转僵尸连接精准排空机制，在看门狗自动熔断切备、全池失效降级直连、Mihomo 内部自动 `fallback` 切换、控制面手动切备及多云均衡移出劣化成员后，精准断开死粘在旧故障中转上的应用长连接与底层多路复用 `Inner` 隧道；
  - 严格豁免 `DIRECT`、控制组与新健康中转，且在健康切换与平滑回切时绝不断开现有连接，彻底解决旧故障中转上的重传长连接持续堵死家用宽带上行队列的问题。
- **国内提速 Hysteria2 取消固定速率 Brutal 改用拥塞感知 BBR、严格顺位对齐与失败清伪绿**：
  - Hysteria2 国内中转编译默认省略硬编码的 `up: "100 Mbps"` / `down: "200 Mbps"` 带宽上限，改为启用 Mihomo 原生拥塞感知 BBR，避免多并发连续大上传场景下固定速率 Brutal 发包灌爆宽带队列或触发单 IP UDP 443 限速黑洞；
  - `🔄 预加速自动双活`、二层负载均衡备线与隔离探针池统一严格按 `priority ASC` 优先排序（同优先级按实测质量择优），将劣化或测速失效中转统一下沉兜底，不再因历史旧测速记录抢占高优先级健康中转；
  - 中转延迟测活、对比测速、双向带宽测速及 CLI `preaccel test --speed` 在失败时清理过期伪绿健康记录并写入显式失败状态（托盘菜单、桌面卡片与 CLI 统一过滤假 `0 Mbps` 展示），中转恢复健康测活后自动解除失败标记；CLI 测速检出主中转失败时同步自动切至最佳健康备线。
- **沙箱测速穿透虚拟网卡直连物理出口与国内优化入口自动直连自愈根修**：
  - 全部隔离测速/提速测速沙箱配置统一开启 `tcp-concurrent: true`（多解析 IP 并发择优绕过单节点抽风），并在 Windows 运行期自动探测并绑定默认物理出口网卡 `interface-name`（异构网卡启动异常时自动回退无绑定重试），确保沙箱直连测速彻底穿透本机及第三方虚拟网卡；
  - 校正挂中转失败自动直连复测的端到端延迟门槛（由 `80ms` 修正为符合端到端 HTTPS 204 实况的 `2500ms`），并增加跨时间窗挂中转二次确认与同主机成功豁免双护栏防止单次抖动误判普通海外节点；同步在 CLI `catcloud probe run` 补齐挂中转失败自动直连对比复测与国内直连入口自动持久化；
- **QQ 虚拟网卡 L3 物理绕过补盲与总览页排布精修**：
  - QQ / 微信虚拟网卡 L3 动态绕过域名池补齐 QQ 辅助下载与上报通道域名（`downv6.hwy.tcdnos.com`、`oth.eve.mdt.qq.com`）；
  - 修复总览页展示完整当前出口节点名后地区徽章偶发孤单换行的问题。

## [0.2.14] - 2026-12-06

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.14-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.14-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.14-windows-arm64-setup.exe` 或 `CatCloud-0.2.14-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.14-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.14-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 高并发晚高峰稳态大修：改组防抖零连环重载、上下行测速根治与速率保底、国内提速劣化自愈、独立 WinDivert 秒断熔断与总览页快选排序升级
- **多选组编辑防抖合批、抑制无效热重载与选优稳定保护**：
  - 统一节点页浮层与多选组页的成员增删写入至共享 650ms 防抖合批器（0ms 乐观更新界面，连续多次勾选/取消合并为单次去重提交；改回原集合 0 次请求；支持并发串行排队不乱序覆盖与关窗前自动刷盘），彻底消除连续改组触发的连环热重载与连接中断；
  - 后端修改非运行中多选组成员时仅写库同步状态、0 次触发核心热重载；修改运行中分组且未变更当前出口节点时仅走轻量无感热重载、不强断现有活跃连接；
  - 开核与策略重算期间严格保护健康 Tier-0 在用节点，不再因缺失上下行测速记录或未测门禁指标被误判偷换；同纯净度分层下优先挑选可受国内 443 提速加持的非纯 UDP 节点，仅在非纯 UDP 候选不可用时再兜底切往纯 UDP 节点。
- **上下行带宽测速引擎深度加固与失败保留历史有效速率**：
  - 上下行测速全面改用独立 HTTP/1.1 无压缩零连接池专用客户端（显式 `Accept-Encoding: identity`、`Connection: close`），改用逐分块停滞超时与总墙钟预算协同控制，彻底根治低速时段下载触发 `error decoding response body` 及坏连接复用波及上传报错的问题；
  - 新增 Stage 1 低速自适应早停与 Stage 2 足量已读字节折算机制，低带宽节点亦能稳定给出准确速率而非反复超时归零；
  - 后端 SQLite 聚合快照与前端合并/展示全链路在单次带宽复测失败时自动保留最近一次历史有效上下行速率（同时完整记录本次失败状态与原因供排查，从未测通节点仍严格显示未测），不再把已有有效速率抹成 `--`。
- **国内提速中转吞吐/延迟劣化自动熔断切备与降级直连保通**：
  - 新增中转劣化综合判据（区分单跳测速点限速与真实端到端吞吐塌方，以及单线延迟飙升与全网波动），测速完成后与策略编译期自动将健康高速备线提至前排、劣化线路降级兜底；
  - 看门狗新增国内中转运行时自愈守护（45 秒低频巡检与断流风暴 10 秒快速介入，120 秒防乒乓冷却），检出主中转失联、连续高延迟或吞吐劣化时自动秒切健康备线，全池中转失效时临时降级直连保通并在中转恢复后自动回切。
- **独立 WinDivert 透明加速零下行秒断同 IP 自动旁路**：
  - 修复独立 SOCKS5 转发在乐观握手后过早清空失败计数的问题，改为依据真实双向搬运字节数判定——客户端发出首包但上游 0 字节回包秒断（EOF/Reset）立即触发熔断；
  - 升级故障旁路缓存为端口与 IP 双级熔断：中国大陆中转入口 IPv4 发生 1 次转发失败或零回包秒断即整 IP 全端口直连旁路 10 分钟（海外同 IP 累计 2 个不同端口失败亦自动升格整 IP 旁路），彻底避免第三方代理客户端经机房中转回连国内入口遭遇连环 EOF。
- **总览页完整显示当前出口全名与「组内快选」五维升降序排序**：
  - 移除总览页当前出口节点名称与快选列表的硬宽度省略截断，完整清晰展示节点全名并优雅自适应折行；
  - 总览页「组内快选」下拉浮层新增持久化排序栏，支持按 **综合 / 延迟 / 下载 / 上传 / 名称** 与 **升序 / 降序** 一键即时重排（同步四语适配，窄窗与标准视口均零溢出）。

## [0.2.13] - 2026-12-06

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.13-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.13-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.13-windows-arm64-setup.exe` 或 `CatCloud-0.2.13-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.13-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.13-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### QQ / 微信虚拟网卡 L3 自动物理绕过、GitHub 与开发下载独立高速分流、日志多键折叠与预加速 HTTPS 测活升级
- **QQ / 微信虚拟网卡（TUN）L3 自动物理绕过护栏与 `QQEX.exe` 全链路补齐**：
  - 新增「虚拟网卡自动绕开 QQ / 微信长连」能力（默认开启，仅在开启国内直连且非纯自写规则下生效）：启核开启虚拟网卡或手动点击刷新时，通过直连阿里双冗余 HTTPS DoH（`223.5.5.5` / `223.6.6.6`）动态解析 QQ 与微信国内入口域名，经 `Country.mmdb` 严格核验中国大陆归属并避让私网、保留段与 Fake-IP 后聚合为紧凑 `/24` 网段并持久化至本地 7 天滚动缓存（上限 48 条，冷启动与纯系统代理模式 0 外发请求，热重载严格锁定会话快照避免后台刷新误触发重启断流）；
  - 设置页「常规与代理」新增该项独立开关、只读缓存状态显示及「刷新绕过网段」一键操作，并支持四语完整适配；
  - Windows 进程直连规则、规则页一键 IM 直连与独立 WinDivert 底层拦截排除清单同步补齐 QQ 伴生进程 `QQEX.exe`。
- **GitHub / 开发下载高速独立分流优化**：
  - 智能多选组新增一键场景模板 **「GitHub / 开发下载加速」**（自动启用独立分流、`sticky_best` 与性能优先公式，涵盖 `github.com`、`githubusercontent.com`、`githubassets.com`、`github.io`、`github-cloud.s3.amazonaws.com`、`ghcr.io`、`npmjs.org`、`pypi.org`、`files.pythonhosted.org`、`crates.io`、`static.crates.io`、`static.rust-lang.org` 共 12 个开发与发行包下载源，可绑定新加坡 / 日本 / 香港高速节点，让家宽专线专注 AI 服务）；
  - 规则页新增独立第 5 项快速预设 **「GitHub / 开发下载」**（完整兼容既有 4 项 AI 预设零变动），同步将全部开发下载域名纳入 `nameserver-policy` 与 `fallback-filter.domain` 防止 DNS 污染。
- **Mihomo 告警 10 秒有界多键折叠器升级**：
  - 抽离 16 桶有界多键折叠器，支持 `[TUN]` 网卡异常、`[DNS]` 上游失败（剥离随机查询域名防炸桶）及多目标连接/拨号风暴（剥离动态源端口与目标域名）并发交错折叠互不打断，自动回收冷桶并保留最高 `error` 级别，同时 100% 原始日志仍优先输入断流风暴检测；DNS TLS 诊断同步忽略折叠汇总行避免重复计数。
- **国内预加速默认测活升级为国内直连 HTTPS 204**：
  - Mihomo 预加速自动双活组默认测活源升级为 `https://connectivitycheck.platform.hicloud.com/generate_204` 与 `https://connect.rom.miui.com/generate_204`，老配置打开时仅对旧版默认明文地址执行幂等静默升级，完整保护用户自定义测活 URL；
  - 独立拆分保留明文 HTTP 204 专用常量供 WinDivert 非 443 自检与校园网 Captive Portal 认证门户拦截探测使用（校园网探测自动忽略同主机纯 HTTP→HTTPS 跳转，避免误报认证门户）。
- **核心架构模块化整理**：
  - 无损重构 4 个核心大文件（SQLite 存储、订阅解析、策略守护、运行时保号守卫）为高内聚子模块，保持全部接口、数据结构与历史行为零回归。

## [0.2.12] - 2026-12-05

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.12-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.12-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.12-windows-arm64-setup.exe` 或 `CatCloud-0.2.12-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.12-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.12-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 订阅纯刷流量解耦与自动同步、阅后即焚节点锁定保护、切优防送中加固与虚拟网卡国内即时通讯优化
- **彻底拆分「刷新流量」与「更新节点」，上线后台自动静默刷流量与阅后即焚订阅保护**：
  - 数据库平滑升级至 Schema v9，新增 `traffic_updated_at`、`traffic_error` 与 `nodes_locked` 元数据，并新增轻量纯流量探测引擎：优先发送零正文 `HEAD`，遇不支持或缺失响应头时降级仅读响应头 `GET` 并立即关闭连接，**全程 0 改动节点、0 触发代理核心重载、不断流**；
  - 新增后台低频自动同步循环（冷启动严格静默 30 秒，默认每 30 分钟按需同步有流量统计的 URL 订阅，支持在「设置 → 常规与代理」自定义开关与 5～1440 分钟间隔），进入「订阅与导入」页时亦自动按需静默同步；对确认失效的订阅链接自动进入 12 小时退避，纯直连网络拦截在代理启动后自动恢复重试，正常无流量头订阅不误报红错；
  - 订阅页与系统托盘同步拆出 **「刷新全部流量 / 刷流量」**（不断流）与 **「更新全部节点 / 更新节点」**；升级 **「编辑订阅」弹窗** 支持原地改名、更换机场新链接（自动解包 `clash://install-config`，未锁定换链绝不提前发请求消耗一次性链接，保留现有节点/测速/多选组）以及勾选 **「锁定节点（仅同步流量）」**（全链路拦截桌面单刷/批刷/导入/分享同步/合并与 CLI 覆写，批量刷新时已锁订阅自动转为仅同步流量）；
  - 卡片底部分列展示「流量同步」与「节点更新」时间、去重合并同类错误条并附快捷「换链接」按钮，窄窗与多列下零溢出；无头 CLI 同步新增 `catcloud sub refresh-traffic [--id | --all]`、`catcloud sub update <sub_id> [--name] [--url] [--lock-nodes]` 与 `catcloud sub refresh --force`。
- **运行时 AI 账号保号守卫、自动切优防送中与多选组边界深度加固**：
  - **彻底封堵自动切优放行送中节点的竞态缝隙**：`verify_candidate_clean_before_switch` 入口与持锁后双重直读 SQLite 最新快照（绝不被过期内存快照遮蔽），对近 24 小时高频送中节点（`>= 3` 次）在 0ms 快路径直接拦截、偶发案底（`1～2` 次）强制实测复核，并在锁忙/超时/预算不足时对历史确认送中或带 24h 案底候选严格执行 fail-closed 拦截；同时将取消槽安装收口至隔离探针锁内，杜绝并发抢锁误清取消通道；
  - **保号守卫 120s / 300s / 600s 退避按时唤醒**：修复整轮超时退避被 10 分钟主循环吞掉的问题，支持定向复核到期组（不白测健康兄弟组）、清理失活退避并彻底防空转；
  - **统一空成员多选组全链路口径**：静态/独立分流空成员组严格返回无成员（绝不越界捞取全库无关节点探活、展示或错写），同时全链路保持 `ConditionalPool` 与 `dynamic_filter` 动态池行为一致（含编译器与 `ensure_default_group_if_empty` 保护）；
  - **优化直连广播段节点测速与滚动日志防刷屏**：同批次测速中同一自动挂中转入口连续 2 次超时且 0 成功时，同主机后续节点立即熔断跳过干等直入直连对照复测，并以温和中间态提示替代假红超时；断流风暴冷却精调至 12 秒并在入队前过滤残余尾包；Mihomo 高频同类连接告警按 10 秒窗折叠汇总（原始风暴检测不受任何影响），防止单节点异常冲毁 6MB 滚动日志；
  - **修正容量单位 `GB` 误标英国 `UK`**：前后端地区解析排除 `剩余流量：xxx GB`、`100GB/月` 等容量提示并保留所有真实英国节点，启动打开数据库时自动幂等修复老库错标记录；顺手修复单节点模式一键切干净节点后的状态清红匹配。
- **Windows 虚拟网卡自定义绕过网段与国内即时通讯（QQ / 微信）防嗅探保护**：
  - 新增 `tun.route_exclude_addresses` 配置与设置页「虚拟网卡绕过网段（CIDR）」输入项（严格校验合法 IPv4/IPv6 与 CIDR，拒绝 `0.0.0.0/0` 与 `::/0`，自动避让 Fake-IP 并在 YAML 覆写后完整保留）；
  - Windows 端开启「国内网站与局域网自动直连」时，在用户前置规则后自动注入 QQ / TIM / 微信进程 `DIRECT` 规则，并将 HTTP 嗅探 `override-destination` 调整为 `false`（在保留 HTTP Host 分流及无 GeoIP 下 QUIC SNI 放行的前提下，避免改写 QQ `:80` 私有协议目标地址）。

## [0.2.11] - 2026-12-04

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.11-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.11-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.11-windows-arm64-setup.exe` 或 `CatCloud-0.2.11-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.11-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.11-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 后台服务无感托管独立国内提速、送中案底防洗白与日常核心稳态全面根治
- **Windows 后台提权服务无感安全托管独立底层提速（免 UAC 加速第三方代理软件）**：
  - 抽离内部共享库 `catcloud-windivert`，在保持协议完全向后兼容的前提下扩展 `CatCloudHelperService` 托管能力：安装或升级后台提权服务后，普通用户权限运行的桌面壳即可直接托管独立 WinDivert 底层拦截与转发，停用猫猫代理并切换第三方代理软件（如 Clash / Mihomo / v2ray / sing-box 等）时自动无感接力加速，彻底消除普通用户态「未提速」与「需管理员重启」割裂；
  - 严格落地多层安全防护：硬编码校验官方签名 WinDivert v2.2.2 双文件 SHA-256 并经受保护目录二次核验加载、防止 SCM 驱动路径篡改（`LoadLibraryExW` 受限搜索）、强制校验本机 `127.0.0.1` 转发端口监听进程与授权用户 SID 一致、与主核虚拟网卡双向严格互斥、客户端或隧道进程退出亚秒自动回收并卸载内核驱动、旧版后台服务零报错兼容并提供一键升级引导；
  - 明确独立 WinDivert 443 放行边界：默认开启「智能跳过 443」时在内核层放行 `:443` 保持浏览器 HTTPS 零额外开销；关闭该开关后仅跳过国内直连入口，非国内 443 代理入口与非 443 代理入口均正常纳入加速。
- **彻底根治「未开代理却绿底亮已开启代理且点关闭关不掉」假绿死锁**：
  - 后端在停核、启动回滚、配置保存、切离虚拟网卡与全局热键路径全面清理 `suspended_for_tun` 挂起态，并由有效承载与运行时状态强校验「仅主核真实运行且虚拟网卡激活时才允许该挂起态」；
  - 前端彻底解耦主开关 `isProxyEnabled` 与 `suspendedForTun`，主核未运行时绝不伪报绿底「已开启代理」或「国内提速已生效」，同步修复悬浮胶囊停核残留及窗口聚焦时状态未刷新的盲区。
- **送中 24 小时历史案底防洗白、三级严格择优与开核防偷换节点**：
  - 扩展 `ProbeSnapshot` 与 SQLite 24 小时确认送中统计（严格排除网络超时与 5xx 误计），Google 纯净度探测升级为短连接多发严核以捕获共享家宽的概率性边界送中；
  - 保号守卫改用阶梯冷却，24 小时内送中达 3 次的节点禁止后台自动洗白，防止反复把刚洗白的高危节点重新放回优选池；
  - 多选组选优落地严格三级优先（24h 0 送中且无案底 > 偶发送中 > 明确受限），开核时保护已选定的洁净主力节点不被陈旧测速阈值静默偷换，并记录清晰切换原因与同步界面；全界面（总览、多选组卡片、测速行）四语统一展示「偶发送中 24h×N」诚实警示标。
- **日常体验与准确度三项专项修补**：
  - **重开总览页秒画完整历史流量走势图**：修复从托盘恢复窗口时实时采样与历史回填竞态导致走势图从当前时刻重新起画的问题，重开即完整呈现近 2 分钟 / 10 分钟历史曲线；
  - **切节点强断旧连接容错加固**：改用有界并发批量断开旧连接且单条失败不中断整批，彻底解决切换节点时日志报「断开旧连接 0 条」致旧长连接滞留卡顿的问题；
  - **修正 `🇨🇳` 国旗前缀港澳台地区误归「中国大陆」**：前后端地区解析在遇到 `🇨🇳` 国旗时优先识别明确台湾/香港/澳门地名与地区代号（不影响真实中国大陆节点），并在启动打开数据库时自动幂等修复历史错标记录。
- **无感热切交接虚拟网卡保护与跨版本规则同步根治（合并原未公开 `v0.2.10` 修复）**：
  - 精确区分 Windows 后台提权服务的「协议与内核兼容可用（`can_operate_tun`）」与「二进制有新版可可选升级（`service_outdated`）」，在严格保持通信协议版本一致、凭证鉴权通过以及 `mihomo.exe` SHA-256 一致（fail-closed 拒绝缺失或空哈希）的前提下，无感换壳后后台服务无缝保持虚拟网卡控制权限，不再因壳版本号递增而将已开启的虚拟网卡误判为无权限；
  - 桌面端热切认领、跨进程动态热重载、设置页保存、系统代理切换、内存回收及前端服务状态合并全链路统一尊重活核真实 TUN 状态，同步修复纯 TUN 模式下外部热重载可能误停核心或设置页刷新覆盖 `tun_admin_ready` 的问题；
  - 在配置热重载核心新增内核级物理护栏：当运行中核心或磁盘配置已启用 `tun.enable: true` 时，严禁任何不带核心重启授权的 L2 热重载静默覆写为 `tun.enable: false`，并支持 UTF-8 BOM 解析与停核基线重置；
  - 无感热切认领原代理核心时核对磁盘真实 `runtime.yaml`（忽略轮换的临时 `secret:` 行与 UTF-8 BOM），同语义配置零重载静默接管，存在新版本编译/规则变更时自动发起安全的零断流 L2 热重载使新规则即时生效；内容无变化跳过重载时诚实回报 `unchanged` 级别与日志，CLI `status` / `diag` / `doctor` / `service status` 同步对齐兼容服务权限口径。

## [0.2.9] - 2026-12-04

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.9-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.9-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.9-windows-arm64-setup.exe` 或 `CatCloud-0.2.9-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.9-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.9-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 非 443 提速误杀根治、热重载强制断旧连与运行时保号守卫三连加固
- **恢复全部非 443 高端口国内入口节点的 443 国内提速**：
  - 精确拆分 GeoIP 国内入口识别（`entry_is_cn = 1`）与实测中转排斥降级（`entry_direct_verified`，即 `entry_is_cn = 2`），同步修齐 SQLite UPSERT / 订阅刷新、编译器计数、桌面与 CLI 提速测速选靶及前端状态判定；
  - 原生 `:443` 国内入口继续自动跳过避免双跳；所有非 `:443` 高端口节点（即便入口 IP 位于国内）默认继续享受国内 `:443` 提速以绕开运营商非 443 端口限速，仅当挂中转实测失败且直连畅通时才自动降级直连。
- **跨进程热重载 / CLI 切组严格执行「强制断开旧连接」**：
  - 新增 Mihomo Controller 只读组选中查询，在桌面端外部磁盘热重载与 CLI 直接热重载 L2 路径中，针对配置为 `ForceCloseOld` 的多选组对比切换前后真实选中节点，切离后立即清理旧节点上的存量长连接（同时不干扰应用内单次切换的 `close_old` 选项与断连计数）。
- **运行时 AI 账号保号守卫三连加固**：
  - **校准内核真实出口**：在非阻塞锁保护与数据库 CAS 校验下自动核对 Mihomo Controller 实际 `.now`，防止外部切节点导致数据库与真实流量脱节，校准后同步通知界面刷新；同时修复切节点后分组全脏退避未清除的遗留问题；
  - **应急跨脏池全候选扫描**：当前节点确认风险时，从仅查前 4 个升级为按每批 4 个、总上限 16 个与 35 秒有界预算跨脏池扫描，并在扫描截断/冷却/未决状态下绝不误触发 `StrictCircuitBreak -> REJECT`；
  - **高分旧红标节点自动复查解封**：常规巡检（零额外子进程）与应急候选枯竭时自动顺带复查超过 30 分钟冷却期的高上传旧红标成员（严格尊重 `ConditionalPool` 动态过滤器与全探针时间戳冷却），已恢复干净的高速节点自动解封重回候选池。
- **总览页节点名称中段省略保留尾标**：
  - 新增字素簇安全（不劈裂国旗 Emoji）且按显示宽度权重计算的 `formatCompactNodeName`，覆盖总览单节点、主力多选组及并行独立分流组卡片并补齐完整悬浮提示，清晰区分同前缀不同尾标节点（如 `| 2x` 与 `| 2x [A]`）。

## [0.2.8] - 2026-12-03

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.8-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.8-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.8-windows-arm64-setup.exe` 或 `CatCloud-0.2.8-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.8-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.8-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 运行时 AI 账号自动保号守卫、送中与风控探针补盲及虚拟网卡物理错峰收口
- **新增运行时 AI 账号自动保号守卫（默认开启，守护 Google / Gemini / Claude / ChatGPT）**：
  - 彻底解决「不手动测速永远显示陈旧绿标、运行中出口突然送中或触发地区封锁无人预警」的账号风险：代理运行期间自动在 12 秒冷启静默后按需复核陈旧快照，并每 10 分钟低频复核当前活跃出口（单节点、主力多选组及全部独立分流组）并顺带预热 1 个高顺位备用节点，休眠期 0 MB 额外子进程内存，测完即回收；
  - 严格区分服务端确认拒绝（送中重定向、`/sorry/` 验证码、403/451/400 地区不支持、高危代理 IP）与临时网络超时/5xx/登录墙，避免偶发网络波动误切或洗红干净节点；
  - 确认风险后自动执行四步止血：落库清除假绿记录 → 打包单次隔离核验净候选备用 → 秒切至已验净节点并强制断开旧出口存量连接（严格熔断组全员确认受限时切至 `REJECT` 绝不回退直连）→ 同步推送通知与事件记录；故障切优（Watchdog）切入备用前亦新增有界切前验净门禁，防止把已变脏的高分节点重新捞回。
- **Google 送中、Gemini 风控与 Claude 地区封锁探针精准补盲**：
  - 补齐 `www.google.com/` 指向 `google.com.hk` / `pref=hkredirect`（含多跳与 URL 编码变体）的送中重定向拦截，并对真实 Google 入口执行两次独立快探以捕获共享住宅 IP 的概率性边界送中；
  - `builtin_unlock_gemini` 升级为显式最多 3 跳 `Policy::none()` 重定向追踪，逐跳拦截 `302 -> /sorry/`、`google.com.hk`、`available_regions` 与 `/faq`，同时识别登录/隐私同意页避免误杀；
  - 两阶段流水线先执行 Google 纯净度与多源 IP 纯净度查询再共享上下文执行各家 AI 探针，彻底杜绝送中节点出现 Gemini 假绿，同时阻断临时 5xx/超时向 Gemini 级联误判；扩充 Claude HTTP 400 `"User location is not supported"` 等地区拒绝特征识别。
- **总览页「保号护盾」状态条、陈旧记录诚实提示与设置项**：
  - 总览页右侧路线主卡新增紧凑单行「保号护盾」状态条，实时展示受保护 / 复核中 / 已自动切离 / 风险预警态，提供一键「验净」与风险态一键「切干净节点」（精准定位异常组含独立分流组，强制排除已验红节点并立即清警）；
  - 解耦 L0 延迟测速与 L1 AI 纯净度时间戳，刷新延迟不再把数小时前的旧 AI 绿标伪装为最新记录，超 6 小时显示温和「旧记录」提示；「设置 → 系统」新增「AI 账号自动保号守卫」完整配置卡，支持自定义巡检周期、自动切离、强制断旧连与切前验净，四语文案 100% 对齐。
- **两项底层细节收口（Mihomo 虚拟网卡物理错峰 + 普通用户冷启门控）**：
  - 配置版本平滑升至 `v5`，将默认 `dns.fake-ip-range` 错峰调整为 `198.19.0.1/16`（老配置精确默认值无损迁移，保留用户自定义段），使 Mihomo `v1.19.34` 派生的虚拟网卡实际地址彻底物理错峰落至 `198.19.0.1/30`，并对齐覆写优先级与热重载 L3 检测；
  - 补齐 Windows 普通用户冷启自动恢复独立提速的权限门控，消除未开代理冷启时的冗余本地通道拉起。

## [0.2.7] - 2026-12-03

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.7-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.7-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.7-windows-arm64-setup.exe` 或 `CatCloud-0.2.7-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.7-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.7-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 虚拟网卡开机稳态与共存防护、非 443 直连优化入口自愈、独立提速防误伤与防露国内 IP 护栏
- **根治开机重启虚拟网卡（TUN）竞态假回滚、网段互撞与后台服务卸载恢复**：
  - 核心启动与热重载新增最长 3 秒有界 TUN 就绪轮询与新增错误行早停机制（`Start TUN listening error` 即时早停，绝不误判历史残影，也绝不读磁盘假绿），彻底消除开机冷启因 Wintun 异步拉起慢于控制器 0.89 秒导致的误报失败与前后端状态分裂；
  - 将虚拟网卡默认 IPv4 网段错峰调整为 `198.19.0.1/30`（自动避开常见第三方代理默认 `198.18.0.1/30` 与自定义 Fake-IP 网段），并将已启用国内中转的公网字面 IP `/32` 写入 `tun.route-exclude-address` 降低发包拆包损耗；
  - 新增精准第三方活跃代理 TUN 互斥预检（覆盖启核、切换 TUN、托盘/热键、设置保存、备份恢复、桌面在线/离线 CLI 热重载，同时不误伤 Tailscale、WireGuard、VMware、Hyper-V、WSL、Docker 等常规虚拟网卡），并在确认冲突或激活失败时干净回滚配置与核心状态；修复卸载 Windows 后台提权服务时无缝恢复系统代理的锁一致性。
- **非 443 国内/广播段优化入口智能识别与测速直连对照自愈**：
  - 将入口归属检测扩展至全部非 UDP 协议节点（不再仅限 `:443`），优先核查内置中国大陆 IPv4 段再查 `Country.mmdb`，自动跳过国内直连优化入口防止「国内中转套国内中转」超时；
  - 测速流程开启国内提速时，若自动模式节点挂中转连通失败，自动执行直连对照复测并在本批通过端到端中转转发验活且直连延迟 `<= 80 ms` 时按主机持久化标记为免中转直连入口（`entry_is_cn = 2`，跨订阅刷新、读改写与 GeoIP 更新均受保护不洗白），同批次后续节点即刻复用提速；全界面补齐「`国内入口直连`」短标与一键切「`强提速`」覆写。
- **独立底层提速（WinDivert）解耦、高优先级进程排除黑名单与自动熔断直通**：
  - 在「国内提速 → 高级设置」新增独立开关「底层透明加速其它代理软件（WinDivert）」，可单独关闭对其它软件的底层拦截而不影响 CatCloud 自身国内提速；所有失败回滚、卸载、删空节点及普通用户后台自动流程均不再悄悄伴生孤儿本地通道；
  - 落地高优先级「排除进程黑名单」（严格高于自动代理进程识别，支持一键点击实时检出进程加入排除）与目标 `(IP, 端口)` 粒度中转失败熔断直通缓存（60 秒内连败 2 次自动直通 10 分钟、过期惰性回收恢复无锁快路径），防止自带国内中转的第三方客户端被重复劫持拖死。
- **封堵仅系统代理误导文案与多选组受限节点兜底漏口**：
  - 仅开启系统代理（未开虚拟网卡）时，首页移除「已接管电脑网络流量」绿字假象，改为诚实提示「仅系统代理生效」并展示独立可换行琥珀色防 CN 漏口警示条（提醒浏览器 QUIC UDP/443 与非系统代理软件可能直出露国内 IP，附具体回滚/冲突原因与一键开启虚拟网卡按钮）；统一修复管理员直启模式下的真实 TUN 状态上报；
  - 智能多选组全层选路（含手动「切下一最优」）与后台守护同步收紧 Google/Gemini 明确受限节点拦截（不误伤未测节点），严格熔断模式（`StrictCircuitBreak`）全员受限或断流时完整持久化 `CircuitOpen` 并切至 `REJECT`（绝不退化直连），跨路径共享分组自动切换冷却避免频繁抖动。

## [0.2.6] - 2026-12-02

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.6-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.6-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.6-windows-arm64-setup.exe` 或 `CatCloud-0.2.6-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.6-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.6-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 智能识别国内 443 入口专线与全界面统一提速状态标记
- **终结「跳过原生 443」对海外直连 443 节点的扩大化误杀**：
  - 将「跳过原生 443 节点」升级为**智能国内入口判定**：通过零外部依赖的 `Country.mmdb` 查国码（带内置中国大陆 IPv4 段兜底）与绕过 TUN Fake-IP 劫持的国内直连 HTTPS DoH（`223.5.5.5` / `223.6.6.6`，自动过滤 `198.18.0.0/15` 等保留地址）识别 `:443` 节点的真实入口 IP 归属；
  - 仅对**入口为中国大陆 IP 的原生 443 专线**（如广港/沪港 IEPL，避免国内套国内）自动跳过；凡入口在海外的直连 `:443` 节点（如日本、台湾、香港、欧美等）现默认自动纳入国内 443 提速，显著降低晚高峰跨境拥堵与首字延迟；
  - 数据库无损迁移至 Schema v8（新增 `nodes.entry_is_cn`），支持在开启国内提速、订阅刷新/导入、跨设备同步及更新地理库后后台自动异步补全并静默热载（空闲启动严守零外发流量）。
- **全界面补齐清晰提速状态标记与单节点一键覆盖开关**：
  - 在**总览「组内快选」下拉列表**、**「节点与测速」列表**、**「智能多选组」节点卡片**及**总览顶部状态胶囊**全面统一提速状态短标，一眼分清「`已提速` / `强提速`（绿）」、「`国内443直连`（智能跳过，暖金）」、「`纯UDP·不加速`（Hysteria2/TUIC/WireGuard，琥珀）」与「`已关提速`（灰）」；
  - 在「节点与测速」列表与「智能多选组」卡片支持直接点击提速标签一键切换单节点覆写（`已提速 ↔ 已关提速` / `国内443直连 ↔ 强提速`，含重载拒绝自动回滚与防冒泡误触隔离）；同步更新「国内提速」页四语开关说明与 11 项真浏览器动态 UI 门禁。

## [0.2.5] - 2026-12-02

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.5-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.5-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.5-windows-arm64-setup.exe` 或 `CatCloud-0.2.5-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.5-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.5-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 智能多选组按组测速、总览常驻测延迟与多选组卡片交互统一（响应 Issue #7）
- **智能多选组新增顶栏一键「测本组」与 CLI 按组测速**：
  - 「智能多选组」顶栏新增「测本组」下拉菜单，复用本机回环隔离沙箱测速核心（不干扰现役连接，测完自动回收），支持按需选择测速档位（`L0 仅延迟` / `L1 延迟 + 送中/AI` / `L2 含上下行`），并区分「只测未测成员」与「重测本组全部」两种粒度，支持实时进度展示与随时暂停，单组快速验证不再需要去「节点与测速」跑全库；
  - 无头 CLI `catcloud probe run` 同步新增 `--group <group_id_or_name>`（支持按组 ID 或精确组名，统一覆盖静态成员、动态池及交集过滤口径，与 `--node` 互斥）与 `--untested-only` 参数，并在 JSON 输出中回显 `group_id`、`group_name`、`untested_only`、`skipped_tested_count`。
- **总览页新增当前节点常驻「测延迟」按钮、抖动与测速时间戳及失败快捷切优**：
  - 「总览」页当前节点旁（同时支持智能多选组模式与单节点模式）新增常驻「测延迟」快捷按钮，执行 L0 隔离沙箱快测并安全合并回写快照（不抹掉原有上下行速率与 AI 解锁结果，也不覆盖批量测速汇总）；
  - 总览页与多选组卡片均克制呈现同源延迟抖动（`±Xms`）与自动刷新的相对测速时间（悬停查看精确本地时间）；测延迟失败或节点不可达时在卡片下方展示脱敏简因（连接超时 / TLS 握手失败 / 连接被重置 / 域名解析失败等），多选组模式下附一键「切换到本组最优」快捷入口（健康时零占用）。
- **统一智能多选组成员卡片点击语义**：
  - 点击整张成员卡片现统一为「设为当前使用节点」（与「节点与测速」操作直觉一致，避免在「只看本组」中误点删掉成员）；
  - 将「加入 / 移出本组」移至右上角独立可点击角标按钮（非成员显示 `+ 加组`，成员显示 `✓ 已在组内` 悬停可移出，正在使用节点显示 `★ 正在用` 并防止直接误删），鼠标与键盘操作均做事件隔离防误触。

## [0.2.4] - 2026-12-02

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.4-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.4-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.4-windows-arm64-setup.exe` 或 `CatCloud-0.2.4-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.4-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.4-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 高吞吐守护双盲区根修与 TUN 私网直通降噪
- **高吞吐期间不再漏掉已确认的断流风暴**：修复高速上传或下载（`>= 256 KiB/s`）时背景守护先排空风暴队列又被高吞吐保护直接跳过、导致断流风暴告警被静默丢弃的问题，并修复多独立分流组场景下前序非风暴组触发高吞吐中断时误跳过后续待处理风暴组的问题；高吞吐期间触发风暴自动切优时强制保留存量健康连接，不中断正在进行的传输。
- **修复短暂断网自愈后高吞吐下挂假死红标数分钟**：当网络短暂中断后迅速恢复并持续跑高吞吐流量时，背景守护现会对仍处于失败、降级、冷却退避或观察期的现役活跃节点放行低频只读恢复探活（20 秒节流，不叠加罚分、不干扰传输），自动把 Mihomo 与界面状态完整推进回健康绿标，并同步解除对应分组退避提示与刷新托盘状态。
- **TUN 虚拟网卡新增标准私网直通排除并自动避让 Fake-IP**：编译 TUN 配置时自动生成 `tun.route-exclude-address`（覆盖 RFC 1918 私网、CGNAT、链路本地与 ULA 地址段），消除严格路由下 Windows 传递优化（`:7680`）等局域网探测流量反复刷屏 `i/o timeout` 日志的问题；自动检测并与 `dns.fake-ip-range` / `dns.fake-ip-range6`（含内联 YAML 覆写后）错开冲突，支持通过内联覆写显式自定义或设空关闭；同步将该字段与 `fake-ip-range` 变更纳入 L3 温和重建门控与 AI 脱敏诊断摘要（`tun_lan_bypass`）。

## [0.2.3] - 2026-12-01

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.3-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.3-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.3-windows-arm64-setup.exe` 或 `CatCloud-0.2.3-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.3-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.3-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 智能多选组专业指标一键选、真实国内提速状态与上行测速准确性修复
- **智能多选组新增专业指标一键筛选与一键批量入组**：顶栏新增「无地区偏移」「四家全绿」一键筛选，折叠区新增 AI 纯净度分级（不限 / 任一可用 / 四家全通 / 四家全绿）、国内提速状态（仅已走 443 提速 / 含原生 443 / 排除裸连非 443 UDP）及上传/下载/延迟数字门槛；结果栏常驻提供「一键全加入本组 (+N)」与「仅留筛选结果（替换本组）」（自动保留正在用节点防断流）。
- **修复上行测速写死 512 KiB 与重复字节虚高问题**：内置 `builtin_upload` 目标载荷从 `512 KiB` 升级至 `2 MiB`（旧数据库自动无损升级，不覆盖用户自定义设置），并改为确定性不可压缩伪随机载荷，确保通过 512 KiB 熔断后完整执行 2 MiB 持续上行测速，真实暴露非 443 持续限速。
- **总览页与节点卡如实呈现国内提速状态**：开启国内提速并运行代理时，按当前实际出口节点精准区分显示「已走国内 443 提速」「原生 443 直连（未走中转）」「纯 UDP 未走提速」，并在多选组节点卡片标注 `443提速` / `直连443` / `裸连UDP`，彻底消除跳过提速却亮绿色「已生效」的误导；同步优化「跳过原生 443 节点」晚高峰直连拥堵说明。
- **修复运行日志页头部布局挤压**：改为上下双行结构，标题、统计徽章与说明文字全宽铺开，操作按钮条独立换行排布，彻底消除窄/标准窗口下标题被挤成竖排单字列的问题，并纳入真浏览器动态 UI 回归门禁。
- **合并订阅组智能询问流量统计与到期时间保留方式**：合并两个订阅分组时，若仅一方带流量/到期统计则明确询问是否保留（默认自动保留），若双方均带不同统计则清晰列出对比并支持选择「保留目标组 / 改用源分组 / 累加两边流量并取较早到期 / 清空统计」。

## [0.2.2] - 2026-12-01

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.2-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.2-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.2-windows-arm64-setup.exe` 或 `CatCloud-0.2.2-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.2-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.2-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 修复跨模式切换节点旧连接残留、Gemini 全员误判受限与商业专线误杀风控
- **彻底修复单节点与多选组互切不断开旧长连接**：修复从多选组点击「用它」切至单节点、从单节点切回多选组以及切换不同活跃主路线分组时，仅清理新路由桶而漏清原活跃主路由存量连接的问题；现在只要实际出口节点发生变化，会自动断开原主路由下的存量 HTTP/2 长连接（不误伤独立分流组），彻底避免客户端仍粘在原失效节点上持续报地区受限或断流。
- **修复 `Gemini` 检测撞穿 HTTP/2 16 KiB 响应头上限导致的全局误报受限**：Google Gemini 网页返回的 CSP 与上报响应头超过 `30 KiB`，突破 `reqwest`/`hyper` 默认 `16 KiB` HTTP/2 上限导致探测全部失败；现已将探测客户端 `http2_max_header_list_size` 放宽至 `128 KiB`、扩大响应体检测窗口至 `192 KiB`，并在网络异常时保留明确错误类别而不再静默吞错。
- **校准四家 AI 的 IP 风险分层，避免商业机房专线被一刀切标红风控**：高危红牌风控（`proxy_risk`）仅针对权威高危确认（`ipquery` 确认 `is_proxy` / `is_tor` 或高风险分 `>= 80`）；对于 `ipquery` 判定低风险 0 分、仅 `ip-api` 单源标记 `proxy: true` 的普通商业机房/专线节点，统一归为琥珀色「机房提醒」（`datacenter`、`ip_clean=false`），清晰提示非住宅家宽风险而不再误杀正常可用的 Gemini / ChatGPT / 自动切优备选池。

## [0.2.1] - 2026-12-01

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.1-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.1-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.1-windows-arm64-setup.exe` 或 `CatCloud-0.2.1-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.1-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.1-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 修复 Windows 后台提权服务 TUN 启动 502 超时与可诊断性（Issue #6）
- **合并捕获 Mihomo `stdout + stderr` 与真实退出码**：`CatCloudHelperService` 与桌面直启模式均改为合并采集 `mihomo.exe` 的 `stdout` 与 `stderr`（Mihomo v1.19.34 默认日志及 `level=fatal` 输出至 `stdout`），进程意外早退时同步记录 Win32 退出码，不再出现空日志盲盒；同时严格隔离前置校验失败与热重载增量输出，避免混入上一次会话的陈旧日志。
- **消除启动轮询 2 秒回环盲等与早退漏检**：后台服务控制面代理上游建连超时收紧至 `600ms` 并接入核心存活探针，核心早退时秒返 `HTTP 503`；启动就绪探测引入单次短超时、HTTP 401/403 立即早退、14 秒服务冷启宽限窗与每 `300ms` 活性复检，彻底消除旧版 6 秒仅探 3 次就误杀慢冷启核心的问题。
- **补齐 `geoip.metadb` 同步与 UTF-8 BOM 兼容**：后台服务 GeoData 同步白名单、配置编译器与 GeoData 状态检测同步识别 `geoip.metadb`，避免无 `Country.mmdb` 时内核在冷启阶段同步联网下载阻塞控制面监听；YAML 安全净化器自动剥离前导 UTF-8 BOM，并在最小安全环境变量中补全系统 `System32\Wbem` 路径。
- **完整透传结构化错误码并新增「虚拟网卡提权方式」回退切换**：后台服务启动、重载、热切交接与安装报错全链路保留 `[ERR:*]` 错误码与真实内核致命原因（不再误包装成 `-t` 配置校验失败）；设置页「常规与代理」新增「虚拟网卡提权方式」分段开关，支持在「后台提权服务（推荐）」与「传统管理员重启」间随时一键切换，无需卸载服务。

### 修复总览页流量走势图窗口最小化还原后中间断空
- **WebView2 还原三层自愈补拉**：在原有 `visibilitychange` 基础上补充 `window.focus` 兜底监听（含图表自身重绘恢复）、实时流量样本间隔超 5 秒自动节流补拉后端环形缓冲、以及隐藏期间托盘启核与跨会话校验，彻底解决最小化还原后曲线中间留白一段的问题。

## [0.2.0] - 2026-11-30

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.2.0-windows-x64-setup.exe`（安装版）或 `CatCloud-0.2.0-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.2.0-windows-arm64-setup.exe` 或 `CatCloud-0.2.0-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.2.0-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.2.0-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 全模式 0ms 断流无感热切升级（后台服务 + 桌面直启双覆盖）
- **后台提权服务模式零断流交接认领（`CatCloudHelperService`）**：
  - 新增受认证与同用户 SID 保护的 `PrepareHandoff` / `ClaimHandoff` RPC；旧桌面退出前向后台服务申请 30 秒交接宽限窗与一次性 64 位高熵交接令牌，替换即时退出看门狗。
  - 新版桌面原地换壳启动后立即凭一次性令牌认领正在运行的 `mihomo` 核心，在连接零中断前提下原子轮换过滤代理控制口密钥并重绑新桌面看门狗；若超时无人认领则自动停核防孤儿，兼容旧版服务时自动平滑回落常规热切。
- **未装后台服务的桌面直启模式零断流交接认领**：
  - 主代理核心独立接入支持安全撤防与重纳管的 `CoreJobGuard`（Windows 动态清除 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 后退出旧壳，新壳验证 PID、启动时间与控制面 `/version` 后重新纳管进新 `CoreJobGuard`；Unix 独立进程组无损交接）。
  - 换壳退出期间跳过关闭核心、卸载虚拟网卡与清除系统代理；支持连续多次零断流热切，同时在平时正常退出或意外崩溃时保持 100% 零孤儿进程清理。
- **便携换壳器智能跳过未变更内核文件**：
  - 便携更新替换阶段对非主壳文件逐一核对磁盘 SHA-256，若与暂存文件完全一致（如未升级版本的 `mihomo.exe`、GeoData 等）直接跳过覆写，避免触发正在运行内核的文件占用锁；当更新包确实升级了 `mihomo` 二进制时自动回落优雅停核换核流程。

### 开发者本地构建产物一键无感热切
- **新增 `catcloud update hotswap` CLI 子命令**：支持通过 `--from <目录或便携.zip>` 直接暂存本地构建产物（自动忽略 `data/`、`*.sqlite*`、`portable.flag` 等用户数据并防符号链接与降级），默认支持同版本号开发迭代热切（`--allow-same-version`）与 `--silent` 静默换壳，实时返回 `zero_downtime` 与 `handoff_mode`（`service` / `local` / `restart`）状态回执。

## [0.1.9] - 2026-11-30

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.1.9-windows-x64-setup.exe`（安装版）或 `CatCloud-0.1.9-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.1.9-windows-arm64-setup.exe` 或 `CatCloud-0.1.9-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.1.9-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.1.9-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 重构四家 AI 真实使用特征检测与多态风控展示
- **真实对应各家客户端使用特征（杜绝「送中仍亮绿灯」等假绿）**：
  - **Gemini / 反重力（Antigravity）**：废弃会因无效 Key 返回 `400` 误判绿灯的旧检测，改为并发验证 `gemini.google.com/app` 真实地区资格标记与反重力后端 `cloudcode-pa.googleapis.com/v1internal:loadCodeAssist`，并与 Google 送中及受限地区（CN/HK 等）强联动，彻底杜绝送中节点亮绿灯（前端同步纠正历史脏缓存）。
  - **Claude / Claude Code**：升级为三源 IP 纯净度（`ipquery` + `ip-api` + `ipinfo`）+ 已知机房 ASN/住宅 rDNS 规则 + `claude.ai/cdn-cgi/trace` + `api.anthropic.com/v1/messages` & `/v1/models` 双端真实 Anthropic JSON 语义校验；高危代理/滥用 IP 直接拦截标红（`Claude·风控`），托管/数据中心机房明确标琥珀提醒（`Claude·机房`）。
  - **ChatGPT / Codex**：升级为 `chatgpt.com/cdn-cgi/trace` + `api.openai.com/v1/models` + 真实 Codex 接口 `chatgpt.com/backend-api/codex/usage` 联合语义验证并接入三源 IP 风险分级。
  - **Windsurf / Devin**：在 `server.codeium.com` 语义推理校验与三源纯净度基础上补充 `app.devin.ai` 可达性核验。
- **清晰区分「实测受限/风控」与「尚未测速」**：四家 AI 全部升级为四态徽章（翠绿纯净可用 / 琥珀机房提醒 / 红色实测受限或风控 / 淡灰尚未测速），不再把送中或受限失败与未测速混画为同色淡灰，悬浮提示完整列出对应软件、自治域 ASN 与拦截原因。

### 国内提速中转双口径测速（理论直连 + 经当前节点实际）
- **单沙盒双端口一次测齐双口径**：国内中转「测上下行」在单个隔离沙盒中同时分配单跳直连端口与经海外对照节点两跳端口，顺序实测并持久化（SQLite v6→v7 无损迁移，导出分享包自动脱敏清空）：① **直连理论**（仅经国内中转单跳的理论最大上下行，下载优先走高速国内镜像 Range）；② **经当前海外节点**（两跳整链实际上下行）。中转卡片右侧清晰分两行标明，便于一眼分辨瓶颈在中转还是海外落地节点。

### 彻底保证测速沙盒零干扰现役服务并清晰化状态文案
- **测速与现役运行彻底解耦**：沙盒测速失败不再把节点写入现役 `NodeHealthPool` 60 秒冷却池；测速完成后当代理正在运行且当前多选组已有合法活跃节点时，绝不擅自切走正在使用的节点；含带宽测速的批量任务自动严格串行（并发度 `1`），避免打满主机上行拖卡现役连接。
- **延迟列与后台退避语义清晰化**：测速表延迟列如实显示延迟毫秒或「超时」，不再被模糊的「冷却 Xs」覆盖；真正由后台运行守护触发的自动切优退避改名为「切优暂停 Xs」副标并附清晰悬浮说明（同步四语词条）。

### 修复现代协议订阅（含 AnyTLS 等）拉取返回空列表导致导入失败
- **升级默认订阅客户端标识并支持兼容 UA 自动回退**：默认订阅 `User-Agent` 升级为现代 Mihomo / `clash-verge/v2.2.3` 兼容格式，并新增零节点自动兼容回退链（首轮返回 `proxies: []` 或空内容时依次自动尝试 `FlClash` / `clash.meta` / `v2rayN` 标识），彻底解决部分面板对旧 UA 下发空节点列表导致导入失败或丢失 AnyTLS 节点的问题，同时补充空节点列表的明确中文报错提示。

### 优化总览页错误提醒横幅（区分非核心报错并支持关闭清除）
- **不再把子功能报错误报为「代理核心启动或重载未通过」**：当代理核心正在正常运行时，后台服务安装等非核心报错改为显示准确的「后台服务操作未完成 / 近期操作提醒」温和琥珀横幅（同步补齐中 / 英 / 日 / 俄四语词条），并自动剥离底层 `Process lifecycle error:` 英文包装壳。
- **支持一键永久关闭与成功自动清零**：新增 `dismiss_app_error` 后端接口与横幅关闭按钮，点击后立刻从前后端同步清除；后台服务安装或卸载成功时亦自动清空遗留错误，避免历史提示长期霸占总览首屏。

### 工程自动化与真浏览器动态 UI 回归体检
- **新增 3 秒级零依赖真浏览器动态 UI 体检（`pnpm check:ui-dynamic`）并接入 CI**：每次前端改动自动验证首页速览条速率动态变化 `0px` 位移、非核心报错横幅标题清洗与点击关闭、更新弹窗 Markdown 零原始符号泄露，以及标准/窄窗零横向溢出。
- **云端 CI 与五架构 Release 编译提速**：CI 新增路径分流与前端单测接入（纯前端/文档改动跳过三系统 Rust 全量编译，桌面发版标签不再误触 Android CI），并将云端 `CARGO_BUILD_JOBS` 释放至 4 核且合并 Windows CLI 与后台服务单趟构建。

## [0.1.8] - 2026-11-30

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.1.8-windows-x64-setup.exe`（安装版）或 `CatCloud-0.1.8-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.1.8-windows-arm64-setup.exe` 或 `CatCloud-0.1.8-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.1.8-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.1.8-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 根治 Windows 提权态安装后台服务弹出 `0xc0000142` 错误
- **隔离非交互窗口站与隐形桌面沙箱探活**：`catcloud-service.exe` 执行 Low IL `mihomo -v` 校验时改为创建独立的非交互窗口站与受限隐形桌面（`CreateWindowStationW(NULL)` + `CreateDesktopW` + `DETACHED_PROCESS`），彻底解决 UAC 提权分割令牌在禁权后因子进程无法访问交互桌面触发 `STATUS_DLL_INIT_FAILED (0xC0000142)` 的问题。
- **静默错误模式与更清晰的探活诊断**：入口启用 `SetErrorMode` 禁止阻塞式操作系统红叉弹窗，将探活宽限放宽至 6 秒并回传真实子进程退出码，同时新增 Win32 隔离窗口站单元测试门禁。

### 治理 AnyTLS 周期性闪断并新增实时断流风暴平滑快切
- **收紧默认 AnyTLS 空闲会话池阈值（`10s / 15s`）**：将业务节点与国内提速 AnyTLS 中转的默认 `idle-session-check-interval` 与 `idle-session-timeout` 由 `30s / 30s` 收紧为 `10s / 15s`（保持 `min-idle-session: 0` 且继续完整保留订阅显式自定义的正整数超时值），将空闲会话最大驻留压缩至 ~24 秒以内，大幅减少运营商或 NAT 静默断开引发的 `failed to create session` / `closed pipe` 集体瞬断。
- **实时 Mihomo 日志断流风暴感知与平滑切优**：后台遥测循环持续追踪各代理组 10 秒内突发建连失败（`>= 6` 条即时唤醒多选组守护复检；并发 `DIRECT` 失败 `>= 3` 条自动识别物理外网中断并抑制误切，自动过滤加密 DNS 竞速取消噪音）。实测全挂时无需再等待下轮 25 秒直接加速切优；若节点瞬断后刚自愈，15 分钟内第 1 次仅记录观察日志不瞎切，第 2 次自动采用保留存量连接策略（`GracefulNewOnly`）平滑切换至双源全绿备用节点。

### 总览速览条与流量走势图速率定宽防抖
- **实时上传/下载速率锁宽对齐**：为首页紧凑速览条与流量走势图头部的实时速率锁定等宽数字与固定宽度容器（`tabular-nums`），彻底消除数字位数和单位切换把右侧站点状态灯与「测一下」按钮推得左右晃动的问题。

## [0.1.7] - 2026-11-30

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.1.7-windows-x64-setup.exe`（安装版）或 `CatCloud-0.1.7-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.1.7-windows-arm64-setup.exe` 或 `CatCloud-0.1.7-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.1.7-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.1.7-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 修复 Windows 一次性授权虚拟网卡后台服务安装失败
- **彻底修复首次安装后台服务报 `exited with code 1`**：将 `catcloud-service.exe` 安装/同步/卸载路径中 4 处受保护目录与文件 SDDL 的非标准写法 `RX` 全部修正为 Windows 原生标准权限 `FRFX`（解决 Win32 `ConvertStringSecurityDescriptorToSecurityDescriptorW` 返回 `ERROR_INVALID_ACL (1336)` 导致一键安装直接失败的问题），并新增真 Win32 API 单元测试覆盖全部生产 SDDL 字符串防止复发。
- **补齐低完整性内核探活目录遍历权与精确错误回传**：在 Low IL 受限令牌执行 `mihomo -v` 校验窗口内，为 `staging\` 目录临时赋予当前用户非继承遍历权限（`FX`）并经 RAII 守卫无条件恢复；早期安装或同步失败时自动回退将诊断结果写入受保护父目录 `%ProgramData%\CatCloud\last-result-<nonce>.json` 并由客户端双路径回读展示具体原因，不再丢失失败详情。

### 应用内更新说明 Markdown 完整排版渲染
- **预下载更新弹窗与设置页更新卡片完整渲染 Markdown**：新增零第三方依赖、零 `innerHTML` 的安全 Markdown 解析与 React 渲染组件，完整支持小标题、有序/无序列表、粗体、斜体、行内代码徽章、引用块与安全 `http/https` 外链，彻底告别更新说明区直接裸显原始符号的问题。
- **首屏直显本次更新重点**：应用内更新弹窗自动将开头的跨平台手动选包指引引用块收进一行可展开折叠条（同步补齐中 / 英 / 日 / 俄四语词条），首屏一眼看清本版核心改动。

## [0.1.6] - 2026-11-29

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.1.6-windows-x64-setup.exe`（安装版）或 `CatCloud-0.1.6-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.1.6-windows-arm64-setup.exe` 或 `CatCloud-0.1.6-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.1.6-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.1.6-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### Windows 一次性授权虚拟网卡后台服务（解决 Issue #5 与 #2）
- **安装版与便携版统一「首次授权一次，后续免 UAC 免重启」**：新增极轻纯 Rust 独立 Windows 后台提权助手服务 `catcloud-service.exe`（`CatCloudHelperService`），在设置或首次开启虚拟网卡（TUN）时仅需确认一次 UAC 授权，后续日常启停 TUN、开机自启与热重载均在**普通用户权限主界面原地生效**，不再频繁弹窗或重启应用；同时在授权弹窗底部完整保留「本次临时管理员重启」退路。
- **纵深本地提权（LPE）安全防线**：受保护 `%ProgramData%\CatCloud\service\`（`Administrators` 属主 + Protected DACL + 安装期预占位清扫）完全隔离托管 `mihomo.exe` 工作目录与 `runtime\`（仅流式白名单同步 GeoData，彻底杜绝用户目录 DLL 劫持与符号链接覆盖）；YAML AST 净化（合并锚点展开、拒绝高危外部控制/文件 provider/本地证书路径与系统时钟篡改）；服务端极轻 Tokio HTTP/WS 过滤代理（白名单放行、JSON 重编码防重复键绕过、`403` 拦死 `PUT /configs` 与 `POST /upgrade`）；Named Pipe 禁远程 + 剥离 `FILE_CREATE_PIPE_INSTANCE` + 32 字节常量时间鉴权 + 客户端 SCM PID 真身对账；最小权限令牌剥离 + 每核独立 `JobObject` + 事件驱动主进程看门狗确保桌面异常退出后毫秒级自动回收零孤儿核。
- **普通权限 CLI 与卸载清理全闭环**：新增 `catcloud service status|install|uninstall --json` 子命令，`catcloud status`、`net doctor` 与诊断报告全面支持服务模式与跨完整性级别端口归属识别；普通权限 `catcloud config reload --allow-restart` 支持桌面在线 15 秒等待与离线经后台服务安全重载不断 TUN；NSIS 安装版卸载时自动同步清理后台服务（静默覆盖升级自动跳过以保留已有授权），便携版与设置页均提供一键卸载入口且取消 UAC 零副作用。

### 国内提速中转测速体验精修与四语文档对齐
- **中转直连延迟多测去抖与上下行对照节点持久化**：国内提速中转直连延迟改为最多 3 次独立采样取中位/较小值并带确定性快失败早停，显著降低首包偶抖误差；中转上下行测速对照的落地节点名（`last_speed_ref_node`）全栈持久化并在中转卡片速率下方克制展示（导出分享包自动脱敏清空）。
- **四语界面与 AI 随装手册全面纠偏**：同步补齐中文 / 英文 / 日文 / 俄文全部 793 项界面词条零混语，并统一修正四语随装文档中的设置页路径与 Windows 后台服务模式说明。

## [0.1.5] - 2026-11-28

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.1.5-windows-x64-setup.exe`（安装版）或 `CatCloud-0.1.5-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.1.5-windows-arm64-setup.exe` 或 `CatCloud-0.1.5-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.1.5-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.1.5-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 深度内存瘦身与运行期性能优化
- **无窗托盘常驻物理内存显著压降**：在进入纯无窗/静默驻留态后先异步压缩 SQLite 内存缓存、再触发操作系统工作集回收（`SetProcessWorkingSetSize`），实测静默常驻工作集由 `9.07 MB` 降至 **`2.35 MB`（-74.1%）**，且 10 秒稳态私有内存零增长。
- **消除高频后台全表 JSON 反序列化与配置克隆**：新增 `NodeSummary` 轻量 SQL 投影（免读 `raw_json`），覆盖托盘菜单、运行态快照、国内提速判定与每 25 秒后台多选组守护循环；核心 `AppState.config` 升级为 `RwLock<Arc<AppConfig>>` 实现零堆分配读路径；SQLite 启用有界页缓存（1 MiB）、静态 `prepare_cached` 预编译语句与测速历史自动裁剪（每节点最多保留近期 20 条），300 节点批量导入提速约 **2 倍**。
- **前端包体瘦身与界面渲染防泄漏**：修复 Windows 中文路径构建残留旧产物问题（`ui/dist/assets` 恒定 39 份 / `1.73 MB`），主包缩减至 `231 KiB`、`NodesWorkspacePage` 抽屉与工作台子页全面按需懒加载（`242 kB -> 6.22 kB`）、`previewMock` 彻底与桌面端主包剥离且防止桌面端误加载；壁纸改用共享 `Blob ObjectURL` 与内容指纹去重并在持久化成功后再安全释放，批量测速与日志流改为 100–150 ms 合并提交并在窗口隐藏时暂停轮询、恢复可见立即重同步。

### 全栈模块化架构解耦（零行为回归）
- **后端 Rust 严格无环分层**：将原巨型单文件 `src-tauri/src/commands.rs`（29,002 行）、`catcloud-cli/src/commands.rs`（14,820 行）、`config_compiler.rs`（10,532 行）、`global_tunnel.rs`（7,592 行）及 `src-tauri/src/lib.rs` 全面拆分为职责清晰的零环子模块与独立 `watchdog.rs` / `telemetry_loop.rs`。
- **前端 TypeScript / React 零环域化拆分**：将 `appStore.ts`（6,290 行）、`tauri.ts`（5,882 行）与六大核心页面按业务领域拆分为独立组件、Store Actions 与共享解析工具模块（全前端 98 文件严格 0 循环依赖），完整保留并扩充全部 642 条 Rust 单测、39 条前端单测与 671 键四语词条。

## [0.1.4] - 2026-11-28

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.1.4-windows-x64-setup.exe`（安装版）或 `CatCloud-0.1.4-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.1.4-windows-arm64-setup.exe` 或 `CatCloud-0.1.4-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.1.4-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.1.4-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### Windsurf / Devin 真语义与出口 IP 纯净度风控识别
- **消除「仅测官网 200」假绿灯**：内置 `builtin_unlock_windsurf` 升级为 `server.codeium.com` ConnectRPC 推理网关语义校验 + 双源并发出口 IP 纯净度交叉探测（`api.ipquery.io` + `ip-api.com`，4 秒严格总预算，兼容老库 Schema v4→v5 无损升级），精准拦截被标为 `proxy=true`/Tor/高危代理的出口 IP，防止 `sticky_best` 长期锁死高风控机房 IP 导致 `error number 13`。
- **节点表四态呈现与详情悬停**：节点表与多选组全面消费 `per_probe_detail` 与出口风险字段，清晰区分「纯净可用（绿）」「机房可达·易风控（暖琥珀）」「代理风控/受限（红）」「旧版记录·需重测（灰）」；策略公式引擎新增 `ip_clean` 标量与「纯净住宅 / 避开代理机房」门禁，并优化全员未过门禁时的降级排序防反选高危代理 IP。
- **内置一键「Windsurf / Devin 纯净专用」独立分流模板**：全仓统一 6 条官方后缀域名（`codeium.com` / `codeiumdata.com` / `windsurf.com` / `devin.ai` / `cognition.ai` / `exafunction.com`），一键开启独立分流与防风控策略，不干扰主组日常高速流量。

### 独立分流全栈闭环、组合规则无损与离线进程匹配
- **总览与多选组主次清晰区隔**：总览页明确标注「默认兜底」主组并在下方展示「并行独立分流」紧凑子列表（含规则数、活跃节点与延迟、点击直达且明确「无需切为主组」）；在非主组的独立分流组内切换节点时原地生效，不再误把全机默认主兜底组顶换掉。
- **CLI 与离线匹配引擎全线补齐**：`catcloud group create` / `policy` 新增 `--independent-routing`、`--match-rules`、`--add-match-rule`、`--hard-gate`；新增统一离线规则求值引擎，`catcloud net match` 支持 `--process-name` 与 `--process-path`（含跨平台路径 basename 提取与严格 Mihomo `AND`/`OR`/`NOT` 语法对齐）。
- **Mihomo `AND`/`OR`/`NOT` 组合规则与正则全链路无损**：前后端按上游 Mihomo 真实语法重构规则解析，完整支持 `AND,((PROCESS-NAME,QQ.exe),(DST-PORT,15000)),DIRECT`、含括号组名与含逗号量词 `{1,3}` 正则的新增、重开、编辑、保存与编译校验，同时修复外部 CLI 热重载后分流页自动刷新。

### 地理库自动热载生效与 Windows Schannel 证书吊销失败根治
- **彻底根治 Windows `CRYPT_E_REVOCATION_OFFLINE (0x80092013)`**：将 Windows 系统代理排除表 `ProxyOverride` 中的裸写 `::1` 规范化为 `[::1]` 并自动清洗/转换非法 `/` CIDR，经原生 `WinHttpOpen` 校验通过，消除 `cryptnet.dll` 0 毫秒报 `0x80070057` 导致原生 `curl.exe` / PowerShell / .NET 证书吊销失败的问题；`ProxyGuard` 与 `catcloud net doctor` 同步支持自动修复与诊断遗留注册表项。
- **地理库缺失提醒、镜像容错与自动热载生效**：`refresh_geo_db` 落盘后自动强制 L2 热重载激活 `GEOIP,CN,DIRECT,no-resolve` 并支持 jsDelivr 镜像回退；总览页与分流规则页在开启国内直连且缺库时提供一键拉取入口，并新增可选的「QQ / 微信（含 `Weixin.exe`）进程直连」快捷按钮，避免国内裸 IP 绕走海外兜底。

## [0.1.3] - 2026-11-28

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud-0.1.3-windows-x64-setup.exe`（安装版）或 `CatCloud-0.1.3-windows-x64-portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud-0.1.3-windows-arm64-setup.exe` 或 `CatCloud-0.1.3-windows-arm64-portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud-0.1.3-macos-aarch64.dmg`；**Intel Mac**：下载 `CatCloud-0.1.3-macos-x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-*` 无头版

### 便携版跨进程 2 秒零弹窗原地自热切升级
- **新增 `catcloud update apply --silent` 跨进程原地热切**：在便携版已验证暂存新包（`.update_staging/`）后，命令行可通过跨完整性级别（Cross-IL）原生事件安全通知正在运行的桌面端，由运行中的桌面端完成二次 SHA-256 完整性与防降级校验、优雅停核并用自身权限令牌静默重启换轨（`--silent-relaunch`），全程无 UAC 弹窗、无主窗抢焦点、实际切换仅约 2 秒。
- **扩展 `catcloud update stage --from-version` 与旧测速目录清理**：支持跨版本暂存指定基线版本号；桌面端冷启动同步自动清理早期遗留的 `data/run/probe-tmp/` 临时测速核，减少磁盘占用。

## [0.1.2] - 2026-11-28

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud_0.1.2_x64-setup.exe`（安装版）或 `CatCloud_0.1.2_windows-x64_portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud_0.1.2_arm64-setup.exe` 或 `windows-arm64_portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud_0.1.2_aarch64.dmg`；**Intel Mac**：下载 `CatCloud_0.1.2_x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-cli-*` 无头版

### 规则残留全链路根治、旧配置一键自救与静态校验聚合（修复 Issue #4）
- **导入与删除订阅全链路收口至后端事务**：统一由后端处理搬家迁移规则，导入时自动滤除指向不存在外部代理组的悬空规则并绑定订阅归属；删除订阅时自动级联清理该订阅导入的专属规则，同时完好保留用户手写规则及其他订阅共用规则；合并订阅、删改多选组与订阅刷新同步级联维护规则引用、备选池与失效节点。
- **首页聚合自救条与 `catcloud config repair-rules` 命令**：针对从旧版本遗留的失效分流规则或启动阻断报错，总览页自动弹出简洁的一键修复条（正常状态不占任何空间），支持「一键清理失效规则」「全部改为当前默认组」或交由 AI 排障；同步新增命令行 `catcloud config repair-rules --mode remove|rewrite` 并自动触发免重启热切。
- **消除误报与刷屏**：修复未开启国内提速时 `config validate` 误报 `missing_relay_direct_rule` 的问题；全站静态预检报错按类别与分组名聚合成一句中文说明，不再刷屏展示上百行重复错误。

### 跨进程免重启零断流动态配置热切（Live Hot-Swap）
- **命令行改动实时生效、不断现有连接**：新增 Windows 跨完整性级别命名事件与 Unix 文件锁跨进程热切通道，CLI 修改节点、订阅、规则或执行 `catcloud reload` 后自动通知运行中的桌面端在百毫秒级免重启平滑生效，默认保持活跃长连接不断流并写回原子确认回执；同时补强跨平台热重载回执与请求清理先后顺序。
- **手动覆盖安装自动优雅关闭旧版**：Windows 安装包升级前自动通知旧版优雅退出并回收核心进程，避免覆盖失败或残留孤儿核心；同步修复后台测速延迟顶包与单节点/多选组边界切换问题。

### 一眼会用的清爽界面与 AI 全能代办 / 提反馈体验升级
- **首开 2+1 欢迎窗与全站防晕字零阉割减法**：首次启动直接展示「继续用原梯子，只开国内提速 / 直接用猫猫云梯当主力 / 交给 AI 全程代办（配好一切 · 排障 · 提反馈）」三条清晰入口；总览页提供独立国内提速开关与一行齐平速览条，侧栏与国内提速/多选组/测速页去除工程术语噪音，高阶选项全部保留在默认折叠区。
- **AI 帮手与报错现场一键排障提 Issue**：侧栏明确展示 AI 全能代管、排障与提反馈能力；AI 帮手页顶部常驻「复制『AI 排障 + 帮提 Issue』指令」与「复制脱敏摘要并打开 GitHub Issue」卡片，新增四语排障提反馈专用提示词模板。
- **常用动线稳健性加固**：修复隐藏到托盘误销托盘热键、删光订阅重导后未自动填默认组、首页总开关记忆恢复与独立提权、0 中转状态误报、非管理员本地 SOCKS5 端口展示及设置页/校园网配置偶发覆写问题。

## [0.1.1] - 2026-11-27

> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**
> - **普通 Windows 电脑（Intel / AMD，64 位）**：优先下载 `CatCloud_0.1.1_x64-setup.exe`（安装版）或 `CatCloud_0.1.1_windows-x64_portable.zip`（绿色便携版，解压即用）
> - **ARM 架构 Windows 笔记本（骁龙等）**：下载 `CatCloud_0.1.1_arm64-setup.exe` 或 `windows-arm64_portable.zip`
> - **macOS（Apple Silicon M1–M4）**：下载 `CatCloud_0.1.1_aarch64.dmg`；**Intel Mac**：下载 `CatCloud_0.1.1_x64.dmg`
> - **Linux（x86_64）**：下载 `.AppImage` / `.deb` / `.rpm`；纯终端/软路由环境可下 `catcloud-cli-*` 无头版

### 国内 `:443` 提速断流彻底根治与多云聚合升级
- **内置核心升级至官方 `Mihomo v1.19.34`**：合入上游 AnyTLS 稳定性关键修复（解决大块写入超 64 KiB 截断帧流、异常关闭竞态与关闭未中断阻塞读写等问题），发布流水线六平台校验和统一自动对齐。
- **彻底解决开启国内提速后长对话定时断流**：默认关闭中转 `tfo`（消除冷建连 2 秒级卡顿）、AnyTLS 空闲保留会话改回官方建议的 `0`（根除半开死会话复用引发的连续断流黑洞）、长连接空闲保活放宽至 `45s`、开启提速且实际套用中转时虚拟网卡 MTU 自适应收紧至 `1400`（关闭自动恢复 `1500`）、健康检查按地址自适应严格校验 `204` / `200` 状态码。
- **跨云物理机多云聚合与默认一致哈希**：自动按物理云主机去重构建多云负载均衡池，默认采用「同站一致哈希」（稳定保活 AI 长连接、跨站自动叠加多云带宽，仍支持一键切换轮询）；底层 WinDivert 改按运行指纹去重保活、多地址严格 204 轮询防误熔断；后台堆回收增加活跃代理流零打扰守卫与有界阶梯重试。
- **CLI 与桌面诊断增强**：`catcloud status --json`、`net doctor` 与桌面端 AI 诊断包增补脱敏传输参数与运行期实际命中中转/出口摘要，并新增一键轮换云端中转密钥运维脚本 `scripts/relay/rotate_relay_secrets.mjs`。

### 全站特殊窗口零重叠重塑、首启 AI 全权托管与开屏预下载更新体验
- **全站 `920×620`～`1280×800` 响应式零重叠重塑**：重构首页「组内快选」为浮层防挤压双行布局，彻底解决窄窗下节点名被挤没问题；精算「节点与测速」「节点管理」主表列宽，消灭窄窗表头/单元格文字重影叠压且保证默认 `1200×780` 窗口零横滚全列可点；智能多选组非成员卡内联化与 `<1280px` 标题栏下方右侧滑出抽屉；全站叠层统一与底中轻提示、极窄悬浮胶囊保留核心状态、全部弹窗 `620px` 矮窗完整可滚。
- **首次启动 AI 全权代管引导（仅首启触发）**：新安装首次打开自动展示醒目引导弹窗，一键复制脱敏指令即可交给任意 AI Agent 全权配置节点、测速与排障，且绝不对老用户或后续重开高频打扰；在保留全部 8 大功能页与全部高阶配置的前提下重构渐进式默认体验。
- **后台静默预下载 + 开屏询问重启 / 跳过版本删包更新弹窗**：新版本默认在后台流式校验预下载，下次打开应用时弹出清晰询问框（立即重启更新 / 稍后提醒 / 跳过此版本不再提醒并立刻清理预下载安装包），便携版支持受控换轨与防白屏回正（注：`v0.1.0 -> v0.1.1` 由旧版流程完成，自 `v0.1.1` 起向后续版本正式全面生效）。

### 软路由 / 透明网关导出、手写规则兼容、加密 DNS 与多端同步
- **一键导出给软路由 / 透明网关（桌面端 + `catcloud config export-gateway`）**：新增四语导出弹窗与命令行子命令，提供「仅国内中转与防环片段」「完整透明网关配置（OpenWrt / Linux 旁路由 TProxy，自动关闭桌面 TUN）」「优选节点 + 中转片段」三档模式，默认 AST 级脱敏预览防误发，可手动切换为含真实凭据一键复制或保存 `.yaml`。
- **完整兼容自己手写规则与内联 YAML 覆写**：分流规则页新增默认折叠高阶区，支持批量粘贴原始规则（兼容正则、`RULE-SET` 与 `AND/OR/NOT`）、一键切换「纯自写规则模式」（保留最底层防环与局域网直连，跳过内置国内/AI 规则干预并尊重自写 `MATCH`），以及直接粘贴 `rule-providers:` 等内联 YAML 覆写并在落盘前实时编译校验。
- **加密 DNS 异构备份与多端端到端加密同步**：修复单上游 DoH 证书故障与 IPv6 混合池黑洞，支持局域网互传与二维码中转同步配置（含 Android 端 `arm64-v8a` 协同基线），并同步修复社区反馈的 Issue #1/#2/#3 与 Windows 安装包架构防误装拦截。

## [0.1.0] - 2026-11-25

### Campus Network Hardening & Honest TUN Privilege Gate
- **Pure-IP DoH 443 Default & Schema v2 -> v3 Auto-Migration**: Upgraded default `default_nameserver`, `direct_nameserver`, and `proxy_server_nameserver` from plaintext UDP 53 to pure-IP DoH 443 (`https://223.5.5.5/dns-query`, `https://1.12.12.12/dns-query`) with non-destructive migration preserving custom DNS settings, solving campus networks that block outbound UDP 53 while keeping `+.edu.cn` and LAN suffixes on `system` DNS.
- **Honest Virtual NIC (TUN) Privilege Gate**: Strictly separated persisted TUN intent (`tun_configured`) from effective runtime state (`tun_enabled`) across Core, CLI, Desktop, Tray, and all four UI surfaces (Overview, Sidebar, Floating Capsule, Settings). Standard non-elevated runs never falsely report TUN active and offer one-click UAC elevation or a clean "disable TUN for now" opt-out.
- **Runtime Controller Metadata & Zero-401 CLI Stethoscope**: Added atomic restricted `data/run/runtime-controller.json` metadata (with PID liveness verification, L2 secret rotation refresh, shifted port preservation, exit/crash cleanup, and `serde_yaml_ng` `runtime.yaml` fallback) so local `catcloud net doctor`, `net connections`, `net match`, and `config reload` authenticate seamlessly against the active desktop core without exposing secrets.

### Share Bundles, AI Assistant, Multi-Language UI & Domestic Relay Upgrades
- **Friend-Friendly & Agent-Friendly `.zip` Share Bundles (`catcloud-share/v1`)**: Select arbitrary proxy nodes and domestic `:443` relays to export as a portable `.zip` with human/agent-readable `README.md` + `manifest.json`, with one-click preview, deduplicated import, and Zip-Slip/symlink/Zip-Bomb protection (GUI + `catcloud share`).
- **Dedicated AI Assistant Menu, 4-Language UI & One-Click GitHub Issue Feedback**: Promoted **AI Assistant** to a top-level sidebar menu featuring 8 four-language (`zh-CN` / `en` / `ja` / `ru`) bundled guides, one-click sanitized onboarding & troubleshooting packs (with 256-entry key-event ring), and pre-filled sanitized GitHub Issue reporting.
- **Domestic `:443` Pre-Acceleration (AnyTLS / Hysteria2 / Global WinDivert)**: Added real per-relay upload/download speed testing via isolated temporary cores (`preaccel test --speed`), `tfo: true` + `AnyTLS` idle session pooling + conservative `Hysteria2` bandwidth defaults, unified master pre-acceleration switch across Overview/Capsule/PreAccel/Tray, pure-loopback WinDivert dataplane self-test with automatic anti-disconnect fallback and deduplicated security guidance, and domestic QUIC UDP 443 allow-before-reject rules for smooth domestic IM media loading.
- **Smart Multi-Group Health Pool & Live Capture Wizard**: Added dual-origin (`gstatic` + `Cloudflare`) watchdog with 1.5s retry-before-penalize, exponential cooldown (`60s -> 180s -> 600s`), probation recovery, EWMA anti-flapping, background task persistence across route/window switches, `1->2->3` live capture wizard with PE display-name extraction, subscription rename/merge, and non-polluting golden-node view sorting.

### Cross-Platform Packaging, CI/CD & Bundled Headless CLI
- **Out-of-the-Box Multi-Platform Bundles**: Bundled official verified `mihomo` and headless `catcloud` CLI directly into Windows (MSI, NSIS, Portable ZIP with `portable.flag` & QuickStart), macOS (Apple Silicon & Intel `.dmg` / `.app.tar.gz`), and Linux (`.AppImage` / `.deb` / `.rpm`), alongside standalone zero-GTK/WebKit CLI archives, `SHA256SUMS.txt`, and `latest.json` next-launch auto-update manifests.
- **Performance & Memory Footprint**: Destroyable WebView2 windowless tray mode (`<= 70 MB` RAM budget), active-node YAML pruning (`>90%` reduction in rule mode), `geodata-loader: memconservative`, adaptive `GOMEMLIMIT`, `Global -> Rule` heap reclaim guard, and OS-native zero-zombie subprocess cleanup (`JobGuard`).
