package io.github.jurybu.catcloud.engine

import io.github.jurybu.catcloud.data.AppSettings
import io.github.jurybu.catcloud.data.CHAIN_DIALER_CLEARED_SENTINEL
import io.github.jurybu.catcloud.data.MultiGroupRecord
import io.github.jurybu.catcloud.data.NodeFingerprint
import io.github.jurybu.catcloud.data.PreAccelDispatchStrategy
import io.github.jurybu.catcloud.data.PreAccelRelayRecord
import io.github.jurybu.catcloud.data.ProxyMode
import io.github.jurybu.catcloud.data.ProxyNodeRecord
import io.github.jurybu.catcloud.data.RouteMode
import org.json.JSONArray
import org.json.JSONObject
import org.yaml.snakeyaml.DumperOptions
import org.yaml.snakeyaml.Yaml
import java.net.InetAddress
import java.net.ServerSocket
import java.net.URI
import java.util.Base64

data class CompiledAndroidConfig(
    val yaml: String,
    val activeNodeCount: Int,
    val relayCount: Int,
    val dialerWrappedCount: Int,
    val activeGroupOrNodeName: String,
    val pruned: Boolean,
    val warnings: List<String>,
    val controllerGroupName: String = activeGroupOrNodeName,
    val localMixedPort: Int = 0,
    val localMixedSecret: String = "",
    val effectiveTunMtu: Int = 1500,
    val multiCloudLbActive: Boolean = false,
    val distinctRelayHosts: Int = 0,
    val compiledNodeNameById: Map<String, String> = emptyMap(),
    val compiledGroupNameById: Map<String, String> = emptyMap(),
    val chainOnlyGroupIds: Set<String> = emptySet(),
    val chainGroupNames: List<String> = emptyList(),
    val fallbackPoolMap: Map<String, String> = emptyMap(),
)

/** Alias matching cross-module contract naming. */
typealias CompiledConfig = CompiledAndroidConfig

/**
 * Android-native Mihomo YAML compiler maintaining 100% behavioral parity with desktop
 * `crates/catcloud-core/src/core_adapter/config_compiler.rs` & `preaccel/generator.rs`:
 * - Pure-IP domestic `:443` pre-acceleration (no SNI, `skip-cert-verify: true`, VLESS `servername: ""`)
 * - Domestic 204 active-standby fallback (hicloud/miui only; hard-rejects 11 overseas probe domains; `DIRECT` fail-open)
 * - Top-level anti-loop rules + campus pure-IP DoH + `+.edu.cn` system DNS policy
 * - Domestic QUIC allow + overseas UDP/443 reject
 * - Conservative domestic direct whitelist (zero GeoData required)
 * - Complete stripping of desktop `PROCESS-NAME*` / `PROCESS-PATH*` rules
 * - Active-set graph pruning (~93% reduction) when `nodes.size > 32 && proxyMode != GLOBAL`
 */
object ConfigCompiler {

    const val PREACCEL_SELECT_GROUP = "⚡ 国内预加速入口"
    const val PREACCEL_FALLBACK_GROUP = "🔄 预加速自动双活"
    const val PREACCEL_LB_GROUP = "⚖️ 预加速多云均衡"
    const val DEFAULT_FALLBACK_GROUP = "🐱 猫猫云梯"
    const val SINGLE_NODE_GROUP = "单节点直选"

    const val DEFAULT_DOMESTIC_204_PRIMARY = "https://connectivitycheck.platform.hicloud.com/generate_204"
    const val DEFAULT_DOMESTIC_204_FALLBACK = "https://connect.rom.miui.com/generate_204"
    const val LEGACY_DOMESTIC_204_PRIMARY = "http://connectivitycheck.platform.hicloud.com/generate_204"
    const val LEGACY_DOMESTIC_204_FALLBACK = "http://connect.rom.miui.com/generate_204"
    const val DEFAULT_LOAD_BALANCE_URL = "https://cp.cloudflare.com/generate_204"
    const val ANYTLS_DEFAULT_IDLE_CHECK_INTERVAL_SEC = 10
    const val ANYTLS_DEFAULT_IDLE_TIMEOUT_SEC = 15
    const val MAX_DYNAMIC_EXCLUDE_CIDRS = 16
    const val MAX_EXPLICIT_CHAIN_DIALER_HOPS = 2
    const val DOUBLE_HOP_TUN_MTU = 1320
    const val DEFAULT_TUN_MTU = 1500

    /**
     * Sanitize a domestic relay display name into a Mihomo proxy name safe for single-segment
     * HTTP controller URLs (`/proxies/<name>/delay`), aligned 1:1 with desktop `v0.3.4`:
     * `/` -> `／`, `\` -> `＼`, `#` -> `＃`, and ASCII/ISO control characters stripped.
     */
    fun sanitizeCompiledRelayProxyName(raw: String): String {
        val out = StringBuilder(raw.length)
        for (ch in raw.trim()) {
            when {
                ch == '/' -> out.append('／')
                ch == '\\' -> out.append('＼')
                ch == '#' -> out.append('＃')
                ch.isISOControl() -> Unit
                else -> out.append(ch)
            }
        }
        return out.toString().trim()
    }

    fun normalizeLogLevel(raw: String?): String = when (raw?.trim()?.lowercase()) {
        "debug", "info", "warning", "error" -> raw.trim().lowercase()
        else -> "info"
    }

    fun normalizeTunStack(raw: String?): String = when (raw?.trim()?.lowercase()) {
        "gvisor", "mixed", "system" -> raw.trim().lowercase()
        else -> "gvisor"
    }

    val DEFAULT_PURE_IP_DOH_DOMESTIC = listOf(
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
    )
    val DEFAULT_DOMESTIC_ENCRYPTED_DNS = DEFAULT_PURE_IP_DOH_DOMESTIC
    val DEFAULT_OVERSEAS_DOH = listOf(
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query",
    )

    /** Mainstream domestic ISP & cloud IPv6 prefixes routed DIRECT without GeoIP files. */
    val DOMESTIC_IPV6_DIRECT_CIDRS = listOf(
        "2408:8000::/20",
        "2409:8000::/20",
        "240e::/18",
        "240c::/20",
        "2402:4e00::/32",
        "2400:3200::/32",
        "2407:c080::/32",
        "2404:c800::/32",
    )

    /** 11 overseas probe domain suffixes strictly forbidden on domestic pre-accel health checks. */
    val FORBIDDEN_DOMESTIC_PROBE_SUFFIXES = listOf(
        "gstatic.com",
        "google.com",
        "googleapis.com",
        "googleusercontent.com",
        "youtube.com",
        "cloudflare.com",
        "captive.apple.com",
        "detectportal.firefox.com",
        "connectivitycheck.android.com",
        "msftconnecttest.com",
        "msftncsi.com",
    )

    val DOMESTIC_QUIC_DIRECT_DOMAINS = listOf(
        "cn", "qq.com", "qpic.cn", "qlogo.cn", "gtimg.cn", "gtimg.com",
        "weixin.qq.com", "wechat.com", "tencent.com",
        "qcloud.com", "myqcloud.com", "qcloudimg.com", "qcloudcdn.com", "tencentcs.com", "tencent-cloud.net",
        "bilibili.com", "bilivideo.com", "bilivideo.cn",
        "byteimg.com", "douyinvod.com", "xhscdn.com", "xhscdn.net", "alicdn.com",
    )

    val ALWAYS_DOMESTIC_AND_SYSTEM_CDN_DOMAINS = listOf(
        "msftconnecttest.com", "msftncsi.com", "wns.windows.com", "notify.windows.com",
        "time.windows.com", "windowsupdate.com", "update.microsoft.com",
        "dl.delivery.mp.microsoft.com", "tlu.dl.delivery.mp.microsoft.com",
        "icloud.com.cn", "push.apple.com", "time.apple.com", "swcdn.apple.com",
        "appldnld.apple.com", "mesu.apple.com", "updates-http.cdn-apple.com",
        "osxapps.itunes.apple.com", "steamcontent.com", "steamserver.net",
        "dl.steam.clngaa.com", "dl.steam.ksyna.com", "st.dl.eccdnx.com",
        "st.dl.pinyuncloud.com", "st.dl.bscstorage.net", "xz.pphimalayanrt.com",
        "ntp.aliyun.com", "ntp.tencent.com", "cn.pool.ntp.org",
    )

    /** Conservative strictly-domestic sites & core CDNs (no GeoSite/GeoIP files needed). */
    val CONSERVATIVE_DOMESTIC_DIRECT_DOMAINS = listOf(
        "qq.com", "qzone.qq.com", "weixin.qq.com", "weixinbridge.com", "servicewechat.com",
        "gtimg.cn", "gtimg.com", "qpic.cn", "qlogo.cn", "wechat.com",
        "wechatpay.com", "tenpay.com", "tencent.com", "myapp.com", "myqcloud.com", "qcloud.com",
        "qcloudimg.com", "qcloudcdn.com", "tencentcs.com", "tencent-cloud.net",
        "cdntips.com", "cdntips.net", "dnsv1.com", "tcdnvod.com",
        "smtcdns.com", "smtcdns.net", "ovscdns.com", "ovscdns.net",
        "taobao.com", "tmall.com", "tbcdn.cn", "alicdn.com", "aliyuncs.com", "aliyun.com",
        "mmstat.com", "ucweb.com",
        "alipay.com", "alipayobjects.com", "dingtalk.com", "amap.com", "autonavi.com",
        "douyin.com", "bytedance.com", "byteimg.com", "bytefcdn.com", "bytegoofy.com", "bytednsdoc.com",
        "zjcdn.com", "amemv.com", "ixigua.com", "toutiaovod.com",
        "pstatp.com", "snssdk.com", "toutiao.com", "iesdouyin.com", "douyinvod.com", "volces.com", "volcengine.com",
        "feishu.cn", "bilibili.com", "bilivideo.com", "bilivideo.cn", "hdslb.com",
        "biliapi.com", "biliapi.net", "b23.tv", "163.com", "126.net", "126.com", "music.126.net",
        "netease.com", "ydstatic.com", "youdao.com", "baidu.com", "bdimg.com",
        "bdstatic.com", "baidustatic.com", "bdydns.com", "bcebos.com", "baidupcs.com", "jd.com", "360buyimg.com",
        "ksyun.com", "ksyungslb.com", "qiniudn.com", "qbox.me", "upaiyun.com", "upyun.com",
        "zhihu.com", "zhimg.com", "xiaohongshu.com", "xhscdn.com", "xhscdn.net", "weibo.com",
        "sinaimg.cn", "douban.com", "doubanio.com", "meituan.com", "meituan.net", "sankuai.com", "ele.me",
        "dianping.com", "pinduoduo.com", "ctrip.com", "12306.cn", "wps.cn", "kdocs.cn",
        "iqiyi.com", "youku.com", "mgtv.com", "migu.cn",
        "huya.com", "douyu.com", "kuaishou.com", "aliyundrive.com", "alipan.com",
        "quark.cn", "csdn.net", "gitee.com", "juejin.cn", "npmmirror.com",
        "mi.com", "xiaomi.com", "xiaomi.net", "mi-img.com", "miui.com",
        "huawei.com", "hicloud.com", "hihonor.com", "vmall.com",
        "oppo.com", "vivo.com.cn", "heytapimage.com", "redmagic.gg",
        "10086.cn", "189.cn", "10010.com",
        "sf-express.com", "cainiao.com", "edu.cn",
        "ztems.com", "nubia.com", "weatherol.com", "sogou.com", "getui.com",
        "weixin.com", "kuiniuca.com", "onethingpcs.com", "zhuanzfx.com",
    )

    private val AI_DNS_POLICY_DOMAINS = listOf(
        "+.anthropic.com", "+.claude.ai", "+.claude.com", "+.openai.com",
        "api.openai.com", "ios.chat.openai.com", "+.chatgpt.com", "ab.chatgpt.com",
        "+.google.com", "+.googleapis.com", "+.gstatic.com", "+.googleusercontent.com",
        "+.antigravity.google", "+.windsurf.com", "+.codeium.com",
        "+.codeiumdata.com", "+.devin.ai", "+.cognition.ai", "+.exafunction.com",
        "+.github.com", "+.x.com", "+.twitter.com", "+.twimg.com", "+.t.co",
    )

    private val DEFAULT_AI_ROUTING_DOMAINS = listOf(
        "ab.chatgpt.com", "ios.chat.openai.com", "api.openai.com",
        "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
        "anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com",
        "google.com", "googleapis.com", "gstatic.com", "gemini.google.com",
        "aistudio.google.com", "generativelanguage.googleapis.com",
        "antigravity.google", "cloudcode-pa.googleapis.com",
        "windsurf.com", "codeium.com", "codeiumdata.com", "devin.ai",
        "cognition.ai", "exafunction.com", "cursor.com", "githubcopilot.com",
    )

    private val CAMPUS_INTRANET_DNS_DOMAINS = listOf(
        "+.edu.cn", "+.lan", "+.local", "+.localdomain", "+.internal", "+.home.arpa",
    )

    /**
     * Fast-reject Android Private DNS (Automatic) probes sent to Mihomo's TUN virtual DNS
     * addresses on port 853. Mihomo TUN `dns-hijack` handles port 53 only; without these
     * rules ahead of `172.16.0.0/12` and `fc00::/7`, probes fall through to `DIRECT` and log
     * repeated `i/o timeout` warnings.
     */
    private val TUN_VIRTUAL_DNS_DOT_REJECT_RULES = listOf(
        "AND,((DST-PORT,853),(IP-CIDR,172.19.0.2/32,no-resolve)),REJECT",
        "AND,((DST-PORT,853),(IP-CIDR6,fdfe:dcba:9876::2/128,no-resolve)),REJECT",
    )

    private val PRIVATE_LAN_DIRECT_RULES = listOf(
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
        "AND,((NETWORK,TCP),(IP-CIDR,224.0.0.0/4,no-resolve)),REJECT",
        "AND,((NETWORK,TCP),(IP-CIDR6,ff00::/8,no-resolve)),REJECT",
        "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
        "IP-CIDR,255.255.255.255/32,DIRECT,no-resolve",
        "IP-CIDR6,::1/128,DIRECT,no-resolve",
        "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
        "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
        "DOMAIN-SUFFIX,local,DIRECT",
        "DOMAIN-SUFFIX,localhost,DIRECT",
        "DOMAIN-SUFFIX,localdomain,DIRECT",
        "DOMAIN-SUFFIX,home.arpa,DIRECT",
        "DOMAIN-SUFFIX,lan,DIRECT",
        "DOMAIN-SUFFIX,internal,DIRECT",
    )

    private val DOMESTIC_PUBLIC_DNS_DIRECT_RULES = listOf(
        "IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
        "IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
        "IP-CIDR,1.12.12.12/32,DIRECT,no-resolve",
        "IP-CIDR,119.29.29.29/32,DIRECT,no-resolve",
        "IP-CIDR,119.28.28.28/32,DIRECT,no-resolve",
        "IP-CIDR,120.53.53.53/32,DIRECT,no-resolve",
        "IP-CIDR,114.114.114.114/32,DIRECT,no-resolve",
        "IP-CIDR,114.114.115.115/32,DIRECT,no-resolve",
        "IP-CIDR,180.76.76.76/32,DIRECT,no-resolve",
        "IP-CIDR,180.184.1.1/32,DIRECT,no-resolve",
        "IP-CIDR,180.184.2.2/32,DIRECT,no-resolve",
        "IP-CIDR,1.2.4.8/32,DIRECT,no-resolve",
        "IP-CIDR,210.2.4.8/32,DIRECT,no-resolve",
        "DOMAIN,dns.alidns.com,DIRECT",
        "DOMAIN,doh.pub,DIRECT",
        "DOMAIN,dot.pub,DIRECT",
        "DOMAIN,dns.pub,DIRECT",
    )

    private val DESKTOP_PROCESS_RULE_PREFIXES = listOf(
        "PROCESS-NAME,",
        "PROCESS-NAME-REGEX,",
        "PROCESS-PATH,",
        "PROCESS-PATH-REGEX,",
    )

    fun isForbiddenDomesticProbeHost(host: String): Boolean {
        val norm = host.trim().trimEnd('.').lowercase()
        if (norm.isEmpty()) return false
        return FORBIDDEN_DOMESTIC_PROBE_SUFFIXES.any { suffix ->
            norm == suffix || norm.endsWith(".$suffix")
        }
    }

    fun validateDomesticProbeUrl(rawUrl: String): String {
        val trimmed = rawUrl.trim()
        require(trimmed.isNotEmpty()) { "国内探活 URL 不能为空" }
        val u = runCatching { URI(trimmed) }.getOrElse {
            throw IllegalArgumentException("无效的国内探活 URL: $trimmed")
        }
        val scheme = u.scheme?.lowercase() ?: ""
        require(scheme == "http" || scheme == "https") { "国内探活 URL 必须为 http:// 或 https://" }
        val host = u.host?.trim()?.removePrefix("[")?.removeSuffix("]")?.takeIf { it.isNotEmpty() }
            ?: throw IllegalArgumentException("国内探活 URL 缺少主机名")
        require(!isForbiddenDomesticProbeHost(host)) {
            "禁止将海外域名 `$host` 用作国内 443 预加速探活目标；请使用 hicloud 或 miui 国内 204 端点"
        }
        return trimmed
    }

    fun validateRelayStrict(relay: PreAccelRelayRecord) {
        require(relay.server.trim().isNotEmpty()) { "中转服务器地址不能为空" }
        require(relay.port in 1..65535) { "中转端口无效: ${relay.port}" }
        val proto = NodeFingerprint.normalizeRelayProtocol(relay.protocol)
        require(proto in setOf("anytls", "trojan", "vless", "hysteria2", "tuic")) {
            "不支持的国内中转协议: ${relay.protocol}"
        }
        require(relay.password.trim().isNotEmpty()) { "中转凭据不能为空" }
        if (relay.port == 443 && relay.hasNonEmptySni()) {
            throw IllegalArgumentException(
                "国内 :443 纯 IP 中转严禁配置 SNI/servername (`${relay.sni}`)，避免触发云厂商 443 SNI 阻断"
            )
        }
        if (isPureIp(relay.server) && !relay.skipCertVerify) {
            throw IllegalArgumentException("纯 IP 自签国内中转必须开启 skip_cert_verify=true")
        }
    }

    fun allocateLoopbackPort(): Int =
        runCatching {
            ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        }.getOrDefault(29190)

    fun compile(
        settings: AppSettings,
        nodes: List<ProxyNodeRecord>,
        groups: List<MultiGroupRecord>,
        relays: List<PreAccelRelayRecord>,
        extraPrependRules: List<String> = emptyList(),
        compileAllNodes: Boolean = false,
        extraIncludedNodeIds: Set<String> = emptySet(),
        localMixedPort: Int = 0,
        localMixedSecret: String = "",
        extraProxyOnlyNodeIds: Set<String> = emptySet(),
        preferredSelectedByGroup: Map<String, String> = emptyMap(),
    ): CompiledAndroidConfig {
        val warnings = ArrayList<String>()
        val probeUrl = validateDomesticProbeUrl(settings.preaccelProbeUrl)
        val fallbackProbeUrl = settings.preaccelFallbackProbeUrl.trim()
            .takeIf { it.isNotEmpty() }
            ?.let { validateDomesticProbeUrl(it) }

        val enabledRelays = relays
            .filter { it.enabled }
            .sortedWith(compareBy<PreAccelRelayRecord> { it.priority }.thenBy { it.id })
        val preaccelActive = settings.preaccelEnabled && enabledRelays.isNotEmpty()

        val normalizedExtraNodeIds = extraIncludedNodeIds
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .toSet()

        val normalizedProxyOnlyNodeIds = extraProxyOnlyNodeIds
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .toSet()

        val chainIndex = ChainResolutionIndex(nodes, groups)
        val selection = selectNodesAndGroups(
            settings = settings,
            nodes = nodes,
            groups = groups,
            extraPrependRules = extraPrependRules,
            compileAllNodes = compileAllNodes,
            extraIncludedNodeIds = normalizedExtraNodeIds,
            chainIndex = chainIndex,
        )
        val selectedNodes = selection.nodes
        val allowedGroupIds = selection.allowedGroupIds
        val pruned = selection.pruned
        val chainOnlyGroupIds = selection.chainOnlyGroupIds

        val visibleGroups = groups.filter { g ->
            (allowedGroupIds == null || allowedGroupIds.contains(g.id.trim())) &&
                canonicalGroupName(g).isNotEmpty()
        }
        val selectedNodeIdSet = selectedNodes.map { it.id.trim() }.toHashSet()
        val visibleGroupIdSet = visibleGroups.map { it.id.trim() }.toHashSet()

        val enabledNodeByTrimmedId = HashMap<String, ProxyNodeRecord>(nodes.size)
        for (n in nodes) {
            if (n.enabled) {
                val nid = n.id.trim()
                if (nid.isNotEmpty()) enabledNodeByTrimmedId[nid] = n
            }
        }
        val allGroupByTrimmedId = LinkedHashMap<String, MultiGroupRecord>(groups.size)
        for (g in groups) {
            val gid = g.id.trim()
            if (gid.isNotEmpty() && canonicalGroupName(g).isNotEmpty()) {
                allGroupByTrimmedId[gid] = g
            }
        }

        // Expand temporary latency-probe nodes along transitive chain dialer dependencies
        // (pulling in required upstream nodes and uncompiled relay groups) while keeping
        // them strictly isolated from active groups and effective TUN MTU.
        val proxyOnlyNodeIdSet = LinkedHashSet<String>()
        val extraProxyOnlyGroupIdSet = LinkedHashSet<String>()
        if (normalizedProxyOnlyNodeIds.isNotEmpty()) {
            val probeNodeQueue = ArrayDeque<String>()
            val probeGroupQueue = ArrayDeque<String>()
            val processedProbeNodes = HashSet<String>()
            val processedProbeGroups = HashSet<String>()

            for (rawId in normalizedProxyOnlyNodeIds) {
                if (rawId in enabledNodeByTrimmedId && rawId !in selectedNodeIdSet) {
                    if (proxyOnlyNodeIdSet.add(rawId)) {
                        probeNodeQueue.addLast(rawId)
                    }
                }
            }

            while (probeNodeQueue.isNotEmpty() || probeGroupQueue.isNotEmpty()) {
                while (probeNodeQueue.isNotEmpty()) {
                    val nid = probeNodeQueue.removeFirst()
                    if (!processedProbeNodes.add(nid)) continue
                    val node = enabledNodeByTrimmedId[nid] ?: continue
                    val target = chainIndex.resolveEffectiveTarget(node) ?: continue
                    when (target) {
                        is ChainTarget.Node -> {
                            val tid = target.nodeId
                            if (tid in enabledNodeByTrimmedId && tid !in selectedNodeIdSet) {
                                if (proxyOnlyNodeIdSet.add(tid)) {
                                    probeNodeQueue.addLast(tid)
                                }
                            }
                        }
                        is ChainTarget.Group -> {
                            val tgid = target.groupId
                            if (tgid in allGroupByTrimmedId && tgid !in visibleGroupIdSet) {
                                if (extraProxyOnlyGroupIdSet.add(tgid)) {
                                    probeGroupQueue.addLast(tgid)
                                }
                            }
                        }
                    }
                }

                while (probeGroupQueue.isNotEmpty()) {
                    val gid = probeGroupQueue.removeFirst()
                    if (!processedProbeGroups.add(gid)) continue
                    val g = allGroupByTrimmedId[gid] ?: continue
                    for (rawMemberId in g.memberNodeIds) {
                        val mid = rawMemberId.trim()
                        if (mid in enabledNodeByTrimmedId && mid !in selectedNodeIdSet) {
                            if (proxyOnlyNodeIdSet.add(mid)) {
                                probeNodeQueue.addLast(mid)
                            }
                        }
                    }
                }
            }
        }

        val proxyOnlyNodes = if (proxyOnlyNodeIdSet.isEmpty()) {
            emptyList()
        } else {
            nodes.filter { it.enabled && it.id.trim() in proxyOnlyNodeIdSet }
        }
        val extraProxyOnlyGroups = if (extraProxyOnlyGroupIdSet.isEmpty()) {
            emptyList()
        } else {
            groups.filter { it.id.trim() in extraProxyOnlyGroupIdSet && canonicalGroupName(it).isNotEmpty() }
        }

        val effectiveMixedPort = if (localMixedPort in 1..65535) localMixedPort else 0
        val effectiveMixedSecret = if (effectiveMixedPort > 0) localMixedSecret.trim() else ""

        val root = LinkedHashMap<String, Any>()
        root["mixed-port"] = effectiveMixedPort
        root["allow-lan"] = false
        root["bind-address"] = "127.0.0.1"
        if (effectiveMixedPort > 0 && effectiveMixedSecret.isNotEmpty()) {
            root["authentication"] = listOf("catcloud:$effectiveMixedSecret")
        }
        root["mode"] = settings.proxyMode.wireValue
        root["log-level"] = normalizeLogLevel(settings.logLevel)
        root["ipv6"] = true
        root["unified-delay"] = true
        root["tcp-concurrent"] = true
        root["keep-alive-idle"] = 45
        root["keep-alive-interval"] = 15
        root["find-process-mode"] = "off"
        root["geodata-mode"] = false
        root["geo-auto-update"] = false
        root["geodata-loader"] = "memconservative"
        root["profile"] = mapOf(
            "store-selected" to false,
            "store-fake-ip" to false,
        )
        root["tun"] = mapOf("enable" to false)

        // Sniffer: preserve QUIC SNI extraction for domestic IM direct rules without GeoIP;
        // keep HTTP override-destination=false to align with desktop v0.3.4 (prevents QQ :80 protocol rewrite).
        val sniffMap = LinkedHashMap<String, Any>()
        sniffMap["HTTP"] = mapOf("ports" to listOf(80, "8080-8880"), "override-destination" to false)
        sniffMap["TLS"] = mapOf("ports" to listOf(443, 8443))
        if (!settings.blockQuicUdp443 || settings.domesticDirectEnabled) {
            sniffMap["QUIC"] = mapOf("ports" to listOf(443, 8443))
        }
        root["sniffer"] = linkedMapOf(
            "enable" to true,
            "force-dns-mapping" to true,
            "parse-pure-ip" to true,
            "override-destination" to false,
            "sniff" to sniffMap,
            "skip-domain" to listOf("Mijia Cloud", "+.push.apple.com"),
        )

        // Anti-loop rules & fake-ip-filter
        val antiLoopRules = ArrayList<String>()
        val antiLoopFakeIp = ArrayList<String>()

        if (preaccelActive) {
            for (r in enabledRelays) {
                val s = r.server.trim()
                if (s.isEmpty()) continue
                pushUnique(antiLoopRules, directRuleForHostOrIp(s))
                if (!isPureIp(s)) pushUnique(antiLoopFakeIp, s.lowercase())
            }
            listOfNotNull(probeUrl, fallbackProbeUrl).forEach { uStr ->
                extractHost(uStr)?.let { host ->
                    pushUnique(antiLoopRules, directRuleForHostOrIp(host))
                    if (!isPureIp(host)) pushUnique(antiLoopFakeIp, host.lowercase())
                }
            }
            pushUnique(antiLoopRules, "DOMAIN-SUFFIX,hicloud.com,DIRECT")
            pushUnique(antiLoopRules, "DOMAIN-SUFFIX,miui.com,DIRECT")
            pushUnique(antiLoopFakeIp, "+.hicloud.com")
            pushUnique(antiLoopFakeIp, "+.miui.com")
        }

        for (rawEntry in settings.campusDirectDomains) {
            val e = rawEntry.trim()
            if (e.isEmpty() || isDesktopProcessRule(e)) continue
            if (e.contains(',')) {
                pushUnique(antiLoopRules, e)
            } else if (isPureIp(e)) {
                pushUnique(antiLoopRules, directRuleForHostOrIp(e))
            } else {
                val clean = e.removePrefix("*.").removePrefix("+.")
                pushUnique(antiLoopRules, "DOMAIN-SUFFIX,$clean,DIRECT")
                pushUnique(antiLoopFakeIp, e)
            }
        }

        // Business node domain servers in fake-ip-filter (scoped to pruned `selectedNodes` + temp probe nodes)
        for (n in selectedNodes) {
            val host = n.server.trim().removePrefix("[").removeSuffix("]")
            if (host.isNotEmpty() && !isPureIp(host)) {
                pushUnique(antiLoopFakeIp, host.lowercase())
            }
        }
        for (n in proxyOnlyNodes) {
            val host = n.server.trim().removePrefix("[").removeSuffix("]")
            if (host.isNotEmpty() && !isPureIp(host)) {
                pushUnique(antiLoopFakeIp, host.lowercase())
            }
        }

        // DNS section: campus pure-IP DoH + `+.edu.cn` system DNS + AI overseas DoH policy
        root["dns"] = buildDnsSection(settings, antiLoopFakeIp)

        // Phase 1: Pre-reserve built-in names + all visible group names before allocating relay
        // and node names so a proxy and proxy-group can never collide in Mihomo's namespace.
        val usedNames = hashSetOf(
            "DIRECT",
            "REJECT",
            "PASS",
            PREACCEL_SELECT_GROUP,
            PREACCEL_FALLBACK_GROUP,
            PREACCEL_LB_GROUP,
            SINGLE_NODE_GROUP,
            DEFAULT_FALLBACK_GROUP,
        )
        val groupIdToName = LinkedHashMap<String, String>(visibleGroups.size + extraProxyOnlyGroups.size)
        val compiledGroupNameById = LinkedHashMap<String, String>(visibleGroups.size)
        for (group in visibleGroups) {
            val gid = group.id.trim()
            val baseName = canonicalGroupName(group)
            val uniqueName = makeUniqueName(baseName, usedNames)
            groupIdToName[gid] = uniqueName
            if (gid.isNotEmpty()) {
                compiledGroupNameById[gid] = uniqueName
            }
        }

        val compiledProxies = ArrayList<MutableMap<String, Any?>>()
        val relayIdToName = HashMap<String, String>()
        val relayNamesOrdered = ArrayList<String>()

        if (preaccelActive) {
            for ((idx, relay) in enabledRelays.withIndex()) {
                val sanitizedName = sanitizeCompiledRelayProxyName(relay.name)
                val sanitizedId = sanitizeCompiledRelayProxyName(relay.id)
                val baseName = sanitizedName.ifEmpty {
                    sanitizedId.ifEmpty { "PreAccel-${idx + 1}" }
                }
                val uniqueName = makeUniqueName(baseName, usedNames)
                compiledProxies.add(buildRelayProxyMap(relay, uniqueName).toMutableMap())
                relayIdToName[relay.id] = uniqueName
                relayNamesOrdered.add(uniqueName)
            }
        }

        val relaySelection = if (preaccelActive) {
            NodeFingerprint.selectPhysicalHostRelays(enabledRelays)
        } else {
            null
        }
        val allRelaysSupportIpv6 = preaccelActive && NodeFingerprint.relaysSupportIpv6(enabledRelays)

        val nodeIdToName = LinkedHashMap<String, String>(selectedNodes.size)
        val selectedNodeNameByTrimmedId = LinkedHashMap<String, String>(selectedNodes.size)
        val compiledNodeNameById = LinkedHashMap<String, String>(selectedNodes.size + proxyOnlyNodes.size)
        val compiledNodeNameByTrimmedId = LinkedHashMap<String, String>(selectedNodes.size + proxyOnlyNodes.size)
        val allCompiledNodeNames = ArrayList<String>(selectedNodes.size)
        val allCompiledNodeByTrimmedId = LinkedHashMap<String, ProxyNodeRecord>(selectedNodes.size + proxyOnlyNodes.size)

        for (node in selectedNodes) {
            val baseName = node.name.trim().ifEmpty { "Node-${node.id}" }
            val uniqueName = makeUniqueName(baseName, usedNames)
            val trimmedId = node.id.trim()
            nodeIdToName[node.id] = uniqueName
            selectedNodeNameByTrimmedId[trimmedId] = uniqueName
            compiledNodeNameById[node.id] = uniqueName
            compiledNodeNameByTrimmedId[trimmedId] = uniqueName
            allCompiledNodeNames.add(uniqueName)
            allCompiledNodeByTrimmedId[trimmedId] = node
        }

        // Reserve temporary relay group names strictly after selectedNodes so active node names
        // remain invariant during temporary latency-probe compilations.
        for (group in extraProxyOnlyGroups) {
            val gid = group.id.trim()
            val baseName = canonicalGroupName(group)
            groupIdToName[gid] = makeUniqueName(baseName, usedNames)
        }

        for (node in proxyOnlyNodes) {
            val baseName = node.name.trim().ifEmpty { "Node-${node.id}" }
            val uniqueName = makeUniqueName(baseName, usedNames)
            val trimmedId = node.id.trim()
            compiledNodeNameById[node.id] = uniqueName
            compiledNodeNameByTrimmedId[trimmedId] = uniqueName
            allCompiledNodeByTrimmedId[trimmedId] = node
        }

        val allCompiledNodes = ArrayList<ProxyNodeRecord>(selectedNodes.size + proxyOnlyNodes.size).apply {
            addAll(selectedNodes)
            addAll(proxyOnlyNodes)
        }
        val allCompiledGroups = ArrayList<MultiGroupRecord>(visibleGroups.size + extraProxyOnlyGroups.size).apply {
            addAll(visibleGroups)
            addAll(extraProxyOnlyGroups)
        }

        // Phase 1.5: Compile user multi-groups (plus temporary probe relay groups) first so we know
        // each group's cycle-safe real member IDs, chain validity, and cross-pool fallback edges.
        val upstreamDependentsByGroup = computeUpstreamChainDependentsByGroup(
            compiledNodes = allCompiledNodes,
            compiledGroups = allCompiledGroups,
            chainIndex = chainIndex,
        )

        val effectiveRequestedActiveGroupId = if (settings.routeMode == RouteMode.GROUP) {
            settings.activeGroupId?.trim()?.takeIf { it.isNotEmpty() }
        } else {
            null
        }
        val effectiveActiveGroupId: String? = if (settings.routeMode == RouteMode.GROUP) {
            visibleGroups
                .firstOrNull { it.id.trim() == effectiveRequestedActiveGroupId }
                ?.id?.trim()
                ?: visibleGroups.firstOrNull { it.id.trim() !in chainOnlyGroupIds }?.id?.trim()
        } else {
            null
        }

        var defaultMatchTarget: String? = null
        val compiledGroupMemberNodeIds = LinkedHashMap<String, List<String>>(allCompiledGroups.size)
        val chainValidGroupIds = HashSet<String>()

        val preparedVisibleGroups = ArrayList<PreparedGroupDraft>(visibleGroups.size)
        for (group in visibleGroups) {
            val gid = group.id.trim()
            val gName = groupIdToName[gid] ?: canonicalGroupName(group)
            val isChainOnly = gid in chainOnlyGroupIds
            val isChainReferenced = upstreamDependentsByGroup.containsKey(gid)
            val isEffectiveActive = gid == effectiveActiveGroupId
            if (isEffectiveActive) {
                defaultMatchTarget = gName
            }

            val excludedUpstreamIds = upstreamDependentsByGroup[gid]
            val members = ArrayList<String>()
            val realMemberNodeIds = ArrayList<String>()
            var hasValidStaticMember = false
            var hadStaticCyclicExclusion = false
            if (group.memberNodeIds.isNotEmpty()) {
                for (rawNid in group.memberNodeIds) {
                    val nid = rawNid.trim()
                    val proxyName = nodeIdToName[rawNid] ?: selectedNodeNameByTrimmedId[nid] ?: continue
                    if (excludedUpstreamIds != null && nid in excludedUpstreamIds) {
                        hadStaticCyclicExclusion = true
                        warnings.add("前置组「$gName」已剔除反引自身的落地节点「$proxyName」以防循环依赖")
                        continue
                    }
                    pushUnique(members, proxyName)
                    pushUnique(realMemberNodeIds, nid)
                    hasValidStaticMember = true
                }
            } else if (group.mode == "conditional_pool" && !isChainOnly) {
                for (node in selectedNodes) {
                    val nid = node.id.trim()
                    val proxyName = nodeIdToName[node.id] ?: continue
                    if (excludedUpstreamIds != null && nid in excludedUpstreamIds) continue
                    pushUnique(members, proxyName)
                    pushUnique(realMemberNodeIds, nid)
                }
            }
            if (isEffectiveActive && settings.routeMode == RouteMode.GROUP && normalizedExtraNodeIds.isNotEmpty()) {
                for (extraId in normalizedExtraNodeIds) {
                    val proxyName = nodeIdToName[extraId] ?: selectedNodeNameByTrimmedId[extraId] ?: continue
                    if (excludedUpstreamIds != null && extraId in excludedUpstreamIds) continue
                    pushUnique(members, proxyName)
                    pushUnique(realMemberNodeIds, extraId)
                }
            }

            if (group.mode == "conditional_pool" &&
                (isChainOnly || isChainReferenced) &&
                !hasValidStaticMember &&
                !hadStaticCyclicExclusion
            ) {
                warnings.add("前置池「$gName」为 conditional_pool 且缺少有效静态启用成员，已按无效空前置池处理")
            }

            compiledGroupMemberNodeIds[gid] = realMemberNodeIds
            val canServeAsChainTarget = if (group.mode == "conditional_pool") {
                hasValidStaticMember
            } else {
                realMemberNodeIds.isNotEmpty()
            }
            if (canServeAsChainTarget) {
                chainValidGroupIds.add(gid)
            }
            preparedVisibleGroups.add(
                PreparedGroupDraft(
                    group = group,
                    gid = gid,
                    groupName = gName,
                    isChainOnly = isChainOnly,
                    isExtraProxyOnly = false,
                    members = members,
                )
            )
        }

        val preparedExtraProxyOnlyGroups = ArrayList<PreparedGroupDraft>(extraProxyOnlyGroups.size)
        for (group in extraProxyOnlyGroups) {
            val gid = group.id.trim()
            val gName = groupIdToName[gid] ?: canonicalGroupName(group)
            val excludedUpstreamIds = upstreamDependentsByGroup[gid]
            val members = ArrayList<String>()
            val realMemberNodeIds = ArrayList<String>()
            var hadStaticCyclicExclusion = false
            for (rawNid in group.memberNodeIds) {
                val nid = rawNid.trim()
                val proxyName = compiledNodeNameByTrimmedId[nid] ?: continue
                if (excludedUpstreamIds != null && nid in excludedUpstreamIds) {
                    hadStaticCyclicExclusion = true
                    continue
                }
                pushUnique(members, proxyName)
                pushUnique(realMemberNodeIds, nid)
            }
            if (group.mode == "conditional_pool" && realMemberNodeIds.isEmpty() && !hadStaticCyclicExclusion) {
                warnings.add("前置池「$gName」为 conditional_pool 且缺少有效静态启用成员，已按无效空前置池处理")
            }
            compiledGroupMemberNodeIds[gid] = realMemberNodeIds
            if (realMemberNodeIds.isNotEmpty()) {
                chainValidGroupIds.add(gid)
            }
            preparedExtraProxyOnlyGroups.add(
                PreparedGroupDraft(
                    group = group,
                    gid = gid,
                    groupName = gName,
                    isChainOnly = true,
                    isExtraProxyOnly = true,
                    members = members,
                )
            )
        }

        // Validate cross-pool fallback edges on non-chain-only select business groups using 3-color DFS
        // so fallbackPoolId can be appended cleanly at the tail without ever introducing a cycle.
        val candidateFallbackPoolId = LinkedHashMap<String, String>()
        for (draft in preparedVisibleGroups) {
            val isLoadBalance = draft.group.mode == "load_balance_consistent_hash" ||
                draft.group.mode == "load_balance_round_robin"
            if (draft.isChainOnly || isLoadBalance) continue
            val fbId = draft.group.fallbackPoolId?.trim()?.takeIf { it.isNotEmpty() } ?: continue
            if (fbId == draft.gid) {
                warnings.add("业务组「${draft.groupName}」的兜底池不能指向自身，已跳过挂接")
                continue
            }
            if (fbId in visibleGroupIdSet) {
                candidateFallbackPoolId[draft.gid] = fbId
            }
        }
        val candidateFallbackGraph = CompiledChainGraph(
            nodesById = allCompiledNodeByTrimmedId,
            groupMemberNodeIds = compiledGroupMemberNodeIds,
            groupFallbackPoolId = candidateFallbackPoolId,
            chainIndex = chainIndex,
            chainValidGroupIds = chainValidGroupIds,
        )
        val acceptedFallbackPoolId = LinkedHashMap<String, String>()
        for ((gid, fbId) in candidateFallbackPoolId) {
            if (candidateFallbackGraph.hasCycleFromGroupFallback(gid, fbId)) {
                val gName = groupIdToName[gid] ?: gid
                val fbName = groupIdToName[fbId] ?: fbId
                warnings.add("业务组「$gName」的兜底池「$fbName」构成循环依赖，已跳过挂接")
            } else {
                acceptedFallbackPoolId[gid] = fbId
            }
        }

        val fallbackPoolMap = LinkedHashMap<String, String>()
        val chainGroupNames = ArrayList<String>()

        fun finalizeGroupDraft(draft: PreparedGroupDraft): Map<String, Any> {
            val group = draft.group
            val gName = draft.groupName
            val members = draft.members

            val activeLookup = if (draft.isExtraProxyOnly) compiledNodeNameByTrimmedId else selectedNodeNameByTrimmedId
            val activeMember = group.activeNodeId?.trim()?.let { activeLookup[it] }
                ?.takeIf { members.contains(it) }
            if (activeMember != null && (group.mode == "sticky_best" || group.mode == "conditional_pool")) {
                members.remove(activeMember)
                members.add(0, activeMember)
            }

            if (!draft.isExtraProxyOnly) {
                val fbId = acceptedFallbackPoolId[draft.gid]
                if (fbId != null) {
                    val fbName = groupIdToName[fbId]
                    if (!fbName.isNullOrEmpty()) {
                        pushUnique(members, fbName)
                        fallbackPoolMap[gName] = fbName
                    }
                }
            }

            if (members.isEmpty()) members.add("DIRECT")

            val groupMap = LinkedHashMap<String, Any>()
            groupMap["name"] = gName
            when (group.mode) {
                "load_balance_consistent_hash" -> {
                    groupMap["type"] = "load-balance"
                    groupMap["strategy"] = "consistent-hashing"
                    groupMap["url"] = DEFAULT_LOAD_BALANCE_URL
                    groupMap["interval"] = 300
                    groupMap["lazy"] = true
                    groupMap["proxies"] = members
                }
                "load_balance_round_robin" -> {
                    groupMap["type"] = "load-balance"
                    groupMap["strategy"] = "round-robin"
                    groupMap["url"] = DEFAULT_LOAD_BALANCE_URL
                    groupMap["interval"] = 300
                    groupMap["lazy"] = true
                    groupMap["proxies"] = members
                }
                else -> {
                    groupMap["type"] = "select"
                    groupMap["proxies"] = members
                    if (!draft.isExtraProxyOnly) {
                        applyPreferredSelection(groupMap, members, preferredSelectedByGroup)
                    }
                }
            }
            if (!draft.isExtraProxyOnly && draft.isChainOnly) {
                pushUnique(chainGroupNames, gName)
            }
            return groupMap
        }

        val userProxyGroups = ArrayList<Map<String, Any>>(preparedVisibleGroups.size)
        for (draft in preparedVisibleGroups) {
            userProxyGroups.add(finalizeGroupDraft(draft))
        }
        val extraProxyOnlyProxyGroups = ArrayList<Map<String, Any>>(preparedExtraProxyOnlyGroups.size)
        for (draft in preparedExtraProxyOnlyGroups) {
            extraProxyOnlyProxyGroups.add(finalizeGroupDraft(draft))
        }

        // Phase 2: Compile business proxies and temporary probe proxies with structured/legacy
        // chain resolution, global 3-color DFS cycle detection, explicit hop limit (<= 2),
        // fail-closed stripping on invalid chains, and 3-hop non-nesting pre-acceleration.
        val chainGraph = CompiledChainGraph(
            nodesById = allCompiledNodeByTrimmedId,
            groupMemberNodeIds = compiledGroupMemberNodeIds,
            groupFallbackPoolId = acceptedFallbackPoolId,
            chainIndex = chainIndex,
            chainValidGroupIds = chainValidGroupIds,
        )

        fun validateResolvedChainTarget(
            node: ProxyNodeRecord,
            target: ChainTarget,
        ): Pair<String?, String?> {
            val ownerId = node.id.trim()
            return when (target) {
                is ChainTarget.Node -> {
                    val tid = target.nodeId.trim()
                    when {
                        tid.isEmpty() -> null to "前置节点 ID 为空"
                        tid == ownerId -> null to "不能将节点自身设为前置接力"
                        else -> {
                            val targetName = compiledNodeNameByTrimmedId[tid]
                            when {
                                targetName == null -> null to "前置节点 `$tid` 未启用或未进入编译集"
                                chainGraph.hasCycleFromNode(ownerId, target) ->
                                    null to "指向前置节点「$targetName」会形成循环依赖"
                                else -> {
                                    val depth = chainGraph.computeExplicitHopDepth(ownerId, target)
                                    if (depth > MAX_EXPLICIT_CHAIN_DIALER_HOPS) {
                                        null to "显式前置接力跳数（${depth} 跳）超过上限（最多允许 ${MAX_EXPLICIT_CHAIN_DIALER_HOPS} 跳）"
                                    } else {
                                        targetName to null
                                    }
                                }
                            }
                        }
                    }
                }
                is ChainTarget.Group -> {
                    val tgid = target.groupId.trim()
                    when {
                        tgid.isEmpty() -> null to "前置多选组 ID 为空"
                        else -> {
                            val targetGroupName = groupIdToName[tgid]
                            when {
                                targetGroupName == null -> null to "前置多选组 `$tgid` 不存在或未进入编译集"
                                tgid !in chainValidGroupIds ->
                                    null to "前置多选组「$targetGroupName」无可用代理成员"
                                chainGraph.hasCycleFromNode(ownerId, target) ->
                                    null to "指向前置多选组「$targetGroupName」会形成循环依赖"
                                else -> {
                                    val depth = chainGraph.computeExplicitHopDepth(ownerId, target)
                                    if (depth > MAX_EXPLICIT_CHAIN_DIALER_HOPS) {
                                        null to "显式前置接力跳数（${depth} 跳）超过上限（最多允许 ${MAX_EXPLICIT_CHAIN_DIALER_HOPS} 跳）"
                                    } else {
                                        targetGroupName to null
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        fun applyDomesticPreAccelIfEligible(node: ProxyNodeRecord, proxyMap: MutableMap<String, Any?>) {
            val wantsPreAccel = preaccelActive && node.shouldApplyPreaccel(settings.preaccelSkip443Native)
            val skipForIpv6 = wantsPreAccel &&
                !allRelaysSupportIpv6 &&
                NodeFingerprint.isIpv6OnlyNode(node) &&
                node.preaccelOverride != true
            if (wantsPreAccel && !skipForIpv6) {
                proxyMap["dialer-proxy"] = PREACCEL_SELECT_GROUP
            } else {
                val existing = (proxyMap["dialer-proxy"] as? String)?.trim()
                if (existing != null && isPreaccelDialerGroupName(existing)) {
                    proxyMap.remove("dialer-proxy")
                }
            }
        }

        fun compileBusinessProxyMap(node: ProxyNodeRecord, uniqueName: String): MutableMap<String, Any?> {
            val proxyMap = buildNodeProxyMap(node, uniqueName)
            proxyMap.remove("dialer_proxy")

            if (isChainDialerCleared(node)) {
                // Explicit sentinel `"none"` strips any legacy dialer-proxy from rawConfigJson
                // and restores ordinary domestic pre-acceleration eligibility.
                proxyMap.remove("dialer-proxy")
                applyDomesticPreAccelIfEligible(node, proxyMap)
                return proxyMap
            }

            val structuredTarget = parseStructuredChainTarget(node)
            if (structuredTarget != null) {
                val (resolvedName, errReason) = validateResolvedChainTarget(node, structuredTarget)
                if (resolvedName != null) {
                    proxyMap["dialer-proxy"] = resolvedName
                } else {
                    proxyMap.remove("dialer-proxy")
                    warnings.add("链式节点「$uniqueName」的前置接力目标无效，已清除 dialer-proxy：$errReason")
                }
                return proxyMap
            }

            if (hasInvalidStructuredChainDialer(node)) {
                proxyMap.remove("dialer-proxy")
                warnings.add("链式节点「$uniqueName」的前置接力目标格式无效，已清除 dialer-proxy")
                return proxyMap
            }

            val rawLegacyDp = node.legacyRawDialerProxy()
            if (rawLegacyDp != null) {
                if (preaccelActive && relayNamesOrdered.contains(rawLegacyDp)) {
                    proxyMap["dialer-proxy"] = rawLegacyDp
                } else {
                    val (resolvedName, errReason) = when (val res = chainIndex.resolveLegacyName(node, rawLegacyDp)) {
                        is LegacyDialerResolveResult.Resolved -> validateResolvedChainTarget(node, res.target)
                        LegacyDialerResolveResult.SelfReference -> null to "不能将节点自身设为前置接力"
                        is LegacyDialerResolveResult.Ambiguous -> null to res.reason
                        LegacyDialerResolveResult.NotFound -> null to "旧式 dialer-proxy 目标「$rawLegacyDp」未找到或已禁用"
                    }
                    if (resolvedName != null) {
                        proxyMap["dialer-proxy"] = resolvedName
                    } else {
                        proxyMap.remove("dialer-proxy")
                        warnings.add("链式节点「$uniqueName」的旧式 dialer-proxy 前置目标无效，已清除 dialer-proxy：$errReason")
                    }
                }
                return proxyMap
            }

            applyDomesticPreAccelIfEligible(node, proxyMap)
            return proxyMap
        }

        val activeBusinessProxies = ArrayList<MutableMap<String, Any?>>(selectedNodes.size)
        for (node in selectedNodes) {
            val uniqueName = nodeIdToName[node.id] ?: continue
            val proxyMap = compileBusinessProxyMap(node, uniqueName)
            compiledProxies.add(proxyMap)
            activeBusinessProxies.add(proxyMap)
        }

        // Three-way isolated temporary latency probe nodes: compiled ONLY into top-level `proxies`
        // and `compiledNodeNameById`; NEVER enter any active proxy-group or `effectiveTunMtu` calculation.
        for (node in proxyOnlyNodes) {
            val uniqueName = compiledNodeNameById[node.id] ?: continue
            val proxyMap = compileBusinessProxyMap(node, uniqueName)
            compiledProxies.add(proxyMap)
        }

        // Proxy-groups section: pre-acceleration -> visible user groups -> temporary probe relay groups -> match selector
        val proxyGroups = ArrayList<Map<String, Any>>()
        var multiCloudLbActive = false
        val distinctRelayHosts = relaySelection?.distinctHostCount ?: 0
        var activeRelayCompiledName: String? = null

        if (preaccelActive && relaySelection != null) {
            val activeRelayName = settings.preaccelActiveRelayId
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
                ?.let { relayIdToName[it] }
            activeRelayCompiledName = activeRelayName
            val clampedInterval = settings.preaccelProbeIntervalSec.coerceIn(20, 300)
            val expectedStatus = expectedProbeStatusForUrl(probeUrl)

            // AUTO defaults to resilient two-tier select -> fallback to avoid consistent-hash blackholing;
            // multi-cloud load-balance is enabled only when explicitly requested via LOAD_BALANCE.
            val useMultiCloudLb = relaySelection.distinctHostCount >= 2 &&
                settings.preaccelDispatchStrategy == PreAccelDispatchStrategy.LOAD_BALANCE

            val selectMembers = ArrayList<String>()
            if (activeRelayName != null && !settings.preaccelAutoFailover) {
                pushUnique(selectMembers, activeRelayName)
            }
            pushUnique(selectMembers, PREACCEL_FALLBACK_GROUP)
            if (activeRelayName != null) pushUnique(selectMembers, activeRelayName)
            relayNamesOrdered.forEach { pushUnique(selectMembers, it) }
            pushUnique(selectMembers, "DIRECT")

            val preaccelSelectMap = linkedMapOf<String, Any>(
                "name" to PREACCEL_SELECT_GROUP,
                "type" to "select",
                "proxies" to selectMembers,
            )
            applyPreferredSelection(preaccelSelectMap, selectMembers, preferredSelectedByGroup)
            proxyGroups.add(preaccelSelectMap)

            val lbMembers = if (useMultiCloudLb) {
                val list = ArrayList<String>()
                for (r in relaySelection.primaryHostRelays) {
                    val name = relayIdToName[r.id] ?: continue
                    if (!name.equals("DIRECT", ignoreCase = true)) {
                        pushUnique(list, name)
                    }
                }
                list
            } else {
                emptyList()
            }

            if (useMultiCloudLb && lbMembers.size >= 2) {
                multiCloudLbActive = true
                val fallbackMembers = ArrayList<String>()
                pushUnique(fallbackMembers, PREACCEL_LB_GROUP)
                for (r in relaySelection.secondaryProtocolRelays) {
                    relayIdToName[r.id]?.let { pushUnique(fallbackMembers, it) }
                }
                pushUnique(fallbackMembers, "DIRECT")

                proxyGroups.add(
                    linkedMapOf(
                        "name" to PREACCEL_FALLBACK_GROUP,
                        "type" to "fallback",
                        "proxies" to fallbackMembers,
                        "url" to probeUrl,
                        "interval" to clampedInterval.coerceAtLeast(30),
                        "lazy" to false,
                        "expected-status" to expectedStatus,
                    )
                )
                proxyGroups.add(
                    linkedMapOf(
                        "name" to PREACCEL_LB_GROUP,
                        "type" to "load-balance",
                        "strategy" to settings.preaccelLbStrategy.wireValue,
                        "proxies" to lbMembers,
                        "url" to probeUrl,
                        "interval" to clampedInterval,
                        "lazy" to false,
                        "expected-status" to expectedStatus,
                    )
                )
            } else {
                val orderedFallback = ArrayList<String>(relayNamesOrdered)
                if (activeRelayName != null) {
                    val pos = orderedFallback.indexOf(activeRelayName)
                    if (pos > 0) {
                        orderedFallback.removeAt(pos)
                        orderedFallback.add(0, activeRelayName)
                    }
                }
                val fallbackMembers = ArrayList<String>()
                orderedFallback.forEach { pushUnique(fallbackMembers, it) }
                pushUnique(fallbackMembers, "DIRECT") // Fail-open so dialer-wrapped nodes never blackhole

                proxyGroups.add(
                    linkedMapOf(
                        "name" to PREACCEL_FALLBACK_GROUP,
                        "type" to "fallback",
                        "proxies" to fallbackMembers,
                        "url" to probeUrl,
                        "interval" to clampedInterval,
                        "lazy" to false,
                        "expected-status" to expectedStatus,
                    )
                )
            }
        }

        proxyGroups.addAll(userProxyGroups)
        proxyGroups.addAll(extraProxyOnlyProxyGroups)

        // Identify nodes belonging exclusively to pure chain-only relay groups so fallback lists
        // in single-node or default-group modes prioritize regular/landing nodes first.
        val chainOnlyMemberIds = HashSet<String>()
        val nonChainGroupMemberIds = HashSet<String>()
        for (g in visibleGroups) {
            val gid = g.id.trim()
            if (gid in chainOnlyGroupIds) {
                g.memberNodeIds.forEach { chainOnlyMemberIds.add(it.trim()) }
            } else {
                g.memberNodeIds.forEach { nonChainGroupMemberIds.add(it.trim()) }
            }
        }
        val exclusiveChainRelayNodeNames = HashSet<String>()
        for (node in selectedNodes) {
            val nid = node.id.trim()
            if (nid in chainOnlyMemberIds && nid !in nonChainGroupMemberIds) {
                nodeIdToName[node.id]?.let { exclusiveChainRelayNodeNames.add(it) }
            }
        }
        val preferredNonChainNodeNames = allCompiledNodeNames.filter { it !in exclusiveChainRelayNodeNames }

        val singleModeActive = settings.routeMode == RouteMode.SINGLE
        val resolvedSingleProxy = if (singleModeActive) {
            settings.activeSingleNodeId?.trim()?.let { nodeIdToName[it] ?: selectedNodeNameByTrimmedId[it] }
                ?: preferredNonChainNodeNames.firstOrNull()
                ?: allCompiledNodeNames.firstOrNull()
        } else {
            null
        }
        val matchTarget = if (singleModeActive) {
            val singleMembers = ArrayList<String>()
            resolvedSingleProxy?.let { pushUnique(singleMembers, it) }
            preferredNonChainNodeNames.forEach { pushUnique(singleMembers, it) }
            allCompiledNodeNames.forEach { pushUnique(singleMembers, it) }
            for (extraId in normalizedExtraNodeIds) {
                (nodeIdToName[extraId] ?: selectedNodeNameByTrimmedId[extraId])?.let { pushUnique(singleMembers, it) }
            }
            if (singleMembers.isEmpty()) singleMembers.add("DIRECT")
            val singleGroupMap = linkedMapOf<String, Any>(
                "name" to SINGLE_NODE_GROUP,
                "type" to "select",
                "proxies" to singleMembers,
            )
            applyPreferredSelection(singleGroupMap, singleMembers, preferredSelectedByGroup)
            proxyGroups.add(singleGroupMap)
            SINGLE_NODE_GROUP
        } else {
            defaultMatchTarget ?: run {
                val defaultMembers = ArrayList<String>(
                    if (preferredNonChainNodeNames.isNotEmpty()) preferredNonChainNodeNames else allCompiledNodeNames
                )
                for (extraId in normalizedExtraNodeIds) {
                    (nodeIdToName[extraId] ?: selectedNodeNameByTrimmedId[extraId])?.let { pushUnique(defaultMembers, it) }
                }
                if (defaultMembers.isEmpty()) defaultMembers.add("DIRECT")
                val defaultGroupMap = linkedMapOf<String, Any>(
                    "name" to DEFAULT_FALLBACK_GROUP,
                    "type" to "select",
                    "proxies" to defaultMembers,
                )
                applyPreferredSelection(defaultGroupMap, defaultMembers, preferredSelectedByGroup)
                proxyGroups.add(defaultGroupMap)
                DEFAULT_FALLBACK_GROUP
            }
        }

        // Strip dangling/self dialer-proxy targets BEFORE computing effective TUN MTU
        val validTargets = HashSet<String>(compiledProxies.size + proxyGroups.size + 2).apply {
            add("DIRECT")
            compiledProxies.forEach { (it["name"] as? String)?.let { n -> add(n) } }
            proxyGroups.forEach { (it["name"] as? String)?.let { n -> add(n) } }
        }
        for (p in compiledProxies) {
            p.remove("dialer_proxy")
            val dp = (p["dialer-proxy"] as? String)?.trim() ?: continue
            val selfName = (p["name"] as? String)?.trim()
            if (dp.isEmpty() || dp == selfName || !validTargets.contains(dp)) {
                p.remove("dialer-proxy")
            }
        }

        // Strictly exclude `extraProxyOnlyNodeIds` from dialer-wrap counts and TUN MTU calculation
        // so temporary latency-probe reloads never trigger TUN MTU rebuilds.
        val actualDialerWrappedCount = activeBusinessProxies.count { p ->
            (p["dialer-proxy"] as? String)?.trim() == PREACCEL_SELECT_GROUP
        }
        val anyActiveDialerProxy = activeBusinessProxies.any { p ->
            !(p["dialer-proxy"] as? String).isNullOrBlank()
        }
        val effectiveTunMtu = if (anyActiveDialerProxy) DOUBLE_HOP_TUN_MTU else DEFAULT_TUN_MTU

        root["proxies"] = compiledProxies
        root["proxy-groups"] = proxyGroups

        val knownRuleTargets = HashSet<String>(allCompiledNodeNames.size + visibleGroups.size + 4).apply {
            addAll(allCompiledNodeNames)
            visibleGroups.forEach { g ->
                val gn = groupIdToName[g.id.trim()] ?: canonicalGroupName(g)
                if (gn.isNotEmpty()) add(gn)
            }
            add(SINGLE_NODE_GROUP)
            add(DEFAULT_FALLBACK_GROUP)
        }

        // Ordered rules chain (strictly stripping all desktop PROCESS-NAME* / PROCESS-PATH* rules)
        val rules = ArrayList<String>()
        antiLoopRules.forEach { pushUnique(rules, it) }
        TUN_VIRTUAL_DNS_DOT_REJECT_RULES.forEach { pushUnique(rules, it) }
        PRIVATE_LAN_DIRECT_RULES.forEach { pushUnique(rules, it) }
        DOMESTIC_PUBLIC_DNS_DIRECT_RULES.forEach { pushUnique(rules, it) }

        for (raw in extraPrependRules) {
            val trimmed = raw.trim()
            if (trimmed.isNotEmpty() && !isDesktopProcessRule(trimmed)) {
                pushUnique(rules, normalizeGlobalRule(trimmed))
            }
        }

        for (raw in settings.globalPrependRules) {
            val trimmed = raw.trim()
            if (trimmed.isNotEmpty() && !isDesktopProcessRule(trimmed)) {
                pushUnique(rules, normalizeGlobalRule(trimmed))
            }
        }

        if (!settings.customRulesOnly) {
            // Block non-LAN / Fake-IP NetBIOS Name & Datagram probes (UDP 137/138) strictly AFTER
            // private LAN direct rules and user prepend rules, and BEFORE domestic/business rules.
            pushUnique(rules, "AND,((NETWORK,UDP),(DST-PORT,137)),REJECT")
            pushUnique(rules, "AND,((NETWORK,UDP),(DST-PORT,138)),REJECT")

            if (settings.blockQuicUdp443) {
                if (settings.domesticDirectEnabled) {
                    for (dom in DOMESTIC_QUIC_DIRECT_DOMAINS) {
                        pushUnique(rules, "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,$dom)),DIRECT")
                    }
                }
                pushUnique(rules, "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
            }

            if (!singleModeActive) {
                val orderedGroups = visibleGroups.filter {
                    it.id.trim() == effectiveActiveGroupId && it.id.trim() !in chainOnlyGroupIds
                } + visibleGroups.filter {
                    it.id.trim() != effectiveActiveGroupId && it.independentRouting && it.id.trim() !in chainOnlyGroupIds
                }
                for (g in orderedGroups) {
                    val target = groupIdToName[g.id.trim()] ?: canonicalGroupName(g)
                    if (target.isEmpty()) continue
                    for (rawRule in g.matchRules) {
                        for (expanded in expandGroupMatchRule(rawRule, target, knownRuleTargets)) {
                            if (!isDesktopProcessRule(expanded)) {
                                pushUnique(rules, expanded)
                            }
                        }
                    }
                }
            }

            if (settings.domesticDirectEnabled) {
                pushUnique(rules, "DOMAIN-SUFFIX,cn,DIRECT")
                ALWAYS_DOMESTIC_AND_SYSTEM_CDN_DOMAINS.forEach {
                    pushUnique(rules, "DOMAIN-SUFFIX,$it,DIRECT")
                }
                CONSERVATIVE_DOMESTIC_DIRECT_DOMAINS.forEach {
                    pushUnique(rules, "DOMAIN-SUFFIX,$it,DIRECT")
                }
                DOMESTIC_IPV6_DIRECT_CIDRS.forEach {
                    pushUnique(rules, "IP-CIDR6,$it,DIRECT,no-resolve")
                }
            }
        }

        for (raw in settings.globalAppendRules) {
            val trimmed = raw.trim()
            if (trimmed.isNotEmpty() && !isDesktopProcessRule(trimmed)) {
                pushUnique(rules, normalizeGlobalRule(trimmed))
            }
        }

        if (rules.none { isMatchRule(it) }) {
            rules.add("MATCH,$matchTarget")
        }
        root["rules"] = rules

        val opts = DumperOptions().apply {
            setDefaultFlowStyle(DumperOptions.FlowStyle.BLOCK)
            setPrettyFlow(true)
            setAllowUnicode(true)
        }
        val effectiveTunStack = normalizeTunStack(settings.tunStack)
        val dynamicExcludeCidrs = if (preaccelActive) {
            val out = LinkedHashSet<String>()
            for (relay in enabledRelays) {
                if (out.size >= MAX_DYNAMIC_EXCLUDE_CIDRS) break
                toSafePublicHostExcludeCidr(relay.server)?.let { out.add(it) }
            }
            out.toList()
        } else {
            emptyList()
        }
        val effectiveBypassDomesticApps = settings.bypassDomesticApps &&
            settings.proxyMode == ProxyMode.RULE &&
            !settings.customRulesOnly
        val preaccelManualPinned = preaccelActive &&
            !settings.preaccelAutoFailover &&
            activeRelayCompiledName != null
        val headerComments = buildString {
            append("# catcloud-tun-stack: ").append(effectiveTunStack).append('\n')
            append("# catcloud-protect-catlink: ").append(settings.protectCatLinkDirect).append('\n')
            append("# catcloud-bypass-domestic-apps: ").append(effectiveBypassDomesticApps).append('\n')
            if (dynamicExcludeCidrs.isNotEmpty()) {
                append("# catcloud-exclude-cidrs: ").append(dynamicExcludeCidrs.joinToString(",")).append('\n')
            }
            if (preaccelActive) {
                append("# catcloud-preaccel-enabled: true\n")
                append("# catcloud-preaccel-failover: ").append(if (settings.preaccelAutoFailover) "1" else "0").append('\n')
                append("# catcloud-preaccel-pinned: ").append(if (preaccelManualPinned) "1" else "0").append('\n')
            }
            if (chainGroupNames.isNotEmpty()) {
                append("# catcloud-chain-groups: ").append(encodeBase64JsonStringList(chainGroupNames)).append('\n')
            }
            if (fallbackPoolMap.isNotEmpty()) {
                append("# catcloud-fallback-pool: ").append(encodeBase64JsonStringMap(fallbackPoolMap)).append('\n')
            }
        }
        val yamlStr = headerComments + Yaml(opts).dump(root)

        val activeLabel = resolvedSingleProxy ?: matchTarget
        return CompiledAndroidConfig(
            yaml = yamlStr,
            activeNodeCount = selectedNodes.size,
            relayCount = relayNamesOrdered.size,
            dialerWrappedCount = actualDialerWrappedCount,
            activeGroupOrNodeName = activeLabel,
            pruned = pruned,
            warnings = warnings,
            controllerGroupName = matchTarget,
            localMixedPort = effectiveMixedPort,
            localMixedSecret = effectiveMixedSecret,
            effectiveTunMtu = effectiveTunMtu,
            multiCloudLbActive = multiCloudLbActive,
            distinctRelayHosts = distinctRelayHosts,
            compiledNodeNameById = compiledNodeNameById,
            compiledGroupNameById = compiledGroupNameById,
            chainOnlyGroupIds = chainOnlyGroupIds,
            chainGroupNames = chainGroupNames,
            fallbackPoolMap = fallbackPoolMap,
        )
    }

    private data class PreparedGroupDraft(
        val group: MultiGroupRecord,
        val gid: String,
        val groupName: String,
        val isChainOnly: Boolean,
        val isExtraProxyOnly: Boolean,
        val members: ArrayList<String>,
    )

    private sealed class ChainTarget {
        data class Node(val nodeId: String) : ChainTarget()
        data class Group(val groupId: String) : ChainTarget()
    }

    private sealed class LegacyDialerResolveResult {
        data class Resolved(val target: ChainTarget) : LegacyDialerResolveResult()
        data object SelfReference : LegacyDialerResolveResult()
        data class Ambiguous(val reason: String) : LegacyDialerResolveResult()
        data object NotFound : LegacyDialerResolveResult()
    }

    private sealed class ChainGraphVertex {
        data class Node(val nodeId: String) : ChainGraphVertex()
        data class Group(val groupId: String) : ChainGraphVertex()
    }

    private fun isPreaccelDialerGroupName(name: String): Boolean {
        val trimmed = name.trim()
        return trimmed == PREACCEL_SELECT_GROUP ||
            trimmed == PREACCEL_FALLBACK_GROUP ||
            trimmed == PREACCEL_LB_GROUP
    }

    private fun canonicalGroupName(group: MultiGroupRecord): String {
        val trimmed = group.name.trim()
        return if (trimmed.isNotEmpty()) trimmed else group.id.trim()
    }

    private fun isChainDialerCleared(node: ProxyNodeRecord): Boolean =
        node.chainDialerTarget?.trim()?.equals(CHAIN_DIALER_CLEARED_SENTINEL, ignoreCase = true) == true

    private fun parseStructuredChainTarget(node: ProxyNodeRecord): ChainTarget? {
        node.parsedChainDialerNodeId()?.let { return ChainTarget.Node(it) }
        node.parsedChainDialerGroupId()?.let { return ChainTarget.Group(it) }
        return null
    }

    private fun hasInvalidStructuredChainDialer(node: ProxyNodeRecord): Boolean {
        val raw = node.chainDialerTarget?.trim() ?: return false
        if (raw.isEmpty()) return false
        if (raw.equals(CHAIN_DIALER_CLEARED_SENTINEL, ignoreCase = true)) return false
        return parseStructuredChainTarget(node) == null
    }

    private fun encodeBase64JsonStringList(items: List<String>): String {
        val arr = JSONArray()
        for (item in items) {
            arr.put(item)
        }
        return Base64.getEncoder().encodeToString(arr.toString().toByteArray(Charsets.UTF_8))
    }

    private fun encodeBase64JsonStringMap(entries: Map<String, String>): String {
        val obj = JSONObject()
        for ((k, v) in entries) {
            obj.put(k, v)
        }
        return Base64.getEncoder().encodeToString(obj.toString().toByteArray(Charsets.UTF_8))
    }

    private class ChainResolutionIndex(
        allNodes: List<ProxyNodeRecord>,
        allGroups: List<MultiGroupRecord>,
    ) {
        val nodesById: Map<String, ProxyNodeRecord>
        val groupsById: Map<String, MultiGroupRecord>
        private val nodesByName: Map<String, List<ProxyNodeRecord>>
        private val groupsByName: Map<String, List<MultiGroupRecord>>

        init {
            val nById = LinkedHashMap<String, ProxyNodeRecord>(allNodes.size)
            for (n in allNodes) {
                val nid = n.id.trim()
                if (nid.isNotEmpty()) nById[nid] = n
            }
            nodesById = nById

            val gById = LinkedHashMap<String, MultiGroupRecord>(allGroups.size)
            for (g in allGroups) {
                val gid = g.id.trim()
                if (gid.isNotEmpty() && canonicalGroupName(g).isNotEmpty()) {
                    gById[gid] = g
                }
            }
            groupsById = gById

            val nByName = HashMap<String, MutableList<ProxyNodeRecord>>()
            for (n in nById.values) {
                val nm = n.name.trim()
                if (nm.isNotEmpty()) {
                    nByName.getOrPut(nm) { ArrayList() }.add(n)
                }
            }
            nByName.values.forEach { list -> list.sortBy { it.id } }
            nodesByName = nByName

            val gByName = HashMap<String, MutableList<MultiGroupRecord>>()
            for (g in gById.values) {
                val gn = canonicalGroupName(g)
                if (gn.isNotEmpty()) {
                    gByName.getOrPut(gn) { ArrayList() }.add(g)
                }
            }
            gByName.values.forEach { list -> list.sortBy { it.id } }
            groupsByName = gByName
        }

        fun resolveLegacyName(owner: ProxyNodeRecord, rawTarget: String): LegacyDialerResolveResult {
            val target = rawTarget.trim()
            if (target.isEmpty() || isPreaccelDialerGroupName(target)) {
                return LegacyDialerResolveResult.NotFound
            }
            val upper = target.uppercase()
            if (upper == "DIRECT" || upper == "REJECT" || upper == "REJECT-DROP" ||
                upper == "PASS" || upper == "COMPATIBLE" || upper == "GLOBAL"
            ) {
                return LegacyDialerResolveResult.NotFound
            }
            val ownerName = owner.name.trim()
            if (ownerName.isNotEmpty() && ownerName == target) {
                return LegacyDialerResolveResult.SelfReference
            }

            val ownerId = owner.id.trim()
            val ownerSubId = owner.subId.trim()
            val allNamedNodes = nodesByName[target].orEmpty()
            val matchedGroups = groupsByName[target].orEmpty()

            if (ownerSubId.isNotEmpty()) {
                val sameSubEnabled = ArrayList<ProxyNodeRecord>()
                var sameSubDisabled = 0
                for (cand in allNamedNodes) {
                    if (cand.id.trim() == ownerId) continue
                    if (cand.subId.trim() == ownerSubId) {
                        if (cand.enabled) sameSubEnabled.add(cand) else sameSubDisabled++
                    }
                }
                if (sameSubEnabled.size == 1) {
                    if (matchedGroups.isNotEmpty()) {
                        return LegacyDialerResolveResult.Ambiguous(
                            "前置名称「$target」同时命中同订阅节点与 ${matchedGroups.size} 个多选组，存在歧义"
                        )
                    }
                    return LegacyDialerResolveResult.Resolved(ChainTarget.Node(sameSubEnabled[0].id.trim()))
                }
                if (sameSubEnabled.size > 1) {
                    if (matchedGroups.size == 1) {
                        return LegacyDialerResolveResult.Resolved(ChainTarget.Group(matchedGroups[0].id.trim()))
                    }
                    return LegacyDialerResolveResult.Ambiguous(
                        "同订阅内存在 ${sameSubEnabled.size} 个同名启用前置节点「$target」"
                    )
                }
                if (sameSubDisabled > 0) {
                    return LegacyDialerResolveResult.NotFound
                }
            }

            val enabledNodes = allNamedNodes.filter { it.enabled && it.id.trim() != ownerId }
            return when {
                enabledNodes.size == 1 && matchedGroups.isEmpty() ->
                    LegacyDialerResolveResult.Resolved(ChainTarget.Node(enabledNodes[0].id.trim()))
                enabledNodes.isEmpty() && matchedGroups.size == 1 ->
                    LegacyDialerResolveResult.Resolved(ChainTarget.Group(matchedGroups[0].id.trim()))
                enabledNodes.size >= 2 && matchedGroups.size == 1 ->
                    LegacyDialerResolveResult.Resolved(ChainTarget.Group(matchedGroups[0].id.trim()))
                enabledNodes.isEmpty() && matchedGroups.isEmpty() ->
                    LegacyDialerResolveResult.NotFound
                enabledNodes.isNotEmpty() && matchedGroups.isNotEmpty() ->
                    LegacyDialerResolveResult.Ambiguous(
                        "前置名称「$target」同时命中 ${enabledNodes.size} 个启用节点与 ${matchedGroups.size} 个多选组，存在歧义"
                    )
                enabledNodes.size > 1 ->
                    LegacyDialerResolveResult.Ambiguous(
                        "跨订阅存在 ${enabledNodes.size} 个同名启用前置节点「$target」，存在歧义"
                    )
                else ->
                    LegacyDialerResolveResult.Ambiguous(
                        "存在 ${matchedGroups.size} 个同名多选组「$target」，存在歧义"
                    )
            }
        }

        fun resolveEffectiveTarget(node: ProxyNodeRecord): ChainTarget? {
            parseStructuredChainTarget(node)?.let { return it }
            val rawLegacy = node.legacyRawDialerProxy() ?: return null
            return (resolveLegacyName(node, rawLegacy) as? LegacyDialerResolveResult.Resolved)?.target
        }
    }

    private fun computeUpstreamChainDependentsByGroup(
        compiledNodes: List<ProxyNodeRecord>,
        compiledGroups: List<MultiGroupRecord>,
        chainIndex: ChainResolutionIndex,
    ): Map<String, Set<String>> {
        val compiledNodeIds = HashSet<String>(compiledNodes.size)
        for (n in compiledNodes) {
            val nid = n.id.trim()
            if (nid.isNotEmpty()) compiledNodeIds.add(nid)
        }
        val compiledGroupIds = HashSet<String>(compiledGroups.size)
        for (g in compiledGroups) {
            val gid = g.id.trim()
            if (gid.isNotEmpty()) compiledGroupIds.add(gid)
        }

        val revAdj = HashMap<ChainGraphVertex, MutableList<ChainGraphVertex>>()
        val referencedGroups = HashSet<String>()

        for (node in compiledNodes) {
            val nid = node.id.trim()
            if (nid.isEmpty()) continue
            val target = chainIndex.resolveEffectiveTarget(node) ?: continue
            when (target) {
                is ChainTarget.Node -> {
                    if (target.nodeId != nid && target.nodeId in compiledNodeIds) {
                        revAdj.getOrPut(ChainGraphVertex.Node(target.nodeId)) { ArrayList() }
                            .add(ChainGraphVertex.Node(nid))
                    }
                }
                is ChainTarget.Group -> {
                    if (target.groupId in compiledGroupIds) {
                        referencedGroups.add(target.groupId)
                        revAdj.getOrPut(ChainGraphVertex.Group(target.groupId)) { ArrayList() }
                            .add(ChainGraphVertex.Node(nid))
                    }
                }
            }
        }

        if (referencedGroups.isEmpty()) return emptyMap()

        for (group in compiledGroups) {
            val gid = group.id.trim()
            if (gid.isEmpty()) continue
            for (rawMemberId in group.memberNodeIds) {
                val mid = rawMemberId.trim()
                if (mid in compiledNodeIds) {
                    revAdj.getOrPut(ChainGraphVertex.Node(mid)) { ArrayList() }
                        .add(ChainGraphVertex.Group(gid))
                }
            }
            val fbId = group.fallbackPoolId?.trim()?.takeIf { it.isNotEmpty() }
            if (fbId != null && fbId != gid && fbId in compiledGroupIds) {
                revAdj.getOrPut(ChainGraphVertex.Group(fbId)) { ArrayList() }
                    .add(ChainGraphVertex.Group(gid))
            }
        }

        val result = HashMap<String, Set<String>>(referencedGroups.size)
        for (targetGid in referencedGroups) {
            val upstreamNodes = HashSet<String>()
            val visited = HashSet<ChainGraphVertex>()
            val queue = ArrayDeque<ChainGraphVertex>()
            val start = ChainGraphVertex.Group(targetGid)
            visited.add(start)
            queue.addLast(start)

            while (queue.isNotEmpty()) {
                val curr = queue.removeFirst()
                val parents = revAdj[curr] ?: continue
                for (parent in parents) {
                    if (visited.add(parent)) {
                        if (parent is ChainGraphVertex.Node) {
                            upstreamNodes.add(parent.nodeId)
                        }
                        queue.addLast(parent)
                    }
                }
            }
            if (upstreamNodes.isNotEmpty()) {
                result[targetGid] = upstreamNodes
            }
        }
        return result
    }

    private class CompiledChainGraph(
        private val nodesById: Map<String, ProxyNodeRecord>,
        private val groupMemberNodeIds: Map<String, List<String>>,
        private val groupFallbackPoolId: Map<String, String>,
        private val chainIndex: ChainResolutionIndex,
        private val chainValidGroupIds: Set<String>,
    ) {
        companion object {
            private const val WHITE = 0
            private const val GRAY = 1
            private const val BLACK = 2
            private const val CYCLE_DEPTH_SENTINEL = Int.MAX_VALUE / 2
        }

        fun hasCycleFromNode(startNodeId: String, target: ChainTarget): Boolean {
            val color = HashMap<ChainGraphVertex, Int>()
            color[ChainGraphVertex.Node(startNodeId)] = GRAY
            val firstVertex = when (target) {
                is ChainTarget.Node -> ChainGraphVertex.Node(target.nodeId)
                is ChainTarget.Group -> ChainGraphVertex.Group(target.groupId)
            }
            return dfsCycle(firstVertex, color)
        }

        fun hasCycleFromGroupFallback(startGroupId: String, fallbackGroupId: String): Boolean {
            if (startGroupId == fallbackGroupId) return true
            val color = HashMap<ChainGraphVertex, Int>()
            color[ChainGraphVertex.Group(startGroupId)] = GRAY
            return dfsCycle(ChainGraphVertex.Group(fallbackGroupId), color)
        }

        private fun dfsCycle(vertex: ChainGraphVertex, color: MutableMap<ChainGraphVertex, Int>): Boolean {
            when (color[vertex] ?: WHITE) {
                GRAY -> return true
                BLACK -> return false
            }
            color[vertex] = GRAY
            when (vertex) {
                is ChainGraphVertex.Node -> {
                    val node = nodesById[vertex.nodeId]
                    if (node != null) {
                        val nextTarget = chainIndex.resolveEffectiveTarget(node)
                        if (nextTarget != null) {
                            val nextVertex = when (nextTarget) {
                                is ChainTarget.Node ->
                                    if (nextTarget.nodeId in nodesById) ChainGraphVertex.Node(nextTarget.nodeId) else null
                                is ChainTarget.Group ->
                                    if (nextTarget.groupId in groupMemberNodeIds) ChainGraphVertex.Group(nextTarget.groupId) else null
                            }
                            if (nextVertex != null && dfsCycle(nextVertex, color)) {
                                return true
                            }
                        }
                    }
                }
                is ChainGraphVertex.Group -> {
                    val members = groupMemberNodeIds[vertex.groupId].orEmpty()
                    for (memberId in members) {
                        if (memberId in nodesById && dfsCycle(ChainGraphVertex.Node(memberId), color)) {
                            return true
                        }
                    }
                    val fbId = groupFallbackPoolId[vertex.groupId]
                    if (fbId != null && dfsCycle(ChainGraphVertex.Group(fbId), color)) {
                        return true
                    }
                }
            }
            color[vertex] = BLACK
            return false
        }

        fun computeExplicitHopDepth(startNodeId: String, target: ChainTarget): Int {
            val visitingNodes = HashSet<String>().apply { add(startNodeId) }
            val visitingGroups = HashSet<String>()
            val memoNodeDepth = HashMap<String, Int>()
            val memoGroupDepth = HashMap<String, Int>()
            val childDepth = depthOfTarget(target, visitingNodes, visitingGroups, memoNodeDepth, memoGroupDepth)
            return if (childDepth >= CYCLE_DEPTH_SENTINEL) Int.MAX_VALUE else 1 + childDepth
        }

        private fun depthOfTarget(
            target: ChainTarget,
            visitingNodes: MutableSet<String>,
            visitingGroups: MutableSet<String>,
            memoNodeDepth: MutableMap<String, Int>,
            memoGroupDepth: MutableMap<String, Int>,
        ): Int = when (target) {
            is ChainTarget.Node -> depthOfNode(target.nodeId, visitingNodes, visitingGroups, memoNodeDepth, memoGroupDepth)
            is ChainTarget.Group -> depthOfGroup(target.groupId, visitingNodes, visitingGroups, memoNodeDepth, memoGroupDepth)
        }

        private fun depthOfNode(
            nid: String,
            visitingNodes: MutableSet<String>,
            visitingGroups: MutableSet<String>,
            memoNodeDepth: MutableMap<String, Int>,
            memoGroupDepth: MutableMap<String, Int>,
        ): Int {
            if (nid in visitingNodes) return CYCLE_DEPTH_SENTINEL
            memoNodeDepth[nid]?.let { return it }
            val node = nodesById[nid] ?: return 0
            val nextTarget = chainIndex.resolveEffectiveTarget(node)
            if (nextTarget == null) {
                memoNodeDepth[nid] = 0
                return 0
            }
            val nextTargetAvailable = when (nextTarget) {
                is ChainTarget.Node -> nextTarget.nodeId != nid && nextTarget.nodeId in nodesById
                is ChainTarget.Group -> nextTarget.groupId in chainValidGroupIds
            }
            if (!nextTargetAvailable) {
                memoNodeDepth[nid] = 0
                return 0
            }
            visitingNodes.add(nid)
            val childDepth = depthOfTarget(nextTarget, visitingNodes, visitingGroups, memoNodeDepth, memoGroupDepth)
            visitingNodes.remove(nid)
            val total = if (childDepth >= CYCLE_DEPTH_SENTINEL) CYCLE_DEPTH_SENTINEL else 1 + childDepth
            if (total < CYCLE_DEPTH_SENTINEL) {
                memoNodeDepth[nid] = total
            }
            return total
        }

        private fun depthOfGroup(
            gid: String,
            visitingNodes: MutableSet<String>,
            visitingGroups: MutableSet<String>,
            memoNodeDepth: MutableMap<String, Int>,
            memoGroupDepth: MutableMap<String, Int>,
        ): Int {
            if (gid in visitingGroups) return CYCLE_DEPTH_SENTINEL
            memoGroupDepth[gid]?.let { return it }
            visitingGroups.add(gid)
            var maxDepth = 0
            for (memberId in groupMemberNodeIds[gid].orEmpty()) {
                val d = depthOfNode(memberId, visitingNodes, visitingGroups, memoNodeDepth, memoGroupDepth)
                if (d > maxDepth) maxDepth = d
                if (maxDepth >= CYCLE_DEPTH_SENTINEL) break
            }
            if (maxDepth < CYCLE_DEPTH_SENTINEL) {
                val fbId = groupFallbackPoolId[gid]
                if (fbId != null && fbId != gid && fbId in groupMemberNodeIds) {
                    val fbDepth = depthOfGroup(fbId, visitingNodes, visitingGroups, memoNodeDepth, memoGroupDepth)
                    if (fbDepth > maxDepth) maxDepth = fbDepth
                }
            }
            visitingGroups.remove(gid)
            if (maxDepth < CYCLE_DEPTH_SENTINEL) {
                memoGroupDepth[gid] = maxDepth
            }
            return maxDepth
        }
    }

    private data class SelectionResult(
        val nodes: List<ProxyNodeRecord>,
        val allowedGroupIds: Set<String>?,
        val pruned: Boolean,
        val chainOnlyGroupIds: Set<String>,
    )

    private fun selectNodesAndGroups(
        settings: AppSettings,
        nodes: List<ProxyNodeRecord>,
        groups: List<MultiGroupRecord>,
        extraPrependRules: List<String>,
        compileAllNodes: Boolean,
        extraIncludedNodeIds: Set<String> = emptySet(),
        chainIndex: ChainResolutionIndex = ChainResolutionIndex(nodes, groups),
    ): SelectionResult {
        val enabledNodes = nodes.filter { it.enabled }
        if (enabledNodes.isEmpty()) {
            return SelectionResult(emptyList(), null, pruned = false, chainOnlyGroupIds = emptySet())
        }

        val enabledNodeById = HashMap<String, ProxyNodeRecord>(enabledNodes.size)
        val enabledIds = HashSet<String>(enabledNodes.size)
        val nodesByName = HashMap<String, MutableList<String>>()
        for (n in enabledNodes) {
            val nid = n.id.trim()
            if (nid.isEmpty()) continue
            enabledNodeById[nid] = n
            enabledIds.add(nid)
            val nm = n.name.trim()
            if (nm.isNotEmpty()) nodesByName.getOrPut(nm) { ArrayList() }.add(nid)
        }

        val groupById = LinkedHashMap<String, MultiGroupRecord>(groups.size)
        val groupIdsByName = HashMap<String, MutableList<String>>()
        for (g in groups) {
            val gid = g.id.trim()
            val gName = canonicalGroupName(g)
            if (gid.isEmpty() || gName.isEmpty()) continue
            groupById[gid] = g
            groupIdsByName.getOrPut(gName) { ArrayList() }.add(gid)
        }

        // Discover groups directly referenced by enabled nodes as chain relays, then close over fallbackPoolId.
        val directChainGroupIds = HashSet<String>()
        for (n in enabledNodes) {
            val structGid = n.parsedChainDialerGroupId()
            if (structGid != null) {
                if (groupById.containsKey(structGid)) directChainGroupIds.add(structGid)
            } else if (!n.hasStructuredChainDialer()) {
                val rawDp = n.legacyRawDialerProxy()
                if (rawDp != null) {
                    val resolvedTarget = (chainIndex.resolveLegacyName(n, rawDp) as? LegacyDialerResolveResult.Resolved)?.target
                    if (resolvedTarget is ChainTarget.Group && groupById.containsKey(resolvedTarget.groupId)) {
                        directChainGroupIds.add(resolvedTarget.groupId)
                    }
                }
            }
        }

        val chainReachableGroupIds = HashSet<String>()
        val chainSeedQueue = ArrayDeque<String>(directChainGroupIds)
        while (chainSeedQueue.isNotEmpty()) {
            val gid = chainSeedQueue.removeFirst()
            if (!chainReachableGroupIds.add(gid)) continue
            val fbId = groupById[gid]?.fallbackPoolId?.trim()?.takeIf { it.isNotEmpty() } ?: continue
            if (groupById.containsKey(fbId) && fbId !in chainReachableGroupIds) {
                chainSeedQueue.addLast(fbId)
            }
        }

        val isSingleRouteMode = settings.routeMode == RouteMode.SINGLE
        val effectiveRequestedActiveGroupId = if (!isSingleRouteMode) {
            settings.activeGroupId?.trim()?.takeIf { it.isNotEmpty() }
        } else {
            null
        }
        val effectiveActiveGroupId: String? = if (!isSingleRouteMode) {
            effectiveRequestedActiveGroupId?.takeIf { groupById.containsKey(it) }
                ?: groupById.keys.firstOrNull { it !in chainReachableGroupIds }
        } else {
            null
        }

        val singleNodeId = if (isSingleRouteMode) {
            settings.activeSingleNodeId?.trim()?.takeIf { enabledIds.contains(it) }
        } else {
            null
        }

        val activeNodeIds = HashSet<String>()
        val nodeQueue = ArrayDeque<String>()
        val routingGroupQueue = ArrayDeque<String>()

        if (isSingleRouteMode) {
            if (singleNodeId != null && activeNodeIds.add(singleNodeId)) {
                nodeQueue.addLast(singleNodeId)
            }
        } else {
            effectiveActiveGroupId?.let { routingGroupQueue.addLast(it) }
            for (g in groups) {
                val gid = g.id.trim()
                if (g.independentRouting && groupById.containsKey(gid)) {
                    routingGroupQueue.addLast(gid)
                }
            }
        }

        // Force-retain explicitly requested nodes (e.g., temporarily included for serial throughput test)
        for (extraId in extraIncludedNodeIds) {
            if (enabledIds.contains(extraId) && activeNodeIds.add(extraId)) {
                nodeQueue.addLast(extraId)
            }
        }

        val allGlobalRules = ArrayList<String>(
            extraPrependRules.size +
                settings.globalPrependRules.size +
                settings.globalAppendRules.size
        )
        allGlobalRules.addAll(extraPrependRules)
        allGlobalRules.addAll(settings.globalPrependRules)
        allGlobalRules.addAll(settings.globalAppendRules)
        for (entry in settings.campusDirectDomains) {
            if (entry.contains(',')) allGlobalRules.add(entry)
        }

        for (rawRule in allGlobalRules) {
            val target = extractRuleTarget(rawRule) ?: continue
            groupIdsByName[target]?.forEach { routingGroupQueue.addLast(it) }
            nodesByName[target]?.forEach { nid ->
                if (activeNodeIds.add(nid)) nodeQueue.addLast(nid)
            }
        }

        val knownTargets = HashSet<String>(groupIdsByName.size + nodesByName.size + 2).apply {
            addAll(groupIdsByName.keys)
            addAll(nodesByName.keys)
            add(SINGLE_NODE_GROUP)
            add(DEFAULT_FALLBACK_GROUP)
        }

        fun isPureChainOnlyCandidate(gid: String, routingGroupIds: Set<String>): Boolean {
            if (gid in routingGroupIds) return false
            if (gid == effectiveRequestedActiveGroupId) return false
            if (groupById[gid]?.independentRouting == true) return false
            return true
        }

        val shouldPrune = !compileAllNodes &&
            settings.proxyMode != ProxyMode.GLOBAL &&
            nodes.size > 32

        if (!shouldPrune) {
            val routingGroupIds = HashSet<String>()
            val processedRouting = HashSet<String>()
            while (routingGroupQueue.isNotEmpty()) {
                val gid = routingGroupQueue.removeFirst()
                if (!processedRouting.add(gid)) continue
                routingGroupIds.add(gid)
                val g = groupById[gid] ?: continue
                g.fallbackPoolId?.trim()?.takeIf {
                    it.isNotEmpty() && groupById.containsKey(it) && it !in processedRouting
                }?.let { routingGroupQueue.addLast(it) }
                if (!isSingleRouteMode &&
                    !settings.customRulesOnly &&
                    (effectiveActiveGroupId == gid || g.independentRouting)
                ) {
                    val gName = canonicalGroupName(g)
                    for (r in g.matchRules) {
                        for (exp in expandGroupMatchRule(r, gName, knownTargets)) {
                            val target = extractRuleTarget(exp) ?: continue
                            groupIdsByName[target]?.filter { it !in processedRouting }?.forEach {
                                routingGroupQueue.addLast(it)
                            }
                        }
                    }
                }
            }
            val chainOnly = chainReachableGroupIds
                .filter { isPureChainOnlyCandidate(it, routingGroupIds) }
                .toSet()
            return SelectionResult(enabledNodes, null, pruned = false, chainOnlyGroupIds = chainOnly)
        }

        // Joint group <-> node worklist fixed-point expansion
        val routingGroupIds = HashSet<String>()
        val activeGroupIds = HashSet<String>()
        val chainOnlyGroupIds = HashSet<String>()
        val chainGroupQueue = ArrayDeque<String>()
        val processedRoutingGroups = HashSet<String>()
        val processedChainGroups = HashSet<String>()
        val processedNodes = HashSet<String>()
        var needAll = false

        while (routingGroupQueue.isNotEmpty() || chainGroupQueue.isNotEmpty() || nodeQueue.isNotEmpty()) {
            // A. Normal routing groups: expand fallbackPoolId, emitted matchRules, and enabled members
            while (routingGroupQueue.isNotEmpty()) {
                val gid = routingGroupQueue.removeFirst()
                if (!processedRoutingGroups.add(gid)) continue
                routingGroupIds.add(gid)
                chainOnlyGroupIds.remove(gid)
                activeGroupIds.add(gid)

                val g = groupById[gid] ?: continue
                g.fallbackPoolId?.trim()?.takeIf {
                    it.isNotEmpty() && groupById.containsKey(it) && it !in processedRoutingGroups
                }?.let { routingGroupQueue.addLast(it) }
                if (!isSingleRouteMode &&
                    !settings.customRulesOnly &&
                    (effectiveActiveGroupId == gid || g.independentRouting)
                ) {
                    val gName = canonicalGroupName(g)
                    for (r in g.matchRules) {
                        for (exp in expandGroupMatchRule(r, gName, knownTargets)) {
                            val target = extractRuleTarget(exp) ?: continue
                            groupIdsByName[target]?.filter { it !in processedRoutingGroups }?.forEach {
                                routingGroupQueue.addLast(it)
                            }
                            nodesByName[target]?.forEach { nid ->
                                if (activeNodeIds.add(nid)) nodeQueue.addLast(nid)
                            }
                        }
                    }
                }

                if (g.memberNodeIds.isNotEmpty()) {
                    for (rawNid in g.memberNodeIds) {
                        val nid = rawNid.trim()
                        if (enabledIds.contains(nid) && activeNodeIds.add(nid)) {
                            nodeQueue.addLast(nid)
                        }
                    }
                } else if (g.mode == "conditional_pool") {
                    needAll = true
                }
            }

            if (needAll) break

            // B. Chain-only relay groups: expand fallbackPoolId & enabled static members only;
            //    never expand matchRules and never trigger needAll on empty conditional_pool.
            while (chainGroupQueue.isNotEmpty()) {
                val gid = chainGroupQueue.removeFirst()
                if (!processedChainGroups.add(gid)) continue
                activeGroupIds.add(gid)
                if (isPureChainOnlyCandidate(gid, routingGroupIds)) {
                    chainOnlyGroupIds.add(gid)
                }
                val g = groupById[gid] ?: continue
                g.fallbackPoolId?.trim()?.takeIf {
                    it.isNotEmpty() &&
                        groupById.containsKey(it) &&
                        it !in processedChainGroups &&
                        it !in processedRoutingGroups
                }?.let { chainGroupQueue.addLast(it) }

                if (g.memberNodeIds.isNotEmpty()) {
                    for (rawNid in g.memberNodeIds) {
                        val nid = rawNid.trim()
                        if (enabledIds.contains(nid) && activeNodeIds.add(nid)) {
                            nodeQueue.addLast(nid)
                        }
                    }
                }
            }

            // C. Active nodes: follow structured chainDialerTarget and legacy raw dialer-proxy
            while (nodeQueue.isNotEmpty()) {
                val nid = nodeQueue.removeFirst()
                if (!processedNodes.add(nid)) continue
                val node = enabledNodeById[nid] ?: continue

                val structNodeId = node.parsedChainDialerNodeId()
                val structGroupId = node.parsedChainDialerGroupId()
                if (structNodeId != null) {
                    if (enabledIds.contains(structNodeId) && activeNodeIds.add(structNodeId)) {
                        nodeQueue.addLast(structNodeId)
                    }
                } else if (structGroupId != null) {
                    if (groupById.containsKey(structGroupId) &&
                        structGroupId !in processedChainGroups &&
                        structGroupId !in processedRoutingGroups
                    ) {
                        chainGroupQueue.addLast(structGroupId)
                    }
                } else if (!node.hasStructuredChainDialer()) {
                    val rawDp = node.legacyRawDialerProxy()
                    if (rawDp != null) {
                        val resolved = chainIndex.resolveLegacyName(node, rawDp)
                        if (resolved is LegacyDialerResolveResult.Resolved) {
                            when (val target = resolved.target) {
                                is ChainTarget.Node -> {
                                    if (enabledIds.contains(target.nodeId) && activeNodeIds.add(target.nodeId)) {
                                        nodeQueue.addLast(target.nodeId)
                                    }
                                }
                                is ChainTarget.Group -> {
                                    if (groupById.containsKey(target.groupId) &&
                                        target.groupId !in processedChainGroups &&
                                        target.groupId !in processedRoutingGroups
                                    ) {
                                        chainGroupQueue.addLast(target.groupId)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if (needAll || activeNodeIds.isEmpty()) {
            val chainOnlyUnpruned = chainReachableGroupIds
                .filter { isPureChainOnlyCandidate(it, routingGroupIds) }
                .toSet()
            return SelectionResult(enabledNodes, null, pruned = false, chainOnlyGroupIds = chainOnlyUnpruned)
        }

        val prunedNodes = enabledNodes.filter { activeNodeIds.contains(it.id.trim()) }
        return if (prunedNodes.isEmpty()) {
            val chainOnlyUnpruned = chainReachableGroupIds
                .filter { isPureChainOnlyCandidate(it, routingGroupIds) }
                .toSet()
            SelectionResult(enabledNodes, null, pruned = false, chainOnlyGroupIds = chainOnlyUnpruned)
        } else {
            SelectionResult(
                nodes = prunedNodes,
                allowedGroupIds = activeGroupIds,
                pruned = prunedNodes.size < enabledNodes.size,
                chainOnlyGroupIds = chainOnlyGroupIds,
            )
        }
    }

    private fun buildDnsSection(settings: AppSettings, antiLoopFakeIp: List<String>): Map<String, Any> {
        val directNs = DEFAULT_DOMESTIC_ENCRYPTED_DNS.map { "$it#DIRECT&disable-ipv6=true" }
        val fakeIpFilter = ArrayList<String>()
        listOf(
            "*.lan", "*.local", "*.localdomain", "+.edu.cn",
            "dns.alidns.com", "doh.pub", "dot.pub", "dns.pub",
            "+.qq.com", "+.qpic.cn", "+.qlogo.cn", "+.gtimg.cn", "+.gtimg.com",
            "+.nt.qq.com.cn", "+.weixin.qq.com", "+.wechat.com", "+.wechatpay.com", "+.tenpay.com",
            "+.tencent.com", "+.qcloud.com", "+.myqcloud.com",
            "+.qcloudimg.com", "+.tencentcs.com", "+.tencent-cloud.net",
            "+.argotunnel.com", "+.cftunnel.com",
        ).forEach { pushUnique(fakeIpFilter, it) }
        antiLoopFakeIp.forEach { pushUnique(fakeIpFilter, it) }

        val policy = LinkedHashMap<String, List<String>>()
        if (!settings.customRulesOnly) {
            for (dom in AI_DNS_POLICY_DOMAINS) {
                policy[dom] = DEFAULT_OVERSEAS_DOH
            }
        }
        // Intentionally omit port-853 DoT on campus/intranet suffixes so strict campus firewalls
        // dropping TCP 853 never stall intranet DNS resolution.
        val campusServers = listOf(
            "system",
            "https://223.5.5.5/dns-query#DIRECT",
            "https://1.12.12.12/dns-query#DIRECT",
        )
        for (dom in CAMPUS_INTRANET_DNS_DOMAINS) {
            policy[dom] = campusServers
        }
        for (raw in settings.campusDirectDomains) {
            val clean = raw.trim().removePrefix("*.").removePrefix("+.")
            if (clean.isNotEmpty() && !clean.contains(',') && !isPureIp(clean)) {
                policy["+.$clean"] = campusServers
            }
        }

        return linkedMapOf(
            "enable" to true,
            "ipv6" to false,
            "ipv6-timeout" to 50,
            "respect-rules" to true,
            "prefer-h3" to false,
            "enhanced-mode" to "fake-ip",
            "fake-ip-range" to "198.18.0.1/16",
            "fake-ip-filter" to fakeIpFilter,
            "default-nameserver" to DEFAULT_PURE_IP_DOH_DOMESTIC,
            "direct-nameserver" to directNs,
            "nameserver" to directNs,
            "proxy-server-nameserver" to DEFAULT_PURE_IP_DOH_DOMESTIC,
            "fallback" to DEFAULT_OVERSEAS_DOH,
            "nameserver-policy" to policy,
            "fallback-filter" to mapOf(
                "geoip" to false,
                "geoip-code" to "CN",
                "ipcidr" to listOf("240.0.0.0/4", "0.0.0.0/32"),
                "domain" to listOf(
                    "+.google.com", "+.github.com", "+.openai.com", "+.anthropic.com",
                    "+.windsurf.com", "+.codeium.com", "+.codeiumdata.com",
                    "+.devin.ai", "+.cognition.ai", "+.exafunction.com",
                ),
            ),
        )
    }

    private fun buildRelayProxyMap(relay: PreAccelRelayRecord, uniqueName: String): Map<String, Any?> {
        val proto = NodeFingerprint.normalizeRelayProtocol(relay.protocol)
        val server = relay.server.trim().removePrefix("[").removeSuffix("]")
        val skipCert = if (isPureIp(server)) true else relay.skipCertVerify
        val map = LinkedHashMap<String, Any?>()
        map["name"] = uniqueName
        map["type"] = proto
        map["server"] = server
        map["port"] = relay.port
        if (!relay.supportsIpv6 && !NodeFingerprint.isLiteralIpv6(server)) {
            map["ip-version"] = "ipv4"
        }

        when (proto) {
            "anytls" -> {
                map["password"] = relay.password
                map["udp"] = true
                map["tfo"] = false
                map["idle-session-check-interval"] = ANYTLS_DEFAULT_IDLE_CHECK_INTERVAL_SEC
                map["idle-session-timeout"] = ANYTLS_DEFAULT_IDLE_TIMEOUT_SEC
                map["min-idle-session"] = 0
                map["skip-cert-verify"] = skipCert
                maybeInsertNon443Sni(map, relay)
            }
            "trojan" -> {
                map["password"] = relay.password
                map["udp"] = true
                map["tfo"] = false
                map["skip-cert-verify"] = skipCert
                maybeInsertNon443Sni(map, relay)
            }
            "vless" -> {
                map["uuid"] = relay.password.trim()
                map["network"] = "tcp"
                map["tls"] = true
                map["udp"] = true
                map["tfo"] = false
                map["skip-cert-verify"] = skipCert
                // Strictly force empty `servername: ""` on domestic :443 pure-IP relays
                map["servername"] = if (relay.port == 443) "" else (relay.sni?.trim() ?: "")
            }
            "hysteria2" -> {
                // Omit hardcoded `up`/`down` bandwidth caps so Mihomo enables Hysteria2 BBR congestion control
                map["password"] = relay.password
                map["skip-cert-verify"] = skipCert
                maybeInsertNon443Sni(map, relay)
            }
            "tuic" -> {
                map["token"] = relay.password
                map["udp-relay-mode"] = "native"
                map["skip-cert-verify"] = skipCert
                maybeInsertNon443Sni(map, relay)
            }
            else -> throw IllegalArgumentException("不支持的中转协议: ${relay.protocol}")
        }
        return map
    }

    private fun maybeInsertNon443Sni(map: MutableMap<String, Any?>, relay: PreAccelRelayRecord) {
        if (relay.port != 443) {
            relay.sni?.trim()?.takeIf { it.isNotEmpty() }?.let { map["sni"] = it }
        }
    }

    private val TCP_BUSINESS_PROTOCOLS = setOf(
        "anytls", "trojan", "vless", "vmess", "ss", "shadowsocks", "ssr",
    )

    internal fun sanitizeBusinessNodeTransport(map: MutableMap<String, Any?>, fallbackProtocol: String) {
        val rawType = (map["type"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: fallbackProtocol.trim()
        val proto = rawType.lowercase()
        if (proto !in TCP_BUSINESS_PROTOCOLS) return

        map["tfo"] = false
        if (proto == "anytls") {
            map["min-idle-session"] = 0
            val hasCheck = (map["idle-session-check-interval"] as? Number)?.toLong()?.let { it > 0L } == true
            if (!hasCheck) {
                map["idle-session-check-interval"] = ANYTLS_DEFAULT_IDLE_CHECK_INTERVAL_SEC
            }
            val hasTimeout = (map["idle-session-timeout"] as? Number)?.toLong()?.let { it > 0L } == true
            if (!hasTimeout) {
                map["idle-session-timeout"] = ANYTLS_DEFAULT_IDLE_TIMEOUT_SEC
            }
        }
    }

    private fun buildNodeProxyMap(node: ProxyNodeRecord, uniqueName: String): MutableMap<String, Any?> {
        val map = LinkedHashMap<String, Any?>()
        val obj = runCatching { JSONObject(node.rawConfigJson) }.getOrNull()
        if (obj != null) {
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                map[k] = jsonToPlain(obj.opt(k))
            }
        }
        map["name"] = uniqueName
        if (!map.containsKey("type")) map["type"] = NodeFingerprint.normalizeProtocol(node.protocol)
        if (!map.containsKey("server")) map["server"] = node.server.trim()
        if (!map.containsKey("port")) map["port"] = node.port
        sanitizeBusinessNodeTransport(map, node.protocol)
        return map
    }

    private fun jsonToPlain(v: Any?): Any? = when (v) {
        null, JSONObject.NULL -> null
        is JSONObject -> {
            val m = LinkedHashMap<String, Any?>()
            val keys = v.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                m[k] = jsonToPlain(v.opt(k))
            }
            m
        }
        is JSONArray -> {
            val list = ArrayList<Any?>(v.length())
            for (i in 0 until v.length()) list.add(jsonToPlain(v.opt(i)))
            list
        }
        else -> v
    }

    internal fun expectedProbeStatusForUrl(url: String): String {
        val trimmed = url.trim()
        val pathAndQueryLower = runCatching {
            val u = URI(trimmed)
            val p = u.rawPath.orEmpty()
            val q = u.rawQuery
            if (q != null) "$p?$q".lowercase() else p.lowercase()
        }.getOrElse { trimmed.lowercase() }
        return if (pathAndQueryLower.contains("204")) "204" else "200/204"
    }

    private val LOGICAL_RULE_TYPES = setOf("AND", "OR", "NOT")
    private val REGEX_RULE_TYPES = setOf("DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX")

    private fun isRuleFlag(token: String): Boolean =
        token.equals("no-resolve", ignoreCase = true) || token.equals("src", ignoreCase = true)

    private fun hasBalancedParens(expr: String): Boolean {
        val trimmed = expr.trim()
        if (!trimmed.startsWith('(') || !trimmed.endsWith(')')) return false
        var depth = 0
        for (i in trimmed.indices) {
            when (trimmed[i]) {
                '(' -> depth++
                ')' -> {
                    depth--
                    if (depth < 0) return false
                    if (depth == 0 && i < trimmed.lastIndex) return false
                }
            }
        }
        return depth == 0
    }

    private fun splitLeadingBalancedParenExpr(rest: String): Pair<String, String>? {
        val trimmed = rest.trim()
        if (!trimmed.startsWith('(')) return null
        var depth = 0
        for (i in trimmed.indices) {
            when (trimmed[i]) {
                '(' -> depth++
                ')' -> {
                    depth--
                    if (depth < 0) return null
                    if (depth == 0) {
                        val expr = trimmed.substring(0, i + 1)
                        val after = trimmed.substring(i + 1).trim()
                        return expr to after
                    }
                }
            }
        }
        return null
    }

    internal fun splitTopLevelCommas(input: String): List<String> {
        val out = ArrayList<String>()
        var depth = 0
        var start = 0
        for (i in input.indices) {
            when (input[i]) {
                '(' -> depth++
                ')' -> if (depth > 0) depth--
                ',' -> if (depth == 0) {
                    out.add(input.substring(start, i).trim())
                    start = i + 1
                }
            }
        }
        out.add(input.substring(start).trim())
        return out
    }

    private fun isValidLogicalConditionExpr(ruleType: String, expr: String, depth: Int = 0): Boolean {
        if (depth >= 16 || !hasBalancedParens(expr)) return false
        val trimmed = expr.trim()
        val inner = trimmed.substring(1, trimmed.length - 1).trim()
        if (inner.isEmpty()) return false
        val clauses = splitTopLevelCommas(inner)
        if (clauses.isEmpty()) return false
        if (ruleType.equals("NOT", ignoreCase = true) && clauses.size != 1) return false
        return clauses.all { clause ->
            if (!hasBalancedParens(clause)) return false
            val body = clause.substring(1, clause.length - 1).trim()
            val commaIdx = body.indexOf(',')
            if (commaIdx <= 0) return false
            val subType = body.substring(0, commaIdx).trim().uppercase()
            val subRest = body.substring(commaIdx + 1).trim()
            if (subType.isEmpty() || subRest.isEmpty()) return false
            if (subType in LOGICAL_RULE_TYPES) {
                isValidLogicalConditionExpr(subType, subRest, depth + 1)
            } else {
                true
            }
        }
    }

    private fun parseLogicalRuleExprAndTarget(ruleType: String, rest: String): Pair<String, String>? {
        val (expr, after) = splitLeadingBalancedParenExpr(rest) ?: return null
        if (!isValidLogicalConditionExpr(ruleType, expr)) return null
        if (!after.startsWith(',')) return null
        val target = after.substring(1).trim()
        if (target.isEmpty() || target.contains(',') || isRuleFlag(target)) return null
        return expr to target
    }

    private fun parseRegexRulePatternAndTarget(rest: String): Pair<String, String>? {
        val lastComma = rest.lastIndexOf(',')
        if (lastComma <= 0) return null
        val pattern = rest.substring(0, lastComma).trim()
        val target = rest.substring(lastComma + 1).trim()
        if (pattern.isEmpty() || target.isEmpty() || isRuleFlag(target)) return null
        return pattern to target
    }

    private fun parseMatchRuleTarget(rule: String): String? {
        val trimmed = rule.trim()
        val commaIdx = trimmed.indexOf(',')
        if (commaIdx <= 0) return null
        val rt = trimmed.substring(0, commaIdx).trim()
        if (!rt.equals("MATCH", ignoreCase = true)) return null
        val target = trimmed.substring(commaIdx + 1).trim()
        return target.takeIf { it.isNotEmpty() && !it.contains(',') }
    }

    private fun isMatchRule(rule: String): Boolean = parseMatchRuleTarget(rule) != null

    private fun normalizeGlobalRule(rule: String): String {
        val matchTarget = parseMatchRuleTarget(rule)
        return if (matchTarget != null) "MATCH,$matchTarget" else rule.trim()
    }

    private fun expandGroupMatchRule(
        raw: String,
        groupName: String,
        knownTargets: Set<String> = emptySet(),
    ): List<String> {
        val trimmed = raw.trim()
        val target = groupName.trim()
        if (trimmed.isEmpty() || target.isEmpty() || isDesktopProcessRule(trimmed)) return emptyList()
        if (trimmed.equals("@ai_domains", ignoreCase = true) || trimmed.equals("PRESET:AI", ignoreCase = true)) {
            return DEFAULT_AI_ROUTING_DOMAINS.map { "DOMAIN-SUFFIX,$it,$target" }
        }

        val firstComma = trimmed.indexOf(',')
        if (firstComma > 0) {
            val rt = trimmed.substring(0, firstComma).trim().uppercase()
            val rest = trimmed.substring(firstComma + 1).trim()
            if (rt in LOGICAL_RULE_TYPES) {
                val (expr, after) = splitLeadingBalancedParenExpr(rest) ?: return emptyList()
                if (!isValidLogicalConditionExpr(rt, expr)) return emptyList()
                if (after.isEmpty()) {
                    return listOf("$rt,$expr,$target")
                }
                if (after.startsWith(',')) {
                    val action = after.substring(1).trim()
                    if (action.isNotEmpty() && !action.contains(',') && !isRuleFlag(action)) {
                        return listOf("$rt,$expr,$action")
                    }
                }
                return emptyList()
            }
            if (rt == "SUB-RULE") {
                val (expr, after) = splitLeadingBalancedParenExpr(rest) ?: return emptyList()
                if (!hasBalancedParens(expr) || !after.startsWith(',')) return emptyList()
                val subName = after.substring(1).trim()
                return if (subName.isNotEmpty() && !subName.contains(',')) {
                    listOf("SUB-RULE,$expr,$subName")
                } else {
                    emptyList()
                }
            }
            if (rt in REGEX_RULE_TYPES) {
                if (rest.isEmpty()) return emptyList()
                val lastComma = rest.lastIndexOf(',')
                if (lastComma > 0) {
                    val pattern = rest.substring(0, lastComma).trim()
                    val tail = rest.substring(lastComma + 1).trim()
                    val isExplicitTarget = pattern.isNotEmpty() &&
                        tail.isNotEmpty() &&
                        !isRuleFlag(tail) &&
                        (isBuiltinAction(tail) || tail == target || tail in knownTargets)
                    if (isExplicitTarget) {
                        return listOf("$rt,$pattern,$tail")
                    }
                }
                return listOf("$rt,$rest,$target")
            }
        }

        val parts = splitTopLevelCommas(trimmed)
        return when (parts.size) {
            1 -> if (parts[0].contains('.') && !isPureIp(parts[0])) {
                listOf("DOMAIN-SUFFIX,${parts[0].removePrefix("*.").removePrefix("+.")},$target")
            } else {
                emptyList()
            }
            2 -> if (!parts[0].equals("MATCH", ignoreCase = true) && parts[1].isNotEmpty()) {
                listOf("${parts[0].uppercase()},${parts[1]},$target")
            } else {
                emptyList()
            }
            3 -> if (parts[0].equals("MATCH", ignoreCase = true) || parts[1].isEmpty() || parts[2].isEmpty()) {
                emptyList()
            } else if (isRuleFlag(parts[2])) {
                listOf("${parts[0].uppercase()},${parts[1]},$target,${parts[2].lowercase()}")
            } else {
                listOf("${parts[0].uppercase()},${parts[1]},${parts[2]}")
            }
            4 -> if (parts[0].equals("MATCH", ignoreCase = true) || parts.any { it.isEmpty() }) {
                emptyList()
            } else if (isRuleFlag(parts[2]) && isRuleFlag(parts[3])) {
                listOf("${parts[0].uppercase()},${parts[1]},$target,${parts[2].lowercase()},${parts[3].lowercase()}")
            } else {
                listOf("${parts[0].uppercase()},${parts[1]},${parts[2]},${parts[3]}")
            }
            else -> listOf(trimmed)
        }
    }

    private fun isDesktopProcessRule(rule: String): Boolean {
        val upper = rule.trim().uppercase()
        return DESKTOP_PROCESS_RULE_PREFIXES.any { upper.startsWith(it) } ||
            upper.contains("(PROCESS-NAME") ||
            upper.contains("(PROCESS-PATH")
    }

    internal fun extractRuleTarget(rule: String): String? {
        val trimmed = rule.trim()
        if (trimmed.isEmpty() || trimmed.startsWith('#')) return null
        val firstComma = trimmed.indexOf(',')
        if (firstComma <= 0) return null
        val rt = trimmed.substring(0, firstComma).trim().uppercase()
        val rest = trimmed.substring(firstComma + 1).trim()
        if (rt.isEmpty() || rt == "SUB-RULE") return null

        if (rt == "MATCH") {
            return parseMatchRuleTarget(trimmed)?.takeIf { !isBuiltinAction(it) }
        }
        if (rt in LOGICAL_RULE_TYPES) {
            return parseLogicalRuleExprAndTarget(rt, rest)?.second?.takeIf { !isBuiltinAction(it) }
        }
        if (rt in REGEX_RULE_TYPES) {
            return parseRegexRulePatternAndTarget(rest)?.second?.takeIf { !isBuiltinAction(it) }
        }

        val parts = splitTopLevelCommas(trimmed).toMutableList()
        if (parts.size < 3 || parts[1].isEmpty()) return null
        while (parts.size > 2 && isRuleFlag(parts.last())) {
            parts.removeAt(parts.lastIndex)
        }
        if (parts.size < 3) return null
        val target = parts.last()
        return target.takeIf { it.isNotEmpty() && !isBuiltinAction(it) }
    }

    private fun isBuiltinAction(target: String): Boolean =
        target.uppercase() in setOf("DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE")

    private fun directRuleForHostOrIp(hostOrIp: String): String {
        val clean = hostOrIp.trim().removePrefix("[").removeSuffix("]")
        return if (isPureIpv4(clean)) {
            "IP-CIDR,$clean/32,DIRECT,no-resolve"
        } else if (isPureIpv6(clean)) {
            "IP-CIDR6,$clean/128,DIRECT,no-resolve"
        } else {
            "DOMAIN,$clean,DIRECT"
        }
    }

    private fun isPureIp(raw: String): Boolean {
        val clean = raw.trim().removePrefix("[").removeSuffix("]")
        return isPureIpv4(clean) || isPureIpv6(clean)
    }

    private fun isPureIpv4(s: String): Boolean = NodeFingerprint.isLiteralIpv4(s)

    private fun isPureIpv6(s: String): Boolean = NodeFingerprint.isLiteralIpv6(s)

    private fun extractHost(rawUrl: String): String? =
        runCatching { URI(rawUrl.trim()).host?.trim()?.takeIf { it.isNotEmpty() } }.getOrNull()

    private fun makeUniqueName(base: String, used: MutableSet<String>): String {
        if (used.add(base)) return base
        var idx = 2
        while (true) {
            val cand = "$base ($idx)"
            if (used.add(cand)) return cand
            idx++
        }
    }

    private fun applyPreferredSelection(
        groupMap: MutableMap<String, Any>,
        members: MutableList<String>,
        preferredSelectedByGroup: Map<String, String>,
    ) {
        if (preferredSelectedByGroup.isEmpty()) return
        if (groupMap["type"] != "select") return
        val groupName = groupMap["name"] as? String ?: return
        val preferred = preferredSelectedByGroup[groupName]?.trim()?.takeIf { it.isNotEmpty() } ?: return
        if (members.contains(preferred)) {
            members.remove(preferred)
            members.add(0, preferred)
            groupMap["default-selected"] = preferred
        }
    }

    /**
     * Convert a literal public IPv4/IPv6 relay server into a host-only exclude CIDR (`/32` or `/128`).
     * Purely lexical (never performs DNS). Strictly rejects hostnames and non-public/special ranges
     * including loopback, RFC 1918 private, TUN `172.19.0.0/16`, CGNAT `100.64.0.0/10`, link-local,
     * Fake-IP `198.18.0.0/15`, multicast/reserved, `::`, `::1`, `fc00::/7`, `fe80::/10`, `ff00::/8`,
     * NAT64, and IPv4-mapped IPv6.
     */
    fun toSafePublicHostExcludeCidr(rawServer: String): String? {
        val clean = rawServer.trim().removePrefix("[").removeSuffix("]")
        if (clean.isEmpty() || clean.contains('/')) return null
        val v4 = parseLiteralIpv4BytesStrict(clean)
        if (v4 != null) {
            if (!isPublicRoutableIpv4Bytes(v4)) return null
            val canonical = "${v4[0].toInt() and 0xFF}.${v4[1].toInt() and 0xFF}.${v4[2].toInt() and 0xFF}.${v4[3].toInt() and 0xFF}"
            return "$canonical/32"
        }
        val v6 = parseLiteralIpv6BytesStrict(clean)
        if (v6 != null) {
            if (!isPublicRoutableIpv6Bytes(v6)) return null
            return "${formatCanonicalIpv6(v6)}/128"
        }
        return null
    }

    /**
     * Validate and normalize a host-only CIDR (`/32` for public IPv4 or `/128` for public IPv6)
     * parsed from `# catcloud-exclude-cidrs:` before passing it into Android `excludeRoute`.
     */
    fun validateSafePublicExcludeCidr(rawCidr: String): String? {
        val trimmed = rawCidr.trim()
        val slash = trimmed.indexOf('/')
        if (slash <= 0 || slash != trimmed.lastIndexOf('/')) return null
        val addrPart = trimmed.substring(0, slash).trim().removePrefix("[").removeSuffix("]")
        val prefixLen = trimmed.substring(slash + 1).trim().toIntOrNull() ?: return null
        val v4 = parseLiteralIpv4BytesStrict(addrPart)
        if (v4 != null) {
            if (prefixLen != 32 || !isPublicRoutableIpv4Bytes(v4)) return null
            val canonical = "${v4[0].toInt() and 0xFF}.${v4[1].toInt() and 0xFF}.${v4[2].toInt() and 0xFF}.${v4[3].toInt() and 0xFF}"
            return "$canonical/32"
        }
        val v6 = parseLiteralIpv6BytesStrict(addrPart)
        if (v6 != null) {
            if (prefixLen != 128 || !isPublicRoutableIpv6Bytes(v6)) return null
            return "${formatCanonicalIpv6(v6)}/128"
        }
        return null
    }

    internal fun parseLiteralIpBytesForExclude(rawAddr: String): ByteArray? {
        val clean = rawAddr.trim().removePrefix("[").removeSuffix("]")
        return parseLiteralIpv4BytesStrict(clean) ?: parseLiteralIpv6BytesStrict(clean)
    }

    private fun parseLiteralIpv4BytesStrict(raw: String): ByteArray? {
        if (raw.isEmpty() || raw.length > 15) return null
        val parts = raw.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val p = parts[i]
            if (p.isEmpty() || p.length > 3 || !p.all { it in '0'..'9' }) return null
            val v = p.toIntOrNull() ?: return null
            if (v !in 0..255) return null
            out[i] = v.toByte()
        }
        return out
    }

    private fun parseLiteralIpv6BytesStrict(raw: String): ByteArray? {
        if (raw.length < 2 || raw.length > 45 || raw.endsWith('.')) return null
        if (!NodeFingerprint.isLiteralIpv6(raw)) return null
        val firstDouble = raw.indexOf("::")
        fun parseSide(seg: String, allowTrailingV4: Boolean): List<Int>? {
            if (seg.isEmpty()) return emptyList()
            val parts = seg.split(':')
            val out = ArrayList<Int>(parts.size + 1)
            for (idx in parts.indices) {
                val p = parts[idx]
                if (p.contains('.')) {
                    if (!allowTrailingV4 || idx != parts.lastIndex) return null
                    val v4 = parseLiteralIpv4BytesStrict(p) ?: return null
                    out.add(((v4[0].toInt() and 0xFF) shl 8) or (v4[1].toInt() and 0xFF))
                    out.add(((v4[2].toInt() and 0xFF) shl 8) or (v4[3].toInt() and 0xFF))
                } else {
                    val h = p.toIntOrNull(16) ?: return null
                    out.add(h)
                }
            }
            return out
        }
        val hextets = IntArray(8)
        if (firstDouble >= 0) {
            val left = parseSide(raw.substring(0, firstDouble), allowTrailingV4 = false) ?: return null
            val right = parseSide(raw.substring(firstDouble + 2), allowTrailingV4 = true) ?: return null
            if (left.size + right.size >= 8) return null
            for (i in left.indices) hextets[i] = left[i]
            val rightStart = 8 - right.size
            for (i in right.indices) hextets[rightStart + i] = right[i]
        } else {
            val all = parseSide(raw, allowTrailingV4 = true) ?: return null
            if (all.size != 8) return null
            for (i in 0 until 8) hextets[i] = all[i]
        }
        val out = ByteArray(16)
        for (i in 0 until 8) {
            out[i * 2] = ((hextets[i] ushr 8) and 0xFF).toByte()
            out[i * 2 + 1] = (hextets[i] and 0xFF).toByte()
        }
        return out
    }

    private fun isPublicRoutableIpv4Bytes(b: ByteArray): Boolean {
        if (b.size != 4) return false
        val o0 = b[0].toInt() and 0xFF
        val o1 = b[1].toInt() and 0xFF
        val o2 = b[2].toInt() and 0xFF
        return !(
            o0 == 0 ||
                o0 == 10 ||
                (o0 == 100 && o1 in 64..127) ||
                o0 == 127 ||
                (o0 == 169 && o1 == 254) ||
                (o0 == 172 && o1 in 16..31) ||
                (o0 == 192 && o1 == 0 && o2 == 0) ||
                (o0 == 192 && o1 == 168) ||
                (o0 == 198 && (o1 == 18 || o1 == 19)) ||
                o0 >= 224
            )
    }

    private fun isPublicRoutableIpv6Bytes(b: ByteArray): Boolean {
        if (b.size != 16) return false
        val b0 = b[0].toInt() and 0xFF
        val b1 = b[1].toInt() and 0xFF
        val b2 = b[2].toInt() and 0xFF
        val b3 = b[3].toInt() and 0xFF
        val b4 = b[4].toInt() and 0xFF
        val b5 = b[5].toInt() and 0xFF
        // Strictly require Global Unicast 2000::/3 (naturally rejects ::, ::1, ::ffff:0:0/96,
        // 64:ff9b::/96, fc00::/7 including TUN fdfe:dcba:9876::/48, fe80::/10, and ff00::/8).
        if ((b0 and 0xE0) != 0x20) return false
        // Exclude 2001:2::/48 benchmarking prefix (RFC 5180)
        if (b0 == 0x20 && b1 == 0x01 && b2 == 0x00 && b3 == 0x02 && b4 == 0x00 && b5 == 0x00) return false
        return true
    }

    private fun formatCanonicalIpv6(b: ByteArray): String {
        val hextets = IntArray(8) { i ->
            ((b[i * 2].toInt() and 0xFF) shl 8) or (b[i * 2 + 1].toInt() and 0xFF)
        }
        var bestStart = -1
        var bestLen = 0
        var curStart = -1
        var curLen = 0
        for (i in 0 until 8) {
            if (hextets[i] == 0) {
                if (curStart < 0) curStart = i
                curLen++
                if (curLen > bestLen) {
                    bestStart = curStart
                    bestLen = curLen
                }
            } else {
                curStart = -1
                curLen = 0
            }
        }
        if (bestLen < 2) {
            bestStart = -1
            bestLen = 0
        }
        val sb = StringBuilder()
        var i = 0
        while (i < 8) {
            if (i == bestStart) {
                sb.append("::")
                i += bestLen
            } else {
                if (i > 0 && i != bestStart + bestLen) sb.append(':')
                sb.append(hextets[i].toString(16))
                i++
            }
        }
        return sb.toString()
    }

    private fun pushUnique(list: MutableList<String>, item: String) {
        if (!list.contains(item)) list.add(item)
    }
}
