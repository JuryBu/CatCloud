package io.github.jurybu.catcloud.engine

import io.github.jurybu.catcloud.data.AppSettings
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
    val DEFAULT_DOMESTIC_ENCRYPTED_DNS = listOf(
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.6.6.6:853",
        "tls://120.53.53.53:853",
    )
    val DEFAULT_OVERSEAS_DOH = listOf(
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query",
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
        "qcloud.com", "myqcloud.com", "qcloudimg.com", "tencentcs.com", "tencent-cloud.net",
        "bilibili.com", "bilivideo.com", "bilivideo.cn",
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
        "qq.com", "weixin.qq.com", "gtimg.cn", "gtimg.com", "qpic.cn", "qlogo.cn", "wechat.com",
        "wechatpay.com", "tenpay.com", "tencent.com", "myqcloud.com", "qcloud.com",
        "qcloudimg.com", "tencentcs.com", "tencent-cloud.net",
        "taobao.com", "tmall.com", "alicdn.com", "aliyuncs.com", "aliyun.com",
        "alipay.com", "alipayobjects.com", "dingtalk.com", "amap.com", "autonavi.com",
        "douyin.com", "bytedance.com", "byteimg.com", "pstatp.com", "snssdk.com",
        "toutiao.com", "iesdouyin.com", "douyinvod.com", "volces.com", "volcengine.com",
        "feishu.cn", "bilibili.com", "bilivideo.com", "bilivideo.cn", "hdslb.com",
        "biliapi.com", "biliapi.net", "b23.tv", "163.com", "126.net", "126.com",
        "netease.com", "ydstatic.com", "youdao.com", "baidu.com", "bdimg.com",
        "bdstatic.com", "bcebos.com", "baidupcs.com", "jd.com", "360buyimg.com",
        "zhihu.com", "zhimg.com", "xiaohongshu.com", "xhscdn.com", "weibo.com",
        "sinaimg.cn", "douban.com", "doubanio.com", "meituan.com", "meituan.net",
        "dianping.com", "pinduoduo.com", "iqiyi.com", "youku.com", "mgtv.com",
        "huya.com", "douyu.com", "kuaishou.com", "aliyundrive.com", "alipan.com",
        "quark.cn", "csdn.net", "gitee.com", "juejin.cn", "npmmirror.com",
        "mi.com", "xiaomi.com", "miui.com", "huawei.com", "hicloud.com",
        "vmall.com", "sf-express.com", "cainiao.com", "edu.cn",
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

    private val PRIVATE_LAN_DIRECT_RULES = listOf(
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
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

        val (selectedNodes, allowedGroupIds, pruned) = selectNodesAndGroups(
            settings = settings,
            nodes = nodes,
            groups = groups,
            extraPrependRules = extraPrependRules,
            compileAllNodes = compileAllNodes,
            extraIncludedNodeIds = normalizedExtraNodeIds,
        )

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
        root["ipv6"] = false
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

        // Business node domain servers in fake-ip-filter (strictly scoped to pruned `selectedNodes`)
        for (n in selectedNodes) {
            val host = n.server.trim().removePrefix("[").removeSuffix("]")
            if (host.isNotEmpty() && !isPureIp(host)) {
                pushUnique(antiLoopFakeIp, host.lowercase())
            }
        }

        // DNS section: campus pure-IP DoH + `+.edu.cn` system DNS + AI overseas DoH policy
        root["dns"] = buildDnsSection(settings, antiLoopFakeIp)

        // Proxies section (pre-reserve built-in action & preaccel group names to avoid collisions)
        val usedNames = hashSetOf(
            "DIRECT",
            "REJECT",
            "PASS",
            PREACCEL_SELECT_GROUP,
            PREACCEL_FALLBACK_GROUP,
            PREACCEL_LB_GROUP,
        )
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

        val nodeIdToName = HashMap<String, String>()
        val allCompiledNodeNames = ArrayList<String>()

        for (node in selectedNodes) {
            val baseName = node.name.trim().ifEmpty { "Node-${node.id}" }
            val uniqueName = makeUniqueName(baseName, usedNames)
            val proxyMap = buildNodeProxyMap(node, uniqueName)
            val wantsPreAccel = preaccelActive && node.shouldApplyPreaccel(settings.preaccelSkip443Native)
            val skipForIpv6 = wantsPreAccel &&
                !allRelaysSupportIpv6 &&
                NodeFingerprint.isIpv6OnlyNode(node) &&
                node.preaccelOverride != true
            if (wantsPreAccel && !skipForIpv6) {
                proxyMap["dialer-proxy"] = PREACCEL_SELECT_GROUP
            } else if (proxyMap["dialer-proxy"] == PREACCEL_SELECT_GROUP) {
                proxyMap.remove("dialer-proxy")
            }
            compiledProxies.add(proxyMap)
            nodeIdToName[node.id] = uniqueName
            allCompiledNodeNames.add(uniqueName)
        }

        // Proxy-groups section
        val proxyGroups = ArrayList<Map<String, Any>>()
        var multiCloudLbActive = false
        val distinctRelayHosts = relaySelection?.distinctHostCount ?: 0

        if (preaccelActive && relaySelection != null) {
            val activeRelayName = settings.preaccelActiveRelayId
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
                ?.let { relayIdToName[it] }
            val clampedInterval = settings.preaccelProbeIntervalSec.coerceIn(20, 300)
            val expectedStatus = expectedProbeStatusForUrl(probeUrl)

            val useMultiCloudLb = relaySelection.distinctHostCount >= 2 && when (settings.preaccelDispatchStrategy) {
                PreAccelDispatchStrategy.LOAD_BALANCE -> true
                PreAccelDispatchStrategy.AUTO -> activeRelayName == null
                PreAccelDispatchStrategy.FALLBACK -> false
            }

            val selectMembers = ArrayList<String>()
            if (activeRelayName != null && !settings.preaccelAutoFailover) {
                pushUnique(selectMembers, activeRelayName)
            }
            pushUnique(selectMembers, PREACCEL_FALLBACK_GROUP)
            if (activeRelayName != null) pushUnique(selectMembers, activeRelayName)
            relayNamesOrdered.forEach { pushUnique(selectMembers, it) }
            pushUnique(selectMembers, "DIRECT")

            proxyGroups.add(
                linkedMapOf(
                    "name" to PREACCEL_SELECT_GROUP,
                    "type" to "select",
                    "proxies" to selectMembers,
                )
            )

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

        val preferredActiveGroupId = settings.activeGroupId?.trim()?.takeIf { it.isNotEmpty() }
        val visibleGroups = groups.filter { g ->
            (allowedGroupIds == null || allowedGroupIds.contains(g.id.trim())) &&
                g.name.trim().ifEmpty { g.id.trim() }.isNotEmpty()
        }
        val effectiveActiveGroupId: String? = visibleGroups
            .firstOrNull { it.id.trim() == preferredActiveGroupId }
            ?.id?.trim()
            ?: visibleGroups.firstOrNull()?.id?.trim()

        var defaultMatchTarget: String? = null

        for (group in visibleGroups) {
            val gid = group.id.trim()
            val gName = group.name.trim().ifEmpty { gid }
            val isEffectiveActive = gid == effectiveActiveGroupId
            if (isEffectiveActive) {
                defaultMatchTarget = gName
            }

            val members = ArrayList<String>()
            if (group.memberNodeIds.isNotEmpty()) {
                for (nid in group.memberNodeIds) {
                    nodeIdToName[nid]?.let { pushUnique(members, it) }
                }
            } else if (group.mode == "conditional_pool") {
                allCompiledNodeNames.forEach { pushUnique(members, it) }
            }
            if (isEffectiveActive && settings.routeMode == RouteMode.GROUP && normalizedExtraNodeIds.isNotEmpty()) {
                for (extraId in normalizedExtraNodeIds) {
                    nodeIdToName[extraId]?.let { pushUnique(members, it) }
                }
            }
            if (members.isEmpty()) members.add("DIRECT")

            val activeMember = group.activeNodeId?.let { nodeIdToName[it] }
                ?.takeIf { members.contains(it) }
            if (activeMember != null && (group.mode == "sticky_best" || group.mode == "conditional_pool")) {
                members.remove(activeMember)
                members.add(0, activeMember)
            }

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
                }
            }
            proxyGroups.add(groupMap)
        }

        val singleModeActive = settings.routeMode == RouteMode.SINGLE
        val resolvedSingleProxy = if (singleModeActive) {
            settings.activeSingleNodeId?.trim()?.let { nodeIdToName[it] }
                ?: allCompiledNodeNames.firstOrNull()
        } else {
            null
        }
        val matchTarget = if (singleModeActive) {
            val singleMembers = ArrayList<String>()
            resolvedSingleProxy?.let { pushUnique(singleMembers, it) }
            allCompiledNodeNames.forEach { pushUnique(singleMembers, it) }
            for (extraId in normalizedExtraNodeIds) {
                nodeIdToName[extraId]?.let { pushUnique(singleMembers, it) }
            }
            if (singleMembers.isEmpty()) singleMembers.add("DIRECT")
            proxyGroups.add(
                linkedMapOf(
                    "name" to SINGLE_NODE_GROUP,
                    "type" to "select",
                    "proxies" to singleMembers,
                )
            )
            SINGLE_NODE_GROUP
        } else {
            defaultMatchTarget ?: run {
                val defaultMembers = ArrayList<String>(allCompiledNodeNames)
                for (extraId in normalizedExtraNodeIds) {
                    nodeIdToName[extraId]?.let { pushUnique(defaultMembers, it) }
                }
                if (defaultMembers.isEmpty()) defaultMembers.add("DIRECT")
                proxyGroups.add(
                    linkedMapOf(
                        "name" to DEFAULT_FALLBACK_GROUP,
                        "type" to "select",
                        "proxies" to defaultMembers,
                    )
                )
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
            val dp = (p["dialer-proxy"] as? String)?.trim() ?: continue
            val selfName = (p["name"] as? String)?.trim()
            if (dp.isEmpty() || dp == selfName || !validTargets.contains(dp)) {
                p.remove("dialer-proxy")
            }
        }

        val actualDialerWrappedCount = compiledProxies.count { p ->
            (p["dialer-proxy"] as? String)?.trim() == PREACCEL_SELECT_GROUP
        }
        val anyDialerProxy = compiledProxies.any { p ->
            !(p["dialer-proxy"] as? String).isNullOrBlank()
        }
        val effectiveTunMtu = if (anyDialerProxy) 1400 else 1500

        root["proxies"] = compiledProxies
        root["proxy-groups"] = proxyGroups

        val knownRuleTargets = HashSet<String>(allCompiledNodeNames.size + visibleGroups.size + 4).apply {
            addAll(allCompiledNodeNames)
            visibleGroups.forEach { g ->
                val gn = g.name.trim().ifEmpty { g.id.trim() }
                if (gn.isNotEmpty()) add(gn)
            }
            add(SINGLE_NODE_GROUP)
            add(DEFAULT_FALLBACK_GROUP)
        }

        // Ordered rules chain (strictly stripping all desktop PROCESS-NAME* / PROCESS-PATH* rules)
        val rules = ArrayList<String>()
        antiLoopRules.forEach { pushUnique(rules, it) }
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
            if (settings.blockQuicUdp443) {
                if (settings.domesticDirectEnabled) {
                    for (dom in DOMESTIC_QUIC_DIRECT_DOMAINS) {
                        pushUnique(rules, "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,$dom)),DIRECT")
                    }
                }
                pushUnique(rules, "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
            }

            if (!singleModeActive) {
                val orderedGroups = visibleGroups.filter { it.id.trim() == effectiveActiveGroupId } +
                    visibleGroups.filter { it.id.trim() != effectiveActiveGroupId && it.independentRouting }
                for (g in orderedGroups) {
                    val target = g.name.trim().ifEmpty { g.id.trim() }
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
        val headerComments = buildString {
            append("# catcloud-tun-stack: ").append(effectiveTunStack).append('\n')
            append("# catcloud-protect-catlink: ").append(settings.protectCatLinkDirect).append('\n')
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
        )
    }

    private data class SelectionResult(
        val nodes: List<ProxyNodeRecord>,
        val allowedGroupIds: Set<String>?,
        val pruned: Boolean,
    )

    private fun selectNodesAndGroups(
        settings: AppSettings,
        nodes: List<ProxyNodeRecord>,
        groups: List<MultiGroupRecord>,
        extraPrependRules: List<String>,
        compileAllNodes: Boolean,
        extraIncludedNodeIds: Set<String> = emptySet(),
    ): SelectionResult {
        val enabledNodes = nodes.filter { it.enabled }
        val shouldPrune = !compileAllNodes &&
            settings.proxyMode != ProxyMode.GLOBAL &&
            nodes.size > 32
        if (!shouldPrune || enabledNodes.isEmpty()) {
            return SelectionResult(enabledNodes, null, pruned = false)
        }

        val enabledIds = enabledNodes.map { it.id }.toHashSet()
        val nodesByName = HashMap<String, MutableList<String>>()
        for (n in enabledNodes) {
            val nm = n.name.trim()
            if (nm.isNotEmpty()) nodesByName.getOrPut(nm) { ArrayList() }.add(n.id)
        }

        val groupById = HashMap<String, MultiGroupRecord>()
        val groupIdsByName = HashMap<String, MutableList<String>>()
        var effectiveActiveGroupId: String? = null
        val prefGroupId = settings.activeGroupId?.trim()?.takeIf { it.isNotEmpty() }
        for (g in groups) {
            val gid = g.id.trim()
            val gName = g.name.trim().ifEmpty { gid }
            if (gName.isEmpty()) continue
            groupById[gid] = g
            groupIdsByName.getOrPut(gName) { ArrayList() }.add(gid)
            if (prefGroupId == gid) {
                effectiveActiveGroupId = gid
            } else if (effectiveActiveGroupId == null) {
                effectiveActiveGroupId = gid
            }
        }

        val activeNodeIds = HashSet<String>()
        val activeGroupIds = HashSet<String>()
        val queue = ArrayDeque<String>()

        val singleNodeId = if (settings.routeMode == RouteMode.SINGLE) {
            settings.activeSingleNodeId?.trim()?.takeIf { enabledIds.contains(it) }
        } else {
            null
        }

        if (singleNodeId != null) {
            activeNodeIds.add(singleNodeId)
        } else {
            effectiveActiveGroupId?.let { queue.add(it) }
            groups.filter { it.independentRouting && it.id.isNotBlank() }.forEach { queue.add(it.id.trim()) }
        }

        // Force-retain explicitly requested nodes (e.g., temporarily included for serial throughput test)
        for (extraId in extraIncludedNodeIds) {
            if (enabledIds.contains(extraId)) {
                activeNodeIds.add(extraId)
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
            groupIdsByName[target]?.forEach { queue.add(it) }
            nodesByName[target]?.forEach { activeNodeIds.add(it) }
        }

        val knownTargets = HashSet<String>(groupIdsByName.size + nodesByName.size + 2).apply {
            addAll(groupIdsByName.keys)
            addAll(nodesByName.keys)
            add(SINGLE_NODE_GROUP)
            add(DEFAULT_FALLBACK_GROUP)
        }

        while (queue.isNotEmpty()) {
            val gid = queue.removeFirst()
            if (!activeGroupIds.add(gid)) continue
            val g = groupById[gid] ?: continue
            g.fallbackPoolId?.trim()?.takeIf { it.isNotEmpty() && !activeGroupIds.contains(it) }?.let {
                queue.add(it)
            }
            if (singleNodeId == null &&
                !settings.customRulesOnly &&
                (effectiveActiveGroupId == gid || g.independentRouting)
            ) {
                val gName = g.name.trim().ifEmpty { gid }
                for (r in g.matchRules) {
                    for (exp in expandGroupMatchRule(r, gName, knownTargets)) {
                        val target = extractRuleTarget(exp) ?: continue
                        groupIdsByName[target]?.filter { !activeGroupIds.contains(it) }?.forEach { queue.add(it) }
                        nodesByName[target]?.forEach { activeNodeIds.add(it) }
                    }
                }
            }
        }

        var needAll = false
        for (g in groups) {
            if (!activeGroupIds.contains(g.id.trim())) continue
            if (g.memberNodeIds.isNotEmpty()) {
                g.memberNodeIds.filter { enabledIds.contains(it) }.forEach { activeNodeIds.add(it) }
            } else if (g.mode == "conditional_pool") {
                needAll = true
                break
            }
        }

        if (needAll || activeNodeIds.isEmpty()) {
            return SelectionResult(enabledNodes, null, pruned = false)
        }

        // Expand chained `dialer-proxy` node references transitively
        val nodeByNameObj = HashMap<String, MutableList<ProxyNodeRecord>>()
        for (n in enabledNodes) {
            val nm = n.name.trim()
            if (nm.isNotEmpty()) nodeByNameObj.getOrPut(nm) { ArrayList() }.add(n)
        }
        while (true) {
            var added = false
            val snap = activeNodeIds.toSet()
            for (n in enabledNodes) {
                if (!snap.contains(n.id)) continue
                val obj = runCatching { JSONObject(n.rawConfigJson) }.getOrNull() ?: continue
                val dp = obj.optString("dialer-proxy", "").trim()
                if (dp.isEmpty() || dp == PREACCEL_SELECT_GROUP) continue
                nodeByNameObj[dp]?.forEach { target ->
                    if (activeNodeIds.add(target.id)) added = true
                }
            }
            if (!added) break
        }

        val prunedNodes = enabledNodes.filter { activeNodeIds.contains(it.id) }
        return if (prunedNodes.isEmpty()) {
            SelectionResult(enabledNodes, null, pruned = false)
        } else {
            SelectionResult(prunedNodes, activeGroupIds, pruned = prunedNodes.size < enabledNodes.size)
        }
    }

    private fun buildDnsSection(settings: AppSettings, antiLoopFakeIp: List<String>): Map<String, Any> {
        val directNs = DEFAULT_DOMESTIC_ENCRYPTED_DNS.map { "$it#DIRECT" }
        val fakeIpFilter = ArrayList<String>()
        listOf(
            "*.lan", "*.local", "*.localdomain", "+.edu.cn",
            "dns.alidns.com", "doh.pub", "dot.pub", "dns.pub",
            "+.qq.com", "+.qpic.cn", "+.qlogo.cn", "+.gtimg.cn", "+.gtimg.com",
            "+.nt.qq.com.cn", "+.weixin.qq.com", "+.wechat.com", "+.wechatpay.com", "+.tenpay.com",
            "+.tencent.com", "+.qcloud.com", "+.myqcloud.com",
            "+.qcloudimg.com", "+.tencentcs.com", "+.tencent-cloud.net",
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

    private fun pushUnique(list: MutableList<String>, item: String) {
        if (!list.contains(item)) list.add(item)
    }
}
