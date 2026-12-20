package io.github.jurybu.catcloud.data

import androidx.compose.runtime.Immutable

@Immutable
enum class ProxyMode(val wireValue: String) {
    RULE("rule"),
    GLOBAL("global");

    companion object {
        fun fromWire(raw: String?): ProxyMode =
            if (raw.equals("global", ignoreCase = true)) GLOBAL else RULE
    }
}

@Immutable
enum class RouteMode(val wireValue: String) {
    SINGLE("single"),
    GROUP("group");

    companion object {
        fun fromWire(raw: String?): RouteMode =
            if (raw.equals("group", ignoreCase = true)) GROUP else SINGLE
    }
}

@Immutable
enum class PerAppMode(val wireValue: String) {
    ALL("all"),
    BYPASS("bypass"),
    ALLOW("allow");

    companion object {
        fun fromWire(raw: String?): PerAppMode = when (raw?.trim()?.lowercase()) {
            "bypass" -> BYPASS
            "allow" -> ALLOW
            else -> ALL
        }
    }
}

@Immutable
enum class ThemePreference(val wireValue: String) {
    AUTO_DAY_NIGHT("auto_day_night"),
    DAWN_LIGHT("dawn_light"),
    WARM_DARK("warm_dark"),
    MIDNIGHT_BLUE("midnight_blue"),
    SYSTEM("system");

    companion object {
        fun fromWire(raw: String?): ThemePreference = when (raw?.trim()?.lowercase()) {
            "auto_day_night", "auto_time", "auto" -> AUTO_DAY_NIGHT
            "dawn_light", "light" -> DAWN_LIGHT
            "warm_dark", "warm-dark" -> WARM_DARK
            "midnight_blue", "midnight-blue", "dark" -> MIDNIGHT_BLUE
            "system" -> SYSTEM
            else -> AUTO_DAY_NIGHT
        }
    }
}

@Immutable
enum class ResolvedCatTheme(val wireValue: String) {
    DAWN_LIGHT("light"),
    WARM_DARK("warm-dark"),
    MIDNIGHT_BLUE("midnight-blue"),
}

@Immutable
enum class PreAccelDispatchStrategy(val wireValue: String) {
    AUTO("auto"),
    FALLBACK("fallback"),
    LOAD_BALANCE("load_balance");

    companion object {
        fun fromWire(raw: String?): PreAccelDispatchStrategy = when (raw?.trim()?.lowercase()) {
            "fallback" -> FALLBACK
            "load_balance", "load-balance" -> LOAD_BALANCE
            else -> AUTO
        }
    }
}

@Immutable
enum class PreAccelLbStrategy(val wireValue: String) {
    CONSISTENT_HASHING("consistent-hashing"),
    ROUND_ROBIN("round-robin");

    companion object {
        fun fromWire(raw: String?): PreAccelLbStrategy = when (raw?.trim()?.lowercase()) {
            "round-robin", "round_robin" -> ROUND_ROBIN
            "consistent-hashing", "consistent_hashing" -> CONSISTENT_HASHING
            else -> CONSISTENT_HASHING
        }
    }
}

const val LOCAL_CHAIN_CLONES_SUB_ID = "sub-local-chain-clones"
const val LOCAL_CHAIN_CLONES_SUB_NAME = "链式节点副本"
const val CHAIN_DIALER_CLEARED_SENTINEL = "none"

@Immutable
data class ProxyNodeRecord(
    val id: String,
    val subId: String = "manual",
    val name: String,
    val protocol: String,
    val server: String,
    val port: Int,
    val rawConfigJson: String,
    val regionCode: String = "UNK",
    val multiplier: Double = 1.0,
    val is443Native: Boolean = false,
    val preaccelEligible: Boolean = true,
    val preaccelOverride: Boolean? = null,
    val tags: List<String> = emptyList(),
    val enabled: Boolean = true,
    val fingerprint: String = "",
    val lastLatencyMs: Int? = null,
    val lastDownMbps: Double? = null,
    val lastUpMbps: Double? = null,
    val windsurfUnlocked: Boolean? = null,
    val ipClean: Boolean? = null,
    val ipRiskLevel: String? = null,
    val ipAsn: String? = null,
    val chainDialerTarget: String? = null,
    val cloneKey: String? = null,
    val entryDirectVerified: Boolean = false,
) {
    fun isUdpOnlyTransport(): Boolean = when (protocol.trim().lowercase()) {
        "hysteria2", "hy2", "hysteria", "tuic", "wireguard" -> true
        else -> false
    }

    fun isLocalChainClone(): Boolean =
        subId == LOCAL_CHAIN_CLONES_SUB_ID ||
            (!cloneKey.isNullOrBlank() && (cloneKey.contains("#id-") || cloneKey.contains("#clone:")))

    fun parsedChainDialerNodeId(): String? {
        val raw = chainDialerTarget?.trim() ?: return null
        if (!raw.startsWith("node:")) return null
        return raw.removePrefix("node:").trim().takeIf { it.isNotEmpty() }
    }

    fun parsedChainDialerGroupId(): String? {
        val raw = chainDialerTarget?.trim() ?: return null
        if (!raw.startsWith("group:")) return null
        return raw.removePrefix("group:").trim().takeIf { it.isNotEmpty() }
    }

    fun hasStructuredChainDialer(): Boolean =
        parsedChainDialerNodeId() != null || parsedChainDialerGroupId() != null

    fun legacyRawDialerProxy(): String? {
        if (hasStructuredChainDialer()) return null
        if (chainDialerTarget?.trim()?.equals(CHAIN_DIALER_CLEARED_SENTINEL, ignoreCase = true) == true) {
            return null
        }
        val raw = rawConfigJson.trim()
        if (!raw.contains("dialer-proxy") && !raw.contains("dialer_proxy")) return null
        val obj = runCatching { org.json.JSONObject(raw) }.getOrNull() ?: return null
        val cand = obj.optString("dialer-proxy", "").trim()
            .ifEmpty { obj.optString("dialer_proxy", "").trim() }
        if (cand.isEmpty()) return null
        if (cand.equals("DIRECT", ignoreCase = true) ||
            cand.equals("REJECT", ignoreCase = true) ||
            cand.equals("PASS", ignoreCase = true) ||
            cand == "⚡ 国内预加速入口" ||
            cand == "🔄 预加速自动双活" ||
            cand == "⚖️ 预加速多云均衡"
        ) {
            return null
        }
        return cand
    }

    fun hasEffectiveChainDialer(): Boolean =
        hasStructuredChainDialer() || legacyRawDialerProxy() != null

    fun shouldApplyPreaccel(globalSkip443Native: Boolean): Boolean {
        if (hasEffectiveChainDialer()) return false
        preaccelOverride?.let { return it }
        if (!preaccelEligible) return false
        if (isUdpOnlyTransport()) return false
        if (globalSkip443Native && is443Native) return false
        return true
    }

    companion object {
        fun encodeNodeChainTarget(nodeId: String): String = "node:${nodeId.trim()}"
        fun encodeGroupChainTarget(groupId: String): String = "group:${groupId.trim()}"
    }
}

@Immutable
data class PreAccelRelayRecord(
    val id: String,
    val name: String,
    val provider: String = "",
    val region: String = "",
    val server: String,
    val port: Int = 443,
    val protocol: String = "anytls",
    val password: String,
    val sni: String? = null,
    val skipCertVerify: Boolean = true,
    val priority: Int = 100,
    val expiresAt: String? = null,
    val enabled: Boolean = true,
    val lastProbeMs: Int? = null,
    val supportsIpv6: Boolean = false,
) {
    fun hasNonEmptySni(): Boolean = !sni.isNullOrBlank()
}

@Immutable
data class MultiGroupRecord(
    val id: String,
    val name: String,
    val mode: String = "sticky_best",
    val matchRules: List<String> = emptyList(),
    val memberNodeIds: List<String> = emptyList(),
    val dynamicFilterJson: String? = null,
    val primaryProbeId: String? = null,
    val hardGates: List<String> = emptyList(),
    val triggerRulesJson: String = "[]",
    val formulaExpr: String = DEFAULT_FORMULA_EXPR,
    val fallbackPolicy: String = "degrade_best_warn",
    val fallbackPoolId: String? = null,
    val recoverProbeIntervalSec: Long = 120L,
    val switchMode: String = "force_close_old",
    val cooldownSec: Long = 60L,
    val hysteresisPct: Double = 20.0,
    val activeNodeId: String? = null,
    val independentRouting: Boolean = false,
) {
    companion object {
        const val DEFAULT_FORMULA_EXPR =
            "(up_mbps * 35 + min(down_mbps, 200) * 0.25 - ping_ms * 0.08 - jitter_ms * 0.15) / max(multiplier, 0.25)"
    }
}

@Immutable
data class AppSettings(
    val proxyMode: ProxyMode = ProxyMode.RULE,
    val routeMode: RouteMode = RouteMode.SINGLE,
    val activeSingleNodeId: String? = null,
    val activeGroupId: String? = null,
    val preaccelEnabled: Boolean = false,
    val preaccelAutoFailover: Boolean = true,
    val preaccelSkip443Native: Boolean = true,
    val preaccelActiveRelayId: String? = null,
    val preaccelProbeUrl: String = "https://connectivitycheck.platform.hicloud.com/generate_204",
    val preaccelFallbackProbeUrl: String = "https://connect.rom.miui.com/generate_204",
    val preaccelProbeIntervalSec: Int = 30,
    val domesticDirectEnabled: Boolean = true,
    val blockQuicUdp443: Boolean = true,
    val campusDirectDomains: List<String> = emptyList(),
    val perAppMode: PerAppMode = PerAppMode.BYPASS,
    val perAppPackages: List<String> = emptyList(),
    val theme: ThemePreference = ThemePreference.AUTO_DAY_NIGHT,
    val themeScheduleMode: String = "solar",
    val themeSolarCityId: String = "auto_tz",
    val themeLightStart: String = "07:00",
    val themeWarmDarkStart: String = "18:30",
    val themeMidnightStart: String = "22:30",
    val wallpaperPresetId: String = "preset:midnight-star",
    val customWallpaperFile: String = "",
    val wallpaperBlurDp: Int = 8,
    val wallpaperScrimAlpha: Float = 0.42f,
    val cardGlassAlpha: Float = 0.78f,
    val navGlassAlpha: Float = 0.84f,
    val autoCheckUpdate: Boolean = true,
    val ignoredUpdateVersion: String? = null,
    val lastUpdateCheckMs: Long = 0L,
    val autoStartOnBoot: Boolean = false,
    val lastVpnWasRunning: Boolean = false,
    val ignoredClipboardHash: String? = null,
    val preaccelDispatchStrategy: PreAccelDispatchStrategy = PreAccelDispatchStrategy.AUTO,
    val preaccelLbStrategy: PreAccelLbStrategy = PreAccelLbStrategy.CONSISTENT_HASHING,
    val customRulesOnly: Boolean = false,
    val globalPrependRules: List<String> = emptyList(),
    val globalAppendRules: List<String> = emptyList(),
    val protectCatLinkDirect: Boolean = true,
    val bypassDomesticApps: Boolean = true,
    val tunStack: String = "gvisor",
    val logLevel: String = "info",
)

@Immutable
data class RelayBoxItem(
    val id: String,
    val name: String,
    val createdAtMs: Long,
    val expiresAtMs: Long,
    val zipFp: String,
    val sizeBytes: Int,
    val nodeCount: Int,
    val relayCount: Int,
    val groupCount: Int,
)

@Immutable
data class VpnRuntimeStatus(
    val running: Boolean = false,
    val state: String = "stopped",
    val restPort: Int = 0,
    val restSecret: String = "",
    val activeNodeName: String = "",
    val activeNodeCount: Int = 0,
    val uptimeSec: Long = 0L,
    val watchdogStatus: String = "idle",
    val lastError: String? = null,
    val controllerGroupName: String = "",
    val mixedPort: Int = 0,
    val mixedSecret: String = "",
    val tunMtu: Int = 1500,
    val tunStack: String = "gvisor",
    val routeMode: String = "single",
)

@Immutable
data class SpeedTestProgress(
    val running: Boolean = false,
    val modeLabel: String = "",
    val completed: Int = 0,
    val total: Int = 0,
    val currentNodeName: String = "",
    val usePreAccel: Boolean = false,
)

@Immutable
data class InstalledAppInfo(
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean,
)
