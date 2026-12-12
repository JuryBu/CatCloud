package io.github.jurybu.catcloud.vpn

import io.github.jurybu.catcloud.engine.ConfigCompiler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.net.URLEncoder
import java.util.concurrent.TimeUnit
import kotlin.math.ceil

enum class DualHealth {
    FULL_HEALTHY, // 2/2 origins OK
    DEGRADED, // 1/2 origins OK (half-dead)
    FAILED, // 0/2 origins OK
}

enum class WatchdogSwitchMode {
    NONE,
    FORCE_CLOSE_OLD, // Full-dead >= 2 rounds
    GRACEFUL_NEW_ONLY, // Half-dead >= 4 rounds, only switch to 2/2 full-healthy candidate
}

data class NodeHealthState(
    var ewmaLatencyMs: Double? = null,
    var lastRawLatencyMs: Double? = null,
    var lastHealth: DualHealth? = null,
    var penaltyScore: Double = 0.0,
    var backoffStage: Int = 0,
    var cooldownUntilMs: Long = 0L,
    var recoveryStreak: Int = 0,
    var probationRemaining: Int = 0,
    var lastProbedAtMs: Long = 0L,
    var lastRecoveryCheckAtMs: Long = 0L,
) {
    fun isInCooldown(nowMs: Long): Boolean = cooldownUntilMs > nowMs

    fun cooldownRemainingSec(nowMs: Long): Long {
        if (cooldownUntilMs <= nowMs) return 0L
        return ceil((cooldownUntilMs - nowMs) / 1000.0).toLong().coerceAtLeast(1L)
    }

    fun needsRecoveryAttention(): Boolean =
        cooldownUntilMs > 0L || backoffStage > 0 || penaltyScore > 1e-6 || probationRemaining > 0

    fun statusLabel(nowMs: Long): String = when {
        isInCooldown(nowMs) -> "cooldown"
        probationRemaining > 0 -> "probation"
        backoffStage > 0 || penaltyScore > 1e-6 || lastHealth == DualHealth.DEGRADED || lastHealth == DualHealth.FAILED -> "degraded"
        else -> "healthy"
    }
}

data class WatchdogDecision(
    val switchMode: WatchdogSwitchMode,
    val targetNode: String? = null,
    val reason: String = "",
    val enteredAllDeadBackoff: Boolean = false,
    val triggerPreaccelFailover: Boolean = false,
)

data class ActiveConnectionInfo(
    val id: String,
    val chains: List<String>,
)

/**
 * Return `true` when an active Mihomo connection's `chains` represents an overseas exit tunnel
 * stuck on degraded `DIRECT` fallback through the global pre-acceleration selector/fallback group.
 *
 * Strictly aligned 1:1 with desktop `v0.3.4` (`preaccel/generator.rs::is_preaccel_degraded_direct_chain`):
 * ordinary domestic `DIRECT` rules (e.g. `["DIRECT"]`, `["DIRECT", "Match"]`) NEVER traverse
 * [ConfigCompiler.PREACCEL_SELECT_GROUP] or [ConfigCompiler.PREACCEL_FALLBACK_GROUP], so they
 * are strictly protected and never matched.
 */
fun isPreaccelDegradedDirectChain(chains: List<String>): Boolean {
    val hasDirect = chains.any { it.trim().equals("DIRECT", ignoreCase = true) }
    if (!hasDirect) return false
    return chains.any { c ->
        val trimmed = c.trim()
        trimmed == ConfigCompiler.PREACCEL_SELECT_GROUP ||
            trimmed == ConfigCompiler.PREACCEL_FALLBACK_GROUP
    }
}

/**
 * Select active connection IDs strictly bound to [oldNodeName] while protecting ordinary domestic
 * `DIRECT` traffic and connections already routed through [keepNodeName].
 */
fun selectConnectionIdsMatchingNode(
    connections: List<ActiveConnectionInfo>,
    oldNodeName: String,
    keepNodeName: String? = null,
): List<String> {
    val target = oldNodeName.trim()
    if (target.isEmpty() || target.equals("DIRECT", ignoreCase = true) || target.equals("REJECT", ignoreCase = true)) {
        return emptyList()
    }
    val keep = keepNodeName?.trim()?.takeIf { it.isNotEmpty() && it != target }
    val seen = LinkedHashSet<String>()
    for (conn in connections) {
        val id = conn.id.trim()
        if (id.isEmpty()) continue
        if (keep != null && conn.chains.any { it.trim() == keep }) continue
        if (conn.chains.any { it.trim() == target }) {
            seen.add(id)
        }
    }
    return seen.toList()
}

/**
 * Select active connection IDs trapped on degraded pre-acceleration `DIRECT` fallback chains.
 */
fun selectDegradedPreaccelDirectConnectionIds(
    connections: List<ActiveConnectionInfo>,
): List<String> {
    val seen = LinkedHashSet<String>()
    for (conn in connections) {
        val id = conn.id.trim()
        if (id.isEmpty()) continue
        if (isPreaccelDegradedDirectChain(conn.chains)) {
            seen.add(id)
        }
    }
    return seen.toList()
}

/**
 * Pick the next available real pre-acceleration relay inside [ConfigCompiler.PREACCEL_FALLBACK_GROUP].
 * Strictly skips [currentNow], nested/control group names, `DIRECT`, `REJECT`, `REJECT-DROP`, and `PASS`.
 * Never returns `"DIRECT"` so callers never `PUT`-pin a Mihomo `fallback` group permanently to `DIRECT`;
 * when no alternative real relay exists, returns `null` so Mihomo's native 204 fallback handles fail-open.
 */
fun selectNextPreaccelRelayCandidate(
    currentNow: String,
    allMembers: List<String>,
): String? {
    val current = currentNow.trim()
    val excludedMeta = setOf(
        ConfigCompiler.PREACCEL_SELECT_GROUP,
        ConfigCompiler.PREACCEL_FALLBACK_GROUP,
        ConfigCompiler.PREACCEL_LB_GROUP,
    )
    val realRelays = ArrayList<String>()
    val seen = HashSet<String>()
    for (raw in allMembers) {
        val item = raw.trim()
        if (item.isEmpty()) continue
        if (item in excludedMeta) continue
        if (item.equals("DIRECT", ignoreCase = true) ||
            item.equals("REJECT", ignoreCase = true) ||
            item.equals("REJECT-DROP", ignoreCase = true) ||
            item.equals("PASS", ignoreCase = true)
        ) {
            continue
        }
        if (seen.add(item)) {
            realRelays.add(item)
        }
    }
    if (realRelays.isEmpty()) return null
    val idx = realRelays.indexOf(current)
    if (idx >= 0) {
        if (realRelays.size < 2) return null
        return realRelays[(idx + 1) % realRelays.size]
    }
    return realRelays.first()
}

/**
 * Select active connection IDs to drain after a pre-acceleration relay failover inside
 * [ConfigCompiler.PREACCEL_FALLBACK_GROUP]. Strictly protects ordinary domestic `DIRECT` traffic
 * and connections already routed through [newRelayName].
 */
fun selectPreaccelFailoverConnectionIds(
    connections: List<ActiveConnectionInfo>,
    oldRelayName: String,
    newRelayName: String,
    activeNodeName: String? = null,
): List<String> {
    val oldRelay = oldRelayName.trim()
    val newRelay = newRelayName.trim()
    val activeNode = activeNodeName?.trim()?.takeIf {
        it.isNotEmpty() && !it.equals("DIRECT", ignoreCase = true) && !it.equals("REJECT", ignoreCase = true)
    }
    val seen = LinkedHashSet<String>()
    if (oldRelay.equals("DIRECT", ignoreCase = true)) {
        seen.addAll(selectDegradedPreaccelDirectConnectionIds(connections))
    } else if (oldRelay.isNotEmpty()) {
        seen.addAll(selectConnectionIdsMatchingNode(connections, oldNodeName = oldRelay, keepNodeName = newRelay))
    }
    if (activeNode != null) {
        for (conn in connections) {
            val id = conn.id.trim()
            if (id.isEmpty()) continue
            val traversesPreaccel = conn.chains.any { c ->
                val t = c.trim()
                t == ConfigCompiler.PREACCEL_SELECT_GROUP || t == ConfigCompiler.PREACCEL_FALLBACK_GROUP
            }
            if (!traversesPreaccel) continue
            if (newRelay.isNotEmpty() && !newRelay.equals("DIRECT", ignoreCase = true) &&
                conn.chains.any { it.trim() == newRelay }
            ) {
                continue
            }
            if (conn.chains.any { it.trim() == activeNode }) {
                seen.add(id)
            }
        }
    }
    return seen.toList()
}

/**
 * Pure JVM-testable dual-origin anti-half-dead watchdog state machine aligned 1:1 with desktop
 * `strategy/health_pool.rs` and Stage 18 Section 3.5:
 * - Dual origins: Google 204 + Cloudflare 204
 * - 1500ms retry-before-penalize re-check
 * - Full-dead (`0/2`) `>= 2` consecutive rounds -> immediate `FORCE_CLOSE_OLD` switch
 * - Half-dead (`1/2`) `>= 4` consecutive rounds -> smooth `GRACEFUL_NEW_ONLY` switch ONLY to `2/2` candidate
 * - All-dead backoff `180s`
 * - EWMA `alpha = 0.35`, cooldown ladder `[60, 180, 600]s`, 2-streak full-healthy recovery into half-penalty probation
 * - Screen-off stretches probe interval from `25s` to `120s`; pauses during speed test or offline
 */
class DualOriginWatchdogEngine(
    private var preaccelEnabled: Boolean = false,
    private var preaccelAutoFailover: Boolean = true,
    private var preaccelManualPinned: Boolean = false,
) {

    private val engineLock = Any()
    private val nodes = HashMap<String, NodeHealthState>()
    private val switchedOutCooldownUntilMs = HashMap<String, Long>()
    private var fullDownStreak = 0
    private var halfDeadStreak = 0
    private var allDeadBackoffUntilMs = 0L
    private var preaccelFailoverCooldownUntilMs = 0L
    @Volatile
    private var screenOff = false
    @Volatile
    private var pausedBySpeedTest = false
    @Volatile
    private var networkAvailable = true

    fun updatePreaccelConfig(
        enabled: Boolean,
        autoFailover: Boolean = true,
        manualPinned: Boolean = false,
    ) {
        synchronized(engineLock) {
            preaccelEnabled = enabled
            preaccelAutoFailover = autoFailover
            preaccelManualPinned = manualPinned
            if (!enabled || !autoFailover || manualPinned) {
                preaccelFailoverCooldownUntilMs = 0L
            }
        }
    }

    fun isPreaccelFailoverArmed(): Boolean = synchronized(engineLock) {
        preaccelEnabled && preaccelAutoFailover && !preaccelManualPinned
    }

    fun setScreenOff(off: Boolean) {
        screenOff = off
    }

    fun setPaused(paused: Boolean) {
        pausedBySpeedTest = paused
    }

    fun setPausedBySpeedTest(paused: Boolean) {
        setPaused(paused)
    }

    fun isPaused(): Boolean = pausedBySpeedTest

    fun setNetworkAvailable(available: Boolean) {
        synchronized(engineLock) {
            networkAvailable = available
            if (!available) {
                fullDownStreak = 0
                halfDeadStreak = 0
            }
        }
    }

    fun shouldRunProbeTick(nowMs: Long): Boolean {
        synchronized(engineLock) {
            if (!networkAvailable || pausedBySpeedTest) return false
            if (allDeadBackoffUntilMs > nowMs) return false
            return true
        }
    }

    fun currentIntervalMs(): Long =
        if (screenOff) SCREEN_OFF_INTERVAL_MS else SCREEN_ON_INTERVAL_MS

    fun getNodeHealth(nodeName: String): NodeHealthState? = synchronized(engineLock) {
        nodes[nodeName]
    }

    fun isInAllDeadBackoff(nowMs: Long): Boolean = synchronized(engineLock) {
        allDeadBackoffUntilMs > nowMs
    }

    fun recordProbeResult(
        nodeName: String,
        health: DualHealth,
        rawLatencyMs: Double?,
        nowMs: Long,
    ) {
        synchronized(engineLock) {
            val key = nodeName.trim()
            if (key.isEmpty()) return
            val entry = nodes.getOrPut(key) { NodeHealthState() }
            val wasNeedingRecovery = entry.needsRecoveryAttention()
            entry.lastProbedAtMs = nowMs
            if (wasNeedingRecovery) entry.lastRecoveryCheckAtMs = nowMs

            if (rawLatencyMs != null && rawLatencyMs.isFinite() && rawLatencyMs > 0.0) {
                entry.lastRawLatencyMs = rawLatencyMs
                entry.ewmaLatencyMs = entry.ewmaLatencyMs
                    ?.takeIf { it.isFinite() && it > 0.0 }
                    ?.let { prev -> EWMA_ALPHA * rawLatencyMs + (1.0 - EWMA_ALPHA) * prev }
                    ?: rawLatencyMs
            }

            when (health) {
                DualHealth.FULL_HEALTHY -> {
                    entry.lastHealth = DualHealth.FULL_HEALTHY
                    val inCooldownOrUnrecovered = entry.cooldownUntilMs > 0L ||
                        entry.backoffStage > 0 ||
                        (entry.penaltyScore > 1e-6 && entry.probationRemaining == 0)

                    if (inCooldownOrUnrecovered) {
                        entry.recoveryStreak += 1
                        if (entry.recoveryStreak >= RECOVERY_STREAK_REQUIRED) {
                            entry.cooldownUntilMs = 0L
                            entry.backoffStage = 0
                            entry.recoveryStreak = 0
                            val halved = (entry.penaltyScore * 0.5).coerceAtLeast(0.0)
                            if (halved > 1e-6) {
                                entry.penaltyScore = halved
                                entry.probationRemaining = 1
                            } else {
                                entry.penaltyScore = 0.0
                                entry.probationRemaining = 0
                            }
                        }
                    } else if (entry.probationRemaining > 0) {
                        entry.probationRemaining -= 1
                        if (entry.probationRemaining == 0) {
                            entry.penaltyScore = 0.0
                            entry.recoveryStreak = 0
                        }
                    } else {
                        entry.penaltyScore = 0.0
                        entry.backoffStage = 0
                        entry.cooldownUntilMs = 0L
                        entry.recoveryStreak = 0
                        entry.probationRemaining = 0
                    }
                }
                DualHealth.DEGRADED -> {
                    entry.lastHealth = DualHealth.DEGRADED
                    entry.recoveryStreak = 0
                    if (entry.backoffStage > 0 || entry.cooldownUntilMs > 0L) {
                        if (!entry.isInCooldown(nowMs) && entry.backoffStage > 0) {
                            entry.cooldownUntilMs = nowMs + backoffCooldownSecs(entry.backoffStage) * 1000L
                        }
                    } else {
                        entry.probationRemaining = 0
                        if (entry.penaltyScore < DEGRADED_PENALTY_CAP) {
                            entry.penaltyScore = (entry.penaltyScore + DEGRADED_PENALTY_STEP)
                                .coerceAtMost(DEGRADED_PENALTY_CAP)
                        }
                    }
                }
                DualHealth.FAILED -> {
                    entry.lastHealth = DualHealth.FAILED
                    if (!(entry.isInCooldown(nowMs) && entry.backoffStage > 0)) {
                        entry.backoffStage = (entry.backoffStage + 1).coerceAtMost(MAX_BACKOFF_STAGE)
                    }
                    val cdSec = backoffCooldownSecs(entry.backoffStage)
                    entry.cooldownUntilMs = nowMs + cdSec * 1000L
                    entry.penaltyScore = FAILED_PENALTY_BASE + entry.backoffStage * FAILED_PENALTY_STAGE_STEP
                    entry.recoveryStreak = 0
                    entry.probationRemaining = 0
                }
            }
        }
    }

    /**
     * Process a confirmed dual-origin probe of the currently active node and decide whether to switch.
     *
     * [candidatesWithHealth] supplies probed alternative candidates `(nodeName, health, latencyMs)`.
     * When [allowSwitch] is `false` (single-node mode), updates health metrics read-only and never switches.
     */
    fun onActiveNodeChecked(
        activeNode: String,
        activeHealth: DualHealth,
        activeLatencyMs: Double?,
        candidatesWithHealth: List<Triple<String, DualHealth, Double?>>,
        nowMs: Long,
        allowSwitch: Boolean = true,
    ): WatchdogDecision {
        synchronized(engineLock) {
            recordProbeResult(activeNode, activeHealth, activeLatencyMs, nowMs)
            if (activeHealth == DualHealth.FULL_HEALTHY) {
                preaccelFailoverCooldownUntilMs = 0L
            }

            val preaccelArmed = preaccelEnabled && preaccelAutoFailover && !preaccelManualPinned
            val shouldTriggerPreaccel = activeHealth == DualHealth.FAILED &&
                preaccelArmed &&
                nowMs >= preaccelFailoverCooldownUntilMs

            if (!allowSwitch) {
                if (shouldTriggerPreaccel) {
                    preaccelFailoverCooldownUntilMs = nowMs + PREACCEL_FAILOVER_COOLDOWN_MS
                    return WatchdogDecision(
                        switchMode = WatchdogSwitchMode.NONE,
                        reason = "single_node_preaccel_failover",
                        triggerPreaccelFailover = true,
                    )
                }
                return WatchdogDecision(WatchdogSwitchMode.NONE, reason = "single_node_readonly")
            }
            for ((cand, h, lat) in candidatesWithHealth) {
                if (cand != activeNode) {
                    recordProbeResult(cand, h, lat, nowMs)
                }
            }

            when (activeHealth) {
                DualHealth.FULL_HEALTHY -> {
                    fullDownStreak = 0
                    halfDeadStreak = 0
                    allDeadBackoffUntilMs = 0L
                    return WatchdogDecision(WatchdogSwitchMode.NONE, reason = "healthy_2_of_2")
                }
                DualHealth.FAILED -> {
                    fullDownStreak += 1
                    halfDeadStreak = 0
                    if (fullDownStreak < FULL_DOWN_SWITCH_STREAK) {
                        if (shouldTriggerPreaccel) {
                            preaccelFailoverCooldownUntilMs = nowMs + PREACCEL_FAILOVER_COOLDOWN_MS
                            return WatchdogDecision(
                                switchMode = WatchdogSwitchMode.NONE,
                                reason = "full_down_streak_${fullDownStreak}_preaccel_failover",
                                triggerPreaccelFailover = true,
                            )
                        }
                        return WatchdogDecision(WatchdogSwitchMode.NONE, reason = "full_down_streak_$fullDownStreak")
                    }
                    val best = pickBestCandidate(activeNode, candidatesWithHealth, requireFullHealthy = false, nowMs = nowMs)
                    return if (best != null) {
                        switchedOutCooldownUntilMs[activeNode] = nowMs + ANTI_PINGPONG_COOLDOWN_MS
                        fullDownStreak = 0
                        halfDeadStreak = 0
                        WatchdogDecision(
                            switchMode = WatchdogSwitchMode.FORCE_CLOSE_OLD,
                            targetNode = best,
                            reason = "full_down_2_rounds_switch",
                        )
                    } else {
                        allDeadBackoffUntilMs = nowMs + ALL_DEAD_BACKOFF_SEC * 1000L
                        fullDownStreak = 0
                        if (shouldTriggerPreaccel) {
                            preaccelFailoverCooldownUntilMs = nowMs + PREACCEL_FAILOVER_COOLDOWN_MS
                        }
                        WatchdogDecision(
                            switchMode = WatchdogSwitchMode.NONE,
                            reason = "all_candidates_failed_backoff_180s",
                            enteredAllDeadBackoff = true,
                            triggerPreaccelFailover = shouldTriggerPreaccel,
                        )
                    }
                }
                DualHealth.DEGRADED -> {
                    halfDeadStreak += 1
                    fullDownStreak = 0
                    if (halfDeadStreak < HALF_DEAD_SWITCH_STREAK) {
                        return WatchdogDecision(WatchdogSwitchMode.NONE, reason = "half_dead_streak_$halfDeadStreak")
                    }
                    // Half-dead switch STRICTLY requires a 2/2 FULL_HEALTHY candidate and never drops old connections
                    val bestFullGreen = pickBestCandidate(activeNode, candidatesWithHealth, requireFullHealthy = true, nowMs = nowMs)
                    return if (bestFullGreen != null) {
                        switchedOutCooldownUntilMs[activeNode] = nowMs + ANTI_PINGPONG_COOLDOWN_MS
                        halfDeadStreak = 0
                        WatchdogDecision(
                            switchMode = WatchdogSwitchMode.GRACEFUL_NEW_ONLY,
                            targetNode = bestFullGreen,
                            reason = "half_dead_4_rounds_graceful_switch",
                        )
                    } else {
                        WatchdogDecision(
                            switchMode = WatchdogSwitchMode.NONE,
                            reason = "half_dead_no_2_of_2_candidate_keep_current",
                        )
                    }
                }
            }
        }
    }

    private fun pickBestCandidate(
        activeNode: String,
        candidates: List<Triple<String, DualHealth, Double?>>,
        requireFullHealthy: Boolean,
        nowMs: Long,
    ): String? {
        val eligible = candidates.filter { (name, health, _) ->
            if (name == activeNode) return@filter false
            if (requireFullHealthy && health != DualHealth.FULL_HEALTHY) return@filter false
            if (!requireFullHealthy && health == DualHealth.FAILED) return@filter false
            val st = nodes[name]
            st == null || !st.isInCooldown(nowMs)
        }
        if (eligible.isEmpty()) return null
        val nonPingPong = eligible.filter { (name, _, _) ->
            (switchedOutCooldownUntilMs[name] ?: 0L) <= nowMs
        }
        val pool = if (nonPingPong.isNotEmpty()) nonPingPong else eligible
        return pool.minByOrNull { (name, health, lat) ->
            val st = nodes[name]
            val baseLat = st?.ewmaLatencyMs ?: lat ?: 9999.0
            val healthBias = if (health == DualHealth.FULL_HEALTHY) 0.0 else 500.0
            baseLat + (st?.penaltyScore ?: 0.0) + healthBias
        }?.first
    }

    fun reset() = synchronized(engineLock) {
        nodes.clear()
        switchedOutCooldownUntilMs.clear()
        fullDownStreak = 0
        halfDeadStreak = 0
        allDeadBackoffUntilMs = 0L
        preaccelFailoverCooldownUntilMs = 0L
    }

    companion object {
        const val ORIGIN_GOOGLE_204 = "https://www.gstatic.com/generate_204"
        const val ORIGIN_CLOUDFLARE_204 = "https://cp.cloudflare.com/generate_204"

        const val SCREEN_ON_INTERVAL_MS = 25_000L
        const val SCREEN_OFF_INTERVAL_MS = 120_000L
        const val RETRY_RECHECK_DELAY_MS = 1_500L
        const val ANTI_PINGPONG_COOLDOWN_MS = 60_000L
        const val PREACCEL_FAILOVER_COOLDOWN_MS = 60_000L
        const val FULL_DOWN_SWITCH_STREAK = 2
        const val HALF_DEAD_SWITCH_STREAK = 4
        const val ALL_DEAD_BACKOFF_SEC = 180L

        const val EWMA_ALPHA = 0.35
        const val DEGRADED_PENALTY_STEP = 18.0
        const val DEGRADED_PENALTY_CAP = 45.0
        const val FAILED_PENALTY_BASE = 120.0
        const val FAILED_PENALTY_STAGE_STEP = 40.0
        const val MAX_BACKOFF_STAGE = 3
        const val RECOVERY_STREAK_REQUIRED = 2

        private val BACKOFF_COOLDOWN_SECS = longArrayOf(60L, 180L, 600L)

        fun backoffCooldownSecs(stage: Int): Long {
            if (stage <= 0) return 0L
            val idx = (stage - 1).coerceIn(0, BACKOFF_COOLDOWN_SECS.lastIndex)
            return BACKOFF_COOLDOWN_SECS[idx]
        }

        fun isPreaccelDegradedDirectChain(chains: List<String>): Boolean =
            io.github.jurybu.catcloud.vpn.isPreaccelDegradedDirectChain(chains)
    }
}

/**
 * Coroutine runner executed inside `:vpn` process, probing via Mihomo loopback REST API.
 */
class DualOriginWatchdogRunner(
    private val scope: CoroutineScope,
    private val onStatusUpdate: (String) -> Unit,
    private val onActiveNodeSwitched: (String) -> Unit = {},
    private val onLog: (tag: String, message: String) -> Unit = { _, _ -> },
    preaccelEnabled: Boolean = false,
    preaccelAutoFailover: Boolean = true,
    preaccelManualPinned: Boolean = false,
    private val client: OkHttpClient = defaultWatchdogHttpClient(),
) {
    val engine = DualOriginWatchdogEngine(
        preaccelEnabled = preaccelEnabled,
        preaccelAutoFailover = preaccelAutoFailover,
        preaccelManualPinned = preaccelManualPinned,
    )

    fun updatePreaccelConfig(
        enabled: Boolean,
        autoFailover: Boolean = true,
        manualPinned: Boolean = false,
    ) {
        engine.updatePreaccelConfig(
            enabled = enabled,
            autoFailover = autoFailover,
            manualPinned = manualPinned,
        )
        if (!enabled || !autoFailover || manualPinned) {
            preaccelFixedAtMs = 0L
            preaccelPostFixHealthyStreak = 0
        }
    }
    private var job: Job? = null
    @Volatile
    private var observedPreaccelDegradedDirect = false
    @Volatile
    private var preaccelFirstCycleChecked = false
    @Volatile
    internal var preaccelFixedAtMs: Long = 0L
    @Volatile
    internal var preaccelPostFixHealthyStreak: Int = 0

    fun start(
        restPort: Int,
        restSecret: String,
        groupNameProvider: () -> String,
        routeModeProvider: () -> String = { "group" },
    ) {
        stop()
        observedPreaccelDegradedDirect = false
        preaccelFirstCycleChecked = false
        preaccelFixedAtMs = 0L
        preaccelPostFixHealthyStreak = 0
        job = scope.launch(Dispatchers.IO) {
            onStatusUpdate("active_25s")
            while (isActive) {
                val now = System.currentTimeMillis()
                if (engine.shouldRunProbeTick(now)) {
                    runCatching {
                        runSingleCycle(restPort, restSecret, groupNameProvider(), routeModeProvider(), now)
                    }
                } else {
                    onStatusUpdate("paused")
                }
                delay(engine.currentIntervalMs())
            }
        }
    }

    fun setPaused(paused: Boolean) {
        engine.setPaused(paused)
        if (paused) {
            onStatusUpdate("paused")
        }
    }

    fun stop() {
        job?.cancel()
        job = null
        observedPreaccelDegradedDirect = false
        preaccelFirstCycleChecked = false
        preaccelFixedAtMs = 0L
        preaccelPostFixHealthyStreak = 0
        onStatusUpdate("idle")
    }

    private suspend fun runSingleCycle(
        restPort: Int,
        restSecret: String,
        groupName: String,
        routeMode: String,
        nowMs: Long,
    ) {
        if (restPort <= 0 || restSecret.isBlank()) return
        if (engine.isPaused()) {
            onStatusUpdate("paused")
            return
        }

        // Desktop v0.3.4 parity: drain degraded DIRECT pre-accel zombie tunnels once healthy relay recovers
        runCatching {
            checkAndDrainPreaccelDegradedDirect(restPort, restSecret)
        }

        val (resolvedGroupName, groupInfo) = resolveControllerGroup(restPort, restSecret, groupName) ?: return
        val activeNode = groupInfo.first.takeIf { it.isNotBlank() && it != "DIRECT" && it != "REJECT" } ?: return
        val allCandidates = groupInfo.second.filter { it != "DIRECT" && it != "REJECT" }
        val isSingleMode = routeMode.equals("single", ignoreCase = true)

        var (health, latency) = probeDualOrigin(restPort, restSecret, activeNode)
        if (engine.isPaused()) {
            onStatusUpdate("paused")
            return
        }
        // Retry-before-penalize: immediate 1500ms re-check when degraded (1/2) or failed (0/2)
        if (health != DualHealth.FULL_HEALTHY) {
            delay(DualOriginWatchdogEngine.RETRY_RECHECK_DELAY_MS)
            if (engine.isPaused()) {
                onStatusUpdate("paused")
                return
            }
            val recheck = probeDualOrigin(restPort, restSecret, activeNode)
            health = recheck.first
            latency = recheck.second
        }

        val candidateResults = if (!isSingleMode && health != DualHealth.FULL_HEALTHY) {
            allCandidates
                .filter { it != activeNode }
                .take(MAX_CANDIDATE_PROBES)
                .map { cand ->
                    val (ch, cl) = probeDualOrigin(restPort, restSecret, cand)
                    Triple(cand, ch, cl)
                }
        } else {
            emptyList()
        }

        // Re-verify pause gate before mutating group selection (prevents mid-speedtest switch race)
        if (engine.isPaused()) {
            onStatusUpdate("paused")
            return
        }

        // If a previous watchdog failover PUT-pinned PREACCEL_FALLBACK_GROUP to a backup relay,
        // automatically unfix it via DELETE once active traffic has remained healthy across the cooldown.
        runCatching {
            maybeUnfixPreaccelFallbackGroup(
                restPort = restPort,
                restSecret = restSecret,
                activeHealth = health,
                nowMs = nowMs,
            )
        }

        val decision = engine.onActiveNodeChecked(
            activeNode = activeNode,
            activeHealth = health,
            activeLatencyMs = latency,
            candidatesWithHealth = candidateResults,
            nowMs = nowMs,
            allowSwitch = !isSingleMode,
        )
        when (decision.switchMode) {
            WatchdogSwitchMode.FORCE_CLOSE_OLD -> {
                decision.targetNode?.let { target ->
                    switchGroupNode(restPort, restSecret, resolvedGroupName, target)
                    val closed = closeConnectionsMatchingNode(
                        restPort = restPort,
                        restSecret = restSecret,
                        oldNodeName = activeNode,
                        keepNodeName = target,
                    )
                    onLog(
                        "WATCHDOG",
                        "Force switched [$resolvedGroupName]: $activeNode -> $target (closed $closed stale connection(s))",
                    )
                    onActiveNodeSwitched(target)
                    onStatusUpdate("switched_force:$target")
                }
            }
            WatchdogSwitchMode.GRACEFUL_NEW_ONLY -> {
                decision.targetNode?.let { target ->
                    switchGroupNode(restPort, restSecret, resolvedGroupName, target)
                    // Intentionally keep existing connections alive for graceful half-dead migration
                    onLog("WATCHDOG", "Graceful switched [$resolvedGroupName]: $activeNode -> $target")
                    onActiveNodeSwitched(target)
                    onStatusUpdate("switched_graceful:$target")
                }
            }
            WatchdogSwitchMode.NONE -> {
                if (decision.triggerPreaccelFailover) {
                    val switchedRelay = runCatching {
                        triggerPreaccelFailover(restPort, restSecret, activeNode, nowMs)
                    }.getOrNull()
                    if (switchedRelay != null) {
                        onStatusUpdate("preaccel_failover:$switchedRelay")
                        return
                    }
                }
                val periodLabel = if (engine.currentIntervalMs() == DualOriginWatchdogEngine.SCREEN_OFF_INTERVAL_MS) "120s" else "25s"
                onStatusUpdate("${decision.reason} ($periodLabel)")
            }
        }
    }

    /**
     * Trigger pre-acceleration relay failover strictly inside [ConfigCompiler.PREACCEL_FALLBACK_GROUP].
     * Never overwrites `PREACCEL_SELECT_GROUP -> PREACCEL_FALLBACK_GROUP`, never PUT-pins `DIRECT`,
     * and records [preaccelFixedAtMs] so a subsequent healthy period restores automatic priority via `DELETE`.
     */
    internal fun triggerPreaccelFailover(
        restPort: Int,
        restSecret: String,
        activeNode: String,
        nowMs: Long = System.currentTimeMillis(),
    ): String? {
        if (!engine.isPreaccelFailoverArmed()) return null
        val selectInfo = fetchProxyGroup(restPort, restSecret, ConfigCompiler.PREACCEL_SELECT_GROUP) ?: return null
        val selectNow = selectInfo.first.trim()
        // Respect manual pinning: only fail over inside PREACCEL_FALLBACK_GROUP when selector points to it.
        if (selectNow != ConfigCompiler.PREACCEL_FALLBACK_GROUP) {
            onLog("WATCHDOG", "PreAccel failover skipped: selector manually pinned to [$selectNow]")
            return null
        }

        val fallbackInfo = fetchProxyGroup(restPort, restSecret, ConfigCompiler.PREACCEL_FALLBACK_GROUP) ?: return null
        val currentRelay = fallbackInfo.first.trim()
        val nextRelay = selectNextPreaccelRelayCandidate(currentRelay, fallbackInfo.second) ?: return null

        val switched = switchGroupNode(restPort, restSecret, ConfigCompiler.PREACCEL_FALLBACK_GROUP, nextRelay)
        if (!switched) {
            onLog(
                "WATCHDOG",
                "PreAccel failover PUT failed for [${ConfigCompiler.PREACCEL_FALLBACK_GROUP}] -> $nextRelay",
            )
            return null
        }

        preaccelFixedAtMs = nowMs
        preaccelPostFixHealthyStreak = 0

        val conns = fetchActiveConnections(restPort, restSecret)
        val staleIds = selectPreaccelFailoverConnectionIds(
            connections = conns,
            oldRelayName = currentRelay,
            newRelayName = nextRelay,
            activeNodeName = activeNode,
        )
        var closed = 0
        for (id in staleIds) {
            if (closeConnectionById(restPort, restSecret, id)) {
                closed++
            }
        }
        onLog(
            "WATCHDOG",
            "PreAccel failover [${ConfigCompiler.PREACCEL_FALLBACK_GROUP}]: $currentRelay -> $nextRelay (closed $closed stale connection(s))",
        )
        return nextRelay
    }

    /**
     * Automatically unfix [ConfigCompiler.PREACCEL_FALLBACK_GROUP] via `DELETE /proxies/<group>`
     * after [PREACCEL_UNFIX_DELAY_MS] and at least [PREACCEL_UNFIX_HEALTHY_STREAK] consecutive
     * full-healthy probe cycles so Mihomo resumes automatic primary-relay priority selection.
     */
    internal suspend fun maybeUnfixPreaccelFallbackGroup(
        restPort: Int,
        restSecret: String,
        activeHealth: DualHealth,
        nowMs: Long,
    ): Boolean {
        val fixedAt = preaccelFixedAtMs
        if (fixedAt <= 0L) return false
        if (!engine.isPreaccelFailoverArmed()) {
            preaccelFixedAtMs = 0L
            preaccelPostFixHealthyStreak = 0
            return false
        }
        if (nowMs < fixedAt) {
            preaccelFixedAtMs = nowMs
            preaccelPostFixHealthyStreak = if (activeHealth == DualHealth.FULL_HEALTHY) 1 else 0
            return false
        }
        if (activeHealth == DualHealth.FULL_HEALTHY) {
            preaccelPostFixHealthyStreak += 1
        } else {
            preaccelPostFixHealthyStreak = 0
            return false
        }
        val elapsedMs = nowMs - fixedAt
        if (elapsedMs < PREACCEL_UNFIX_DELAY_MS || preaccelPostFixHealthyStreak < PREACCEL_UNFIX_HEALTHY_STREAK) {
            return false
        }
        val ok = unfixProxyGroupViaController(
            groupName = ConfigCompiler.PREACCEL_FALLBACK_GROUP,
            restPort = restPort,
            restSecret = restSecret,
        )
        if (ok) {
            preaccelFixedAtMs = 0L
            preaccelPostFixHealthyStreak = 0
            onLog(
                "WATCHDOG",
                "PreAccel unfixed [${ConfigCompiler.PREACCEL_FALLBACK_GROUP}] via DELETE after ${elapsedMs / 1000L}s; restored automatic primary priority",
            )
        }
        return ok
    }

    /**
     * Invoke Mihomo's native `DELETE /proxies/<encoded>` (`unfixedProxy`) endpoint to clear
     * `Fallback.selected` fixed state and restore automatic priority failover.
     */
    internal suspend fun unfixProxyGroupViaController(
        groupName: String,
        restPort: Int,
        restSecret: String,
    ): Boolean = withContext(Dispatchers.IO) {
        if (restPort <= 0 || restSecret.isBlank() || groupName.isBlank()) return@withContext false
        val enc = URLEncoder.encode(groupName, "UTF-8").replace("+", "%20")
        val req = Request.Builder()
            .url("http://127.0.0.1:$restPort/proxies/$enc")
            .header("Authorization", "Bearer $restSecret")
            .delete()
            .build()
        runCatching {
            client.newCall(req).execute().use { resp -> resp.isSuccessful }
        }.getOrDefault(false)
    }

    /**
     * Check domestic pre-acceleration selector/fallback groups (`⚡ 国内预加速入口` / `🔄 预加速自动双活`).
     * When pre-accel was previously degraded on `DIRECT` (or on the very first observed cycle when
     * already back on a healthy relay) and is now routing via a healthy relay, selectively close
     * only active connections satisfying [isPreaccelDegradedDirectChain] without touching ordinary
     * domestic `DIRECT` traffic (WeChat/QQ/etc.).
     */
    private fun checkAndDrainPreaccelDegradedDirect(restPort: Int, restSecret: String) {
        val selectInfo = fetchProxyGroup(restPort, restSecret, ConfigCompiler.PREACCEL_SELECT_GROUP) ?: return
        val selectNow = selectInfo.first.trim()
        if (selectNow.isEmpty()) return

        val effectiveNow = if (selectNow == ConfigCompiler.PREACCEL_FALLBACK_GROUP) {
            fetchProxyGroup(restPort, restSecret, ConfigCompiler.PREACCEL_FALLBACK_GROUP)?.first?.trim().orEmpty()
        } else {
            selectNow
        }
        if (effectiveNow.isEmpty()) return

        if (effectiveNow.equals("DIRECT", ignoreCase = true)) {
            if (!observedPreaccelDegradedDirect) {
                onLog("WATCHDOG", "PreAccel degraded to DIRECT fallback; monitoring for relay recovery")
            }
            observedPreaccelDegradedDirect = true
            preaccelFirstCycleChecked = true
            return
        }

        // Always scan active connections when pre-accel is currently on a healthy relay,
        // so brief degrade->recover flaps between watchdog intervals still drain trapped
        // degraded DIRECT tunnels without ever touching ordinary domestic DIRECT traffic.
        preaccelFirstCycleChecked = true
        val conns = fetchActiveConnections(restPort, restSecret)
        val zombieIds = selectDegradedPreaccelDirectConnectionIds(conns)
        var closed = 0
        for (id in zombieIds) {
            if (closeConnectionById(restPort, restSecret, id)) {
                closed++
            }
        }
        observedPreaccelDegradedDirect = false
        if (closed > 0) {
            onLog(
                "WATCHDOG",
                "PreAccel recovered to [$effectiveNow]; drained $closed degraded DIRECT tunnel(s)",
            )
        }
    }

    /**
     * Resolve the effective selector group name in Mihomo REST API.
     * Falls back to [ConfigCompiler.SINGLE_NODE_GROUP] and [ConfigCompiler.DEFAULT_FALLBACK_GROUP]
     * if a legacy snapshot or caller supplied a leaf node name instead of a selector group.
     */
    private fun resolveControllerGroup(
        restPort: Int,
        restSecret: String,
        requestedGroupName: String,
    ): Pair<String, Pair<String, List<String>>>? {
        val candidates = LinkedHashSet<String>()
        requestedGroupName.trim().takeIf { it.isNotEmpty() }?.let { candidates.add(it) }
        candidates.add(ConfigCompiler.SINGLE_NODE_GROUP)
        candidates.add(ConfigCompiler.DEFAULT_FALLBACK_GROUP)
        for (cand in candidates) {
            val info = fetchProxyGroup(restPort, restSecret, cand)
            if (info != null && info.first.isNotBlank() && info.second.isNotEmpty()) {
                return cand to info
            }
        }
        return null
    }

    private suspend fun probeDualOrigin(
        restPort: Int,
        restSecret: String,
        nodeName: String,
    ): Pair<DualHealth, Double?> = coroutineScope {
        val gDeferred = async(Dispatchers.IO) {
            probeSingleOrigin(restPort, restSecret, nodeName, DualOriginWatchdogEngine.ORIGIN_GOOGLE_204)
        }
        val cDeferred = async(Dispatchers.IO) {
            probeSingleOrigin(restPort, restSecret, nodeName, DualOriginWatchdogEngine.ORIGIN_CLOUDFLARE_204)
        }
        val g = gDeferred.await()
        val c = cDeferred.await()
        val okCount = (if (g != null) 1 else 0) + (if (c != null) 1 else 0)
        val health = when (okCount) {
            2 -> DualHealth.FULL_HEALTHY
            1 -> DualHealth.DEGRADED
            else -> DualHealth.FAILED
        }
        val avgLat = when {
            g != null && c != null -> (g + c) / 2.0
            g != null -> g.toDouble()
            c != null -> c.toDouble()
            else -> null
        }
        health to avgLat
    }

    private fun probeSingleOrigin(restPort: Int, restSecret: String, nodeName: String, url: String): Int? {
        val encNode = URLEncoder.encode(nodeName, "UTF-8").replace("+", "%20")
        val encUrl = URLEncoder.encode(url, "UTF-8")
        val req = Request.Builder()
            .url("http://127.0.0.1:$restPort/proxies/$encNode/delay?url=$encUrl&timeout=3500")
            .header("Authorization", "Bearer $restSecret")
            .get()
            .build()
        return runCatching {
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val d = JSONObject(resp.body?.string().orEmpty()).optInt("delay", -1)
                if (d > 0) d else null
            }
        }.getOrNull()
    }

    private fun fetchProxyGroup(restPort: Int, restSecret: String, groupName: String): Pair<String, List<String>>? {
        val enc = URLEncoder.encode(groupName, "UTF-8").replace("+", "%20")
        val req = Request.Builder()
            .url("http://127.0.0.1:$restPort/proxies/$enc")
            .header("Authorization", "Bearer $restSecret")
            .get()
            .build()
        return runCatching {
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val obj = JSONObject(resp.body?.string().orEmpty())
                val now = obj.optString("now", "")
                val allArr = obj.optJSONArray("all")
                val members = ArrayList<String>()
                if (allArr != null) {
                    for (i in 0 until allArr.length()) {
                        members.add(allArr.optString(i, ""))
                    }
                }
                now to members
            }
        }.getOrNull()
    }

    private fun switchGroupNode(restPort: Int, restSecret: String, groupName: String, targetNode: String): Boolean {
        val enc = URLEncoder.encode(groupName, "UTF-8").replace("+", "%20")
        val payload = JSONObject().put("name", targetNode).toString()
        val req = Request.Builder()
            .url("http://127.0.0.1:$restPort/proxies/$enc")
            .header("Authorization", "Bearer $restSecret")
            .put(payload.toRequestBody("application/json; charset=utf-8".toMediaType()))
            .build()
        return runCatching {
            client.newCall(req).execute().use { resp -> resp.isSuccessful }
        }.getOrDefault(false)
    }

    private fun fetchActiveConnections(restPort: Int, restSecret: String): List<ActiveConnectionInfo> {
        val req = Request.Builder()
            .url("http://127.0.0.1:$restPort/connections")
            .header("Authorization", "Bearer $restSecret")
            .get()
            .build()
        return runCatching {
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use emptyList()
                val root = JSONObject(resp.body?.string().orEmpty())
                val arr = root.optJSONArray("connections") ?: return@use emptyList()
                val out = ArrayList<ActiveConnectionInfo>(arr.length())
                for (i in 0 until arr.length()) {
                    val item = arr.optJSONObject(i) ?: continue
                    val id = item.optString("id", "").trim()
                    if (id.isEmpty()) continue
                    val chainsArr = item.optJSONArray("chains")
                    val chains = ArrayList<String>()
                    if (chainsArr != null) {
                        for (j in 0 until chainsArr.length()) {
                            val c = chainsArr.optString(j, "").trim()
                            if (c.isNotEmpty()) chains.add(c)
                        }
                    }
                    out.add(ActiveConnectionInfo(id = id, chains = chains))
                }
                out
            }
        }.getOrDefault(emptyList())
    }

    private fun closeConnectionById(restPort: Int, restSecret: String, connId: String): Boolean {
        val encId = URLEncoder.encode(connId, "UTF-8").replace("+", "%20")
        val req = Request.Builder()
            .url("http://127.0.0.1:$restPort/connections/$encId")
            .header("Authorization", "Bearer $restSecret")
            .delete()
            .build()
        return runCatching {
            client.newCall(req).execute().use { resp -> resp.isSuccessful }
        }.getOrDefault(false)
    }

    private fun closeConnectionsMatchingNode(
        restPort: Int,
        restSecret: String,
        oldNodeName: String,
        keepNodeName: String? = null,
    ): Int {
        val conns = fetchActiveConnections(restPort, restSecret)
        val ids = selectConnectionIdsMatchingNode(conns, oldNodeName, keepNodeName)
        var closed = 0
        for (id in ids) {
            if (closeConnectionById(restPort, restSecret, id)) {
                closed++
            }
        }
        return closed
    }

    companion object {
        const val MAX_CANDIDATE_PROBES = 12
        const val PREACCEL_UNFIX_DELAY_MS = 180_000L
        const val PREACCEL_UNFIX_HEALTHY_STREAK = 2

        private fun defaultWatchdogHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(3500, TimeUnit.MILLISECONDS)
            .readTimeout(4500, TimeUnit.MILLISECONDS)
            .build()
    }
}
