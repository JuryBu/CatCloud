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
 * Select the primary (first priority) real pre-acceleration relay in [ConfigCompiler.PREACCEL_FALLBACK_GROUP],
 * skipping control/nested group names, `DIRECT`, `REJECT`, `REJECT-DROP`, and `PASS`.
 */
fun selectPrimaryPreaccelRelay(allMembers: List<String>): String? {
    val excludedMeta = setOf(
        ConfigCompiler.PREACCEL_SELECT_GROUP,
        ConfigCompiler.PREACCEL_FALLBACK_GROUP,
        ConfigCompiler.PREACCEL_LB_GROUP,
    )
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
        return item
    }
    return null
}

/**
 * Select active connection IDs to drain after switching a chain-front relay group
 * (`chainGroupName`) from [oldFrontNodeName] to [newFrontNodeName], using a snapshot frozen
 * BEFORE the switch and executed only AFTER GET-readback confirms the switch took effect:
 * 1. Downstream exit connections whose `chains` traverse [chainGroupName] together with
 *    [oldFrontNodeName] (or degraded `DIRECT` inside [chainGroupName]).
 * 2. Direct Mihomo `Inner` carrier tunnels bound strictly to [oldFrontNodeName] (`chains.size <= 2`
 *    with no other unrelated business proxy group names in `chains`).
 *
 * Strictly protects:
 * - Connections already routed through [newFrontNodeName]
 * - Ordinary domestic `DIRECT` traffic not traversing [chainGroupName]
 * - Unrelated business proxy groups sharing the same physical proxy node [oldFrontNodeName]
 */
fun selectChainRelaySwitchConnectionIds(
    connectionsBeforeSwitch: List<ActiveConnectionInfo>,
    oldFrontNodeName: String,
    newFrontNodeName: String,
    chainGroupName: String,
): List<String> {
    val oldFront = oldFrontNodeName.trim()
    val newFront = newFrontNodeName.trim()
    val chainGroup = chainGroupName.trim()
    if (oldFront.isEmpty() || oldFront.equals("REJECT", ignoreCase = true)) {
        return emptyList()
    }
    if (newFront.isNotEmpty() && oldFront == newFront) {
        return emptyList()
    }
    val oldIsDirect = oldFront.equals("DIRECT", ignoreCase = true)
    if (oldIsDirect && chainGroup.isEmpty()) {
        return emptyList()
    }
    val keepNew = newFront.takeIf { it.isNotEmpty() && !it.equals("DIRECT", ignoreCase = true) }
    val seen = LinkedHashSet<String>()
    for (conn in connectionsBeforeSwitch) {
        val id = conn.id.trim()
        if (id.isEmpty()) continue
        val trimmedChains = conn.chains.map { it.trim() }.filter { it.isNotEmpty() }
        if (trimmedChains.isEmpty()) continue
        if (keepNew != null && trimmedChains.any { it == keepNew }) continue

        val hasChainGroup = chainGroup.isNotEmpty() && trimmedChains.any { it == chainGroup }
        val hasDirect = trimmedChains.any { it.equals("DIRECT", ignoreCase = true) }
        if (oldIsDirect) {
            if (hasChainGroup && hasDirect) {
                seen.add(id)
            }
            continue
        }

        val hasOldFront = trimmedChains.any { it == oldFront }
        if (hasChainGroup) {
            if (hasOldFront || hasDirect) {
                seen.add(id)
            }
            continue
        }

        // Without chainGroupName in chains, ONLY drain direct Mihomo carrier / Inner tunnels
        // strictly referencing oldFront (chains.size <= 2 and no other unrelated proxy group).
        if (hasOldFront && trimmedChains.size <= 2) {
            val otherEntries = trimmedChains.filter { it != oldFront }
            val isDirectCarrierTunnel = otherEntries.isEmpty() ||
                otherEntries.all { it.equals("Inner", ignoreCase = true) }
            if (isDirectCarrierTunnel) {
                seen.add(id)
            }
        }
    }
    return seen.toList()
}

/**
 * Pick the next available real pre-acceleration relay inside [ConfigCompiler.PREACCEL_FALLBACK_GROUP].
 * Strictly skips [currentNow], nested/control group names, `DIRECT`, `REJECT`, `REJECT-DROP`, and `PASS`.
 * Prefers candidates not currently inhibited by [isInhibited]; falls back to the normal cyclic
 * next candidate only when every alternative real relay is inhibited.
 * Never returns `"DIRECT"` so callers never `PUT`-pin a Mihomo `fallback` group permanently to `DIRECT`;
 * when no alternative real relay exists, returns `null` so Mihomo's native 204 fallback handles fail-open.
 */
fun selectNextPreaccelRelayCandidate(
    currentNow: String,
    allMembers: List<String>,
    isInhibited: (String) -> Boolean = { false },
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
    val orderedCandidates = if (idx >= 0) {
        if (realRelays.size < 2) return null
        ArrayList<String>(realRelays.size - 1).apply {
            for (offset in 1 until realRelays.size) {
                add(realRelays[(idx + offset) % realRelays.size])
            }
        }
    } else {
        realRelays
    }
    return orderedCandidates.firstOrNull { !isInhibited(it) } ?: orderedCandidates.first()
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
    private val relayInhibitUntilMs = HashMap<String, Long>()
    private val relayInhibitStage = HashMap<String, Int>()
    private val escalatedGroupFallback = HashMap<String, String>()
    private val primaryRecoveryStreak = HashMap<String, Int>()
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

    /**
     * Record a stepped return-inhibition window (`20m -> 60m -> 180m`) for a domestic pre-accel
     * relay that failed E2E probing, preventing premature `DELETE` snap-back to a congested or
     * false-green primary relay. Returns the applied inhibition duration in milliseconds.
     */
    fun recordRelayInhibition(relayName: String, nowMs: Long): Long = synchronized(engineLock) {
        val key = relayName.trim()
        if (key.isEmpty() || key.equals("DIRECT", ignoreCase = true) || key.equals("REJECT", ignoreCase = true)) {
            return@synchronized 0L
        }
        val nextStage = ((relayInhibitStage[key] ?: 0) + 1).coerceAtMost(RELAY_INHIBIT_LADDER_MS.size)
        val durationMs = RELAY_INHIBIT_LADDER_MS[nextStage - 1]
        relayInhibitStage[key] = nextStage
        relayInhibitUntilMs[key] = nowMs + durationMs
        durationMs
    }

    fun isRelayInhibited(relayName: String, nowMs: Long): Boolean = synchronized(engineLock) {
        val key = relayName.trim()
        if (key.isEmpty()) return@synchronized false
        val until = relayInhibitUntilMs[key] ?: 0L
        until > nowMs
    }

    fun getRelayInhibitStage(relayName: String): Int = synchronized(engineLock) {
        relayInhibitStage[relayName.trim()] ?: 0
    }

    fun getRelayInhibitRemainingSec(relayName: String, nowMs: Long): Long = synchronized(engineLock) {
        val until = relayInhibitUntilMs[relayName.trim()] ?: return@synchronized 0L
        if (until <= nowMs) return@synchronized 0L
        ceil((until - nowMs) / 1000.0).toLong().coerceAtLeast(1L)
    }

    fun clearRelayInhibition(relayName: String) {
        synchronized(engineLock) {
            val key = relayName.trim()
            if (key.isEmpty()) return
            relayInhibitUntilMs.remove(key)
            relayInhibitStage.remove(key)
        }
    }

    fun markGroupEscalated(mainGroupName: String, fallbackGroupName: String) {
        synchronized(engineLock) {
            val mainKey = mainGroupName.trim()
            val fbKey = fallbackGroupName.trim()
            if (mainKey.isEmpty() || fbKey.isEmpty()) return
            escalatedGroupFallback[mainKey] = fbKey
            primaryRecoveryStreak[mainKey] = 0
            allDeadBackoffUntilMs = 0L
            fullDownStreak = 0
            halfDeadStreak = 0
        }
    }

    fun getEscalatedFallback(mainGroupName: String): String? = synchronized(engineLock) {
        escalatedGroupFallback[mainGroupName.trim()]
    }

    fun isGroupEscalated(mainGroupName: String): Boolean = synchronized(engineLock) {
        escalatedGroupFallback.containsKey(mainGroupName.trim())
    }

    fun getPrimaryRecoveryStreak(mainGroupName: String): Int = synchronized(engineLock) {
        primaryRecoveryStreak[mainGroupName.trim()] ?: 0
    }

    fun clearGroupEscalation(mainGroupName: String) {
        synchronized(engineLock) {
            val key = mainGroupName.trim()
            if (key.isEmpty()) return
            escalatedGroupFallback.remove(key)
            primaryRecoveryStreak.remove(key)
        }
    }

    fun clearAllEscalations() {
        synchronized(engineLock) {
            escalatedGroupFallback.clear()
            primaryRecoveryStreak.clear()
        }
    }

    fun pruneEscalationsForRemovedGroups(validFallbackMap: Map<String, String>) {
        synchronized(engineLock) {
            val iter = escalatedGroupFallback.entries.iterator()
            while (iter.hasNext()) {
                val (mainGroup, fbGroup) = iter.next()
                val configured = validFallbackMap[mainGroup]?.trim()
                if (configured.isNullOrEmpty() || configured != fbGroup) {
                    iter.remove()
                    primaryRecoveryStreak.remove(mainGroup)
                }
            }
        }
    }

    /**
     * Evaluate probed regular members of an escalated main group.
     * Requires [CROSS_POOL_RECOVERY_STREAK_REQUIRED] consecutive rounds where at least one
     * regular member is [DualHealth.FULL_HEALTHY] before returning the best recovered member
     * and clearing the escalation state for smooth `GRACEFUL_NEW_ONLY` return.
     */
    fun recordEscalatedPrimaryRecoveryCheck(
        mainGroupName: String,
        probedPrimaryCandidates: List<Triple<String, DualHealth, Double?>>,
        nowMs: Long,
    ): String? = synchronized(engineLock) {
        val mainKey = mainGroupName.trim()
        if (mainKey.isEmpty() || !escalatedGroupFallback.containsKey(mainKey)) return@synchronized null
        for ((cand, h, lat) in probedPrimaryCandidates) {
            recordProbeResult(cand, h, lat, nowMs)
        }
        val bestFullGreen = probedPrimaryCandidates
            .filter { it.second == DualHealth.FULL_HEALTHY }
            .minByOrNull { (name, _, lat) ->
                val st = nodes[name]
                val baseLat = st?.ewmaLatencyMs ?: lat ?: 9999.0
                baseLat + (st?.penaltyScore ?: 0.0)
            }?.first
        if (bestFullGreen != null) {
            val streak = (primaryRecoveryStreak[mainKey] ?: 0) + 1
            primaryRecoveryStreak[mainKey] = streak
            if (streak >= CROSS_POOL_RECOVERY_STREAK_REQUIRED) {
                escalatedGroupFallback.remove(mainKey)
                primaryRecoveryStreak.remove(mainKey)
                fullDownStreak = 0
                halfDeadStreak = 0
                return@synchronized bestFullGreen
            }
        } else {
            primaryRecoveryStreak[mainKey] = 0
        }
        null
    }

    fun resetStreaksOnUpstreamHeal() {
        synchronized(engineLock) {
            fullDownStreak = 0
            halfDeadStreak = 0
        }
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
        relayInhibitUntilMs.clear()
        relayInhibitStage.clear()
        escalatedGroupFallback.clear()
        primaryRecoveryStreak.clear()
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
        const val CROSS_POOL_RECOVERY_STREAK_REQUIRED = 2
        const val CROSS_POOL_PRIMARY_PROBE_CAP = 4

        const val EWMA_ALPHA = 0.35
        const val DEGRADED_PENALTY_STEP = 18.0
        const val DEGRADED_PENALTY_CAP = 45.0
        const val FAILED_PENALTY_BASE = 120.0
        const val FAILED_PENALTY_STAGE_STEP = 40.0
        const val MAX_BACKOFF_STAGE = 3
        const val RECOVERY_STREAK_REQUIRED = 2

        val RELAY_INHIBIT_LADDER_MS = longArrayOf(
            20L * 60_000L,
            60L * 60_000L,
            180L * 60_000L,
        )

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
    private val retryRecheckDelayMs: Long = DualOriginWatchdogEngine.RETRY_RECHECK_DELAY_MS,
) {
    val engine = DualOriginWatchdogEngine(
        preaccelEnabled = preaccelEnabled,
        preaccelAutoFailover = preaccelAutoFailover,
        preaccelManualPinned = preaccelManualPinned,
    )

    @Volatile
    private var chainGroups: List<String> = emptyList()
    @Volatile
    private var fallbackPoolMap: Map<String, String> = emptyMap()
    private val cursorLock = Any()
    private val frontProbeCursorByGroup = HashMap<String, Int>()
    private val escalatedRecoveryCursorByGroup = HashMap<String, Int>()
    private val escalatedConfirmCandidateByGroup = HashMap<String, String>()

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
            resetPreaccelUnfixLogThrottle()
        }
    }

    /**
     * Feed zero-AIDL chain-front relay group names and mainGroup -> fallbackPool mappings
     * extracted from compiled YAML header comments.
     */
    fun updateChainTopology(
        chainGroups: List<String>,
        fallbackPoolMap: Map<String, String>,
    ) {
        val cleanChains = chainGroups
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
        val cleanFallbacks = LinkedHashMap<String, String>()
        for ((rawMain, rawFallback) in fallbackPoolMap) {
            val mainKey = rawMain.trim()
            val fbVal = rawFallback.trim()
            if (mainKey.isNotEmpty() && fbVal.isNotEmpty() && mainKey != fbVal) {
                cleanFallbacks[mainKey] = fbVal
            }
        }
        val immutableFallbacks = cleanFallbacks.toMap()
        val topologyChanged = cleanChains != this.chainGroups || immutableFallbacks != this.fallbackPoolMap
        this.chainGroups = cleanChains
        this.fallbackPoolMap = immutableFallbacks
        if (topologyChanged) {
            resetProbeCursors()
        }
        engine.pruneEscalationsForRemovedGroups(immutableFallbacks)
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
    @Volatile
    private var lastPreaccelInhibitLogAtMs: Long = 0L
    @Volatile
    private var lastPreaccelInhibitLogRelay: String = ""
    @Volatile
    private var lastPreaccelInhibitLogStage: Int = 0
    @Volatile
    private var lastPreaccelFailClosedLogAtMs: Long = 0L

    private fun resetProbeCursors() {
        synchronized(cursorLock) {
            frontProbeCursorByGroup.clear()
            escalatedRecoveryCursorByGroup.clear()
            escalatedConfirmCandidateByGroup.clear()
        }
    }

    private fun clearEscalatedGroupCursors(mainGroupName: String) {
        val key = mainGroupName.trim()
        if (key.isEmpty()) return
        synchronized(cursorLock) {
            escalatedRecoveryCursorByGroup.remove(key)
            escalatedConfirmCandidateByGroup.remove(key)
        }
    }

    private fun resetPreaccelUnfixLogThrottle() {
        lastPreaccelInhibitLogAtMs = 0L
        lastPreaccelInhibitLogRelay = ""
        lastPreaccelInhibitLogStage = 0
        lastPreaccelFailClosedLogAtMs = 0L
    }

    private fun <T> takeRotatedSlice(
        cursorMap: HashMap<String, Int>,
        groupKey: String,
        items: List<T>,
        limit: Int,
    ): List<T> {
        if (items.isEmpty() || limit <= 0) return emptyList()
        val size = items.size
        val count = minOf(size, limit)
        val startIdx = synchronized(cursorLock) {
            val cur = cursorMap[groupKey] ?: 0
            val normalized = ((cur % size) + size) % size
            cursorMap[groupKey] = (normalized + count) % size
            normalized
        }
        if (count >= size && startIdx == 0) return items
        val out = ArrayList<T>(count)
        for (i in 0 until count) {
            out.add(items[(startIdx + i) % size])
        }
        return out
    }

    private fun sampleEscalatedPrimaryCandidates(
        mainGroupName: String,
        primaryCandidates: List<String>,
        limit: Int,
    ): List<String> {
        if (primaryCandidates.isEmpty() || limit <= 0) return emptyList()
        val key = mainGroupName.trim()
        val confirmCand = synchronized(cursorLock) {
            if (engine.getPrimaryRecoveryStreak(key) > 0) {
                escalatedConfirmCandidateByGroup[key]?.takeIf { it in primaryCandidates }
            } else {
                escalatedConfirmCandidateByGroup.remove(key)
                null
            }
        }
        if (confirmCand == null) {
            return takeRotatedSlice(escalatedRecoveryCursorByGroup, key, primaryCandidates, limit)
        }
        if (limit == 1) return listOf(confirmCand)
        val remaining = primaryCandidates.filter { it != confirmCand }
        val rotated = takeRotatedSlice(escalatedRecoveryCursorByGroup, key, remaining, limit - 1)
        val out = ArrayList<String>(1 + rotated.size)
        out.add(confirmCand)
        out.addAll(rotated)
        return out
    }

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
        resetPreaccelUnfixLogThrottle()
        resetProbeCursors()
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
        resetPreaccelUnfixLogThrottle()
        resetProbeCursors()
        engine.clearAllEscalations()
        onStatusUpdate("idle")
    }

    internal suspend fun runSingleCycle(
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

        // Priority Layer 1: inspect chain-front groups first (three-stage attribution: relay vs chain-front vs exit).
        // If a failed chain-front group self-heals to a healthy backup front, end this cycle immediately to avoid
        // falsely penalizing downstream exit nodes for an upstream chain-front outage.
        val chainFrontHealed = runCatching {
            inspectAndHealChainGroups(restPort, restSecret, nowMs)
        }.getOrDefault(false)
        if (chainFrontHealed) {
            engine.resetStreaksOnUpstreamHeal()
            return
        }

        val (resolvedGroupName, groupInfo) = resolveControllerGroup(restPort, restSecret, groupName) ?: return
        val activeNode = groupInfo.first.takeIf { it.isNotBlank() && it != "DIRECT" && it != "REJECT" } ?: return
        val allCandidates = groupInfo.second.filter { it != "DIRECT" && it != "REJECT" }
        val isSingleMode = routeMode.equals("single", ignoreCase = true)

        val fallbackPoolName = fallbackPoolMap[resolvedGroupName]
            ?.trim()
            ?.takeIf { it.isNotEmpty() && it != resolvedGroupName }
        // Exclude fallbackPoolName from regular same-group candidate pool so it is only entered via CrossPoolEscalate.
        val primaryCandidates = allCandidates.filter { cand ->
            fallbackPoolName == null || cand != fallbackPoolName
        }

        // Handle already-escalated main group ONLY when this engine itself triggered CrossPoolEscalate.
        // If the user manually selected fallbackPoolName, observe read-only without hijacking it back.
        val isManualFallbackSelection = fallbackPoolName != null &&
            activeNode == fallbackPoolName &&
            !engine.isGroupEscalated(resolvedGroupName)
        if (fallbackPoolName != null && activeNode == fallbackPoolName && engine.isGroupEscalated(resolvedGroupName)) {
            handleEscalatedGroupCycle(
                restPort = restPort,
                restSecret = restSecret,
                mainGroupName = resolvedGroupName,
                fallbackPoolName = fallbackPoolName,
                primaryCandidates = primaryCandidates,
                nowMs = nowMs,
            )
            return
        }

        // Sync escalation ledger if user/controller manually switched back out of fallback pool
        if (activeNode != fallbackPoolName && engine.isGroupEscalated(resolvedGroupName)) {
            engine.clearGroupEscalation(resolvedGroupName)
            clearEscalatedGroupCursors(resolvedGroupName)
        }

        var (health, latency) = probeDualOrigin(restPort, restSecret, activeNode)
        if (engine.isPaused()) {
            onStatusUpdate("paused")
            return
        }
        // Retry-before-penalize: immediate 1500ms re-check when degraded (1/2) or failed (0/2)
        if (health != DualHealth.FULL_HEALTHY) {
            if (retryRecheckDelayMs > 0L) {
                delay(retryRecheckDelayMs)
            }
            if (engine.isPaused()) {
                onStatusUpdate("paused")
                return
            }
            val recheck = probeDualOrigin(restPort, restSecret, activeNode)
            health = recheck.first
            latency = recheck.second
        }

        val allowSameGroupSwitch = !isSingleMode && !isManualFallbackSelection
        val candidateResults = if (allowSameGroupSwitch && health != DualHealth.FULL_HEALTHY) {
            primaryCandidates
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
        // automatically unfix it via DELETE once active traffic has remained healthy across the cooldown
        // and the primary relay's return-inhibition window has expired.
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
            allowSwitch = allowSameGroupSwitch,
        )
        when (decision.switchMode) {
            WatchdogSwitchMode.FORCE_CLOSE_OLD -> {
                decision.targetNode?.let { target ->
                    val ok = switchGroupNode(restPort, restSecret, resolvedGroupName, target)
                    if (!ok) {
                        onLog(
                            "WATCHDOG",
                            "Force switch PUT failed for [$resolvedGroupName]: $activeNode -> $target; skipped connection drain and state update",
                        )
                    } else {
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
            }
            WatchdogSwitchMode.GRACEFUL_NEW_ONLY -> {
                decision.targetNode?.let { target ->
                    val ok = switchGroupNode(restPort, restSecret, resolvedGroupName, target)
                    if (!ok) {
                        onLog(
                            "WATCHDOG",
                            "Graceful switch PUT failed for [$resolvedGroupName]: $activeNode -> $target; skipped state update",
                        )
                    } else {
                        // Intentionally keep existing connections alive for graceful half-dead migration
                        onLog("WATCHDOG", "Graceful switched [$resolvedGroupName]: $activeNode -> $target")
                        onActiveNodeSwitched(target)
                        onStatusUpdate("switched_graceful:$target")
                    }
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
                val otherPrimaryCount = primaryCandidates.count { it != activeNode }
                val allPrimaryDeadThisRound = health == DualHealth.FAILED &&
                    allowSameGroupSwitch &&
                    candidateResults.all { it.second == DualHealth.FAILED } &&
                    otherPrimaryCount <= MAX_CANDIDATE_PROBES
                if (fallbackPoolName != null && allowSameGroupSwitch && (decision.enteredAllDeadBackoff || allPrimaryDeadThisRound)) {
                    val escalated = runCatching {
                        tryCrossPoolEscalate(
                            restPort = restPort,
                            restSecret = restSecret,
                            mainGroupName = resolvedGroupName,
                            activeNode = activeNode,
                            fallbackPoolName = fallbackPoolName,
                            nowMs = nowMs,
                        )
                    }.getOrDefault(false)
                    if (escalated) {
                        return
                    }
                }
                val periodLabel = if (engine.currentIntervalMs() == DualOriginWatchdogEngine.SCREEN_OFF_INTERVAL_MS) "120s" else "25s"
                onStatusUpdate("${decision.reason} ($periodLabel)")
            }
        }
    }

    /**
     * Inspect configured chain-front relay groups before business exit groups.
     * When a chain-front active node is confirmed [DualHealth.FAILED] and a healthy backup front
     * exists, freezes active connections before `PUT`, verifies the switch via `GET` readback,
     * drains only affected front/downstream connections via [selectChainRelaySwitchConnectionIds],
     * and returns `true` so downstream exit groups are not falsely penalized in this cycle.
     */
    internal suspend fun inspectAndHealChainGroups(
        restPort: Int,
        restSecret: String,
        nowMs: Long,
    ): Boolean {
        val activeChainGroups = chainGroups
        if (activeChainGroups.isEmpty()) return false
        var healedAny = false
        for (chainGroupName in activeChainGroups) {
            if (engine.isPaused()) return healedAny
            val groupInfo = fetchProxyGroup(restPort, restSecret, chainGroupName) ?: continue
            val frontActive = groupInfo.first.trim().takeIf {
                it.isNotEmpty() && !it.equals("DIRECT", ignoreCase = true) && !it.equals("REJECT", ignoreCase = true)
            } ?: continue
            val frontCandidates = groupInfo.second
                .map { it.trim() }
                .filter {
                    it.isNotEmpty() &&
                        it != frontActive &&
                        it != chainGroupName &&
                        !it.equals("DIRECT", ignoreCase = true) &&
                        !it.equals("REJECT", ignoreCase = true) &&
                        !it.equals("REJECT-DROP", ignoreCase = true) &&
                        !it.equals("PASS", ignoreCase = true)
                }
                .distinct()

            var (frontHealth, frontLat) = probeDualOrigin(restPort, restSecret, frontActive)
            if (engine.isPaused()) return healedAny
            if (frontHealth != DualHealth.FULL_HEALTHY) {
                if (retryRecheckDelayMs > 0L) {
                    delay(retryRecheckDelayMs)
                }
                if (engine.isPaused()) return healedAny
                val recheck = probeDualOrigin(restPort, restSecret, frontActive)
                frontHealth = recheck.first
                frontLat = recheck.second
            }
            engine.recordProbeResult(frontActive, frontHealth, frontLat, nowMs)
            if (frontHealth != DualHealth.FAILED) continue

            if (frontCandidates.isEmpty()) {
                onLog(
                    "WATCHDOG",
                    "Chain front [$chainGroupName] active [$frontActive] FAILED with no backup front candidates",
                )
                continue
            }

            val sampledFrontCandidates = takeRotatedSlice(
                cursorMap = frontProbeCursorByGroup,
                groupKey = chainGroupName,
                items = frontCandidates,
                limit = MAX_CANDIDATE_PROBES,
            )
            val probedFronts = sampledFrontCandidates
                .map { cand ->
                    val (ch, cl) = probeDualOrigin(restPort, restSecret, cand)
                    engine.recordProbeResult(cand, ch, cl, nowMs)
                    Triple(cand, ch, cl)
                }
            if (engine.isPaused()) return healedAny

            val nextFront = probedFronts
                .filter { it.second != DualHealth.FAILED }
                .minByOrNull { (_, h, lat) ->
                    val bias = if (h == DualHealth.FULL_HEALTHY) 0.0 else 500.0
                    (lat ?: 9999.0) + bias
                }?.first
            if (nextFront == null) {
                onLog(
                    "WATCHDOG",
                    "Chain front [$chainGroupName] active [$frontActive] FAILED and all backup fronts failed",
                )
                continue
            }

            // Freeze connections snapshot BEFORE switching, then PUT and verify via GET readback
            val connsBeforeSwitch = fetchActiveConnections(restPort, restSecret)
            val putOk = switchGroupNode(restPort, restSecret, chainGroupName, nextFront)
            if (!putOk) {
                onLog(
                    "WATCHDOG",
                    "Chain front switch PUT failed for [$chainGroupName]: $frontActive -> $nextFront",
                )
                continue
            }
            val verifiedNow = fetchProxyGroup(restPort, restSecret, chainGroupName)?.first?.trim().orEmpty()
            if (verifiedNow != nextFront) {
                onLog(
                    "WATCHDOG",
                    "Chain front switch [$chainGroupName] readback mismatch (expected=$nextFront, actual=$verifiedNow); skipped connection drain",
                )
                continue
            }

            val staleIds = selectChainRelaySwitchConnectionIds(
                connectionsBeforeSwitch = connsBeforeSwitch,
                oldFrontNodeName = frontActive,
                newFrontNodeName = nextFront,
                chainGroupName = chainGroupName,
            )
            var closed = 0
            for (id in staleIds) {
                if (closeConnectionById(restPort, restSecret, id)) {
                    closed++
                }
            }
            synchronized(cursorLock) {
                frontProbeCursorByGroup.remove(chainGroupName)
            }
            onLog(
                "WATCHDOG",
                "Chain front self-healed [$chainGroupName]: $frontActive -> $nextFront (verified, closed $closed stale connection(s); skipped downstream exit penalty)",
            )
            onStatusUpdate("chain_front_switched:$nextFront")
            healedAny = true
        }
        return healedAny
    }

    /**
     * Escalate an all-dead business main group to its configured cross-pool fallback group.
     * Verifies the fallback pool is alive (self-healing inside the fallback pool if needed),
     * switches the main group to [fallbackPoolName], closes stale failed-node connections,
     * registers escalation state, and bypasses the 180s all-dead backoff.
     */
    private suspend fun tryCrossPoolEscalate(
        restPort: Int,
        restSecret: String,
        mainGroupName: String,
        activeNode: String,
        fallbackPoolName: String,
        nowMs: Long,
    ): Boolean {
        if (engine.isPaused()) return false
        val fbInfo = fetchProxyGroup(restPort, restSecret, fallbackPoolName) ?: return false
        val fbActive = fbInfo.first.trim().takeIf {
            it.isNotEmpty() && !it.equals("DIRECT", ignoreCase = true) && !it.equals("REJECT", ignoreCase = true)
        } ?: return false

        var (fbHealth, fbLat) = probeDualOrigin(restPort, restSecret, fbActive)
        engine.recordProbeResult(fbActive, fbHealth, fbLat, nowMs)
        if (engine.isPaused()) return false

        if (fbHealth == DualHealth.FAILED) {
            val fbBackup = fbInfo.second
                .map { it.trim() }
                .filter {
                    it.isNotEmpty() &&
                        it != fbActive &&
                        it != fallbackPoolName &&
                        !it.equals("DIRECT", ignoreCase = true) &&
                        !it.equals("REJECT", ignoreCase = true) &&
                        !it.equals("REJECT-DROP", ignoreCase = true) &&
                        !it.equals("PASS", ignoreCase = true)
                }
                .distinct()
                .take(MAX_CANDIDATE_PROBES)
                .map { cand ->
                    val (ch, cl) = probeDualOrigin(restPort, restSecret, cand)
                    engine.recordProbeResult(cand, ch, cl, nowMs)
                    Triple(cand, ch, cl)
                }
                .filter { it.second != DualHealth.FAILED }
                .minByOrNull { (_, h, lat) ->
                    val bias = if (h == DualHealth.FULL_HEALTHY) 0.0 else 500.0
                    (lat ?: 9999.0) + bias
                }
            if (fbBackup != null && !engine.isPaused()) {
                if (switchGroupNode(restPort, restSecret, fallbackPoolName, fbBackup.first)) {
                    fbHealth = fbBackup.second
                    fbLat = fbBackup.third
                }
            }
        }

        if (fbHealth == DualHealth.FAILED) {
            onLog(
                "WATCHDOG",
                "CrossPoolEscalate skipped for [$mainGroupName]: fallback pool [$fallbackPoolName] is also FAILED",
            )
            return false
        }
        if (engine.isPaused()) return false

        val switched = switchGroupNode(restPort, restSecret, mainGroupName, fallbackPoolName)
        if (!switched) {
            onLog(
                "WATCHDOG",
                "CrossPoolEscalate PUT failed for [$mainGroupName] -> [$fallbackPoolName]",
            )
            return false
        }
        val closed = closeConnectionsMatchingNode(
            restPort = restPort,
            restSecret = restSecret,
            oldNodeName = activeNode,
            keepNodeName = fallbackPoolName,
        )
        engine.markGroupEscalated(mainGroupName, fallbackPoolName)
        onLog(
            "WATCHDOG",
            "CrossPoolEscalate [$mainGroupName]: primary pool all-dead; escalated $activeNode -> [$fallbackPoolName] (fallbackHealth=$fbHealth, closed $closed stale connection(s), bypassed 180s backoff)",
        )
        onActiveNodeSwitched(fallbackPoolName)
        onStatusUpdate("cross_pool_escalated:$fallbackPoolName")
        return true
    }

    /**
     * Maintain an already-escalated business main group:
     * 1. Probe the fallback pool's active member and switch inside the fallback pool if it fails.
     * 2. Sample up to [DualOriginWatchdogEngine.CROSS_POOL_PRIMARY_PROBE_CAP] regular primary members.
     * 3. Once any regular primary member is [DualHealth.FULL_HEALTHY] for 2 consecutive rounds,
     *    smoothly return via `GRACEFUL_NEW_ONLY` (without closing existing fallback connections).
     */
    private suspend fun handleEscalatedGroupCycle(
        restPort: Int,
        restSecret: String,
        mainGroupName: String,
        fallbackPoolName: String,
        primaryCandidates: List<String>,
        nowMs: Long,
    ) {
        if (engine.isPaused()) {
            onStatusUpdate("paused")
            return
        }
        if (!engine.isGroupEscalated(mainGroupName)) {
            return
        }
        var fallbackHealth = DualHealth.DEGRADED
        val fbInfo = fetchProxyGroup(restPort, restSecret, fallbackPoolName)
        if (fbInfo != null) {
            val fbActive = fbInfo.first.trim().takeIf {
                it.isNotEmpty() && !it.equals("DIRECT", ignoreCase = true) && !it.equals("REJECT", ignoreCase = true)
            }
            if (fbActive != null) {
                var (fh, fl) = probeDualOrigin(restPort, restSecret, fbActive)
                if (engine.isPaused()) {
                    onStatusUpdate("paused")
                    return
                }
                if (fh != DualHealth.FULL_HEALTHY) {
                    if (retryRecheckDelayMs > 0L) {
                        delay(retryRecheckDelayMs)
                    }
                    if (engine.isPaused()) {
                        onStatusUpdate("paused")
                        return
                    }
                    val recheck = probeDualOrigin(restPort, restSecret, fbActive)
                    fh = recheck.first
                    fl = recheck.second
                }
                engine.recordProbeResult(fbActive, fh, fl, nowMs)
                fallbackHealth = fh

                if (fh == DualHealth.FAILED) {
                    val fbBackups = fbInfo.second
                        .map { it.trim() }
                        .filter {
                            it.isNotEmpty() &&
                                it != fbActive &&
                                it != fallbackPoolName &&
                                !it.equals("DIRECT", ignoreCase = true) &&
                                !it.equals("REJECT", ignoreCase = true) &&
                                !it.equals("REJECT-DROP", ignoreCase = true) &&
                                !it.equals("PASS", ignoreCase = true)
                        }
                        .distinct()
                        .take(MAX_CANDIDATE_PROBES)
                        .map { cand ->
                            val (ch, cl) = probeDualOrigin(restPort, restSecret, cand)
                            engine.recordProbeResult(cand, ch, cl, nowMs)
                            Triple(cand, ch, cl)
                        }
                    val bestFbBackup = fbBackups
                        .filter { it.second != DualHealth.FAILED }
                        .minByOrNull { (_, h, lat) ->
                            val bias = if (h == DualHealth.FULL_HEALTHY) 0.0 else 500.0
                            (lat ?: 9999.0) + bias
                        }
                    if (bestFbBackup != null && !engine.isPaused()) {
                        if (switchGroupNode(restPort, restSecret, fallbackPoolName, bestFbBackup.first)) {
                            val closed = closeConnectionsMatchingNode(
                                restPort = restPort,
                                restSecret = restSecret,
                                oldNodeName = fbActive,
                                keepNodeName = bestFbBackup.first,
                            )
                            fallbackHealth = bestFbBackup.second
                            onLog(
                                "WATCHDOG",
                                "CrossPoolEscalate fallback pool [$fallbackPoolName] switched: $fbActive -> ${bestFbBackup.first} (closed $closed stale connection(s))",
                            )
                        }
                    }
                }
            }
        }

        runCatching {
            maybeUnfixPreaccelFallbackGroup(
                restPort = restPort,
                restSecret = restSecret,
                activeHealth = fallbackHealth,
                nowMs = nowMs,
            )
        }

        if (engine.isPaused()) {
            onStatusUpdate("paused")
            return
        }

        val sampledPrimary = ArrayList<Triple<String, DualHealth, Double?>>()
        val candidatesToProbe = sampleEscalatedPrimaryCandidates(
            mainGroupName = mainGroupName,
            primaryCandidates = primaryCandidates,
            limit = DualOriginWatchdogEngine.CROSS_POOL_PRIMARY_PROBE_CAP,
        )
        for (cand in candidatesToProbe) {
            if (engine.isPaused()) {
                onStatusUpdate("paused")
                return
            }
            val (ch, cl) = probeDualOrigin(restPort, restSecret, cand)
            sampledPrimary.add(Triple(cand, ch, cl))
        }

        // Check pause gate strictly BEFORE mutating or clearing escalatedGroupFallback state.
        if (engine.isPaused()) {
            onStatusUpdate("paused")
            return
        }

        val bestGreenThisRound = sampledPrimary
            .filter { it.second == DualHealth.FULL_HEALTHY }
            .minByOrNull { (_, _, lat) -> lat ?: 9999.0 }
            ?.first

        val recoverTarget = engine.recordEscalatedPrimaryRecoveryCheck(
            mainGroupName = mainGroupName,
            probedPrimaryCandidates = sampledPrimary,
            nowMs = nowMs,
        )
        if (recoverTarget != null) {
            if (engine.isPaused()) {
                engine.markGroupEscalated(mainGroupName, fallbackPoolName)
                onStatusUpdate("paused")
                return
            }
            val switchedBack = switchGroupNode(restPort, restSecret, mainGroupName, recoverTarget)
            if (switchedBack) {
                clearEscalatedGroupCursors(mainGroupName)
                // GRACEFUL_NEW_ONLY: intentionally keep existing fallback pool connections alive
                onLog(
                    "WATCHDOG",
                    "CrossPoolEscalate smoothly returned [$mainGroupName]: [$fallbackPoolName] -> $recoverTarget (primary FULL_HEALTHY for ${DualOriginWatchdogEngine.CROSS_POOL_RECOVERY_STREAK_REQUIRED} consecutive rounds; kept existing connections)",
                )
                onActiveNodeSwitched(recoverTarget)
                onStatusUpdate("cross_pool_returned:$recoverTarget")
                return
            } else {
                engine.markGroupEscalated(mainGroupName, fallbackPoolName)
                onLog(
                    "WATCHDOG",
                    "CrossPoolEscalate return PUT failed for [$mainGroupName] -> $recoverTarget; staying on [$fallbackPoolName]",
                )
            }
        } else {
            val key = mainGroupName.trim()
            synchronized(cursorLock) {
                if (bestGreenThisRound != null && engine.getPrimaryRecoveryStreak(key) > 0) {
                    escalatedConfirmCandidateByGroup[key] = bestGreenThisRound
                } else {
                    escalatedConfirmCandidateByGroup.remove(key)
                }
            }
        }

        val periodLabel = if (engine.currentIntervalMs() == DualOriginWatchdogEngine.SCREEN_OFF_INTERVAL_MS) "120s" else "25s"
        onStatusUpdate("cross_pool_escalated:$fallbackPoolName ($periodLabel)")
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
        val nextRelay = selectNextPreaccelRelayCandidate(
            currentNow = currentRelay,
            allMembers = fallbackInfo.second,
            isInhibited = { cand -> engine.isRelayInhibited(cand, nowMs) },
        ) ?: return null

        // Quick single-hop domestic 204 comparison to diagnose "single-hop 204 false-green but E2E blackhole"
        val singleHopDelayMs = if (currentRelay.isNotEmpty() && !currentRelay.equals("DIRECT", ignoreCase = true) && !currentRelay.equals("REJECT", ignoreCase = true)) {
            probeSingleOrigin(
                restPort = restPort,
                restSecret = restSecret,
                nodeName = currentRelay,
                url = ConfigCompiler.DEFAULT_DOMESTIC_204_PRIMARY,
                timeoutMs = PREACCEL_SINGLE_HOP_PROBE_TIMEOUT_MS,
            )
        } else {
            null
        }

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
        resetPreaccelUnfixLogThrottle()
        val inhibitMs = engine.recordRelayInhibition(currentRelay, nowMs)
        val inhibitStage = engine.getRelayInhibitStage(currentRelay)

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
        val falseGreenNote = if (singleHopDelayMs != null) {
            "single-hop 204 false-green (${singleHopDelayMs}ms) but E2E blackhole; "
        } else {
            ""
        }
        val inhibitNote = if (inhibitMs > 0L) {
            "return-inhibited stage $inhibitStage for ${inhibitMs / 60_000L}m"
        } else {
            "no return inhibition"
        }
        onLog(
            "WATCHDOG",
            "PreAccel failover [${ConfigCompiler.PREACCEL_FALLBACK_GROUP}]: $currentRelay -> $nextRelay (${falseGreenNote}$inhibitNote, closed $closed stale connection(s))",
        )
        return nextRelay
    }

    /**
     * Automatically unfix [ConfigCompiler.PREACCEL_FALLBACK_GROUP] via `DELETE /proxies/<group>`
     * after [PREACCEL_UNFIX_DELAY_MS] and at least [PREACCEL_UNFIX_HEALTHY_STREAK] consecutive
     * full-healthy probe cycles so Mihomo resumes automatic primary-relay priority selection.
     * Blocks premature `DELETE` snap-back while the primary relay remains inside its stepped
     * return-inhibition window (`20m -> 60m -> 180m`).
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
        val fallbackInfo = withContext(Dispatchers.IO) {
            fetchProxyGroup(restPort, restSecret, ConfigCompiler.PREACCEL_FALLBACK_GROUP)
        }
        val primaryRelay = fallbackInfo?.second?.let { selectPrimaryPreaccelRelay(it) }
        if (fallbackInfo == null || primaryRelay == null) {
            val shouldLogFailClosed = lastPreaccelFailClosedLogAtMs <= 0L ||
                nowMs < lastPreaccelFailClosedLogAtMs ||
                (nowMs - lastPreaccelFailClosedLogAtMs) >= PREACCEL_INHIBIT_LOG_THROTTLE_MS
            if (shouldLogFailClosed) {
                lastPreaccelFailClosedLogAtMs = nowMs
                val reason = if (fallbackInfo == null) {
                    "failed to query fallback group state"
                } else {
                    "unable to verify primary relay identity"
                }
                onLog(
                    "WATCHDOG",
                    "PreAccel unfix deferred (fail-closed) for [${ConfigCompiler.PREACCEL_FALLBACK_GROUP}]: $reason",
                )
            }
            return false
        }
        if (engine.isRelayInhibited(primaryRelay, nowMs)) {
            val stage = engine.getRelayInhibitStage(primaryRelay)
            val shouldLog = lastPreaccelInhibitLogAtMs <= 0L ||
                lastPreaccelInhibitLogRelay != primaryRelay ||
                lastPreaccelInhibitLogStage != stage ||
                nowMs < lastPreaccelInhibitLogAtMs ||
                (nowMs - lastPreaccelInhibitLogAtMs) >= PREACCEL_INHIBIT_LOG_THROTTLE_MS
            if (shouldLog) {
                val remainSec = engine.getRelayInhibitRemainingSec(primaryRelay, nowMs)
                lastPreaccelInhibitLogAtMs = nowMs
                lastPreaccelInhibitLogRelay = primaryRelay
                lastPreaccelInhibitLogStage = stage
                onLog(
                    "WATCHDOG",
                    "PreAccel unfix deferred for [${ConfigCompiler.PREACCEL_FALLBACK_GROUP}]: primary relay [$primaryRelay] return-inhibited (${remainSec}s remaining)",
                )
            }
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
            resetPreaccelUnfixLogThrottle()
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

    private fun probeSingleOrigin(
        restPort: Int,
        restSecret: String,
        nodeName: String,
        url: String,
        timeoutMs: Int = DEFAULT_SINGLE_ORIGIN_TIMEOUT_MS,
    ): Int? {
        val encNode = URLEncoder.encode(nodeName, "UTF-8").replace("+", "%20")
        val encUrl = URLEncoder.encode(url, "UTF-8")
        val req = Request.Builder()
            .url("http://127.0.0.1:$restPort/proxies/$encNode/delay?url=$encUrl&timeout=$timeoutMs")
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
        const val PREACCEL_INHIBIT_LOG_THROTTLE_MS = 300_000L
        const val DEFAULT_SINGLE_ORIGIN_TIMEOUT_MS = 3_500
        const val PREACCEL_SINGLE_HOP_PROBE_TIMEOUT_MS = 1_500

        private fun defaultWatchdogHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(3500, TimeUnit.MILLISECONDS)
            .readTimeout(4500, TimeUnit.MILLISECONDS)
            .build()
    }
}
