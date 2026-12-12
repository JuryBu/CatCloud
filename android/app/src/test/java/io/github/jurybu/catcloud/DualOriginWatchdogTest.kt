package io.github.jurybu.catcloud

import io.github.jurybu.catcloud.engine.ConfigCompiler
import io.github.jurybu.catcloud.vpn.ActiveConnectionInfo
import io.github.jurybu.catcloud.vpn.DualHealth
import io.github.jurybu.catcloud.vpn.DualOriginWatchdogEngine
import io.github.jurybu.catcloud.vpn.DualOriginWatchdogRunner
import io.github.jurybu.catcloud.vpn.WatchdogSwitchMode
import io.github.jurybu.catcloud.vpn.isPreaccelDegradedDirectChain
import io.github.jurybu.catcloud.vpn.selectConnectionIdsMatchingNode
import io.github.jurybu.catcloud.vpn.selectDegradedPreaccelDirectConnectionIds
import io.github.jurybu.catcloud.vpn.selectNextPreaccelRelayCandidate
import io.github.jurybu.catcloud.vpn.selectPreaccelFailoverConnectionIds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DualOriginWatchdogTest {

    @Test
    fun fullDownTriggersForceCloseSwitchOnSecondRoundAndEntersAllDeadBackoffWhenNoCandidate() {
        val engine = DualOriginWatchdogEngine()
        val t0 = 1_000_000L

        // Round 1 full-down: hold (streak = 1)
        val d1 = engine.onActiveNodeChecked(
            activeNode = "n1",
            activeHealth = DualHealth.FAILED,
            activeLatencyMs = null,
            candidatesWithHealth = listOf(Triple("n2", DualHealth.FULL_HEALTHY, 60.0)),
            nowMs = t0,
        )
        assertEquals(WatchdogSwitchMode.NONE, d1.switchMode)

        // Round 2 full-down: switch immediately with FORCE_CLOSE_OLD
        val d2 = engine.onActiveNodeChecked(
            activeNode = "n1",
            activeHealth = DualHealth.FAILED,
            activeLatencyMs = null,
            candidatesWithHealth = listOf(Triple("n2", DualHealth.FULL_HEALTHY, 65.0)),
            nowMs = t0 + 25_000L,
        )
        assertEquals(WatchdogSwitchMode.FORCE_CLOSE_OLD, d2.switchMode)
        assertEquals("n2", d2.targetNode)

        // All candidates failed for 2 rounds -> enter 180s all-dead backoff
        val engine2 = DualOriginWatchdogEngine()
        engine2.onActiveNodeChecked("n1", DualHealth.FAILED, null, listOf(Triple("n2", DualHealth.FAILED, null)), t0)
        val dAllDead = engine2.onActiveNodeChecked("n1", DualHealth.FAILED, null, listOf(Triple("n2", DualHealth.FAILED, null)), t0 + 25_000L)
        assertTrue(dAllDead.enteredAllDeadBackoff)
        assertTrue(engine2.isInAllDeadBackoff(t0 + 25_000L + 179_000L))
        assertFalse(engine2.isInAllDeadBackoff(t0 + 25_000L + 181_000L))
    }

    @Test
    fun halfDeadRequires4RoundsAndOnlySwitchesGracefullyToFullHealthyCandidate() {
        val engine = DualOriginWatchdogEngine()
        val t0 = 2_000_000L

        // Rounds 1..3 degraded (1/2) -> never switch yet
        for (i in 0 until 3) {
            val d = engine.onActiveNodeChecked(
                activeNode = "n1",
                activeHealth = DualHealth.DEGRADED,
                activeLatencyMs = 150.0,
                candidatesWithHealth = listOf(Triple("n2", DualHealth.FULL_HEALTHY, 55.0)),
                nowMs = t0 + i * 25_000L,
            )
            assertEquals(WatchdogSwitchMode.NONE, d.switchMode)
        }

        // Round 4 degraded when candidate is ONLY degraded (1/2) -> must NOT switch
        val dNoFullGreen = engine.onActiveNodeChecked(
            activeNode = "n1",
            activeHealth = DualHealth.DEGRADED,
            activeLatencyMs = 155.0,
            candidatesWithHealth = listOf(Triple("n2", DualHealth.DEGRADED, 50.0)),
            nowMs = t0 + 75_000L,
        )
        assertEquals(WatchdogSwitchMode.NONE, dNoFullGreen.switchMode)

        // Next round with a 2/2 FULL_HEALTHY candidate -> smooth GRACEFUL_NEW_ONLY switch (keep old connections!)
        val dGraceful = engine.onActiveNodeChecked(
            activeNode = "n1",
            activeHealth = DualHealth.DEGRADED,
            activeLatencyMs = 160.0,
            candidatesWithHealth = listOf(Triple("n3", DualHealth.FULL_HEALTHY, 52.0)),
            nowMs = t0 + 100_000L,
        )
        assertEquals(WatchdogSwitchMode.GRACEFUL_NEW_ONLY, dGraceful.switchMode)
        assertEquals("n3", dGraceful.targetNode)
    }

    @Test
    fun ewmaSmoothingExponentialBackoffLadderAndTwoStreakProbationRecovery() {
        val engine = DualOriginWatchdogEngine()
        val t0 = 5_000_000L

        // EWMA alpha = 0.35
        engine.recordProbeResult("n1", DualHealth.FULL_HEALTHY, 100.0, t0)
        assertEquals(100.0, engine.getNodeHealth("n1")!!.ewmaLatencyMs!!, 1e-6)
        engine.recordProbeResult("n1", DualHealth.FULL_HEALTHY, 200.0, t0 + 25_000L)
        assertEquals(135.0, engine.getNodeHealth("n1")!!.ewmaLatencyMs!!, 1e-6)

        // Failure 1 -> stage 1, 60s cooldown, penalty 160
        engine.recordProbeResult("n1", DualHealth.FAILED, null, t0 + 50_000L)
        val h1 = engine.getNodeHealth("n1")!!
        assertEquals(1, h1.backoffStage)
        assertEquals(160.0, h1.penaltyScore, 1e-6)
        assertTrue(h1.isInCooldown(t0 + 50_000L + 59_000L))
        assertFalse(h1.isInCooldown(t0 + 50_000L + 60_000L))

        // Re-fail inside active cooldown holds stage 1
        engine.recordProbeResult("n1", DualHealth.FAILED, null, t0 + 75_000L)
        assertEquals(1, engine.getNodeHealth("n1")!!.backoffStage)

        // Fail after cooldown -> stage 2 (180s, penalty 200)
        val tStage2 = t0 + 140_000L
        engine.recordProbeResult("n1", DualHealth.FAILED, null, tStage2)
        assertEquals(2, engine.getNodeHealth("n1")!!.backoffStage)
        assertEquals(200.0, engine.getNodeHealth("n1")!!.penaltyScore, 1e-6)
        assertTrue(engine.getNodeHealth("n1")!!.isInCooldown(tStage2 + 179_000L))

        // Fail after stage 2 -> stage 3 (600s, penalty 240)
        val tStage3 = tStage2 + 190_000L
        engine.recordProbeResult("n1", DualHealth.FAILED, null, tStage3)
        assertEquals(3, engine.getNodeHealth("n1")!!.backoffStage)
        assertEquals(240.0, engine.getNodeHealth("n1")!!.penaltyScore, 1e-6)
        assertTrue(engine.getNodeHealth("n1")!!.isInCooldown(tStage3 + 599_000L))

        // 1st FullHealthy after cooldown -> streak = 1, still penalized
        val tRec1 = tStage3 + 605_000L
        engine.recordProbeResult("n1", DualHealth.FULL_HEALTHY, 75.0, tRec1)
        assertEquals(1, engine.getNodeHealth("n1")!!.recoveryStreak)
        assertEquals(3, engine.getNodeHealth("n1")!!.backoffStage)

        // 2nd consecutive FullHealthy -> exits cooldown into half-penalty probation (120.0)
        val tRec2 = tRec1 + 65_000L
        engine.recordProbeResult("n1", DualHealth.FULL_HEALTHY, 70.0, tRec2)
        val hProb = engine.getNodeHealth("n1")!!
        assertEquals(0, hProb.backoffStage)
        assertEquals(1, hProb.probationRemaining)
        assertEquals(120.0, hProb.penaltyScore, 1e-6)
        assertEquals("probation", hProb.statusLabel(tRec2))

        // 3rd FullHealthy clears probation completely to 0.0
        val tRec3 = tRec2 + 65_000L
        engine.recordProbeResult("n1", DualHealth.FULL_HEALTHY, 65.0, tRec3)
        val hClean = engine.getNodeHealth("n1")!!
        assertEquals(0, hClean.probationRemaining)
        assertEquals(0.0, hClean.penaltyScore, 1e-6)
        assertEquals("healthy", hClean.statusLabel(tRec3))
    }

    @Test
    fun screenOffIntervalAndSpeedTestPauseBehavior() {
        val engine = DualOriginWatchdogEngine()
        assertEquals(25_000L, engine.currentIntervalMs())
        engine.setScreenOff(true)
        assertEquals(120_000L, engine.currentIntervalMs())
        engine.setScreenOff(false)
        assertEquals(25_000L, engine.currentIntervalMs())

        assertTrue(engine.shouldRunProbeTick(1000L))
        engine.setPausedBySpeedTest(true)
        assertTrue(engine.isPaused())
        assertFalse(engine.shouldRunProbeTick(1000L))
        engine.setPausedBySpeedTest(false)
        assertFalse(engine.isPaused())
        assertTrue(engine.shouldRunProbeTick(1000L))
        engine.setPaused(true)
        assertTrue(engine.isPaused())
        assertFalse(engine.shouldRunProbeTick(1000L))
        engine.setPaused(false)
        assertTrue(engine.shouldRunProbeTick(1000L))
        engine.setNetworkAvailable(false)
        assertFalse(engine.shouldRunProbeTick(1000L))
    }

    @Test
    fun singleNodeModeNeverSwitches() {
        val engine = DualOriginWatchdogEngine()
        val t0 = 9_000_000L
        val candidates = listOf(Triple("n2", DualHealth.FULL_HEALTHY, 40.0))

        for (i in 0 until 5) {
            val dFail = engine.onActiveNodeChecked(
                activeNode = "n1",
                activeHealth = DualHealth.FAILED,
                activeLatencyMs = null,
                candidatesWithHealth = candidates,
                nowMs = t0 + i * 25_000L,
                allowSwitch = false,
            )
            assertEquals(WatchdogSwitchMode.NONE, dFail.switchMode)
            assertEquals("single_node_readonly", dFail.reason)
        }
        assertEquals(DualHealth.FAILED, engine.getNodeHealth("n1")!!.lastHealth)

        for (i in 0 until 5) {
            val dDeg = engine.onActiveNodeChecked(
                activeNode = "n1",
                activeHealth = DualHealth.DEGRADED,
                activeLatencyMs = 120.0,
                candidatesWithHealth = candidates,
                nowMs = t0 + 200_000L + i * 25_000L,
                allowSwitch = false,
            )
            assertEquals(WatchdogSwitchMode.NONE, dDeg.switchMode)
            assertEquals("single_node_readonly", dDeg.reason)
        }
        assertEquals(DualHealth.DEGRADED, engine.getNodeHealth("n1")!!.lastHealth)
    }

    @Test
    fun antiPingPongCooldownProtectsSwitchedOutNode() {
        val engine = DualOriginWatchdogEngine()
        val t0 = 12_000_000L

        // n1 degrades for 4 rounds and gracefully switches to n2 -> n1 enters 60s anti-pingpong window
        for (i in 0 until 3) {
            val d = engine.onActiveNodeChecked(
                activeNode = "n1",
                activeHealth = DualHealth.DEGRADED,
                activeLatencyMs = 100.0,
                candidatesWithHealth = listOf(Triple("n2", DualHealth.FULL_HEALTHY, 50.0)),
                nowMs = t0 + i * 5_000L,
            )
            assertEquals(WatchdogSwitchMode.NONE, d.switchMode)
        }
        val tSwitch = t0 + 15_000L
        val dSwitch = engine.onActiveNodeChecked(
            activeNode = "n1",
            activeHealth = DualHealth.DEGRADED,
            activeLatencyMs = 100.0,
            candidatesWithHealth = listOf(Triple("n2", DualHealth.FULL_HEALTHY, 50.0)),
            nowMs = tSwitch,
        )
        assertEquals(WatchdogSwitchMode.GRACEFUL_NEW_ONLY, dSwitch.switchMode)
        assertEquals("n2", dSwitch.targetNode)

        // Within 60s of switching out n1, n2 fails 2 rounds; n1 is faster (30ms) than n3 (90ms),
        // yet anti-pingpong protection MUST pick n3 instead of bouncing back to n1.
        engine.onActiveNodeChecked(
            activeNode = "n2",
            activeHealth = DualHealth.FAILED,
            activeLatencyMs = null,
            candidatesWithHealth = listOf(
                Triple("n1", DualHealth.FULL_HEALTHY, 30.0),
                Triple("n3", DualHealth.FULL_HEALTHY, 90.0),
            ),
            nowMs = tSwitch + 10_000L,
        )
        val dAvoidPingPong = engine.onActiveNodeChecked(
            activeNode = "n2",
            activeHealth = DualHealth.FAILED,
            activeLatencyMs = null,
            candidatesWithHealth = listOf(
                Triple("n1", DualHealth.FULL_HEALTHY, 30.0),
                Triple("n3", DualHealth.FULL_HEALTHY, 90.0),
            ),
            nowMs = tSwitch + 20_000L,
        )
        assertEquals(WatchdogSwitchMode.FORCE_CLOSE_OLD, dAvoidPingPong.switchMode)
        assertEquals("n3", dAvoidPingPong.targetNode)

        // When ONLY the anti-pingpong node is healthy, fallback still allows switching rather than blackholing
        engine.onActiveNodeChecked(
            activeNode = "n3",
            activeHealth = DualHealth.FAILED,
            activeLatencyMs = null,
            candidatesWithHealth = listOf(Triple("n1", DualHealth.FULL_HEALTHY, 35.0)),
            nowMs = tSwitch + 25_000L,
        )
        val dFallback = engine.onActiveNodeChecked(
            activeNode = "n3",
            activeHealth = DualHealth.FAILED,
            activeLatencyMs = null,
            candidatesWithHealth = listOf(Triple("n1", DualHealth.FULL_HEALTHY, 35.0)),
            nowMs = tSwitch + 30_000L,
        )
        assertEquals(WatchdogSwitchMode.FORCE_CLOSE_OLD, dFallback.switchMode)
        assertEquals("n1", dFallback.targetNode)
    }

    @Test
    fun preaccelDegradedDirectChainAndSelectiveConnectionDrainingProtectOrdinaryDirect() {
        // Positive cases: overseas tunnels trapped on degraded DIRECT via global pre-accel groups
        assertTrue(
            isPreaccelDegradedDirectChain(
                listOf("DIRECT", ConfigCompiler.PREACCEL_FALLBACK_GROUP, ConfigCompiler.PREACCEL_SELECT_GROUP, "JP-01")
            )
        )
        assertTrue(
            isPreaccelDegradedDirectChain(
                listOf("direct", ConfigCompiler.PREACCEL_SELECT_GROUP)
            )
        )
        assertTrue(
            DualOriginWatchdogEngine.isPreaccelDegradedDirectChain(
                listOf("DIRECT", ConfigCompiler.PREACCEL_FALLBACK_GROUP)
            )
        )

        // Negative cases: ordinary domestic DIRECT & healthy relay tunnels MUST NEVER match
        assertFalse(isPreaccelDegradedDirectChain(listOf("DIRECT")))
        assertFalse(isPreaccelDegradedDirectChain(listOf("DIRECT", "Match")))
        assertFalse(isPreaccelDegradedDirectChain(listOf("DIRECT", "国内直连")))
        assertFalse(
            isPreaccelDegradedDirectChain(
                listOf("DemoRelay-A", ConfigCompiler.PREACCEL_FALLBACK_GROUP, ConfigCompiler.PREACCEL_SELECT_GROUP, "JP-01")
            )
        )
        assertFalse(isPreaccelDegradedDirectChain(emptyList()))

        // Selective connection draining only closes stale failed-node tunnels, preserving WeChat/QQ DIRECT & new node
        val activeConns = listOf(
            ActiveConnectionInfo("c-wechat", listOf("DIRECT")),
            ActiveConnectionInfo("c-qq", listOf("DIRECT", "Match")),
            ActiveConnectionInfo("c-old-node", listOf("Node-Old", "MainGroup")),
            ActiveConnectionInfo("c-new-node", listOf("Node-New", "MainGroup")),
            ActiveConnectionInfo(
                "c-degraded-preaccel",
                listOf("DIRECT", ConfigCompiler.PREACCEL_FALLBACK_GROUP, ConfigCompiler.PREACCEL_SELECT_GROUP, "Node-New"),
            ),
        )
        assertEquals(
            listOf("c-old-node"),
            selectConnectionIdsMatchingNode(activeConns, oldNodeName = "Node-Old", keepNodeName = "Node-New"),
        )
        assertEquals(
            emptyList<String>(),
            selectConnectionIdsMatchingNode(activeConns, oldNodeName = "DIRECT"),
        )
        assertEquals(
            listOf("c-degraded-preaccel"),
            selectDegradedPreaccelDirectConnectionIds(activeConns),
        )
    }

    @Test
    fun preaccelFailoverTriggersOnFullDownInSingleNodeModeAndRespectsManualPinAndToggle() {
        val t0 = 20_000_000L

        // 1. PreAccel armed in single-node mode (`allowSwitch = false`): 0/2 triggers failover
        val armed = DualOriginWatchdogEngine(
            preaccelEnabled = true,
            preaccelAutoFailover = true,
            preaccelManualPinned = false,
        )
        assertTrue(armed.isPreaccelFailoverArmed())

        // Half-dead (1/2) must NOT trigger preaccel failover
        val dDeg = armed.onActiveNodeChecked("n1", DualHealth.DEGRADED, 120.0, emptyList(), t0, allowSwitch = false)
        assertEquals(WatchdogSwitchMode.NONE, dDeg.switchMode)
        assertFalse(dDeg.triggerPreaccelFailover)

        // Full-dead (0/2) triggers preaccel failover even when allowSwitch == false
        val dFail1 = armed.onActiveNodeChecked("n1", DualHealth.FAILED, null, emptyList(), t0 + 25_000L, allowSwitch = false)
        assertEquals(WatchdogSwitchMode.NONE, dFail1.switchMode)
        assertTrue(dFail1.triggerPreaccelFailover)
        assertEquals("single_node_preaccel_failover", dFail1.reason)

        // Inside 60s cooldown window: does not spam repeated failover triggers
        val dFailCooldown = armed.onActiveNodeChecked("n1", DualHealth.FAILED, null, emptyList(), t0 + 50_000L, allowSwitch = false)
        assertFalse(dFailCooldown.triggerPreaccelFailover)

        // Recovery clears cooldown so subsequent outage triggers promptly again
        val dRecovered = armed.onActiveNodeChecked("n1", DualHealth.FULL_HEALTHY, 65.0, emptyList(), t0 + 60_000L, allowSwitch = false)
        assertFalse(dRecovered.triggerPreaccelFailover)
        val dFailAgain = armed.onActiveNodeChecked("n1", DualHealth.FAILED, null, emptyList(), t0 + 85_000L, allowSwitch = false)
        assertTrue(dFailAgain.triggerPreaccelFailover)

        // 2. Negative cases: disabled, autoFailover=false, or manually pinned MUST NOT trigger
        val disabled = DualOriginWatchdogEngine(preaccelEnabled = false, preaccelAutoFailover = true, preaccelManualPinned = false)
        assertFalse(disabled.onActiveNodeChecked("n1", DualHealth.FAILED, null, emptyList(), t0, allowSwitch = false).triggerPreaccelFailover)

        val noAuto = DualOriginWatchdogEngine(preaccelEnabled = true, preaccelAutoFailover = false, preaccelManualPinned = false)
        assertFalse(noAuto.onActiveNodeChecked("n1", DualHealth.FAILED, null, emptyList(), t0, allowSwitch = false).triggerPreaccelFailover)

        val pinned = DualOriginWatchdogEngine(preaccelEnabled = true, preaccelAutoFailover = true, preaccelManualPinned = true)
        assertFalse(pinned.onActiveNodeChecked("n1", DualHealth.FAILED, null, emptyList(), t0, allowSwitch = false).triggerPreaccelFailover)

        // Dynamic runtime update disarms immediately
        armed.updatePreaccelConfig(enabled = true, autoFailover = true, manualPinned = true)
        assertFalse(armed.isPreaccelFailoverArmed())
        assertFalse(armed.onActiveNodeChecked("n1", DualHealth.FAILED, null, emptyList(), t0 + 300_000L, allowSwitch = false).triggerPreaccelFailover)

        // 3. Multi-node mode: first full-down round triggers preaccel failover before switching business node
        val multiArmed = DualOriginWatchdogEngine(preaccelEnabled = true, preaccelAutoFailover = true, preaccelManualPinned = false)
        val dMulti1 = multiArmed.onActiveNodeChecked(
            activeNode = "n1",
            activeHealth = DualHealth.FAILED,
            activeLatencyMs = null,
            candidatesWithHealth = listOf(Triple("n2", DualHealth.FULL_HEALTHY, 70.0)),
            nowMs = t0,
            allowSwitch = true,
        )
        assertEquals(WatchdogSwitchMode.NONE, dMulti1.switchMode)
        assertTrue(dMulti1.triggerPreaccelFailover)
    }

    @Test
    fun preaccelFallbackCandidateSelectionAndConnectionDrainProtectOrdinaryDirect() {
        val members = listOf("Relay-A", "Relay-B", "DIRECT")
        assertEquals("Relay-B", selectNextPreaccelRelayCandidate("Relay-A", members))
        assertEquals("Relay-A", selectNextPreaccelRelayCandidate("Relay-B", members))
        assertEquals("Relay-A", selectNextPreaccelRelayCandidate("DIRECT", members))

        // Single real relay + DIRECT MUST return null (never PUT-pin Fallback group to DIRECT!)
        assertNull(selectNextPreaccelRelayCandidate("Relay-A", listOf("Relay-A", "DIRECT")))

        // Ignores nested/control group names & REJECT and never returns DIRECT
        val withMeta = listOf(ConfigCompiler.PREACCEL_LB_GROUP, "Relay-A", "REJECT", "DIRECT")
        assertNull(selectNextPreaccelRelayCandidate("Relay-A", withMeta))
        assertEquals("Relay-A", selectNextPreaccelRelayCandidate("DIRECT", withMeta))
        assertNull(selectNextPreaccelRelayCandidate("DIRECT", listOf("DIRECT")))

        // Connection draining closes failed relay tunnels & stuck activeNode preaccel tunnels,
        // while protecting ordinary domestic DIRECT traffic and already-migrated Relay-B tunnels.
        val conns = listOf(
            ActiveConnectionInfo("c-wechat", listOf("DIRECT")),
            ActiveConnectionInfo("c-qq", listOf("DIRECT", "Match")),
            ActiveConnectionInfo("c-stale-relay-a", listOf("Relay-A", ConfigCompiler.PREACCEL_FALLBACK_GROUP, ConfigCompiler.PREACCEL_SELECT_GROUP, "Node-TW")),
            ActiveConnectionInfo("c-new-relay-b", listOf("Relay-B", ConfigCompiler.PREACCEL_FALLBACK_GROUP, ConfigCompiler.PREACCEL_SELECT_GROUP, "Node-TW")),
        )
        assertEquals(
            listOf("c-stale-relay-a"),
            selectPreaccelFailoverConnectionIds(
                connections = conns,
                oldRelayName = "Relay-A",
                newRelayName = "Relay-B",
                activeNodeName = "Node-TW",
            ),
        )
    }

    @Test
    fun preaccelDualRelayFailoverUnfixesFallbackGroupViaDeleteAfterHealthyCooldown() = runBlocking {
        val requests = ArrayList<Triple<String, String, String?>>()
        val mockClient = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val segs = req.url.pathSegments
                val auth = req.header("Authorization")
                requests.add(Triple(req.method, req.url.encodedPath, auth))
                val (code, body) = when {
                    req.method == "GET" && segs == listOf("proxies", ConfigCompiler.PREACCEL_SELECT_GROUP) ->
                        200 to """{"now":"${ConfigCompiler.PREACCEL_FALLBACK_GROUP}","all":["${ConfigCompiler.PREACCEL_FALLBACK_GROUP}","Relay-A","Relay-B","DIRECT"]}"""
                    req.method == "GET" && segs == listOf("proxies", ConfigCompiler.PREACCEL_FALLBACK_GROUP) ->
                        200 to """{"now":"Relay-A","all":["Relay-A","Relay-B","DIRECT"]}"""
                    req.method == "PUT" && segs == listOf("proxies", ConfigCompiler.PREACCEL_FALLBACK_GROUP) ->
                        204 to ""
                    req.method == "DELETE" && segs == listOf("proxies", ConfigCompiler.PREACCEL_FALLBACK_GROUP) ->
                        204 to ""
                    req.method == "GET" && segs == listOf("connections") ->
                        200 to """{"connections":[]}"""
                    else -> 404 to """{"message":"not found"}"""
                }
                Response.Builder()
                    .request(req)
                    .protocol(Protocol.HTTP_1_1)
                    .code(code)
                    .message("Mock")
                    .body(body.toResponseBody("application/json".toMediaType()))
                    .build()
            }
            .build()

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val runner = DualOriginWatchdogRunner(
                scope = scope,
                onStatusUpdate = {},
                preaccelEnabled = true,
                preaccelAutoFailover = true,
                preaccelManualPinned = false,
                client = mockClient,
            )

            val t0 = 50_000_000L
            // 1. Failover PUTs Relay-B inside PREACCEL_FALLBACK_GROUP and records preaccelFixedAtMs
            val switched = runner.triggerPreaccelFailover(
                restPort = 29090,
                restSecret = "demo-secret",
                activeNode = "Node-TW",
                nowMs = t0,
            )
            assertEquals("Relay-B", switched)
            assertEquals(t0, runner.preaccelFixedAtMs)
            assertTrue(requests.any { it.first == "PUT" && it.third == "Bearer demo-secret" })

            // 2. Before 180s delay elapses, even >= 2 healthy streaks MUST NOT issue DELETE
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "demo-secret", DualHealth.FULL_HEALTHY, t0 + 30_000L))
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "demo-secret", DualHealth.FULL_HEALTHY, t0 + 60_000L))
            assertTrue(requests.none { it.first == "DELETE" })

            // 3. A degraded probe resets the healthy streak; first healthy probe after 180s waits for streak >= 2
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "demo-secret", DualHealth.DEGRADED, t0 + 185_000L))
            assertEquals(0, runner.preaccelPostFixHealthyStreak)
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "demo-secret", DualHealth.FULL_HEALTHY, t0 + 210_000L))
            assertEquals(1, runner.preaccelPostFixHealthyStreak)
            assertTrue(requests.none { it.first == "DELETE" })

            // 4. Second consecutive FULL_HEALTHY after >= 180s sends DELETE /proxies/<PREACCEL_FALLBACK_GROUP> and clears state
            assertTrue(runner.maybeUnfixPreaccelFallbackGroup(29090, "demo-secret", DualHealth.FULL_HEALTHY, t0 + 235_000L))
            assertEquals(0L, runner.preaccelFixedAtMs)
            assertEquals(0, runner.preaccelPostFixHealthyStreak)
            assertEquals(1, requests.count { it.first == "DELETE" && it.third == "Bearer demo-secret" })

            // 5. Subsequent healthy cycles do not repeat DELETE once unfixed
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "demo-secret", DualHealth.FULL_HEALTHY, t0 + 260_000L))
            assertEquals(1, requests.count { it.first == "DELETE" })

            // 6. Direct helper check for invalid / non-2xx responses
            assertFalse(runner.unfixProxyGroupViaController("NonExistentGroup", 29090, "demo-secret"))
            assertFalse(runner.unfixProxyGroupViaController(ConfigCompiler.PREACCEL_FALLBACK_GROUP, 0, ""))
        } finally {
            scope.cancel()
        }
    }
}
