package io.github.jurybu.catcloud

import io.github.jurybu.catcloud.engine.ConfigCompiler
import io.github.jurybu.catcloud.vpn.ActiveConnectionInfo
import io.github.jurybu.catcloud.vpn.CatCloudVpnService
import io.github.jurybu.catcloud.vpn.DualHealth
import io.github.jurybu.catcloud.vpn.DualOriginWatchdogEngine
import io.github.jurybu.catcloud.vpn.DualOriginWatchdogRunner
import io.github.jurybu.catcloud.vpn.WatchdogSwitchMode
import io.github.jurybu.catcloud.vpn.isPreaccelDegradedDirectChain
import io.github.jurybu.catcloud.vpn.selectChainRelaySwitchConnectionIds
import io.github.jurybu.catcloud.vpn.selectConnectionIdsMatchingNode
import io.github.jurybu.catcloud.vpn.selectDegradedPreaccelDirectConnectionIds
import io.github.jurybu.catcloud.vpn.selectNextPreaccelRelayCandidate
import io.github.jurybu.catcloud.vpn.selectPreaccelFailoverConnectionIds
import io.github.jurybu.catcloud.vpn.selectPrimaryPreaccelRelay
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
import okio.Buffer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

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

            // 4. Second consecutive FULL_HEALTHY at 235s is STILL blocked by stage-1 20m return inhibition on Relay-A
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "demo-secret", DualHealth.FULL_HEALTHY, t0 + 235_000L))
            assertTrue(requests.none { it.first == "DELETE" })

            // 5. Once the 20m return-inhibition window expires and active traffic stays FULL_HEALTHY (>= 2 streak),
            //    maybeUnfix sends DELETE /proxies/<PREACCEL_FALLBACK_GROUP> and clears state
            val tAfterInhibit = t0 + 20L * 60_000L + 25_000L
            assertTrue(runner.maybeUnfixPreaccelFallbackGroup(29090, "demo-secret", DualHealth.FULL_HEALTHY, tAfterInhibit))
            assertEquals(0L, runner.preaccelFixedAtMs)
            assertEquals(0, runner.preaccelPostFixHealthyStreak)
            assertEquals(1, requests.count { it.first == "DELETE" && it.third == "Bearer demo-secret" })

            // 6. Subsequent healthy cycles do not repeat DELETE once unfixed
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "demo-secret", DualHealth.FULL_HEALTHY, tAfterInhibit + 25_000L))
            assertEquals(1, requests.count { it.first == "DELETE" })

            // 7. Direct helper check for invalid / non-2xx responses
            assertFalse(runner.unfixProxyGroupViaController("NonExistentGroup", 29090, "demo-secret"))
            assertFalse(runner.unfixProxyGroupViaController(ConfigCompiler.PREACCEL_FALLBACK_GROUP, 0, ""))
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun yamlHeaderMetaParsesChainGroupsAndFallbackPoolWithin24LinesAndDegradesMalformedSilently() {
        val b64 = Base64.getEncoder()
        val chainGroupsB64 = b64.encodeToString(
            """["香港家宽前置池", "", "  ", null, "香港家宽前置池", "日本中继前置池"]""".toByteArray(Charsets.UTF_8)
        )
        val fallbackPoolB64 = b64.encodeToString(
            """{"🇹🇼 台湾多选组":"🛡️ 跨家真家宽兜底池","  ":"ignored","emptyVal":"","nullVal":null}""".toByteArray(Charsets.UTF_8)
        )

        // Place chain-groups at comment line 22 and fallback-pool at comment line 24 (beyond legacy 16-line limit)
        val headerLines = buildString {
            appendLine("# catcloud-tun-stack: mixed")
            appendLine("# catcloud-preaccel-enabled: true")
            for (i in 3..21) {
                appendLine("# filler-comment-line-$i")
            }
            appendLine("# catcloud-chain-groups: $chainGroupsB64")
            appendLine("# filler-comment-line-23")
            appendLine("# catcloud-fallback-pool: $fallbackPoolB64")
            appendLine("# catcloud-preaccel-pinned: true") // line 25 -> must be ignored beyond 24-line cap
            appendLine("mixed-port: 7890")
        }

        val meta = CatCloudVpnService.extractYamlHeaderMeta(headerLines)
        assertEquals("mixed", meta.tunStack)
        assertTrue(meta.preaccelEnabled)
        assertFalse(meta.preaccelManualPinned)
        assertEquals(listOf("香港家宽前置池", "日本中继前置池"), meta.chainGroups)
        assertEquals(mapOf("🇹🇼 台湾多选组" to "🛡️ 跨家真家宽兜底池"), meta.fallbackPoolMap)

        // Malformed Base64, wrong JSON root types, and empty payloads silently degrade to empty collections
        val malformedYaml = """
            # catcloud-chain-groups: !!!not-valid-base64!!!
            # catcloud-fallback-pool: ${b64.encodeToString("""["wrong-root-array"]""".toByteArray(Charsets.UTF_8))}
            port: 7890
        """.trimIndent()
        val malformedMeta = CatCloudVpnService.extractYamlHeaderMeta(malformedYaml)
        assertTrue(malformedMeta.chainGroups.isEmpty())
        assertTrue(malformedMeta.fallbackPoolMap.isEmpty())

        val wrongTypeYaml = """
            # catcloud-chain-groups: ${b64.encodeToString("""{"not":"an-array"}""".toByteArray(Charsets.UTF_8))}
            # catcloud-fallback-pool: %%%bad%%%
            port: 7890
        """.trimIndent()
        val wrongTypeMeta = CatCloudVpnService.extractYamlHeaderMeta(wrongTypeYaml)
        assertTrue(wrongTypeMeta.chainGroups.isEmpty())
        assertTrue(wrongTypeMeta.fallbackPoolMap.isEmpty())
    }

    @Test
    fun selectChainRelaySwitchConnectionIdsDrainsOldFrontAndDownstreamWhileProtectingDirectAndNewFront() {
        val conns = listOf(
            // Ordinary domestic DIRECT connections -> MUST be strictly protected
            ActiveConnectionInfo("c-wechat", listOf("DIRECT")),
            ActiveConnectionInfo("c-qq", listOf("DIRECT", "Match")),
            ActiveConnectionInfo("c-domestic-rule", listOf("DIRECT", "国内直连")),
            // Old front Inner carrier tunnels -> MUST drain
            ActiveConnectionInfo("c-inner-front", listOf("HK-Front-A", "香港家宽前置池")),
            ActiveConnectionInfo("c-direct-old-front", listOf("HK-Front-A")),
            // Downstream exit business connection traversing old front & chain group -> MUST drain
            ActiveConnectionInfo("c-exit-affected", listOf("HK-Front-A", "香港家宽前置池", "TW-Exit-01", "🇹🇼 台湾多选组")),
            // Degraded DIRECT inside chain group -> MUST drain
            ActiveConnectionInfo("c-chain-degraded-direct", listOf("DIRECT", "香港家宽前置池", "TW-Exit-01")),
            // Already migrated to new front -> MUST be protected
            ActiveConnectionInfo("c-new-front", listOf("HK-Front-B", "香港家宽前置池", "TW-Exit-01", "🇹🇼 台湾多选组")),
            // Unrelated business exit connection -> MUST be protected
            ActiveConnectionInfo("c-unrelated-jp", listOf("JP-Exit-01", "🇯🇵 日本组")),
        )

        val toClose = selectChainRelaySwitchConnectionIds(
            connectionsBeforeSwitch = conns,
            oldFrontNodeName = "HK-Front-A",
            newFrontNodeName = "HK-Front-B",
            chainGroupName = "香港家宽前置池",
        )
        assertEquals(
            listOf("c-inner-front", "c-direct-old-front", "c-exit-affected", "c-chain-degraded-direct"),
            toClose,
        )

        // Never kill ordinary DIRECT if oldFrontNodeName is DIRECT without chainGroupName
        assertEquals(
            emptyList<String>(),
            selectChainRelaySwitchConnectionIds(conns, "DIRECT", "HK-Front-B", ""),
        )
        // If oldFront == newFront (no actual switch), drain nothing
        assertEquals(
            emptyList<String>(),
            selectChainRelaySwitchConnectionIds(conns, "HK-Front-A", "HK-Front-A", "香港家宽前置池"),
        )
    }

    @Test
    fun preaccelRelayReturnInhibitionLadder20m60m180mBlocksEarlyUnfixAndRecoversAfterExpiry() = runBlocking {
        // 1. Engine stepped ladder unit checks: 20m -> 60m -> 180m -> 180m cap
        val engine = DualOriginWatchdogEngine()
        val base = 100_000_000L
        assertEquals(20L * 60_000L, engine.recordRelayInhibition("Relay-A", base))
        assertEquals(1, engine.getRelayInhibitStage("Relay-A"))
        assertTrue(engine.isRelayInhibited("Relay-A", base + 20L * 60_000L - 1L))
        assertFalse(engine.isRelayInhibited("Relay-A", base + 20L * 60_000L))

        val t2 = base + 25L * 60_000L
        assertEquals(60L * 60_000L, engine.recordRelayInhibition("Relay-A", t2))
        assertEquals(2, engine.getRelayInhibitStage("Relay-A"))
        assertTrue(engine.isRelayInhibited("Relay-A", t2 + 60L * 60_000L - 1L))
        assertFalse(engine.isRelayInhibited("Relay-A", t2 + 60L * 60_000L))

        val t3 = t2 + 65L * 60_000L
        assertEquals(180L * 60_000L, engine.recordRelayInhibition("Relay-A", t3))
        assertEquals(3, engine.getRelayInhibitStage("Relay-A"))
        assertTrue(engine.isRelayInhibited("Relay-A", t3 + 180L * 60_000L - 1L))
        assertFalse(engine.isRelayInhibited("Relay-A", t3 + 180L * 60_000L))

        // 4th strike caps at 180m
        assertEquals(180L * 60_000L, engine.recordRelayInhibition("Relay-A", t3 + 200L * 60_000L))
        assertEquals(3, engine.getRelayInhibitStage("Relay-A"))

        engine.clearRelayInhibition("Relay-A")
        assertFalse(engine.isRelayInhibited("Relay-A", t3 + 200L * 60_000L + 1_000L))
        assertEquals(0, engine.getRelayInhibitStage("Relay-A"))

        assertEquals(
            "Relay-A",
            selectPrimaryPreaccelRelay(listOf(ConfigCompiler.PREACCEL_LB_GROUP, "DIRECT", "Relay-A", "Relay-B")),
        )

        // 2. End-to-end runner test: false-green single-hop 204 logging + 20m -> 60m -> 180m unfix gating
        var deleteCount = 0
        val logs = CopyOnWriteArrayList<String>()
        val mockClient = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val segs = req.url.pathSegments
                val (code, body) = when {
                    req.method == "GET" && segs == listOf("proxies", ConfigCompiler.PREACCEL_SELECT_GROUP) ->
                        200 to """{"now":"${ConfigCompiler.PREACCEL_FALLBACK_GROUP}","all":["${ConfigCompiler.PREACCEL_FALLBACK_GROUP}","Relay-A","Relay-B","DIRECT"]}"""
                    req.method == "GET" && segs == listOf("proxies", ConfigCompiler.PREACCEL_FALLBACK_GROUP) ->
                        200 to """{"now":"Relay-A","all":["Relay-A","Relay-B","DIRECT"]}"""
                    // Simulate domestic single-hop 204 returning 200 OK (false-green while E2E is dead)
                    req.method == "GET" && segs == listOf("proxies", "Relay-A", "delay") ->
                        200 to """{"delay":32}"""
                    req.method == "PUT" && segs == listOf("proxies", ConfigCompiler.PREACCEL_FALLBACK_GROUP) ->
                        204 to ""
                    req.method == "DELETE" && segs == listOf("proxies", ConfigCompiler.PREACCEL_FALLBACK_GROUP) -> {
                        deleteCount++
                        204 to ""
                    }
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
                onLog = { _, msg -> logs.add(msg) },
                preaccelEnabled = true,
                preaccelAutoFailover = true,
                preaccelManualPinned = false,
                client = mockClient,
                retryRecheckDelayMs = 0L,
            )

            // Strike 1 -> 20m inhibition
            val s1 = 200_000_000L
            assertEquals("Relay-B", runner.triggerPreaccelFailover(29090, "sec", "Node-TW", s1))
            assertTrue(logs.any { it.contains("single-hop 204 false-green") && it.contains("stage 1 for 20m") })
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "sec", DualHealth.FULL_HEALTHY, s1 + 190_000L))
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "sec", DualHealth.FULL_HEALTHY, s1 + 20L * 60_000L - 1_000L))
            assertEquals(0, deleteCount)
            assertTrue(runner.maybeUnfixPreaccelFallbackGroup(29090, "sec", DualHealth.FULL_HEALTHY, s1 + 20L * 60_000L))
            assertEquals(1, deleteCount)

            // Strike 2 -> 60m inhibition
            val s2 = s1 + 25L * 60_000L
            assertEquals("Relay-B", runner.triggerPreaccelFailover(29090, "sec", "Node-TW", s2))
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "sec", DualHealth.FULL_HEALTHY, s2 + 200_000L))
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "sec", DualHealth.FULL_HEALTHY, s2 + 60L * 60_000L - 1_000L))
            assertEquals(1, deleteCount)
            assertTrue(runner.maybeUnfixPreaccelFallbackGroup(29090, "sec", DualHealth.FULL_HEALTHY, s2 + 60L * 60_000L))
            assertEquals(2, deleteCount)

            // Strike 3 -> 180m inhibition
            val s3 = s2 + 65L * 60_000L
            assertEquals("Relay-B", runner.triggerPreaccelFailover(29090, "sec", "Node-TW", s3))
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "sec", DualHealth.FULL_HEALTHY, s3 + 200_000L))
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "sec", DualHealth.FULL_HEALTHY, s3 + 180L * 60_000L - 1_000L))
            assertEquals(2, deleteCount)
            assertTrue(runner.maybeUnfixPreaccelFallbackGroup(29090, "sec", DualHealth.FULL_HEALTHY, s3 + 180L * 60_000L))
            assertEquals(3, deleteCount)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun chainFrontPrioritySelfHealFreezesConnectionsVerifiesReadbackAndSkipsDownstreamPenalty() = runBlocking {
        val chainGroup = "香港家宽前置池"
        val mainGroup = "🇹🇼 台湾多选组"
        var frontNow = "HK-Front-A"
        var simulateReadbackMismatch = false
        val events = CopyOnWriteArrayList<String>()
        val closedConnIds = CopyOnWriteArrayList<String>()
        val downstreamProbed = AtomicBoolean(false)

        val mockClient = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val segs = req.url.pathSegments
                val (code, body) = when {
                    req.method == "GET" && segs == listOf("proxies", chainGroup) -> {
                        events.add("GET_CHAIN_GROUP:$frontNow")
                        200 to """{"now":"$frontNow","all":["HK-Front-A","HK-Front-B"]}"""
                    }
                    req.method == "PUT" && segs == listOf("proxies", chainGroup) -> {
                        val buf = Buffer()
                        req.body?.writeTo(buf)
                        val target = JSONObject(buf.readUtf8()).optString("name", "")
                        events.add("PUT_CHAIN_GROUP:$target")
                        if (!simulateReadbackMismatch) {
                            frontNow = target
                        }
                        204 to ""
                    }
                    req.method == "GET" && segs == listOf("proxies", "HK-Front-A", "delay") ->
                        504 to """{"message":"timeout"}"""
                    req.method == "GET" && segs == listOf("proxies", "HK-Front-B", "delay") ->
                        200 to """{"delay":45}"""
                    req.method == "GET" && segs == listOf("proxies", mainGroup) ->
                        200 to """{"now":"TW-Exit-01","all":["TW-Exit-01","TW-Exit-02"]}"""
                    req.method == "GET" && segs.size == 3 && segs[0] == "proxies" && segs[1].startsWith("TW-Exit") && segs[2] == "delay" -> {
                        downstreamProbed.set(true)
                        504 to """{"message":"timeout"}"""
                    }
                    req.method == "GET" && segs == listOf("connections") -> {
                        events.add("GET_CONNECTIONS")
                        200 to """
                            {"connections":[
                              {"id":"c-wechat","chains":["DIRECT"]},
                              {"id":"c-front-inner","chains":["HK-Front-A","$chainGroup"]},
                              {"id":"c-exit-stuck","chains":["HK-Front-A","$chainGroup","TW-Exit-01","$mainGroup"]},
                              {"id":"c-already-new","chains":["HK-Front-B","$chainGroup","TW-Exit-01","$mainGroup"]}
                            ]}
                        """.trimIndent()
                    }
                    req.method == "DELETE" && segs.size == 2 && segs[0] == "connections" -> {
                        events.add("DELETE_CONN:${segs[1]}")
                        closedConnIds.add(segs[1])
                        204 to ""
                    }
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
            val statuses = ArrayList<String>()
            val runner = DualOriginWatchdogRunner(
                scope = scope,
                onStatusUpdate = { statuses.add(it) },
                client = mockClient,
                retryRecheckDelayMs = 0L,
            )
            runner.updateChainTopology(
                chainGroups = listOf(chainGroup),
                fallbackPoolMap = emptyMap(),
            )

            // 1. Happy path: freeze connections -> PUT HK-Front-B -> GET readback confirms -> drain affected -> skip exit penalty
            runner.runSingleCycle(29090, "sec", mainGroup, "group", 300_000_000L)

            assertEquals("HK-Front-B", frontNow)
            assertEquals(listOf("c-front-inner", "c-exit-stuck"), closedConnIds)
            assertFalse("Downstream exit node must NOT be probed or penalized when chain front self-healed", downstreamProbed.get())
            assertNull(runner.engine.getNodeHealth("TW-Exit-01"))
            assertTrue(statuses.contains("chain_front_switched:HK-Front-B"))

            // Verify exact ordering: GET_CONNECTIONS before PUT, GET_CHAIN_GROUP readback after PUT, DELETE_CONN after readback
            val idxFreeze = events.indexOf("GET_CONNECTIONS")
            val idxPut = events.indexOf("PUT_CHAIN_GROUP:HK-Front-B")
            val idxReadback = events.indexOf("GET_CHAIN_GROUP:HK-Front-B")
            val idxFirstDelete = events.indexOfFirst { it.startsWith("DELETE_CONN:") }
            assertTrue(idxFreeze in 0 until idxPut)
            assertTrue(idxPut < idxReadback)
            assertTrue(idxReadback < idxFirstDelete)

            // 2. Readback mismatch guard: if GET readback does not confirm target, skip connection draining
            frontNow = "HK-Front-A"
            simulateReadbackMismatch = true
            closedConnIds.clear()
            assertFalse(runner.inspectAndHealChainGroups(29090, "sec", 300_030_000L))
            assertTrue(closedConnIds.isEmpty())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun crossPoolEscalateOnPrimaryAllDeadAndSmoothlyReturnsAfterTwoConsecutiveFullGreenRounds() = runBlocking {
        val mainGroup = "🇹🇼 台湾多选组"
        val fallbackPool = "🛡️ 跨家真家宽兜底池"
        var mainNow = "TW-1"
        var fbNow = "FB-Home-1"
        val nodeHealthMap = HashMap<String, Pair<Boolean, Boolean>>().apply {
            // (googleOk, cloudflareOk)
            put("TW-1", false to false)
            put("TW-2", true to true)
            put("TW-3", false to false)
            put("TW-4", false to false)
            put("TW-5", false to false)
            put("FB-Home-1", true to true)
            put("FB-Home-2", true to true)
        }
        val probedNodesThisCycle = CopyOnWriteArrayList<String>()
        val closedConnIdsThisCycle = CopyOnWriteArrayList<String>()

        val mockClient = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val segs = req.url.pathSegments
                val (code, body) = when {
                    req.method == "GET" && segs == listOf("proxies", mainGroup) ->
                        200 to """{"now":"$mainNow","all":["TW-1","TW-2","TW-3","TW-4","TW-5","$fallbackPool"]}"""
                    req.method == "PUT" && segs == listOf("proxies", mainGroup) -> {
                        val buf = Buffer()
                        req.body?.writeTo(buf)
                        mainNow = JSONObject(buf.readUtf8()).optString("name", mainNow)
                        204 to ""
                    }
                    req.method == "GET" && segs == listOf("proxies", fallbackPool) ->
                        200 to """{"now":"$fbNow","all":["FB-Home-1","FB-Home-2"]}"""
                    req.method == "PUT" && segs == listOf("proxies", fallbackPool) -> {
                        val buf = Buffer()
                        req.body?.writeTo(buf)
                        fbNow = JSONObject(buf.readUtf8()).optString("name", fbNow)
                        204 to ""
                    }
                    req.method == "GET" && segs.size == 3 && segs[0] == "proxies" && segs[2] == "delay" -> {
                        val node = segs[1]
                        probedNodesThisCycle.add(node)
                        val probeUrl = req.url.queryParameter("url").orEmpty()
                        val (gOk, cOk) = nodeHealthMap[node] ?: (false to false)
                        val ok = if (probeUrl.contains("gstatic")) gOk else cOk
                        if (ok) 200 to """{"delay":55}""" else 504 to """{"message":"timeout"}"""
                    }
                    req.method == "GET" && segs == listOf("connections") ->
                        200 to """
                            {"connections":[
                              {"id":"c-direct","chains":["DIRECT"]},
                              {"id":"c-old-tw2","chains":["TW-2","$mainGroup"]},
                              {"id":"c-fallback-active","chains":["$fbNow","$fallbackPool","$mainGroup"]}
                            ]}
                        """.trimIndent()
                    req.method == "DELETE" && segs.size == 2 && segs[0] == "connections" -> {
                        closedConnIdsThisCycle.add(segs[1])
                        204 to ""
                    }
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
            val switchedCallbacks = ArrayList<String>()
            val runner = DualOriginWatchdogRunner(
                scope = scope,
                onStatusUpdate = {},
                onActiveNodeSwitched = { switchedCallbacks.add(it) },
                client = mockClient,
                retryRecheckDelayMs = 0L,
            )
            runner.updateChainTopology(
                chainGroups = emptyList(),
                fallbackPoolMap = mapOf(mainGroup to fallbackPool),
            )

            val t0 = 400_000_000L
            // 1. Regular same-group failover skips fallbackPool completely when native primary candidate TW-2 is healthy
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0)
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 25_000L)
            assertEquals("TW-2", mainNow)
            assertFalse(runner.engine.isGroupEscalated(mainGroup))
            assertFalse("Fallback pool must not be probed as a regular candidate", probedNodesThisCycle.contains(fallbackPool))

            // 2. All native primary nodes die -> immediate CrossPoolEscalate to fallbackPool & bypass 180s all-dead backoff
            nodeHealthMap["TW-2"] = false to false
            probedNodesThisCycle.clear()
            closedConnIdsThisCycle.clear()
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 50_000L)
            assertEquals(fallbackPool, mainNow)
            assertTrue(runner.engine.isGroupEscalated(mainGroup))
            assertEquals(fallbackPool, runner.engine.getEscalatedFallback(mainGroup))
            assertFalse("Escalation must bypass 180s all-dead backoff", runner.engine.isInAllDeadBackoff(t0 + 55_000L))
            assertTrue("Stale failed primary connection must be closed on escalation", closedConnIdsThisCycle.contains("c-old-tw2"))
            assertFalse("Ordinary DIRECT must never be closed", closedConnIdsThisCycle.contains("c-direct"))
            assertTrue(switchedCallbacks.contains(fallbackPool))

            // 3. While escalated: fallback member FB-Home-1 fails -> switches inside fallback pool to FB-Home-2;
            //    primary sampling is capped at <= 4 members (TW-5 is NOT probed)
            nodeHealthMap["FB-Home-1"] = false to false
            probedNodesThisCycle.clear()
            closedConnIdsThisCycle.clear()
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 75_000L)
            assertEquals("FB-Home-2", fbNow)
            assertEquals(fallbackPool, mainNow)
            val sampledPrimaries = probedNodesThisCycle.filter { it.startsWith("TW-") }.distinct()
            assertEquals(DualOriginWatchdogEngine.CROSS_POOL_PRIMARY_PROBE_CAP, sampledPrimaries.size)
            assertFalse(sampledPrimaries.contains("TW-5"))

            // 4. Half-dead primary (1/2 DEGRADED) does NOT increment recovery streak
            nodeHealthMap["TW-2"] = true to false
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 100_000L)
            assertEquals(fallbackPool, mainNow)
            assertEquals(0, runner.engine.getPrimaryRecoveryStreak(mainGroup))

            // 5. Round 1 of primary FULL_HEALTHY (2/2): streak becomes 1, stays on fallbackPool
            nodeHealthMap["TW-2"] = true to true
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 125_000L)
            assertEquals(fallbackPool, mainNow)
            assertEquals(1, runner.engine.getPrimaryRecoveryStreak(mainGroup))
            assertTrue(runner.engine.isGroupEscalated(mainGroup))

            // 6. Round 2 of consecutive primary FULL_HEALTHY: smoothly returns to TW-2 (GRACEFUL_NEW_ONLY, zero connections closed!)
            closedConnIdsThisCycle.clear()
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 150_000L)
            assertEquals("TW-2", mainNow)
            assertFalse(runner.engine.isGroupEscalated(mainGroup))
            assertEquals(0, runner.engine.getPrimaryRecoveryStreak(mainGroup))
            assertTrue(
                "Smooth return must use GRACEFUL_NEW_ONLY and keep existing fallback pool connections alive",
                closedConnIdsThisCycle.isEmpty(),
            )
            assertEquals("TW-2", switchedCallbacks.last())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun sameGroupSwitchAbortsConnectionDrainAndStateUpdateWhenPutFails() = runBlocking {
        val mainGroup = "🇹🇼 台湾多选组"
        var activeHealth = DualHealth.FAILED
        val closedConnIds = CopyOnWriteArrayList<String>()
        val switchedCallbacks = CopyOnWriteArrayList<String>()
        val statuses = CopyOnWriteArrayList<String>()
        val logs = CopyOnWriteArrayList<String>()

        val mockClient = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val segs = req.url.pathSegments
                val (code, body) = when {
                    req.method == "GET" && segs == listOf("proxies", mainGroup) ->
                        200 to """{"now":"TW-1","all":["TW-1","TW-2"]}"""
                    req.method == "PUT" && segs == listOf("proxies", mainGroup) ->
                        500 to """{"message":"simulated controller failure"}"""
                    req.method == "GET" && segs == listOf("proxies", "TW-1", "delay") -> {
                        val url = req.url.queryParameter("url").orEmpty()
                        when (activeHealth) {
                            DualHealth.FAILED -> 504 to """{"message":"timeout"}"""
                            DualHealth.DEGRADED -> if (url.contains("gstatic")) 200 to """{"delay":80}""" else 504 to """{"message":"timeout"}"""
                            DualHealth.FULL_HEALTHY -> 200 to """{"delay":50}"""
                        }
                    }
                    req.method == "GET" && segs == listOf("proxies", "TW-2", "delay") ->
                        200 to """{"delay":45}"""
                    req.method == "GET" && segs == listOf("connections") ->
                        200 to """{"connections":[{"id":"c-live-tw1","chains":["TW-1","$mainGroup"]}]}"""
                    req.method == "DELETE" && segs.size == 2 && segs[0] == "connections" -> {
                        closedConnIds.add(segs[1])
                        204 to ""
                    }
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
            // 1. FORCE_CLOSE_OLD PUT failure: must NOT drain active connections or invoke switched callbacks
            val runnerForce = DualOriginWatchdogRunner(
                scope = scope,
                onStatusUpdate = { statuses.add(it) },
                onActiveNodeSwitched = { switchedCallbacks.add(it) },
                onLog = { _, msg -> logs.add(msg) },
                client = mockClient,
                retryRecheckDelayMs = 0L,
            )
            val t0 = 500_000_000L
            runnerForce.runSingleCycle(29090, "sec", mainGroup, "group", t0)
            runnerForce.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 25_000L)
            assertTrue("Must not close connections when PUT fails", closedConnIds.isEmpty())
            assertTrue("Must not invoke onActiveNodeSwitched when PUT fails", switchedCallbacks.isEmpty())
            assertTrue(statuses.none { it.startsWith("switched_force:") })
            assertTrue(logs.any { it.contains("Force switch PUT failed") })

            // 2. GRACEFUL_NEW_ONLY PUT failure: must NOT invoke switched callbacks or mark switched_graceful
            activeHealth = DualHealth.DEGRADED
            statuses.clear()
            logs.clear()
            val runnerGraceful = DualOriginWatchdogRunner(
                scope = scope,
                onStatusUpdate = { statuses.add(it) },
                onActiveNodeSwitched = { switchedCallbacks.add(it) },
                onLog = { _, msg -> logs.add(msg) },
                client = mockClient,
                retryRecheckDelayMs = 0L,
            )
            for (i in 0 until 4) {
                runnerGraceful.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 100_000L + i * 25_000L)
            }
            assertTrue(switchedCallbacks.isEmpty())
            assertTrue(statuses.none { it.startsWith("switched_graceful:") })
            assertTrue(logs.any { it.contains("Graceful switch PUT failed") })
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun preaccelUnfixFailClosedLogThrottlingAndInhibitedRelayFiltering() = runBlocking {
        // 1. selectNextPreaccelRelayCandidate skips inhibited relays and falls back only when all are inhibited
        val threeRelays = listOf("Relay-A", "Relay-B", "Relay-C", "DIRECT")
        assertEquals(
            "Relay-C",
            selectNextPreaccelRelayCandidate("Relay-A", threeRelays) { it == "Relay-B" },
        )
        assertEquals(
            "Relay-B",
            selectNextPreaccelRelayCandidate("Relay-A", threeRelays) { it == "Relay-B" || it == "Relay-C" },
        )

        var fallbackGetMode = "normal" // "normal" | "error" | "no_primary"
        var deleteCount = 0
        val logs = CopyOnWriteArrayList<String>()

        val mockClient = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val segs = req.url.pathSegments
                val (code, body) = when {
                    req.method == "GET" && segs == listOf("proxies", ConfigCompiler.PREACCEL_SELECT_GROUP) ->
                        200 to """{"now":"${ConfigCompiler.PREACCEL_FALLBACK_GROUP}","all":["${ConfigCompiler.PREACCEL_FALLBACK_GROUP}","Relay-A","Relay-B","Relay-C","DIRECT"]}"""
                    req.method == "GET" && segs == listOf("proxies", ConfigCompiler.PREACCEL_FALLBACK_GROUP) -> {
                        when (fallbackGetMode) {
                            "error" -> 500 to """{"message":"internal error"}"""
                            "no_primary" -> 200 to """{"now":"DIRECT","all":["DIRECT"]}"""
                            else -> 200 to """{"now":"Relay-A","all":["Relay-A","Relay-B","Relay-C","DIRECT"]}"""
                        }
                    }
                    req.method == "PUT" && segs == listOf("proxies", ConfigCompiler.PREACCEL_FALLBACK_GROUP) ->
                        204 to ""
                    req.method == "DELETE" && segs == listOf("proxies", ConfigCompiler.PREACCEL_FALLBACK_GROUP) -> {
                        deleteCount++
                        204 to ""
                    }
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
                onLog = { _, msg -> logs.add(msg) },
                preaccelEnabled = true,
                preaccelAutoFailover = true,
                preaccelManualPinned = false,
                client = mockClient,
                retryRecheckDelayMs = 0L,
            )

            val t0 = 600_000_000L
            // Pre-inhibit Relay-B so failover from Relay-A selects uninhibited Relay-C
            runner.engine.recordRelayInhibition("Relay-B", t0 - 10_000L)
            val chosen = runner.triggerPreaccelFailover(29090, "sec", "Node-TW", t0)
            assertEquals("Relay-C", chosen)

            // Fail-closed when GET /proxies/<PREACCEL_FALLBACK_GROUP> fails
            fallbackGetMode = "error"
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "sec", DualHealth.FULL_HEALTHY, t0 + 185_000L))
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "sec", DualHealth.FULL_HEALTHY, t0 + 210_000L))
            assertEquals(0, deleteCount)

            // Fail-closed when primary relay identity cannot be verified (only DIRECT)
            fallbackGetMode = "no_primary"
            assertFalse(runner.maybeUnfixPreaccelFallbackGroup(29090, "sec", DualHealth.FULL_HEALTHY, t0 + 235_000L))
            assertEquals(0, deleteCount)

            // Return-inhibition log throttling: 8 rapid checks within <5 min emit only 1 inhibit log;
            // another check after >=300_000ms emits the 2nd log.
            fallbackGetMode = "normal"
            logs.clear()
            for (i in 0 until 8) {
                assertFalse(
                    runner.maybeUnfixPreaccelFallbackGroup(
                        29090,
                        "sec",
                        DualHealth.FULL_HEALTHY,
                        t0 + 260_000L + i * 25_000L,
                    )
                )
            }
            assertEquals(0, deleteCount)
            assertEquals(1, logs.count { it.contains("return-inhibited") })

            // Advance past 300_000ms throttle while still inside 20m inhibition window
            assertFalse(
                runner.maybeUnfixPreaccelFallbackGroup(
                    29090,
                    "sec",
                    DualHealth.FULL_HEALTHY,
                    t0 + 260_000L + DualOriginWatchdogRunner.PREACCEL_INHIBIT_LOG_THROTTLE_MS,
                )
            )
            assertEquals(2, logs.count { it.contains("return-inhibited") })
            assertEquals(0, deleteCount)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun rotatedProbeCursorsCoverTailChainFrontsAndTailEscalatedPrimaries() = runBlocking {
        val chainGroup = "香港大前置池"
        val mainGroup = "🇹🇼 台湾大主池"
        val fallbackPool = "🛡️ 兜底池"
        val frontMembers = (0..16).map { "Front-$it" } // Front-0 active + 16 backups (> MAX_CANDIDATE_PROBES=12)
        val primaryMembers = (1..9).map { "Primary-$it" } // 9 primaries (> CROSS_POOL_PRIMARY_PROBE_CAP=4)

        var frontNow = "Front-0"
        var mainNow = fallbackPool
        val healthyNodes = HashSet<String>().apply {
            add("Front-14") // tail backup front beyond first 12
            add("FB-1")
            add("Primary-8") // tail primary beyond first 4
        }
        val probedInCycle = CopyOnWriteArrayList<String>()

        val mockClient = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val segs = req.url.pathSegments
                val (code, body) = when {
                    req.method == "GET" && segs == listOf("proxies", chainGroup) ->
                        200 to """{"now":"$frontNow","all":[${frontMembers.joinToString(",") { "\"$it\"" }}]}"""
                    req.method == "PUT" && segs == listOf("proxies", chainGroup) -> {
                        val buf = Buffer()
                        req.body?.writeTo(buf)
                        frontNow = JSONObject(buf.readUtf8()).optString("name", frontNow)
                        204 to ""
                    }
                    req.method == "GET" && segs == listOf("proxies", mainGroup) ->
                        200 to """{"now":"$mainNow","all":[${(primaryMembers + fallbackPool).joinToString(",") { "\"$it\"" }}]}"""
                    req.method == "PUT" && segs == listOf("proxies", mainGroup) -> {
                        val buf = Buffer()
                        req.body?.writeTo(buf)
                        mainNow = JSONObject(buf.readUtf8()).optString("name", mainNow)
                        204 to ""
                    }
                    req.method == "GET" && segs == listOf("proxies", fallbackPool) ->
                        200 to """{"now":"FB-1","all":["FB-1"]}"""
                    req.method == "GET" && segs.size == 3 && segs[0] == "proxies" && segs[2] == "delay" -> {
                        val node = segs[1]
                        probedInCycle.add(node)
                        if (node in healthyNodes) 200 to """{"delay":42}""" else 504 to """{"message":"timeout"}"""
                    }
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
                client = mockClient,
                retryRecheckDelayMs = 0L,
            )
            runner.updateChainTopology(
                chainGroups = listOf(chainGroup),
                fallbackPoolMap = mapOf(mainGroup to fallbackPool),
            )

            // Part A: Chain front rotation reaches tail Front-14 on round 2 while keeping <= 12 budget per round
            val t0 = 700_000_000L
            probedInCycle.clear()
            assertFalse(runner.inspectAndHealChainGroups(29090, "sec", t0))
            val r1Backups = probedInCycle.filter { it.startsWith("Front-") && it != "Front-0" }.distinct()
            assertEquals(DualOriginWatchdogRunner.MAX_CANDIDATE_PROBES, r1Backups.size)
            assertFalse(r1Backups.contains("Front-14"))
            assertEquals("Front-0", frontNow)

            probedInCycle.clear()
            assertTrue(runner.inspectAndHealChainGroups(29090, "sec", t0 + 25_000L))
            val r2Backups = probedInCycle.filter { it.startsWith("Front-") && it != "Front-0" }.distinct()
            assertEquals(DualOriginWatchdogRunner.MAX_CANDIDATE_PROBES, r2Backups.size)
            assertTrue(r2Backups.contains("Front-14"))
            assertEquals("Front-14", frontNow)

            // Part B: Escalated primary recovery rotation covers tail Primary-8 across rounds with <= 4 budget/round
            runner.updateChainTopology(
                chainGroups = emptyList(),
                fallbackPoolMap = mapOf(mainGroup to fallbackPool),
            )
            runner.engine.markGroupEscalated(mainGroup, fallbackPool)

            // Round 1 probes Primary-1..4 (all dead)
            probedInCycle.clear()
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 50_000L)
            val p1 = probedInCycle.filter { it.startsWith("Primary-") }.distinct()
            assertEquals(DualOriginWatchdogEngine.CROSS_POOL_PRIMARY_PROBE_CAP, p1.size)
            assertFalse(p1.contains("Primary-8"))
            assertEquals(fallbackPool, mainNow)

            // Round 2 rotates to Primary-5..8 -> discovers Primary-8 FULL_HEALTHY (streak=1)
            probedInCycle.clear()
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 75_000L)
            val p2 = probedInCycle.filter { it.startsWith("Primary-") }.distinct()
            assertEquals(DualOriginWatchdogEngine.CROSS_POOL_PRIMARY_PROBE_CAP, p2.size)
            assertTrue(p2.contains("Primary-8"))
            assertEquals(1, runner.engine.getPrimaryRecoveryStreak(mainGroup))
            assertEquals(fallbackPool, mainNow)

            // Round 3 keeps Primary-8 in confirmation slot + rotates remaining 3 slots -> streak=2 -> returns to Primary-8
            probedInCycle.clear()
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 100_000L)
            val p3 = probedInCycle.filter { it.startsWith("Primary-") }.distinct()
            assertEquals(DualOriginWatchdogEngine.CROSS_POOL_PRIMARY_PROBE_CAP, p3.size)
            assertTrue(p3.contains("Primary-8"))
            assertEquals("Primary-8", mainNow)
            assertFalse(runner.engine.isGroupEscalated(mainGroup))
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun selectChainRelaySwitchConnectionIdsProtectsUnrelatedGroupsSharingSamePhysicalNode() {
        val chainGroup = "香港家宽前置池"
        val conns = listOf(
            ActiveConnectionInfo("c-wechat", listOf("DIRECT")),
            ActiveConnectionInfo("c-unrelated-group-2", listOf("HK-Front-A", "🇭🇰 香港直连业务组")),
            ActiveConnectionInfo("c-unrelated-group-3", listOf("HK-Front-A", "🇭🇰 香港直连业务组", "Match")),
            ActiveConnectionInfo("c-inner-bare", listOf("HK-Front-A")),
            ActiveConnectionInfo("c-inner-tagged", listOf("HK-Front-A", "Inner")),
            ActiveConnectionInfo("c-chain-group-direct-hop", listOf("HK-Front-A", chainGroup)),
            ActiveConnectionInfo("c-chain-group-exit", listOf("HK-Front-A", chainGroup, "TW-Exit-01", "🇹🇼 台湾多选组")),
            ActiveConnectionInfo("c-chain-group-degraded-direct", listOf("DIRECT", chainGroup, "TW-Exit-01")),
            ActiveConnectionInfo("c-new-front", listOf("HK-Front-B", chainGroup, "TW-Exit-01")),
        )

        val toClose = selectChainRelaySwitchConnectionIds(
            connectionsBeforeSwitch = conns,
            oldFrontNodeName = "HK-Front-A",
            newFrontNodeName = "HK-Front-B",
            chainGroupName = chainGroup,
        )
        assertEquals(
            listOf(
                "c-inner-bare",
                "c-inner-tagged",
                "c-chain-group-direct-hop",
                "c-chain-group-exit",
                "c-chain-group-degraded-direct",
            ),
            toClose,
        )
        assertFalse(toClose.contains("c-unrelated-group-2"))
        assertFalse(toClose.contains("c-unrelated-group-3"))
        assertFalse(toClose.contains("c-wechat"))
        assertFalse(toClose.contains("c-new-front"))
    }

    @Test
    fun manualFallbackSelectionNotHijackedAndEscalatedPauseGatePreservesState() = runBlocking {
        val mainGroup = "🇹🇼 台湾多选组"
        val fallbackPool = "🛡️ 跨家真家宽兜底池"
        var mainNow = fallbackPool
        var fbHealthy = true
        var pauseOnPrimaryProbe = false
        var runnerRef: DualOriginWatchdogRunner? = null

        val mockClient = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val segs = req.url.pathSegments
                val (code, body) = when {
                    req.method == "GET" && segs == listOf("proxies", mainGroup) ->
                        200 to """{"now":"$mainNow","all":["TW-1","TW-2","$fallbackPool"]}"""
                    req.method == "PUT" && segs == listOf("proxies", mainGroup) -> {
                        val buf = Buffer()
                        req.body?.writeTo(buf)
                        mainNow = JSONObject(buf.readUtf8()).optString("name", mainNow)
                        204 to ""
                    }
                    req.method == "GET" && segs == listOf("proxies", fallbackPool) ->
                        200 to """{"now":"FB-1","all":["FB-1"]}"""
                    req.method == "GET" && segs.size == 3 && segs[0] == "proxies" && segs[2] == "delay" -> {
                        val node = segs[1]
                        if (pauseOnPrimaryProbe && node == "TW-2") {
                            runnerRef?.setPaused(true)
                        }
                        when (node) {
                            fallbackPool, "FB-1" -> if (fbHealthy) 200 to """{"delay":50}""" else 504 to """{"message":"timeout"}"""
                            else -> 200 to """{"delay":40}"""
                        }
                    }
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
                client = mockClient,
                retryRecheckDelayMs = 0L,
            )
            runnerRef = runner
            runner.updateChainTopology(
                chainGroups = emptyList(),
                fallbackPoolMap = mapOf(mainGroup to fallbackPool),
            )

            // 1. User manually selected fallbackPool (NOT auto-escalated by engine):
            //    even when primary nodes are 100% healthy or fallbackPool fails, watchdog must NOT hijack it back
            //    or backfill escalation state.
            val t0 = 800_000_000L
            for (i in 0 until 3) {
                runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + i * 25_000L)
            }
            assertEquals(fallbackPool, mainNow)
            assertFalse(runner.engine.isGroupEscalated(mainGroup))

            fbHealthy = false
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 100_000L)
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 125_000L)
            assertEquals(fallbackPool, mainNow)
            assertFalse(runner.engine.isGroupEscalated(mainGroup))

            // 2. Auto-escalated pause gate order: pausing mid-recovery must NOT clear escalatedGroupFallback
            fbHealthy = true
            runner.engine.markGroupEscalated(mainGroup, fallbackPool)
            // Round 1 healthy -> streak = 1
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 200_000L)
            assertEquals(1, runner.engine.getPrimaryRecoveryStreak(mainGroup))
            assertTrue(runner.engine.isGroupEscalated(mainGroup))

            // Round 2 pauses right during last primary probe -> must abort BEFORE clearing escalation state
            pauseOnPrimaryProbe = true
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 225_000L)
            assertEquals(fallbackPool, mainNow)
            assertTrue("Escalation state must be preserved when paused before recovery commit", runner.engine.isGroupEscalated(mainGroup))

            // Unpause and run next round -> completes smooth return to primary
            pauseOnPrimaryProbe = false
            runner.setPaused(false)
            runner.runSingleCycle(29090, "sec", mainGroup, "group", t0 + 250_000L)
            assertTrue(mainNow == "TW-1" || mainNow == "TW-2")
            assertFalse(runner.engine.isGroupEscalated(mainGroup))
        } finally {
            scope.cancel()
        }
    }
}
