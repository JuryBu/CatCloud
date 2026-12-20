package io.github.jurybu.catcloud

import io.github.jurybu.catcloud.data.LogRingStore
import io.github.jurybu.catcloud.data.ProxyNodeRecord
import io.github.jurybu.catcloud.data.VpnRuntimeStatus
import io.github.jurybu.catcloud.engine.ConfigCompiler
import io.github.jurybu.catcloud.engine.SpeedTester
import io.github.jurybu.catcloud.engine.ThroughputResult
import io.github.jurybu.catcloud.sync.LanSyncClient
import io.github.jurybu.catcloud.sync.ParsedSyncUri
import io.github.jurybu.catcloud.sync.PublicOnlyDns
import io.github.jurybu.catcloud.sync.SyncDiagnosticException
import io.github.jurybu.catcloud.sync.SyncDiagnostics
import io.github.jurybu.catcloud.sync.SyncPullStage
import io.github.jurybu.catcloud.sync.SyncRole
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.BufferedInputStream
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class LanSyncClientSecurityTest {

    @Test
    fun publicOnlyDnsAllowsPublicIpsAndBlocksMixedRebindingOrSpecialIps() {
        val publicDns = PublicOnlyDns {
            listOf(InetAddress.getByName("1.1.1.1"), InetAddress.getByName("8.8.8.8"))
        }
        assertEquals(2, publicDns.lookup("relay.example.org").size)

        val blockedCases = listOf(
            listOf(InetAddress.getByName("1.1.1.1"), InetAddress.getByName("127.0.0.1")),
            listOf(InetAddress.getByName("1.1.1.1"), InetAddress.getByName("169.254.169.254")),
            listOf(InetAddress.getByName("192.168.1.1")),
            listOf(InetAddress.getByName("64:ff9b::1.1.1.1")),
            listOf(InetAddress.getByName("2001:db8::1")),
            listOf(InetAddress.getByName("::127.0.0.1")),
            listOf(InetAddress.getByAddress(byteArrayOf(192.toByte(), 0, 0, 1))),
        )
        for (addrs in blockedCases) {
            val dns = PublicOnlyDns { addrs }
            try {
                dns.lookup("rebind.example.org")
                fail("PublicOnlyDns must block non-public IP set: $addrs")
            } catch (ioe: IOException) {
                assertTrue(ioe.message.orEmpty().contains("Blocked non-public relay IP"))
            }
        }
    }

    @Test
    fun relayManualRedirectGuardBlocksDowngradeSsrfExcessHopsAndAllowsValidPublicHops() {
        // 1. Redirect downgrade to http:// must be blocked
        val downgradeClient = LanSyncClient(
            relayClient = mockRedirectClient(
                mapOf(
                    "https://relay.example.org/start" to MockResp(302, location = "http://relay.example.org/plain"),
                )
            )
        )
        assertThrows<SecurityException>("HTTP downgrade redirect must be blocked") {
            downgradeClient.executeRelayGetWithRedirects("https://relay.example.org/start")
        }

        // 2. Redirect to cloud metadata / loopback / protocol-relative private IP must be blocked
        for (evilLocation in listOf(
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/internal.ccsync",
            "//192.168.1.10/ssrf.ccsync",
            "https://[64:ff9b::1.1.1.1]/nat64.ccsync",
        )) {
            val ssrfClient = LanSyncClient(
                relayClient = mockRedirectClient(
                    mapOf("https://relay.example.org/start" to MockResp(302, location = evilLocation))
                )
            )
            assertThrows<SecurityException>("SSRF redirect to $evilLocation must be blocked") {
                ssrfClient.executeRelayGetWithRedirects("https://relay.example.org/start")
            }
        }

        // 3. Exceeding 3 redirect hops must be rejected with IOException
        val tooManyHopsClient = LanSyncClient(
            relayClient = mockRedirectClient(
                mapOf(
                    "https://relay.example.org/h0" to MockResp(302, location = "https://relay.example.org/h1"),
                    "https://relay.example.org/h1" to MockResp(302, location = "https://relay.example.org/h2"),
                    "https://relay.example.org/h2" to MockResp(302, location = "https://relay.example.org/h3"),
                    "https://relay.example.org/h3" to MockResp(302, location = "https://relay.example.org/h4"),
                    "https://relay.example.org/h4" to MockResp(200, body = "ok".toByteArray()),
                )
            )
        )
        assertThrows<IOException>("More than 3 redirects must be rejected") {
            tooManyHopsClient.executeRelayGetWithRedirects("https://relay.example.org/h0")
        }

        // 4. Valid 2-hop public HTTPS redirect (including relative Location) succeeds
        val expectedPayload = "encrypted-envelope-demo".toByteArray(Charsets.UTF_8)
        val validClient = LanSyncClient(
            relayClient = mockRedirectClient(
                mapOf(
                    "https://relay.example.org/a/entry" to MockResp(302, location = "/cdn/hop2"),
                    "https://relay.example.org/cdn/hop2" to MockResp(307, location = "https://cdn.example.net/final.ccsync"),
                    "https://cdn.example.net/final.ccsync" to MockResp(200, body = expectedPayload),
                )
            )
        )
        val (finalUrl, bytes) = validClient.executeRelayGetWithRedirects("https://relay.example.org/a/entry")
        assertEquals("https://cdn.example.net/final.ccsync", finalUrl)
        assertArrayEquals(expectedPayload, bytes)
    }

    @Test
    fun pushBySyncUriRacesReadOnlyInfoAndPostsBundleExactlyOnce() = runBlocking {
        val sid = "0123456789abcdef"
        val key = ByteArray(32) { (it + 3).toByte() }
        val postCount = AtomicInteger(0)
        val infoCount = AtomicInteger(0)

        val serverFast = startMockLanPushServer(sid = sid, delayInfoMs = 0L, infoCount = infoCount, postCount = postCount)
        val serverSlow = startMockLanPushServer(sid = sid, delayInfoMs = 180L, infoCount = infoCount, postCount = postCount)
        try {
            val client = LanSyncClient()
            val parsed = ParsedSyncUri(
                role = SyncRole.PUSH,
                keyBytes = key,
                sid = sid,
                hosts = listOf("127.0.0.1"),
                port = serverSlow.port,
                customEndpoint = "http://127.0.0.1:${serverFast.port}",
            )
            val winner = client.pushBySyncUri(parsed, "demo-zip-payload".toByteArray())
            assertTrue(winner.startsWith("http://127.0.0.1:"))
            assertEquals("POST /sync/v1/bundle must be delivered exactly once", 1, postCount.get())
            assertTrue(infoCount.get() >= 1)
        } finally {
            serverFast.close()
            serverSlow.close()
        }
    }

    @Test
    fun pushBySyncUriSkipsMismatchedSidEndpointDuringInfoRace() = runBlocking {
        val expectedSid = "0123456789abcdef"
        val key = ByteArray(32) { (it + 9).toByte() }
        val wrongPostCount = AtomicInteger(0)
        val rightPostCount = AtomicInteger(0)
        val dummyInfo = AtomicInteger(0)

        val wrongServer = startMockLanPushServer(sid = "fedcba9876543210", delayInfoMs = 0L, infoCount = dummyInfo, postCount = wrongPostCount)
        val rightServer = startMockLanPushServer(sid = expectedSid, delayInfoMs = 40L, infoCount = dummyInfo, postCount = rightPostCount)
        try {
            val client = LanSyncClient()
            val parsed = ParsedSyncUri(
                role = SyncRole.PUSH,
                keyBytes = key,
                sid = expectedSid,
                hosts = listOf("127.0.0.1"),
                port = rightServer.port,
                customEndpoint = "http://127.0.0.1:${wrongServer.port}",
            )
            val winner = client.pushBySyncUri(parsed, "demo-zip-payload".toByteArray())
            assertEquals("http://127.0.0.1:${rightServer.port}", winner)
            assertEquals(0, wrongPostCount.get())
            assertEquals(1, rightPostCount.get())
        } finally {
            wrongServer.close()
            rightServer.close()
        }
    }

    @Test
    fun logRingStoreMergesUiAndVpnProcessLogFiles() {
        val tmpDir = Files.createTempDirectory("catcloud-logs-test").toFile()
        try {
            val uiLog = LogRingStore(tmpDir, filePrefix = "catcloud-ui")
            val vpnLog = LogRingStore(tmpDir, filePrefix = "catcloud-vpn")
            uiLog.append("UI", "ui-started secret=supersecret123")
            vpnLog.append("VPN", "vpn-started Bearer abcdef12345678")

            val merged = LogRingStore.readMergedRecentLines(tmpDir, maxLines = 50)
            assertEquals(2, merged.size)
            assertTrue(merged.any { it.contains("[UI] ui-started secret=<REDACTED>") })
            assertTrue(merged.any { it.contains("[VPN] vpn-started Bearer <REDACTED>") })
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun logRingStoreSanitizesIpsMergesThreeProcessesSortsTimestampsAndBoundsCrashAndExportFiles() {
        // 1. Diagnostic private/TUN IPv4 addresses are preserved while public IPv4 & secrets are redacted
        val sanitized = LogRingStore.sanitizeLine(
            "tun 172.19.0.1 dns 172.19.0.2 lan 192.168.1.25 net 10.0.0.8 lo 127.0.0.1 any 0.0.0.0 pub 203.0.113.50 pub2 172.16.5.9"
        )
        assertTrue(sanitized.contains("172.19.0.1"))
        assertTrue(sanitized.contains("172.19.0.2"))
        assertTrue(sanitized.contains("192.168.1.25"))
        assertTrue(sanitized.contains("10.0.0.8"))
        assertTrue(sanitized.contains("127.0.0.1"))
        assertTrue(sanitized.contains("0.0.0.0"))
        assertFalse(sanitized.contains("203.0.113.50"))
        assertFalse(sanitized.contains("172.16.5.9"))

        val tmpDir = Files.createTempDirectory("catcloud-logs-v2-test").toFile()
        try {
            // 2. Three-process merge (`ui`, `vpn`, `core`) with mixed legacy [MM-dd HH:mm:ss] & new [yyyy-MM-dd HH:mm:ss.SSS]
            File(tmpDir, "catcloud-ui.0.txt").writeText(
                "[12-11 21:00:00][UI] legacy-line\n[2026-12-11 21:00:01.300][UI] ui-third\n",
                Charsets.UTF_8,
            )
            File(tmpDir, "catcloud-vpn.0.txt").writeText(
                "[2026-12-11 21:00:01.100][VPN] vpn-first\n",
                Charsets.UTF_8,
            )
            val coreRawLine = "[2026-12-11 21:00:01.200][CORE] core-second dial 203.0.113.77 " +
                "uuid=123e4567-e89b-12d3-a456-426614174000 " +
                "wireguard://privkey@203.0.113.77:51820 " +
                "query?" + "sub=" + "demoSubValue88\n"
            File(tmpDir, "catcloud-core.0.txt").writeText(
                coreRawLine,
                Charsets.UTF_8,
            )

            val merged = LogRingStore.readMergedRecentLines(tmpDir, maxLines = 200)
            assertEquals(4, merged.size)
            assertTrue(merged[0].contains("legacy-line"))
            assertTrue(merged[1].contains("vpn-first"))
            assertTrue(merged[2].contains("core-second"))
            assertTrue(merged[3].contains("ui-third"))

            // 3. Crash reports are redacted, capped at 64 KiB, and included in buildDiagnosticSummary
            LogRingStore.writeCrashReport(
                tmpDir,
                "vpn",
                IllegalStateException("boom Bearer secretToken999999 on 203.0.113.88"),
            )
            val crashes = LogRingStore.readLastCrashReports(tmpDir)
            assertTrue(crashes.contains("crash-vpn.txt"))
            assertTrue(crashes.contains("Bearer <REDACTED>"))
            assertFalse(crashes.contains("secretToken999999"))
            assertFalse(crashes.contains("203.0.113.88"))
            assertTrue(File(tmpDir, "crash-vpn.txt").length() <= LogRingStore.MAX_CRASH_REPORT_BYTES)

            val summary = LogRingStore(tmpDir, "catcloud-ui").buildDiagnosticSummary(
                appVersion = "0.2.0",
                deviceModel = "DemoPhone",
                androidSdk = 34,
                vpnStatus = VpnRuntimeStatus(running = true, state = "running"),
                nodeCount = 2,
                relayCount = 1,
                groupCount = 1,
            )
            assertTrue(summary.contains("Last Crash Reports"))
            assertTrue(summary.contains("core-second"))
            assertFalse(summary.contains("203.0.113.77"))
            assertFalse(summary.contains("123e4567-e89b-12d3-a456-426614174000"))
            assertFalse(summary.contains("privkey"))
            assertFalse(summary.contains("demoSubValue88"))

            // 4. exportDiagnosticReport keeps at most 5 newest files
            val exportDir = File(tmpDir, "exports")
            repeat(7) { idx ->
                val f = LogRingStore.exportDiagnosticReport(exportDir, "diag-$idx")
                assertTrue(f.name.startsWith("catcloud-diag-"))
                assertTrue(f.isFile)
            }
            val kept = exportDir.listFiles { f -> f.name.startsWith("catcloud-diag-") && f.name.endsWith(".txt") }
                ?.toList()
                .orEmpty()
            assertEquals(5, kept.size)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun speedTesterUsesSanitizedRelayNameAndDoesNotConfuse404PrunedNodeWith204Delay() = runBlocking {
        val capturedUrls = ArrayList<String>()
        val mockClient = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val url = chain.request().url.toString()
                capturedUrls.add(url)
                val (code, body) = when {
                    url.contains("DemoRelay") -> 200 to """{"delay":28}"""
                    url.contains("PrunedNode") -> 404 to """{"message":"not found"}"""
                    url.contains("ActiveNode") -> 200 to """{"delay":95}"""
                    else -> 504 to """{"message":"timeout"}"""
                }
                Response.Builder()
                    .request(chain.request())
                    .protocol(Protocol.HTTP_1_1)
                    .code(code)
                    .message("Mock")
                    .body(body.toResponseBody("application/json".toMediaType()))
                    .build()
            }
            .build()

        val tester = SpeedTester(httpClient = mockClient)

        // 1. Relay latency query sanitizes `/` -> `／` (never sends `%2F`)
        val relayMs = tester.testRelayLatencyMs(
            relayName = "DemoRelay/443#A",
            host = "198.51.100.10",
            port = 443,
            restPort = 29090,
            restSecret = "demo-secret",
        )
        assertEquals(28, relayMs)
        val relayUrl = capturedUrls.last()
        val relayPath = relayUrl.substringBefore("?")
        val expectedSanitized = ConfigCompiler.sanitizeCompiledRelayProxyName("DemoRelay/443#A")
        assertEquals("DemoRelay／443＃A", expectedSanitized)
        assertFalse("Relay controller path must not contain raw encoded slash", relayPath.contains("%2F", ignoreCase = true))
        assertFalse("Relay controller path must not contain raw encoded hash", relayPath.contains("%23", ignoreCase = true))
        assertTrue("Relay controller path must contain fullwidth slash", relayPath.contains("%EF%BC%8F", ignoreCase = true))
        assertTrue("Relay controller path must contain fullwidth hash", relayPath.contains("%EF%BC%83", ignoreCase = true))
        assertTrue(relayPath.contains("DemoRelay"))

        // 2. When VPN is active, HTTP 404 node triggers onNodeNotInCore & reports null (no silent TCP RTT confusion)
        val activeNode = ProxyNodeRecord("n-act", name = "ActiveNode", protocol = "trojan", server = "127.0.0.1", port = 1, rawConfigJson = "{}")
        val prunedNode = ProxyNodeRecord("n-pruned", name = "PrunedNode", protocol = "trojan", server = "127.0.0.1", port = 1, rawConfigJson = "{}")
        val results = HashMap<String, Int?>()
        val notInCore = ArrayList<String>()
        tester.testLatencies(
            nodes = listOf(activeNode, prunedNode),
            restPort = 29090,
            restSecret = "demo-secret",
            onNodeDone = { id, ms -> results[id] = ms },
            onNodeNotInCore = { id -> notInCore.add(id) },
        )
        assertEquals(95, results["n-act"])
        assertNull(results["n-pruned"])
        assertEquals(listOf("n-pruned"), notInCore)
    }

    @Test
    fun speedTesterRejectsDirectFallbackWhenMixedPortUnavailable() = runBlocking {
        val tester = SpeedTester()
        val node = ProxyNodeRecord(
            id = "n1",
            name = "DemoNode",
            protocol = "trojan",
            server = "203.0.113.50",
            port = 443,
            rawConfigJson = "{}",
        )
        val results = ArrayList<ThroughputResult>()
        tester.runSerialThroughputTest(
            nodes = listOf(node),
            restPort = 0,
            restSecret = "",
            targetGroupName = "单节点直选",
            usePreAccel = false,
            onPauseWatchdog = {},
            onProgress = { _, _, _ -> },
            onNodeResult = { results.add(it) },
            mixedPort = 0,
            mixedSecret = "",
        )
        assertEquals(1, results.size)
        assertNull(results[0].downMbps)
        assertNull(results[0].upMbps)
        assertNotNull(results[0].error)
        assertTrue(results[0].error!!.contains("mixedPort=0"))
    }

    private data class MockResp(
        val code: Int,
        val location: String? = null,
        val body: ByteArray = ByteArray(0),
    )

    private fun mockRedirectClient(table: Map<String, MockResp>): OkHttpClient =
        OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .addInterceptor { chain ->
                val url = chain.request().url.toString()
                val m = table[url] ?: MockResp(404)
                val builder = Response.Builder()
                    .request(chain.request())
                    .protocol(Protocol.HTTP_1_1)
                    .code(m.code)
                    .message("Mock")
                    .body(m.body.toResponseBody("application/octet-stream".toMediaType()))
                if (m.location != null) {
                    builder.header("Location", m.location)
                }
                builder.build()
            }
            .build()

    private class TinyLanPushServer(
        private val socket: ServerSocket,
        private val exec: ExecutorService,
        private val running: AtomicBoolean,
    ) : AutoCloseable {
        val port: Int get() = socket.localPort
        override fun close() {
            running.set(false)
            runCatching { socket.close() }
            exec.shutdownNow()
        }
    }

    private fun startMockLanPushServer(
        sid: String,
        delayInfoMs: Long,
        infoCount: AtomicInteger,
        postCount: AtomicInteger,
    ): TinyLanPushServer {
        val ss = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val exec = Executors.newCachedThreadPool()
        val running = AtomicBoolean(true)
        exec.submit {
            while (running.get()) {
                val client = try {
                    ss.accept()
                } catch (_: IOException) {
                    break
                }
                exec.submit {
                    client.use { sock ->
                        sock.soTimeout = 5000
                        val input = BufferedInputStream(sock.getInputStream())
                        val headerBuf = StringBuilder()
                        var prev = -1
                        var cur: Int
                        while (true) {
                            cur = input.read()
                            if (cur == -1) break
                            headerBuf.append(cur.toChar())
                            if (headerBuf.length >= 4 && headerBuf.endsWith("\r\n\r\n")) break
                            prev = cur
                        }
                        val headerLines = headerBuf.toString().split("\r\n")
                        val requestLine = headerLines.firstOrNull().orEmpty()
                        val contentLength = headerLines
                            .firstOrNull { it.lowercase().startsWith("content-length:") }
                            ?.substringAfter(':')
                            ?.trim()
                            ?.toIntOrNull()
                            ?: 0
                        if (contentLength > 0) {
                            var remaining = contentLength
                            val skipBuf = ByteArray(4096)
                            while (remaining > 0) {
                                val r = input.read(skipBuf, 0, minOf(skipBuf.size, remaining))
                                if (r <= 0) break
                                remaining -= r
                            }
                        }
                        val payloadBytes = when {
                            requestLine.contains("/sync/v1/info") -> {
                                infoCount.incrementAndGet()
                                if (delayInfoMs > 0) {
                                    try {
                                        Thread.sleep(delayInfoMs)
                                    } catch (_: InterruptedException) {
                                        return@submit
                                    }
                                }
                                """{"sid":"$sid","role":"push"}""".toByteArray(Charsets.UTF_8)
                            }
                            requestLine.contains("/sync/v1/bundle") -> {
                                postCount.incrementAndGet()
                                """{"ok":true}""".toByteArray(Charsets.UTF_8)
                            }
                            else -> """{"error":"not_found"}""".toByteArray(Charsets.UTF_8)
                        }
                        val status = if (requestLine.contains("/sync/v1/")) "200 OK" else "404 Not Found"
                        val respHead = ("HTTP/1.1 $status\r\n" +
                            "Content-Type: application/json\r\n" +
                            "Content-Length: ${payloadBytes.size}\r\n" +
                            "Connection: close\r\n\r\n").toByteArray(Charsets.US_ASCII)
                        val out = sock.getOutputStream()
                        out.write(respHead)
                        out.write(payloadBytes)
                        out.flush()
                    }
                }
            }
        }
        return TinyLanPushServer(ss, exec, running)
    }

    @Test
    fun syncDiagnosticsNeverRendersNullRedactsSecretsAndPropagatesCancellation() {
        // 1. Null-message EOFException / NullPointerException never outputs bare "null"
        val nullEof = SyncDiagnosticException(
            stage = SyncPullStage.BUNDLE_READ,
            attemptId = "a1b2c3d4",
            userMessage = "局域网传输连接异常中断（EOFException）",
            detailMeta = "http=200 declared=36226 read=16384",
            cause = java.io.EOFException(),
        )
        val toast1 = SyncDiagnostics.formatUserFacingMessage(nullEof, "拉取同步失败")
        assertTrue(toast1.contains("读取加密同步包"))
        assertTrue(toast1.contains("a1b2c3d4"))
        assertFalse(toast1.lowercase().contains("null"))

        val rawNullNpe = NullPointerException()
        val toast2 = SyncDiagnostics.formatUserFacingMessage(rawNullNpe, "拉取同步失败")
        assertTrue(toast2.contains("NullPointerException"))
        assertFalse(toast2.lowercase().contains(": null"))
        assertFalse(toast2.endsWith("null"))

        // 2. Credential-bearing YAML/URI exception messages are redacted in both toast and sanitized log
        val secretErr = IllegalArgumentException("failed near vless://secret-uuid-999@203.0.113.9:443?password=mySecretPass#node")
        val logLine = SyncDiagnostics.formatSanitizedLogLine("pull_uri", secretErr)
        assertTrue(logLine.contains("op=pull_uri"))
        assertTrue(logLine.contains("redacted("))
        assertTrue(logLine.contains("frames=["))
        assertFalse(logLine.contains("secret-uuid-999"))
        assertFalse(logLine.contains("mySecretPass"))
        val secretToast = SyncDiagnostics.formatUserFacingMessage(secretErr, "拉取同步失败")
        assertFalse(secretToast.contains("secret-uuid-999"))
        assertFalse(secretToast.contains("mySecretPass"))

        // 3. CancellationException propagates cleanly when the parent coroutine is cancelled mid-flight,
        //    and a cancelled sibling probe never deadlocks raceWinnerBaseUrlByInfo.
        val childCancelClient = LanSyncClient(
            raceClient = OkHttpClient.Builder()
                .addInterceptor { throw CancellationException("sibling probe cancelled") }
                .build(),
        )
        val parsed = ParsedSyncUri(
            role = SyncRole.PULL,
            keyBytes = ByteArray(32) { 7 },
            sid = "0123456789abcdef",
            hosts = listOf("127.0.0.1"),
            port = 28999,
        )
        assertThrows<SyncDiagnosticException>("Cancelled probe child must close channel promptly without deadlocking") {
            runBlocking { childCancelClient.pullBySyncUri(parsed) }
        }

        val relayCancelClient = LanSyncClient(
            relayClient = OkHttpClient.Builder()
                .addInterceptor { throw CancellationException("caller cancelled") }
                .build(),
        )
        val relayParsed = ParsedSyncUri(
            role = SyncRole.RELAY_URL,
            keyBytes = ByteArray(32) { 7 },
            relayUrl = "https://relay.example.org/demo.ccsync",
        )
        assertThrows<CancellationException>("Direct CancellationException must propagate without wrapping") {
            runBlocking { relayCancelClient.pullBySyncUri(relayParsed) }
        }
    }

    private inline fun <reified T : Throwable> assertThrows(msg: String, block: () -> Unit) {
        try {
            block()
            fail(msg)
        } catch (t: Throwable) {
            if (t !is T) {
                fail("$msg (expected ${T::class.java.simpleName}, got ${t::class.java.simpleName}: ${t.message})")
            }
        }
    }
}
