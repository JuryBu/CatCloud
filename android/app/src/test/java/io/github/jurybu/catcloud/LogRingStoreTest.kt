package io.github.jurybu.catcloud

import io.github.jurybu.catcloud.data.DiagnosticExportHelper
import io.github.jurybu.catcloud.data.LogRingStore
import io.github.jurybu.catcloud.data.ProxyNodeRecord
import io.github.jurybu.catcloud.engine.SpeedTester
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

class LogRingStoreTest {

    @Test
    fun redactsPublicIpv6LiteralsWithBracketsPortsPrefixesZonesAndIpv4Mapped() {
        // Bare public IPv6 & full 8-hextet form
        assertEquals(
            "dial <IPv6> and <IPv6>",
            LogRingStore.sanitizeLine("dial 2001:db8::1 and 2001:0db8:85a3:0000:0000:8a2e:0370:7334"),
        )

        // Bracketed IPv6 with port and without port
        assertEquals(
            "connect [<IPv6>]:443 fallback [<IPv6>]",
            LogRingStore.sanitizeLine("connect [2001:db8::1]:443 fallback [2001:db8:1::abcd]"),
        )

        // Prefix CIDR notation preserves prefix length while redacting address
        assertEquals(
            "route <IPv6>/32 via <IPv6>/64",
            LogRingStore.sanitizeLine("route 2001:db8::/32 via 2001:db8:2::1/64"),
        )

        // Zone IDs on public IPv6
        assertEquals(
            "iface <IPv6> peer [<IPv6>]:8443",
            LogRingStore.sanitizeLine("iface 2001:db8::1%eth0 peer [2001:db8::2%wlan0]:8443"),
        )

        // IPv4-mapped public IPv6 must redact as <IPv6> (not ::ffff:<IP>)
        assertEquals(
            "mapped <IPv6> bracketed [<IPv6>]:443",
            LogRingStore.sanitizeLine("mapped ::ffff:203.0.113.50 bracketed [::ffff:198.51.100.10]:443"),
        )

        // Trailing log colon, key:value prefix, and non-TUN ULA
        assertEquals(
            "dial tcp <IPv6>: i/o timeout dst:<IPv6> ula=<IPv6>",
            LogRingStore.sanitizeLine("dial tcp 2001:db8::1: i/o timeout dst:2001:db8:2::9 ula=fd12:3456:789a::1"),
        )
    }

    @Test
    fun redactsIpv6AfterHexEndingLogKeysAndWithAttachedSuffixWordsOrUnbracketedPort() {
        // Log keys ending in hex characters (`c`, `e`, `6`, `d`) must NOT block IPv6 redaction
        assertEquals(
            "src:<IPv6> remote:<IPv6> ipv6:<IPv6> node:<IPv6> v6:<IPv6> failed:<IPv6> addr:<IPv6> host:<IPv6>",
            LogRingStore.sanitizeLine(
                "src:2001:db8::1 remote:2001:db8::2 ipv6:2001:db8::3 node:2001:db8::4 " +
                    "v6:2001:db8::5 failed:2001:db8::6 addr:2001:db8::7 host:2001:db8::8"
            ),
        )

        // Attached suffix words (`:eof`, `:error`, `:failed`, `:closed`) redact only the IPv6 prefix
        assertEquals("<IPv6>:eof", LogRingStore.sanitizeLine("2001:db8::1:eof"))
        assertEquals("<IPv6>:error", LogRingStore.sanitizeLine("2001:db8::1:error"))
        assertEquals("<IPv6>:error", LogRingStore.sanitizeLine("2001:0db8::1:error"))
        assertEquals("<IPv6>:failed", LogRingStore.sanitizeLine("2001:db8::1:failed"))
        assertEquals("<IPv6>:closed", LogRingStore.sanitizeLine("2001:db8::1:closed"))

        // Unbracketed 9-segment IPv6:port preserves `:443` while redacting the 8-hextet IPv6 address
        assertEquals(
            "<IPv6>:443",
            LogRingStore.sanitizeLine("2001:db8:85a3:0:0:8a2e:370:7334:443"),
        )
        assertEquals(
            "remote:<IPv6>:443 src:<IPv6>:eof mapped:<IPv6>:443",
            LogRingStore.sanitizeLine(
                "remote:2001:db8:85a3:0:0:8a2e:370:7334:443 src:2001:db8::1:eof mapped:::ffff:203.0.113.50:443"
            ),
        )

        // Negative cases: diagnostic IPv6 + suffix words, MACs, timestamps, and C++ scopes remain intact
        val preserved = LogRingStore.sanitizeLine(
            "lo=::1:eof ll=fe80::1:error tun=fdfe:dcba:9876::1:eof " +
                "tun2=fdfe:dcba:9876::2 v4map=[::ffff:127.0.0.1] " +
                "ts=12:34:56 mac=aa:bb:cc:dd:ee:ff scope=::foo unspec=::"
        )
        assertEquals(
            "lo=::1:eof ll=fe80::1:error tun=fdfe:dcba:9876::1:eof " +
                "tun2=fdfe:dcba:9876::2 v4map=[::ffff:127.0.0.1] " +
                "ts=12:34:56 mac=aa:bb:cc:dd:ee:ff scope=::foo unspec=::",
            preserved,
        )
    }

    @Test
    fun preservesAllowedDiagnosticIpv6TimestampsMacAddressesAndIdentifiers() {
        // Loopback, unspecified, link-local (with/without zone), and CatCloud TUN IPv6 addresses
        val preserved = LogRingStore.sanitizeLine(
            "unspec :: lo ::1 loPort [::1]:1080 ll fe80::1 llZone fe80::1%wlan0 " +
                "llBracket [fe80::1234:5678%rmnet_data0]:53 tun1 fdfe:dcba:9876::1/126 " +
                "tun2 [fdfe:dcba:9876::2]:53"
        )
        assertTrue(preserved.contains("unspec :: "))
        assertTrue(preserved.contains("lo ::1 "))
        assertTrue(preserved.contains("[::1]:1080"))
        assertTrue(preserved.contains("ll fe80::1 "))
        assertTrue(preserved.contains("llZone fe80::1%wlan0"))
        assertTrue(preserved.contains("[fe80::1234:5678%rmnet_data0]:53"))
        assertTrue(preserved.contains("fdfe:dcba:9876::1/126"))
        assertTrue(preserved.contains("[fdfe:dcba:9876::2]:53"))
        assertFalse(preserved.contains("<IPv6>"))

        // IPv4-mapped local/diagnostic addresses remain preserved
        val mappedAllowed = LogRingStore.sanitizeLine(
            "::ffff:127.0.0.1 ::ffff:192.168.1.5 ::ffff:172.19.0.1 ::ffff:10.0.0.8"
        )
        assertEquals("::ffff:127.0.0.1 ::ffff:192.168.1.5 ::ffff:172.19.0.1 ::ffff:10.0.0.8", mappedAllowed)

        // Timestamps, MAC addresses, C++ scopes, and URLs MUST NOT be corrupted
        val nonIpLine = "[2026-12-12 08:05:30.123][CORE] t=23:59:59 mac=aa:bb:cc:dd:ee:ff " +
            "macUpper=00:11:22:33:44:55 scope=std::vector url=https://example.com:8443/path"
        assertEquals(nonIpLine, LogRingStore.sanitizeLine(nonIpLine))
    }

    @Test
    fun retainsExistingTokenUuidUriAndIpv4RedactionRules() {
        val raw = "Bearer secretToken123456 password=mySecret99 uuid=123e4567-e89b-12d3-a456-426614174000 " +
            "mmrelay://v1/abcdef123456 trojan://pass@203.0.113.50:443 pub4=198.51.100.77 " +
            "tun4=172.19.0.1 lan4=192.168.1.10"
        val out = LogRingStore.sanitizeLine(raw)
        assertTrue(out.contains("Bearer <REDACTED>"))
        assertTrue(out.contains("password=<REDACTED>"))
        assertTrue(out.contains("mmrelay://v1/<REDACTED>"))
        assertTrue(out.contains("trojan://<REDACTED>"))
        assertTrue(out.contains("pub4=<IP>"))
        assertTrue(out.contains("tun4=172.19.0.1"))
        assertTrue(out.contains("lan4=192.168.1.10"))
        assertFalse(out.contains("secretToken123456"))
        assertFalse(out.contains("mySecret99"))
        assertFalse(out.contains("123e4567-e89b-12d3-a456-426614174000"))
        assertFalse(out.contains("198.51.100.77"))
        assertFalse(out.contains("203.0.113.50"))
    }

    @Test
    fun diagnosticExportHelperValidatesSingleSegmentFileNames() {
        assertEquals("catcloud-diag-20261212-080000.txt", DiagnosticExportHelper.sanitizeFileName("catcloud-diag-20261212-080000.txt"))
        assertNull(DiagnosticExportHelper.sanitizeFileName("../evil.txt"))
        assertNull(DiagnosticExportHelper.sanitizeFileName("sub/diag.txt"))
        assertNull(DiagnosticExportHelper.sanitizeFileName("sub\\diag.txt"))
        assertNull(DiagnosticExportHelper.sanitizeFileName("   "))
        assertNull(DiagnosticExportHelper.sanitizeFileName(".."))
    }

    @Test
    fun speedTesterUsesCompiledNameByIdAndExposesGroupQueryAndSelectApis() = runBlocking {
        val capturedRequests = ArrayList<Pair<String, String>>()
        val mockClient = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val url = req.url.toString()
                val segs = req.url.pathSegments
                capturedRequests.add(req.method to url)
                val (code, body) = when {
                    req.method == "GET" && segs == listOf("proxies", "JP-01 (2)", "delay") -> 200 to """{"delay":42}"""
                    req.method == "GET" && segs == listOf("proxies", "MainGroup") -> 200 to """{"now":"JP-01 (2)","all":["JP-01","JP-01 (2)"]}"""
                    req.method == "PUT" && segs == listOf("proxies", "MainGroup") -> 204 to ""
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

        val tester = SpeedTester(httpClient = mockClient)
        val dupNode = ProxyNodeRecord(
            id = "n-dup-2",
            name = "JP-01",
            protocol = "trojan",
            server = "203.0.113.50",
            port = 8443,
            rawConfigJson = "{}",
        )
        val latencyById = HashMap<String, Int?>()
        tester.testLatencies(
            nodes = listOf(dupNode),
            restPort = 29090,
            restSecret = "demo-secret",
            onNodeDone = { id, ms -> latencyById[id] = ms },
            compiledNameById = mapOf("n-dup-2" to "JP-01 (2)"),
        )
        assertEquals(42, latencyById["n-dup-2"])

        val selectedNow = tester.queryGroupCurrentSelection(
            restPort = 29090,
            restSecret = "demo-secret",
            groupName = "MainGroup",
        )
        assertEquals("JP-01 (2)", selectedNow)

        val ok = tester.selectProxyInGroup(
            restPort = 29090,
            restSecret = "demo-secret",
            groupName = "MainGroup",
            proxyName = "JP-01",
        )
        assertTrue(ok)
        assertNull(tester.queryGroupCurrentSelection(0, "", "MainGroup"))
        assertFalse(tester.selectProxyInGroup(0, "", "MainGroup", "JP-01"))
    }
}
