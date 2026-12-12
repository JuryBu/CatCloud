package io.github.jurybu.catcloud

import io.github.jurybu.catcloud.data.LogRingStore
import io.github.jurybu.catcloud.data.NodeFingerprint
import io.github.jurybu.catcloud.data.PreAccelRelayRecord
import io.github.jurybu.catcloud.data.ProxyNodeRecord
import io.github.jurybu.catcloud.engine.IpApiSourceData
import io.github.jurybu.catcloud.engine.IpQuerySourceData
import io.github.jurybu.catcloud.engine.SpeedTester
import io.github.jurybu.catcloud.engine.WindsurfApiResponseSignals
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NodeFingerprintTest {

    @Test
    fun nodeFingerprintIs64HexAndIgnoresDisplayMetadata() {
        val rawA = JSONObject().apply {
            put("name", "JP Tokyo 0.5x")
            put("type", "vless")
            put("server", "203.0.113.10")
            put("port", 443)
            put("uuid", "00000000-0000-4000-8000-000000000001")
            put("tls", true)
            put("servername", "Edge.Example.Invalid")
            put("network", "ws")
            put("ws-opts", JSONObject().apply {
                put("path", "/ws")
                put("headers", JSONObject().put("Host", "CDN.Example.Invalid"))
            })
            put("dialer-proxy", "⚡ 国内预加速入口")
            put("skip-cert-verify", true)
        }
        val rawB = JSONObject().apply {
            put("name", "Renamed Tokyo Node #2")
            put("type", "VLESS")
            put("server", "203.0.113.10")
            put("port", 443)
            put("uuid", "00000000-0000-4000-8000-000000000001")
            put("tls", true)
            put("sni", "edge.example.invalid")
            put("network", "WS")
            put("ws-opts", JSONObject().apply {
                put("Headers", JSONObject().put("host", "cdn.example.invalid"))
                put("PATH", "/ws")
            })
            put("skip-cert-verify", false)
        }

        val nodeA = ProxyNodeRecord(
            id = "n1",
            name = "JP Tokyo 0.5x",
            protocol = "vless",
            server = "203.0.113.10",
            port = 443,
            rawConfigJson = rawA.toString(),
        )
        val nodeB = ProxyNodeRecord(
            id = "n2",
            name = "Renamed Tokyo Node #2",
            protocol = "vless",
            server = "203.0.113.10",
            port = 443,
            rawConfigJson = rawB.toString(),
        )

        val fpA = NodeFingerprint.computeNodeFingerprint(nodeA)
        val fpB = NodeFingerprint.computeNodeFingerprint(nodeB)
        assertEquals(64, fpA.length)
        assertTrue(fpA.all { it in '0'..'9' || it in 'a'..'f' })
        assertEquals(fpA, fpB)

        // Changing UUID or reality-opts MUST produce a different fingerprint
        val rawDiffUuid = JSONObject(rawA.toString()).put("uuid", "00000000-0000-4000-8000-000000000002")
        val fpDiff = NodeFingerprint.computeNodeFingerprint(nodeA.copy(rawConfigJson = rawDiffUuid.toString()))
        assertNotEquals(fpA, fpDiff)
    }

    @Test
    fun protocolAliasesAndImplicitTlsNormalizeIdentically() {
        val hy2A = ProxyNodeRecord(
            id = "h1",
            name = "HY2-A",
            protocol = "hy2",
            server = "203.0.113.20",
            port = 443,
            rawConfigJson = JSONObject().put("password", "demo-pass").put("tls", true).toString(),
        )
        val hy2B = ProxyNodeRecord(
            id = "h2",
            name = "HY2-B",
            protocol = "hysteria2",
            server = "203.0.113.20",
            port = 443,
            rawConfigJson = JSONObject().put("password", "demo-pass").toString(),
        )
        assertEquals(
            NodeFingerprint.computeNodeFingerprint(hy2A),
            NodeFingerprint.computeNodeFingerprint(hy2B),
        )
    }

    @Test
    fun relayDedupFingerprintAndMetadataExtractors() {
        val r1 = PreAccelRelayRecord(
            id = "r1",
            name = "CN-East-1",
            server = " 198.51.100.10 ",
            port = 443,
            protocol = "HY2",
            password = "demo-password-1",
        )
        val r2 = PreAccelRelayRecord(
            id = "r2",
            name = "CN-East-Renamed",
            server = "198.51.100.10",
            port = 443,
            protocol = "hysteria2",
            password = "demo-password-2",
        )
        assertEquals(
            NodeFingerprint.relayDedupFingerprint(r1),
            NodeFingerprint.relayDedupFingerprint(r2),
        )
        assertEquals("hysteria2|198.51.100.10|443", NodeFingerprint.relayDedupKeyString(r1))

        assertEquals("JP", NodeFingerprint.detectRegionCode("🇯🇵 东京 0.5x"))
        assertEquals("SG", NodeFingerprint.detectRegionCode("新加坡狮城 2x"))
        assertEquals("TW", NodeFingerprint.detectRegionCode("🇨🇳 台湾 06 | 2x"))
        assertEquals("HK", NodeFingerprint.detectRegionCode("🇨🇳 香港 02"))
        assertEquals("MO", NodeFingerprint.detectRegionCode("🇨🇳 澳门 01"))
        assertEquals("CN", NodeFingerprint.detectRegionCode("🇨🇳 上海直连"))
        assertEquals(0.5, NodeFingerprint.extractMultiplier("🇯🇵 东京 0.5x"), 1e-6)
        assertEquals(2.0, NodeFingerprint.extractMultiplier("HK 2倍"), 1e-6)
    }

    @Test
    fun classifiesInfoNodesIpv6OnlyNodesAndPicksSmartDefault() {
        val infoTraffic = ProxyNodeRecord("n-info1", name = "剩余流量：88.5 GB", protocol = "trojan", server = "203.0.113.1", port = 443, rawConfigJson = "{}")
        val infoExpire = ProxyNodeRecord("n-info2", name = "Expire: 2027-01-01", protocol = "trojan", server = "203.0.113.2", port = 443, rawConfigJson = "{}")
        val clusterReal = ProxyNodeRecord("n-cluster", name = "日本东京集群 01", protocol = "trojan", server = "203.0.113.3", port = 443, rawConfigJson = "{}", regionCode = "JP")
        val obscureHighMult = ProxyNodeRecord("n-ad", name = "AD 3x", protocol = "trojan", server = "203.0.113.4", port = 443, rawConfigJson = "{}", regionCode = "AD", multiplier = 3.0)
        val twFast = ProxyNodeRecord("n-tw", name = "🇹🇼 台湾 1x", protocol = "trojan", server = "203.0.113.5", port = 443, rawConfigJson = "{}", regionCode = "TW", multiplier = 1.0, lastLatencyMs = 48)

        assertTrue(NodeFingerprint.isInfoProxyNode(infoTraffic))
        assertTrue(NodeFingerprint.isInfoProxyNode(infoExpire))
        assertFalse(NodeFingerprint.isInfoProxyNode(clusterReal))

        assertEquals(
            "n-tw",
            NodeFingerprint.pickSmartDefaultNodeId(listOf(infoTraffic, infoExpire, obscureHighMult, clusterReal, twFast)),
        )

        // 4 IPv6-only heuristics + dual-stack false-positive guard
        val literalV6 = ProxyNodeRecord("v6-1", name = "JP-01", protocol = "trojan", server = "[2001:db8::5]", port = 443, rawConfigJson = "{}")
        val directiveV6 = ProxyNodeRecord("v6-2", name = "SG-01", protocol = "trojan", server = "203.0.113.20", port = 443, rawConfigJson = """{"ip-version":"ipv6"}""")
        val hostLabelV6 = ProxyNodeRecord("v6-3", name = "US-01", protocol = "trojan", server = "ipv6.node.example.invalid", port = 443, rawConfigJson = "{}")
        val namedV6Only = ProxyNodeRecord("v6-4", name = "新加坡 纯IPv6 节点", protocol = "trojan", server = "203.0.113.21", port = 443, rawConfigJson = "{}")
        val dualStack = ProxyNodeRecord("v4v6", name = "HK-01-IPv6", protocol = "trojan", server = "dual-v6.example.invalid", port = 443, rawConfigJson = "{}")

        assertTrue(NodeFingerprint.isIpv6OnlyNode(literalV6))
        assertTrue(NodeFingerprint.isIpv6OnlyNode(directiveV6))
        assertTrue(NodeFingerprint.isIpv6OnlyNode(hostLabelV6))
        assertTrue(NodeFingerprint.isIpv6OnlyNode(namedV6Only))
        assertFalse(NodeFingerprint.isIpv6OnlyNode(dualStack))
    }

    @Test
    fun deduplicatesPhysicalHostRelaysByNormalizedServerAndPrefersTcp() {
        val r1Udp = PreAccelRelayRecord("r1", "CloudA-HY2", server = "198.51.100.10", port = 8443, protocol = "hysteria2", password = "demo", priority = 1)
        val r2Tcp = PreAccelRelayRecord("r2", "CloudA-AnyTLS", server = "198.51.100.10", port = 443, protocol = "anytls", password = "demo", priority = 20)
        val r3V6a = PreAccelRelayRecord("r3", "CloudB-Trojan", server = "[2001:0db8::1]", port = 443, protocol = "trojan", password = "demo", priority = 10)
        val r4V6b = PreAccelRelayRecord("r4", "CloudB-Vless", server = "2001:db8::1", port = 443, protocol = "vless", password = "00000000-0000-4000-8000-000000000001", priority = 30)
        val r5Off = PreAccelRelayRecord("r5", "Disabled", server = "198.51.100.99", port = 443, protocol = "anytls", password = "demo", enabled = false)

        val sel = NodeFingerprint.selectPhysicalHostRelays(listOf(r1Udp, r2Tcp, r3V6a, r4V6b, r5Off))
        assertEquals(2, sel.distinctHostCount)
        assertEquals(listOf("r3", "r2"), sel.primaryHostRelays.map { it.id })
        assertEquals(listOf("r1", "r4"), sel.secondaryProtocolRelays.map { it.id })
    }

    @Test
    fun evaluatesWindsurfSemanticUnlockIpPurityAndSanitizesLogs() {
        // Stable RTT median / min aggregation
        assertEquals(42, SpeedTester.selectStableRttMs(listOf(134, 23, 42)))
        assertEquals(23, SpeedTester.selectStableRttMs(listOf(134, 23)))
        assertEquals(55, SpeedTester.selectStableRttMs(listOf(55)))
        assertNull(SpeedTester.selectStableRttMs(emptyList()))

        // ASN text sanitizer removes embedded RFC 5737 IPs, compressed IPv6 & control chars
        assertEquals(
            "AS64512 Example Telecom",
            SpeedTester.sanitizeAsnText("AS64512 192.0.2.99 Example\nTelecom [2001:db8::1] [::1] 2001:db8::"),
        )
        // Pure lexical IPv6 check rejects malformed colon tokens without triggering DNS
        assertTrue(NodeFingerprint.isLiteralIpv6("::1"))
        assertTrue(NodeFingerprint.isLiteralIpv6("[2001:db8::]"))
        assertTrue(NodeFingerprint.isLiteralIpv6("::ffff:192.0.2.1"))
        assertFalse(NodeFingerprint.isLiteralIpv6("198.51.100.10:443"))
        assertFalse(NodeFingerprint.isLiteralIpv6("dead:beef"))
        assertFalse(NodeFingerprint.isLiteralIpv6(":::"))

        // Empty risk / missing fields must be rejected (never mistaken for clean)
        assertNull(SpeedTester.parseIpQueryJson(200, """{"ip":"192.0.2.1","risk":{}}"""))
        assertNull(SpeedTester.parseIpApiJson(200, """{"status":"success","countryCode":"US"}"""))

        // Clean residential US signal + valid ConnectRPC 415 gateway -> unlocked & clean
        val cleanIpq = SpeedTester.parseIpQueryJson(
            200,
            """{"ip":"192.0.2.10","location":{"country_code":"US"},"isp":{"asn":"AS64512","org":"Demo Fiber"},"risk":{"is_proxy":false,"is_vpn":false,"is_tor":false,"is_datacenter":false,"risk_score":5}}""",
        )
        val cleanIpApi = SpeedTester.parseIpApiJson(
            200,
            """{"status":"success","countryCode":"US","as":"AS64512 Demo Fiber","proxy":false,"hosting":false}""",
        )
        val mergedClean = SpeedTester.mergeIpPuritySignals(cleanIpq, cleanIpApi)
        assertEquals("clean", mergedClean.ipRiskLevel)
        assertEquals(true, mergedClean.ipClean)
        assertEquals("AS64512 Demo Fiber", mergedClean.ipAsn)

        val (okClean, detailClean) = SpeedTester.evaluateWindsurfSemanticUnlock(
            WindsurfApiResponseSignals(status = 415, viaHeader = "1.1 google", contentType = "text/plain"),
            mergedClean,
        )
        assertTrue(okClean)
        assertTrue(detailClean.contains("ok_clean"))
        assertFalse(detailClean.contains("192.0.2.10"))

        // High-risk proxy IP blocks Windsurf even if gateway responds 415
        val riskIp = SpeedTester.mergeIpPuritySignals(
            IpQuerySourceData(countryCode = "US", isProxy = true, riskScore = 92),
            IpApiSourceData(countryCode = "US", proxy = true, hosting = true),
        )
        assertEquals("proxy_risk", riskIp.ipRiskLevel)
        assertEquals(false, riskIp.ipClean)
        val (okRisk, _) = SpeedTester.evaluateWindsurfSemanticUnlock(
            WindsurfApiResponseSignals(status = 415, hasAcceptPost = true),
            riskIp,
        )
        assertFalse(okRisk)

        // Conservative geo union: HK in either source triggers geo_blocked
        val hkBroadcast = SpeedTester.mergeIpPuritySignals(
            IpQuerySourceData(countryCode = "US", isProxy = false, isDatacenter = false),
            IpApiSourceData(countryCode = "HK", proxy = false, hosting = false),
        )
        val (okGeo, detailGeo) = SpeedTester.evaluateWindsurfSemanticUnlock(
            WindsurfApiResponseSignals(status = 415, hasAcceptPost = true),
            hkBroadcast,
        )
        assertFalse(okGeo)
        assertTrue(detailGeo.contains("geo_blocked"))

        // LogRingStore masks non-loopback IPv4 while preserving 127.0.0.1 and 0.0.0.0
        val sanitized = LogRingStore.sanitizeLine("dial 198.51.100.77 via 127.0.0.1 bind 0.0.0.0 v1.19.34")
        assertEquals("dial <IP> via 127.0.0.1 bind 0.0.0.0 v1.19.34", sanitized)
    }
}
