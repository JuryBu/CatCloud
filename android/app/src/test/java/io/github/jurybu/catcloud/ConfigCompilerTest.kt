package io.github.jurybu.catcloud

import io.github.jurybu.catcloud.data.AppSettings
import io.github.jurybu.catcloud.data.CHAIN_DIALER_CLEARED_SENTINEL
import io.github.jurybu.catcloud.data.MultiGroupRecord
import io.github.jurybu.catcloud.data.PreAccelDispatchStrategy
import io.github.jurybu.catcloud.data.PreAccelLbStrategy
import io.github.jurybu.catcloud.data.PreAccelRelayRecord
import io.github.jurybu.catcloud.data.ProxyMode
import io.github.jurybu.catcloud.data.ProxyNodeRecord
import io.github.jurybu.catcloud.data.RouteMode
import io.github.jurybu.catcloud.engine.ConfigCompiler
import io.github.jurybu.catcloud.vpn.CatCloudVpnService
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor
import java.util.Base64

class ConfigCompilerTest {

    private fun sampleNode(
        id: String,
        name: String,
        port: Int = 8443,
        is443: Boolean = false,
        server: String = "203.0.113.50",
        dialerProxy: String? = null,
        chainDialerTarget: String? = null,
        enabled: Boolean = true,
        rawExtra: Map<String, Any?> = emptyMap(),
    ): ProxyNodeRecord {
        val raw = JSONObject().apply {
            put("name", name)
            put("type", "trojan")
            put("server", server)
            put("port", port)
            put("password", "demo-password")
            put("udp", true)
            if (dialerProxy != null) put("dialer-proxy", dialerProxy)
            for ((k, v) in rawExtra) {
                put(k, v)
            }
        }
        return ProxyNodeRecord(
            id = id,
            name = name,
            protocol = "trojan",
            server = server,
            port = port,
            rawConfigJson = raw.toString(),
            is443Native = is443,
            enabled = enabled,
            chainDialerTarget = chainDialerTarget,
        )
    }

    private fun sampleRelay(
        id: String,
        name: String,
        proto: String,
        server: String,
        sni: String? = null,
    ): PreAccelRelayRecord = PreAccelRelayRecord(
        id = id,
        name = name,
        provider = "demo",
        region = "CN-EAST",
        server = server,
        port = 443,
        protocol = proto,
        password = if (proto == "vless") "00000000-0000-4000-8000-000000000099" else "demo-relay-pass",
        sni = sni,
        skipCertVerify = true,
        priority = 10,
        enabled = true,
    )

    @Suppress("UNCHECKED_CAST")
    private fun parseYaml(yaml: String): Map<String, Any?> =
        Yaml(SafeConstructor(LoaderOptions())).load<Map<String, Any?>>(yaml)

    @Test
    fun enforcesPureIp443NoSniAndDomestic204AndStripsProcessNameRules() {
        // Strict validator rejects SNI on domestic :443 relay
        try {
            ConfigCompiler.validateRelayStrict(
                sampleRelay("bad", "BadRelay", "anytls", "198.51.100.10", sni = "forbidden.example.invalid")
            )
            fail("Expected validation error for non-empty SNI on domestic :443 relay")
        } catch (_: IllegalArgumentException) {
            // Expected
        }

        // All 11/11 overseas probe domains must be rejected for domestic pre-accel probe URL
        val allElevenOverseas = listOf(
            "https://www.gstatic.com/generate_204",
            "https://www.google.com/generate_204",
            "https://www.googleapis.com/generate_204",
            "https://lh3.googleusercontent.com/generate_204",
            "https://www.youtube.com/generate_204",
            "https://cp.cloudflare.com/generate_204",
            "http://captive.apple.com/hotspot-detect.html",
            "http://detectportal.firefox.com/canonical.html",
            "http://connectivitycheck.android.com/generate_204",
            "http://www.msftconnecttest.com/connecttest.txt",
            "http://www.msftncsi.com/ncsi.txt",
        )
        assertEquals(ConfigCompiler.FORBIDDEN_DOMESTIC_PROBE_SUFFIXES.size, allElevenOverseas.size)
        for (overseas in allElevenOverseas) {
            try {
                ConfigCompiler.validateDomesticProbeUrl(overseas)
                fail("Overseas probe URL must be rejected: $overseas")
            } catch (_: IllegalArgumentException) {
                // Expected
            }
        }

        val settings = AppSettings(
            proxyMode = ProxyMode.RULE,
            routeMode = RouteMode.SINGLE,
            activeSingleNodeId = "n1",
            preaccelEnabled = true,
            preaccelSkip443Native = true,
            domesticDirectEnabled = true,
            blockQuicUdp443 = true,
        )
        val relays = listOf(
            sampleRelay("r-any", "Relay-AnyTLS", "anytls", "198.51.100.10", sni = "must-be-ignored.invalid"),
            sampleRelay("r-vless", "Relay-VLESS", "vless", "198.51.100.11", sni = "must-be-empty.invalid"),
            sampleRelay("r-hy2", "Relay-HY2", "hysteria2", "198.51.100.12", sni = "must-be-ignored.invalid"),
        )
        val nodes = listOf(
            sampleNode("n1", "Node-8443", port = 8443, is443 = false),
            sampleNode("n2", "Node-443-Native", port = 443, is443 = true),
        )

        val compiled = ConfigCompiler.compile(
            settings = settings,
            nodes = nodes,
            groups = emptyList(),
            relays = relays,
            extraPrependRules = listOf(
                "PROCESS-NAME,catcloud-probe-core.exe,DIRECT",
                "PROCESS-PATH,/usr/bin/demo,DIRECT",
                "DOMAIN-SUFFIX,campus.example.edu.cn,DIRECT",
            ),
        )
        assertEquals(3, compiled.relayCount)
        assertEquals(1, compiled.dialerWrappedCount) // n1 wrapped, n2 (443 native) skipped
        assertEquals(1320, compiled.effectiveTunMtu)
        assertFalse(compiled.multiCloudLbActive) // AUTO defaults to resilient two-tier select -> fallback
        assertEquals(3, compiled.distinctRelayHosts)
        assertEquals(ConfigCompiler.SINGLE_NODE_GROUP, compiled.controllerGroupName)
        assertEquals("Node-8443", compiled.activeGroupOrNodeName)
        assertEquals("Node-8443", compiled.compiledNodeNameById["n1"])
        assertEquals("Node-443-Native", compiled.compiledNodeNameById["n2"])

        val doc = parseYaml(compiled.yaml)
        assertEquals(true, doc["ipv6"])
        assertEquals(45, doc["keep-alive-idle"])
        assertEquals("off", doc["find-process-mode"])
        assertEquals("memconservative", doc["geodata-loader"])
        @Suppress("UNCHECKED_CAST")
        val tun = doc["tun"] as Map<String, Any?>
        assertEquals(false, tun["enable"])

        @Suppress("UNCHECKED_CAST")
        val proxies = doc["proxies"] as List<Map<String, Any?>>
        val anyTlsProxy = proxies.first { it["name"] == "Relay-AnyTLS" }
        assertEquals(0, anyTlsProxy["min-idle-session"])
        assertEquals(10, anyTlsProxy["idle-session-check-interval"])
        assertEquals(15, anyTlsProxy["idle-session-timeout"])
        assertEquals(false, anyTlsProxy["tfo"])
        assertEquals(true, anyTlsProxy["skip-cert-verify"])
        assertFalse(anyTlsProxy.containsKey("sni"))

        val vlessProxy = proxies.first { it["name"] == "Relay-VLESS" }
        assertEquals("", vlessProxy["servername"])
        assertEquals(false, vlessProxy["tfo"])
        assertEquals(true, vlessProxy["skip-cert-verify"])

        val hy2Proxy = proxies.first { it["name"] == "Relay-HY2" }
        assertFalse("Hy2 relay must omit hardcoded up cap to enable BBR", hy2Proxy.containsKey("up"))
        assertFalse("Hy2 relay must omit hardcoded down cap to enable BBR", hy2Proxy.containsKey("down"))
        assertFalse(hy2Proxy.containsKey("sni"))

        @Suppress("UNCHECKED_CAST")
        val groups = doc["proxy-groups"] as List<Map<String, Any?>>
        assertTrue("AUTO strategy must not create inner load-balance group", groups.none { it["name"] == ConfigCompiler.PREACCEL_LB_GROUP })
        val fbGroup = groups.first { it["name"] == ConfigCompiler.PREACCEL_FALLBACK_GROUP }
        assertEquals(ConfigCompiler.DEFAULT_DOMESTIC_204_PRIMARY, fbGroup["url"])
        assertEquals("204", fbGroup["expected-status"])
        @Suppress("UNCHECKED_CAST")
        val fbMembers = fbGroup["proxies"] as List<String>
        assertEquals("Relay-AnyTLS", fbMembers.first())
        assertEquals("DIRECT", fbMembers.last()) // fail-open

        @Suppress("UNCHECKED_CAST")
        val rules = doc["rules"] as List<String>
        assertTrue(rules.none { it.uppercase().startsWith("PROCESS-NAME") || it.uppercase().startsWith("PROCESS-PATH") })
        assertTrue(rules.contains("IP-CIDR,198.51.100.10/32,DIRECT,no-resolve"))
        assertTrue(rules.contains("DOMAIN-SUFFIX,cn,DIRECT"))
        assertTrue(rules.contains("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,qq.com)),DIRECT"))
        assertTrue(rules.contains("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,wechat.com)),DIRECT"))
        assertTrue(rules.contains("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,tencentcs.com)),DIRECT"))
        assertTrue(rules.contains("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"))

        @Suppress("UNCHECKED_CAST")
        val dns = doc["dns"] as Map<String, Any?>
        @Suppress("UNCHECKED_CAST")
        val nsPolicy = dns["nameserver-policy"] as Map<String, List<String>>
        assertEquals(
            listOf(
                "system",
                "https://223.5.5.5/dns-query#DIRECT",
                "https://1.12.12.12/dns-query#DIRECT",
            ),
            nsPolicy["+.edu.cn"],
        )
        assertTrue(nsPolicy["+.edu.cn"]!!.none { it.contains(":853") })
    }

    @Test
    fun prunesActiveSetOver32NodesInRuleModeAndKeepsAllInGlobalMode() {
        val nodes = (1..60).map { i ->
            sampleNode(
                id = "n-$i",
                name = "Node-$i",
                server = "node$i.example.invalid",
                dialerProxy = if (i == 1) "Node-2" else null,
            )
        }
        val group = MultiGroupRecord(
            id = "g-main",
            name = "MainGroup",
            memberNodeIds = listOf("n-1", "n-3"),
            activeNodeId = "n-1",
        )

        val ruleSettings = AppSettings(
            proxyMode = ProxyMode.RULE,
            routeMode = RouteMode.GROUP,
            activeGroupId = "g-main",
        )
        val prunedCompiled = ConfigCompiler.compile(ruleSettings, nodes, listOf(group), emptyList())
        assertTrue(prunedCompiled.pruned)
        // Only n-1, n-3 (group members) + n-2 (transitive dialer-proxy of n-1) survive = 3 / 60 (~95% pruned!)
        assertEquals(3, prunedCompiled.activeNodeCount)
        assertEquals("MainGroup", prunedCompiled.controllerGroupName)
        assertTrue(prunedCompiled.yaml.contains("node1.example.invalid"))
        assertTrue(prunedCompiled.yaml.contains("node2.example.invalid"))
        assertFalse(prunedCompiled.yaml.contains("node55.example.invalid"))

        val globalSettings = ruleSettings.copy(proxyMode = ProxyMode.GLOBAL)
        val globalCompiled = ConfigCompiler.compile(globalSettings, nodes, listOf(group), emptyList())
        assertFalse(globalCompiled.pruned)
        assertEquals(60, globalCompiled.activeNodeCount)
        assertEquals("MainGroup", globalCompiled.controllerGroupName)
    }

    @Test
    fun compilesLoopbackMixedProxyAuthAndRetainsExtraIncludedNodesInControllerGroup() {
        val nodes = (1..60).map { i ->
            sampleNode(id = "n-$i", name = "Node-$i", server = "node$i.example.invalid")
        }
        val group = MultiGroupRecord(
            id = "g-main",
            name = "MainGroup",
            memberNodeIds = listOf("n-1"),
            activeNodeId = "n-1",
        )
        val groupSettings = AppSettings(
            proxyMode = ProxyMode.RULE,
            routeMode = RouteMode.GROUP,
            activeGroupId = "g-main",
        )

        val compiledGroup = ConfigCompiler.compile(
            settings = groupSettings,
            nodes = nodes,
            groups = listOf(group),
            relays = emptyList(),
            extraIncludedNodeIds = setOf("n-45", "n-50"),
            localMixedPort = 28888,
            localMixedSecret = "demo-mixed-secret-01",
        )
        assertTrue(compiledGroup.pruned)
        assertEquals(3, compiledGroup.activeNodeCount)
        assertEquals("MainGroup", compiledGroup.controllerGroupName)
        assertEquals(28888, compiledGroup.localMixedPort)
        assertEquals("demo-mixed-secret-01", compiledGroup.localMixedSecret)

        val doc = parseYaml(compiledGroup.yaml)
        assertEquals(28888, doc["mixed-port"])
        assertEquals("127.0.0.1", doc["bind-address"])
        assertEquals(listOf("catcloud:demo-mixed-secret-01"), doc["authentication"])

        @Suppress("UNCHECKED_CAST")
        val proxyGroups = doc["proxy-groups"] as List<Map<String, Any?>>
        val mainGroupMap = proxyGroups.first { it["name"] == "MainGroup" }
        @Suppress("UNCHECKED_CAST")
        val members = mainGroupMap["proxies"] as List<String>
        assertEquals("Node-1", members.first())
        assertTrue(members.contains("Node-45"))
        assertTrue(members.contains("Node-50"))
        assertFalse(members.contains("Node-55"))

        // Verify CatCloudVpnService YAML extractor matches compiled mixed-port & secret accurately
        assertEquals(28888 to "demo-mixed-secret-01", CatCloudVpnService.extractLoopbackMixedConfig(compiledGroup.yaml))

        // RouteMode.SINGLE always exposes SINGLE_NODE_GROUP as controllerGroupName and includes extra nodes
        val singleSettings = AppSettings(
            proxyMode = ProxyMode.RULE,
            routeMode = RouteMode.SINGLE,
            activeSingleNodeId = "n-1",
        )
        val compiledSingle = ConfigCompiler.compile(
            settings = singleSettings,
            nodes = nodes,
            groups = emptyList(),
            relays = emptyList(),
            extraIncludedNodeIds = setOf("n-40"),
        )
        assertEquals(ConfigCompiler.SINGLE_NODE_GROUP, compiledSingle.controllerGroupName)
        assertEquals("Node-1", compiledSingle.activeGroupOrNodeName)
        val singleDoc = parseYaml(compiledSingle.yaml)
        @Suppress("UNCHECKED_CAST")
        val singleGroups = singleDoc["proxy-groups"] as List<Map<String, Any?>>
        val singleGroupMap = singleGroups.first { it["name"] == ConfigCompiler.SINGLE_NODE_GROUP }
        @Suppress("UNCHECKED_CAST")
        val singleMembers = singleGroupMap["proxies"] as List<String>
        assertEquals("Node-1", singleMembers.first())
        assertTrue(singleMembers.contains("Node-40"))

        // RouteMode.GROUP with no groups falls back to DEFAULT_FALLBACK_GROUP
        val fallbackCompiled = ConfigCompiler.compile(
            settings = groupSettings,
            nodes = nodes.take(3),
            groups = emptyList(),
            relays = emptyList(),
        )
        assertEquals(ConfigCompiler.DEFAULT_FALLBACK_GROUP, fallbackCompiled.controllerGroupName)

        // Loopback port allocator yields valid ephemeral port
        assertTrue(ConfigCompiler.allocateLoopbackPort() in 1..65535)
    }

    @Test
    fun multiCloudDeduplicatesPhysicalHostByServerAndExcludesDirectFromInnerLb() {
        val relays = listOf(
            sampleRelay("r-host1-udp", "Host1-HY2", "hysteria2", "198.51.100.10").copy(port = 8443, priority = 1),
            sampleRelay("r-host1-tcp", "Host1-AnyTLS", "anytls", "198.51.100.10").copy(port = 443, priority = 10),
            sampleRelay("r-host2-tcp", "Host2-Trojan", "trojan", "198.51.100.20").copy(port = 443, priority = 20),
        )
        val nodes = listOf(sampleNode("n1", "Node-8443", port = 8443))

        // AUTO defaults to resilient two-tier select -> fallback even with >= 2 physical hosts
        val autoSettings = AppSettings(
            preaccelEnabled = true,
            preaccelDispatchStrategy = PreAccelDispatchStrategy.AUTO,
            preaccelLbStrategy = PreAccelLbStrategy.CONSISTENT_HASHING,
            activeSingleNodeId = "n1",
        )
        val autoCompiled = ConfigCompiler.compile(autoSettings, nodes, emptyList(), relays)
        assertFalse(autoCompiled.multiCloudLbActive)
        assertEquals(2, autoCompiled.distinctRelayHosts)
        assertEquals(1320, autoCompiled.effectiveTunMtu)
        val autoDoc = parseYaml(autoCompiled.yaml)
        @Suppress("UNCHECKED_CAST")
        val autoGroups = autoDoc["proxy-groups"] as List<Map<String, Any?>>
        assertTrue(autoGroups.none { it["name"] == ConfigCompiler.PREACCEL_LB_GROUP })

        // Explicit LOAD_BALANCE with >= 2 physical hosts activates multi-cloud LB group
        val lbSettings = autoSettings.copy(preaccelDispatchStrategy = PreAccelDispatchStrategy.LOAD_BALANCE)
        val compiled = ConfigCompiler.compile(lbSettings, nodes, emptyList(), relays)
        assertTrue(compiled.multiCloudLbActive)
        assertEquals(2, compiled.distinctRelayHosts)
        assertEquals(1320, compiled.effectiveTunMtu)

        val doc = parseYaml(compiled.yaml)
        @Suppress("UNCHECKED_CAST")
        val groups = doc["proxy-groups"] as List<Map<String, Any?>>
        val lbGroup = groups.first { it["name"] == ConfigCompiler.PREACCEL_LB_GROUP }
        assertEquals("load-balance", lbGroup["type"])
        assertEquals("consistent-hashing", lbGroup["strategy"])
        assertEquals(false, lbGroup["lazy"])
        assertEquals("204", lbGroup["expected-status"])
        @Suppress("UNCHECKED_CAST")
        val lbMembers = lbGroup["proxies"] as List<String>
        // TCP streams preferred per physical host; same-host UDP stays in outer fallback; DIRECT never enters LB
        assertEquals(listOf("Host1-AnyTLS", "Host2-Trojan"), lbMembers)
        assertFalse(lbMembers.contains("DIRECT"))
        assertFalse(lbMembers.contains("Host1-HY2"))

        val fbGroup = groups.first { it["name"] == ConfigCompiler.PREACCEL_FALLBACK_GROUP }
        @Suppress("UNCHECKED_CAST")
        val fbMembers = fbGroup["proxies"] as List<String>
        assertEquals(listOf(ConfigCompiler.PREACCEL_LB_GROUP, "Host1-HY2", "DIRECT"), fbMembers)

        // Switching to FALLBACK disables inner load-balance group
        val fbOnlyCompiled = ConfigCompiler.compile(
            lbSettings.copy(preaccelDispatchStrategy = PreAccelDispatchStrategy.FALLBACK, preaccelActiveRelayId = "r-host2-tcp"),
            nodes,
            emptyList(),
            relays,
        )
        assertFalse(fbOnlyCompiled.multiCloudLbActive)
        val fbOnlyDoc = parseYaml(fbOnlyCompiled.yaml)
        @Suppress("UNCHECKED_CAST")
        val fbOnlyGroups = fbOnlyDoc["proxy-groups"] as List<Map<String, Any?>>
        assertTrue(fbOnlyGroups.none { it["name"] == ConfigCompiler.PREACCEL_LB_GROUP })
    }

    @Test
    fun sanitizesTcpBusinessNodesSkipsIpv6OnlyNodesAndComputesDynamicTunMtu() {
        val anyTlsRaw = JSONObject().apply {
            put("name", "Biz-AnyTLS")
            put("type", "anytls")
            put("server", "203.0.113.40")
            put("port", 8443)
            put("password", "demo-pass")
            put("tfo", true)
            put("min-idle-session", 4)
        }
        val hy2Raw = JSONObject().apply {
            put("name", "Biz-HY2")
            put("type", "hysteria2")
            put("server", "203.0.113.41")
            put("port", 8443)
            put("password", "demo-pass")
        }
        val ipv6OnlyRaw = JSONObject().apply {
            put("name", "JP-IPv6-Only")
            put("type", "trojan")
            put("server", "2001:db8::10")
            put("port", 8443)
            put("password", "demo-pass")
        }
        val dualStackRaw = JSONObject().apply {
            put("name", "HK-01-IPv6")
            put("type", "trojan")
            put("server", "203.0.113.42")
            put("port", 8443)
            put("password", "demo-pass")
        }
        val danglingRaw = JSONObject().apply {
            put("name", "Dangling-Dialer")
            put("type", "trojan")
            put("server", "203.0.113.43")
            put("port", 8443)
            put("password", "demo-pass")
            put("dialer-proxy", "NonExistentUpstream")
        }

        val nodes = listOf(
            ProxyNodeRecord("n-any", name = "Biz-AnyTLS", protocol = "anytls", server = "203.0.113.40", port = 8443, rawConfigJson = anyTlsRaw.toString()),
            ProxyNodeRecord("n-hy2", name = "Biz-HY2", protocol = "hysteria2", server = "203.0.113.41", port = 8443, rawConfigJson = hy2Raw.toString()),
            ProxyNodeRecord("n-v6", name = "JP-IPv6-Only", protocol = "trojan", server = "2001:db8::10", port = 8443, rawConfigJson = ipv6OnlyRaw.toString()),
            ProxyNodeRecord("n-dual", name = "HK-01-IPv6", protocol = "trojan", server = "203.0.113.42", port = 8443, rawConfigJson = dualStackRaw.toString()),
        )
        val ipv4Relay = sampleRelay("r-v4", "Relay-V4", "anytls", "198.51.100.10").copy(supportsIpv6 = false)

        val compiled = ConfigCompiler.compile(
            settings = AppSettings(preaccelEnabled = true, activeSingleNodeId = "n-any"),
            nodes = nodes,
            groups = emptyList(),
            relays = listOf(ipv4Relay),
        )
        assertEquals(1320, compiled.effectiveTunMtu)
        // n-any and n-dual wrapped; n-hy2 (UDP) and n-v6 (IPv6-only over IPv4 relay) skipped
        assertEquals(2, compiled.dialerWrappedCount)

        val doc = parseYaml(compiled.yaml)
        @Suppress("UNCHECKED_CAST")
        val proxies = doc["proxies"] as List<Map<String, Any?>>
        val bizAny = proxies.first { it["name"] == "Biz-AnyTLS" }
        assertEquals(false, bizAny["tfo"])
        assertEquals(0, bizAny["min-idle-session"])
        assertEquals(10, bizAny["idle-session-check-interval"])
        assertEquals(15, bizAny["idle-session-timeout"])
        assertEquals(ConfigCompiler.PREACCEL_SELECT_GROUP, bizAny["dialer-proxy"])

        val bizHy2 = proxies.first { it["name"] == "Biz-HY2" }
        assertFalse(bizHy2.containsKey("tfo"))
        assertFalse(bizHy2.containsKey("dialer-proxy"))

        val v6Proxy = proxies.first { it["name"] == "JP-IPv6-Only" }
        assertFalse(v6Proxy.containsKey("dialer-proxy"))

        val dualProxy = proxies.first { it["name"] == "HK-01-IPv6" }
        assertEquals(ConfigCompiler.PREACCEL_SELECT_GROUP, dualProxy["dialer-proxy"])

        // When all enabled relays support IPv6, IPv6-only node gets wrapped
        val ipv6Relay = ipv4Relay.copy(supportsIpv6 = true)
        val compiledV6 = ConfigCompiler.compile(
            settings = AppSettings(preaccelEnabled = true, activeSingleNodeId = "n-v6"),
            nodes = listOf(nodes[2]),
            groups = emptyList(),
            relays = listOf(ipv6Relay),
        )
        assertEquals(1, compiledV6.dialerWrappedCount)

        // Dangling dialer-proxy stripped before MTU calculation -> effectiveTunMtu stays 1500
        val danglingNode = ProxyNodeRecord(
            id = "n-dang",
            name = "Dangling-Dialer",
            protocol = "trojan",
            server = "203.0.113.43",
            port = 8443,
            rawConfigJson = danglingRaw.toString(),
        )
        val noDialerCompiled = ConfigCompiler.compile(
            settings = AppSettings(preaccelEnabled = false, activeSingleNodeId = "n-dang"),
            nodes = listOf(danglingNode),
            groups = emptyList(),
            relays = emptyList(),
        )
        assertEquals(1500, noDialerCompiled.effectiveTunMtu)
    }

    @Test
    fun supportsLogicalRulesRegexQuantifiersWindsurfDomainsEncryptedDnsAndCustomRulesOnly() {
        val nodes = (1..40).map { i -> sampleNode("n-$i", "Node-$i", server = "node$i.example.invalid") }
        val mainGroup = MultiGroupRecord(
            id = "g-main",
            name = "MainGroup",
            memberNodeIds = listOf("n-1"),
            activeNodeId = "n-1",
            matchRules = listOf(
                "@ai_domains",
                "AND,((NETWORK,TCP),(OR,((DST-PORT,443),(DST-PORT,8443)))),MainGroup",
                "DOMAIN-REGEX,^api-[0-9]{1,3}\\.example\\.invalid$",
            ),
        )
        val sideGroup = MultiGroupRecord(
            id = "g-side",
            name = "SideGroup",
            memberNodeIds = listOf("n-35"),
            activeNodeId = "n-35",
        )
        val settings = AppSettings(
            proxyMode = ProxyMode.RULE,
            routeMode = RouteMode.GROUP,
            activeGroupId = "g-main",
            globalPrependRules = listOf(
                "OR,((DOMAIN-SUFFIX,dev.example.invalid),(IP-CIDR,192.0.2.0/24,no-resolve)),SideGroup",
                "DOMAIN-REGEX,^cdn-[a-z]{2,4}\\.example\\.invalid$,SideGroup",
            ),
            globalAppendRules = listOf("DOMAIN-SUFFIX,tail.example.invalid,DIRECT"),
        )
        val compiled = ConfigCompiler.compile(settings, nodes, listOf(mainGroup, sideGroup), emptyList())
        // SideGroup referenced by globalPrependRules must survive >32 node pruning!
        assertTrue(compiled.yaml.contains("Node-35"))

        val doc = parseYaml(compiled.yaml)
        @Suppress("UNCHECKED_CAST")
        val rules = doc["rules"] as List<String>
        assertTrue(rules.contains("OR,((DOMAIN-SUFFIX,dev.example.invalid),(IP-CIDR,192.0.2.0/24,no-resolve)),SideGroup"))
        assertTrue(rules.contains("DOMAIN-REGEX,^cdn-[a-z]{2,4}\\.example\\.invalid$,SideGroup"))
        assertTrue(rules.contains("AND,((NETWORK,TCP),(OR,((DST-PORT,443),(DST-PORT,8443)))),MainGroup"))
        assertTrue(rules.contains("DOMAIN-REGEX,^api-[0-9]{1,3}\\.example\\.invalid$,MainGroup"))
        assertTrue(rules.contains("DOMAIN-SUFFIX,codeiumdata.com,MainGroup"))
        assertTrue(rules.contains("DOMAIN-SUFFIX,devin.ai,MainGroup"))
        assertTrue(rules.contains("DOMAIN-SUFFIX,cognition.ai,MainGroup"))
        assertTrue(rules.contains("DOMAIN-SUFFIX,exafunction.com,MainGroup"))
        assertTrue(rules.contains("DOMAIN-SUFFIX,tail.example.invalid,DIRECT"))

        @Suppress("UNCHECKED_CAST")
        val dns = doc["dns"] as Map<String, Any?>
        assertEquals(false, dns["ipv6"])
        assertEquals(50, dns["ipv6-timeout"])
        @Suppress("UNCHECKED_CAST")
        val directNs = dns["direct-nameserver"] as List<String>
        assertEquals(
            listOf(
                "https://223.5.5.5/dns-query#DIRECT&disable-ipv6=true",
                "https://1.12.12.12/dns-query#DIRECT&disable-ipv6=true",
            ),
            directNs,
        )
        @Suppress("UNCHECKED_CAST")
        val mainNs = dns["nameserver"] as List<String>
        assertEquals(directNs, mainNs)
        assertTrue(directNs.none { it.contains(":853") })
        @Suppress("UNCHECKED_CAST")
        val proxyServerNs = dns["proxy-server-nameserver"] as List<String>
        assertEquals(
            listOf(
                "https://223.5.5.5/dns-query",
                "https://1.12.12.12/dns-query",
            ),
            proxyServerNs,
        )
        assertTrue(proxyServerNs.none { it.contains("#DIRECT") })
        @Suppress("UNCHECKED_CAST")
        val fakeIpFilter = dns["fake-ip-filter"] as List<String>
        assertTrue(fakeIpFilter.contains("+.wechat.com"))
        assertTrue(fakeIpFilter.contains("+.tencent-cloud.net"))
        @Suppress("UNCHECKED_CAST")
        val ff = dns["fallback-filter"] as Map<String, Any?>
        @Suppress("UNCHECKED_CAST")
        val ffDomains = ff["domain"] as List<String>
        for (wsf in listOf("+.windsurf.com", "+.codeium.com", "+.codeiumdata.com", "+.devin.ai", "+.cognition.ai", "+.exafunction.com")) {
            assertTrue("Missing $wsf in fallback-filter.domain", ffDomains.contains(wsf))
        }

        // customRulesOnly keeps safety rules + global custom rules + MATCH, skips built-in domestic/QUIC/group rules
        val customOnlyCompiled = ConfigCompiler.compile(
            settings.copy(customRulesOnly = true),
            nodes,
            listOf(mainGroup, sideGroup),
            emptyList(),
        )
        val customDoc = parseYaml(customOnlyCompiled.yaml)
        @Suppress("UNCHECKED_CAST")
        val customRules = customDoc["rules"] as List<String>
        assertTrue(customRules.contains("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve"))
        assertTrue(customRules.contains("DOMAIN-SUFFIX,tail.example.invalid,DIRECT"))
        assertTrue(customRules.any { it.startsWith("MATCH,") })
        assertFalse(customRules.contains("DOMAIN-SUFFIX,cn,DIRECT"))
        assertFalse(customRules.contains("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"))
        assertFalse(customRules.contains("DOMAIN-SUFFIX,codeiumdata.com,MainGroup"))
    }

    @Test
    fun alignsDesktopV034RelayNameSanitizationHttps204SnifferLogLevelAndHeaderComments() {
        // 1. Relay proxy name sanitization replaces `/`, `\`, `#` and strips control chars
        assertEquals(
            "🚀 DemoRelay（主力·¥68／年）",
            ConfigCompiler.sanitizeCompiledRelayProxyName("  🚀 DemoRelay（主力·¥68/年） "),
        )
        assertEquals(
            "Relay＼B＃1",
            ConfigCompiler.sanitizeCompiledRelayProxyName("Relay\\B#1\r\n\t"),
        )

        // 2. Default domestic 204 URLs are HTTPS and legacy HTTP remains accepted
        val defaultSettings = AppSettings()
        assertEquals("https://connectivitycheck.platform.hicloud.com/generate_204", defaultSettings.preaccelProbeUrl)
        assertEquals("https://connect.rom.miui.com/generate_204", defaultSettings.preaccelFallbackProbeUrl)
        assertEquals(
            "http://connectivitycheck.platform.hicloud.com/generate_204",
            ConfigCompiler.validateDomesticProbeUrl("http://connectivitycheck.platform.hicloud.com/generate_204"),
        )

        // 3. Compile with slash-containing relay name, custom logLevel, tunStack, protectCatLinkDirect=false
        val relayWithSlash = sampleRelay("r-slash", "DemoRelay/443#Main", "hysteria2", "198.51.100.15")
        val anyTlsRelay = sampleRelay("r-any", "DemoRelay\\AnyTLS", "anytls", "198.51.100.16")
        val node = sampleNode("n1", "DemoNode", port = 8443)
        val settings = AppSettings(
            activeSingleNodeId = "n1",
            preaccelEnabled = true,
            logLevel = "debug",
            tunStack = "mixed",
            protectCatLinkDirect = false,
        )
        val compiled = ConfigCompiler.compile(settings, listOf(node), emptyList(), listOf(relayWithSlash, anyTlsRelay))

        // Header comments present at top of YAML and parsed accurately by CatCloudVpnService
        val firstLines = compiled.yaml.lines().take(3)
        assertEquals("# catcloud-tun-stack: mixed", firstLines[0])
        assertEquals("# catcloud-protect-catlink: false", firstLines[1])
        assertEquals("# catcloud-bypass-domestic-apps: true", firstLines[2])
        val meta = CatCloudVpnService.extractYamlHeaderMeta(compiled.yaml)
        assertEquals("mixed", meta.tunStack)
        assertFalse(meta.protectCatLink)
        assertTrue(meta.bypassDomesticApps)

        // Default header meta when comments are absent (legacy YAML stays compatible with bypassDomesticApps=false)
        val defaultMeta = CatCloudVpnService.extractYamlHeaderMeta("mode: rule\n")
        assertEquals("gvisor", defaultMeta.tunStack)
        assertTrue(defaultMeta.protectCatLink)
        assertFalse(defaultMeta.bypassDomesticApps)

        // Private CIDR exclusions never include 172.16.0.0/12 (preserves IPv4 TUN 172.19.0.1/30 & DNS 172.19.0.2)
        // and never include fc00::/7 (preserves IPv6 TUN fdfe:dcba:9876::1/126 & DNS fdfe:dcba:9876::2).
        assertTrue(CatCloudVpnService.EXCLUDED_PRIVATE_CIDRS.contains("10.0.0.0/8"))
        assertTrue(CatCloudVpnService.EXCLUDED_PRIVATE_CIDRS.contains("192.168.0.0/16"))
        assertTrue(CatCloudVpnService.EXCLUDED_PRIVATE_CIDRS.contains("fe80::/10"))
        assertFalse(CatCloudVpnService.EXCLUDED_PRIVATE_CIDRS.any { it.startsWith("172.") })
        assertFalse(CatCloudVpnService.EXCLUDED_PRIVATE_CIDRS.any { it.lowercase().startsWith("fc00:") || it.lowercase().startsWith("fd") })
        assertEquals("io.github.jurybu.catlink", CatCloudVpnService.CATLINK_PACKAGE_NAME)

        val doc = parseYaml(compiled.yaml)
        assertEquals("debug", doc["log-level"])

        // Invalid log-level falls back cleanly to "info"
        val invalidLevelDoc = parseYaml(
            ConfigCompiler.compile(settings.copy(logLevel = "verbose"), listOf(node), emptyList(), emptyList()).yaml
        )
        assertEquals("info", invalidLevelDoc["log-level"])

        // Sniffer HTTP override-destination must be false
        @Suppress("UNCHECKED_CAST")
        val sniffer = doc["sniffer"] as Map<String, Any?>
        @Suppress("UNCHECKED_CAST")
        val sniffMap = sniffer["sniff"] as Map<String, Any?>
        @Suppress("UNCHECKED_CAST")
        val httpSniff = sniffMap["HTTP"] as Map<String, Any?>
        assertEquals(false, httpSniff["override-destination"])

        // Compiled relay names are sanitized and Hy2 omits up/down while AnyTLS uses 10/15
        @Suppress("UNCHECKED_CAST")
        val proxies = doc["proxies"] as List<Map<String, Any?>>
        val hy2 = proxies.first { it["name"] == "DemoRelay／443＃Main" }
        assertFalse(hy2.containsKey("up"))
        assertFalse(hy2.containsKey("down"))
        val anyTls = proxies.first { it["name"] == "DemoRelay＼AnyTLS" }
        assertEquals(10, anyTls["idle-session-check-interval"])
        assertEquals(15, anyTls["idle-session-timeout"])

        // Dump report formatter never leaks secrets or public IPs
        val dumpText = CatCloudVpnService.formatSanitizedDumpReport(
            version = "0.2.0",
            running = true,
            state = "running",
            uptimeSec = 120L,
            tunMtu = 1400,
            tunStack = "gvisor",
            perAppMode = "bypass",
            protectCatLinkDirect = true,
            activeNodeName = "DemoNode",
            controllerGroupName = ConfigCompiler.SINGLE_NODE_GROUP,
            activeNodeCount = 1,
            watchdogStatus = "healthy_2_of_2 (25s)",
            lastError = "dial 203.0.113.50 Bearer supersecret123456",
            heapUsedMiB = 12L,
            heapMaxMiB = 256L,
            totalPssKiB = 24576,
            crashReports = "",
            recentLogs = listOf("[2026-12-11 21:00:00.000][VPN] password=demo-secret-value"),
        )
        assertTrue(dumpText.contains("tunStack=gvisor"))
        assertTrue(dumpText.contains("protectCatLinkDirect=true"))
        assertFalse(dumpText.contains("supersecret123456"))
        assertFalse(dumpText.contains("demo-secret-value"))
        assertFalse(dumpText.contains("203.0.113.50"))
    }

    @Test
    fun ipv6RootEnabledDomesticIpv6CidrsDirectDomainsNoDot853AndRelayIpVersion() {
        val v4DomainRelay = sampleRelay("r-dom", "Relay-Domain", "anytls", "relay.example.invalid").copy(supportsIpv6 = false)
        val v4IpRelay = sampleRelay("r-v4", "Relay-IPv4", "trojan", "198.51.100.10").copy(supportsIpv6 = false)
        val v6CapableRelay = sampleRelay("r-dual", "Relay-Dual", "anytls", "dual.example.invalid").copy(supportsIpv6 = true)
        val literalV6Relay = sampleRelay("r-v6", "Relay-V6", "trojan", "2001:db8::10").copy(supportsIpv6 = false)
        val node = sampleNode("n1", "DemoNode", port = 8443)

        val compiled = ConfigCompiler.compile(
            settings = AppSettings(
                activeSingleNodeId = "n1",
                preaccelEnabled = true,
                domesticDirectEnabled = true,
            ),
            nodes = listOf(node),
            groups = emptyList(),
            relays = listOf(v4DomainRelay, v4IpRelay, v6CapableRelay, literalV6Relay),
        )
        assertFalse("Compiled YAML must never contain DoT :853", compiled.yaml.contains(":853"))
        assertFalse("Compiled YAML must never contain tls:// DoT", compiled.yaml.contains("tls://"))

        val doc = parseYaml(compiled.yaml)
        assertEquals(true, doc["ipv6"])
        @Suppress("UNCHECKED_CAST")
        val dns = doc["dns"] as Map<String, Any?>
        assertEquals(false, dns["ipv6"])
        assertEquals(50, dns["ipv6-timeout"])

        @Suppress("UNCHECKED_CAST")
        val proxies = doc["proxies"] as List<Map<String, Any?>>
        assertEquals("ipv4", proxies.first { it["name"] == "Relay-Domain" }["ip-version"])
        assertEquals("ipv4", proxies.first { it["name"] == "Relay-IPv4" }["ip-version"])
        assertFalse(proxies.first { it["name"] == "Relay-Dual" }.containsKey("ip-version"))
        assertFalse(proxies.first { it["name"] == "Relay-V6" }.containsKey("ip-version"))

        @Suppress("UNCHECKED_CAST")
        val rules = doc["rules"] as List<String>
        for (cidr in listOf(
            "2408:8000::/20", "2409:8000::/20", "240e::/18", "240c::/20",
            "2402:4e00::/32", "2400:3200::/32", "2407:c080::/32", "2404:c800::/32",
        )) {
            assertTrue("Missing domestic IPv6 CIDR rule for $cidr", rules.contains("IP-CIDR6,$cidr,DIRECT,no-resolve"))
        }
        assertFalse(rules.contains("IP-CIDR6,2408::/20,DIRECT,no-resolve"))
        assertFalse(rules.contains("IP-CIDR6,2409::/20,DIRECT,no-resolve"))
        assertFalse(rules.contains("IP-CIDR6,240e::/20,DIRECT,no-resolve"))

        // Verify real China Unicom, China Mobile, and China Telecom IPv6 addresses match DOMESTIC_IPV6_DIRECT_CIDRS
        fun ipv6MatchesCidr(ip: String, cidr: String): Boolean {
            val slash = cidr.indexOf('/')
            val prefixBits = cidr.substring(slash + 1).toInt()
            val addrBytes = ConfigCompiler.parseLiteralIpBytesForExclude(ip) ?: return false
            val netBytes = ConfigCompiler.parseLiteralIpBytesForExclude(cidr.substring(0, slash)) ?: return false
            if (addrBytes.size != 16 || netBytes.size != 16) return false
            val fullBytes = prefixBits / 8
            val remBits = prefixBits % 8
            for (idx in 0 until fullBytes) {
                if (addrBytes[idx] != netBytes[idx]) return false
            }
            if (remBits > 0) {
                val mask = (0xFF shl (8 - remBits)) and 0xFF
                if ((addrBytes[fullBytes].toInt() and mask) != (netBytes[fullBytes].toInt() and mask)) return false
            }
            return true
        }
        assertTrue(
            "China Unicom 2408:8207::1 must match 2408:8000::/20",
            ConfigCompiler.DOMESTIC_IPV6_DIRECT_CIDRS.any { ipv6MatchesCidr("2408:8207::1", it) },
        )
        assertTrue(
            "China Mobile 2409:8900::1 must match 2409:8000::/20",
            ConfigCompiler.DOMESTIC_IPV6_DIRECT_CIDRS.any { ipv6MatchesCidr("2409:8900::1", it) },
        )
        assertTrue(
            "China Telecom 240e:390::1 must match 240e::/18",
            ConfigCompiler.DOMESTIC_IPV6_DIRECT_CIDRS.any { ipv6MatchesCidr("240e:390::1", it) },
        )

        for (dom in listOf(
            "ztems.com", "nubia.com", "weatherol.com", "sogou.com", "getui.com",
            "weixin.com", "kuiniuca.com", "onethingpcs.com", "zhuanzfx.com",
            "qzone.qq.com", "weixinbridge.com", "servicewechat.com", "myapp.com",
            "qcloudcdn.com", "smtcdns.com", "bytefcdn.com", "xhscdn.net",
            "heytapimage.com", "redmagic.gg", "music.126.net", "12306.cn",
        )) {
            assertTrue("Missing domestic direct domain rule for $dom", rules.contains("DOMAIN-SUFFIX,$dom,DIRECT"))
        }

        // Virtual TUN DNS :853 Private-DNS probe fast-reject must precede private LAN DIRECT rules
        val v4DotReject = "AND,((DST-PORT,853),(IP-CIDR,172.19.0.2/32,no-resolve)),REJECT"
        val v6DotReject = "AND,((DST-PORT,853),(IP-CIDR6,fdfe:dcba:9876::2/128,no-resolve)),REJECT"
        val idxV4Reject = rules.indexOf(v4DotReject)
        val idxV6Reject = rules.indexOf(v6DotReject)
        val idxLan172 = rules.indexOf("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve")
        val idxLanFc00 = rules.indexOf("IP-CIDR6,fc00::/7,DIRECT,no-resolve")
        assertTrue("Missing IPv4 TUN DNS 853 REJECT rule", idxV4Reject >= 0)
        assertTrue("Missing IPv6 TUN DNS 853 REJECT rule", idxV6Reject >= 0)
        assertTrue("IPv4 TUN DNS 853 REJECT must precede 172.16.0.0/12 DIRECT", idxV4Reject < idxLan172)
        assertTrue("IPv6 TUN DNS 853 REJECT must precede fc00::/7 DIRECT", idxV6Reject < idxLanFc00)
        for (quicDom in listOf("qcloudcdn.com", "byteimg.com", "douyinvod.com", "xhscdn.com", "xhscdn.net", "alicdn.com")) {
            assertTrue(
                "Missing domestic QUIC direct rule for $quicDom",
                rules.contains("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,$quicDom)),DIRECT"),
            )
        }

        // Disabling domesticDirectEnabled omits domestic IPv6 CIDRs & domestic domain list,
        // while retaining TUN virtual DNS 853 fast-reject safety rules.
        val noDomestic = ConfigCompiler.compile(
            settings = AppSettings(activeSingleNodeId = "n1", domesticDirectEnabled = false),
            nodes = listOf(node),
            groups = emptyList(),
            relays = emptyList(),
        )
        @Suppress("UNCHECKED_CAST")
        val noDomRules = parseYaml(noDomestic.yaml)["rules"] as List<String>
        assertFalse(noDomRules.contains("IP-CIDR6,2408:8000::/20,DIRECT,no-resolve"))
        assertFalse(noDomRules.contains("DOMAIN-SUFFIX,ztems.com,DIRECT"))
        assertFalse(noDomRules.contains("DOMAIN-SUFFIX,weatherol.com,DIRECT"))
        assertTrue(noDomRules.contains(v4DotReject))
        assertTrue(noDomRules.contains(v6DotReject))
    }

    @Test
    fun bypassDomesticAppsHeaderRespectsRuleGlobalCustomRulesOnlyAndExposes42DomesticPackages() {
        val node = sampleNode("n1", "DemoNode", port = 8443)

        // RULE + bypassDomesticApps=true + customRulesOnly=false -> true
        val ruleEnabled = ConfigCompiler.compile(
            settings = AppSettings(
                activeSingleNodeId = "n1",
                proxyMode = ProxyMode.RULE,
                customRulesOnly = false,
                bypassDomesticApps = true,
            ),
            nodes = listOf(node),
            groups = emptyList(),
            relays = emptyList(),
        )
        assertTrue(ruleEnabled.yaml.contains("# catcloud-bypass-domestic-apps: true"))
        assertTrue(CatCloudVpnService.extractYamlHeaderMeta(ruleEnabled.yaml).bypassDomesticApps)

        // GLOBAL mode automatically disables domestic app bypass
        val globalMode = ConfigCompiler.compile(
            settings = AppSettings(
                activeSingleNodeId = "n1",
                proxyMode = ProxyMode.GLOBAL,
                customRulesOnly = false,
                bypassDomesticApps = true,
            ),
            nodes = listOf(node),
            groups = emptyList(),
            relays = emptyList(),
        )
        assertTrue(globalMode.yaml.contains("# catcloud-bypass-domestic-apps: false"))
        assertFalse(CatCloudVpnService.extractYamlHeaderMeta(globalMode.yaml).bypassDomesticApps)

        // customRulesOnly=true automatically disables domestic app bypass
        val customOnly = ConfigCompiler.compile(
            settings = AppSettings(
                activeSingleNodeId = "n1",
                proxyMode = ProxyMode.RULE,
                customRulesOnly = true,
                bypassDomesticApps = true,
            ),
            nodes = listOf(node),
            groups = emptyList(),
            relays = emptyList(),
        )
        assertTrue(customOnly.yaml.contains("# catcloud-bypass-domestic-apps: false"))
        assertFalse(CatCloudVpnService.extractYamlHeaderMeta(customOnly.yaml).bypassDomesticApps)

        // Explicit bypassDomesticApps=false emits false
        val explicitOff = ConfigCompiler.compile(
            settings = AppSettings(
                activeSingleNodeId = "n1",
                proxyMode = ProxyMode.RULE,
                customRulesOnly = false,
                bypassDomesticApps = false,
            ),
            nodes = listOf(node),
            groups = emptyList(),
            relays = emptyList(),
        )
        assertTrue(explicitOff.yaml.contains("# catcloud-bypass-domestic-apps: false"))
        assertFalse(CatCloudVpnService.extractYamlHeaderMeta(explicitOff.yaml).bypassDomesticApps)

        // Domestic direct package list has exactly 42 unique apps covering core domestic IM/payment/media/store apps
        val pkgs = CatCloudVpnService.DOMESTIC_DIRECT_APP_PACKAGES
        assertEquals(42, pkgs.size)
        assertEquals(42, pkgs.toSet().size)
        for (expectedPkg in listOf(
            "com.tencent.mobileqq",
            "com.tencent.mm",
            "com.eg.android.AlipayGphone",
            "com.autonavi.minimap",
            "tv.danmaku.bili",
            "com.xingin.xhs",
            "cn.nubia.neostore",
            "com.huawei.appmarket",
        )) {
            assertTrue("Missing domestic package $expectedPkg", pkgs.contains(expectedPkg))
        }
    }

    @Test
    fun dynamicExcludeCidrsStrictlyFilterNonPublicIpsCapAt16AndParseHeaderMeta() {
        val relays = listOf(
            // Valid public literal relays (RFC 5737 & RFC 3849)
            sampleRelay("r-pub1", "Pub-1", "anytls", "198.51.100.10").copy(priority = 1),
            sampleRelay("r-pub2", "Pub-2", "anytls", "203.0.113.20").copy(priority = 2),
            sampleRelay("r-pub-dup", "Pub-Dup", "trojan", "198.51.100.10").copy(priority = 3),
            sampleRelay("r-pub-v6", "Pub-V6", "anytls", "2001:db8::10").copy(priority = 4, supportsIpv6 = true),
            // Forbidden non-public / hostname relays MUST be filtered out
            sampleRelay("r-dom", "Dom", "anytls", "relay.example.invalid"),
            sampleRelay("r-lo", "Lo", "anytls", "127.0.0.1"),
            sampleRelay("r-p10", "Priv10", "anytls", "10.0.0.1"),
            sampleRelay("r-p172", "Priv172", "anytls", "172.16.5.5"),
            sampleRelay("r-tun", "Tun", "anytls", "172.19.0.1"),
            sampleRelay("r-p192", "Priv192", "anytls", "192.168.1.1"),
            sampleRelay("r-cgnat", "Cgnat", "anytls", "100.64.0.1"),
            sampleRelay("r-ll", "LinkLocal", "anytls", "169.254.1.1"),
            sampleRelay("r-fakeip", "FakeIp", "anytls", "198.18.0.1"),
            sampleRelay("r-fakeip2", "FakeIp2", "anytls", "198.19.10.2"),
            sampleRelay("r-v6lo", "V6Lo", "anytls", "::1"),
            sampleRelay("r-v6ll", "V6LL", "anytls", "fe80::1"),
            sampleRelay("r-v6ula", "V6Ula", "anytls", "fc00::1"),
            sampleRelay("r-v6tun", "V6Tun", "anytls", "fdfe:dcba:9876::1"),
            sampleRelay("r-v4map", "V4Map", "anytls", "::ffff:198.51.100.9"),
            // Disabled public relay MUST be skipped
            sampleRelay("r-disabled", "Disabled", "anytls", "192.0.2.99").copy(enabled = false),
        )
        val node = sampleNode("n1", "DemoNode", port = 8443)
        val compiled = ConfigCompiler.compile(
            settings = AppSettings(
                activeSingleNodeId = "n1",
                preaccelEnabled = true,
                preaccelAutoFailover = false,
                preaccelActiveRelayId = "r-pub1",
            ),
            nodes = listOf(node),
            groups = emptyList(),
            relays = relays,
        )
        val meta = CatCloudVpnService.extractYamlHeaderMeta(compiled.yaml)
        assertEquals(
            listOf("198.51.100.10/32", "203.0.113.20/32", "2001:db8::10/128"),
            meta.excludeCidrs,
        )
        assertTrue(meta.preaccelEnabled)
        assertFalse(meta.preaccelAutoFailover)
        assertTrue(meta.preaccelManualPinned)

        // Cap at 16 entries even when > 20 distinct public literal relays are enabled
        val manyRelays = (1..22).map { i ->
            sampleRelay("r-$i", "Pub-$i", "anytls", "198.51.100.$i")
        }
        val cappedCompiled = ConfigCompiler.compile(
            settings = AppSettings(activeSingleNodeId = "n1", preaccelEnabled = true),
            nodes = listOf(node),
            groups = emptyList(),
            relays = manyRelays,
        )
        val cappedMeta = CatCloudVpnService.extractYamlHeaderMeta(cappedCompiled.yaml)
        assertEquals(ConfigCompiler.MAX_DYNAMIC_EXCLUDE_CIDRS, cappedMeta.excludeCidrs.size)

        // Tampered header with broad prefixes, private/TUN/Fake-IP/fc00::/7 must be rejected on parse
        val tamperedYaml = """
            # catcloud-tun-stack: gvisor
            # catcloud-protect-catlink: true
            # catcloud-exclude-cidrs: 172.16.0.0/12,fc00::/7,198.18.0.0/15,0.0.0.0/0,::/0,198.51.100.0/24,127.0.0.1/32,172.19.0.2/32,fdfe:dcba:9876::1/128,198.51.100.10/32,2001:db8::10/128
            mode: rule
        """.trimIndent()
        val parsedTampered = CatCloudVpnService.extractYamlHeaderMeta(tamperedYaml)
        assertEquals(listOf("198.51.100.10/32", "2001:db8::10/128"), parsedTampered.excludeCidrs)
    }

    @Test
    fun extraProxyOnlyNodeIdsMaintainThreeWayIsolationAndPreferredSelectedByGroupAppliesSafely() {
        val nodes = (1..40).map { i ->
            when (i) {
                1 -> sampleNode("n-1", "Node-Active-443", port = 443, is443 = true, server = "node1.example.invalid")
                35 -> sampleNode("n-35", "Node-Active-443", port = 8443, is443 = false, server = "node35.example.invalid")
                36 -> sampleNode("n-36", "Node-Probe-8443", port = 8443, is443 = false, server = "node36.example.invalid")
                else -> sampleNode("n-$i", "Node-$i", port = 8443, is443 = false, server = "node$i.example.invalid")
            }
        }
        val relay = sampleRelay("r-1", "Relay-1", "anytls", "198.51.100.10")
        val settings = AppSettings(
            proxyMode = ProxyMode.RULE,
            routeMode = RouteMode.SINGLE,
            activeSingleNodeId = "n-1",
            preaccelEnabled = true,
            preaccelSkip443Native = true,
        )

        // Baseline: only active 443-native node compiled -> dialerWrappedCount = 0, effectiveTunMtu = 1500
        val baseline = ConfigCompiler.compile(settings, nodes, emptyList(), listOf(relay))
        assertEquals(1, baseline.activeNodeCount)
        assertEquals(0, baseline.dialerWrappedCount)
        assertEquals(1500, baseline.effectiveTunMtu)

        // Temporary probe expansion via extraProxyOnlyNodeIds:
        // 1) Enters top-level proxies & compiledNodeNameById (with disambiguated duplicate name)
        // 2) NEVER enters SINGLE_NODE_GROUP or any proxy-group
        // 3) NEVER alters effectiveTunMtu / activeNodeCount / dialerWrappedCount
        val expanded = ConfigCompiler.compile(
            settings = settings,
            nodes = nodes,
            groups = emptyList(),
            relays = listOf(relay),
            extraProxyOnlyNodeIds = setOf("n-35", "n-36"),
        )
        assertEquals(1, expanded.activeNodeCount)
        assertEquals(0, expanded.dialerWrappedCount)
        assertEquals(1500, expanded.effectiveTunMtu)
        assertEquals("Node-Active-443", expanded.compiledNodeNameById["n-1"])
        assertEquals("Node-Active-443 (2)", expanded.compiledNodeNameById["n-35"])
        assertEquals("Node-Probe-8443", expanded.compiledNodeNameById["n-36"])

        val expDoc = parseYaml(expanded.yaml)
        @Suppress("UNCHECKED_CAST")
        val proxies = expDoc["proxies"] as List<Map<String, Any?>>
        val probeDup = proxies.first { it["name"] == "Node-Active-443 (2)" }
        val probe36 = proxies.first { it["name"] == "Node-Probe-8443" }
        assertEquals(ConfigCompiler.PREACCEL_SELECT_GROUP, probeDup["dialer-proxy"])
        assertEquals(ConfigCompiler.PREACCEL_SELECT_GROUP, probe36["dialer-proxy"])

        @Suppress("UNCHECKED_CAST")
        val groups = expDoc["proxy-groups"] as List<Map<String, Any?>>
        val singleGroup = groups.first { it["name"] == ConfigCompiler.SINGLE_NODE_GROUP }
        @Suppress("UNCHECKED_CAST")
        val singleMembers = singleGroup["proxies"] as List<String>
        assertEquals(listOf("Node-Active-443"), singleMembers)
        assertFalse(singleMembers.contains("Node-Active-443 (2)"))
        assertFalse(singleMembers.contains("Node-Probe-8443"))

        // preferredSelectedByGroup sets default-selected and promotes preferred member to index 0
        // ONLY on matching select groups with valid member names; ignores LB groups and unknown targets
        val selectGroup = MultiGroupRecord(
            id = "g-sel",
            name = "SelectPool",
            mode = "sticky_best",
            memberNodeIds = listOf("n-2", "n-3"),
            activeNodeId = "n-2",
        )
        val lbGroup = MultiGroupRecord(
            id = "g-lb",
            name = "LbPool",
            mode = "load_balance_round_robin",
            memberNodeIds = listOf("n-2", "n-3"),
            independentRouting = true,
        )
        val prefCompiled = ConfigCompiler.compile(
            settings = AppSettings(
                proxyMode = ProxyMode.RULE,
                routeMode = RouteMode.GROUP,
                activeGroupId = "g-sel",
                preaccelEnabled = true,
            ),
            nodes = nodes.take(5),
            groups = listOf(selectGroup, lbGroup),
            relays = listOf(relay),
            preferredSelectedByGroup = mapOf(
                "SelectPool" to "Node-3",
                "LbPool" to "Node-3",
                ConfigCompiler.PREACCEL_SELECT_GROUP to "DIRECT",
            ),
        )
        val prefDoc = parseYaml(prefCompiled.yaml)
        @Suppress("UNCHECKED_CAST")
        val prefGroups = prefDoc["proxy-groups"] as List<Map<String, Any?>>
        val selMap = prefGroups.first { it["name"] == "SelectPool" }
        assertEquals("Node-3", selMap["default-selected"])
        @Suppress("UNCHECKED_CAST")
        assertEquals("Node-3", (selMap["proxies"] as List<String>).first())

        val preSelMap = prefGroups.first { it["name"] == ConfigCompiler.PREACCEL_SELECT_GROUP }
        assertEquals("DIRECT", preSelMap["default-selected"])
        @Suppress("UNCHECKED_CAST")
        assertEquals("DIRECT", (preSelMap["proxies"] as List<String>).first())

        val lbMap = prefGroups.first { it["name"] == "LbPool" }
        assertFalse(lbMap.containsKey("default-selected"))

        // Unknown target in preferredSelectedByGroup is safely ignored
        val ignoredPrefCompiled = ConfigCompiler.compile(
            settings = AppSettings(proxyMode = ProxyMode.RULE, routeMode = RouteMode.GROUP, activeGroupId = "g-sel"),
            nodes = nodes.take(5),
            groups = listOf(selectGroup),
            relays = emptyList(),
            preferredSelectedByGroup = mapOf("SelectPool" to "NonExistentNode"),
        )
        @Suppress("UNCHECKED_CAST")
        val ignoredSelMap = (parseYaml(ignoredPrefCompiled.yaml)["proxy-groups"] as List<Map<String, Any?>>)
            .first { it["name"] == "SelectPool" }
        assertFalse(ignoredSelMap.containsKey("default-selected"))
    }

    @Test
    fun vpnNetworkMonitorPureHelpersEnforceGraceWindowDnsOnlyUpdateAndPriorityRanking() {
        // Transport rank: ETHERNET > WIFI > CELLULAR, VALIDATED breaks ties within same transport
        val ethValid = CatCloudVpnService.computePhysicalNetworkRank(true, false, false, true)
        val ethUnval = CatCloudVpnService.computePhysicalNetworkRank(true, false, false, false)
        val wifiValid = CatCloudVpnService.computePhysicalNetworkRank(false, true, false, true)
        val wifiUnval = CatCloudVpnService.computePhysicalNetworkRank(false, true, false, false)
        val cellValid = CatCloudVpnService.computePhysicalNetworkRank(false, false, true, true)
        val cellUnval = CatCloudVpnService.computePhysicalNetworkRank(false, false, true, false)
        assertTrue(ethValid > ethUnval)
        assertTrue(ethUnval > wifiValid)
        assertTrue(wifiValid > wifiUnval)
        assertTrue(wifiUnval > cellValid)
        assertTrue(cellValid > cellUnval)

        // Sorted DNS normalization ignores order jitter and strips loopback/TUN DNS
        assertEquals(
            "114.114.114.114,223.5.5.5",
            CatCloudVpnService.normalizeSortedDnsList(listOf("223.5.5.5", "114.114.114.114", "172.19.0.2", "127.0.0.1")),
        )
        assertEquals(
            CatCloudVpnService.normalizeSortedDnsList(listOf("223.5.5.5", "114.114.114.114")),
            CatCloudVpnService.normalizeSortedDnsList(listOf("114.114.114.114", "223.5.5.5")),
        )

        // Inside 3500ms startup grace window: NEVER schedule nativeResetNetwork even if handle changes
        assertEquals(
            CatCloudVpnService.Companion.NetworkTransitionAction.IGNORE,
            CatCloudVpnService.evaluatePrimaryNetworkTransition(
                previousHandle = 100L,
                newHandle = 200L,
                previousSortedDns = "223.5.5.5",
                newSortedDns = "223.5.5.5",
                elapsedSinceStartMs = 1_200L,
            ),
        )
        assertEquals(
            CatCloudVpnService.Companion.NetworkTransitionAction.UPDATE_DNS_ONLY,
            CatCloudVpnService.evaluatePrimaryNetworkTransition(
                previousHandle = 100L,
                newHandle = 200L,
                previousSortedDns = "223.5.5.5",
                newSortedDns = "114.114.114.114",
                elapsedSinceStartMs = 3_499L,
            ),
        )

        // After 3500ms grace window: same primary handle + same DNS -> IGNORE
        assertEquals(
            CatCloudVpnService.Companion.NetworkTransitionAction.IGNORE,
            CatCloudVpnService.evaluatePrimaryNetworkTransition(
                previousHandle = 100L,
                newHandle = 100L,
                previousSortedDns = "114.114.114.114,223.5.5.5",
                newSortedDns = "114.114.114.114,223.5.5.5",
                elapsedSinceStartMs = 10_000L,
            ),
        )

        // After grace window: same primary handle + DNS changed -> UPDATE_DNS_ONLY (never drops sockets!)
        assertEquals(
            CatCloudVpnService.Companion.NetworkTransitionAction.UPDATE_DNS_ONLY,
            CatCloudVpnService.evaluatePrimaryNetworkTransition(
                previousHandle = 100L,
                newHandle = 100L,
                previousSortedDns = "223.5.5.5",
                newSortedDns = "1.12.12.12,223.5.5.5",
                elapsedSinceStartMs = 10_000L,
            ),
        )

        // After grace window: primary handle truly changed -> SCHEDULE_RESET_AND_UPDATE_DNS
        assertEquals(
            CatCloudVpnService.Companion.NetworkTransitionAction.SCHEDULE_RESET_AND_UPDATE_DNS,
            CatCloudVpnService.evaluatePrimaryNetworkTransition(
                previousHandle = 100L,
                newHandle = 200L,
                previousSortedDns = "223.5.5.5",
                newSortedDns = "223.5.5.5",
                elapsedSinceStartMs = 3_500L,
            ),
        )

        // Started offline (OFFLINE_NETWORK_HANDLE = -1L) -> first physical network after grace window triggers reset
        assertEquals(
            CatCloudVpnService.Companion.NetworkTransitionAction.SCHEDULE_RESET_AND_UPDATE_DNS,
            CatCloudVpnService.evaluatePrimaryNetworkTransition(
                previousHandle = CatCloudVpnService.OFFLINE_NETWORK_HANDLE,
                newHandle = 100L,
                previousSortedDns = "",
                newSortedDns = "223.5.5.5",
                elapsedSinceStartMs = 4_000L,
            ),
        )
        assertEquals(
            CatCloudVpnService.Companion.NetworkTransitionAction.UPDATE_DNS_ONLY,
            CatCloudVpnService.evaluatePrimaryNetworkTransition(
                previousHandle = CatCloudVpnService.OFFLINE_NETWORK_HANDLE,
                newHandle = 100L,
                previousSortedDns = "",
                newSortedDns = "223.5.5.5",
                elapsedSinceStartMs = 1_500L,
            ),
        )
    }

    @Test
    fun threeHopChainCompilesCleanlyWithoutNestingPreaccelClearsSentinelAndReservesGroupNames() {
        val relay = sampleRelay("r-cn", "CN-Relay", "anytls", "198.51.100.10")
        val frontNode = sampleNode("n-front", "HK-Entry", port = 8443)
        // Intentionally collide node name with visible group name "FrontPool"
        val collidingFrontNode = sampleNode("n-front-dup", "FrontPool", port = 8443)
        val landingViaNode = sampleNode(
            id = "n-exit-node",
            name = "US-Exit-Node",
            port = 8443,
            chainDialerTarget = ProxyNodeRecord.encodeNodeChainTarget("n-front"),
        )
        val landingViaGroup = sampleNode(
            id = "n-exit-group",
            name = "US-Exit-Group",
            port = 8443,
            chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-front"),
        )
        val landingViaCollidingNode = sampleNode(
            id = "n-exit-dup",
            name = "US-Exit-DupNode",
            port = 8443,
            chainDialerTarget = ProxyNodeRecord.encodeNodeChainTarget("n-front-dup"),
        )
        val clearedLegacyNode = sampleNode(
            id = "n-cleared",
            name = "Cleared-Legacy",
            port = 443,
            is443 = true,
            dialerProxy = "HK-Entry",
            chainDialerTarget = CHAIN_DIALER_CLEARED_SENTINEL,
            rawExtra = mapOf("dialer_proxy" to "OldUnderscoreProxy"),
        )

        val frontGroup = MultiGroupRecord(
            id = "g-front",
            name = "FrontPool",
            memberNodeIds = listOf("n-front", "n-front-dup"),
            activeNodeId = "n-front",
        )
        val bizGroup = MultiGroupRecord(
            id = "g-biz",
            name = "BizPool",
            memberNodeIds = listOf("n-exit-node", "n-exit-group", "n-exit-dup", "n-cleared"),
            activeNodeId = "n-exit-group",
        )

        val compiled = ConfigCompiler.compile(
            settings = AppSettings(
                proxyMode = ProxyMode.RULE,
                routeMode = RouteMode.GROUP,
                activeGroupId = "g-biz",
                preaccelEnabled = true,
                preaccelSkip443Native = true,
            ),
            nodes = listOf(
                frontNode,
                collidingFrontNode,
                landingViaNode,
                landingViaGroup,
                landingViaCollidingNode,
                clearedLegacyNode,
            ),
            groups = listOf(frontGroup, bizGroup),
            relays = listOf(relay),
        )

        assertEquals(ConfigCompiler.DOUBLE_HOP_TUN_MTU, compiled.effectiveTunMtu)
        // Only the two non-chained 8443 front nodes consume PREACCEL_SELECT_GROUP;
        // landing nodes bind their upstream relay and cleared 443-native node skips preaccel.
        assertEquals(2, compiled.dialerWrappedCount)
        assertEquals(setOf("g-front"), compiled.chainOnlyGroupIds)
        assertEquals(listOf("FrontPool"), compiled.chainGroupNames)
        assertTrue(compiled.warnings.isEmpty())

        // Group name "FrontPool" is pre-reserved; colliding node receives disambiguated suffix
        assertEquals("FrontPool (2)", compiled.compiledNodeNameById["n-front-dup"])

        val doc = parseYaml(compiled.yaml)
        @Suppress("UNCHECKED_CAST")
        val proxies = doc["proxies"] as List<Map<String, Any?>>
        val frontProxy = proxies.first { it["name"] == "HK-Entry" }
        val collidingProxy = proxies.first { it["name"] == "FrontPool (2)" }
        val exitNodeProxy = proxies.first { it["name"] == "US-Exit-Node" }
        val exitGroupProxy = proxies.first { it["name"] == "US-Exit-Group" }
        val exitDupProxy = proxies.first { it["name"] == "US-Exit-DupNode" }
        val clearedProxy = proxies.first { it["name"] == "Cleared-Legacy" }

        assertEquals(ConfigCompiler.PREACCEL_SELECT_GROUP, frontProxy["dialer-proxy"])
        assertEquals(ConfigCompiler.PREACCEL_SELECT_GROUP, collidingProxy["dialer-proxy"])
        assertEquals("HK-Entry", exitNodeProxy["dialer-proxy"])
        assertEquals("FrontPool", exitGroupProxy["dialer-proxy"])
        assertEquals("FrontPool (2)", exitDupProxy["dialer-proxy"])
        assertFalse(clearedProxy.containsKey("dialer-proxy"))
        assertFalse(clearedProxy.containsKey("dialer_proxy"))

        @Suppress("UNCHECKED_CAST")
        val compiledGroups = doc["proxy-groups"] as List<Map<String, Any?>>
        val compiledFrontGroup = compiledGroups.first { it["name"] == "FrontPool" }
        @Suppress("UNCHECKED_CAST")
        assertEquals(listOf("HK-Entry", "FrontPool (2)"), compiledFrontGroup["proxies"] as List<String>)
    }

    @Test
    fun jointFixedPointPruningRetainsChainedFrontGroupNodesAndFallbackPoolOver32Nodes() {
        val nodes = (1..60).map { i ->
            when (i) {
                1 -> sampleNode(
                    id = "n-1",
                    name = "Landing-1",
                    server = "node1.example.invalid",
                    chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-front"),
                )
                20 -> sampleNode(
                    id = "n-20",
                    name = "MidRelay-20",
                    server = "node20.example.invalid",
                    chainDialerTarget = ProxyNodeRecord.encodeNodeChainTarget("n-30"),
                )
                40 -> sampleNode(
                    id = "n-40",
                    name = "BackupLanding-40",
                    server = "node40.example.invalid",
                    dialerProxy = "Node-41",
                )
                else -> sampleNode(
                    id = "n-$i",
                    name = "Node-$i",
                    server = "node$i.example.invalid",
                )
            }
        }
        val frontGroup = MultiGroupRecord(
            id = "g-front",
            name = "FrontPool",
            memberNodeIds = listOf("n-20"),
            activeNodeId = "n-20",
        )
        val backupGroup = MultiGroupRecord(
            id = "g-backup",
            name = "BackupPool",
            memberNodeIds = listOf("n-40"),
            activeNodeId = "n-40",
        )
        val mainGroup = MultiGroupRecord(
            id = "g-main",
            name = "MainPool",
            memberNodeIds = listOf("n-1"),
            activeNodeId = "n-1",
            fallbackPoolId = "g-backup",
        )
        val unrelatedGroup = MultiGroupRecord(
            id = "g-unused",
            name = "UnusedPool",
            memberNodeIds = listOf("n-55"),
        )

        val compiled = ConfigCompiler.compile(
            settings = AppSettings(
                proxyMode = ProxyMode.RULE,
                routeMode = RouteMode.GROUP,
                activeGroupId = "g-main",
            ),
            nodes = nodes,
            groups = listOf(frontGroup, mainGroup, backupGroup, unrelatedGroup),
            relays = emptyList(),
        )

        assertTrue(compiled.pruned)
        // Surviving nodes: n-1 (main), n-20 (front group member), n-30 (n-20's upstream),
        // n-40 (backup pool member), n-41 (n-40's legacy dialer-proxy) = 5 / 60
        assertEquals(5, compiled.activeNodeCount)
        assertEquals(setOf("n-1", "n-20", "n-30", "n-40", "n-41"), compiled.compiledNodeNameById.keys)
        assertEquals(setOf("g-front"), compiled.chainOnlyGroupIds)
        assertEquals(listOf("FrontPool"), compiled.chainGroupNames)
        assertEquals(mapOf("MainPool" to "BackupPool"), compiled.fallbackPoolMap)
        assertFalse(compiled.yaml.contains("node55.example.invalid"))
        assertFalse(compiled.yaml.contains("UnusedPool"))
    }

    @Test
    fun chainOnlyGroupNeverHijacksDefaultMatchTargetOrEmitsMatchRules() {
        val frontNode = sampleNode("n-front", "Front-1")
        val exitNode = sampleNode(
            id = "n-exit",
            name = "Exit-1",
            chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-front"),
        )
        val frontGroup = MultiGroupRecord(
            id = "g-front",
            name = "FrontPool",
            memberNodeIds = listOf("n-front"),
            matchRules = listOf("DOMAIN-SUFFIX,must-not-emit.example.invalid"),
        )
        val bizGroup = MultiGroupRecord(
            id = "g-biz",
            name = "BizPool",
            memberNodeIds = listOf("n-exit"),
        )

        // Case 1: FrontPool appears first in group list and activeGroupId is null -> BizPool wins MATCH
        val compiledWithBiz = ConfigCompiler.compile(
            settings = AppSettings(proxyMode = ProxyMode.RULE, routeMode = RouteMode.GROUP, activeGroupId = null),
            nodes = listOf(frontNode, exitNode),
            groups = listOf(frontGroup, bizGroup),
            relays = emptyList(),
        )
        assertEquals("BizPool", compiledWithBiz.controllerGroupName)
        assertEquals(setOf("g-front"), compiledWithBiz.chainOnlyGroupIds)
        val docWithBiz = parseYaml(compiledWithBiz.yaml)
        @Suppress("UNCHECKED_CAST")
        val rulesWithBiz = docWithBiz["rules"] as List<String>
        assertEquals("MATCH,BizPool", rulesWithBiz.last())
        assertTrue(rulesWithBiz.none { it.contains("must-not-emit.example.invalid") })

        // Case 2: Only chain-only group exists and activeGroupId is null -> falls back to DEFAULT_FALLBACK_GROUP
        // and prioritizes non-chain-exclusive landing node over chain-only member
        val compiledOnlyChainGroup = ConfigCompiler.compile(
            settings = AppSettings(proxyMode = ProxyMode.RULE, routeMode = RouteMode.GROUP, activeGroupId = null),
            nodes = listOf(frontNode, exitNode),
            groups = listOf(frontGroup),
            relays = emptyList(),
        )
        assertEquals(ConfigCompiler.DEFAULT_FALLBACK_GROUP, compiledOnlyChainGroup.controllerGroupName)
        val docOnlyChain = parseYaml(compiledOnlyChainGroup.yaml)
        @Suppress("UNCHECKED_CAST")
        val fallbackGroups = docOnlyChain["proxy-groups"] as List<Map<String, Any?>>
        val defaultGroup = fallbackGroups.first { it["name"] == ConfigCompiler.DEFAULT_FALLBACK_GROUP }
        @Suppress("UNCHECKED_CAST")
        assertEquals(listOf("Exit-1"), defaultGroup["proxies"] as List<String>)
        @Suppress("UNCHECKED_CAST")
        assertEquals("MATCH,${ConfigCompiler.DEFAULT_FALLBACK_GROUP}", (docOnlyChain["rules"] as List<String>).last())

        // Case 3: Explicit activeGroupId pointing to FrontPool with no other business groups honors user choice
        val compiledExplicitFront = ConfigCompiler.compile(
            settings = AppSettings(proxyMode = ProxyMode.RULE, routeMode = RouteMode.GROUP, activeGroupId = "g-front"),
            nodes = listOf(frontNode, exitNode),
            groups = listOf(frontGroup),
            relays = emptyList(),
        )
        assertEquals("FrontPool", compiledExplicitFront.controllerGroupName)
        assertTrue(compiledExplicitFront.chainOnlyGroupIds.isEmpty())
    }

    @Test
    fun failClosedStripsCyclicChainsOverMaxHopsAndInvalidTargetsWithWarnings() {
        // 1. Direct 2-node cycle A -> B -> A
        val nodeA = sampleNode("n-a", "Node-A", chainDialerTarget = ProxyNodeRecord.encodeNodeChainTarget("n-b"))
        val nodeB = sampleNode("n-b", "Node-B", chainDialerTarget = ProxyNodeRecord.encodeNodeChainTarget("n-a"))
        // 2. Node -> Group -> Node cycle where group contains only that landing node
        val nodeLoopOnly = sampleNode("n-gloop", "Loop-Only", chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-loop"))
        val loopGroup = MultiGroupRecord(id = "g-loop", name = "LoopGroup", memberNodeIds = listOf("n-gloop"))
        // 3. Mixed group containing healthy front + reverse-dependent landing -> landing stripped from group
        val healthyFront = sampleNode("n-ok-front", "Healthy-Front")
        val mixedLanding = sampleNode("n-mixed-exit", "Mixed-Exit", chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-mixed"))
        val mixedGroup = MultiGroupRecord(id = "g-mixed", name = "MixedGroup", memberNodeIds = listOf("n-ok-front", "n-mixed-exit"))
        // 4. 3 explicit hops (H3 -> H2 -> H1 -> H0) exceeds MAX_EXPLICIT_CHAIN_DIALER_HOPS (2)
        val hop0 = sampleNode("n-h0", "Hop-0")
        val hop1 = sampleNode("n-h1", "Hop-1", chainDialerTarget = ProxyNodeRecord.encodeNodeChainTarget("n-h0"))
        val hop2 = sampleNode("n-h2", "Hop-2", chainDialerTarget = ProxyNodeRecord.encodeNodeChainTarget("n-h1"))
        val hop3 = sampleNode("n-h3", "Hop-3", chainDialerTarget = ProxyNodeRecord.encodeNodeChainTarget("n-h2"))
        // 5. Self-reference and disabled target
        val selfNode = sampleNode("n-self", "Self-Loop", chainDialerTarget = ProxyNodeRecord.encodeNodeChainTarget("n-self"))
        val disabledTarget = sampleNode("n-disabled", "Disabled-Front", enabled = false)
        val pointingToDisabled = sampleNode("n-bad-ref", "Bad-Ref", chainDialerTarget = ProxyNodeRecord.encodeNodeChainTarget("n-disabled"))

        val compiled = ConfigCompiler.compile(
            settings = AppSettings(proxyMode = ProxyMode.RULE, routeMode = RouteMode.SINGLE, activeSingleNodeId = "n-h0"),
            nodes = listOf(
                nodeA,
                nodeB,
                nodeLoopOnly,
                healthyFront,
                mixedLanding,
                hop0,
                hop1,
                hop2,
                hop3,
                selfNode,
                disabledTarget,
                pointingToDisabled,
            ),
            groups = listOf(loopGroup, mixedGroup),
            relays = emptyList(),
        )

        val doc = parseYaml(compiled.yaml)
        @Suppress("UNCHECKED_CAST")
        val proxies = doc["proxies"] as List<Map<String, Any?>>
        fun proxyByName(name: String) = proxies.first { it["name"] == name }

        // A <-> B stripped
        assertFalse(proxyByName("Node-A").containsKey("dialer-proxy"))
        assertFalse(proxyByName("Node-B").containsKey("dialer-proxy"))
        // Loop-Only stripped; LoopGroup stripped of Loop-Only so it falls back to DIRECT
        assertFalse(proxyByName("Loop-Only").containsKey("dialer-proxy"))
        @Suppress("UNCHECKED_CAST")
        val compiledGroups = doc["proxy-groups"] as List<Map<String, Any?>>
        @Suppress("UNCHECKED_CAST")
        assertEquals(
            listOf("DIRECT"),
            compiledGroups.first { it["name"] == "LoopGroup" }["proxies"] as List<String>,
        )
        // MixedGroup keeps Healthy-Front and excludes Mixed-Exit, allowing Mixed-Exit -> MixedGroup
        @Suppress("UNCHECKED_CAST")
        assertEquals(
            listOf("Healthy-Front"),
            compiledGroups.first { it["name"] == "MixedGroup" }["proxies"] as List<String>,
        )
        assertEquals("MixedGroup", proxyByName("Mixed-Exit")["dialer-proxy"])
        // Hop-1 (1 hop) and Hop-2 (2 hops) allowed; Hop-3 (3 hops > 2) stripped
        assertEquals("Hop-0", proxyByName("Hop-1")["dialer-proxy"])
        assertEquals("Hop-1", proxyByName("Hop-2")["dialer-proxy"])
        assertFalse(proxyByName("Hop-3").containsKey("dialer-proxy"))
        // Self-loop and disabled target stripped
        assertFalse(proxyByName("Self-Loop").containsKey("dialer-proxy"))
        assertFalse(proxyByName("Bad-Ref").containsKey("dialer-proxy"))

        assertTrue(compiled.warnings.any { it.contains("Node-A") && it.contains("循环依赖") })
        assertTrue(compiled.warnings.any { it.contains("Node-B") && it.contains("循环依赖") })
        assertTrue(compiled.warnings.any { it.contains("Loop-Only") })
        assertTrue(compiled.warnings.any { it.contains("Hop-3") && it.contains("超过上限") })
        assertTrue(compiled.warnings.any { it.contains("Self-Loop") })
        assertTrue(compiled.warnings.any { it.contains("Bad-Ref") })
    }

    @Test
    fun extraProxyOnlyNodeIdsPullChainDependenciesWithoutPollutingTunMtuOrActiveGroups() {
        val nodes = (1..45).map { i ->
            when (i) {
                1 -> sampleNode("n-1", "Active-443", port = 443, is443 = true, server = "active1.example.invalid")
                35 -> sampleNode(
                    id = "n-35",
                    name = "Probe-Landing-Node",
                    port = 8443,
                    server = "probe35.example.invalid",
                    chainDialerTarget = ProxyNodeRecord.encodeNodeChainTarget("n-36"),
                )
                36 -> sampleNode("n-36", "Probe-Front-Node", port = 8443, server = "probe36.example.invalid")
                38 -> sampleNode(
                    id = "n-38",
                    name = "Probe-Landing-Group",
                    port = 8443,
                    server = "probe38.example.invalid",
                    chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-probe-front"),
                )
                39 -> sampleNode("n-39", "Probe-Group-Front", port = 8443, server = "probe39.example.invalid")
                else -> sampleNode("n-$i", "Node-$i", port = 8443, server = "node$i.example.invalid")
            }
        }
        val probeFrontGroup = MultiGroupRecord(
            id = "g-probe-front",
            name = "ProbeFrontPool",
            memberNodeIds = listOf("n-39"),
            activeNodeId = "n-39",
        )
        val relay = sampleRelay("r-1", "CN-Relay", "anytls", "198.51.100.10")
        val settings = AppSettings(
            proxyMode = ProxyMode.RULE,
            routeMode = RouteMode.SINGLE,
            activeSingleNodeId = "n-1",
            preaccelEnabled = true,
            preaccelSkip443Native = true,
        )

        val compiled = ConfigCompiler.compile(
            settings = settings,
            nodes = nodes,
            groups = listOf(probeFrontGroup),
            relays = listOf(relay),
            extraProxyOnlyNodeIds = setOf("n-35", "n-38"),
        )

        // Strict three-way isolation preserved despite pulling chain relay dependencies
        assertEquals(1, compiled.activeNodeCount)
        assertEquals(0, compiled.dialerWrappedCount)
        assertEquals(ConfigCompiler.DEFAULT_TUN_MTU, compiled.effectiveTunMtu)
        assertTrue(compiled.chainGroupNames.isEmpty())

        assertEquals("Active-443", compiled.compiledNodeNameById["n-1"])
        assertEquals("Probe-Landing-Node", compiled.compiledNodeNameById["n-35"])
        assertEquals("Probe-Front-Node", compiled.compiledNodeNameById["n-36"])
        assertEquals("Probe-Landing-Group", compiled.compiledNodeNameById["n-38"])
        assertEquals("Probe-Group-Front", compiled.compiledNodeNameById["n-39"])

        val doc = parseYaml(compiled.yaml)
        @Suppress("UNCHECKED_CAST")
        val proxies = doc["proxies"] as List<Map<String, Any?>>
        assertEquals("Probe-Front-Node", proxies.first { it["name"] == "Probe-Landing-Node" }["dialer-proxy"])
        assertEquals(ConfigCompiler.PREACCEL_SELECT_GROUP, proxies.first { it["name"] == "Probe-Front-Node" }["dialer-proxy"])
        assertEquals("ProbeFrontPool", proxies.first { it["name"] == "Probe-Landing-Group" }["dialer-proxy"])
        assertEquals(ConfigCompiler.PREACCEL_SELECT_GROUP, proxies.first { it["name"] == "Probe-Group-Front" }["dialer-proxy"])

        @Suppress("UNCHECKED_CAST")
        val compiledGroups = doc["proxy-groups"] as List<Map<String, Any?>>
        val singleGroup = compiledGroups.first { it["name"] == ConfigCompiler.SINGLE_NODE_GROUP }
        @Suppress("UNCHECKED_CAST")
        assertEquals(listOf("Active-443"), singleGroup["proxies"] as List<String>)
        val tempFrontGroup = compiledGroups.first { it["name"] == "ProbeFrontPool" }
        @Suppress("UNCHECKED_CAST")
        assertEquals(listOf("Probe-Group-Front"), tempFrontGroup["proxies"] as List<String>)
    }

    @Test
    fun headerCommentsEncodeChainGroupsAndFallbackPoolAsStandardBase64JsonAndAppendFallbackTail() {
        val frontNode = sampleNode("n-front", "Front-HK")
        val mainNode1 = sampleNode("n-m1", "Main-US-1", chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-front"))
        val mainNode2 = sampleNode("n-m2", "Main-US-2")
        val backupNode = sampleNode("n-b1", "Backup-JP")

        val frontGroupName = "前置池, \"HK\" 🚀"
        val mainGroupName = "业务主组, \"主力\""
        val backupGroupName = "兜底池·备用"

        val frontGroup = MultiGroupRecord(
            id = "g-front",
            name = frontGroupName,
            memberNodeIds = listOf("n-front"),
            fallbackPoolId = "g-backup", // Pure chain-only group must NOT attach fallbackPoolMap
        )
        val mainGroup = MultiGroupRecord(
            id = "g-main",
            name = mainGroupName,
            memberNodeIds = listOf("n-m1", "n-m2"),
            activeNodeId = "n-m2",
            fallbackPoolId = "g-backup",
        )
        val backupGroup = MultiGroupRecord(
            id = "g-backup",
            name = backupGroupName,
            memberNodeIds = listOf("n-b1"),
        )
        // Mutual fallback cycle should be rejected fail-closed with warning
        val loopA = MultiGroupRecord(
            id = "g-loop-a",
            name = "LoopA",
            memberNodeIds = listOf("n-m2"),
            fallbackPoolId = "g-loop-b",
            independentRouting = true,
        )
        val loopB = MultiGroupRecord(
            id = "g-loop-b",
            name = "LoopB",
            memberNodeIds = listOf("n-b1"),
            fallbackPoolId = "g-loop-a",
            independentRouting = true,
        )

        val compiled = ConfigCompiler.compile(
            settings = AppSettings(
                proxyMode = ProxyMode.RULE,
                routeMode = RouteMode.GROUP,
                activeGroupId = "g-main",
            ),
            nodes = listOf(frontNode, mainNode1, mainNode2, backupNode),
            groups = listOf(frontGroup, mainGroup, backupGroup, loopA, loopB),
            relays = emptyList(),
        )

        assertEquals(listOf(frontGroupName), compiled.chainGroupNames)
        assertEquals(mapOf(mainGroupName to backupGroupName), compiled.fallbackPoolMap)
        assertTrue(compiled.warnings.any { it.contains("LoopA") && it.contains("循环依赖") })
        assertTrue(compiled.warnings.any { it.contains("LoopB") && it.contains("循环依赖") })

        // Verify fallbackPool group name is appended at the very tail of mainGroup proxies
        val doc = parseYaml(compiled.yaml)
        @Suppress("UNCHECKED_CAST")
        val compiledGroups = doc["proxy-groups"] as List<Map<String, Any?>>
        @Suppress("UNCHECKED_CAST")
        val mainProxies = compiledGroups.first { it["name"] == mainGroupName }["proxies"] as List<String>
        assertEquals("Main-US-2", mainProxies.first())
        assertEquals(backupGroupName, mainProxies.last())
        assertEquals(listOf("Main-US-2", "Main-US-1", backupGroupName), mainProxies)

        @Suppress("UNCHECKED_CAST")
        val loopAProxies = compiledGroups.first { it["name"] == "LoopA" }["proxies"] as List<String>
        assertFalse(loopAProxies.contains("LoopB"))

        // Verify zero-AIDL header comments count <= 20 and exact Base64-Standard-UTF8 JSON decoding
        val headerLines = compiled.yaml.lineSequence().takeWhile { it.trimStart().startsWith("#") }.toList()
        assertTrue("Header comments must stay within 20 lines", headerLines.size <= 20)

        val chainLine = headerLines.first { it.startsWith("# catcloud-chain-groups:") }
        val chainB64 = chainLine.substringAfter("# catcloud-chain-groups:").trim()
        assertFalse(chainB64.contains('\n'))
        val decodedChainJson = String(Base64.getDecoder().decode(chainB64), Charsets.UTF_8)
        val chainArr = JSONArray(decodedChainJson)
        assertEquals(1, chainArr.length())
        assertEquals(frontGroupName, chainArr.getString(0))

        val fbLine = headerLines.first { it.startsWith("# catcloud-fallback-pool:") }
        val fbB64 = fbLine.substringAfter("# catcloud-fallback-pool:").trim()
        assertFalse(fbB64.contains('\n'))
        val decodedFbJson = String(Base64.getDecoder().decode(fbB64), Charsets.UTF_8)
        val fbObj = JSONObject(decodedFbJson)
        assertEquals(1, fbObj.length())
        assertEquals(backupGroupName, fbObj.getString(mainGroupName))

        // End-to-end verification against CatCloudVpnService zero-AIDL header parser
        val headerMeta = CatCloudVpnService.extractYamlHeaderMeta(compiled.yaml)
        assertEquals(listOf(frontGroupName), headerMeta.chainGroups)
        assertEquals(mapOf(mainGroupName to backupGroupName), headerMeta.fallbackPoolMap)
    }

    @Test
    fun alignsDesktopV0317ToV0318NetbiosMulticastTcpAndCloudflareTunnelFakeIpRules() {
        val node = sampleNode("n1", "DemoNode")
        val compiled = ConfigCompiler.compile(
            settings = AppSettings(
                proxyMode = ProxyMode.RULE,
                routeMode = RouteMode.SINGLE,
                activeSingleNodeId = "n1",
                domesticDirectEnabled = true,
                customRulesOnly = false,
            ),
            nodes = listOf(node),
            groups = emptyList(),
            relays = emptyList(),
        )

        val doc = parseYaml(compiled.yaml)
        @Suppress("UNCHECKED_CAST")
        val rules = doc["rules"] as List<String>

        // 1. Multicast TCP reject rules precede IP-CIDR,224.0.0.0/4,DIRECT,no-resolve
        val mcastTcpV4 = "AND,((NETWORK,TCP),(IP-CIDR,224.0.0.0/4,no-resolve)),REJECT"
        val mcastTcpV6 = "AND,((NETWORK,TCP),(IP-CIDR6,ff00::/8,no-resolve)),REJECT"
        val mcastDirect = "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve"
        val idxMcastV4 = rules.indexOf(mcastTcpV4)
        val idxMcastV6 = rules.indexOf(mcastTcpV6)
        val idxMcastDirect = rules.indexOf(mcastDirect)
        assertTrue("Missing IPv4 multicast TCP REJECT", idxMcastV4 >= 0)
        assertTrue("Missing IPv6 multicast TCP REJECT", idxMcastV6 >= 0)
        assertTrue("IPv4 multicast TCP REJECT must precede 224.0.0.0/4 DIRECT", idxMcastV4 < idxMcastDirect)
        assertTrue("IPv6 multicast TCP REJECT must precede 224.0.0.0/4 DIRECT", idxMcastV6 < idxMcastDirect)

        // 2. NetBIOS UDP 137/138 reject rules sit after PRIVATE_LAN_DIRECT_RULES and before domesticDirectEnabled
        val netbios137 = "AND,((NETWORK,UDP),(DST-PORT,137)),REJECT"
        val netbios138 = "AND,((NETWORK,UDP),(DST-PORT,138)),REJECT"
        val idxLanLast = rules.indexOf("DOMAIN-SUFFIX,internal,DIRECT")
        val idxNetbios137 = rules.indexOf(netbios137)
        val idxNetbios138 = rules.indexOf(netbios138)
        val idxCnDirect = rules.indexOf("DOMAIN-SUFFIX,cn,DIRECT")
        assertTrue("Missing NetBIOS UDP 137 REJECT", idxNetbios137 > idxLanLast)
        assertTrue("Missing NetBIOS UDP 138 REJECT", idxNetbios138 > idxLanLast)
        assertTrue("NetBIOS UDP 137 REJECT must precede domestic DIRECT", idxNetbios137 < idxCnDirect)
        assertTrue("NetBIOS UDP 138 REJECT must precede domestic DIRECT", idxNetbios138 < idxCnDirect)

        // 3. Cloudflare Tunnel domains excluded from Fake-IP
        @Suppress("UNCHECKED_CAST")
        val dns = doc["dns"] as Map<String, Any?>
        @Suppress("UNCHECKED_CAST")
        val fakeIpFilter = dns["fake-ip-filter"] as List<String>
        assertTrue(fakeIpFilter.contains("+.argotunnel.com"))
        assertTrue(fakeIpFilter.contains("+.cftunnel.com"))

        // 4. customRulesOnly omits NetBIOS UDP 137/138 while keeping mandatory multicast TCP safety rules
        val customOnly = ConfigCompiler.compile(
            settings = AppSettings(activeSingleNodeId = "n1", customRulesOnly = true),
            nodes = listOf(node),
            groups = emptyList(),
            relays = emptyList(),
        )
        @Suppress("UNCHECKED_CAST")
        val customRules = parseYaml(customOnly.yaml)["rules"] as List<String>
        assertFalse(customRules.contains(netbios137))
        assertFalse(customRules.contains(netbios138))
        assertTrue(customRules.contains(mcastTcpV4))
        assertTrue(customRules.contains(mcastTcpV6))
    }

    @Test
    fun reservesBuiltinSingleAndDefaultGroupNamesAndExposesCompiledGroupNameById() {
        val singleCollidingNode = sampleNode("n-single-dup", ConfigCompiler.SINGLE_NODE_GROUP)
        val defaultCollidingNode = sampleNode("n-cat-dup", ConfigCompiler.DEFAULT_FALLBACK_GROUP)
        val singleCollidingGroup = MultiGroupRecord(
            id = "g-single-dup",
            name = ConfigCompiler.SINGLE_NODE_GROUP,
            memberNodeIds = listOf("n-single-dup"),
        )
        val defaultCollidingGroup1 = MultiGroupRecord(
            id = "g-cat-dup-1",
            name = ConfigCompiler.DEFAULT_FALLBACK_GROUP,
            memberNodeIds = listOf("n-cat-dup"),
        )
        val defaultCollidingGroup2 = MultiGroupRecord(
            id = "g-cat-dup-2",
            name = ConfigCompiler.DEFAULT_FALLBACK_GROUP,
            memberNodeIds = listOf("n-cat-dup"),
        )

        val compiledSingle = ConfigCompiler.compile(
            settings = AppSettings(
                proxyMode = ProxyMode.RULE,
                routeMode = RouteMode.SINGLE,
                activeSingleNodeId = "n-single-dup",
            ),
            nodes = listOf(singleCollidingNode, defaultCollidingNode),
            groups = listOf(singleCollidingGroup, defaultCollidingGroup1, defaultCollidingGroup2),
            relays = emptyList(),
        )

        assertEquals(ConfigCompiler.SINGLE_NODE_GROUP, compiledSingle.controllerGroupName)
        assertEquals("${ConfigCompiler.SINGLE_NODE_GROUP} (2)", compiledSingle.compiledGroupNameById["g-single-dup"])
        assertEquals("${ConfigCompiler.DEFAULT_FALLBACK_GROUP} (2)", compiledSingle.compiledGroupNameById["g-cat-dup-1"])
        assertEquals("${ConfigCompiler.DEFAULT_FALLBACK_GROUP} (3)", compiledSingle.compiledGroupNameById["g-cat-dup-2"])
        assertEquals("${ConfigCompiler.SINGLE_NODE_GROUP} (3)", compiledSingle.compiledNodeNameById["n-single-dup"])
        assertEquals("${ConfigCompiler.DEFAULT_FALLBACK_GROUP} (4)", compiledSingle.compiledNodeNameById["n-cat-dup"])
        assertEquals("${ConfigCompiler.SINGLE_NODE_GROUP} (3)", compiledSingle.activeGroupOrNodeName)

        val singleDoc = parseYaml(compiledSingle.yaml)
        @Suppress("UNCHECKED_CAST")
        val singleProxies = singleDoc["proxies"] as List<Map<String, Any?>>
        @Suppress("UNCHECKED_CAST")
        val singleGroups = singleDoc["proxy-groups"] as List<Map<String, Any?>>
        val allSingleNames = singleProxies.map { it["name"] as String } + singleGroups.map { it["name"] as String }
        assertEquals("Proxy and proxy-group names must be globally unique", allSingleNames.size, allSingleNames.toSet().size)
        val builtinSingleGroup = singleGroups.first { it["name"] == ConfigCompiler.SINGLE_NODE_GROUP }
        @Suppress("UNCHECKED_CAST")
        assertEquals("${ConfigCompiler.SINGLE_NODE_GROUP} (3)", (builtinSingleGroup["proxies"] as List<String>).first())

        // RouteMode.GROUP falling back to DEFAULT_FALLBACK_GROUP also avoids collisions with user groups and nodes
        val frontNode = sampleNode("n-front", "Front-Base")
        val exitCollidingNode = sampleNode(
            id = "n-exit-cat",
            name = ConfigCompiler.DEFAULT_FALLBACK_GROUP,
            chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-front-cat"),
        )
        val frontCollidingGroup = MultiGroupRecord(
            id = "g-front-cat",
            name = ConfigCompiler.DEFAULT_FALLBACK_GROUP,
            memberNodeIds = listOf("n-front"),
        )
        val compiledFallback = ConfigCompiler.compile(
            settings = AppSettings(
                proxyMode = ProxyMode.RULE,
                routeMode = RouteMode.GROUP,
                activeGroupId = null,
            ),
            nodes = listOf(frontNode, exitCollidingNode),
            groups = listOf(frontCollidingGroup),
            relays = emptyList(),
        )

        assertEquals(ConfigCompiler.DEFAULT_FALLBACK_GROUP, compiledFallback.controllerGroupName)
        assertEquals("${ConfigCompiler.DEFAULT_FALLBACK_GROUP} (2)", compiledFallback.compiledGroupNameById["g-front-cat"])
        assertEquals("${ConfigCompiler.DEFAULT_FALLBACK_GROUP} (3)", compiledFallback.compiledNodeNameById["n-exit-cat"])

        val fallbackDoc = parseYaml(compiledFallback.yaml)
        @Suppress("UNCHECKED_CAST")
        val fallbackProxies = fallbackDoc["proxies"] as List<Map<String, Any?>>
        @Suppress("UNCHECKED_CAST")
        val fallbackGroups = fallbackDoc["proxy-groups"] as List<Map<String, Any?>>
        val allFallbackNames = fallbackProxies.map { it["name"] as String } + fallbackGroups.map { it["name"] as String }
        assertEquals("Fallback mode names must be globally unique", allFallbackNames.size, allFallbackNames.toSet().size)
        val exitProxy = fallbackProxies.first { it["name"] == "${ConfigCompiler.DEFAULT_FALLBACK_GROUP} (3)" }
        assertEquals("${ConfigCompiler.DEFAULT_FALLBACK_GROUP} (2)", exitProxy["dialer-proxy"])
    }

    @Test
    fun singleRouteModeIgnoresStaleActiveGroupIdPointingToChainOnlyPool() {
        val frontNode = sampleNode("n-front", "Front-Node")
        val exitNode = sampleNode(
            id = "n-exit",
            name = "Exit-Node",
            chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-front"),
        )
        val backupNode = sampleNode("n-backup", "Backup-Node")
        val frontGroup = MultiGroupRecord(
            id = "g-front",
            name = "FrontPool",
            memberNodeIds = listOf("n-front"),
            fallbackPoolId = "g-backup",
            matchRules = listOf("DOMAIN-SUFFIX,stale-leak.example.invalid"),
        )
        val backupGroup = MultiGroupRecord(
            id = "g-backup",
            name = "BackupPool",
            memberNodeIds = listOf("n-backup"),
        )

        // Unpruned (<=32 nodes): stale activeGroupId pointing to g-front must NOT break chain-only isolation
        val compiledSmall = ConfigCompiler.compile(
            settings = AppSettings(
                proxyMode = ProxyMode.RULE,
                routeMode = RouteMode.SINGLE,
                activeSingleNodeId = "n-exit",
                activeGroupId = "g-front",
            ),
            nodes = listOf(frontNode, exitNode, backupNode),
            groups = listOf(frontGroup, backupGroup),
            relays = emptyList(),
        )
        assertFalse(compiledSmall.pruned)
        assertEquals(ConfigCompiler.SINGLE_NODE_GROUP, compiledSmall.controllerGroupName)
        assertTrue(compiledSmall.chainOnlyGroupIds.contains("g-front"))
        assertTrue(compiledSmall.chainGroupNames.contains("FrontPool"))
        assertTrue(compiledSmall.fallbackPoolMap.isEmpty())
        assertEquals("FrontPool", compiledSmall.compiledGroupNameById["g-front"])

        val smallDoc = parseYaml(compiledSmall.yaml)
        @Suppress("UNCHECKED_CAST")
        val smallRules = smallDoc["rules"] as List<String>
        assertTrue(smallRules.none { it.contains("stale-leak.example.invalid") })
        @Suppress("UNCHECKED_CAST")
        val smallGroups = smallDoc["proxy-groups"] as List<Map<String, Any?>>
        @Suppress("UNCHECKED_CAST")
        assertEquals(listOf("Front-Node"), smallGroups.first { it["name"] == "FrontPool" }["proxies"] as List<String>)
        @Suppress("UNCHECKED_CAST")
        val smallProxies = smallDoc["proxies"] as List<Map<String, Any?>>
        assertEquals("FrontPool", smallProxies.first { it["name"] == "Exit-Node" }["dialer-proxy"])

        // Pruned (>32 nodes): stale activeGroupId pointing to g-front is ignored for both chained & plain single nodes
        val manyNodes = (1..45).map { i ->
            when (i) {
                1 -> sampleNode("n-1", "Exit-Node", server = "node1.example.invalid", chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-front"))
                2 -> sampleNode("n-2", "Plain-Node", server = "node2.example.invalid")
                20 -> sampleNode("n-20", "Front-Node", server = "node20.example.invalid")
                30 -> sampleNode("n-30", "Backup-Node", server = "node30.example.invalid")
                else -> sampleNode("n-$i", "Node-$i", server = "node$i.example.invalid")
            }
        }
        val prunedFrontGroup = MultiGroupRecord(
            id = "g-front",
            name = "FrontPool",
            memberNodeIds = listOf("n-20"),
            fallbackPoolId = "g-backup",
            matchRules = listOf("DOMAIN-SUFFIX,stale-leak.example.invalid"),
        )
        val prunedBackupGroup = MultiGroupRecord(
            id = "g-backup",
            name = "BackupPool",
            memberNodeIds = listOf("n-30"),
        )

        val prunedChained = ConfigCompiler.compile(
            settings = AppSettings(
                proxyMode = ProxyMode.RULE,
                routeMode = RouteMode.SINGLE,
                activeSingleNodeId = "n-1",
                activeGroupId = "g-front",
            ),
            nodes = manyNodes,
            groups = listOf(prunedFrontGroup, prunedBackupGroup),
            relays = emptyList(),
        )
        assertTrue(prunedChained.pruned)
        assertTrue(prunedChained.chainOnlyGroupIds.contains("g-front"))
        assertTrue(prunedChained.chainGroupNames.contains("FrontPool"))
        assertTrue(prunedChained.fallbackPoolMap.isEmpty())

        val prunedPlain = ConfigCompiler.compile(
            settings = AppSettings(
                proxyMode = ProxyMode.RULE,
                routeMode = RouteMode.SINGLE,
                activeSingleNodeId = "n-2",
                activeGroupId = "g-front",
            ),
            nodes = manyNodes,
            groups = listOf(prunedFrontGroup, prunedBackupGroup),
            relays = emptyList(),
        )
        assertTrue(prunedPlain.pruned)
        assertEquals(1, prunedPlain.activeNodeCount)
        assertTrue(prunedPlain.compiledGroupNameById.isEmpty())
        assertFalse(prunedPlain.yaml.contains("FrontPool"))
    }

    @Test
    fun explicitChainHopLimitIncludesFallbackPoolDepthAndStripsOverTwoHops() {
        val hop0 = sampleNode("n-h0", "Hop-0")
        val hop1 = sampleNode("n-h1", "Hop-1", chainDialerTarget = ProxyNodeRecord.encodeNodeChainTarget("n-h0"))
        val hop2 = sampleNode("n-h2", "Hop-2", chainDialerTarget = ProxyNodeRecord.encodeNodeChainTarget("n-h1"))
        val plain = sampleNode("n-plain", "Plain-0")
        val exitOverViaFallback = sampleNode(
            id = "n-over-fb",
            name = "Exit-Over-Via-Fallback",
            chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-main-2hop"),
        )
        val exitOkViaFallback = sampleNode(
            id = "n-ok-fb",
            name = "Exit-Ok-Via-Fallback",
            chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-main-1hop"),
        )

        val backup2Hop = MultiGroupRecord(
            id = "g-backup-2hop",
            name = "Backup-2Hop",
            memberNodeIds = listOf("n-h2"),
        )
        val mainVia2Hop = MultiGroupRecord(
            id = "g-main-2hop",
            name = "Main-Via-2Hop",
            memberNodeIds = listOf("n-plain"),
            fallbackPoolId = "g-backup-2hop",
        )
        val backup1Hop = MultiGroupRecord(
            id = "g-backup-1hop",
            name = "Backup-1Hop",
            memberNodeIds = listOf("n-h1"),
        )
        val mainVia1Hop = MultiGroupRecord(
            id = "g-main-1hop",
            name = "Main-Via-1Hop",
            memberNodeIds = listOf("n-plain"),
            fallbackPoolId = "g-backup-1hop",
            independentRouting = true,
        )

        val compiled = ConfigCompiler.compile(
            settings = AppSettings(
                proxyMode = ProxyMode.RULE,
                routeMode = RouteMode.GROUP,
                activeGroupId = "g-main-2hop",
            ),
            nodes = listOf(hop0, hop1, hop2, plain, exitOverViaFallback, exitOkViaFallback),
            groups = listOf(mainVia2Hop, backup2Hop, mainVia1Hop, backup1Hop),
            relays = emptyList(),
        )

        assertEquals("Backup-2Hop", compiled.fallbackPoolMap["Main-Via-2Hop"])
        assertEquals("Backup-1Hop", compiled.fallbackPoolMap["Main-Via-1Hop"])

        val doc = parseYaml(compiled.yaml)
        @Suppress("UNCHECKED_CAST")
        val proxies = doc["proxies"] as List<Map<String, Any?>>
        fun proxyByName(name: String) = proxies.first { it["name"] == name }

        // 1-hop and 2-hop base chain nodes stay valid
        assertEquals("Hop-0", proxyByName("Hop-1")["dialer-proxy"])
        assertEquals("Hop-1", proxyByName("Hop-2")["dialer-proxy"])
        // Referencing a group whose fallback pool has max depth 1 -> total 2 hops (allowed)
        assertEquals("Main-Via-1Hop", proxyByName("Exit-Ok-Via-Fallback")["dialer-proxy"])
        // Referencing a group whose fallback pool has max depth 2 -> total 3 hops > 2 (stripped fail-closed)
        assertFalse(proxyByName("Exit-Over-Via-Fallback").containsKey("dialer-proxy"))
        assertTrue(compiled.warnings.any { it.contains("Exit-Over-Via-Fallback") && it.contains("超过上限") })
    }

    @Test
    fun emptyConditionalPoolChainFrontFailsClosedConsistentlyBelowAndAbove32Nodes() {
        fun runScenario(totalEnabledNodes: Int) = run {
            val enabledNodes = (1..totalEnabledNodes).map { i ->
                when (i) {
                    1 -> sampleNode(
                        id = "n-1",
                        name = "Landing-Empty-Cond",
                        server = "node1.example.invalid",
                        chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-cond-empty"),
                    )
                    2 -> sampleNode(
                        id = "n-2",
                        name = "Landing-Disabled-Cond",
                        server = "node2.example.invalid",
                        chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-cond-disabled"),
                    )
                    3 -> sampleNode(
                        id = "n-3",
                        name = "Landing-Valid-Cond",
                        server = "node3.example.invalid",
                        chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget("g-cond-valid"),
                    )
                    4 -> sampleNode(
                        id = "n-4",
                        name = "Static-Front-Node",
                        server = "node4.example.invalid",
                    )
                    else -> sampleNode(
                        id = "n-$i",
                        name = "Node-$i",
                        server = "node$i.example.invalid",
                    )
                }
            }
            val disabledNode = sampleNode("n-disabled", "Disabled-Front", enabled = false)
            val emptyCondFront = MultiGroupRecord(
                id = "g-cond-empty",
                name = "EmptyCondFront",
                mode = "conditional_pool",
                memberNodeIds = emptyList(),
            )
            val disabledCondFront = MultiGroupRecord(
                id = "g-cond-disabled",
                name = "DisabledCondFront",
                mode = "conditional_pool",
                memberNodeIds = listOf("n-disabled"),
            )
            val validCondFront = MultiGroupRecord(
                id = "g-cond-valid",
                name = "ValidCondFront",
                mode = "conditional_pool",
                memberNodeIds = listOf("n-4"),
            )
            val bizGroup = MultiGroupRecord(
                id = "g-biz",
                name = "BizPool",
                mode = "sticky_best",
                memberNodeIds = listOf("n-1", "n-2", "n-3"),
                activeNodeId = "n-1",
            )

            ConfigCompiler.compile(
                settings = AppSettings(
                    proxyMode = ProxyMode.RULE,
                    routeMode = RouteMode.GROUP,
                    activeGroupId = "g-biz",
                ),
                nodes = enabledNodes + disabledNode,
                groups = listOf(emptyCondFront, disabledCondFront, validCondFront, bizGroup),
                relays = emptyList(),
            )
        }

        val belowThreshold = runScenario(totalEnabledNodes = 8)
        val aboveThreshold = runScenario(totalEnabledNodes = 45)
        assertFalse(belowThreshold.pruned)
        assertTrue(aboveThreshold.pruned)

        for ((label, compiled) in listOf("<=32" to belowThreshold, ">32" to aboveThreshold)) {
            assertEquals(
                "[$label] chainOnlyGroupIds mismatch",
                setOf("g-cond-empty", "g-cond-disabled", "g-cond-valid"),
                compiled.chainOnlyGroupIds,
            )
            assertEquals("[$label] EmptyCondFront compiledGroupNameById", "EmptyCondFront", compiled.compiledGroupNameById["g-cond-empty"])
            assertEquals("[$label] DisabledCondFront compiledGroupNameById", "DisabledCondFront", compiled.compiledGroupNameById["g-cond-disabled"])
            assertEquals("[$label] ValidCondFront compiledGroupNameById", "ValidCondFront", compiled.compiledGroupNameById["g-cond-valid"])

            val doc = parseYaml(compiled.yaml)
            @Suppress("UNCHECKED_CAST")
            val groups = doc["proxy-groups"] as List<Map<String, Any?>>
            @Suppress("UNCHECKED_CAST")
            assertEquals(
                "[$label] Empty conditional_pool front must NOT expand to all selectedNodes",
                listOf("DIRECT"),
                groups.first { it["name"] == "EmptyCondFront" }["proxies"] as List<String>,
            )
            @Suppress("UNCHECKED_CAST")
            assertEquals(
                "[$label] Disabled-only conditional_pool front must stay empty (DIRECT)",
                listOf("DIRECT"),
                groups.first { it["name"] == "DisabledCondFront" }["proxies"] as List<String>,
            )
            @Suppress("UNCHECKED_CAST")
            assertEquals(
                "[$label] Static conditional_pool front must keep enabled static member",
                listOf("Static-Front-Node"),
                groups.first { it["name"] == "ValidCondFront" }["proxies"] as List<String>,
            )

            @Suppress("UNCHECKED_CAST")
            val proxies = doc["proxies"] as List<Map<String, Any?>>
            assertFalse("[$label] EmptyCondFront landing must strip dialer-proxy", proxies.first { it["name"] == "Landing-Empty-Cond" }.containsKey("dialer-proxy"))
            assertFalse("[$label] DisabledCondFront landing must strip dialer-proxy", proxies.first { it["name"] == "Landing-Disabled-Cond" }.containsKey("dialer-proxy"))
            assertEquals("[$label] ValidCondFront landing must keep dialer-proxy", "ValidCondFront", proxies.first { it["name"] == "Landing-Valid-Cond" }["dialer-proxy"])

            assertTrue("[$label] missing EmptyCondFront warning", compiled.warnings.any { it.contains("EmptyCondFront") && it.contains("conditional_pool") })
            assertTrue("[$label] missing DisabledCondFront warning", compiled.warnings.any { it.contains("DisabledCondFront") && it.contains("conditional_pool") })
            assertTrue("[$label] missing Landing-Empty-Cond strip warning", compiled.warnings.any { it.contains("Landing-Empty-Cond") && it.contains("无可用代理成员") })
            assertTrue("[$label] missing Landing-Disabled-Cond strip warning", compiled.warnings.any { it.contains("Landing-Disabled-Cond") && it.contains("无可用代理成员") })
        }
    }
}
