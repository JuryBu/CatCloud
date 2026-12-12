package io.github.jurybu.catcloud

import io.github.jurybu.catcloud.data.AppSettings
import io.github.jurybu.catcloud.data.MultiGroupRecord
import io.github.jurybu.catcloud.data.PreAccelDispatchStrategy
import io.github.jurybu.catcloud.data.PreAccelLbStrategy
import io.github.jurybu.catcloud.data.PreAccelRelayRecord
import io.github.jurybu.catcloud.data.ProxyMode
import io.github.jurybu.catcloud.data.ProxyNodeRecord
import io.github.jurybu.catcloud.data.RouteMode
import io.github.jurybu.catcloud.engine.ConfigCompiler
import io.github.jurybu.catcloud.vpn.CatCloudVpnService
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor

class ConfigCompilerTest {

    private fun sampleNode(
        id: String,
        name: String,
        port: Int = 8443,
        is443: Boolean = false,
        server: String = "203.0.113.50",
        dialerProxy: String? = null,
    ): ProxyNodeRecord {
        val raw = JSONObject().apply {
            put("name", name)
            put("type", "trojan")
            put("server", server)
            put("port", port)
            put("password", "demo-password")
            put("udp", true)
            if (dialerProxy != null) put("dialer-proxy", dialerProxy)
        }
        return ProxyNodeRecord(
            id = id,
            name = name,
            protocol = "trojan",
            server = server,
            port = port,
            rawConfigJson = raw.toString(),
            is443Native = is443,
            enabled = true,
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
}
