package io.github.jurybu.catcloud

import io.github.jurybu.catcloud.data.AppSettings
import io.github.jurybu.catcloud.data.LOCAL_CHAIN_CLONES_SUB_ID
import io.github.jurybu.catcloud.data.MultiGroupRecord
import io.github.jurybu.catcloud.data.NodeFingerprint
import io.github.jurybu.catcloud.data.PerAppMode
import io.github.jurybu.catcloud.data.PreAccelDispatchStrategy
import io.github.jurybu.catcloud.data.PreAccelRelayRecord
import io.github.jurybu.catcloud.data.ProxyNodeRecord
import io.github.jurybu.catcloud.data.ShareBundleCodec
import io.github.jurybu.catcloud.data.ShareChainDialerRef
import io.github.jurybu.catcloud.data.ShareGroupRecord
import io.github.jurybu.catcloud.data.ShareGroupsDocument
import io.github.jurybu.catcloud.data.ShareNodeMetaBundle
import io.github.jurybu.catcloud.data.ShareNodeMetaRecord
import io.github.jurybu.catcloud.data.ShareSyncPrefsBundle
import io.github.jurybu.catcloud.data.ThemePreference
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ShareBundleCodecTest {

    private fun demoNode(id: String, name: String, ip: String, uuid: String): ProxyNodeRecord {
        val raw = JSONObject().apply {
            put("name", name)
            put("type", "vless")
            put("server", ip)
            put("port", 443)
            put("uuid", uuid)
            put("tls", true)
            put("servername", "demo.example.invalid")
            put("dialer-proxy", "⚡ 国内预加速入口")
        }
        val fp = NodeFingerprint.computeNodeFingerprint("vless", ip, 443, raw)
        return ProxyNodeRecord(
            id = id,
            name = name,
            protocol = "vless",
            server = ip,
            port = 443,
            rawConfigJson = raw.toString(),
            regionCode = NodeFingerprint.detectRegionCode(name),
            fingerprint = fp,
        )
    }

    private fun demoRelay(): PreAccelRelayRecord = PreAccelRelayRecord(
        id = "relay-demo-1",
        name = "Demo-CN-443",
        provider = "demo",
        region = "CN-EAST",
        server = "198.51.100.10",
        port = 443,
        protocol = "anytls",
        password = "demo-relay-password",
        sni = null,
        skipCertVerify = true,
        priority = 10,
        enabled = true,
    )

    @Test
    fun shareBundleRoundtripStripsDialerProxyAndPreservesGroupsAndRelays() {
        val n1 = demoNode("n1", "🇯🇵 东京 0.5x", "203.0.113.10", "00000000-0000-4000-8000-000000000001")
        val n2 = demoNode("n2", "🇸🇬 新加坡 1x", "203.0.113.11", "00000000-0000-4000-8000-000000000002")
        val relay = demoRelay()
        val gBackup = MultiGroupRecord(
            id = "g-backup",
            name = "BackupPool",
            memberNodeIds = listOf(n2.id),
            activeNodeId = n2.id,
        )
        val gMain = MultiGroupRecord(
            id = "g-main",
            name = "AI-Smart",
            matchRules = listOf("@ai_domains"),
            memberNodeIds = listOf(n1.id, n2.id),
            fallbackPoolId = gBackup.id,
            activeNodeId = n1.id,
        )

        val (zipBytes, manifest) = ShareBundleCodec.exportShareBundleZip(
            name = "Demo Starter Pack",
            nodes = listOf(n1, n2),
            relays = listOf(relay),
            groups = listOf(gMain, gBackup),
            activeGroupName = "AI-Smart",
            routeMode = "group",
        )
        assertEquals(ShareBundleCodec.SHARE_BUNDLE_SCHEMA, manifest.schema)
        assertEquals(2, manifest.nodeCount)
        assertEquals(1, manifest.relayCount)

        val preview = ShareBundleCodec.previewShareBundleZip(zipBytes)
        assertTrue(preview.hasReadme)
        assertEquals(2, preview.nodes.size)
        assertFalse(preview.nodes[0].rawConfigJson.contains("dialer-proxy"))
        assertEquals(1, preview.relays.size)
        assertEquals("198.51.100.10", preview.relays[0].server)
        assertNotNull(preview.groupsDoc)
        assertEquals(2, preview.groupsDoc!!.groups.size)
        assertEquals("BackupPool", preview.groupsDoc!!.groups[0].fallbackPoolName)
    }

    @Test
    fun groupsJsonSameNameUnionMergePreservesLocalActiveNodeAndResolvesFallbackPool() {
        val n1 = demoNode("local-n1", "JP-1", "203.0.113.10", "00000000-0000-4000-8000-000000000001")
        val n2 = demoNode("local-n2", "SG-2", "203.0.113.11", "00000000-0000-4000-8000-000000000002")
        val n3 = demoNode("local-n3", "US-3", "203.0.113.12", "00000000-0000-4000-8000-000000000003")
        val fpMap = mapOf(
            n1.fingerprint to n1.id,
            n2.fingerprint to n2.id,
            n3.fingerprint to n3.id,
        )

        val existing = listOf(
            MultiGroupRecord(
                id = "existing-ai",
                name = "AI-Smart",
                memberNodeIds = listOf(n1.id),
                activeNodeId = n1.id,
                cooldownSec = 95L,
            )
        )

        val importedDoc = ShareGroupsDocument(
            groups = listOf(
                ShareGroupRecord(
                    name = "AI-Smart",
                    memberFingerprints = listOf(n2.fingerprint, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
                    activeNodeFingerprint = n2.fingerprint,
                ),
                ShareGroupRecord(
                    name = "BackupPool",
                    memberFingerprints = listOf(n3.fingerprint),
                    fallbackPoolName = "AI-Smart",
                ),
                ShareGroupRecord(
                    name = "GhostEmptyGroup",
                    memberFingerprints = listOf("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                ),
            )
        )

        val res = ShareBundleCodec.mergeImportedGroups(existing, importedDoc, fpMap)
        assertEquals(1, res.mergedCount)
        assertEquals(1, res.importedCount)
        assertEquals(1, res.warnings.size) // GhostEmptyGroup skipped with warning

        val ai = res.mergedGroups.first { it.name == "AI-Smart" }
        assertEquals(listOf("local-n1", "local-n2"), ai.memberNodeIds)
        assertEquals("local-n1", ai.activeNodeId) // Preserved local active selection
        assertEquals(95L, ai.cooldownSec) // Preserved local setting

        val backup = res.mergedGroups.first { it.name == "BackupPool" }
        assertEquals("existing-ai", backup.fallbackPoolId)

        // Unmatched fallback_pool_name resolves to null
        val orphanRes = ShareBundleCodec.mergeImportedGroups(
            existingGroups = emptyList(),
            importedDoc = ShareGroupsDocument(
                groups = listOf(
                    ShareGroupRecord(
                        name = "Solo",
                        memberFingerprints = listOf(n1.fingerprint),
                        fallbackPoolName = "NonExistentPool",
                    )
                )
            ),
            fingerprintToNodeId = fpMap,
        )
        assertNull(orphanRes.mergedGroups.first().fallbackPoolId)
    }

    @Test
    fun previewRejectsZipSlipBackslashesDuplicateGroupsAndUnixSymlink() {
        val evilPaths = listOf("../escape.yaml", "a/../../escape.yaml", "/etc/passwd", "C:/evil.yaml", "sub\\evil.yaml")
        for (evil in evilPaths) {
            val z = buildSingleEntryZip(evil, "x".toByteArray())
            assertThrowsSecurity("Zip Slip must be rejected for $evil") {
                ShareBundleCodec.previewShareBundleZip(z)
            }
        }

        // Duplicate groups.json entry must be rejected
        val dupZip = ByteArrayOutputStream().apply {
            ZipOutputStream(this).use { zos ->
                zos.putNextEntry(ZipEntry("manifest.json"))
                zos.write("""{"schema":"catcloud-share/v1","name":"dup","created_at":"","node_count":0,"relay_count":0}""".toByteArray())
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("groups.json"))
                zos.write("""{"schema":"catcloud-groups/v1","groups":[]}""".toByteArray())
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("wrapper/groups.json"))
                zos.write("""{"schema":"catcloud-groups/v1","groups":[]}""".toByteArray())
                zos.closeEntry()
            }
        }.toByteArray()
        assertThrowsSecurity("Duplicate groups.json must be rejected") {
            ShareBundleCodec.previewShareBundleZip(dupZip)
        }

        // Crafted ZIP central directory with Unix symlink mode (0120777 -> 0xA1FF in high 16 bits of external attr)
        val symlinkZip = buildSingleEntryZip("manifest.json", "{}".toByteArray())
        val patched = patchCentralDirectoryUnixMode(symlinkZip, 0xA1FF)
        assertThrowsSecurity("Unix symlink entry must be rejected") {
            ShareBundleCodec.previewShareBundleZip(patched)
        }
    }

    @Test
    fun mmrelayUriAndDemoProxyUrisParseCleanly() {
        val relay = demoRelay()
        val uri = ShareBundleCodec.encodeMmRelayUri(listOf(relay))
        assertTrue(uri.startsWith("mmrelay://v1/"))
        val decodedRelays = ShareBundleCodec.decodeMmRelayInput(uri)
        assertEquals(1, decodedRelays.size)
        assertEquals("198.51.100.10", decodedRelays[0].server)

        // All test proxy URIs strictly use `00000000` / `demo` / `test` prefixes per public sanitization gate.
        val multiUriText = listOf(
            "vless://00000000-0000-4000-8000-000000000001@203.0.113.10:443?security=tls&sni=demo.example.invalid#JP-Demo-VLESS",
            "trojan://demo-pass-1234567890@203.0.113.11:443?sni=demo.example.invalid#SG-Demo-Trojan",
            "hy2://test-hy2-pass-12345@203.0.113.12:443?insecure=1#US-Demo-HY2",
            "anytls://demo-anytls-pass-01@203.0.113.13:443?insecure=1#HK-Demo-AnyTLS",
            "ss://demo-aes:test-pass@203.0.113.14:8388#TW-Demo-SS",
        ).joinToString("\n")
        val parsed = ShareBundleCodec.parseTextImport(multiUriText, subId = "test")
        assertEquals(5, parsed.size)
        assertEquals("vless", parsed[0].protocol)
        assertEquals("trojan", parsed[1].protocol)
        assertEquals("hysteria2", parsed[2].protocol)
        assertEquals("anytls", parsed[3].protocol)
        assertEquals("ss", parsed[4].protocol)
    }

    private fun buildSingleEntryZip(name: String, body: ByteArray): ByteArray =
        ByteArrayOutputStream().apply {
            ZipOutputStream(this).use { zos ->
                zos.putNextEntry(ZipEntry(name))
                zos.write(body)
                zos.closeEntry()
            }
        }.toByteArray()

    private fun patchCentralDirectoryUnixMode(zipBytes: ByteArray, unixMode: Int): ByteArray {
        val copy = zipBytes.copyOf()
        val buf = ByteBuffer.wrap(copy).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until copy.size - 46) {
            if (buf.getInt(i) == 0x02014b50) {
                buf.putShort(i + 4, ((3 shl 8) or 20).toShort()) // versionMadeBy = Unix (3)
                buf.putInt(i + 38, unixMode shl 16)
                break
            }
        }
        return copy
    }

    @Test
    fun previewRejectsMalformedOrTruncatedCentralDirectoryZip() {
        // 1. Non-ZIP / missing EOCD must throw IllegalArgumentException (never silently skip security scan)
        val noEocd = "PK\u0003\u0004not-a-valid-zip-archive-without-eocd".toByteArray(Charsets.UTF_8)
        assertThrowsIllegalArg("Missing EOCD must be rejected") {
            ShareBundleCodec.previewShareBundleZip(noEocd)
        }

        // 2. Truncated valid ZIP missing EOCD tail must throw IllegalArgumentException
        val validZip = buildSingleEntryZip(
            "manifest.json",
            """{"schema":"catcloud-share/v1","name":"t","created_at":"","node_count":0,"relay_count":0}""".toByteArray(),
        )
        val truncatedNoEocd = validZip.copyOf(validZip.size - 20)
        assertThrowsIllegalArg("Truncated ZIP missing EOCD must be rejected") {
            ShareBundleCodec.previewShareBundleZip(truncatedNoEocd)
        }

        // 3. Corrupted EOCD central directory offset out of bounds must throw IllegalArgumentException
        val badOffsetZip = validZip.copyOf()
        val bufOffset = ByteBuffer.wrap(badOffsetZip).order(ByteOrder.LITTLE_ENDIAN)
        val eocdPos = findEocdOffset(badOffsetZip)
        assertTrue(eocdPos >= 0)
        bufOffset.putInt(eocdPos + 16, badOffsetZip.size + 100)
        assertThrowsIllegalArg("Out-of-bounds central directory offset must be rejected") {
            ShareBundleCodec.previewShareBundleZip(badOffsetZip)
        }

        // 4. Corrupted central directory header signature must throw IllegalArgumentException
        val badCdSigZip = validZip.copyOf()
        val bufSig = ByteBuffer.wrap(badCdSigZip).order(ByteOrder.LITTLE_ENDIAN)
        val cdOff = bufSig.getInt(eocdPos + 16)
        bufSig.putInt(cdOff, 0x11223344)
        assertThrowsIllegalArg("Corrupted central directory signature must be rejected") {
            ShareBundleCodec.previewShareBundleZip(badCdSigZip)
        }
    }

    @Test
    fun mergeImportedGroupsStripsSelfReferenceAndDanglingFallbackPool() {
        val n1 = demoNode("local-n1", "JP-1", "203.0.113.10", "00000000-0000-4000-8000-000000000001")
        val fpMap = mapOf(n1.fingerprint to n1.id)

        val existing = listOf(
            MultiGroupRecord(
                id = "grp-self-existing",
                name = "SelfExisting",
                memberNodeIds = listOf(n1.id),
                fallbackPoolId = "grp-self-existing", // self-reference
            ),
            MultiGroupRecord(
                id = "grp-dangling-existing",
                name = "DanglingExisting",
                memberNodeIds = listOf(n1.id),
                fallbackPoolId = "grp-does-not-exist", // dangling reference
            ),
        )
        val importedDoc = ShareGroupsDocument(
            groups = listOf(
                ShareGroupRecord(
                    name = "SelfImported",
                    memberFingerprints = listOf(n1.fingerprint),
                    fallbackPoolName = "SelfImported", // self-reference by name
                )
            )
        )

        val merged = ShareBundleCodec.mergeImportedGroups(existing, importedDoc, fpMap)
        assertNull(merged.mergedGroups.first { it.name == "SelfExisting" }.fallbackPoolId)
        assertNull(merged.mergedGroups.first { it.name == "DanglingExisting" }.fallbackPoolId)
        assertNull(merged.mergedGroups.first { it.name == "SelfImported" }.fallbackPoolId)
    }

    @Test
    fun mmrelayRoundtripPreservesSupportsIpv6Flag() {
        val v6Relay = demoRelay().copy(id = "relay-v6", name = "DualStack-CN", supportsIpv6 = true)
        val v4Relay = demoRelay().copy(id = "relay-v4", name = "V4Only-CN", server = "198.51.100.11", supportsIpv6 = false)

        val json = ShareBundleCodec.serializeMmRelayJson(listOf(v6Relay, v4Relay))
        assertTrue(json.contains("\"supports_ipv6\": true"))
        assertTrue(json.contains("\"supports_ipv6\": false"))

        val parsedFromJson = ShareBundleCodec.parseMmRelayJson(json)
        assertEquals(2, parsedFromJson.size)
        assertTrue(parsedFromJson[0].supportsIpv6)
        assertFalse(parsedFromJson[1].supportsIpv6)

        val uri = ShareBundleCodec.encodeMmRelayUri(listOf(v6Relay, v4Relay))
        val parsedFromUri = ShareBundleCodec.decodeMmRelayInput(uri)
        assertEquals(2, parsedFromUri.size)
        assertTrue(parsedFromUri[0].supportsIpv6)
        assertFalse(parsedFromUri[1].supportsIpv6)

        // Legacy payload missing `supports_ipv6` defaults cleanly to false
        val legacyJson = """
            {"schema":"mmrelay/v1","role":"domestic_pre_accel","relays":[{"id":"r-old","name":"Old","server":"198.51.100.12","port":443,"protocol":"anytls","password":"demo-password"}]}
        """.trimIndent()
        val parsedLegacy = ShareBundleCodec.parseMmRelayJson(legacyJson)
        assertEquals(1, parsedLegacy.size)
        assertFalse(parsedLegacy[0].supportsIpv6)
    }

    @Test
    fun parsesUnencodedRemarksSpecialCharsProtocolOptionsAndDuplicateKeyYaml() {
        // 1. Real-world airport URIs with unencoded spaces, `|`, Emoji, `[`/`]`, stray `%`, and extended params
        val vlessRaw = "vless://00000000-0000-4000-8000-000000000010@203.0.113.20:443" +
            "?security=tls&sni=demo.example.invalid&alpn=h2,http/1.1&fp=chrome&allowInsecure=1&type=grpc&serviceName=demo-grpc" +
            "#🇯🇵 东京 | [0.5x] 100% 稳定"
        val trojanRaw = "trojan://demo-trojan-pass@203.0.113.21:443" +
            "?sni=demo.example.invalid&alpn=h2&fp=safari&insecure=1&type=ws&path=/ws-demo&host=cdn.example.invalid" +
            "#🇸🇬 新加坡 | [1x] 专线"
        val hy2Raw = "hy2://demo-hy2-pass@203.0.113.22:443" +
            "?sni=demo.example.invalid&mport=20000-30000&alpn=h3&insecure=1&obfs=salamander&obfs-password=demo-obfs" +
            "#🇺🇸 美国 | [HY2] 跳跃"
        val tuicRaw = "tuic://00000000-0000-4000-8000-000000000011:demo-tuic-pass@203.0.113.23:8443" +
            "?sni=demo.example.invalid&alpn=h3&congestion_control=bbr&udp_relay_mode=native&allow_insecure=1" +
            "#🇭🇰 香港 | TUIC v5"
        val anyTlsRaw = "anytls://demo-anytls-pass@203.0.113.24:443?sni=demo.example.invalid&fp=chrome&insecure=1#🇹🇼 台湾 | AnyTLS"
        val ssRaw = "ss://demo-aes:test-ss-pass@203.0.113.25:8388" +
            "?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Ddemo.example.invalid#🇰🇷 韩国 | [SS-Obfs]"
        val vmessPayload = JSONObject().apply {
            put("v", "2")
            put("ps", "")
            put("add", "203.0.113.26")
            put("port", "443")
            put("id", "00000000-0000-4000-8000-000000000012")
            put("aid", "0")
            put("net", "grpc")
            put("path", "demo-vmess-grpc")
            put("tls", "tls")
            put("sni", "demo.example.invalid")
            put("fp", "chrome")
            put("skip-cert-verify", true)
        }.toString()
        val vmessB64 = java.util.Base64.getEncoder().encodeToString(vmessPayload.toByteArray(Charsets.UTF_8))
        val vmessRaw = "vmess://$vmessB64#🇪🇺 德国 | [VMess gRPC]"

        val nodes = ShareBundleCodec.parseTextImport(
            listOf(vlessRaw, trojanRaw, hy2Raw, tuicRaw, anyTlsRaw, ssRaw, vmessRaw).joinToString("\n"),
            subId = "test-loose",
        )
        assertEquals(7, nodes.size)

        val vlessJson = JSONObject(nodes[0].rawConfigJson)
        assertEquals("🇯🇵 东京 | [0.5x] 100% 稳定", nodes[0].name)
        assertEquals("chrome", vlessJson.optString("client-fingerprint"))
        assertEquals(true, vlessJson.optBoolean("skip-cert-verify"))
        assertEquals("h2", vlessJson.optJSONArray("alpn")?.optString(0))
        assertEquals("demo-grpc", vlessJson.optJSONObject("grpc-opts")?.optString("grpc-service-name"))

        val trojanJson = JSONObject(nodes[1].rawConfigJson)
        assertEquals("🇸🇬 新加坡 | [1x] 专线", nodes[1].name)
        assertEquals("ws", trojanJson.optString("network"))
        assertEquals("/ws-demo", trojanJson.optJSONObject("ws-opts")?.optString("path"))
        assertEquals("cdn.example.invalid", trojanJson.optJSONObject("ws-opts")?.optJSONObject("headers")?.optString("Host"))

        val hy2Json = JSONObject(nodes[2].rawConfigJson)
        assertEquals("🇺🇸 美国 | [HY2] 跳跃", nodes[2].name)
        assertEquals("20000-30000", hy2Json.optString("ports"))
        assertEquals("salamander", hy2Json.optString("obfs"))

        val tuicJson = JSONObject(nodes[3].rawConfigJson)
        assertEquals("bbr", tuicJson.optString("congestion-controller"))
        assertEquals(true, tuicJson.optBoolean("skip-cert-verify"))

        val anyTlsJson = JSONObject(nodes[4].rawConfigJson)
        assertEquals("🇹🇼 台湾 | AnyTLS", nodes[4].name)
        assertEquals("chrome", anyTlsJson.optString("client-fingerprint"))

        val ssJson = JSONObject(nodes[5].rawConfigJson)
        assertEquals("obfs", ssJson.optString("plugin"))
        assertEquals("http", ssJson.optJSONObject("plugin-opts")?.optString("mode"))
        assertEquals("demo.example.invalid", ssJson.optJSONObject("plugin-opts")?.optString("host"))

        val vmessJson = JSONObject(nodes[6].rawConfigJson)
        assertEquals("🇪🇺 德国 | [VMess gRPC]", nodes[6].name)
        assertEquals("demo-vmess-grpc", vmessJson.optJSONObject("grpc-opts")?.optString("grpc-service-name"))
        assertEquals("chrome", vmessJson.optString("client-fingerprint"))
        assertEquals(true, vmessJson.optBoolean("skip-cert-verify"))

        // 2. Duplicate-key Clash YAML and legacy `Proxy:` key both parse cleanly
        val dupKeyYaml = """
            port: 7890
            port: 7891
            Proxy:
              - name: "Demo-Dup-Key"
                type: trojan
                server: 203.0.113.30
                port: 443
                password: demo-password
                udp: true
                udp: true
        """.trimIndent()
        val yamlNodes = ShareBundleCodec.parseTextImport(dupKeyYaml, subId = "test-dup")
        assertEquals(1, yamlNodes.size)
        assertEquals("Demo-Dup-Key", yamlNodes[0].name)
        assertEquals("trojan", yamlNodes[0].protocol)
    }

    @Test
    fun desktopV0322ZipChainClonesSyncPrefsAndGroupsRoundtripWithoutSwallowing() {
        val hkFront = demoNode("n-hk", "HK-Front", "203.0.113.41", "00000000-0000-4000-8000-000000000041")
        val sgFront = demoNode("n-sg", "SG-Front", "203.0.113.42", "00000000-0000-4000-8000-000000000042")
        val twBase = demoNode("n-tw", "TW-Landing", "203.0.113.43", "00000000-0000-4000-8000-000000000043")

        val fpHk = hkFront.fingerprint
        val fpSg = sgFront.fingerprint
        val fpTw = twBase.fingerprint
        val cloneKey1 = "$fpTw#id-111122223333"
        val cloneKey2 = "$fpTw#id-444455556666"

        val nodesYaml = """
            proxies:
              - name: "HK-Front"
                type: vless
                server: 203.0.113.41
                port: 443
                uuid: 00000000-0000-4000-8000-000000000041
                tls: true
                servername: demo.example.invalid
              - name: "SG-Front"
                type: vless
                server: 203.0.113.42
                port: 443
                uuid: 00000000-0000-4000-8000-000000000042
                tls: true
                servername: demo.example.invalid
              - name: "TW-Landing"
                type: vless
                server: 203.0.113.43
                port: 443
                uuid: 00000000-0000-4000-8000-000000000043
                tls: true
                servername: demo.example.invalid
              - name: "TW-Landing #2"
                type: vless
                server: 203.0.113.43
                port: 443
                uuid: 00000000-0000-4000-8000-000000000043
                tls: true
                servername: demo.example.invalid
              - name: "TW-Landing #3"
                type: vless
                server: 203.0.113.43
                port: 443
                uuid: 00000000-0000-4000-8000-000000000043
                tls: true
                servername: demo.example.invalid
        """.trimIndent()

        val nodeMetaJson = """
            {
              "schema": "catcloud-node-meta/v1",
              "entries": [
                {
                  "index": 0,
                  "exported_name": "HK-Front",
                  "fingerprint": "$fpHk",
                  "sync_key": "$fpHk",
                  "entry_direct_verified": true
                },
                {
                  "index": 1,
                  "exported_name": "SG-Front",
                  "fingerprint": "$fpSg",
                  "sync_key": "$fpSg"
                },
                {
                  "index": 2,
                  "exported_name": "TW-Landing",
                  "fingerprint": "$fpTw",
                  "sync_key": "$fpTw",
                  "preaccel_override": false
                },
                {
                  "index": 3,
                  "exported_name": "TW-Landing #2",
                  "raw_name": "TW-Landing",
                  "fingerprint": "$fpTw",
                  "sync_key": "$cloneKey1",
                  "is_local_clone": true,
                  "chain_dialer": {
                    "kind": "node",
                    "target_sync_key": "$fpHk",
                    "target_exported_name": "HK-Front"
                  }
                },
                {
                  "index": 4,
                  "exported_name": "TW-Landing #3",
                  "raw_name": "TW-Landing (SG)",
                  "fingerprint": "$fpTw",
                  "sync_key": "$cloneKey2",
                  "is_local_clone": true,
                  "chain_dialer": {
                    "kind": "group",
                    "group_name": "Front-Pool"
                  }
                }
              ]
            }
        """.trimIndent()

        val groupsJson = """
            {
              "schema": "catcloud-groups/v1",
              "active_group_name": "AI-Main",
              "route_mode": "group",
              "groups": [
                {
                  "name": "Front-Pool",
                  "mode": "sticky_best",
                  "member_fingerprints": ["$fpHk", "$fpSg"],
                  "member_sync_keys": ["$fpHk", "$fpSg"],
                  "active_node_fingerprint": "$fpHk",
                  "active_node_sync_key": "$fpHk",
                  "independent_routing": false
                },
                {
                  "name": "AI-Main",
                  "mode": "sticky_best",
                  "member_fingerprints": ["$fpTw"],
                  "member_sync_keys": ["$fpTw", "$cloneKey1", "$cloneKey2"],
                  "active_node_fingerprint": "$fpTw",
                  "active_node_sync_key": "$cloneKey2",
                  "independent_routing": false
                }
              ]
            }
        """.trimIndent()

        val syncPrefsJson = """
            {
              "schema": "catcloud-sync-prefs/v1",
              "preaccel_enabled": true,
              "preaccel_skip_443_native": true,
              "preaccel_dispatch_strategy": "fallback",
              "preaccel_auto_failover": true,
              "preaccel_active_relay_name": "杭州-443专线",
              "campus_direct_domains": ["demo.edu.cn"],
              "global_prepend_rules": ["PROCESS-NAME,DemoApp.exe,DIRECT", "DOMAIN-SUFFIX,openai.com,PROXY"],
              "block_quic_udp_443": true,
              "domestic_direct_enabled": true
            }
        """.trimIndent()

        val relaysJson = ShareBundleCodec.serializeMmRelayJson(
            listOf(
                demoRelay().copy(id = "r-gz", name = "广州-443备用", priority = 10, server = "198.51.100.10"),
                demoRelay().copy(id = "r-hz", name = "杭州-443专线", priority = 20, server = "198.51.100.11"),
            )
        )

        val desktopZip = buildMultiEntryZip(
            mapOf(
                "manifest.json" to """{"schema":"catcloud-share/v1","name":"Desktop-v0.3.22","created_at":"2026-12-19T00:00:00Z","node_count":5,"relay_count":2}""".toByteArray(),
                "nodes.yaml" to nodesYaml.toByteArray(),
                "relays.mmrelay.json" to relaysJson.toByteArray(),
                "groups.json" to groupsJson.toByteArray(),
                "node_meta.json" to nodeMetaJson.toByteArray(),
                "sync_prefs.json" to syncPrefsJson.toByteArray(),
            )
        )

        // 1. Preview parses node_meta.json + sync_prefs.json + disambiguated clone identities without ID collisions
        val preview = ShareBundleCodec.previewShareBundleZip(desktopZip)
        assertEquals(5, preview.nodes.size)
        assertEquals(5, preview.nodes.map { it.id }.distinct().size)
        assertNotNull(preview.nodeMetaBundle)
        assertNotNull(preview.syncPrefsBundle)
        assertEquals(5, preview.nodeMetaBundle!!.entries.size)

        val pHk = preview.nodes[0]
        val pSg = preview.nodes[1]
        val pTwNormal = preview.nodes[2]
        val pTwClone1 = preview.nodes[3]
        val pTwClone2 = preview.nodes[4]

        assertTrue(pHk.entryDirectVerified)
        assertNull(pTwNormal.cloneKey)
        assertEquals(false, pTwNormal.preaccelOverride)
        assertEquals("TW-Landing", pTwNormal.name)

        // Clones restore raw_name (no #2/#3 suffix pollution) and keep distinct cloneKeys + LOCAL_CHAIN_CLONES_SUB_ID
        assertEquals(LOCAL_CHAIN_CLONES_SUB_ID, pTwClone1.subId)
        assertEquals("TW-Landing", pTwClone1.name)
        assertEquals(cloneKey1, pTwClone1.cloneKey)
        assertEquals(LOCAL_CHAIN_CLONES_SUB_ID, pTwClone2.subId)
        assertEquals("TW-Landing (SG)", pTwClone2.name)
        assertEquals(cloneKey2, pTwClone2.cloneKey)
        assertTrue(pTwNormal.id != pTwClone1.id && pTwNormal.id != pTwClone2.id && pTwClone1.id != pTwClone2.id)

        // 2. Group merge keeps all 3 same-fingerprint nodes distinct inside AI-Main and restores active_node_sync_key
        val fpToId = mapOf(fpHk to pHk.id, fpSg to pSg.id, fpTw to pTwNormal.id)
        val syncKeyToId = mapOf(
            fpHk to pHk.id,
            fpSg to pSg.id,
            fpTw to pTwNormal.id,
            cloneKey1 to pTwClone1.id,
            cloneKey2 to pTwClone2.id,
        )
        val groupMerge = ShareBundleCodec.mergeImportedGroups(
            existingGroups = emptyList(),
            importedDoc = preview.groupsDoc!!,
            fingerprintToNodeId = fpToId,
            syncKeyToNodeId = syncKeyToId,
        )
        assertEquals(2, groupMerge.importedCount)
        val frontPool = groupMerge.mergedGroups.first { it.name == "Front-Pool" }
        val aiMain = groupMerge.mergedGroups.first { it.name == "AI-Main" }
        assertEquals(listOf(pTwNormal.id, pTwClone1.id, pTwClone2.id), aiMain.memberNodeIds)
        assertEquals(pTwClone2.id, aiMain.activeNodeId)

        // 3. Resolve chain bindings cleanly restores node:<hk> and group:<frontPool>
        val chainRes = ShareBundleCodec.resolveImportedChainBindings(
            allNodes = preview.nodes,
            allGroups = groupMerge.mergedGroups,
            nodeMeta = preview.nodeMetaBundle!!,
            syncKeyToNodeId = syncKeyToId,
            fpToNodeId = fpToId,
        )
        assertEquals(2, chainRes.appliedCount)
        assertTrue(chainRes.warnings.isEmpty())
        val resolvedById = chainRes.updatedNodes.associateBy { it.id }
        assertNull(resolvedById[pTwNormal.id]!!.chainDialerTarget)
        assertEquals(ProxyNodeRecord.encodeNodeChainTarget(pHk.id), resolvedById[pTwClone1.id]!!.chainDialerTarget)
        assertEquals(ProxyNodeRecord.encodeGroupChainTarget(frontPool.id), resolvedById[pTwClone2.id]!!.chainDialerTarget)

        // 4. Export back to ZIP and verify A -> B -> A roundtrip preserves syncKeys, chain refs, groups, and sync_prefs
        val (reExportedZip, reManifest) = ShareBundleCodec.exportShareBundleZip(
            name = "Android-Roundtrip",
            nodes = chainRes.updatedNodes,
            relays = preview.relays,
            groups = groupMerge.mergedGroups,
            activeGroupName = "AI-Main",
            routeMode = "group",
            syncPrefs = preview.syncPrefsBundle,
        )
        assertEquals(5, reManifest.nodeCount)
        val rePreview = ShareBundleCodec.previewShareBundleZip(reExportedZip)
        assertNotNull(rePreview.nodeMetaBundle)
        assertNotNull(rePreview.syncPrefsBundle)
        assertNotNull(rePreview.groupsDoc)

        val reMetaBySyncKey = rePreview.nodeMetaBundle!!.entries.associateBy { it.syncKey }
        assertTrue(reMetaBySyncKey.containsKey(cloneKey1))
        assertTrue(reMetaBySyncKey.containsKey(cloneKey2))
        assertEquals(
            ShareChainDialerRef.Node(targetSyncKey = fpHk, targetExportedName = "HK-Front"),
            reMetaBySyncKey[cloneKey1]!!.chainDialer,
        )
        assertEquals(
            ShareChainDialerRef.Group(groupName = "Front-Pool"),
            reMetaBySyncKey[cloneKey2]!!.chainDialer,
        )
        val reAiGroup = rePreview.groupsDoc!!.groups.first { it.name == "AI-Main" }
        assertEquals(listOf(fpTw, cloneKey1, cloneKey2), reAiGroup.memberSyncKeys)
        assertEquals(cloneKey2, reAiGroup.activeNodeSyncKey)
        assertEquals("杭州-443专线", rePreview.syncPrefsBundle!!.preaccelActiveRelayName)
        assertTrue(rePreview.nodes.none { it.rawConfigJson.contains("dialer-proxy") })
    }

    @Test
    fun resolveImportedChainBindingsRejectsCyclesAndDepthOverTwoWithWarnings() {
        val n1 = demoNode("n1", "Node-1", "203.0.113.51", "00000000-0000-4000-8000-000000000051")
        val n2 = demoNode("n2", "Node-2", "203.0.113.52", "00000000-0000-4000-8000-000000000052")
        val n3 = demoNode("n3", "Node-3", "203.0.113.53", "00000000-0000-4000-8000-000000000053")
        val n4 = demoNode("n4", "Node-4", "203.0.113.54", "00000000-0000-4000-8000-000000000054")
        val allNodes = listOf(n1, n2, n3, n4)
        val fpMap = allNodes.associate { it.fingerprint to it.id }

        // Case 1: Direct 2-node cycle (n1 -> n2 -> n1) and self-loop (n3 -> n3) must both be rejected
        val cyclicMeta = ShareNodeMetaBundle(
            entries = listOf(
                ShareNodeMetaRecord(
                    index = 0,
                    exportedName = n1.name,
                    fingerprint = n1.fingerprint,
                    syncKey = n1.fingerprint,
                    chainDialer = ShareChainDialerRef.Node(n2.fingerprint, n2.name),
                ),
                ShareNodeMetaRecord(
                    index = 1,
                    exportedName = n2.name,
                    fingerprint = n2.fingerprint,
                    syncKey = n2.fingerprint,
                    chainDialer = ShareChainDialerRef.Node(n1.fingerprint, n1.name),
                ),
                ShareNodeMetaRecord(
                    index = 2,
                    exportedName = n3.name,
                    fingerprint = n3.fingerprint,
                    syncKey = n3.fingerprint,
                    chainDialer = ShareChainDialerRef.Node(n3.fingerprint, n3.name),
                ),
            )
        )
        val cyclicRes = ShareBundleCodec.resolveImportedChainBindings(
            allNodes = allNodes,
            allGroups = emptyList(),
            nodeMeta = cyclicMeta,
            syncKeyToNodeId = fpMap,
            fpToNodeId = fpMap,
        )
        assertEquals(0, cyclicRes.appliedCount)
        assertTrue(cyclicRes.warnings.size >= 3)
        assertTrue(cyclicRes.updatedNodes.all { it.chainDialerTarget == null })

        // Case 2: Cross-layer node -> group -> fallback_pool -> node cycle must be rejected
        val gFallback = MultiGroupRecord(id = "g-fb", name = "FallbackPool", memberNodeIds = listOf(n1.id))
        val gFront = MultiGroupRecord(
            id = "g-front",
            name = "FrontPool",
            memberNodeIds = listOf(n2.id),
            fallbackPoolId = gFallback.id,
        )
        val crossLayerMeta = ShareNodeMetaBundle(
            entries = listOf(
                ShareNodeMetaRecord(
                    index = 0,
                    exportedName = n1.name,
                    fingerprint = n1.fingerprint,
                    syncKey = n1.fingerprint,
                    chainDialer = ShareChainDialerRef.Group("FrontPool"),
                ),
            )
        )
        val crossRes = ShareBundleCodec.resolveImportedChainBindings(
            allNodes = allNodes,
            allGroups = listOf(gFront, gFallback),
            nodeMeta = crossLayerMeta,
            syncKeyToNodeId = fpMap,
            fpToNodeId = fpMap,
        )
        assertEquals(0, crossRes.appliedCount)
        assertTrue(crossRes.warnings.isNotEmpty())
        assertNull(crossRes.updatedNodes.first { it.id == n1.id }.chainDialerTarget)

        // Case 3: 3-hop chain (n1 -> n2 -> n3 -> n4) rejects over-depth hop n1 -> n2 while keeping valid <= 2-hop n2 -> n3 -> n4
        val overDepthMeta = ShareNodeMetaBundle(
            entries = listOf(
                ShareNodeMetaRecord(
                    index = 0,
                    exportedName = n1.name,
                    fingerprint = n1.fingerprint,
                    syncKey = n1.fingerprint,
                    chainDialer = ShareChainDialerRef.Node(n2.fingerprint, n2.name),
                ),
                ShareNodeMetaRecord(
                    index = 1,
                    exportedName = n2.name,
                    fingerprint = n2.fingerprint,
                    syncKey = n2.fingerprint,
                    chainDialer = ShareChainDialerRef.Node(n3.fingerprint, n3.name),
                ),
                ShareNodeMetaRecord(
                    index = 2,
                    exportedName = n3.name,
                    fingerprint = n3.fingerprint,
                    syncKey = n3.fingerprint,
                    chainDialer = ShareChainDialerRef.Node(n4.fingerprint, n4.name),
                ),
            )
        )
        val depthRes = ShareBundleCodec.resolveImportedChainBindings(
            allNodes = allNodes,
            allGroups = emptyList(),
            nodeMeta = overDepthMeta,
            syncKeyToNodeId = fpMap,
            fpToNodeId = fpMap,
        )
        assertEquals(2, depthRes.appliedCount)
        assertTrue(depthRes.warnings.any { it.contains("跳数") })
        val byId = depthRes.updatedNodes.associateBy { it.id }
        assertNull(byId[n1.id]!!.chainDialerTarget)
        assertEquals(ProxyNodeRecord.encodeNodeChainTarget(n3.id), byId[n2.id]!!.chainDialerTarget)
        assertEquals(ProxyNodeRecord.encodeNodeChainTarget(n4.id), byId[n3.id]!!.chainDialerTarget)
    }

    @Test
    fun applyImportedSyncPrefsEnforcesStrictWhitelistFiltersProcessRulesAndMatchesHangzhouRelay() {
        val current = AppSettings(
            preaccelEnabled = false,
            preaccelSkip443Native = false,
            preaccelDispatchStrategy = PreAccelDispatchStrategy.AUTO,
            preaccelAutoFailover = false,
            preaccelActiveRelayId = "r-gz",
            campusDirectDomains = listOf("existing.edu.cn"),
            globalPrependRules = listOf("DOMAIN-SUFFIX,keep.example.invalid,DIRECT"),
            globalAppendRules = listOf("IP-CIDR,198.51.100.0/24,DIRECT"),
            blockQuicUdp443 = false,
            domesticDirectEnabled = false,
            // Protected local appearance, update, and per-app preferences must NEVER change
            theme = ThemePreference.MIDNIGHT_BLUE,
            themeScheduleMode = "fixed",
            themeLightStart = "08:15",
            wallpaperPresetId = "custom",
            customWallpaperFile = "user-wall-demo.png",
            wallpaperBlurDp = 16,
            wallpaperScrimAlpha = 0.65f,
            autoCheckUpdate = false,
            ignoredUpdateVersion = "0.3.7",
            perAppMode = PerAppMode.ALLOW,
            perAppPackages = listOf("com.demo.keep"),
        )
        val relays = listOf(
            demoRelay().copy(id = "r-gz", name = "广州-443备用", priority = 10, server = "198.51.100.20"),
            demoRelay().copy(id = "r-hz", name = "杭州-443优先", priority = 25, server = "198.51.100.21"),
        )
        val prefs = ShareSyncPrefsBundle(
            preaccelEnabled = true,
            preaccelSkip443Native = true,
            preaccelDispatchStrategy = "fallback",
            preaccelAutoFailover = true,
            preaccelActiveRelayName = "杭州-443优先",
            campusDirectDomains = listOf("EXISTING.EDU.CN", "nju.example.edu.cn"),
            globalPrependRules = listOf(
                "PROCESS-NAME,WeChat.exe,DIRECT",
                "PROCESS-PATH,/Applications/Demo.app,DIRECT",
                "AND,((PROCESS-NAME,curl),(DST-PORT,443)),DIRECT",
                "DOMAIN-SUFFIX,openai.com,PROXY",
            ),
            globalAppendRules = listOf(
                "PROCESS-NAME-REGEX,.*demo.*,DIRECT",
                "DOMAIN-SUFFIX,anthropic.com,PROXY",
            ),
            blockQuicUdp443 = true,
            domesticDirectEnabled = true,
        )

        val res = ShareBundleCodec.applyImportedSyncPrefs(current, prefs, relays)
        assertTrue(res.changed)
        assertEquals("r-hz", res.matchedActiveRelayId)
        assertEquals("r-hz", res.settings.preaccelActiveRelayId)
        assertTrue(res.settings.preaccelEnabled)
        assertTrue(res.settings.preaccelSkip443Native)
        assertEquals(PreAccelDispatchStrategy.FALLBACK, res.settings.preaccelDispatchStrategy)
        assertTrue(res.settings.preaccelAutoFailover)
        assertTrue(res.settings.blockQuicUdp443)
        assertTrue(res.settings.domesticDirectEnabled)

        // Hangzhou relay is promoted ahead of Guangzhou relay in updatedRelays
        val hzAfter = res.updatedRelays.first { it.id == "r-hz" }
        val gzAfter = res.updatedRelays.first { it.id == "r-gz" }
        assertTrue(hzAfter.priority < gzAfter.priority)

        // Domains & rules merged without duplicates and strictly free of desktop PROCESS-* rules
        assertEquals(listOf("existing.edu.cn", "nju.example.edu.cn"), res.settings.campusDirectDomains)
        assertEquals(
            listOf("DOMAIN-SUFFIX,keep.example.invalid,DIRECT", "DOMAIN-SUFFIX,openai.com,PROXY"),
            res.settings.globalPrependRules,
        )
        assertEquals(
            listOf("IP-CIDR,198.51.100.0/24,DIRECT", "DOMAIN-SUFFIX,anthropic.com,PROXY"),
            res.settings.globalAppendRules,
        )
        assertTrue(res.warnings.any { it.contains("PROCESS-*") })

        // Protected local settings are strictly untouched
        assertEquals(current.theme, res.settings.theme)
        assertEquals(current.themeScheduleMode, res.settings.themeScheduleMode)
        assertEquals(current.themeLightStart, res.settings.themeLightStart)
        assertEquals(current.wallpaperPresetId, res.settings.wallpaperPresetId)
        assertEquals(current.customWallpaperFile, res.settings.customWallpaperFile)
        assertEquals(current.wallpaperBlurDp, res.settings.wallpaperBlurDp)
        assertEquals(current.wallpaperScrimAlpha, res.settings.wallpaperScrimAlpha)
        assertEquals(current.autoCheckUpdate, res.settings.autoCheckUpdate)
        assertEquals(current.ignoredUpdateVersion, res.settings.ignoredUpdateVersion)
        assertEquals(current.perAppMode, res.settings.perAppMode)
        assertEquals(current.perAppPackages, res.settings.perAppPackages)

        // Absent (null) fields never overwrite existing settings
        val emptyPrefsRes = ShareBundleCodec.applyImportedSyncPrefs(res.settings, ShareSyncPrefsBundle(), relays)
        assertFalse(emptyPrefsRes.changed)
        assertEquals(res.settings, emptyPrefsRes.settings)
    }

    @Test
    fun identifyChainOnlyGroupIdsProtectsDefaultPrimaryRouteSelection() {
        val gFront = MultiGroupRecord(id = "g-front", name = "HK-Front-Pool", independentRouting = false, fallbackPoolId = "g-front-bak")
        val gFrontBak = MultiGroupRecord(id = "g-front-bak", name = "HK-Front-Backup", independentRouting = false)
        val gSplit = MultiGroupRecord(id = "g-split", name = "Split-Also-Front", independentRouting = true)
        val gDisabledOnly = MultiGroupRecord(id = "g-disabled-ref", name = "Disabled-Ref", independentRouting = false)
        val gMain = MultiGroupRecord(id = "g-main", name = "AI-Main", independentRouting = false)
        val groups = listOf(gFront, gFrontBak, gSplit, gDisabledOnly, gMain)

        val nodes = listOf(
            demoNode("n-l1", "TW-1", "203.0.113.61", "00000000-0000-4000-8000-000000000061")
                .copy(chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget(gFront.id), enabled = true),
            demoNode("n-l2", "TW-2", "203.0.113.62", "00000000-0000-4000-8000-000000000062")
                .copy(chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget(gSplit.id), enabled = true),
            demoNode("n-l3", "TW-3", "203.0.113.63", "00000000-0000-4000-8000-000000000063")
                .copy(chainDialerTarget = ProxyNodeRecord.encodeGroupChainTarget(gDisabledOnly.id), enabled = false),
        )

        val chainOnly = ShareBundleCodec.identifyChainOnlyGroupIds(groups, nodes, activeGroupId = null)
        assertEquals(setOf("g-front", "g-front-bak"), chainOnly)

        // Picking default primary group after excluding chain-only groups must skip gFront/gFrontBak
        val primaryCandidates = groups.filterNot { it.id in chainOnly }
        assertFalse(primaryCandidates.any { it.id == gFront.id || it.id == gFrontBak.id })
        assertTrue(primaryCandidates.any { it.id == gMain.id })

        // If gFront is explicitly active primary route, it is no longer classified as chain-only
        val whenActive = ShareBundleCodec.identifyChainOnlyGroupIds(groups, nodes, activeGroupId = gFront.id)
        assertTrue(whenActive.isEmpty())
    }

    @Test
    fun legacyZipWithoutNodeMetaOrSyncPrefsRemainsFullyBackwardCompatible() {
        val n1 = demoNode("n1", "JP-Legacy", "203.0.113.71", "00000000-0000-4000-8000-000000000071")
        val legacyGroups = JSONObject().apply {
            put("schema", "catcloud-groups/v1")
            put("active_group_name", "LegacyGroup")
            put("route_mode", "group")
            put(
                "groups",
                JSONArray().put(
                    JSONObject().apply {
                        put("name", "LegacyGroup")
                        put("mode", "sticky_best")
                        put("member_fingerprints", JSONArray().put(n1.fingerprint))
                        put("active_node_fingerprint", n1.fingerprint)
                    }
                )
            )
        }.toString()

        val legacyZip = buildMultiEntryZip(
            mapOf(
                "manifest.json" to """{"schema":"catcloud-share/v1","name":"Legacy-Pack","created_at":"2026-01-01T00:00:00Z","node_count":1,"relay_count":0}""".toByteArray(),
                "nodes.yaml" to """
                    proxies:
                      - name: "JP-Legacy"
                        type: vless
                        server: 203.0.113.71
                        port: 443
                        uuid: 00000000-0000-4000-8000-000000000071
                        tls: true
                        servername: demo.example.invalid
                """.trimIndent().toByteArray(),
                "groups.json" to legacyGroups.toByteArray(),
            )
        )

        val preview = ShareBundleCodec.previewShareBundleZip(legacyZip)
        assertNull(preview.nodeMetaBundle)
        assertNull(preview.syncPrefsBundle)
        assertEquals(1, preview.nodes.size)
        assertNull(preview.nodes[0].cloneKey)
        assertNotNull(preview.groupsDoc)
        assertTrue(preview.groupsDoc!!.groups[0].memberSyncKeys.isEmpty())
        assertNull(preview.groupsDoc!!.groups[0].activeNodeSyncKey)

        // Legacy 3-argument mergeImportedGroups signature continues to work seamlessly
        val merged = ShareBundleCodec.mergeImportedGroups(
            existingGroups = emptyList(),
            importedDoc = preview.groupsDoc!!,
            fingerprintToNodeId = mapOf(n1.fingerprint to "local-legacy-1"),
        )
        assertEquals(1, merged.importedCount)
        assertEquals(listOf("local-legacy-1"), merged.mergedGroups[0].memberNodeIds)
        assertEquals("local-legacy-1", merged.mergedGroups[0].activeNodeId)
    }

    @Test
    fun previewRejectsDuplicateNodeMetaSyncPrefsBadSchemaAndZipBombOver16MiB() {
        val manifest = """{"schema":"catcloud-share/v1","name":"sec","created_at":"","node_count":0,"relay_count":0}""".toByteArray()

        // 1. Duplicate node_meta.json entry rejected
        val dupNodeMetaZip = buildMultiEntryZip(
            mapOf(
                "manifest.json" to manifest,
                "node_meta.json" to """{"schema":"catcloud-node-meta/v1","entries":[]}""".toByteArray(),
                "wrapper/node_meta.json" to """{"schema":"catcloud-node-meta/v1","entries":[]}""".toByteArray(),
            )
        )
        assertThrowsSecurity("Duplicate node_meta.json must be rejected") {
            ShareBundleCodec.previewShareBundleZip(dupNodeMetaZip)
        }

        // 2. Duplicate sync_prefs.json entry rejected
        val dupSyncPrefsZip = buildMultiEntryZip(
            mapOf(
                "manifest.json" to manifest,
                "sync_prefs.json" to """{"schema":"catcloud-sync-prefs/v1"}""".toByteArray(),
                "wrapper/sync_prefs.json" to """{"schema":"catcloud-sync-prefs/v1"}""".toByteArray(),
            )
        )
        assertThrowsSecurity("Duplicate sync_prefs.json must be rejected") {
            ShareBundleCodec.previewShareBundleZip(dupSyncPrefsZip)
        }

        // 3. Invalid node_meta.json and sync_prefs.json schemas rejected
        val badNodeMetaZip = buildMultiEntryZip(
            mapOf(
                "manifest.json" to manifest,
                "relays.mmrelay.json" to ShareBundleCodec.serializeMmRelayJson(listOf(demoRelay())).toByteArray(),
                "node_meta.json" to """{"schema":"catcloud-node-meta/v99","entries":[]}""".toByteArray(),
            )
        )
        assertThrowsIllegalArg("Invalid node_meta.json schema must be rejected") {
            ShareBundleCodec.previewShareBundleZip(badNodeMetaZip)
        }

        val badSyncPrefsZip = buildMultiEntryZip(
            mapOf(
                "manifest.json" to manifest,
                "relays.mmrelay.json" to ShareBundleCodec.serializeMmRelayJson(listOf(demoRelay())).toByteArray(),
                "sync_prefs.json" to """{"schema":"catcloud-sync-prefs/v99"}""".toByteArray(),
            )
        )
        assertThrowsIllegalArg("Invalid sync_prefs.json schema must be rejected") {
            ShareBundleCodec.previewShareBundleZip(badSyncPrefsZip)
        }

        // 4. Zip bomb (> 16 MiB uncompressed payload inside node_meta.json) rejected despite tiny compressed size
        val bombZip = ByteArrayOutputStream().apply {
            ZipOutputStream(this).use { zos ->
                zos.putNextEntry(ZipEntry("manifest.json"))
                zos.write(manifest)
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("node_meta.json"))
                val chunk = ByteArray(64 * 1024) { 'A'.code.toByte() }
                var written = 0
                while (written <= ShareBundleCodec.MAX_ZIP_UNCOMPRESSED_BYTES) {
                    zos.write(chunk)
                    written += chunk.size
                }
                zos.closeEntry()
            }
        }.toByteArray()
        assertTrue("Compressed zip bomb must stay compact before decompression", bombZip.size < 256 * 1024)
        assertThrowsSecurity("Zip bomb exceeding 16 MiB uncompressed limit must be rejected") {
            ShareBundleCodec.previewShareBundleZip(bombZip)
        }
    }

    @Test
    fun contradictorySyncRoleEntriesAreRejectedBeforePreviewNodesGroupsAndBindings() {
        val hkFront = demoNode("n-hk", "HK-Front", "203.0.113.81", "00000000-0000-4000-8000-000000000081")
        val twBadCloneVar = demoNode("n-tw1", "TW-Bad-CloneVar", "203.0.113.82", "00000000-0000-4000-8000-000000000082")
        val jpBadRegId = demoNode("n-jp1", "JP-Bad-RegId", "203.0.113.83", "00000000-0000-4000-8000-000000000083")
        val sgBadRegLegacy = demoNode("n-sg1", "SG-Bad-RegLegacy", "203.0.113.84", "00000000-0000-4000-8000-000000000084")
        val usGood = demoNode("n-us", "US-Good", "203.0.113.85", "00000000-0000-4000-8000-000000000085")

        val badKeyCloneVar = "${twBadCloneVar.fingerprint}#var-111122223333"
        val badKeyRegId = "${jpBadRegId.fingerprint}#id-444455556666"
        val badKeyRegLegacy = "${sgBadRegLegacy.fingerprint}#clone:777788889999"

        val nodesYaml = """
            proxies:
              - name: "HK-Front"
                type: vless
                server: 203.0.113.81
                port: 443
                uuid: 00000000-0000-4000-8000-000000000081
                tls: true
                servername: demo.example.invalid
              - name: "TW-Bad-CloneVar"
                type: vless
                server: 203.0.113.82
                port: 443
                uuid: 00000000-0000-4000-8000-000000000082
                tls: true
                servername: demo.example.invalid
              - name: "JP-Bad-RegId"
                type: vless
                server: 203.0.113.83
                port: 443
                uuid: 00000000-0000-4000-8000-000000000083
                tls: true
                servername: demo.example.invalid
              - name: "SG-Bad-RegLegacy"
                type: vless
                server: 203.0.113.84
                port: 443
                uuid: 00000000-0000-4000-8000-000000000084
                tls: true
                servername: demo.example.invalid
              - name: "US-Good"
                type: vless
                server: 203.0.113.85
                port: 443
                uuid: 00000000-0000-4000-8000-000000000085
                tls: true
                servername: demo.example.invalid
        """.trimIndent()

        val nodeMetaJson = """
            {
              "schema": "catcloud-node-meta/v1",
              "entries": [
                {
                  "index": 0,
                  "exported_name": "HK-Front",
                  "fingerprint": "${hkFront.fingerprint}",
                  "sync_key": "${hkFront.fingerprint}"
                },
                {
                  "index": 1,
                  "exported_name": "TW-Bad-CloneVar",
                  "fingerprint": "${twBadCloneVar.fingerprint}",
                  "sync_key": "$badKeyCloneVar",
                  "is_local_clone": true
                },
                {
                  "index": 2,
                  "exported_name": "JP-Bad-RegId",
                  "fingerprint": "${jpBadRegId.fingerprint}",
                  "sync_key": "$badKeyRegId",
                  "is_local_clone": false
                },
                {
                  "index": 3,
                  "exported_name": "SG-Bad-RegLegacy",
                  "fingerprint": "${sgBadRegLegacy.fingerprint}",
                  "sync_key": "$badKeyRegLegacy",
                  "is_local_clone": false
                },
                {
                  "index": 4,
                  "exported_name": "US-Good",
                  "fingerprint": "${usGood.fingerprint}",
                  "sync_key": "${usGood.fingerprint}",
                  "chain_dialer": {
                    "kind": "node",
                    "target_sync_key": "$badKeyRegId",
                    "target_exported_name": "JP-Bad-RegId"
                  }
                }
              ]
            }
        """.trimIndent()

        val groupsJson = """
            {
              "schema": "catcloud-groups/v1",
              "groups": [
                {
                  "name": "Mixed-Pool",
                  "mode": "sticky_best",
                  "member_fingerprints": ["${hkFront.fingerprint}", "${twBadCloneVar.fingerprint}", "${jpBadRegId.fingerprint}"],
                  "member_sync_keys": ["${hkFront.fingerprint}", "$badKeyCloneVar", "$badKeyRegId", "$badKeyRegLegacy"],
                  "active_node_fingerprint": "${jpBadRegId.fingerprint}",
                  "active_node_sync_key": "$badKeyRegId"
                }
              ]
            }
        """.trimIndent()

        val zip = buildMultiEntryZip(
            mapOf(
                "manifest.json" to """{"schema":"catcloud-share/v1","name":"Contradictory","created_at":"2026-12-19T00:00:00Z","node_count":5,"relay_count":0}""".toByteArray(),
                "nodes.yaml" to nodesYaml.toByteArray(),
                "node_meta.json" to nodeMetaJson.toByteArray(),
                "groups.json" to groupsJson.toByteArray(),
            )
        )

        val preview = ShareBundleCodec.previewShareBundleZip(zip)
        // Only HK-Front and US-Good survive; all 3 contradictory entries are stripped from preview.nodes
        assertEquals(listOf("HK-Front", "US-Good"), preview.nodes.map { it.name })
        assertNotNull(preview.nodeMetaBundle)
        assertEquals(2, preview.nodeMetaBundle!!.entries.size)
        assertTrue(preview.nodeMetaBundle!!.entries.none { it.syncKey in setOf(badKeyCloneVar, badKeyRegId, badKeyRegLegacy) })

        // US-Good's chainDialer targeting rejected sync_key is stripped
        val usMeta = preview.nodeMetaBundle!!.entries.first { it.exportedName == "US-Good" }
        assertNull(usMeta.chainDialer)

        // Contradictory keys and exclusively-rejected fingerprints are excluded from groupsDoc
        val mixedGroup = preview.groupsDoc!!.groups.first { it.name == "Mixed-Pool" }
        assertEquals(listOf(hkFront.fingerprint), mixedGroup.memberSyncKeys)
        assertEquals(listOf(hkFront.fingerprint), mixedGroup.memberFingerprints)
        assertNull(mixedGroup.activeNodeSyncKey)
        assertNull(mixedGroup.activeNodeFingerprint)

        // Clear Chinese warnings recorded for contradictory entries
        assertTrue(preview.warnings.count { it.contains("语义矛盾") } >= 3)

        // Direct resolveImportedChainBindings call also rejects contradictory entries defensively
        val directRes = ShareBundleCodec.resolveImportedChainBindings(
            allNodes = listOf(hkFront, jpBadRegId),
            allGroups = emptyList(),
            nodeMeta = ShareNodeMetaBundle(
                entries = listOf(
                    ShareNodeMetaRecord(
                        index = 0,
                        exportedName = jpBadRegId.name,
                        fingerprint = jpBadRegId.fingerprint,
                        syncKey = badKeyRegId,
                        isLocalClone = false,
                        preaccelOverride = false,
                        chainDialer = ShareChainDialerRef.Node(hkFront.fingerprint, hkFront.name),
                    )
                )
            ),
            syncKeyToNodeId = mapOf(hkFront.fingerprint to hkFront.id, badKeyRegId to jpBadRegId.id),
            fpToNodeId = mapOf(hkFront.fingerprint to hkFront.id, jpBadRegId.fingerprint to jpBadRegId.id),
        )
        assertEquals(0, directRes.appliedCount)
        assertTrue(directRes.changedNodeIds.isEmpty())
        assertTrue(directRes.warnings.any { it.contains("语义矛盾") })
    }

    @Test
    fun unpairedNodeMetaAndAllowedSourceNodeIdsProtectExistingInventoryRows() {
        val inventoryOld = demoNode("inv-old", "Inventory-Old", "203.0.113.91", "00000000-0000-4000-8000-000000000091")
        val importedNew = demoNode("imp-new", "Imported-New", "203.0.113.92", "00000000-0000-4000-8000-000000000092")

        // 1. Preview drops unpaired node_meta entries with warnings (including relay-only bundles)
        val nodesYaml = """
            proxies:
              - name: "Imported-New"
                type: vless
                server: 203.0.113.92
                port: 443
                uuid: 00000000-0000-4000-8000-000000000092
                tls: true
                servername: demo.example.invalid
        """.trimIndent()
        val nodeMetaJson = """
            {
              "schema": "catcloud-node-meta/v1",
              "entries": [
                {
                  "index": 0,
                  "exported_name": "Imported-New",
                  "fingerprint": "${importedNew.fingerprint}",
                  "sync_key": "${importedNew.fingerprint}",
                  "entry_direct_verified": true
                },
                {
                  "index": 1,
                  "exported_name": "Inventory-Old",
                  "fingerprint": "${inventoryOld.fingerprint}",
                  "sync_key": "${inventoryOld.fingerprint}",
                  "preaccel_override": false,
                  "chain_dialer": {
                    "kind": "node",
                    "target_sync_key": "${importedNew.fingerprint}",
                    "target_exported_name": "Imported-New"
                  }
                }
              ]
            }
        """.trimIndent()
        val zipWithUnpaired = buildMultiEntryZip(
            mapOf(
                "manifest.json" to """{"schema":"catcloud-share/v1","name":"Unpaired","created_at":"2026-12-19T00:00:00Z","node_count":1,"relay_count":0}""".toByteArray(),
                "nodes.yaml" to nodesYaml.toByteArray(),
                "node_meta.json" to nodeMetaJson.toByteArray(),
            )
        )
        val preview = ShareBundleCodec.previewShareBundleZip(zipWithUnpaired)
        assertEquals(1, preview.nodes.size)
        assertNotNull(preview.nodeMetaBundle)
        assertEquals(1, preview.nodeMetaBundle!!.entries.size)
        assertEquals("Imported-New", preview.nodeMetaBundle!!.entries[0].exportedName)
        assertTrue(preview.warnings.any { it.contains("未与本次导入节点配对") })

        // Relay-only bundle smuggling node_meta targeting inventory nodes must drop all meta entries
        val relayOnlySmuggleZip = buildMultiEntryZip(
            mapOf(
                "manifest.json" to """{"schema":"catcloud-share/v1","name":"RelayOnly","created_at":"2026-12-19T00:00:00Z","node_count":0,"relay_count":1}""".toByteArray(),
                "relays.mmrelay.json" to ShareBundleCodec.serializeMmRelayJson(listOf(demoRelay())).toByteArray(),
                "node_meta.json" to nodeMetaJson.toByteArray(),
            )
        )
        val relayPreview = ShareBundleCodec.previewShareBundleZip(relayOnlySmuggleZip)
        assertNull(relayPreview.nodeMetaBundle)
        assertTrue(relayPreview.warnings.any { it.contains("未与本次导入节点配对") })

        // 2. allowedSourceNodeIds gate refuses mutating inventoryOld while allowing importedNew to read inventoryOld as upstream
        val allNodes = listOf(inventoryOld, importedNew)
        val syncMap = mapOf(
            inventoryOld.fingerprint to inventoryOld.id,
            importedNew.fingerprint to importedNew.id,
        )
        val directMeta = ShareNodeMetaBundle(
            entries = listOf(
                ShareNodeMetaRecord(
                    index = 0,
                    exportedName = "Inventory-Old",
                    fingerprint = inventoryOld.fingerprint,
                    syncKey = inventoryOld.fingerprint,
                    preaccelOverride = false,
                    entryDirectVerified = true,
                    chainDialer = ShareChainDialerRef.Node(importedNew.fingerprint, importedNew.name),
                ),
                ShareNodeMetaRecord(
                    index = 1,
                    exportedName = "Imported-New",
                    fingerprint = importedNew.fingerprint,
                    syncKey = importedNew.fingerprint,
                    chainDialer = ShareChainDialerRef.Node(inventoryOld.fingerprint, inventoryOld.name),
                ),
            )
        )
        val res = ShareBundleCodec.resolveImportedChainBindings(
            allNodes = allNodes,
            allGroups = emptyList(),
            nodeMeta = directMeta,
            syncKeyToNodeId = syncMap,
            fpToNodeId = syncMap,
            allowedSourceNodeIds = setOf(importedNew.id),
        )
        assertEquals(1, res.appliedCount)
        assertEquals(setOf(importedNew.id), res.changedNodeIds)
        val byId = res.updatedNodes.associateBy { it.id }
        // Inventory-Old is completely untouched
        assertNull(byId[inventoryOld.id]!!.preaccelOverride)
        assertFalse(byId[inventoryOld.id]!!.entryDirectVerified)
        assertNull(byId[inventoryOld.id]!!.chainDialerTarget)
        // Imported-New successfully resolves Inventory-Old as read-only upstream
        assertEquals(ProxyNodeRecord.encodeNodeChainTarget(inventoryOld.id), byId[importedNew.id]!!.chainDialerTarget)
        assertTrue(res.warnings.any { it.contains("禁止修改既有库存节点") })
    }

    @Test
    fun disambiguatedSyncKeyMissNeverFallsBackToSiblingCloneAndPublicShortSha256HexWorks() {
        val hash12 = ShareBundleCodec.shortSha256Hex("node-clone-alpha", 12)
        assertEquals(12, hash12.length)
        assertTrue(hash12.all { it in '0'..'9' || it in 'a'..'f' })

        val base = demoNode("n-tw-base", "TW-Landing", "203.0.113.101", "00000000-0000-4000-8000-000000000101")
        val fpTw = base.fingerprint
        val cloneAKey = "$fpTw#id-${ShareBundleCodec.shortSha256Hex("n-tw-clone-a", 12)}"
        val cloneBKey = "$fpTw#id-${ShareBundleCodec.shortSha256Hex("n-tw-clone-b", 12)}"
        val missingKey = "$fpTw#id-deadbeefcafe"

        val cloneA = base.copy(id = "n-tw-clone-a", subId = LOCAL_CHAIN_CLONES_SUB_ID, name = "TW-Landing", cloneKey = cloneAKey)
        val cloneB = base.copy(id = "n-tw-clone-b", subId = LOCAL_CHAIN_CLONES_SUB_ID, name = "TW-Landing", cloneKey = cloneBKey)
        val usExit1 = demoNode("n-us-1", "US-Exit-1", "203.0.113.102", "00000000-0000-4000-8000-000000000102")
        val usExit2 = demoNode("n-us-2", "US-Exit-2", "203.0.113.103", "00000000-0000-4000-8000-000000000103")
        val usExit3 = demoNode("n-us-3", "US-Exit-3", "203.0.113.104", "00000000-0000-4000-8000-000000000104")

        val allNodes = listOf(base, cloneA, cloneB, usExit1, usExit2, usExit3)
        val syncMap = mapOf(
            fpTw to base.id,
            cloneAKey to cloneA.id,
            cloneBKey to cloneB.id,
            usExit1.fingerprint to usExit1.id,
            usExit2.fingerprint to usExit2.id,
            usExit3.fingerprint to usExit3.id,
        )
        val fpMap = mapOf(
            fpTw to base.id,
            usExit1.fingerprint to usExit1.id,
            usExit2.fingerprint to usExit2.id,
            usExit3.fingerprint to usExit3.id,
        )

        // Case 1: usExit1 references a missing #id- key with same fingerprint & name as cloneA/cloneB/base -> MUST stay null
        // Case 2: usExit2 references #var-<cloneA's id hash> -> role mismatch (clone vs variant) -> MUST stay null
        // Case 3: usExit3 references cloneBKey accurately -> MUST match cloneB only
        val wrongRoleVarKey = "$fpTw#var-${ShareBundleCodec.shortSha256Hex(cloneA.id, 12)}"
        val meta = ShareNodeMetaBundle(
            entries = listOf(
                ShareNodeMetaRecord(
                    index = 0,
                    exportedName = usExit1.name,
                    fingerprint = usExit1.fingerprint,
                    syncKey = usExit1.fingerprint,
                    chainDialer = ShareChainDialerRef.Node(missingKey, "TW-Landing"),
                ),
                ShareNodeMetaRecord(
                    index = 1,
                    exportedName = usExit2.name,
                    fingerprint = usExit2.fingerprint,
                    syncKey = usExit2.fingerprint,
                    chainDialer = ShareChainDialerRef.Node(wrongRoleVarKey, "TW-Landing"),
                ),
                ShareNodeMetaRecord(
                    index = 2,
                    exportedName = usExit3.name,
                    fingerprint = usExit3.fingerprint,
                    syncKey = usExit3.fingerprint,
                    chainDialer = ShareChainDialerRef.Node(cloneBKey, "TW-Landing"),
                ),
            )
        )

        val res = ShareBundleCodec.resolveImportedChainBindings(
            allNodes = allNodes,
            allGroups = emptyList(),
            nodeMeta = meta,
            syncKeyToNodeId = syncMap,
            fpToNodeId = fpMap,
        )
        assertEquals(1, res.appliedCount)
        val byId = res.updatedNodes.associateBy { it.id }
        assertNull(byId[usExit1.id]!!.chainDialerTarget)
        assertNull(byId[usExit2.id]!!.chainDialerTarget)
        assertEquals(ProxyNodeRecord.encodeNodeChainTarget(cloneB.id), byId[usExit3.id]!!.chainDialerTarget)
        assertTrue(res.warnings.size >= 2)

        // Case 4: Bare fp lookup when ONLY two sibling clones exist (no ordinary node) must be rejected as ambiguous
        val clonesOnlyRes = ShareBundleCodec.resolveImportedChainBindings(
            allNodes = listOf(cloneA, cloneB, usExit1),
            allGroups = emptyList(),
            nodeMeta = ShareNodeMetaBundle(
                entries = listOf(
                    ShareNodeMetaRecord(
                        index = 0,
                        exportedName = usExit1.name,
                        fingerprint = usExit1.fingerprint,
                        syncKey = usExit1.fingerprint,
                        chainDialer = ShareChainDialerRef.Node(fpTw, "TW-Landing"),
                    )
                )
            ),
            syncKeyToNodeId = mapOf(cloneAKey to cloneA.id, cloneBKey to cloneB.id, usExit1.fingerprint to usExit1.id),
            fpToNodeId = mapOf(fpTw to cloneA.id, usExit1.fingerprint to usExit1.id),
        )
        assertEquals(0, clonesOnlyRes.appliedCount)
        assertNull(clonesOnlyRes.updatedNodes.first { it.id == usExit1.id }.chainDialerTarget)
        assertTrue(clonesOnlyRes.warnings.any { it.contains("歧义") })
    }

    @Test
    fun duplicateNamedOrdinaryNodesPreserveRawNameAndLegacyRawDialerProxyExportsWithoutLoss() {
        // 1. Two distinct physical nodes sharing the same display name must emit node_meta.json and restore rawName
        val jpA = demoNode("n-jp-a", "🇯🇵 东京 0.5x", "203.0.113.111", "00000000-0000-4000-8000-000000000111")
        val jpB = demoNode("n-jp-b", "🇯🇵 东京 0.5x", "203.0.113.112", "00000000-0000-4000-8000-000000000112")

        val (dupNameZip, _) = ShareBundleCodec.exportShareBundleZip(
            name = "DupName-Ordinary",
            nodes = listOf(jpA, jpB),
            relays = emptyList(),
        )
        val dupPreview = ShareBundleCodec.previewShareBundleZip(dupNameZip)
        assertNotNull("Duplicate-named ordinary nodes must emit node_meta.json for rawName recovery", dupPreview.nodeMetaBundle)
        assertEquals(2, dupPreview.nodes.size)
        assertEquals("🇯🇵 东京 0.5x", dupPreview.nodes[0].name)
        assertEquals("🇯🇵 东京 0.5x", dupPreview.nodes[1].name)
        assertEquals("🇯🇵 东京 0.5x", dupPreview.nodeMetaBundle!!.entries[1].rawName)

        // 2. Legacy rawConfigJson `dialer-proxy` (without structured chainDialerTarget) exports to node_meta.json cleanly
        val hkFront = demoNode("n-hk-f", "HK-Front", "203.0.113.113", "00000000-0000-4000-8000-000000000113")
        val sgFront = demoNode("n-sg-f", "SG-Front", "203.0.113.114", "00000000-0000-4000-8000-000000000114")
        val legacyByNodeRaw = JSONObject(
            demoNode("n-leg-1", "TW-Legacy-Node", "203.0.113.115", "00000000-0000-4000-8000-000000000115").rawConfigJson
        ).apply { put("dialer-proxy", "HK-Front") }.toString()
        val legacyByGroupRaw = JSONObject(
            demoNode("n-leg-2", "TW-Legacy-Group", "203.0.113.116", "00000000-0000-4000-8000-000000000116").rawConfigJson
        ).apply { put("dialer-proxy", "Front-Pool") }.toString()

        val legacyNode1 = demoNode("n-leg-1", "TW-Legacy-Node", "203.0.113.115", "00000000-0000-4000-8000-000000000115")
            .copy(rawConfigJson = legacyByNodeRaw, chainDialerTarget = null)
        val legacyNode2 = demoNode("n-leg-2", "TW-Legacy-Group", "203.0.113.116", "00000000-0000-4000-8000-000000000116")
            .copy(rawConfigJson = legacyByGroupRaw, chainDialerTarget = null)
        val frontPool = MultiGroupRecord(
            id = "g-front-pool",
            name = "Front-Pool",
            memberNodeIds = listOf(hkFront.id, sgFront.id),
            activeNodeId = hkFront.id,
        )

        val (legacyZip, _) = ShareBundleCodec.exportShareBundleZip(
            name = "Legacy-Chain-Export",
            nodes = listOf(hkFront, sgFront, legacyNode1, legacyNode2),
            relays = emptyList(),
            groups = listOf(frontPool),
        )
        val legPreview = ShareBundleCodec.previewShareBundleZip(legacyZip)
        assertTrue(legPreview.nodes.none { it.rawConfigJson.contains("dialer-proxy") })
        assertNotNull(legPreview.nodeMetaBundle)
        val metaByName = legPreview.nodeMetaBundle!!.entries.associateBy { it.exportedName }
        assertEquals(
            ShareChainDialerRef.Node(targetSyncKey = hkFront.fingerprint, targetExportedName = "HK-Front"),
            metaByName["TW-Legacy-Node"]!!.chainDialer,
        )
        assertEquals(
            ShareChainDialerRef.Group(groupName = "Front-Pool"),
            metaByName["TW-Legacy-Group"]!!.chainDialer,
        )

        val fpMap = legPreview.nodes.associate { it.fingerprint to it.id }
        val groupMerge = ShareBundleCodec.mergeImportedGroups(
            existingGroups = emptyList(),
            importedDoc = legPreview.groupsDoc!!,
            fingerprintToNodeId = fpMap,
            syncKeyToNodeId = fpMap,
        )
        val chainRes = ShareBundleCodec.resolveImportedChainBindings(
            allNodes = legPreview.nodes,
            allGroups = groupMerge.mergedGroups,
            nodeMeta = legPreview.nodeMetaBundle!!,
            syncKeyToNodeId = fpMap,
            fpToNodeId = fpMap,
        )
        assertEquals(2, chainRes.appliedCount)
        val restoredByName = chainRes.updatedNodes.associateBy { it.name }
        assertEquals(
            ProxyNodeRecord.encodeNodeChainTarget(restoredByName["HK-Front"]!!.id),
            restoredByName["TW-Legacy-Node"]!!.chainDialerTarget,
        )
        assertEquals(
            ProxyNodeRecord.encodeGroupChainTarget(groupMerge.mergedGroups.first { it.name == "Front-Pool" }.id),
            restoredByName["TW-Legacy-Group"]!!.chainDialerTarget,
        )
    }

    @Test
    fun mergeImportedGroupsBackfillsFallbackPoolNameOnSameNameGroupWithoutOverwritingLocal() {
        val n1 = demoNode("n1", "JP-1", "203.0.113.121", "00000000-0000-4000-8000-000000000121")
        val n2 = demoNode("n2", "SG-2", "203.0.113.122", "00000000-0000-4000-8000-000000000122")
        val fpMap = mapOf(n1.fingerprint to n1.id, n2.fingerprint to n2.id)

        val existing = listOf(
            MultiGroupRecord(
                id = "g-existing-backup",
                name = "Existing-Backup",
                memberNodeIds = listOf(n1.id),
            ),
            MultiGroupRecord(
                id = "g-ai-no-fb",
                name = "AI-Main",
                memberNodeIds = listOf(n1.id),
                fallbackPoolId = null,
            ),
            MultiGroupRecord(
                id = "g-keep-local-fb",
                name = "Keep-Local-Fb",
                memberNodeIds = listOf(n1.id),
                fallbackPoolId = "g-existing-backup",
            ),
        )
        val importedDoc = ShareGroupsDocument(
            groups = listOf(
                ShareGroupRecord(
                    name = "AI-Main",
                    memberFingerprints = listOf(n2.fingerprint),
                    fallbackPoolName = "New-Backup",
                ),
                ShareGroupRecord(
                    name = "Keep-Local-Fb",
                    memberFingerprints = listOf(n2.fingerprint),
                    fallbackPoolName = "New-Backup",
                ),
                ShareGroupRecord(
                    name = "New-Backup",
                    memberFingerprints = listOf(n2.fingerprint),
                ),
            )
        )

        val merged = ShareBundleCodec.mergeImportedGroups(existing, importedDoc, fpMap, fpMap)
        val newBackup = merged.mergedGroups.first { it.name == "New-Backup" }
        val aiMain = merged.mergedGroups.first { it.name == "AI-Main" }
        val keepLocal = merged.mergedGroups.first { it.name == "Keep-Local-Fb" }

        // Blank existing fallbackPoolId is backfilled from imported fallback_pool_name
        assertEquals(newBackup.id, aiMain.fallbackPoolId)
        // Non-blank local fallbackPoolId is preserved
        assertEquals("g-existing-backup", keepLocal.fallbackPoolId)
    }

    @Test
    fun overwriteExistingByNameReplacesSameNameGroupConfigWhilePreservingGroupIdAndChainRefs() {
        val oldNode = demoNode("n-old", "TW-Old-Stale", "203.0.113.201", "00000000-0000-4000-8000-000000000201")
        val newNodeA = demoNode("n-new-a", "TW-New-A", "203.0.113.202", "00000000-0000-4000-8000-000000000202")
        val newNodeB = demoNode("n-new-b", "TW-New-B", "203.0.113.203", "00000000-0000-4000-8000-000000000203")
        val jpFallback = demoNode("n-jp-fb", "JP-Home-Fb", "203.0.113.204", "00000000-0000-4000-8000-000000000204")
        val fpMap = mapOf(
            oldNode.fingerprint to oldNode.id,
            newNodeA.fingerprint to newNodeA.id,
            newNodeB.fingerprint to newNodeB.id,
            jpFallback.fingerprint to jpFallback.id,
        )

        val existing = listOf(
            MultiGroupRecord(
                id = "grp-tw-stable-id",
                name = "TW-Group",
                mode = "conditional_pool",
                matchRules = listOf("DOMAIN-SUFFIX,old.example"),
                memberNodeIds = listOf(oldNode.id, newNodeA.id),
                primaryProbeId = "old_probe",
                hardGates = listOf("old_gate"),
                formulaExpr = "up_mbps",
                fallbackPolicy = "degrade_best_warn",
                fallbackPoolId = null,
                recoverProbeIntervalSec = 30L,
                switchMode = "graceful_new_only",
                cooldownSec = 15L,
                hysteresisPct = 10.0,
                activeNodeId = oldNode.id,
                independentRouting = false,
            ),
            MultiGroupRecord(
                id = "grp-old-fb-holder",
                name = "Clear-Fb-Group",
                memberNodeIds = listOf(oldNode.id),
                fallbackPoolId = "grp-tw-stable-id",
            ),
        )
        val importedDoc = ShareGroupsDocument(
            activeGroupName = "TW-Group",
            routeMode = "group",
            groups = listOf(
                ShareGroupRecord(
                    name = "TW-Group",
                    mode = "sticky_best",
                    matchRules = listOf("DOMAIN-SUFFIX,new.example"),
                    memberFingerprints = listOf(newNodeA.fingerprint, newNodeB.fingerprint),
                    memberSyncKeys = listOf(newNodeA.fingerprint, newNodeB.fingerprint),
                    primaryProbeId = "builtin_google_cn",
                    hardGates = listOf("builtin_google_cn", "builtin_unlock_gemini"),
                    formulaExpr = "up_mbps * 35 - ping_ms * 0.08",
                    fallbackPolicy = "cross_pool_escalate",
                    fallbackPoolName = "JP-Fallback-Pool",
                    recoverProbeIntervalSec = 120L,
                    switchMode = "force_close_old",
                    cooldownSec = 60L,
                    hysteresisPct = 20.0,
                    activeNodeFingerprint = newNodeB.fingerprint,
                    activeNodeSyncKey = newNodeB.fingerprint,
                    independentRouting = true,
                ),
                ShareGroupRecord(
                    name = "JP-Fallback-Pool",
                    memberFingerprints = listOf(jpFallback.fingerprint),
                    memberSyncKeys = listOf(jpFallback.fingerprint),
                ),
                ShareGroupRecord(
                    name = "Clear-Fb-Group",
                    memberFingerprints = listOf(newNodeA.fingerprint),
                    fallbackPoolName = null,
                ),
            ),
        )

        val res = ShareBundleCodec.mergeImportedGroups(
            existingGroups = existing,
            importedDoc = importedDoc,
            fingerprintToNodeId = fpMap,
            syncKeyToNodeId = fpMap,
            overwriteExistingByName = true,
        )
        val byName = res.mergedGroups.associateBy { it.name }
        val tw = byName["TW-Group"]!!
        val jp = byName["JP-Fallback-Pool"]!!
        val cleared = byName["Clear-Fb-Group"]!!

        assertEquals("stable group id must be preserved on overwrite", "grp-tw-stable-id", tw.id)
        assertEquals(listOf(newNodeA.id, newNodeB.id), tw.memberNodeIds)
        assertEquals(newNodeB.id, tw.activeNodeId)
        assertEquals("sticky_best", tw.mode)
        assertEquals(listOf("DOMAIN-SUFFIX,new.example"), tw.matchRules)
        assertEquals("builtin_google_cn", tw.primaryProbeId)
        assertEquals(listOf("builtin_google_cn", "builtin_unlock_gemini"), tw.hardGates)
        assertEquals("up_mbps * 35 - ping_ms * 0.08", tw.formulaExpr)
        assertEquals("cross_pool_escalate", tw.fallbackPolicy)
        assertEquals(jp.id, tw.fallbackPoolId)
        assertEquals(120L, tw.recoverProbeIntervalSec)
        assertEquals("force_close_old", tw.switchMode)
        assertEquals(60L, tw.cooldownSec)
        assertEquals(20.0, tw.hysteresisPct, 0.001)
        assertTrue(tw.independentRouting)
        assertEquals("clearing fallbackPoolName in overwrite mode must clear fallbackPoolId", null, cleared.fallbackPoolId)
        assertEquals(listOf(newNodeA.id), cleared.memberNodeIds)
    }

    @Test
    fun chainDepthCheckTraversesFallbackPoolIdAndParseNodeMetaHandlesJsonNullSafely() {
        val nEntry = demoNode("n-entry", "Entry", "203.0.113.131", "00000000-0000-4000-8000-000000000131")
        val nDirect = demoNode("n-direct", "Direct", "203.0.113.132", "00000000-0000-4000-8000-000000000132")
        val nMid = demoNode("n-mid", "Mid", "203.0.113.133", "00000000-0000-4000-8000-000000000133")
        val nHop2 = demoNode("n-hop2", "Hop2", "203.0.113.134", "00000000-0000-4000-8000-000000000134")
        val nBase = demoNode("n-base", "Base", "203.0.113.135", "00000000-0000-4000-8000-000000000135")

        val allNodes = listOf(nEntry, nDirect, nMid, nHop2, nBase)
        val fpMap = allNodes.associate { it.fingerprint to it.id }

        val gFallback = MultiGroupRecord(id = "g-fb", name = "FallbackPool", memberNodeIds = listOf(nMid.id))
        val gFront = MultiGroupRecord(
            id = "g-front",
            name = "FrontPool",
            memberNodeIds = listOf(nDirect.id),
            fallbackPoolId = gFallback.id,
        )

        // 1. Cross-fallback 3-hop chain: nEntry -> group:FrontPool ->(fallback, 0 hop) FallbackPool(nMid) -> nHop2 -> nBase
        val threeHopMeta = ShareNodeMetaBundle(
            entries = listOf(
                ShareNodeMetaRecord(
                    index = 0,
                    exportedName = nEntry.name,
                    fingerprint = nEntry.fingerprint,
                    syncKey = nEntry.fingerprint,
                    chainDialer = ShareChainDialerRef.Group("FrontPool"),
                ),
                ShareNodeMetaRecord(
                    index = 1,
                    exportedName = nMid.name,
                    fingerprint = nMid.fingerprint,
                    syncKey = nMid.fingerprint,
                    chainDialer = ShareChainDialerRef.Node(nHop2.fingerprint, nHop2.name),
                ),
                ShareNodeMetaRecord(
                    index = 2,
                    exportedName = nHop2.name,
                    fingerprint = nHop2.fingerprint,
                    syncKey = nHop2.fingerprint,
                    chainDialer = ShareChainDialerRef.Node(nBase.fingerprint, nBase.name),
                ),
            )
        )
        val threeHopRes = ShareBundleCodec.resolveImportedChainBindings(
            allNodes = allNodes,
            allGroups = listOf(gFront, gFallback),
            nodeMeta = threeHopMeta,
            syncKeyToNodeId = fpMap,
            fpToNodeId = fpMap,
        )
        assertEquals(2, threeHopRes.appliedCount)
        val byId = threeHopRes.updatedNodes.associateBy { it.id }
        assertNull("3-hop cross-fallback chain must be rejected", byId[nEntry.id]!!.chainDialerTarget)
        assertEquals(ProxyNodeRecord.encodeNodeChainTarget(nHop2.id), byId[nMid.id]!!.chainDialerTarget)
        assertEquals(ProxyNodeRecord.encodeNodeChainTarget(nBase.id), byId[nHop2.id]!!.chainDialerTarget)
        assertTrue(threeHopRes.warnings.any { it.contains("跳数") })

        // 2. Cross-fallback 2-hop chain (nEntry -> FrontPool ->(fallback 0 hop) FallbackPool(nMid) -> nBase) is allowed
        val twoHopMeta = ShareNodeMetaBundle(
            entries = listOf(
                ShareNodeMetaRecord(
                    index = 0,
                    exportedName = nEntry.name,
                    fingerprint = nEntry.fingerprint,
                    syncKey = nEntry.fingerprint,
                    chainDialer = ShareChainDialerRef.Group("FrontPool"),
                ),
                ShareNodeMetaRecord(
                    index = 1,
                    exportedName = nMid.name,
                    fingerprint = nMid.fingerprint,
                    syncKey = nMid.fingerprint,
                    chainDialer = ShareChainDialerRef.Node(nBase.fingerprint, nBase.name),
                ),
            )
        )
        val twoHopRes = ShareBundleCodec.resolveImportedChainBindings(
            allNodes = allNodes,
            allGroups = listOf(gFront, gFallback),
            nodeMeta = twoHopMeta,
            syncKeyToNodeId = fpMap,
            fpToNodeId = fpMap,
        )
        assertEquals(2, twoHopRes.appliedCount)
        assertTrue(twoHopRes.warnings.isEmpty())

        // 3. parseNodeMetaJson safely handles explicit JSON null values (never literal "null")
        val jsonWithNulls = """
            {
              "schema": null,
              "entries": [
                {
                  "index": null,
                  "exported_name": null,
                  "raw_name": null,
                  "fingerprint": null,
                  "sync_key": null,
                  "is_local_clone": null,
                  "preaccel_override": null,
                  "entry_direct_verified": null,
                  "chain_dialer": {
                    "kind": "node",
                    "target_sync_key": "${nBase.fingerprint}",
                    "target_exported_name": null
                  }
                },
                {
                  "index": 1,
                  "exported_name": "NullGroupRef",
                  "fingerprint": "${nMid.fingerprint}",
                  "sync_key": "${nMid.fingerprint}",
                  "chain_dialer": {
                    "kind": "group",
                    "group_name": null
                  }
                }
              ]
            }
        """.trimIndent()
        val parsedNulls = ShareBundleCodec.parseNodeMetaJson(jsonWithNulls)
        assertEquals(ShareBundleCodec.NODE_META_SCHEMA_V1, parsedNulls.schema)
        assertEquals(2, parsedNulls.entries.size)
        val e0 = parsedNulls.entries[0]
        assertEquals(0, e0.index)
        assertEquals("", e0.exportedName)
        assertNull(e0.rawName)
        assertEquals("", e0.fingerprint)
        assertEquals("", e0.syncKey)
        assertFalse(e0.isLocalClone)
        assertNull(e0.preaccelOverride)
        assertFalse(e0.entryDirectVerified)
        assertEquals(ShareChainDialerRef.Node(targetSyncKey = nBase.fingerprint, targetExportedName = ""), e0.chainDialer)
        assertNull(parsedNulls.entries[1].chainDialer)
    }

    @Test
    fun previewShareBundleZipHandlesExplicitJsonNullsAndReportsStages() {
        val manifestWithNulls = """
            {
              "schema": "catcloud-share/v1",
              "name": "Null-Guard-Pack",
              "created_at": null,
              "node_count": 1,
              "relay_count": 1,
              "description": null,
              "sanitized_notice": null
            }
        """.trimIndent().toByteArray(Charsets.UTF_8)
        val relaysWithNulls = """
            {
              "schema": "${ShareBundleCodec.MMRELAY_SCHEMA_V1}",
              "role": "${ShareBundleCodec.MMRELAY_ROLE}",
              "relays": [
                {
                  "id": null,
                  "name": null,
                  "provider": null,
                  "region": null,
                  "server": "198.51.100.44",
                  "port": 443,
                  "protocol": "anytls",
                  "password": "demo-relay-password",
                  "sni": null,
                  "expires_at": null,
                  "enabled": true
                }
              ]
            }
        """.trimIndent().toByteArray(Charsets.UTF_8)
        val nodesYaml = """
            proxies:
              - name: "TW-Null-Guard"
                type: vless
                server: 203.0.113.99
                port: 443
                uuid: 00000000-0000-4000-8000-000000000099
                tls: true
                servername: demo.example.invalid
        """.trimIndent().toByteArray(Charsets.UTF_8)

        val zipBytes = buildMultiEntryZip(
            mapOf(
                "manifest.json" to manifestWithNulls,
                "nodes.yaml" to nodesYaml,
                "relays.mmrelay.json" to relaysWithNulls,
            )
        )
        val seenStages = ArrayList<String>()
        val preview = ShareBundleCodec.previewShareBundleZip(zipBytes) { stage ->
            seenStages.add(stage)
        }
        assertNull(preview.manifest.description)
        assertEquals("", preview.manifest.createdAt)
        assertEquals("", preview.manifest.sanitizedNotice)
        assertEquals(1, preview.relays.size)
        assertNull(preview.relays[0].sni)
        assertNull(preview.relays[0].expiresAt)
        assertEquals("198.51.100.44", preview.relays[0].name)
        assertEquals("", preview.relays[0].provider)
        assertEquals("", preview.relays[0].region)
        assertTrue(seenStages.containsAll(listOf("ZIP_CENTRAL", "ZIP_LOCAL", "MANIFEST", "YAML_INIT", "YAML_LOAD", "NODE_CONVERT", "RELAY")))
    }

    @Test
    fun parseClashYamlNodesHandlesNonBmpFlagEmojiAcross1024CharBoundary() {
        // Reproduce SnakeYAML 2.3 StreamReader.update() 1024-char chunk boundary with UTF-16 high surrogates
        // across every alignment around 1024 and 2048 chars (e.g. flag emojis 🇨🇳 / 🇹🇼 in desktop sync bundles).
        for (padLen in 1008..1026) {
            val prefixComment = "# " + "a".repeat(padLen) + "\n"
            val yaml = buildString {
                append(prefixComment)
                append("proxies:\n")
                append("  - name: \"🇨🇳 台湾 05 | 🇹🇼 测试\"\n")
                append("    type: vless\n")
                append("    server: 203.0.113.55\n")
                append("    port: 443\n")
                append("    uuid: 00000000-0000-4000-8000-000000000055\n")
                append("    tls: true\n")
                append("    servername: demo.example.invalid\n")
                append("# " + "b".repeat(950) + "\n")
                append("  - name: \"🇭🇰 香港 01 | 🇯🇵 家宽\"\n")
                append("    type: vless\n")
                append("    server: 203.0.113.56\n")
                append("    port: 443\n")
                append("    uuid: 00000000-0000-4000-8000-000000000056\n")
                append("    tls: true\n")
                append("    servername: demo.example.invalid\n")
            }
            val parsed = ShareBundleCodec.parseClashYamlNodes(yaml, "sync_test")
            assertEquals("padLen=$padLen must parse both emoji nodes without boundary crash", 2, parsed.size)
            assertEquals("🇨🇳 台湾 05 | 🇹🇼 测试", parsed[0].name)
            assertEquals("🇭🇰 香港 01 | 🇯🇵 家宽", parsed[1].name)
        }
    }

    private fun buildMultiEntryZip(entries: Map<String, ByteArray>): ByteArray =
        ByteArrayOutputStream().apply {
            ZipOutputStream(this).use { zos ->
                for ((name, body) in entries) {
                    zos.putNextEntry(ZipEntry(name))
                    zos.write(body)
                    zos.closeEntry()
                }
            }
        }.toByteArray()

    private fun findEocdOffset(zipBytes: ByteArray): Int {
        for (i in (zipBytes.size - 22) downTo maxOf(0, zipBytes.size - 65557)) {
            if (zipBytes[i] == 0x50.toByte() &&
                zipBytes[i + 1] == 0x4b.toByte() &&
                zipBytes[i + 2] == 0x05.toByte() &&
                zipBytes[i + 3] == 0x06.toByte()
            ) {
                return i
            }
        }
        return -1
    }

    private fun assertThrowsIllegalArg(msg: String, block: () -> Unit) {
        try {
            block()
            fail(msg)
        } catch (_: IllegalArgumentException) {
            // Expected
        }
    }

    private fun assertThrowsSecurity(msg: String, block: () -> Unit) {
        try {
            block()
            fail(msg)
        } catch (_: SecurityException) {
            // Expected
        }
    }
}
