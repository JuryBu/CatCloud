package io.github.jurybu.catcloud.data

import org.json.JSONArray
import org.json.JSONObject
import org.yaml.snakeyaml.DumperOptions
import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.Reader
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

data class ShareBundleManifest(
    val schema: String,
    val name: String,
    val createdAt: String,
    val nodeCount: Int,
    val relayCount: Int,
    val description: String? = null,
    val sanitizedNotice: String = "",
)

data class ShareGroupRecord(
    val name: String,
    val mode: String = "sticky_best",
    val matchRules: List<String> = emptyList(),
    val memberFingerprints: List<String> = emptyList(),
    val dynamicFilterJson: String? = null,
    val primaryProbeId: String? = null,
    val hardGates: List<String> = emptyList(),
    val triggerRulesJson: String = "[]",
    val formulaExpr: String = MultiGroupRecord.DEFAULT_FORMULA_EXPR,
    val fallbackPolicy: String = "degrade_best_warn",
    val fallbackPoolName: String? = null,
    val recoverProbeIntervalSec: Long = 120L,
    val switchMode: String = "force_close_old",
    val cooldownSec: Long = 60L,
    val hysteresisPct: Double = 20.0,
    val activeNodeFingerprint: String? = null,
    val independentRouting: Boolean = false,
    val memberSyncKeys: List<String> = emptyList(),
    val activeNodeSyncKey: String? = null,
)

data class ShareGroupsDocument(
    val schema: String = ShareBundleCodec.GROUPS_SCHEMA_V1,
    val activeGroupName: String? = null,
    val routeMode: String? = null,
    val groups: List<ShareGroupRecord> = emptyList(),
)

sealed class ShareChainDialerRef {
    data class Node(
        val targetSyncKey: String,
        val targetExportedName: String = "",
    ) : ShareChainDialerRef()

    data class Group(
        val groupName: String,
    ) : ShareChainDialerRef()
}

data class ShareNodeMetaRecord(
    val index: Int,
    val exportedName: String,
    val rawName: String? = null,
    val fingerprint: String,
    val syncKey: String,
    val isLocalClone: Boolean = false,
    val chainDialer: ShareChainDialerRef? = null,
    val preaccelOverride: Boolean? = null,
    val entryDirectVerified: Boolean = false,
)

data class ShareNodeMetaBundle(
    val schema: String = ShareBundleCodec.NODE_META_SCHEMA_V1,
    val entries: List<ShareNodeMetaRecord> = emptyList(),
)

data class ShareSyncPrefsBundle(
    val schema: String = ShareBundleCodec.SYNC_PREFS_SCHEMA_V1,
    val preaccelEnabled: Boolean? = null,
    val preaccelSkip443Native: Boolean? = null,
    val preaccelDispatchStrategy: String? = null,
    val preaccelAutoFailover: Boolean? = null,
    val preaccelActiveRelayName: String? = null,
    val campusDirectDomains: List<String> = emptyList(),
    val globalPrependRules: List<String> = emptyList(),
    val globalAppendRules: List<String> = emptyList(),
    val blockQuicUdp443: Boolean? = null,
    val domesticDirectEnabled: Boolean? = null,
)

data class ShareBundlePreview(
    val manifest: ShareBundleManifest,
    val nodes: List<ProxyNodeRecord>,
    val relays: List<PreAccelRelayRecord>,
    val groupsDoc: ShareGroupsDocument?,
    val warnings: List<String>,
    val hasReadme: Boolean,
    val nodeMetaBundle: ShareNodeMetaBundle? = null,
    val syncPrefsBundle: ShareSyncPrefsBundle? = null,
)

data class GroupMergeResult(
    val mergedGroups: List<MultiGroupRecord>,
    val importedCount: Int,
    val mergedCount: Int,
    val warnings: List<String>,
)

data class ChainBindingApplyResult(
    val updatedNodes: List<ProxyNodeRecord>,
    val appliedCount: Int,
    val warnings: List<String>,
    val changedNodeIds: Set<String> = emptySet(),
)

data class SyncPrefsApplyResult(
    val settings: AppSettings,
    val changed: Boolean,
    val updatedFields: List<String>,
    val warnings: List<String>,
    val matchedActiveRelayId: String? = null,
    val updatedRelays: List<PreAccelRelayRecord> = emptyList(),
)

/**
 * Full-compatibility codec for `catcloud-share/v1` `.zip` archives (with backward-compatible
 * `groups.json` `catcloud-groups/v1`), `mmrelay://v1/...`, Clash/Mihomo YAML, and proxy URIs.
 */
object ShareBundleCodec {

    const val SHARE_BUNDLE_SCHEMA = "catcloud-share/v1"
    const val GROUPS_SCHEMA_V1 = "catcloud-groups/v1"
    const val NODE_META_SCHEMA_V1 = "catcloud-node-meta/v1"
    const val SYNC_PREFS_SCHEMA_V1 = "catcloud-sync-prefs/v1"
    const val MMRELAY_SCHEMA_V1 = "mmrelay/v1"
    const val MMRELAY_ROLE = "domestic_pre_accel"
    const val MMRELAY_URI_PREFIX = "mmrelay://v1/"
    const val MAX_EXPLICIT_CHAIN_DIALER_HOPS = 2

    const val MAX_ZIP_UNCOMPRESSED_BYTES = 16 * 1024 * 1024
    const val MAX_ZIP_FILE_BYTES = MAX_ZIP_UNCOMPRESSED_BYTES + 1024 * 1024
    const val MAX_ZIP_ENTRIES = 32
    const val MAX_SHARE_NODES = 4000

    private const val UNIX_FILE_TYPE_MASK = 0xF000
    private const val UNIX_SYMLINK_MODE = 0xA000

    private data class PendingChainEdge(
        val sourceNodeId: String,
        val exportedName: String,
        val encodedTarget: String,
        val targetLabel: String,
    )

    private data class PreviewMetaAttachResult(
        val nodes: List<ProxyNodeRecord>,
        val effectiveNodeMetaBundle: ShareNodeMetaBundle?,
        val rejectedSyncKeysLower: Set<String>,
        val rejectedFps: Set<String>,
    )

    private sealed class UpstreamNodeResolveResult {
        data class Matched(val nodeId: String) : UpstreamNodeResolveResult()
        data class NotFound(val reason: String? = null) : UpstreamNodeResolveResult()
        data class Ambiguous(val detail: String) : UpstreamNodeResolveResult()
    }

    internal data class ParsedImmutableSyncKey(
        val baseFp: String,
        val idHex: String,
        val isCloneId: Boolean,
    )

    fun shortSha256Hex(input: String, hexLen: Int): String {
        val md = MessageDigest.getInstance("SHA-256")
        val digest = NodeFingerprint.toHexLower(md.digest(input.toByteArray(Charsets.UTF_8)))
        return digest.substring(0, hexLen.coerceAtMost(digest.length))
    }

    internal fun isContradictorySyncRole(isLocalClone: Boolean, syncKey: String): Boolean {
        val trimmed = syncKey.trim()
        if (trimmed.isEmpty()) return false
        return (isLocalClone && trimmed.contains("#var-")) ||
            (!isLocalClone && (trimmed.contains("#id-") || trimmed.contains("#clone:")))
    }

    internal fun hasDisambiguatedSyncKeyMarker(syncKey: String): Boolean {
        val trimmed = syncKey.trim()
        return trimmed.contains("#id-") || trimmed.contains("#var-") || trimmed.contains("#clone:")
    }

    internal fun syncKeyBaseFingerprint(syncKey: String): String? {
        val trimmed = syncKey.trim()
        for (sep in listOf("#id-", "#var-", "#clone:")) {
            val idx = trimmed.indexOf(sep)
            if (idx > 0) {
                val base = trimmed.substring(0, idx).trim()
                val suffix = trimmed.substring(idx + sep.length).trim()
                if (base.isNotEmpty() && suffix.isNotEmpty()) {
                    return base
                }
            }
        }
        return null
    }

    internal fun isDisambiguatedSyncKey(syncKey: String): Boolean =
        syncKeyBaseFingerprint(syncKey) != null

    internal fun isVariantSyncKey(syncKey: String): Boolean {
        val trimmed = syncKey.trim()
        val idx = trimmed.indexOf("#var-")
        if (idx <= 0) return false
        return trimmed.substring(0, idx).trim().isNotEmpty() &&
            trimmed.substring(idx + 5).trim().isNotEmpty()
    }

    internal fun isCloneIdOrLegacySyncKey(syncKey: String): Boolean {
        val trimmed = syncKey.trim()
        for (sep in listOf("#id-", "#clone:")) {
            val idx = trimmed.indexOf(sep)
            if (idx > 0) {
                val base = trimmed.substring(0, idx).trim()
                val suffix = trimmed.substring(idx + sep.length).trim()
                if (base.isNotEmpty() && suffix.isNotEmpty()) return true
            }
        }
        return false
    }

    internal fun parseImmutableSyncKey(syncKey: String): ParsedImmutableSyncKey? {
        val trimmed = syncKey.trim()
        fun parseWith(sep: String, isCloneId: Boolean): ParsedImmutableSyncKey? {
            val idx = trimmed.indexOf(sep)
            if (idx <= 0) return null
            val base = trimmed.substring(0, idx).trim()
            val hex = trimmed.substring(idx + sep.length).trim()
            val allHex = hex.length in 8..64 && hex.all {
                it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F'
            }
            return if (base.isNotEmpty() && allHex) {
                ParsedImmutableSyncKey(baseFp = base, idHex = hex, isCloneId = isCloneId)
            } else {
                null
            }
        }
        return parseWith("#id-", isCloneId = true) ?: parseWith("#var-", isCloneId = false)
    }

    internal fun syncKeyMatchesFingerprint(syncKey: String, fp: String): Boolean {
        val trimmed = syncKey.trim()
        val cleanFp = fp.trim()
        if (trimmed.isEmpty() || cleanFp.isEmpty()) return false
        val base = syncKeyBaseFingerprint(trimmed)
        return if (base != null) {
            base.equals(cleanFp, ignoreCase = true)
        } else {
            trimmed.equals(cleanFp, ignoreCase = true)
        }
    }

    fun exportShareBundleZip(
        name: String,
        nodes: List<ProxyNodeRecord>,
        relays: List<PreAccelRelayRecord>,
        groups: List<MultiGroupRecord> = emptyList(),
        activeGroupName: String? = null,
        routeMode: String? = null,
        description: String? = null,
        syncPrefs: ShareSyncPrefsBundle? = null,
    ): Pair<ByteArray, ShareBundleManifest> {
        require(nodes.isNotEmpty() || relays.isNotEmpty()) {
            "分享包至少需要包含 1 个节点或 1 条国内中转线路"
        }
        require(nodes.size <= MAX_SHARE_NODES) {
            "节点数量超过单包安全上限 (${nodes.size} > $MAX_SHARE_NODES)"
        }

        val bundleName = name.trim().ifEmpty { "CatCloud Share Bundle" }
        val descClean = description?.trim()?.takeIf { it.isNotEmpty() }
        val manifest = ShareBundleManifest(
            schema = SHARE_BUNDLE_SCHEMA,
            name = bundleName,
            createdAt = Instant.now().toString(),
            nodeCount = nodes.size,
            relayCount = relays.size,
            description = descClean,
            sanitizedNotice = "已自动剥离原订阅链接、本机路径、控制口密钥、节点 dialer-proxy 及中转测速缓存；包内仍含可用节点/中转凭据，请仅私发给可信对象，切勿公开上传。",
        )

        val manifestJson = JSONObject().apply {
            put("schema", manifest.schema)
            put("name", manifest.name)
            put("created_at", manifest.createdAt)
            put("node_count", manifest.nodeCount)
            put("relay_count", manifest.relayCount)
            if (manifest.description != null) put("description", manifest.description)
            put("sanitized_notice", manifest.sanitizedNotice)
        }.toString(2).toByteArray(Charsets.UTF_8)

        val readmeBytes = buildString {
            appendLine("# CatCloud Share Bundle (${manifest.schema})")
            appendLine("- Name: ${manifest.name}")
            appendLine("- Nodes: ${manifest.nodeCount}")
            appendLine("- Relays: ${manifest.relayCount}")
            appendLine("- Groups: ${groups.size}")
        }.toByteArray(Charsets.UTF_8)

        val exportedNames = computeExportedNodeNames(nodes)
        val (nodeMetaBundle, idToSyncKey, idToFp) = buildExportNodeMeta(nodes, groups, exportedNames)

        val nodesYamlBytes = if (nodes.isNotEmpty()) {
            serializeExportedNodesYaml(nodes, exportedNames).toByteArray(Charsets.UTF_8)
        } else {
            null
        }

        val relaysJsonBytes = if (relays.isNotEmpty()) {
            serializeMmRelayJson(relays).toByteArray(Charsets.UTF_8)
        } else {
            null
        }

        val groupsJsonBytes = if (groups.isNotEmpty()) {
            val idToGroupName = groups.associate { it.id to it.name.trim() }
            val emitSyncKeys = nodeMetaBundle != null || idToSyncKey.any { (nid, sk) ->
                val fp = idToFp[nid]
                fp != null && !sk.equals(fp, ignoreCase = true)
            }
            serializeGroupsJson(
                groups = groups,
                idToFp = idToFp,
                idToGroupName = idToGroupName,
                activeGroupName = activeGroupName,
                routeMode = routeMode,
                idToSyncKey = idToSyncKey,
                emitSyncKeys = emitSyncKeys,
            ).toByteArray(Charsets.UTF_8)
        } else {
            null
        }

        val nodeMetaJsonBytes = nodeMetaBundle?.takeIf { it.entries.isNotEmpty() }?.let {
            serializeNodeMetaJson(it).toByteArray(Charsets.UTF_8)
        }

        val syncPrefsJsonBytes = syncPrefs?.let { prefs ->
            val trimmedSchema = prefs.schema.trim()
            val normalized = if (trimmedSchema.isEmpty()) {
                prefs.copy(schema = SYNC_PREFS_SCHEMA_V1)
            } else {
                require(trimmedSchema == SYNC_PREFS_SCHEMA_V1) {
                    "不支持的同步偏好 schema「$trimmedSchema」"
                }
                prefs
            }
            serializeSyncPrefsJson(normalized).toByteArray(Charsets.UTF_8)
        }

        val totalUncompressed = manifestJson.size +
            readmeBytes.size +
            (nodesYamlBytes?.size ?: 0) +
            (relaysJsonBytes?.size ?: 0) +
            (groupsJsonBytes?.size ?: 0) +
            (nodeMetaJsonBytes?.size ?: 0) +
            (syncPrefsJsonBytes?.size ?: 0)
        require(totalUncompressed <= MAX_ZIP_UNCOMPRESSED_BYTES) {
            "分享包内容总大小超过 16 MiB 上限 ($totalUncompressed bytes)"
        }

        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            writeZipEntry(zos, "manifest.json", manifestJson)
            writeZipEntry(zos, "README.md", readmeBytes)
            nodesYamlBytes?.let { writeZipEntry(zos, "nodes.yaml", it) }
            relaysJsonBytes?.let { writeZipEntry(zos, "relays.mmrelay.json", it) }
            groupsJsonBytes?.let { writeZipEntry(zos, "groups.json", it) }
            nodeMetaJsonBytes?.let { writeZipEntry(zos, "node_meta.json", it) }
            syncPrefsJsonBytes?.let { writeZipEntry(zos, "sync_prefs.json", it) }
        }
        return baos.toByteArray() to manifest
    }

    private fun JSONObject.optCleanString(key: String, fallback: String = ""): String {
        if (!has(key) || isNull(key)) return fallback
        val value = opt(key)
        if (value == null || value === JSONObject.NULL) return fallback
        val text = value.toString()
        return if (text == "null" && value !is String) fallback else text
    }

    fun previewShareBundleZip(
        bytes: ByteArray,
        onStage: ((String) -> Unit)? = null,
    ): ShareBundlePreview {
        require(bytes.isNotEmpty()) { "分享包内容为空" }
        if (bytes.size > MAX_ZIP_FILE_BYTES) {
            throw SecurityException("分享包体积超过安全上限 (${bytes.size} > $MAX_ZIP_FILE_BYTES)")
        }

        // Scan Central Directory first to detect Unix symlinks and excessive entry counts
        // without ever extracting to disk.
        onStage?.invoke("ZIP_CENTRAL")
        scanCentralDirectoryForSecurity(bytes)

        onStage?.invoke("ZIP_LOCAL")

        var totalUncompressed = 0
        var entryCount = 0
        var manifestBytes: ByteArray? = null
        var nodesBytes: ByteArray? = null
        var relaysBytes: ByteArray? = null
        var groupsBytes: ByteArray? = null
        var nodeMetaBytes: ByteArray? = null
        var syncPrefsBytes: ByteArray? = null
        var hasReadme = false
        val warnings = ArrayList<String>()
        val seenTopDirs = HashSet<String>()

        ZipInputStream(ByteArrayInputStream(bytes)).use { zis ->
            while (true) {
                val entry = zis.nextEntry ?: break
                entryCount++
                if (entryCount > MAX_ZIP_ENTRIES) {
                    throw SecurityException("分享包条目数超限 ($entryCount > $MAX_ZIP_ENTRIES)")
                }

                val rawName = entry.name
                val parts = validateSafeZipEntryPath(rawName)
                val isMacJunk = parts.firstOrNull() == "__MACOSX" ||
                    (parts.lastOrNull()?.startsWith("._") == true)
                if (isMacJunk) {
                    zis.closeEntry()
                    continue
                }
                if (entry.isDirectory) {
                    parts.firstOrNull()?.let { seenTopDirs.add(it) }
                    zis.closeEntry()
                    continue
                }

                val remaining = MAX_ZIP_UNCOMPRESSED_BYTES - totalUncompressed
                val content = readBounded(zis, remaining)
                totalUncompressed += content.size
                zis.closeEntry()

                val fileNameLower = when (parts.size) {
                    1 -> parts[0].lowercase()
                    2 -> {
                        seenTopDirs.add(parts[0])
                        if (seenTopDirs.size > 1) {
                            warnings.add("已忽略额外目录条目：$rawName")
                            continue
                        }
                        parts[1].lowercase()
                    }
                    else -> {
                        warnings.add("已忽略非规范嵌套条目：$rawName")
                        continue
                    }
                }

                when (fileNameLower) {
                    "manifest.json" -> {
                        if (manifestBytes != null) throw SecurityException("分享包包含重复的 manifest.json 条目")
                        manifestBytes = content
                    }
                    "nodes.yaml", "nodes.yml" -> {
                        if (nodesBytes != null) throw SecurityException("分享包包含重复的 nodes.yaml 条目")
                        nodesBytes = content
                    }
                    "relays.mmrelay.json" -> {
                        if (relaysBytes != null) throw SecurityException("分享包包含重复的 relays.mmrelay.json 条目")
                        relaysBytes = content
                    }
                    "groups.json" -> {
                        if (groupsBytes != null) throw SecurityException("分享包包含重复的 groups.json 条目")
                        groupsBytes = content
                    }
                    "node_meta.json" -> {
                        if (nodeMetaBytes != null) throw SecurityException("分享包包含重复的 node_meta.json 条目")
                        nodeMetaBytes = content
                    }
                    "sync_prefs.json" -> {
                        if (syncPrefsBytes != null) throw SecurityException("分享包包含重复的 sync_prefs.json 条目")
                        syncPrefsBytes = content
                    }
                    "readme.md" -> hasReadme = true
                    else -> warnings.add("已忽略未识别附加文件：$rawName")
                }
            }
        }

        onStage?.invoke("MANIFEST")
        val rawManifest = manifestBytes ?: throw IllegalArgumentException("分享包缺少必需的 manifest.json")
        val manifestObj = JSONObject(rawManifest.toString(Charsets.UTF_8))
        val schema = manifestObj.optCleanString("schema", "").trim()
        if (schema != SHARE_BUNDLE_SCHEMA) {
            throw IllegalArgumentException("不支持的分享包 schema「$schema」")
        }
        val manifest = ShareBundleManifest(
            schema = schema,
            name = manifestObj.optCleanString("name", "CatCloud Bundle").trim().ifEmpty { "CatCloud Bundle" },
            createdAt = manifestObj.optCleanString("created_at", "").trim(),
            nodeCount = manifestObj.optInt("node_count", 0),
            relayCount = manifestObj.optInt("relay_count", 0),
            description = manifestObj.optCleanString("description", "").trim().takeIf { it.isNotBlank() },
            sanitizedNotice = manifestObj.optCleanString("sanitized_notice", "").trim(),
        )

        val rawNodes = if (nodesBytes != null) {
            val text = nodesBytes!!.toString(Charsets.UTF_8).trim()
            if (text.isEmpty()) emptyList() else parseClashYamlNodes(text, "share_bundle", onStage).also {
                if (it.size > MAX_SHARE_NODES) {
                    throw IllegalArgumentException("分享包内节点数量超过上限 (${it.size} > $MAX_SHARE_NODES)")
                }
            }
        } else {
            emptyList()
        }

        onStage?.invoke("RELAY")
        val relays = if (relaysBytes != null) {
            val text = relaysBytes!!.toString(Charsets.UTF_8).trim()
            if (text.isEmpty()) emptyList() else parseMmRelayJson(text)
        } else {
            emptyList()
        }

        onStage?.invoke("GROUP")
        val groupsDoc = if (groupsBytes != null) {
            val text = groupsBytes!!.toString(Charsets.UTF_8).trim()
            if (text.isEmpty()) null else parseGroupsJson(text)
        } else {
            null
        }

        onStage?.invoke("META")
        val rawNodeMetaBundle = if (nodeMetaBytes != null) {
            val text = nodeMetaBytes!!.toString(Charsets.UTF_8).trim()
            if (text.isEmpty()) null else parseNodeMetaJson(text)
        } else {
            null
        }

        onStage?.invoke("PREFS")
        val syncPrefsBundle = if (syncPrefsBytes != null) {
            val text = syncPrefsBytes!!.toString(Charsets.UTF_8).trim()
            if (text.isEmpty()) null else parseSyncPrefsJson(text)
        } else {
            null
        }

        onStage?.invoke("ATTACH")
        val attachResult = if (rawNodeMetaBundle != null && rawNodeMetaBundle.entries.isNotEmpty()) {
            attachPreviewNodeMeta(rawNodes, rawNodeMetaBundle, warnings)
        } else {
            PreviewMetaAttachResult(
                nodes = rawNodes,
                effectiveNodeMetaBundle = null,
                rejectedSyncKeysLower = emptySet(),
                rejectedFps = emptySet(),
            )
        }
        val nodes = attachResult.nodes
        val effectiveNodeMetaBundle = attachResult.effectiveNodeMetaBundle

        val keptFps = nodes.mapTo(HashSet()) { it.fingerprint.trim().lowercase() }
        val exclusivelyRejectedFps = attachResult.rejectedFps.filterTo(HashSet()) { it !in keptFps }
        val sanitizedGroupsDoc = if (groupsDoc != null &&
            (attachResult.rejectedSyncKeysLower.isNotEmpty() || exclusivelyRejectedFps.isNotEmpty())
        ) {
            groupsDoc.copy(
                groups = groupsDoc.groups.map { g ->
                    val nextMemberSks = g.memberSyncKeys.filterNot {
                        it.trim().lowercase() in attachResult.rejectedSyncKeysLower
                    }
                    val nextActiveSk = g.activeNodeSyncKey?.takeUnless {
                        it.trim().lowercase() in attachResult.rejectedSyncKeysLower
                    }
                    val nextMemberFps = g.memberFingerprints.filterNot {
                        it.trim().lowercase() in exclusivelyRejectedFps
                    }
                    val nextActiveFp = g.activeNodeFingerprint?.takeUnless {
                        it.trim().lowercase() in exclusivelyRejectedFps
                    }
                    g.copy(
                        memberFingerprints = nextMemberFps,
                        activeNodeFingerprint = nextActiveFp,
                        memberSyncKeys = nextMemberSks,
                        activeNodeSyncKey = nextActiveSk,
                    )
                }
            )
        } else {
            groupsDoc
        }

        if (rawNodes.isEmpty() && relays.isEmpty()) {
            throw IllegalArgumentException("分享包中未包含任何可用节点或国内中转线路")
        }

        return ShareBundlePreview(
            manifest = manifest,
            nodes = nodes,
            relays = relays,
            groupsDoc = sanitizedGroupsDoc,
            warnings = warnings,
            hasReadme = hasReadme,
            nodeMetaBundle = effectiveNodeMetaBundle,
            syncPrefsBundle = syncPrefsBundle,
        )
    }

    /**
     * Merge imported `groups.json` into existing local groups:
     * 1. Prefer `member_sync_keys` / `active_node_sync_key` via [syncKeyToNodeId] so same-fingerprint
     *    chain clones coexist inside the same group without collapsing.
     * 2. Fall back to `member_fingerprints` / `active_node_fingerprint` via [fingerprintToNodeId]
     *    for legacy bundles or bare keys.
     * 3. Same-name groups perform union incremental merge, preserving local `activeNodeId` & settings.
     * 4. Resolve `fallback_pool_name` by group name; strip self-references and dangling references.
     */
    fun mergeImportedGroups(
        existingGroups: List<MultiGroupRecord>,
        importedDoc: ShareGroupsDocument,
        fingerprintToNodeId: Map<String, String>,
        syncKeyToNodeId: Map<String, String> = emptyMap(),
        overwriteExistingByName: Boolean = false,
    ): GroupMergeResult {
        val warnings = ArrayList<String>()
        val resultByName = LinkedHashMap<String, MultiGroupRecord>()
        for (g in existingGroups) {
            resultByName[g.name.trim()] = g
        }

        val fpMapLower = HashMap<String, String>(fingerprintToNodeId.size)
        for ((k, v) in fingerprintToNodeId) {
            val clean = k.trim().lowercase()
            if (clean.isNotEmpty() && v.isNotBlank()) fpMapLower[clean] = v
        }
        val skMapExact = HashMap<String, String>(syncKeyToNodeId.size)
        val skMapLower = HashMap<String, String>(syncKeyToNodeId.size)
        for ((k, v) in syncKeyToNodeId) {
            val clean = k.trim()
            if (clean.isNotEmpty() && v.isNotBlank()) {
                skMapExact[clean] = v
                skMapLower[clean.lowercase()] = v
            }
        }

        fun lookupBySyncKey(rawKey: String): String? {
            val clean = rawKey.trim()
            if (clean.isEmpty()) return null
            skMapExact[clean]?.let { return it }
            skMapLower[clean.lowercase()]?.let { return it }
            // Never silently degrade a missing disambiguated clone/variant sync_key to a bare
            // fingerprint lookup; only bare fingerprint keys fall back to fpMapLower.
            if (!isDisambiguatedSyncKey(clean)) {
                fpMapLower[clean.lowercase()]?.let { return it }
            }
            return null
        }

        var importedCount = 0
        var mergedCount = 0
        val pendingFallbackNames = HashMap<String, String>()

        for (rec in importedDoc.groups) {
            val cleanName = rec.name.trim()
            if (cleanName.isEmpty()) continue

            val mappedMemberIds: List<String> = if (rec.memberSyncKeys.isNotEmpty()) {
                val viaSyncKeys = rec.memberSyncKeys.mapNotNull { lookupBySyncKey(it) }.distinct()
                if (viaSyncKeys.isNotEmpty() || skMapExact.isNotEmpty()) {
                    viaSyncKeys
                } else {
                    rec.memberFingerprints
                        .mapNotNull { fp -> fpMapLower[fp.trim().lowercase()] }
                        .distinct()
                }
            } else {
                rec.memberFingerprints
                    .mapNotNull { fp -> fpMapLower[fp.trim().lowercase()] }
                    .distinct()
            }
            val hasDynamic = !rec.dynamicFilterJson.isNullOrBlank()
            if (mappedMemberIds.isEmpty() && !hasDynamic) {
                warnings.add("多选组「$cleanName」无有效成员节点且无动态过滤条件，已跳过")
                continue
            }

            fun resolveActiveCandidate(): String? {
                val explicitSk = rec.activeNodeSyncKey?.trim()?.takeIf { it.isNotEmpty() }
                if (explicitSk != null) {
                    val viaSk = lookupBySyncKey(explicitSk)
                    if (viaSk != null) return viaSk
                    if (skMapExact.isEmpty() && !isDisambiguatedSyncKey(explicitSk)) {
                        return rec.activeNodeFingerprint?.let { fpMapLower[it.trim().lowercase()] }
                    }
                    return null
                }
                return rec.activeNodeFingerprint?.let { fpMapLower[it.trim().lowercase()] }
            }

            val existing = resultByName[cleanName]
            if (existing != null) {
                if (overwriteExistingByName) {
                    val mappedActive = resolveActiveCandidate()
                        ?.takeIf { hasDynamic || mappedMemberIds.contains(it) }
                        ?: mappedMemberIds.firstOrNull()
                    resultByName[cleanName] = existing.copy(
                        mode = rec.mode.ifBlank { "sticky_best" },
                        matchRules = rec.matchRules,
                        memberNodeIds = mappedMemberIds,
                        dynamicFilterJson = rec.dynamicFilterJson,
                        primaryProbeId = rec.primaryProbeId,
                        hardGates = rec.hardGates,
                        triggerRulesJson = rec.triggerRulesJson,
                        formulaExpr = rec.formulaExpr.ifBlank { MultiGroupRecord.DEFAULT_FORMULA_EXPR },
                        fallbackPolicy = rec.fallbackPolicy.ifBlank { "degrade_best_warn" },
                        fallbackPoolId = null,
                        recoverProbeIntervalSec = rec.recoverProbeIntervalSec,
                        switchMode = rec.switchMode.ifBlank { "force_close_old" },
                        cooldownSec = rec.cooldownSec,
                        hysteresisPct = rec.hysteresisPct,
                        activeNodeId = mappedActive,
                        independentRouting = rec.independentRouting,
                    )
                    rec.fallbackPoolName?.trim()?.takeIf { it.isNotEmpty() }?.let {
                        pendingFallbackNames[cleanName] = it
                    }
                } else {
                    val unionMembers = LinkedHashSet<String>(existing.memberNodeIds)
                    unionMembers.addAll(mappedMemberIds)
                    val keptActive = existing.activeNodeId?.takeIf { unionMembers.contains(it) }
                        ?: resolveActiveCandidate()?.takeIf { unionMembers.contains(it) }
                        ?: unionMembers.firstOrNull()

                    resultByName[cleanName] = existing.copy(
                        memberNodeIds = unionMembers.toList(),
                        activeNodeId = keptActive,
                    )
                    if (existing.fallbackPoolId.isNullOrBlank() && !rec.fallbackPoolName.isNullOrBlank()) {
                        pendingFallbackNames[cleanName] = rec.fallbackPoolName.trim()
                    }
                }
                mergedCount++
            } else {
                val mappedActive = resolveActiveCandidate()
                    ?.takeIf { hasDynamic || mappedMemberIds.contains(it) }
                    ?: mappedMemberIds.firstOrNull()
                val newId = "grp-" + UUID.randomUUID().toString().replace("-", "").take(12)
                resultByName[cleanName] = MultiGroupRecord(
                    id = newId,
                    name = cleanName,
                    mode = rec.mode.ifBlank { "sticky_best" },
                    matchRules = rec.matchRules,
                    memberNodeIds = mappedMemberIds,
                    dynamicFilterJson = rec.dynamicFilterJson,
                    primaryProbeId = rec.primaryProbeId,
                    hardGates = rec.hardGates,
                    triggerRulesJson = rec.triggerRulesJson,
                    formulaExpr = rec.formulaExpr.ifBlank { MultiGroupRecord.DEFAULT_FORMULA_EXPR },
                    fallbackPolicy = rec.fallbackPolicy.ifBlank { "degrade_best_warn" },
                    fallbackPoolId = null,
                    recoverProbeIntervalSec = rec.recoverProbeIntervalSec,
                    switchMode = rec.switchMode.ifBlank { "force_close_old" },
                    cooldownSec = rec.cooldownSec,
                    hysteresisPct = rec.hysteresisPct,
                    activeNodeId = mappedActive,
                    independentRouting = rec.independentRouting,
                )
                rec.fallbackPoolName?.trim()?.takeIf { it.isNotEmpty() }?.let {
                    pendingFallbackNames[cleanName] = it
                }
                importedCount++
            }
        }

        // Resolve fallback_pool_name -> fallback_pool_id across final group set, rejecting self-references
        val nameToId = resultByName.values.associate { it.name.trim() to it.id }
        for ((groupName, fbName) in pendingFallbackNames) {
            val g = resultByName[groupName] ?: continue
            val resolvedId = nameToId[fbName]?.takeIf { it != g.id }
            resultByName[groupName] = g.copy(fallbackPoolId = resolvedId)
        }

        // Sanitize all groups: strip self-referential or dangling fallbackPoolId
        val validGroupIds = resultByName.values.map { it.id }.toHashSet()
        for ((groupName, g) in resultByName.entries.toList()) {
            val sanitizedFb = g.fallbackPoolId?.trim()
                ?.takeIf { it.isNotEmpty() && it != g.id && validGroupIds.contains(it) }
            if (sanitizedFb != g.fallbackPoolId) {
                resultByName[groupName] = g.copy(fallbackPoolId = sanitizedFb)
            }
        }

        return GroupMergeResult(
            mergedGroups = resultByName.values.toList(),
            importedCount = importedCount,
            mergedCount = mergedCount,
            warnings = warnings,
        )
    }

    /**
     * Resolve `catcloud-node-meta/v1` `chain_dialer` bindings (`node:<id>` / `group:<id>`) onto
     * persisted nodes, validating full-graph acyclicity (across nodes, group members, active nodes,
     * and group fallback pools) and explicit hop depth `<= 2` via 3-color DFS.
     *
     * Cyclic, over-depth, or dangling references are skipped with clear diagnostics and never
     * written into the returned [ChainBindingApplyResult.updatedNodes].
     */
    fun resolveImportedChainBindings(
        allNodes: List<ProxyNodeRecord>,
        allGroups: List<MultiGroupRecord>,
        nodeMeta: ShareNodeMetaBundle,
        syncKeyToNodeId: Map<String, String>,
        fpToNodeId: Map<String, String>,
        allowedSourceNodeIds: Set<String>? = null,
    ): ChainBindingApplyResult {
        val warnings = ArrayList<String>()
        if (nodeMeta.entries.isEmpty() || allNodes.isEmpty()) {
            return ChainBindingApplyResult(
                updatedNodes = allNodes,
                appliedCount = 0,
                warnings = warnings,
                changedNodeIds = emptySet(),
            )
        }

        val nodeById = LinkedHashMap<String, ProxyNodeRecord>(allNodes.size)
        val fpByNodeId = HashMap<String, String>(allNodes.size)
        val fpToAllNodeIds = HashMap<String, MutableList<String>>(allNodes.size)
        val ordinaryFpToNodeIds = HashMap<String, MutableList<String>>(allNodes.size)
        val existingCloneKeyToIds = HashMap<String, MutableList<String>>()
        val nameToIds = HashMap<String, MutableList<String>>()
        val fpNameToIds = HashMap<Pair<String, String>, MutableList<String>>()

        for (n in allNodes) {
            nodeById[n.id] = n
            val fp = n.fingerprint.trim().lowercase().ifBlank { NodeFingerprint.computeNodeFingerprint(n) }
            fpByNodeId[n.id] = fp
            fpToAllNodeIds.getOrPut(fp) { ArrayList() }.add(n.id)
            val cleanCk = n.cloneKey?.trim()?.takeIf { it.isNotEmpty() }
            val hasDisambCk = cleanCk != null && (isDisambiguatedSyncKey(cleanCk) || !cleanCk.equals(fp, ignoreCase = true))
            if (!n.isLocalChainClone() && !hasDisambCk) {
                ordinaryFpToNodeIds.getOrPut(fp) { ArrayList() }.add(n.id)
            }
            if (cleanCk != null && syncKeyMatchesFingerprint(cleanCk, fp)) {
                existingCloneKeyToIds.getOrPut(cleanCk.lowercase()) { ArrayList() }.add(n.id)
            }
            val cleanName = n.name.trim()
            if (cleanName.isNotEmpty()) {
                nameToIds.getOrPut(cleanName) { ArrayList() }.add(n.id)
                fpNameToIds.getOrPut(fp to cleanName) { ArrayList() }.add(n.id)
            }
        }

        val groupById = HashMap<String, MultiGroupRecord>(allGroups.size)
        val groupByName = HashMap<String, MultiGroupRecord>(allGroups.size)
        for (g in allGroups) {
            val gid = g.id.trim()
            if (gid.isNotEmpty()) groupById[gid] = g
            val gname = g.name.trim()
            if (gname.isNotEmpty()) groupByName.putIfAbsent(gname, g)
        }

        val skMapExact = HashMap<String, String>(syncKeyToNodeId.size)
        val skMapLower = HashMap<String, String>(syncKeyToNodeId.size)
        for ((k, v) in syncKeyToNodeId) {
            val clean = k.trim()
            if (clean.isNotEmpty() && nodeById.containsKey(v)) {
                skMapExact[clean] = v
                skMapLower[clean.lowercase()] = v
            }
        }
        val fpMapLower = HashMap<String, String>(fpToNodeId.size)
        for ((k, v) in fpToNodeId) {
            val clean = k.trim().lowercase()
            if (clean.isNotEmpty() && nodeById.containsKey(v)) {
                fpMapLower[clean] = v
            }
        }

        // Detect duplicate sync_keys and contradictory role entries upfront
        val rawSyncKeyCountsLower = HashMap<String, Int>(nodeMeta.entries.size)
        val contradictorySyncKeysLower = HashSet<String>()
        for (e in nodeMeta.entries) {
            val sk = e.syncKey.trim()
            if (sk.isNotEmpty()) {
                val skLower = sk.lowercase()
                rawSyncKeyCountsLower[skLower] = (rawSyncKeyCountsLower[skLower] ?: 0) + 1
                if (isContradictorySyncRole(e.isLocalClone, sk)) {
                    contradictorySyncKeysLower.add(skLower)
                }
            }
        }
        val ambiguousSyncKeysLower = rawSyncKeyCountsLower.filterValues { it > 1 }.keys
        val warnedAmbiguous = HashSet<String>()

        fun resolveSourceNodeId(entry: ShareNodeMetaRecord): String? {
            val sk = entry.syncKey.trim()
            val entryFp = entry.fingerprint.trim().lowercase()
            if (sk.isNotEmpty()) {
                val skLower = sk.lowercase()
                val hasDisamb = hasDisambiguatedSyncKeyMarker(sk)
                val cand = skMapExact[sk]
                    ?: skMapLower[skLower]
                    ?: existingCloneKeyToIds[skLower]?.singleOrNull()
                    ?: if (!hasDisamb) {
                        fpMapLower[skLower] ?: ordinaryFpToNodeIds[skLower]?.singleOrNull()
                    } else {
                        null
                    }
                if (cand != null) {
                    val candNode = nodeById[cand] ?: return null
                    val realFp = fpByNodeId[cand] ?: return null
                    if (!syncKeyMatchesFingerprint(sk, realFp)) return null
                    if (entryFp.isNotEmpty() && realFp != entryFp) return null
                    if (hasDisamb) {
                        val expectsClone = sk.contains("#id-") || sk.contains("#clone:")
                        if (candNode.isLocalChainClone() != expectsClone) return null
                    } else if (!entry.isLocalClone && candNode.isLocalChainClone()) {
                        return null
                    }
                    return cand
                }
                return null
            }
            if (entryFp.isNotEmpty()) {
                val cand = fpMapLower[entryFp] ?: ordinaryFpToNodeIds[entryFp]?.singleOrNull() ?: return null
                val candNode = nodeById[cand] ?: return null
                if (fpByNodeId[cand] != entryFp) return null
                if (!entry.isLocalClone && candNode.isLocalChainClone()) return null
                return cand
            }
            return null
        }

        // Map metadata exported names (restricted to valid, in-scope source entries) to resolved local IDs
        val metaExportedNameToIds = HashMap<String, MutableList<String>>()
        for (entry in nodeMeta.entries) {
            val sk = entry.syncKey.trim()
            val skLower = sk.lowercase()
            if (sk.isNotEmpty() && (skLower in ambiguousSyncKeysLower || isContradictorySyncRole(entry.isLocalClone, sk))) {
                continue
            }
            val srcId = resolveSourceNodeId(entry) ?: continue
            if (allowedSourceNodeIds != null && srcId !in allowedSourceNodeIds) continue
            val expName = entry.exportedName.trim()
            if (expName.isNotEmpty()) {
                val bucket = metaExportedNameToIds.getOrPut(expName) { ArrayList() }
                if (srcId !in bucket) bucket.add(srcId)
            }
        }

        fun resolveUpstreamNodeId(targetSyncKey: String, targetExportedName: String): UpstreamNodeResolveResult {
            val tsk = targetSyncKey.trim()
            val tskLower = tsk.lowercase()
            val tname = targetExportedName.trim()

            if (tsk.isNotEmpty()) {
                if (tskLower in ambiguousSyncKeysLower) {
                    return UpstreamNodeResolveResult.Ambiguous("目标 sync_key「$tsk」在元数据中存在重复歧义")
                }
                if (tskLower in contradictorySyncKeysLower) {
                    return UpstreamNodeResolveResult.NotFound("目标 sync_key「$tsk」因角色矛盾已被拒绝")
                }
            }

            // Strict path for disambiguated sync_keys (#id- / #var- / #clone:):
            // ONLY exact syncKeyToNodeId / existing cloneKey or unique role-verified immutable hash match.
            // NEVER degrade to (fp, name), name, or bare fp lookup across sibling clones.
            if (tsk.isNotEmpty() && hasDisambiguatedSyncKeyMarker(tsk)) {
                val expectsClone = tsk.contains("#id-") || tsk.contains("#clone:")
                val expectsVariant = tsk.contains("#var-")
                if (expectsClone && expectsVariant) {
                    return UpstreamNodeResolveResult.NotFound("消歧同步键「$tsk」格式矛盾")
                }

                fun matchesExpectedRole(nodeId: String): Boolean {
                    val n = nodeById[nodeId] ?: return false
                    return n.isLocalChainClone() == expectsClone
                }

                val direct = skMapExact[tsk] ?: skMapLower[tskLower]
                if (direct != null) {
                    val realFp = fpByNodeId[direct]
                    if (realFp != null && syncKeyMatchesFingerprint(tsk, realFp) && matchesExpectedRole(direct)) {
                        return UpstreamNodeResolveResult.Matched(direct)
                    }
                }

                val existingKeyHits = existingCloneKeyToIds[tskLower]
                    ?.filter { id ->
                        val realFp = fpByNodeId[id]
                        realFp != null && syncKeyMatchesFingerprint(tsk, realFp) && matchesExpectedRole(id)
                    }
                    .orEmpty()
                if (existingKeyHits.size == 1) {
                    return UpstreamNodeResolveResult.Matched(existingKeyHits[0])
                }
                if (existingKeyHits.size > 1) {
                    return UpstreamNodeResolveResult.Ambiguous("库内存在多个匹配消歧键「$tsk」的候选节点")
                }

                val parsedImm = parseImmutableSyncKey(tsk)
                if (parsedImm != null) {
                    val matches = allNodes.filter { cand ->
                        val cfp = fpByNodeId[cand.id] ?: return@filter false
                        if (!cfp.equals(parsedImm.baseFp, ignoreCase = true)) return@filter false
                        if (cand.isLocalChainClone() != parsedImm.isCloneId) return@filter false
                        val candCk = cand.cloneKey?.trim()?.takeIf { it.isNotEmpty() }
                        if (candCk != null && !candCk.equals(tsk, ignoreCase = true)) return@filter false
                        shortSha256Hex(cand.id.trim(), parsedImm.idHex.length)
                            .equals(parsedImm.idHex, ignoreCase = true)
                    }
                    if (matches.size == 1) {
                        return UpstreamNodeResolveResult.Matched(matches[0].id)
                    }
                    if (matches.size > 1) {
                        return UpstreamNodeResolveResult.Ambiguous("不可变哈希键「$tsk」命中多个候选节点")
                    }
                }

                return UpstreamNodeResolveResult.NotFound("消歧同步键「$tsk」未找到精确匹配节点")
            }

            // Bare fingerprint or legacy missing targetSyncKey path: require strict uniqueness (size == 1).
            val expectedBaseFp = if (tsk.length == 64 &&
                tsk.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
            ) {
                tskLower
            } else {
                null
            }

            if (tsk.isNotEmpty()) {
                val direct = skMapExact[tsk] ?: skMapLower[tskLower]
                if (direct != null) {
                    val realFp = fpByNodeId[direct]
                    val directNode = nodeById[direct]
                    if (realFp != null && directNode != null && syncKeyMatchesFingerprint(tsk, realFp)) {
                        val allSameFpCount = fpToAllNodeIds[tskLower]?.size ?: 0
                        val ordSameFpCount = ordinaryFpToNodeIds[tskLower]?.size ?: 0
                        if (allSameFpCount == 1 || (!directNode.isLocalChainClone() && ordSameFpCount <= 1)) {
                            return UpstreamNodeResolveResult.Matched(direct)
                        }
                    }
                }

                val ordCandidates = ordinaryFpToNodeIds[tskLower].orEmpty()
                if (ordCandidates.size == 1) {
                    return UpstreamNodeResolveResult.Matched(ordCandidates[0])
                }
                val allSameFp = fpToAllNodeIds[tskLower].orEmpty()
                if (allSameFp.size == 1) {
                    return UpstreamNodeResolveResult.Matched(allSameFp[0])
                }
            }

            if (tname.isNotEmpty()) {
                if (expectedBaseFp != null) {
                    val byFpName = fpNameToIds[expectedBaseFp to tname].orEmpty()
                    if (byFpName.size == 1) return UpstreamNodeResolveResult.Matched(byFpName[0])
                    if (byFpName.size > 1) {
                        return UpstreamNodeResolveResult.Ambiguous("同指纹同名候选「$tname」不唯一")
                    }
                }

                val byMetaName = metaExportedNameToIds[tname]
                    ?.filter { cand -> expectedBaseFp == null || fpByNodeId[cand] == expectedBaseFp }
                    ?.distinct()
                    .orEmpty()
                if (byMetaName.size == 1) return UpstreamNodeResolveResult.Matched(byMetaName[0])
                if (byMetaName.size > 1) {
                    return UpstreamNodeResolveResult.Ambiguous("导出名称「$tname」命中多个候选节点")
                }

                val byName = nameToIds[tname]
                    ?.filter { cand -> expectedBaseFp == null || fpByNodeId[cand] == expectedBaseFp }
                    ?.distinct()
                    .orEmpty()
                if (byName.size == 1) return UpstreamNodeResolveResult.Matched(byName[0])
                if (byName.size > 1) {
                    return UpstreamNodeResolveResult.Ambiguous("节点名称「$tname」存在多个同名候选")
                }
            }

            if (tsk.isNotEmpty()) {
                val allSameFp = fpToAllNodeIds[tskLower].orEmpty()
                if (allSameFp.size > 1) {
                    return UpstreamNodeResolveResult.Ambiguous("裸指纹「${tsk.take(12)}…」对应多个同指纹节点且无唯一普通节点")
                }
                val viaFpMap = fpMapLower[tskLower]
                if (viaFpMap != null && allSameFp.size == 1 && allSameFp[0] == viaFpMap) {
                    return UpstreamNodeResolveResult.Matched(viaFpMap)
                }
            }

            return UpstreamNodeResolveResult.NotFound()
        }

        val changedNodeIds = LinkedHashSet<String>()
        val pendingEdges = ArrayList<PendingChainEdge>()
        val pendingIndexBySource = HashMap<String, Int>()

        for (entry in nodeMeta.entries) {
            val sk = entry.syncKey.trim()
            val skLower = sk.lowercase()
            if (sk.isNotEmpty() && isContradictorySyncRole(entry.isLocalClone, sk)) {
                val label = entry.exportedName.trim().ifEmpty { sk }
                warnings.add("同步条目「$label」的角色标记（is_local_clone=${entry.isLocalClone}）与 sync_key「$sk」语义矛盾，已拒绝写入绑定")
                continue
            }
            if (sk.isNotEmpty() && skLower in ambiguousSyncKeysLower) {
                if (warnedAmbiguous.add(skLower)) {
                    warnings.add("节点元数据中存在重复或歧义的 sync_key「$sk」，已跳过绑定以避免覆盖")
                }
                continue
            }
            val srcId = resolveSourceNodeId(entry) ?: continue
            if (allowedSourceNodeIds != null && srcId !in allowedSourceNodeIds) {
                val label = entry.exportedName.trim().ifEmpty { sk.ifEmpty { srcId } }
                warnings.add("已拒绝节点元数据「$label」：目标节点不在本次导入范围内，禁止修改既有库存节点")
                continue
            }
            val currentNode = nodeById[srcId] ?: continue

            // Apply non-routing portable flags if declared
            var updatedFlagsNode = currentNode
            if (entry.preaccelOverride != null && updatedFlagsNode.preaccelOverride != entry.preaccelOverride) {
                updatedFlagsNode = updatedFlagsNode.copy(preaccelOverride = entry.preaccelOverride)
            }
            if (entry.entryDirectVerified && !updatedFlagsNode.entryDirectVerified) {
                updatedFlagsNode = updatedFlagsNode.copy(entryDirectVerified = true)
            }
            if (updatedFlagsNode != currentNode) {
                nodeById[srcId] = updatedFlagsNode
                changedNodeIds.add(srcId)
            }

            val dialerRef = entry.chainDialer ?: continue
            val displayLabel = entry.exportedName.trim().ifEmpty { currentNode.name.ifBlank { srcId } }
            when (dialerRef) {
                is ShareChainDialerRef.Node -> {
                    val targetLabel = dialerRef.targetExportedName.trim().ifEmpty { dialerRef.targetSyncKey.trim() }
                    when (val resolved = resolveUpstreamNodeId(dialerRef.targetSyncKey, dialerRef.targetExportedName)) {
                        is UpstreamNodeResolveResult.NotFound -> {
                            val suffix = resolved.reason?.let { "（$it）" }.orEmpty()
                            warnings.add("链式节点「$displayLabel」引用的前置节点「$targetLabel」未找到$suffix，已保留为普通节点")
                        }
                        is UpstreamNodeResolveResult.Ambiguous -> {
                            warnings.add("链式节点「$displayLabel」引用的前置节点「$targetLabel」存在歧义（${resolved.detail}），已跳过绑定以避免误绑")
                        }
                        is UpstreamNodeResolveResult.Matched -> {
                            val targetId = resolved.nodeId
                            if (targetId == srcId) {
                                warnings.add("已拒绝链式节点「$displayLabel」的自循环前置引用")
                            } else {
                                val edge = PendingChainEdge(
                                    sourceNodeId = srcId,
                                    exportedName = displayLabel,
                                    encodedTarget = ProxyNodeRecord.encodeNodeChainTarget(targetId),
                                    targetLabel = targetLabel,
                                )
                                val prevIdx = pendingIndexBySource[srcId]
                                if (prevIdx != null) {
                                    pendingEdges[prevIdx] = edge
                                } else {
                                    pendingIndexBySource[srcId] = pendingEdges.size
                                    pendingEdges.add(edge)
                                }
                            }
                        }
                    }
                }
                is ShareChainDialerRef.Group -> {
                    val gName = dialerRef.groupName.trim()
                    val targetGroup = groupByName[gName]
                    if (targetGroup == null) {
                        warnings.add("链式节点「$displayLabel」引用的前置多选组「$gName」未找到，已保留为普通节点")
                    } else {
                        val edge = PendingChainEdge(
                            sourceNodeId = srcId,
                            exportedName = displayLabel,
                            encodedTarget = ProxyNodeRecord.encodeGroupChainTarget(targetGroup.id),
                            targetLabel = "多选组「$gName」",
                        )
                        val prevIdx = pendingIndexBySource[srcId]
                        if (prevIdx != null) {
                            pendingEdges[prevIdx] = edge
                        } else {
                            pendingIndexBySource[srcId] = pendingEdges.size
                            pendingEdges.add(edge)
                        }
                    }
                }
            }
        }

        if (pendingEdges.isEmpty()) {
            return ChainBindingApplyResult(
                updatedNodes = nodeById.values.toList(),
                appliedCount = 0,
                warnings = warnings,
                changedNodeIds = changedNodeIds,
            )
        }

        // Build base chain map from pre-existing bindings and overlay pending edges
        val baseChains = HashMap<String, String>()
        for (n in nodeById.values) {
            if (n.hasStructuredChainDialer()) {
                n.chainDialerTarget?.trim()?.takeIf { it.isNotEmpty() }?.let { baseChains[n.id] = it }
            }
        }
        val effectiveChains = HashMap(baseChains)
        for (edge in pendingEdges) {
            effectiveChains[edge.sourceNodeId] = edge.encodedTarget
        }

        // Build unified group edges for 3-color DFS cycle & depth validation (members + active + fallback)
        val groupCycleMembers = HashMap<String, List<String>>(allGroups.size)
        val groupFallback = HashMap<String, String>(allGroups.size)
        for (g in allGroups) {
            val gid = g.id.trim()
            if (gid.isEmpty()) continue
            val cycleList = LinkedHashSet<String>()
            for (rawMid in g.memberNodeIds) {
                val mid = rawMid.trim()
                if (mid.isNotEmpty() && nodeById.containsKey(mid)) {
                    cycleList.add(mid)
                }
            }
            g.activeNodeId?.trim()?.takeIf { it.isNotEmpty() && nodeById.containsKey(it) }?.let {
                cycleList.add(it)
            }
            groupCycleMembers[gid] = cycleList.toList()
            g.fallbackPoolId?.trim()?.takeIf { it.isNotEmpty() && groupById.containsKey(it) }?.let {
                groupFallback[gid] = it
            }
        }

        val rejected = BooleanArray(pendingEdges.size)

        fun restoreEdge(idx: Int) {
            rejected[idx] = true
            val srcId = pendingEdges[idx].sourceNodeId
            val prev = baseChains[srcId]
            if (prev != null) {
                effectiveChains[srcId] = prev
            } else {
                effectiveChains.remove(srcId)
            }
        }

        // Phase 1: 3-color DFS cycle detection across unified graph (node -> node/group, group -> member/fallback)
        // Combined with per-edge target-to-source reachability so pre-existing unrelated cycles can never mask
        // a newly introduced cycle edge.
        fun outgoingVertices(vertex: String): List<String> {
            if (vertex.startsWith("node:")) {
                val nid = vertex.removePrefix("node:")
                val target = effectiveChains[nid] ?: return emptyList()
                return listOf(target)
            }
            if (vertex.startsWith("group:")) {
                val gid = vertex.removePrefix("group:")
                val out = ArrayList<String>()
                groupCycleMembers[gid]?.forEach { out.add("node:$it") }
                groupFallback[gid]?.let { out.add("group:$it") }
                return out
            }
            return emptyList()
        }

        fun findCyclicNodeVertices(): Set<String> {
            // Color: 0 = WHITE, 1 = GRAY, 2 = BLACK
            val color = HashMap<String, Int>()
            val cyclicNodes = HashSet<String>()
            val stack = ArrayList<String>()

            fun dfs(u: String) {
                color[u] = 1
                stack.add(u)
                for (v in outgoingVertices(u)) {
                    val c = color[v] ?: 0
                    if (c == 1) {
                        val cycleStart = stack.lastIndexOf(v)
                        if (cycleStart >= 0) {
                            for (i in cycleStart until stack.size) {
                                val w = stack[i]
                                if (w.startsWith("node:")) {
                                    cyclicNodes.add(w.removePrefix("node:"))
                                }
                            }
                        }
                    } else if (c == 0) {
                        dfs(v)
                    }
                }
                stack.removeAt(stack.lastIndex)
                color[u] = 2
            }

            val allVertices = LinkedHashSet<String>()
            for (nid in effectiveChains.keys) allVertices.add("node:$nid")
            for (gid in groupById.keys) allVertices.add("group:$gid")
            for (v in allVertices) {
                if ((color[v] ?: 0) == 0) {
                    dfs(v)
                }
            }
            return cyclicNodes
        }

        fun vertexCanReach(startVertex: String, targetVertex: String): Boolean {
            if (startVertex == targetVertex) return true
            val visited = HashSet<String>()
            val stack = ArrayDeque<String>()
            visited.add(startVertex)
            stack.addLast(startVertex)
            while (stack.isNotEmpty()) {
                val curr = stack.removeLast()
                for (nxt in outgoingVertices(curr)) {
                    if (nxt == targetVertex) return true
                    if (visited.add(nxt)) {
                        stack.addLast(nxt)
                    }
                }
            }
            return false
        }

        while (true) {
            val cyclicNodes = findCyclicNodeVertices()
            val newlyRejected = ArrayList<Int>()
            for (i in pendingEdges.indices) {
                if (rejected[i]) continue
                val edge = pendingEdges[i]
                if (edge.sourceNodeId in cyclicNodes ||
                    vertexCanReach(edge.encodedTarget, "node:${edge.sourceNodeId}")
                ) {
                    newlyRejected.add(i)
                }
            }
            if (newlyRejected.isEmpty()) break
            for (idx in newlyRejected) {
                val edge = pendingEdges[idx]
                restoreEdge(idx)
                warnings.add("已拒绝链式节点「${edge.exportedName}」会形成循环依赖的前置引用（${edge.targetLabel}）")
            }
        }

        // Phase 2: 3-color DFS explicit chain hop depth validation (must be <= MAX_EXPLICIT_CHAIN_DIALER_HOPS),
        // recursively including group fallbackPoolId edges (group -> fallback group adds 0 hops, takes max depth).
        fun collectGroupReachableMembers(startGid: String): List<String> {
            val visitedGroups = HashSet<String>()
            val members = LinkedHashSet<String>()
            var curGid: String? = startGid.trim().takeIf { it.isNotEmpty() }
            while (curGid != null && visitedGroups.add(curGid)) {
                groupCycleMembers[curGid]?.forEach { members.add(it) }
                curGid = groupFallback[curGid]
            }
            return members.toList()
        }

        fun computeNodeDepths(): Map<String, Int> {
            val color = HashMap<String, Int>()
            val depthMemo = HashMap<String, Int>()

            fun dfsDepth(nid: String): Int {
                depthMemo[nid]?.let { return it }
                if ((color[nid] ?: 0) == 1) return MAX_EXPLICIT_CHAIN_DIALER_HOPS + 1
                val target = effectiveChains[nid]
                if (target == null) {
                    color[nid] = 2
                    depthMemo[nid] = 0
                    return 0
                }
                color[nid] = 1
                val childMax = when {
                    target.startsWith("node:") -> {
                        val nextId = target.removePrefix("node:").trim()
                        if (nextId.isNotEmpty() && nodeById.containsKey(nextId)) dfsDepth(nextId) else 0
                    }
                    target.startsWith("group:") -> {
                        val gid = target.removePrefix("group:").trim()
                        var best = 0
                        for (mid in collectGroupReachableMembers(gid)) {
                            val d = dfsDepth(mid)
                            if (d > best) best = d
                        }
                        best
                    }
                    else -> 0
                }
                val total = 1 + childMax
                color[nid] = 2
                depthMemo[nid] = total
                return total
            }

            for (nid in effectiveChains.keys) {
                dfsDepth(nid)
            }
            return depthMemo
        }

        while (true) {
            val depths = computeNodeDepths()
            // Reject pending edges whose own explicit chain depth exceeds MAX_EXPLICIT_CHAIN_DIALER_HOPS
            val directOver = ArrayList<Int>()
            for (i in pendingEdges.indices) {
                if (rejected[i]) continue
                val d = depths[pendingEdges[i].sourceNodeId] ?: 0
                if (d > MAX_EXPLICIT_CHAIN_DIALER_HOPS) {
                    directOver.add(i)
                }
            }
            if (directOver.isNotEmpty()) {
                val maxDepth = directOver.maxOf { depths[pendingEdges[it].sourceNodeId] ?: 0 }
                for (idx in directOver) {
                    if ((depths[pendingEdges[idx].sourceNodeId] ?: 0) == maxDepth) {
                        val edge = pendingEdges[idx]
                        restoreEdge(idx)
                        warnings.add(
                            "已拒绝链式节点「${edge.exportedName}」：显式前置跳数超过上限（最多 $MAX_EXPLICIT_CHAIN_DIALER_HOPS 跳）"
                        )
                    }
                }
                continue
            }

            // Also reject any pending edge that causes a pre-existing downstream node to exceed MAX_EXPLICIT_CHAIN_DIALER_HOPS
            val anyOverNode = depths.entries.firstOrNull { it.value > MAX_EXPLICIT_CHAIN_DIALER_HOPS }?.key
                ?: break
            // Trace downstream from anyOverNode (including group fallback chains) to locate a pending edge
            val visited = HashSet<String>()
            val queue = ArrayDeque<String>()
            queue.add(anyOverNode)
            var offendingIdx: Int? = null
            while (queue.isNotEmpty() && offendingIdx == null) {
                val curr = queue.removeFirst()
                if (!visited.add(curr)) continue
                val pIdx = pendingIndexBySource[curr]
                if (pIdx != null && !rejected[pIdx]) {
                    offendingIdx = pIdx
                    break
                }
                val t = effectiveChains[curr] ?: continue
                when {
                    t.startsWith("node:") -> queue.add(t.removePrefix("node:").trim())
                    t.startsWith("group:") -> {
                        for (mid in collectGroupReachableMembers(t.removePrefix("group:").trim())) {
                            queue.add(mid)
                        }
                    }
                }
            }
            val badIdx = offendingIdx ?: break
            val edge = pendingEdges[badIdx]
            restoreEdge(badIdx)
            warnings.add(
                "已拒绝链式节点「${edge.exportedName}」：叠加既有链式前置后总跳数超过上限（最多 $MAX_EXPLICIT_CHAIN_DIALER_HOPS 跳）"
            )
        }

        // Apply all accepted chain bindings
        var appliedCount = 0
        for (i in pendingEdges.indices) {
            if (rejected[i]) continue
            val edge = pendingEdges[i]
            val node = nodeById[edge.sourceNodeId] ?: continue
            val cleanedRaw = stripLegacyDialerProxyFromRawJson(node.rawConfigJson)
            nodeById[edge.sourceNodeId] = node.copy(
                chainDialerTarget = edge.encodedTarget,
                rawConfigJson = cleanedRaw,
            )
            changedNodeIds.add(edge.sourceNodeId)
            appliedCount++
        }

        return ChainBindingApplyResult(
            updatedNodes = nodeById.values.toList(),
            appliedCount = appliedCount,
            warnings = warnings,
            changedNodeIds = changedNodeIds,
        )
    }

    /**
     * Identify relay-only upstream groups referenced as `group:<id>` chain dialers by any enabled
     * node that are neither marked `independentRouting` nor the active primary route group (nor
     * fallback targets of a primary routing group).
     */
    fun identifyChainOnlyGroupIds(
        groups: List<MultiGroupRecord>,
        nodes: List<ProxyNodeRecord>,
        activeGroupId: String? = null,
    ): Set<String> {
        if (groups.isEmpty() || nodes.isEmpty()) return emptySet()
        val groupById = HashMap<String, MultiGroupRecord>(groups.size)
        val groupIdsByName = HashMap<String, MutableList<String>>(groups.size)
        for (g in groups) {
            val gid = g.id.trim()
            if (gid.isEmpty()) continue
            groupById[gid] = g
            val gname = g.name.trim()
            if (gname.isNotEmpty()) {
                groupIdsByName.getOrPut(gname) { ArrayList() }.add(gid)
            }
        }

        val relayGroups = LinkedHashSet<String>()
        for (node in nodes) {
            if (!node.enabled) continue
            val structuredGroupId = node.parsedChainDialerGroupId()
            if (structuredGroupId != null) {
                if (groupById.containsKey(structuredGroupId)) {
                    relayGroups.add(structuredGroupId)
                }
            } else {
                val legacyName = node.legacyRawDialerProxy()
                if (!legacyName.isNullOrBlank()) {
                    groupIdsByName[legacyName.trim()]?.forEach { relayGroups.add(it) }
                }
            }
        }

        fun extendFallbacks(targetSet: MutableSet<String>) {
            var changed = true
            while (changed) {
                changed = false
                for (gid in targetSet.toList()) {
                    val fb = groupById[gid]?.fallbackPoolId?.trim()?.takeIf { it.isNotEmpty() } ?: continue
                    if (groupById.containsKey(fb) && targetSet.add(fb)) {
                        changed = true
                    }
                }
            }
        }

        extendFallbacks(relayGroups)
        if (relayGroups.isEmpty()) return emptySet()

        val routeTargets = LinkedHashSet<String>()
        activeGroupId?.trim()?.takeIf { it.isNotEmpty() && groupById.containsKey(it) }?.let {
            routeTargets.add(it)
        }
        for (g in groups) {
            val gid = g.id.trim()
            if (gid.isEmpty()) continue
            if (g.independentRouting || gid !in relayGroups) {
                routeTargets.add(gid)
            }
        }
        extendFallbacks(routeTargets)

        return relayGroups.filterNot { it in routeTargets }.toSet()
    }

    /**
     * Strictly whitelist-merge portable network preferences from `sync_prefs.json` into [current].
     *
     * Guarantees:
     * - Absent (`null`) fields never overwrite existing local preferences.
     * - Matches `preaccelActiveRelayName` against [relays] (preferring enabled relays), binds
     *   `preaccelActiveRelayId`, and prepares a priority-boosted relay list in [SyncPrefsApplyResult.updatedRelays].
     * - Incrementally deduplicates `campusDirectDomains`, `globalPrependRules`, and `globalAppendRules`,
     *   stripping desktop-only `PROCESS-*` rules unsuitable for Android TUN.
     * - NEVER modifies theme, wallpaper, day/night schedule, update settings, or local paths.
     */
    fun applyImportedSyncPrefs(
        current: AppSettings,
        prefs: ShareSyncPrefsBundle,
        relays: List<PreAccelRelayRecord>,
    ): SyncPrefsApplyResult {
        var next = current
        val updatedFields = ArrayList<String>()
        val warnings = ArrayList<String>()
        var matchedActiveRelayId: String? = null
        var updatedRelays: List<PreAccelRelayRecord> = emptyList()

        prefs.preaccelEnabled?.let { enabled ->
            if (next.preaccelEnabled != enabled) {
                next = next.copy(preaccelEnabled = enabled)
                updatedFields.add("preaccel_enabled")
            }
        }

        prefs.preaccelSkip443Native?.let { skip443 ->
            if (next.preaccelSkip443Native != skip443) {
                next = next.copy(preaccelSkip443Native = skip443)
                updatedFields.add("preaccel_skip_443_native")
            }
        }

        prefs.preaccelAutoFailover?.let { autoFailover ->
            if (next.preaccelAutoFailover != autoFailover) {
                next = next.copy(preaccelAutoFailover = autoFailover)
                updatedFields.add("preaccel_auto_failover")
            }
        }

        prefs.preaccelDispatchStrategy?.let { rawStrategy ->
            val normalized = rawStrategy.trim().lowercase()
            val parsed = when (normalized) {
                "auto" -> PreAccelDispatchStrategy.AUTO
                "fallback" -> PreAccelDispatchStrategy.FALLBACK
                "load_balance", "load-balance" -> PreAccelDispatchStrategy.LOAD_BALANCE
                "" -> null
                else -> {
                    warnings.add("已忽略未识别的国内提速调度策略偏好「$normalized」")
                    null
                }
            }
            if (parsed != null && next.preaccelDispatchStrategy != parsed) {
                next = next.copy(preaccelDispatchStrategy = parsed)
                updatedFields.add("preaccel_dispatch_strategy")
            }
        }

        prefs.preaccelActiveRelayName?.trim()?.takeIf { it.isNotEmpty() }?.let { targetRelayName ->
            val matched = relays.firstOrNull { it.enabled && it.name.trim() == targetRelayName }
                ?: relays.firstOrNull { it.enabled && it.name.trim().equals(targetRelayName, ignoreCase = true) }
                ?: relays.firstOrNull { it.name.trim() == targetRelayName }
                ?: relays.firstOrNull { it.name.trim().equals(targetRelayName, ignoreCase = true) }
            if (matched != null) {
                matchedActiveRelayId = matched.id
                if (next.preaccelActiveRelayId != matched.id) {
                    next = next.copy(preaccelActiveRelayId = matched.id)
                    updatedFields.add("preaccel_active_relay_id")
                }
                val minOtherPriority = relays
                    .filter { it.id != matched.id }
                    .minOfOrNull { it.priority }
                updatedRelays = if (minOtherPriority != null && matched.priority >= minOtherPriority) {
                    if (minOtherPriority > 1) {
                        val boostedPriority = minOtherPriority - 1
                        relays.map { r ->
                            if (r.id == matched.id) r.copy(priority = boostedPriority) else r
                        }
                    } else {
                        val shift = 2 - minOtherPriority
                        relays.map { r ->
                            if (r.id == matched.id) r.copy(priority = 1) else r.copy(priority = r.priority + shift)
                        }
                    }
                } else {
                    relays
                }
            } else {
                warnings.add("同步偏好指定的国内中转「$targetRelayName」未在本机入库，已保留当前激活中转设置")
            }
        }

        if (prefs.campusDirectDomains.isNotEmpty()) {
            val seen = HashSet<String>()
            val merged = ArrayList<String>(next.campusDirectDomains.size + prefs.campusDirectDomains.size)
            for (d in next.campusDirectDomains) {
                val t = d.trim()
                if (t.isNotEmpty() && seen.add(t.lowercase())) merged.add(t)
            }
            var added = 0
            for (d in prefs.campusDirectDomains) {
                val t = d.trim()
                if (t.isNotEmpty() && seen.add(t.lowercase())) {
                    merged.add(t)
                    added++
                }
            }
            if (added > 0) {
                next = next.copy(campusDirectDomains = merged)
                updatedFields.add("campus_direct_domains")
            }
        }

        var filteredDesktopProcessRules = 0
        if (prefs.globalPrependRules.isNotEmpty()) {
            val seen = HashSet<String>()
            val merged = ArrayList<String>(next.globalPrependRules.size + prefs.globalPrependRules.size)
            for (r in next.globalPrependRules) {
                val t = r.trim()
                if (t.isNotEmpty() && seen.add(t)) merged.add(t)
            }
            var added = 0
            for (r in prefs.globalPrependRules) {
                val t = r.trim()
                if (t.isEmpty()) continue
                if (isDesktopProcessRule(t)) {
                    filteredDesktopProcessRules++
                    continue
                }
                if (seen.add(t)) {
                    merged.add(t)
                    added++
                }
            }
            if (added > 0) {
                next = next.copy(globalPrependRules = merged)
                updatedFields.add("global_prepend_rules")
            }
        }

        if (prefs.globalAppendRules.isNotEmpty()) {
            val seen = HashSet<String>()
            val merged = ArrayList<String>(next.globalAppendRules.size + prefs.globalAppendRules.size)
            for (r in next.globalAppendRules) {
                val t = r.trim()
                if (t.isNotEmpty() && seen.add(t)) merged.add(t)
            }
            var added = 0
            for (r in prefs.globalAppendRules) {
                val t = r.trim()
                if (t.isEmpty()) continue
                if (isDesktopProcessRule(t)) {
                    filteredDesktopProcessRules++
                    continue
                }
                if (seen.add(t)) {
                    merged.add(t)
                    added++
                }
            }
            if (added > 0) {
                next = next.copy(globalAppendRules = merged)
                updatedFields.add("global_append_rules")
            }
        }

        if (filteredDesktopProcessRules > 0) {
            warnings.add("已自动过滤 $filteredDesktopProcessRules 条桌面专属 PROCESS-* 规则以适配 Android TUN")
        }

        prefs.blockQuicUdp443?.let { blockQuic ->
            if (next.blockQuicUdp443 != blockQuic) {
                next = next.copy(blockQuicUdp443 = blockQuic)
                updatedFields.add("block_quic_udp_443")
            }
        }

        prefs.domesticDirectEnabled?.let { domDirect ->
            if (next.domesticDirectEnabled != domDirect) {
                next = next.copy(domesticDirectEnabled = domDirect)
                updatedFields.add("domestic_direct_enabled")
            }
        }

        return SyncPrefsApplyResult(
            settings = next,
            changed = updatedFields.isNotEmpty(),
            updatedFields = updatedFields,
            warnings = warnings,
            matchedActiveRelayId = matchedActiveRelayId,
            updatedRelays = updatedRelays,
        )
    }

    /**
     * Build a portable [ShareSyncPrefsBundle] strictly from whitelisted network preferences.
     * Never exports theme, wallpaper, update state, controller secrets, or local paths.
     */
    fun buildSyncPrefsBundle(
        settings: AppSettings,
        exportedRelays: List<PreAccelRelayRecord>,
    ): ShareSyncPrefsBundle {
        val activeRelayName = settings.preaccelActiveRelayId
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?.let { aid ->
                exportedRelays.firstOrNull { it.id == aid }?.name?.trim()?.takeIf { it.isNotEmpty() }
            }
        return ShareSyncPrefsBundle(
            schema = SYNC_PREFS_SCHEMA_V1,
            preaccelEnabled = settings.preaccelEnabled,
            preaccelSkip443Native = settings.preaccelSkip443Native,
            preaccelDispatchStrategy = settings.preaccelDispatchStrategy.wireValue,
            preaccelAutoFailover = settings.preaccelAutoFailover,
            preaccelActiveRelayName = activeRelayName,
            campusDirectDomains = settings.campusDirectDomains.map { it.trim() }.filter { it.isNotEmpty() },
            globalPrependRules = settings.globalPrependRules.map { it.trim() }.filter { it.isNotEmpty() },
            globalAppendRules = settings.globalAppendRules.map { it.trim() }.filter { it.isNotEmpty() },
            blockQuicUdp443 = settings.blockQuicUdp443,
            domesticDirectEnabled = settings.domesticDirectEnabled,
        )
    }

    // ---- mmrelay/v1 & URI codec ----

    fun encodeMmRelayUri(relays: List<PreAccelRelayRecord>): String {
        val compact = serializeMmRelayJson(relays, pretty = false)
        val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(compact.toByteArray(Charsets.UTF_8))
        return "$MMRELAY_URI_PREFIX$b64"
    }

    fun decodeMmRelayInput(input: String): List<PreAccelRelayRecord> {
        val trimmed = input.trim()
        require(trimmed.isNotEmpty()) { "输入内容为空" }
        if (trimmed.startsWith(MMRELAY_URI_PREFIX, ignoreCase = true)) {
            return decodeMmRelayUri(trimmed)
        }
        if (trimmed.startsWith("{")) {
            return parseMmRelayJson(trimmed)
        }
        for (line in trimmed.lines()) {
            val candidate = line.trim()
            if (candidate.startsWith(MMRELAY_URI_PREFIX, ignoreCase = true)) {
                return decodeMmRelayUri(candidate)
            }
        }
        throw IllegalArgumentException("未识别的国内提速中转格式，需要 mmrelay://v1/... 或 mmrelay/v1 JSON")
    }

    private fun decodeMmRelayUri(uri: String): List<PreAccelRelayRecord> {
        val payload = uri.substring(MMRELAY_URI_PREFIX.length)
            .filterNot { it.isWhitespace() }
            .trimEnd('=')
        require(payload.isNotEmpty()) { "mmrelay URI 载荷为空" }
        val bytes = Base64.getUrlDecoder().decode(payload)
        return parseMmRelayJson(bytes.toString(Charsets.UTF_8))
    }

    fun serializeMmRelayJson(relays: List<PreAccelRelayRecord>, pretty: Boolean = true): String {
        val arr = JSONArray()
        for (r in relays) {
            arr.put(
                JSONObject().apply {
                    put("id", r.id)
                    put("name", r.name)
                    put("provider", r.provider)
                    put("region", r.region)
                    put("server", r.server)
                    put("port", r.port)
                    put("protocol", r.protocol)
                    put("password", r.password)
                    if (!r.sni.isNullOrBlank()) put("sni", r.sni) else put("sni", JSONObject.NULL)
                    put("skip_cert_verify", r.skipCertVerify)
                    put("priority", r.priority)
                    if (!r.expiresAt.isNullOrBlank()) put("expires_at", r.expiresAt) else put("expires_at", JSONObject.NULL)
                    put("enabled", r.enabled)
                    put("supports_ipv6", r.supportsIpv6)
                }
            )
        }
        val root = JSONObject().apply {
            put("schema", MMRELAY_SCHEMA_V1)
            put("role", MMRELAY_ROLE)
            put("relays", arr)
        }
        return if (pretty) root.toString(2) else root.toString()
    }

    fun parseMmRelayJson(raw: String): List<PreAccelRelayRecord> {
        val root = JSONObject(raw.trim())
        val schema = root.optCleanString("schema", "").trim()
        require(schema == MMRELAY_SCHEMA_V1) { "不支持的 mmrelay schema: $schema" }
        val role = root.optCleanString("role", "").trim()
        require(role.isEmpty() || role == MMRELAY_ROLE) { "不支持的 mmrelay role: $role" }

        val arr = root.optJSONArray("relays") ?: return emptyList()
        val out = ArrayList<PreAccelRelayRecord>(arr.length())
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            val server = obj.optCleanString("server", "").trim()
            val port = obj.optInt("port", 443)
            val proto = obj.optCleanString("protocol", "anytls").trim()
            val password = obj.optCleanString("password", "").trim()
            if (server.isEmpty() || port !in 1..65535 || password.isEmpty()) continue
            val id = obj.optCleanString("id", "").trim()
                .ifEmpty { "relay-" + UUID.randomUUID().toString().replace("-", "").take(12) }
            val sni = obj.optCleanString("sni", obj.optCleanString("servername", ""))
                .trim()
                .takeIf { it.isNotBlank() }
            val expires = obj.optCleanString("expires_at", "")
                .trim()
                .takeIf { it.isNotBlank() }
            out.add(
                PreAccelRelayRecord(
                    id = id,
                    name = obj.optCleanString("name", server).trim().ifEmpty { server },
                    provider = obj.optCleanString("provider", "").trim(),
                    region = obj.optCleanString("region", "").trim(),
                    server = server,
                    port = port,
                    protocol = NodeFingerprint.normalizeRelayProtocol(proto),
                    password = password,
                    sni = sni,
                    skipCertVerify = obj.optBoolean("skip_cert_verify", true),
                    priority = obj.optInt("priority", 100),
                    expiresAt = expires,
                    enabled = obj.optBoolean("enabled", true),
                    lastProbeMs = null,
                    supportsIpv6 = obj.optBoolean("supports_ipv6", false),
                )
            )
        }
        return out
    }

    // ---- Proxy URI, Base64 subscription, and Clash YAML import ----

    fun parseTextImport(raw: String, subId: String = "manual"): List<ProxyNodeRecord> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return emptyList()

        // 1. Clash / Mihomo YAML with `proxies:` or legacy `Proxy:`
        if (trimmed.contains("proxies:") || trimmed.contains("Proxy:")) {
            val yamlNodes = runCatching { parseClashYamlNodes(trimmed, subId) }.getOrNull()
            if (!yamlNodes.isNullOrEmpty()) return yamlNodes
        }

        // 2. Direct proxy URI lines
        val directUris = parseUriLines(trimmed, subId)
        if (directUris.isNotEmpty()) return directUris

        // 3. Base64-encoded subscription list
        val compact = trimmed.filterNot { it.isWhitespace() }
        val decoded = decodeFlexibleBase64(compact)?.toString(Charsets.UTF_8)
        if (!decoded.isNullOrBlank()) {
            if (decoded.contains("proxies:") || decoded.contains("Proxy:")) {
                val yamlNodes = runCatching { parseClashYamlNodes(decoded, subId) }.getOrNull()
                if (!yamlNodes.isNullOrEmpty()) return yamlNodes
            }
            val b64Uris = parseUriLines(decoded, subId)
            if (b64Uris.isNotEmpty()) return b64Uris
        }

        return emptyList()
    }

    /**
     * Guards SnakeYAML `StreamReader.update()` against splitting a UTF-16 surrogate pair
     * (e.g. non-BMP flag/emoji characters such as 🇨🇳/🇹🇼/🇭🇰) across its fixed 1024-char
     * read chunk boundary. Without this guard, SnakeYAML 2.3 attempts `stream.read(buffer, 1024, 1)`
     * when `buffer[1023]` is a high surrogate, causing AOSP `StringReader` to throw a no-message
     * `IndexOutOfBoundsException()` (`message == null`).
     */
    private class SurrogateSafeStringReader(private val text: String) : Reader() {
        private var pos = 0
        private var closed = false

        override fun read(cbuf: CharArray, off: Int, len: Int): Int {
            if (closed) throw IOException("Stream closed")
            if (off < 0 || len < 0 || off + len > cbuf.size) {
                throw IndexOutOfBoundsException("off=$off len=$len size=${cbuf.size}")
            }
            if (len == 0) return 0
            if (pos >= text.length) return -1

            var count = minOf(len, text.length - pos)
            while (count > 1 && Character.isHighSurrogate(text[pos + count - 1])) {
                count -= 1
            }
            text.toCharArray(cbuf, off, pos, pos + count)
            pos += count
            return count
        }

        override fun close() {
            closed = true
        }
    }

    @Suppress("UNCHECKED_CAST")
    fun parseClashYamlNodes(
        yamlText: String,
        subId: String,
        onStage: ((String) -> Unit)? = null,
    ): List<ProxyNodeRecord> {
        onStage?.invoke("YAML_INIT")
        val loaderOpts = LoaderOptions().apply {
            setCodePointLimit(MAX_ZIP_UNCOMPRESSED_BYTES)
            setMaxAliasesForCollections(50)
            isAllowDuplicateKeys = true
        }
        val yaml = Yaml(SafeConstructor(loaderOpts))
        onStage?.invoke("YAML_LOAD")
        val doc = SurrogateSafeStringReader(yamlText).use { reader ->
            yaml.load<Any>(reader)
        } as? Map<*, *> ?: return emptyList()
        val proxies = (doc["proxies"] as? List<*>) ?: (doc["Proxy"] as? List<*>) ?: return emptyList()
        onStage?.invoke("NODE_CONVERT")
        val result = ArrayList<ProxyNodeRecord>(proxies.size)
        for ((idx, item) in proxies.withIndex()) {
            val map = item as? Map<*, *> ?: continue
            val jsonObj = mapToJsonObject(map)
            val proto = NodeFingerprint.normalizeProtocol(
                jsonObj.optCleanString("type", jsonObj.optCleanString("protocol", ""))
            )
            val server = jsonObj.optCleanString("server", "").trim()
            val port = jsonObj.optInt("port", 0)
            if (proto.isEmpty() || server.isEmpty() || port !in 1..65535) continue
            val name = jsonObj.optCleanString("name", "").trim().ifEmpty { "Node-${idx + 1}" }
            val fp = NodeFingerprint.computeNodeFingerprint(proto, server, port, jsonObj)
            result.add(
                ProxyNodeRecord(
                    id = "node-${fp.take(16)}",
                    subId = subId,
                    name = name,
                    protocol = proto,
                    server = server,
                    port = port,
                    rawConfigJson = jsonObj.toString(),
                    regionCode = NodeFingerprint.detectRegionCode(name),
                    multiplier = NodeFingerprint.extractMultiplier(name),
                    is443Native = NodeFingerprint.detectIs443Native(proto, port, jsonObj),
                    preaccelEligible = true,
                    preaccelOverride = null,
                    tags = emptyList(),
                    enabled = true,
                    fingerprint = fp,
                )
            )
        }
        return result
    }

    private fun parseUriLines(text: String, subId: String): List<ProxyNodeRecord> {
        val nodes = ArrayList<ProxyNodeRecord>()
        for (rawLine in text.lines()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            parseSingleProxyUri(line, subId)?.let { nodes.add(it) }
        }
        return nodes
    }

    fun parseSingleProxyUri(uri: String, subId: String = "manual"): ProxyNodeRecord? {
        val trimmed = uri.trim()
        val schemeIdx = trimmed.indexOf("://")
        if (schemeIdx <= 0) return null
        val scheme = trimmed.substring(0, schemeIdx).lowercase()
        val jsonObj: JSONObject = when (scheme) {
            "vless" -> parseVlessUri(trimmed) ?: return null
            "trojan" -> parseTrojanUri(trimmed) ?: return null
            "hy2", "hysteria2" -> parseHysteria2Uri(trimmed) ?: return null
            "tuic" -> parseTuicUri(trimmed) ?: return null
            "anytls" -> parseAnyTlsUri(trimmed) ?: return null
            "ss" -> parseShadowsocksUri(trimmed) ?: return null
            "vmess" -> parseVmessUri(trimmed) ?: return null
            else -> return null
        }

        val proto = NodeFingerprint.normalizeProtocol(jsonObj.optString("type", scheme))
        val server = jsonObj.optString("server", "").trim()
        val port = jsonObj.optInt("port", 0)
        if (server.isEmpty() || port !in 1..65535) return null
        val name = jsonObj.optString("name", "$proto-$server:$port").trim()
        val fp = NodeFingerprint.computeNodeFingerprint(proto, server, port, jsonObj)
        return ProxyNodeRecord(
            id = "node-${fp.take(16)}",
            subId = subId,
            name = name,
            protocol = proto,
            server = server,
            port = port,
            rawConfigJson = jsonObj.toString(),
            regionCode = NodeFingerprint.detectRegionCode(name),
            multiplier = NodeFingerprint.extractMultiplier(name),
            is443Native = NodeFingerprint.detectIs443Native(proto, port, jsonObj),
            fingerprint = fp,
        )
    }

    private data class LooseUriParts(
        val userInfo: String?,
        val host: String,
        val port: Int?,
        val path: String,
        val rawQuery: String?,
        val rawFragment: String?,
    )

    /**
     * Tolerant proxy URI splitter that strips `#remark` FIRST before inspecting authority and query.
     * Prevents `java.net.URI` from silently dropping real-world airport nodes whose `#remark` or query
     * contains unencoded spaces, `|`, Emoji, `[`/`]`, or bare `%`.
     */
    private fun parseLooseProxyUri(raw: String): LooseUriParts? {
        val schemeIdx = raw.indexOf("://")
        if (schemeIdx <= 0) return null
        val afterScheme = raw.substring(schemeIdx + 3)

        val hashIdx = afterScheme.indexOf('#')
        val beforeHash = if (hashIdx >= 0) afterScheme.substring(0, hashIdx) else afterScheme
        val rawFragment = if (hashIdx >= 0) afterScheme.substring(hashIdx + 1) else null

        val queryIdx = beforeHash.indexOf('?')
        val beforeQuery = if (queryIdx >= 0) beforeHash.substring(0, queryIdx) else beforeHash
        val rawQuery = if (queryIdx >= 0) beforeHash.substring(queryIdx + 1) else null

        val slashIdx = beforeQuery.indexOf('/')
        val authority = if (slashIdx >= 0) beforeQuery.substring(0, slashIdx) else beforeQuery
        val path = if (slashIdx >= 0) beforeQuery.substring(slashIdx) else ""
        if (authority.isBlank()) return null

        val atIdx = authority.lastIndexOf('@')
        val userInfo = if (atIdx >= 0) authority.substring(0, atIdx) else null
        val hostPortRaw = (if (atIdx >= 0) authority.substring(atIdx + 1) else authority).trim()
        if (hostPortRaw.isEmpty()) return null

        val (host, port) = splitHostOptionalPort(hostPortRaw) ?: return null
        if (host.isEmpty()) return null
        return LooseUriParts(
            userInfo = userInfo,
            host = host,
            port = port,
            path = path,
            rawQuery = rawQuery,
            rawFragment = rawFragment,
        )
    }

    private fun splitHostOptionalPort(hostPort: String): Pair<String, Int?>? {
        val t = hostPort.trim()
        if (t.isEmpty()) return null
        if (t.startsWith("[")) {
            val end = t.indexOf(']')
            if (end <= 1) return null
            val host = t.substring(1, end).trim()
            if (host.isEmpty()) return null
            if (end == t.lastIndex) return host to null
            if (t[end + 1] != ':') return null
            val portStr = t.substring(end + 2).trim()
            if (portStr.isEmpty()) return host to null
            val port = portStr.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            return host to port
        }
        val colon = t.lastIndexOf(':')
        if (colon < 0) return t to null
        val host = t.substring(0, colon).trim()
        val portStr = t.substring(colon + 1).trim()
        if (host.isEmpty()) return null
        if (portStr.isEmpty()) return host to null
        val port = portStr.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        return host to port
    }

    private fun isTruthyParam(v: String?): Boolean {
        val clean = v?.trim()?.lowercase() ?: return false
        return clean == "1" || clean == "true" || clean == "yes"
    }

    private fun parseAlpnArray(raw: String?): JSONArray? {
        if (raw.isNullOrBlank()) return null
        val items = raw.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        if (items.isEmpty()) return null
        return JSONArray().apply { items.forEach { put(it) } }
    }

    private fun parseVlessUri(raw: String): JSONObject? {
        val u = parseLooseProxyUri(raw) ?: return null
        val uuid = u.userInfo?.let { urlDecode(it, plusAsSpace = false) }?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val host = u.host
        val port = u.port ?: 443
        val q = parseQueryParams(u.rawQuery)
        val name = urlDecode(u.rawFragment ?: "", plusAsSpace = false).trim().ifBlank { "VLESS-$host" }
        val security = q["security"]?.lowercase() ?: ""
        return JSONObject().apply {
            put("name", name)
            put("type", "vless")
            put("server", host)
            put("port", port)
            put("uuid", uuid)
            put("udp", true)
            put("tls", security == "tls" || security == "reality")
            (q["sni"] ?: q["peer"])?.takeIf { it.isNotBlank() }?.let { put("servername", it) }
            q["flow"]?.takeIf { it.isNotBlank() }?.let { put("flow", it) }
            q["fp"]?.takeIf { it.isNotBlank() }?.let { put("client-fingerprint", it) }
            parseAlpnArray(q["alpn"])?.let { put("alpn", it) }
            if (isTruthyParam(q["allowInsecure"]) || isTruthyParam(q["insecure"])) {
                put("skip-cert-verify", true)
            }
            val net = q["type"]?.lowercase()?.takeIf { it.isNotBlank() } ?: "tcp"
            put("network", net)
            when (net) {
                "ws" -> {
                    put("ws-opts", JSONObject().apply {
                        put("path", q["path"]?.takeIf { it.isNotBlank() } ?: "/")
                        q["host"]?.takeIf { it.isNotBlank() }?.let { h ->
                            put("headers", JSONObject().put("Host", h))
                        }
                    })
                }
                "grpc" -> {
                    val sn = (q["serviceName"] ?: q["service_name"] ?: q["path"])?.trim()?.removePrefix("/")
                    if (!sn.isNullOrBlank()) {
                        put("grpc-opts", JSONObject().put("grpc-service-name", sn))
                    }
                }
                "h2" -> {
                    put("h2-opts", JSONObject().apply {
                        put("path", q["path"]?.takeIf { it.isNotBlank() } ?: "/")
                        q["host"]?.takeIf { it.isNotBlank() }?.let { h ->
                            put("host", JSONArray().put(h))
                        }
                    })
                }
            }
            if (security == "reality") {
                put("reality-opts", JSONObject().apply {
                    q["pbk"]?.let { put("public-key", it) }
                    q["sid"]?.let { put("short-id", it) }
                })
            }
        }
    }

    private fun parseTrojanUri(raw: String): JSONObject? {
        val u = parseLooseProxyUri(raw) ?: return null
        val pw = u.userInfo?.let { urlDecode(it, plusAsSpace = false) }?.takeIf { it.isNotEmpty() } ?: return null
        val host = u.host
        val port = u.port ?: 443
        val q = parseQueryParams(u.rawQuery)
        val name = urlDecode(u.rawFragment ?: "", plusAsSpace = false).trim().ifBlank { "Trojan-$host" }
        return JSONObject().apply {
            put("name", name)
            put("type", "trojan")
            put("server", host)
            put("port", port)
            put("password", pw)
            put("udp", true)
            (q["sni"] ?: q["peer"])?.takeIf { it.isNotBlank() }?.let { put("sni", it) }
            q["fp"]?.takeIf { it.isNotBlank() }?.let { put("client-fingerprint", it) }
            parseAlpnArray(q["alpn"])?.let { put("alpn", it) }
            if (isTruthyParam(q["allowInsecure"]) || isTruthyParam(q["insecure"])) {
                put("skip-cert-verify", true)
            }
            val net = q["type"]?.lowercase()?.takeIf { it.isNotBlank() }
            if (net == "ws") {
                put("network", "ws")
                put("ws-opts", JSONObject().apply {
                    put("path", q["path"]?.takeIf { it.isNotBlank() } ?: "/")
                    q["host"]?.takeIf { it.isNotBlank() }?.let { h ->
                        put("headers", JSONObject().put("Host", h))
                    }
                })
            } else if (net == "grpc") {
                put("network", "grpc")
                val sn = (q["serviceName"] ?: q["service_name"] ?: q["path"])?.trim()?.removePrefix("/")
                if (!sn.isNullOrBlank()) {
                    put("grpc-opts", JSONObject().put("grpc-service-name", sn))
                }
            }
        }
    }

    private fun parseHysteria2Uri(raw: String): JSONObject? {
        val u = parseLooseProxyUri(raw) ?: return null
        val pw = u.userInfo?.let { urlDecode(it, plusAsSpace = false) }?.takeIf { it.isNotEmpty() } ?: return null
        val host = u.host
        val port = u.port ?: 443
        val q = parseQueryParams(u.rawQuery)
        val name = urlDecode(u.rawFragment ?: "", plusAsSpace = false).trim().ifBlank { "HY2-$host" }
        return JSONObject().apply {
            put("name", name)
            put("type", "hysteria2")
            put("server", host)
            put("port", port)
            put("password", pw)
            q["sni"]?.takeIf { it.isNotBlank() }?.let { put("sni", it) }
            q["obfs"]?.takeIf { it.isNotBlank() }?.let { put("obfs", it) }
            q["obfs-password"]?.takeIf { it.isNotBlank() }?.let { put("obfs-password", it) }
            parseAlpnArray(q["alpn"])?.let { put("alpn", it) }
            q["pinSHA256"]?.takeIf { it.isNotBlank() }?.let { put("fingerprint", it) }
            q["fp"]?.takeIf { it.isNotBlank() }?.let { put("client-fingerprint", it) }
            (q["mport"] ?: q["ports"])?.takeIf { it.isNotBlank() }?.let { put("ports", it) }
            if (isTruthyParam(q["insecure"]) || isTruthyParam(q["allowInsecure"])) {
                put("skip-cert-verify", true)
            }
        }
    }

    private fun parseTuicUri(raw: String): JSONObject? {
        val u = parseLooseProxyUri(raw) ?: return null
        val userInfo = u.userInfo?.takeIf { it.isNotEmpty() } ?: return null
        val host = u.host
        val port = u.port ?: 443
        val q = parseQueryParams(u.rawQuery)
        val name = urlDecode(u.rawFragment ?: "", plusAsSpace = false).trim().ifBlank { "TUIC-$host" }
        return JSONObject().apply {
            put("name", name)
            put("type", "tuic")
            put("server", host)
            put("port", port)
            val parts = userInfo.split(":", limit = 2)
            if (parts.size == 2) {
                put("uuid", urlDecode(parts[0], plusAsSpace = false))
                put("password", urlDecode(parts[1], plusAsSpace = false))
            } else {
                put("token", urlDecode(userInfo, plusAsSpace = false))
            }
            q["sni"]?.takeIf { it.isNotBlank() }?.let { put("sni", it) }
            parseAlpnArray(q["alpn"])?.let { put("alpn", it) }
            (q["congestion_control"] ?: q["congestion-controller"])?.takeIf { it.isNotBlank() }?.let {
                put("congestion-controller", it)
            }
            (q["udp_relay_mode"] ?: q["udp-relay-mode"])?.takeIf { it.isNotBlank() }?.let {
                put("udp-relay-mode", it)
            }
            if (isTruthyParam(q["allow_insecure"]) || isTruthyParam(q["allowInsecure"]) || isTruthyParam(q["insecure"])) {
                put("skip-cert-verify", true)
            }
            if (isTruthyParam(q["disable_sni"])) {
                put("disable-sni", true)
            }
        }
    }

    private fun parseAnyTlsUri(raw: String): JSONObject? {
        val u = parseLooseProxyUri(raw) ?: return null
        val pw = u.userInfo?.let { urlDecode(it, plusAsSpace = false) }?.takeIf { it.isNotEmpty() } ?: return null
        val host = u.host
        val port = u.port ?: 443
        val q = parseQueryParams(u.rawQuery)
        val name = urlDecode(u.rawFragment ?: "", plusAsSpace = false).trim().ifBlank { "AnyTLS-$host" }
        return JSONObject().apply {
            put("name", name)
            put("type", "anytls")
            put("server", host)
            put("port", port)
            put("password", pw)
            put("udp", true)
            q["sni"]?.takeIf { it.isNotBlank() }?.let { put("sni", it) }
            parseAlpnArray(q["alpn"])?.let { put("alpn", it) }
            q["fp"]?.takeIf { it.isNotBlank() }?.let { put("client-fingerprint", it) }
            if (isTruthyParam(q["insecure"]) || isTruthyParam(q["allowInsecure"])) {
                put("skip-cert-verify", true)
            }
        }
    }

    private fun parseShadowsocksUri(raw: String): JSONObject? {
        val withoutScheme = raw.substring("ss://".length)
        val hashIdx = withoutScheme.indexOf('#')
        val beforeHash = if (hashIdx >= 0) withoutScheme.substring(0, hashIdx) else withoutScheme
        val name = if (hashIdx >= 0) urlDecode(withoutScheme.substring(hashIdx + 1), plusAsSpace = false).trim() else ""
        val qIdx = beforeHash.indexOf('?')
        val mainPart = (if (qIdx >= 0) beforeHash.substring(0, qIdx) else beforeHash).trimEnd('/')
        val rawQuery = if (qIdx >= 0) beforeHash.substring(qIdx + 1) else null
        val q = parseQueryParams(rawQuery)

        val (method, password, host, port) = if (mainPart.contains("@")) {
            val atIdx = mainPart.lastIndexOf('@')
            val userPart = mainPart.substring(0, atIdx)
            val hostPort = mainPart.substring(atIdx + 1)
            val decodedUser = if (userPart.contains(":")) {
                urlDecode(userPart, plusAsSpace = false)
            } else {
                decodeFlexibleBase64(userPart)?.toString(Charsets.UTF_8) ?: return null
            }
            val (m, p) = decodedUser.split(":", limit = 2).takeIf { it.size == 2 } ?: return null
            val (h, pt) = splitHostPort(hostPort) ?: return null
            Quad(m, p, h, pt)
        } else {
            val decoded = decodeFlexibleBase64(mainPart)?.toString(Charsets.UTF_8) ?: return null
            val atIdx = decoded.lastIndexOf('@')
            if (atIdx <= 0) return null
            val userPart = decoded.substring(0, atIdx)
            val hostPort = decoded.substring(atIdx + 1)
            val (m, p) = userPart.split(":", limit = 2).takeIf { it.size == 2 } ?: return null
            val (h, pt) = splitHostPort(hostPort) ?: return null
            Quad(m, p, h, pt)
        }
        return JSONObject().apply {
            put("name", name.ifBlank { "SS-$host:$port" })
            put("type", "ss")
            put("server", host)
            put("port", port)
            put("cipher", method)
            put("password", password)
            put("udp", true)
            q["plugin"]?.trim()?.takeIf { it.isNotEmpty() }?.let { rawPlugin ->
                applySsPluginSpec(this, rawPlugin)
            }
        }
    }

    private fun applySsPluginSpec(target: JSONObject, rawPlugin: String) {
        val parts = rawPlugin.split(';').map { it.trim() }.filter { it.isNotEmpty() }
        if (parts.isEmpty()) return
        val rawName = parts[0].lowercase()
        val pluginName = when (rawName) {
            "obfs-local", "simple-obfs", "obfs" -> "obfs"
            else -> parts[0]
        }
        target.put("plugin", pluginName)
        if (parts.size <= 1) return

        val opts = JSONObject()
        for (i in 1 until parts.size) {
            val item = parts[i]
            val eq = item.indexOf('=')
            if (eq > 0) {
                val rawKey = item.substring(0, eq).trim()
                val rawVal = item.substring(eq + 1).trim()
                val mappedKey = if (pluginName == "obfs") {
                    when (rawKey.lowercase()) {
                        "obfs" -> "mode"
                        "obfs-host" -> "host"
                        "obfs-uri" -> "path"
                        else -> rawKey
                    }
                } else {
                    rawKey
                }
                when (rawVal.lowercase()) {
                    "true" -> opts.put(mappedKey, true)
                    "false" -> opts.put(mappedKey, false)
                    else -> opts.put(mappedKey, rawVal)
                }
            } else if (item.isNotEmpty()) {
                opts.put(item, true)
            }
        }
        if (opts.length() > 0) {
            target.put("plugin-opts", opts)
        }
    }

    private fun parseVmessUri(raw: String): JSONObject? {
        val afterScheme = raw.substring("vmess://".length)
        val hashIdx = afterScheme.indexOf('#')
        val b64 = (if (hashIdx >= 0) afterScheme.substring(0, hashIdx) else afterScheme).trim()
        val remarkFallback = if (hashIdx >= 0) urlDecode(afterScheme.substring(hashIdx + 1), plusAsSpace = false).trim() else ""
        val decoded = decodeFlexibleBase64(b64)?.toString(Charsets.UTF_8) ?: return null
        val src = runCatching { JSONObject(decoded) }.getOrNull() ?: return null
        val host = src.optString("add", "").trim().takeIf { it.isNotEmpty() } ?: return null
        val port = src.optInt("port", src.optString("port", "0").toIntOrNull() ?: 0)
        if (port !in 1..65535) return null
        val uuid = src.optString("id", "").trim().takeIf { it.isNotEmpty() } ?: return null
        val name = src.optString("ps", "").trim().ifEmpty { remarkFallback.ifEmpty { "VMess-$host" } }
        val net = src.optString("net", "tcp").lowercase()
        val tls = src.optString("tls", "").equals("tls", ignoreCase = true) || src.optBoolean("tls", false)
        return JSONObject().apply {
            put("name", name)
            put("type", "vmess")
            put("server", host)
            put("port", port)
            put("uuid", uuid)
            put("alterId", src.optInt("aid", src.optString("aid", "0").toIntOrNull() ?: 0))
            put("cipher", src.optString("scy", "auto").ifBlank { "auto" })
            put("udp", true)
            put("tls", tls)
            src.optString("sni", "").takeIf { it.isNotBlank() }?.let { put("servername", it) }
            src.optString("fp", "").takeIf { it.isNotBlank() }?.let { put("client-fingerprint", it) }
            parseAlpnArray(src.optString("alpn", ""))?.let { put("alpn", it) }
            val skipCert = src.optBoolean("skip-cert-verify", false) ||
                isTruthyParam(src.optString("skip-cert-verify", "")) ||
                isTruthyParam(src.optString("allowInsecure", "")) ||
                isTruthyParam(src.optString("insecure", ""))
            if (skipCert) {
                put("skip-cert-verify", true)
            }
            put("network", net)
            when (net) {
                "ws" -> {
                    put("ws-opts", JSONObject().apply {
                        put("path", src.optString("path", "/").ifBlank { "/" })
                        src.optString("host", "").takeIf { it.isNotBlank() }?.let { h ->
                            put("headers", JSONObject().put("Host", h))
                        }
                    })
                }
                "grpc" -> {
                    val sn = src.optString("path", "").trim()
                        .ifEmpty { src.optString("serviceName", "").trim() }
                        .removePrefix("/")
                    if (sn.isNotEmpty()) {
                        put("grpc-opts", JSONObject().put("grpc-service-name", sn))
                    }
                }
                "h2" -> {
                    put("h2-opts", JSONObject().apply {
                        put("path", src.optString("path", "/").ifBlank { "/" })
                        src.optString("host", "").takeIf { it.isNotBlank() }?.let { h ->
                            put("host", JSONArray().put(h))
                        }
                    })
                }
            }
        }
    }

    private data class Quad(val a: String, val b: String, val c: String, val d: Int)

    private fun splitHostPort(hostPort: String): Pair<String, Int>? {
        val t = hostPort.trim()
        return if (t.startsWith("[")) {
            val end = t.indexOf(']')
            if (end < 0 || end + 2 >= t.length || t[end + 1] != ':') return null
            val port = t.substring(end + 2).toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            t.substring(1, end) to port
        } else {
            val colon = t.lastIndexOf(':')
            if (colon <= 0) return null
            val port = t.substring(colon + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            t.substring(0, colon) to port
        }
    }

    // ---- Internal ZIP / YAML / JSON helpers ----

    private fun scanCentralDirectoryForSecurity(bytes: ByteArray) {
        if (bytes.size < 22) {
            throw IllegalArgumentException("Invalid or truncated ZIP central directory")
        }
        // Locate End of Central Directory (EOCD) signature 0x06054b50 from tail
        val minOffset = maxOf(0, bytes.size - 65557)
        var eocdPos = -1
        for (i in (bytes.size - 22) downTo minOffset) {
            if (bytes[i] == 0x50.toByte() &&
                bytes[i + 1] == 0x4b.toByte() &&
                bytes[i + 2] == 0x05.toByte() &&
                bytes[i + 3] == 0x06.toByte()
            ) {
                eocdPos = i
                break
            }
        }
        if (eocdPos < 0) {
            throw IllegalArgumentException("Invalid or truncated ZIP central directory")
        }

        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val totalEntries = buf.getShort(eocdPos + 10).toInt() and 0xFFFF
        if (totalEntries > MAX_ZIP_ENTRIES) {
            throw SecurityException("分享包条目数超限 ($totalEntries > $MAX_ZIP_ENTRIES)")
        }
        val cdSize = buf.getInt(eocdPos + 12).toLong() and 0xFFFFFFFFL
        val cdOffset = buf.getInt(eocdPos + 16).toLong() and 0xFFFFFFFFL
        if (cdOffset > eocdPos.toLong() || cdOffset + cdSize > eocdPos.toLong()) {
            throw IllegalArgumentException("Invalid or truncated ZIP central directory")
        }

        var pos = cdOffset.toInt()
        for (idx in 0 until totalEntries) {
            if (pos + 46 > eocdPos) {
                throw IllegalArgumentException("Invalid or truncated ZIP central directory")
            }
            val sig = buf.getInt(pos)
            if (sig != 0x02014b50) {
                throw IllegalArgumentException("Invalid or truncated ZIP central directory")
            }
            val versionMadeBy = buf.getShort(pos + 4).toInt() and 0xFFFF
            val hostOs = versionMadeBy ushr 8
            val nameLen = buf.getShort(pos + 28).toInt() and 0xFFFF
            val extraLen = buf.getShort(pos + 30).toInt() and 0xFFFF
            val commentLen = buf.getShort(pos + 32).toInt() and 0xFFFF
            val nextPosLong = pos.toLong() + 46L + nameLen.toLong() + extraLen.toLong() + commentLen.toLong()
            if (nextPosLong > eocdPos.toLong()) {
                throw IllegalArgumentException("Invalid or truncated ZIP central directory")
            }
            val extAttr = buf.getInt(pos + 38)
            val unixMode = (extAttr ushr 16) and 0xFFFF
            val entryName = String(bytes, pos + 46, nameLen, Charsets.UTF_8)
            if ((hostOs == 3 || unixMode != 0) && (unixMode and UNIX_FILE_TYPE_MASK) == UNIX_SYMLINK_MODE) {
                throw SecurityException("分享包包含非法符号链接条目「$entryName」，已拒绝解析")
            }
            pos = nextPosLong.toInt()
        }
    }

    private fun validateSafeZipEntryPath(rawName: String): List<String> {
        if (rawName.isEmpty() ||
            rawName.contains('\u0000') ||
            rawName.contains('\\') ||
            rawName.startsWith('/') ||
            (rawName.length >= 2 && rawName[1] == ':')
        ) {
            throw SecurityException("检测到非法分享包路径「$rawName」（疑似 Zip Slip）")
        }
        val trimmed = rawName.trimEnd('/')
        if (trimmed.isEmpty()) {
            throw SecurityException("分享包路径为空：「$rawName」")
        }
        val parts = trimmed.split('/')
        for (seg in parts) {
            if (seg.isEmpty() || seg == "." || seg == "..") {
                throw SecurityException("分享包路径包含越权组件「$rawName」（疑似 Zip Slip）")
            }
        }
        return parts
    }

    private fun readBounded(zis: ZipInputStream, remainingBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var readTotal = 0
        while (true) {
            val n = zis.read(buf)
            if (n < 0) break
            readTotal += n
            if (readTotal > remainingBytes) {
                throw SecurityException("分享包实际解压大小超过 16 MiB 安全上限（疑似压缩炸弹）")
            }
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun writeZipEntry(zos: ZipOutputStream, name: String, data: ByteArray) {
        val entry = ZipEntry(name)
        zos.putNextEntry(entry)
        zos.write(data)
        zos.closeEntry()
    }

    private fun computeExportedNodeNames(nodes: List<ProxyNodeRecord>): List<String> {
        val usedNames = HashSet<String>(nodes.size)
        return nodes.mapIndexed { idx, node ->
            val baseName = node.name.trim().ifEmpty {
                node.id.trim().takeIf { it.isNotEmpty() }?.let { "Node-$it" } ?: "Node-${idx + 1}"
            }
            makeUniqueName(baseName, usedNames)
        }
    }

    private fun buildExportNodeMeta(
        nodes: List<ProxyNodeRecord>,
        groups: List<MultiGroupRecord>,
        exportedNames: List<String>,
    ): Triple<ShareNodeMetaBundle?, Map<String, String>, Map<String, String>> {
        if (nodes.isEmpty()) {
            return Triple(null, emptyMap(), emptyMap())
        }
        val fps = nodes.map { n ->
            n.fingerprint.trim().lowercase().ifBlank { NodeFingerprint.computeNodeFingerprint(n) }
        }
        val idToFp = HashMap<String, String>(nodes.size)
        val ordinaryFpCounts = HashMap<String, Int>(nodes.size)
        for (i in nodes.indices) {
            val node = nodes[i]
            val fp = fps[i]
            idToFp[node.id] = fp
            if (!node.isLocalChainClone()) {
                ordinaryFpCounts[fp] = (ordinaryFpCounts[fp] ?: 0) + 1
            }
        }

        val idToGroupName = HashMap<String, String>(groups.size)
        val groupNameToIds = HashMap<String, MutableList<String>>(groups.size)
        for (g in groups) {
            val gname = g.name.trim()
            if (gname.isNotEmpty()) {
                idToGroupName[g.id] = gname
                groupNameToIds.getOrPut(gname) { ArrayList() }.add(g.id)
            }
        }

        val idToExportedName = HashMap<String, String>(nodes.size)
        val nodeById = HashMap<String, ProxyNodeRecord>(nodes.size)
        val rawNodeNameToIds = HashMap<String, MutableList<String>>(nodes.size)
        val exportedNodeNameToId = HashMap<String, String>(nodes.size)
        for (i in nodes.indices) {
            val n = nodes[i]
            nodeById[n.id] = n
            idToExportedName[n.id] = exportedNames[i]
            exportedNodeNameToId[exportedNames[i]] = n.id
            val rn = n.name.trim()
            if (rn.isNotEmpty()) {
                rawNodeNameToIds.getOrPut(rn) { ArrayList() }.add(n.id)
            }
        }

        val idToSyncKey = LinkedHashMap<String, String>(nodes.size)
        val usedSyncKeys = HashSet<String>(nodes.size)
        val syncKeys = ArrayList<String>(nodes.size)
        val isCloneFlags = BooleanArray(nodes.size)

        for (i in nodes.indices) {
            val node = nodes[i]
            val fp = fps[i]
            val idSeed = node.id.trim().ifEmpty { exportedNames[i] }
            val existingCloneKey = node.cloneKey?.trim()?.takeIf {
                it.isNotEmpty() && isDisambiguatedSyncKey(it) && syncKeyMatchesFingerprint(it, fp)
            }

            val isLocalClone: Boolean
            var sk: String
            if (existingCloneKey != null) {
                isLocalClone = !isVariantSyncKey(existingCloneKey) &&
                    (node.subId == LOCAL_CHAIN_CLONES_SUB_ID || isCloneIdOrLegacySyncKey(existingCloneKey))
                sk = existingCloneKey
            } else {
                isLocalClone = node.isLocalChainClone()
                sk = when {
                    isLocalClone -> "$fp#id-${shortSha256Hex(idSeed, 12)}"
                    (ordinaryFpCounts[fp] ?: 0) > 1 -> "$fp#var-${shortSha256Hex(idSeed, 12)}"
                    else -> fp
                }
            }
            isCloneFlags[i] = isLocalClone

            if (!usedSyncKeys.add(sk)) {
                var disamb = 2
                while (true) {
                    val cand = "$sk-$disamb"
                    if (usedSyncKeys.add(cand)) {
                        sk = cand
                        break
                    }
                    disamb++
                }
            }
            idToSyncKey[node.id] = sk
            syncKeys.add(sk)
        }

        fun resolveLegacyDialerRef(node: ProxyNodeRecord): ShareChainDialerRef? {
            val legacyName = node.legacyRawDialerProxy()?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            val matchedGroupIds = groupNameToIds[legacyName].orEmpty()
            val rawMatches = rawNodeNameToIds[legacyName]?.filter { it != node.id }.orEmpty()
            val matchedNodeIds = if (rawMatches.isNotEmpty()) {
                rawMatches
            } else {
                exportedNodeNameToId[legacyName]?.takeIf { it != node.id }?.let { listOf(it) }.orEmpty()
            }
            val ownerSubId = node.subId.trim()
            if (ownerSubId.isNotEmpty() && matchedNodeIds.size > 1) {
                val sameSub = matchedNodeIds.filter { nodeById[it]?.subId?.trim() == ownerSubId }
                if (sameSub.size == 1 && matchedGroupIds.isEmpty()) {
                    val tid = sameSub[0]
                    val targetSk = idToSyncKey[tid] ?: return null
                    return ShareChainDialerRef.Node(
                        targetSyncKey = targetSk,
                        targetExportedName = idToExportedName[tid].orEmpty(),
                    )
                }
            }
            return when {
                matchedGroupIds.size == 1 && matchedNodeIds.isEmpty() ->
                    ShareChainDialerRef.Group(groupName = legacyName)
                matchedGroupIds.size == 1 && matchedNodeIds.size >= 2 ->
                    ShareChainDialerRef.Group(groupName = legacyName)
                matchedGroupIds.isEmpty() && matchedNodeIds.size == 1 -> {
                    val tid = matchedNodeIds[0]
                    val targetSk = idToSyncKey[tid] ?: return null
                    ShareChainDialerRef.Node(
                        targetSyncKey = targetSk,
                        targetExportedName = idToExportedName[tid].orEmpty(),
                    )
                }
                else -> null
            }
        }

        val entries = ArrayList<ShareNodeMetaRecord>(nodes.size)
        var hasAnyNonDefault = false
        for (i in nodes.indices) {
            val node = nodes[i]
            val fp = fps[i]
            val sk = syncKeys[i]
            val isLocalClone = isCloneFlags[i]

            val parsedNodeTarget = node.parsedChainDialerNodeId()
            val parsedGroupTarget = node.parsedChainDialerGroupId()
            val chainDialer: ShareChainDialerRef? = when {
                parsedNodeTarget != null -> {
                    val targetSk = idToSyncKey[parsedNodeTarget]
                    if (targetSk != null) {
                        ShareChainDialerRef.Node(
                            targetSyncKey = targetSk,
                            targetExportedName = idToExportedName[parsedNodeTarget].orEmpty(),
                        )
                    } else {
                        null
                    }
                }
                parsedGroupTarget != null -> {
                    idToGroupName[parsedGroupTarget]?.let { ShareChainDialerRef.Group(groupName = it) }
                }
                else -> resolveLegacyDialerRef(node)
            }

            val trimmedRawName = node.name.trim()
            val rawName = if (trimmedRawName.isNotEmpty() && trimmedRawName != exportedNames[i]) {
                trimmedRawName
            } else {
                null
            }

            if (isLocalClone ||
                !sk.equals(fp, ignoreCase = true) ||
                chainDialer != null ||
                node.preaccelOverride != null ||
                node.entryDirectVerified ||
                rawName != null
            ) {
                hasAnyNonDefault = true
            }
            entries.add(
                ShareNodeMetaRecord(
                    index = i,
                    exportedName = exportedNames[i],
                    rawName = rawName,
                    fingerprint = fp,
                    syncKey = sk,
                    isLocalClone = isLocalClone,
                    chainDialer = chainDialer,
                    preaccelOverride = node.preaccelOverride,
                    entryDirectVerified = node.entryDirectVerified,
                )
            )
        }

        val bundle = if (hasAnyNonDefault) {
            ShareNodeMetaBundle(schema = NODE_META_SCHEMA_V1, entries = entries)
        } else {
            null
        }
        return Triple(bundle, idToSyncKey, idToFp)
    }

    private fun attachPreviewNodeMeta(
        rawNodes: List<ProxyNodeRecord>,
        nodeMetaBundle: ShareNodeMetaBundle,
        warnings: MutableList<String>,
    ): PreviewMetaAttachResult {
        val entries = nodeMetaBundle.entries
        val metaByIndex = HashMap<Int, Int>(entries.size)
        val metaByFpName = HashMap<Pair<String, String>, MutableList<Int>>(entries.size)
        for (pos in entries.indices) {
            val e = entries[pos]
            metaByIndex.putIfAbsent(e.index, pos)
            val fpKey = e.fingerprint.trim().lowercase()
            val expName = e.exportedName.trim()
            if (fpKey.isNotEmpty() && expName.isNotEmpty()) {
                metaByFpName.getOrPut(fpKey to expName) { ArrayList() }.add(pos)
            }
        }

        val consumedMeta = HashSet<Int>(entries.size)
        val usedNodeIds = HashSet<String>(rawNodes.size)
        val result = ArrayList<ProxyNodeRecord>(rawNodes.size)
        val effectiveEntries = ArrayList<ShareNodeMetaRecord>(entries.size)
        val rejectedSyncKeysLower = HashSet<String>()
        val rejectedFps = HashSet<String>()

        fun ensureUniquePreviewId(preferred: String): String {
            if (usedNodeIds.add(preferred)) return preferred
            var seq = 2
            while (true) {
                val cand = "$preferred-$seq"
                if (usedNodeIds.add(cand)) return cand
                seq++
            }
        }

        for ((idx, node) in rawNodes.withIndex()) {
            val nodeFp = node.fingerprint.trim().lowercase().ifBlank { NodeFingerprint.computeNodeFingerprint(node) }
            val nodeName = node.name.trim()

            val matchedPos: Int? = metaByIndex[idx]?.takeIf { pos ->
                if (pos in consumedMeta) return@takeIf false
                val e = entries[pos]
                val eFp = e.fingerprint.trim().lowercase()
                if (eFp.isNotEmpty() && eFp != nodeFp) return@takeIf false
                val eName = e.exportedName.trim()
                eName.isEmpty() || nodeName.isEmpty() || eName == nodeName
            } ?: metaByFpName[nodeFp to nodeName]?.firstOrNull { it !in consumedMeta }

            val meta = matchedPos?.let { pos ->
                consumedMeta.add(pos)
                entries[pos]
            }

            if (meta == null) {
                val uniqueId = ensureUniquePreviewId(node.id.ifBlank { "node-${nodeFp.take(16)}" })
                result.add(node.copy(id = uniqueId, fingerprint = nodeFp))
                continue
            }

            val rawSk = meta.syncKey.trim()
            val label = meta.exportedName.trim().ifEmpty { nodeName.ifEmpty { rawSk.ifEmpty { "Node-${idx + 1}" } } }

            // Hard reject contradictory sync roles before persistence
            if (isContradictorySyncRole(meta.isLocalClone, rawSk)) {
                warnings.add(
                    "同步条目「$label」的角色标记（is_local_clone=${meta.isLocalClone}）与 sync_key「$rawSk」语义矛盾，已在写前跳过并拒绝导入"
                )
                rejectedSyncKeysLower.add(rawSk.lowercase())
                rejectedFps.add(nodeFp)
                continue
            }

            val validSk = when {
                rawSk.isEmpty() -> null
                syncKeyMatchesFingerprint(rawSk, nodeFp) -> rawSk
                else -> {
                    warnings.add("节点「$label」的 sync_key 与实际物理指纹不一致，已忽略该同步键")
                    null
                }
            }

            val isClone = meta.isLocalClone
            val isDisambiguated = validSk != null && isDisambiguatedSyncKey(validSk)
            val restoredName = meta.rawName?.trim()?.takeIf { it.isNotEmpty() } ?: node.name
            val updatedRawJson = if (restoredName != node.name) {
                runCatching {
                    JSONObject(node.rawConfigJson).apply { put("name", restoredName) }.toString()
                }.getOrDefault(node.rawConfigJson)
            } else {
                node.rawConfigJson
            }

            val assignedCloneKey: String? = when {
                isClone || isDisambiguated -> {
                    validSk ?: "$nodeFp#clone:${shortSha256Hex("$idx|$restoredName", 12)}"
                }
                else -> null
            }
            val assignedSubId = if (isClone) LOCAL_CHAIN_CLONES_SUB_ID else node.subId
            val preferredId = if (assignedCloneKey != null) {
                "node-clone-${shortSha256Hex(assignedCloneKey, 12)}"
            } else {
                "node-${nodeFp.take(16)}"
            }
            val uniqueId = ensureUniquePreviewId(preferredId)

            val newNodeIndex = result.size
            result.add(
                node.copy(
                    id = uniqueId,
                    subId = assignedSubId,
                    name = restoredName,
                    rawConfigJson = updatedRawJson,
                    regionCode = if (restoredName != node.name) NodeFingerprint.detectRegionCode(restoredName) else node.regionCode,
                    multiplier = if (restoredName != node.name) NodeFingerprint.extractMultiplier(restoredName) else node.multiplier,
                    preaccelOverride = meta.preaccelOverride ?: node.preaccelOverride,
                    fingerprint = nodeFp,
                    cloneKey = assignedCloneKey,
                    entryDirectVerified = meta.entryDirectVerified || node.entryDirectVerified,
                )
            )
            effectiveEntries.add(
                meta.copy(
                    index = newNodeIndex,
                    fingerprint = nodeFp,
                    syncKey = assignedCloneKey ?: nodeFp,
                )
            )
        }

        // Report and drop any unpaired node_meta entries so they can NEVER mutate pre-existing inventory rows
        for (pos in entries.indices) {
            if (pos in consumedMeta) continue
            val entry = entries[pos]
            val sk = entry.syncKey.trim()
            val label = entry.exportedName.trim().ifEmpty { sk.ifEmpty { "条目 #${entry.index}" } }
            if (isContradictorySyncRole(entry.isLocalClone, sk)) {
                warnings.add(
                    "同步条目「$label」的角色标记（is_local_clone=${entry.isLocalClone}）与 sync_key「$sk」语义矛盾，已在写前跳过并拒绝导入"
                )
                rejectedSyncKeysLower.add(sk.lowercase())
                entry.fingerprint.trim().lowercase().takeIf { it.isNotEmpty() }?.let { rejectedFps.add(it) }
            } else {
                warnings.add("节点元数据条目「$label」未与本次导入节点配对，已忽略且不会修改既有节点")
            }
        }

        // Strip any chain dialer references targeting sync_keys rejected for role contradiction
        val sanitizedEntries = if (rejectedSyncKeysLower.isEmpty()) {
            effectiveEntries
        } else {
            effectiveEntries.map { entry ->
                val cd = entry.chainDialer
                if (cd is ShareChainDialerRef.Node &&
                    cd.targetSyncKey.trim().lowercase() in rejectedSyncKeysLower
                ) {
                    val label = entry.exportedName.trim().ifEmpty { entry.syncKey }
                    warnings.add(
                        "链式节点「$label」引用的前置同步键「${cd.targetSyncKey.trim()}」因角色矛盾已被拒绝，已跳过该链式绑定"
                    )
                    entry.copy(chainDialer = null)
                } else {
                    entry
                }
            }
        }

        val effectiveBundle = sanitizedEntries
            .takeIf { it.isNotEmpty() }
            ?.let { nodeMetaBundle.copy(entries = it) }

        return PreviewMetaAttachResult(
            nodes = result,
            effectiveNodeMetaBundle = effectiveBundle,
            rejectedSyncKeysLower = rejectedSyncKeysLower,
            rejectedFps = rejectedFps,
        )
    }

    private fun isDesktopProcessRule(rule: String): Boolean {
        val upper = rule.trim().uppercase()
        if (upper.startsWith("PROCESS-")) return true
        return upper.contains("(PROCESS-")
    }

    internal fun stripLegacyDialerProxyFromRawJson(rawJson: String): String {
        val trimmed = rawJson.trim()
        if (!trimmed.contains("dialer-proxy") && !trimmed.contains("dialer_proxy")) return rawJson
        return runCatching {
            val obj = JSONObject(trimmed)
            val removed1 = obj.remove("dialer-proxy") != null
            val removed2 = obj.remove("dialer_proxy") != null
            if (removed1 || removed2) obj.toString() else rawJson
        }.getOrDefault(rawJson)
    }

    fun serializeNodeMetaJson(bundle: ShareNodeMetaBundle): String {
        val arr = JSONArray()
        for (e in bundle.entries) {
            arr.put(
                JSONObject().apply {
                    put("index", e.index)
                    put("exported_name", e.exportedName)
                    if (!e.rawName.isNullOrBlank()) put("raw_name", e.rawName.trim())
                    put("fingerprint", e.fingerprint)
                    put("sync_key", e.syncKey)
                    if (e.isLocalClone) put("is_local_clone", true)
                    e.chainDialer?.let { cd ->
                        put(
                            "chain_dialer",
                            when (cd) {
                                is ShareChainDialerRef.Node -> JSONObject().apply {
                                    put("kind", "node")
                                    put("target_sync_key", cd.targetSyncKey)
                                    if (cd.targetExportedName.isNotBlank()) {
                                        put("target_exported_name", cd.targetExportedName)
                                    }
                                }
                                is ShareChainDialerRef.Group -> JSONObject().apply {
                                    put("kind", "group")
                                    put("group_name", cd.groupName)
                                }
                            }
                        )
                    }
                    if (e.preaccelOverride != null) put("preaccel_override", e.preaccelOverride)
                    if (e.entryDirectVerified) put("entry_direct_verified", true)
                }
            )
        }
        return JSONObject().apply {
            put("schema", bundle.schema.trim().ifEmpty { NODE_META_SCHEMA_V1 })
            put("entries", arr)
        }.toString(2)
    }

    fun parseNodeMetaJson(raw: String): ShareNodeMetaBundle {
        val root = JSONObject(raw.trim())
        val schema = root.optNullableString("schema") ?: NODE_META_SCHEMA_V1
        require(schema == NODE_META_SCHEMA_V1) { "不支持的 node_meta.json schema: $schema" }
        val arr = root.optJSONArray("entries") ?: JSONArray()
        val entries = ArrayList<ShareNodeMetaRecord>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val chainObj = o.optJSONObject("chain_dialer")
            val chainDialer: ShareChainDialerRef? = when (chainObj?.optNullableString("kind")?.lowercase()) {
                "node" -> {
                    val tsk = chainObj.optNullableString("target_sync_key").orEmpty()
                    val tname = chainObj.optNullableString("target_exported_name").orEmpty()
                    if (tsk.isNotEmpty() || tname.isNotEmpty()) {
                        ShareChainDialerRef.Node(targetSyncKey = tsk, targetExportedName = tname)
                    } else {
                        null
                    }
                }
                "group" -> {
                    val gname = chainObj.optNullableString("group_name").orEmpty()
                    if (gname.isNotEmpty()) ShareChainDialerRef.Group(groupName = gname) else null
                }
                else -> null
            }
            entries.add(
                ShareNodeMetaRecord(
                    index = if (o.isNull("index")) i else o.optInt("index", i),
                    exportedName = o.optNullableString("exported_name").orEmpty(),
                    rawName = o.optNullableString("raw_name"),
                    fingerprint = o.optNullableString("fingerprint").orEmpty(),
                    syncKey = o.optNullableString("sync_key").orEmpty(),
                    isLocalClone = o.optNullableBoolean("is_local_clone") ?: false,
                    chainDialer = chainDialer,
                    preaccelOverride = o.optNullableBoolean("preaccel_override"),
                    entryDirectVerified = o.optNullableBoolean("entry_direct_verified") ?: false,
                )
            )
        }
        return ShareNodeMetaBundle(schema = schema, entries = entries)
    }

    fun serializeSyncPrefsJson(prefs: ShareSyncPrefsBundle): String = JSONObject().apply {
        put("schema", prefs.schema.trim().ifEmpty { SYNC_PREFS_SCHEMA_V1 })
        prefs.preaccelEnabled?.let { put("preaccel_enabled", it) }
        prefs.preaccelSkip443Native?.let { put("preaccel_skip_443_native", it) }
        prefs.preaccelDispatchStrategy?.trim()?.takeIf { it.isNotEmpty() }?.let {
            put("preaccel_dispatch_strategy", it)
        }
        prefs.preaccelAutoFailover?.let { put("preaccel_auto_failover", it) }
        prefs.preaccelActiveRelayName?.trim()?.takeIf { it.isNotEmpty() }?.let {
            put("preaccel_active_relay_name", it)
        }
        if (prefs.campusDirectDomains.isNotEmpty()) {
            put("campus_direct_domains", JSONArray(prefs.campusDirectDomains))
        }
        if (prefs.globalPrependRules.isNotEmpty()) {
            put("global_prepend_rules", JSONArray(prefs.globalPrependRules))
        }
        if (prefs.globalAppendRules.isNotEmpty()) {
            put("global_append_rules", JSONArray(prefs.globalAppendRules))
        }
        prefs.blockQuicUdp443?.let { put("block_quic_udp_443", it) }
        prefs.domesticDirectEnabled?.let { put("domestic_direct_enabled", it) }
    }.toString(2)

    fun parseSyncPrefsJson(raw: String): ShareSyncPrefsBundle {
        val root = JSONObject(raw.trim())
        val schema = root.optNullableString("schema") ?: SYNC_PREFS_SCHEMA_V1
        require(schema == SYNC_PREFS_SCHEMA_V1) { "不支持的 sync_prefs.json schema: $schema" }
        return ShareSyncPrefsBundle(
            schema = schema,
            preaccelEnabled = root.optNullableBoolean("preaccel_enabled"),
            preaccelSkip443Native = root.optNullableBoolean("preaccel_skip_443_native"),
            preaccelDispatchStrategy = root.optNullableString("preaccel_dispatch_strategy"),
            preaccelAutoFailover = root.optNullableBoolean("preaccel_auto_failover"),
            preaccelActiveRelayName = root.optNullableString("preaccel_active_relay_name"),
            campusDirectDomains = jsonArrayToStringList(root.optJSONArray("campus_direct_domains")),
            globalPrependRules = jsonArrayToStringList(root.optJSONArray("global_prepend_rules")),
            globalAppendRules = jsonArrayToStringList(root.optJSONArray("global_append_rules")),
            blockQuicUdp443 = root.optNullableBoolean("block_quic_udp_443"),
            domesticDirectEnabled = root.optNullableBoolean("domestic_direct_enabled"),
        )
    }

    private fun serializeExportedNodesYaml(
        nodes: List<ProxyNodeRecord>,
        exportedNames: List<String> = computeExportedNodeNames(nodes),
    ): String {
        val proxiesList = ArrayList<Map<String, Any?>>(nodes.size)
        for ((idx, node) in nodes.withIndex()) {
            val uniqueName = exportedNames[idx]
            val map = LinkedHashMap<String, Any?>()
            val obj = runCatching { JSONObject(node.rawConfigJson) }.getOrNull()
            if (obj != null) {
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    if (k == "dialer-proxy" || k == "dialer_proxy") continue
                    map[k] = jsonToPlain(obj.opt(k))
                }
            }
            map["name"] = uniqueName
            map["type"] = NodeFingerprint.normalizeProtocol(node.protocol)
            map["server"] = node.server.trim()
            map["port"] = node.port
            proxiesList.add(map)
        }
        val opts = DumperOptions().apply {
            setDefaultFlowStyle(DumperOptions.FlowStyle.BLOCK)
            setPrettyFlow(true)
            setAllowUnicode(true)
        }
        return Yaml(opts).dump(mapOf("proxies" to proxiesList))
    }

    private fun serializeGroupsJson(
        groups: List<MultiGroupRecord>,
        idToFp: Map<String, String>,
        idToGroupName: Map<String, String>,
        activeGroupName: String?,
        routeMode: String?,
        idToSyncKey: Map<String, String> = emptyMap(),
        emitSyncKeys: Boolean = false,
    ): String {
        val arr = JSONArray()
        for (g in groups) {
            val seenFps = LinkedHashSet<String>()
            val memberFps = JSONArray()
            for (nid in g.memberNodeIds) {
                val fp = idToFp[nid] ?: continue
                if (seenFps.add(fp)) memberFps.put(fp)
            }

            val seenSyncKeys = LinkedHashSet<String>()
            val memberSyncKeysArr = JSONArray()
            var groupNeedsSyncKeys = emitSyncKeys
            for (nid in g.memberNodeIds) {
                val fp = idToFp[nid] ?: continue
                val sk = idToSyncKey[nid] ?: fp
                if (!sk.equals(fp, ignoreCase = true)) groupNeedsSyncKeys = true
                if (seenSyncKeys.add(sk)) memberSyncKeysArr.put(sk)
            }

            val activeFp = g.activeNodeId?.let { idToFp[it] }
            val activeSk = g.activeNodeId?.let { nid ->
                val fp = idToFp[nid] ?: return@let null
                val sk = idToSyncKey[nid] ?: fp
                if (!sk.equals(fp, ignoreCase = true)) groupNeedsSyncKeys = true
                sk
            }

            arr.put(
                JSONObject().apply {
                    put("name", g.name)
                    put("mode", g.mode)
                    put("match_rules", JSONArray(g.matchRules))
                    put("member_fingerprints", memberFps)
                    if (!g.dynamicFilterJson.isNullOrBlank()) {
                        put("dynamic_filter", runCatching { JSONObject(g.dynamicFilterJson) }.getOrNull() ?: JSONObject.NULL)
                    } else {
                        put("dynamic_filter", JSONObject.NULL)
                    }
                    put("primary_probe_id", g.primaryProbeId ?: JSONObject.NULL)
                    put("hard_gates", JSONArray(g.hardGates))
                    put("trigger_rules", runCatching { JSONArray(g.triggerRulesJson) }.getOrDefault(JSONArray()))
                    put("formula_expr", g.formulaExpr)
                    put("fallback_policy", g.fallbackPolicy)
                    put("fallback_pool_name", g.fallbackPoolId?.let { idToGroupName[it] } ?: JSONObject.NULL)
                    put("recover_probe_interval_sec", g.recoverProbeIntervalSec)
                    put("switch_mode", g.switchMode)
                    put("cooldown_sec", g.cooldownSec)
                    put("hysteresis_pct", g.hysteresisPct)
                    put("active_node_fingerprint", activeFp ?: JSONObject.NULL)
                    put("independent_routing", g.independentRouting)
                    if (groupNeedsSyncKeys) {
                        if (memberSyncKeysArr.length() > 0) {
                            put("member_sync_keys", memberSyncKeysArr)
                        }
                        if (!activeSk.isNullOrBlank()) {
                            put("active_node_sync_key", activeSk)
                        }
                    }
                }
            )
        }
        return JSONObject().apply {
            put("schema", GROUPS_SCHEMA_V1)
            put("active_group_name", activeGroupName ?: JSONObject.NULL)
            put("route_mode", routeMode ?: JSONObject.NULL)
            put("groups", arr)
        }.toString(2)
    }

    fun parseGroupsJson(raw: String): ShareGroupsDocument {
        val root = JSONObject(raw.trim())
        val schema = root.optString("schema", GROUPS_SCHEMA_V1).trim()
        require(schema == GROUPS_SCHEMA_V1) { "不支持的 groups.json schema: $schema" }
        val arr = root.optJSONArray("groups") ?: JSONArray()
        val list = ArrayList<ShareGroupRecord>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val name = o.optString("name", "").trim()
            if (name.isEmpty()) continue
            list.add(
                ShareGroupRecord(
                    name = name,
                    mode = o.optString("mode", "sticky_best"),
                    matchRules = jsonArrayToStringList(o.optJSONArray("match_rules")),
                    memberFingerprints = jsonArrayToStringList(o.optJSONArray("member_fingerprints")),
                    dynamicFilterJson = o.optJSONObject("dynamic_filter")?.toString(),
                    primaryProbeId = o.optNullableString("primary_probe_id"),
                    hardGates = jsonArrayToStringList(o.optJSONArray("hard_gates")),
                    triggerRulesJson = o.optJSONArray("trigger_rules")?.toString() ?: "[]",
                    formulaExpr = o.optString("formula_expr", MultiGroupRecord.DEFAULT_FORMULA_EXPR),
                    fallbackPolicy = o.optString("fallback_policy", "degrade_best_warn"),
                    fallbackPoolName = o.optNullableString("fallback_pool_name"),
                    recoverProbeIntervalSec = o.optLong("recover_probe_interval_sec", 120L),
                    switchMode = o.optString("switch_mode", "force_close_old"),
                    cooldownSec = o.optLong("cooldown_sec", 60L),
                    hysteresisPct = o.optDouble("hysteresis_pct", 20.0),
                    activeNodeFingerprint = o.optNullableString("active_node_fingerprint"),
                    independentRouting = o.optBoolean("independent_routing", false),
                    memberSyncKeys = jsonArrayToStringList(o.optJSONArray("member_sync_keys")),
                    activeNodeSyncKey = o.optNullableString("active_node_sync_key"),
                )
            )
        }
        return ShareGroupsDocument(
            schema = schema,
            activeGroupName = root.optNullableString("active_group_name"),
            routeMode = root.optNullableString("route_mode"),
            groups = list,
        )
    }

    private fun JSONObject.optNullableString(key: String): String? {
        if (!has(key) || isNull(key)) return null
        val s = optString(key, "").trim()
        return s.takeIf { it.isNotEmpty() }
    }

    private fun JSONObject.optNullableBoolean(key: String): Boolean? {
        if (!has(key) || isNull(key)) return null
        return when (val v = opt(key)) {
            is Boolean -> v
            is String -> when (v.trim().lowercase()) {
                "true" -> true
                "false" -> false
                else -> null
            }
            else -> null
        }
    }

    private fun jsonArrayToStringList(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        val out = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            if (arr.isNull(i)) continue
            val s = arr.optString(i, "").trim()
            if (s.isNotEmpty()) out.add(s)
        }
        return out
    }

    private fun mapToJsonObject(map: Map<*, *>): JSONObject {
        val obj = JSONObject()
        for ((k, v) in map) {
            val key = k?.toString() ?: continue
            obj.put(key, plainToJson(v))
        }
        return obj
    }

    private fun plainToJson(v: Any?): Any = when (v) {
        null -> JSONObject.NULL
        is Map<*, *> -> mapToJsonObject(v)
        is List<*> -> JSONArray().apply { v.forEach { put(plainToJson(it)) } }
        is Double -> if (v.isFinite()) v else JSONObject.NULL
        is Float -> if (v.isFinite()) v else JSONObject.NULL
        is Boolean, is Int, is Long, is String -> v
        else -> v.toString()
    }

    private fun jsonToPlain(v: Any?): Any? = when (v) {
        null, JSONObject.NULL -> null
        is JSONObject -> {
            val m = LinkedHashMap<String, Any?>()
            val keys = v.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                m[k] = jsonToPlain(v.opt(k))
            }
            m
        }
        is JSONArray -> {
            val list = ArrayList<Any?>(v.length())
            for (i in 0 until v.length()) list.add(jsonToPlain(v.opt(i)))
            list
        }
        else -> v
    }

    private fun makeUniqueName(base: String, used: MutableSet<String>): String {
        if (used.add(base)) return base
        var idx = 2
        while (true) {
            val candidate = "$base #$idx"
            if (used.add(candidate)) return candidate
            idx++
        }
    }

    private fun parseQueryParams(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (pair in rawQuery.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            if (eq > 0) {
                val k = urlDecode(pair.substring(0, eq), plusAsSpace = true)
                val v = urlDecode(pair.substring(eq + 1), plusAsSpace = true)
                out[k] = v
            }
        }
        return out
    }

    /**
     * Tolerant percent-decoder that decodes valid `%HH` UTF-8 byte runs while passing through
     * stray `%` characters, spaces, `|`, Emoji, and `[`/`]` untouched without throwing.
     */
    private fun urlDecode(raw: String, plusAsSpace: Boolean = false): String {
        if (raw.isEmpty()) return raw
        val out = StringBuilder(raw.length)
        val byteBuf = ByteArrayOutputStream()
        fun flushBytes() {
            if (byteBuf.size() > 0) {
                out.append(byteBuf.toByteArray().toString(Charsets.UTF_8))
                byteBuf.reset()
            }
        }
        var i = 0
        while (i < raw.length) {
            val ch = raw[i]
            if (ch == '%' && i + 2 < raw.length) {
                val hi = Character.digit(raw[i + 1], 16)
                val lo = Character.digit(raw[i + 2], 16)
                if (hi >= 0 && lo >= 0) {
                    byteBuf.write((hi shl 4) or lo)
                    i += 3
                    continue
                }
            }
            flushBytes()
            if (ch == '+' && plusAsSpace) {
                out.append(' ')
            } else {
                out.append(ch)
            }
            i++
        }
        flushBytes()
        return out.toString()
    }

    private fun decodeFlexibleBase64(input: String): ByteArray? {
        val cleaned = input.trim().filterNot { it.isWhitespace() }
        if (cleaned.isEmpty()) return null
        val padded = when (cleaned.length % 4) {
            2 -> "$cleaned=="
            3 -> "$cleaned="
            else -> cleaned
        }
        return runCatching { Base64.getDecoder().decode(padded) }.getOrNull()
            ?: runCatching { Base64.getUrlDecoder().decode(padded) }.getOrNull()
    }
}
