package io.github.jurybu.catcloud.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import io.github.jurybu.catcloud.ui.theme.SolarScheduleCalculator
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.util.UUID

/**
 * Detailed result of [AppDatabase.upsertNodesForSync] providing full mapping tables for
 * cross-device chain-proxy binding and clone-aware group synchronization.
 */
data class SyncNodesUpsertResult(
    val count: Int,
    val fpToNodeId: Map<String, String>,
    val syncKeyToNodeId: Map<String, String>,
    val nodeIdByIncomingIndex: Map<Int, String>,
)

/**
 * Single-writer SQLite store exclusively owned by the `:ui` process.
 *
 * The `:vpn` process NEVER opens this database; `:ui` atomically compiles `runtime_config.yaml`
 * (`0600`) and `vpn_boot_snapshot.json` (`0600`) for `:vpn` to read safely.
 */
class AppDatabase(private val appContext: Context) : SQLiteOpenHelper(
    appContext,
    DB_NAME,
    null,
    DB_VERSION,
) {

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS nodes (
                id TEXT PRIMARY KEY,
                sub_id TEXT NOT NULL,
                name TEXT NOT NULL,
                protocol TEXT NOT NULL,
                server TEXT NOT NULL,
                port INTEGER NOT NULL,
                raw_config_json TEXT NOT NULL,
                region_code TEXT NOT NULL,
                multiplier REAL NOT NULL,
                is_443_native INTEGER NOT NULL,
                preaccel_eligible INTEGER NOT NULL,
                preaccel_override INTEGER,
                tags_json TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                fingerprint TEXT NOT NULL,
                last_latency_ms INTEGER,
                last_down_mbps REAL,
                last_up_mbps REAL,
                windsurf_unlocked INTEGER,
                ip_clean INTEGER,
                ip_risk_level TEXT,
                ip_asn TEXT,
                chain_dialer_target TEXT,
                clone_key TEXT,
                entry_direct_verified INTEGER NOT NULL DEFAULT 0
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_nodes_fp ON nodes(fingerprint)")
        ensureCloneKeyIndexIfColumnExists(db)

        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS relays (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                provider TEXT NOT NULL,
                region TEXT NOT NULL,
                server TEXT NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                password TEXT NOT NULL,
                sni TEXT,
                skip_cert_verify INTEGER NOT NULL,
                priority INTEGER NOT NULL,
                expires_at TEXT,
                enabled INTEGER NOT NULL,
                last_probe_ms INTEGER,
                supports_ipv6 INTEGER NOT NULL DEFAULT 0
            )
            """.trimIndent()
        )

        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS groups (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                mode TEXT NOT NULL,
                match_rules_json TEXT NOT NULL,
                member_node_ids_json TEXT NOT NULL,
                dynamic_filter_json TEXT,
                primary_probe_id TEXT,
                hard_gates_json TEXT NOT NULL,
                trigger_rules_json TEXT NOT NULL,
                formula_expr TEXT NOT NULL,
                fallback_policy TEXT NOT NULL,
                fallback_pool_id TEXT,
                recover_probe_interval_sec INTEGER NOT NULL,
                switch_mode TEXT NOT NULL,
                cooldown_sec INTEGER NOT NULL,
                hysteresis_pct REAL NOT NULL,
                active_node_id TEXT,
                independent_routing INTEGER NOT NULL
            )
            """.trimIndent()
        )

        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS settings (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            )
            """.trimIndent()
        )

        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS relay_box (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                zip_fp TEXT NOT NULL,
                payload_bytes BLOB NOT NULL,
                size_bytes INTEGER NOT NULL,
                node_count INTEGER NOT NULL,
                relay_count INTEGER NOT NULL,
                group_count INTEGER NOT NULL
            )
            """.trimIndent()
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        onCreate(db)
        if (oldVersion < 2) {
            ensureColumnExists(db, "relays", "supports_ipv6", "INTEGER NOT NULL DEFAULT 0")
            ensureColumnExists(db, "nodes", "windsurf_unlocked", "INTEGER")
            ensureColumnExists(db, "nodes", "ip_clean", "INTEGER")
            ensureColumnExists(db, "nodes", "ip_risk_level", "TEXT")
            ensureColumnExists(db, "nodes", "ip_asn", "TEXT")
        }
        if (oldVersion < 3) {
            ensureColumnExists(db, "nodes", "chain_dialer_target", "TEXT")
            ensureColumnExists(db, "nodes", "clone_key", "TEXT")
            ensureColumnExists(db, "nodes", "entry_direct_verified", "INTEGER NOT NULL DEFAULT 0")
            ensureCloneKeyIndexIfColumnExists(db)
        }
    }

    private fun hasColumn(db: SQLiteDatabase, table: String, column: String): Boolean {
        db.rawQuery("PRAGMA table_info($table)", null).use { c ->
            val nameIdx = c.getColumnIndex("name")
            while (c.moveToNext()) {
                if (nameIdx >= 0 && c.getString(nameIdx).equals(column, ignoreCase = true)) {
                    return true
                }
            }
        }
        return false
    }

    private fun ensureColumnExists(db: SQLiteDatabase, table: String, column: String, definition: String) {
        if (!hasColumn(db, table, column)) {
            db.execSQL("ALTER TABLE $table ADD COLUMN $column $definition")
        }
    }

    private fun ensureCloneKeyIndexIfColumnExists(db: SQLiteDatabase) {
        if (hasColumn(db, "nodes", "clone_key")) {
            db.execSQL("CREATE INDEX IF NOT EXISTS idx_nodes_clone_key ON nodes(clone_key)")
        }
    }

    // ---- Nodes ----

    fun listNodes(): List<ProxyNodeRecord> = listNodesFromDb(readableDatabase)

    private fun listNodesFromDb(db: SQLiteDatabase): List<ProxyNodeRecord> {
        val out = ArrayList<ProxyNodeRecord>()
        db.rawQuery("SELECT * FROM nodes ORDER BY rowid ASC", null).use { c ->
            while (c.moveToNext()) {
                val overrideIdx = c.getColumnIndexOrThrow("preaccel_override")
                val latIdx = c.getColumnIndexOrThrow("last_latency_ms")
                val downIdx = c.getColumnIndexOrThrow("last_down_mbps")
                val upIdx = c.getColumnIndexOrThrow("last_up_mbps")
                val wsfIdx = c.getColumnIndex("windsurf_unlocked")
                val ipCleanIdx = c.getColumnIndex("ip_clean")
                val ipRiskIdx = c.getColumnIndex("ip_risk_level")
                val ipAsnIdx = c.getColumnIndex("ip_asn")
                val chainIdx = c.getColumnIndex("chain_dialer_target")
                val cloneKeyIdx = c.getColumnIndex("clone_key")
                val directVerifiedIdx = c.getColumnIndex("entry_direct_verified")
                out.add(
                    ProxyNodeRecord(
                        id = c.getString(c.getColumnIndexOrThrow("id")),
                        subId = c.getString(c.getColumnIndexOrThrow("sub_id")),
                        name = c.getString(c.getColumnIndexOrThrow("name")),
                        protocol = c.getString(c.getColumnIndexOrThrow("protocol")),
                        server = c.getString(c.getColumnIndexOrThrow("server")),
                        port = c.getInt(c.getColumnIndexOrThrow("port")),
                        rawConfigJson = c.getString(c.getColumnIndexOrThrow("raw_config_json")),
                        regionCode = c.getString(c.getColumnIndexOrThrow("region_code")),
                        multiplier = c.getDouble(c.getColumnIndexOrThrow("multiplier")),
                        is443Native = c.getInt(c.getColumnIndexOrThrow("is_443_native")) != 0,
                        preaccelEligible = c.getInt(c.getColumnIndexOrThrow("preaccel_eligible")) != 0,
                        preaccelOverride = if (c.isNull(overrideIdx)) null else c.getInt(overrideIdx) != 0,
                        tags = parseJsonStringList(c.getString(c.getColumnIndexOrThrow("tags_json"))),
                        enabled = c.getInt(c.getColumnIndexOrThrow("enabled")) != 0,
                        fingerprint = c.getString(c.getColumnIndexOrThrow("fingerprint")),
                        lastLatencyMs = if (c.isNull(latIdx)) null else c.getInt(latIdx),
                        lastDownMbps = if (c.isNull(downIdx)) null else c.getDouble(downIdx),
                        lastUpMbps = if (c.isNull(upIdx)) null else c.getDouble(upIdx),
                        windsurfUnlocked = if (wsfIdx < 0 || c.isNull(wsfIdx)) null else c.getInt(wsfIdx) != 0,
                        ipClean = if (ipCleanIdx < 0 || c.isNull(ipCleanIdx)) null else c.getInt(ipCleanIdx) != 0,
                        ipRiskLevel = if (ipRiskIdx < 0 || c.isNull(ipRiskIdx)) null else c.getString(ipRiskIdx),
                        ipAsn = if (ipAsnIdx < 0 || c.isNull(ipAsnIdx)) null else c.getString(ipAsnIdx),
                        chainDialerTarget = if (chainIdx < 0 || c.isNull(chainIdx)) null else c.getString(chainIdx)?.trim()?.takeIf { it.isNotEmpty() },
                        cloneKey = if (cloneKeyIdx < 0 || c.isNull(cloneKeyIdx)) null else c.getString(cloneKeyIdx)?.trim()?.takeIf { it.isNotEmpty() },
                        entryDirectVerified = directVerifiedIdx >= 0 && !c.isNull(directVerifiedIdx) && c.getInt(directVerifiedIdx) != 0,
                    )
                )
            }
        }
        return out
    }

    /**
     * Upsert nodes deduplicated by `catcloud-node-fp-v1` fingerprint while keeping chain-proxy
     * clones and disambiguated variants strictly isolated from ordinary nodes and from each other.
     * Preserves existing node IDs and local probe metrics. Returns `(count, fpToNodeId)`.
     */
    fun upsertNodesDedup(incoming: List<ProxyNodeRecord>): Pair<Int, Map<String, String>> {
        val result = upsertNodesForSync(incoming)
        return result.count to result.fpToNodeId
    }

    /**
     * Clone-aware transactional upsert returning full fingerprint, sync-key, and incoming-index
     * ID maps for cross-device chain-proxy synchronization.
     *
     * Isolation guarantees:
     * - Ordinary nodes (`!isLocalChainClone() && cloneKey.isNullOrBlank()`) match ONLY existing
     *   ordinary non-clone rows by physical fingerprint, preserving local probe metrics, `enabled`,
     *   `preaccelOverride`, and existing `chainDialerTarget` / `entryDirectVerified` when omitted.
     * - Nodes carrying a disambiguated `cloneKey` or `isLocalChainClone()` match strictly by
     *   `cloneKey`, then immutable `#id-`/`#var-` hash lookup, then `(fp, name)` inside
     *   [LOCAL_CHAIN_CLONES_SUB_ID] (never matching rows bound to a different `cloneKey`, and
     *   NEVER swallowing an ordinary node).
     */
    fun upsertNodesForSync(incoming: List<ProxyNodeRecord>): SyncNodesUpsertResult {
        // Pre-scan incoming batch for duplicate disambiguated cloneKeys (#id- / #var- / #clone:)
        val incomingDisambKeyCounts = HashMap<String, Int>()
        for (raw in incoming) {
            val rawCleanKey = raw.cloneKey?.trim()?.takeIf { it.isNotEmpty() } ?: continue
            if (ShareBundleCodec.isDisambiguatedSyncKey(rawCleanKey)) {
                val lower = rawCleanKey.lowercase()
                incomingDisambKeyCounts[lower] = (incomingDisambKeyCounts[lower] ?: 0) + 1
            }
        }
        val duplicateDisambKeysLower = incomingDisambKeyCounts
            .filterValues { it >= 2 }
            .keys

        val db = writableDatabase
        var insertedOrUpdated = 0
        val fpToNodeId = LinkedHashMap<String, String>()
        val syncKeyToNodeId = LinkedHashMap<String, String>()
        val nodeIdByIncomingIndex = LinkedHashMap<Int, String>(incoming.size)

        db.beginTransaction()
        try {
            val existing = listNodesFromDb(db)
            val occupiedIds = HashSet<String>(existing.size + incoming.size)
            val allExistingNodes = ArrayList<ProxyNodeRecord>(existing.size + incoming.size)
            val existingById = HashMap<String, ProxyNodeRecord>(existing.size)
            val regularFpToExisting = HashMap<String, ProxyNodeRecord>(existing.size)
            val cloneKeyToExisting = HashMap<String, ProxyNodeRecord>()
            val cloneFpNameToExisting = HashMap<Pair<String, String>, MutableList<ProxyNodeRecord>>()
            val claimedCloneIds = HashSet<String>()

            for (n in existing) {
                val fp = n.fingerprint.trim().lowercase().ifBlank { NodeFingerprint.computeNodeFingerprint(n) }
                val normalizedExisting = if (n.fingerprint == fp) n else n.copy(fingerprint = fp)
                occupiedIds.add(normalizedExisting.id)
                allExistingNodes.add(normalizedExisting)
                existingById[normalizedExisting.id] = normalizedExisting
                val cleanKey = normalizedExisting.cloneKey?.trim()?.takeIf { it.isNotEmpty() }
                val hasDisambKey = isDisambiguatedCloneKey(cleanKey, fp)
                if (cleanKey != null && ShareBundleCodec.syncKeyMatchesFingerprint(cleanKey, fp)) {
                    val cleanKeyLower = cleanKey.lowercase()
                    cloneKeyToExisting[cleanKeyLower] = normalizedExisting
                    if (cleanKeyLower !in duplicateDisambKeysLower) {
                        syncKeyToNodeId[cleanKey] = normalizedExisting.id
                    }
                }
                if (normalizedExisting.subId == LOCAL_CHAIN_CLONES_SUB_ID) {
                    cloneFpNameToExisting
                        .getOrPut(fp to normalizedExisting.name.trim()) { ArrayList() }
                        .add(normalizedExisting)
                }
                if (!normalizedExisting.isLocalChainClone() && !hasDisambKey) {
                    regularFpToExisting[fp] = normalizedExisting
                    fpToNodeId[fp] = normalizedExisting.id
                    syncKeyToNodeId[fp] = normalizedExisting.id
                } else {
                    fpToNodeId.putIfAbsent(fp, normalizedExisting.id)
                }
            }

            for ((idx, raw) in incoming.withIndex()) {
                val fp = raw.fingerprint.trim().lowercase().ifBlank { NodeFingerprint.computeNodeFingerprint(raw) }
                val rawCleanKey = raw.cloneKey?.trim()?.takeIf { it.isNotEmpty() }
                if (rawCleanKey != null &&
                    ShareBundleCodec.isDisambiguatedSyncKey(rawCleanKey) &&
                    rawCleanKey.lowercase() in duplicateDisambKeysLower
                ) {
                    continue
                }
                val hasDisambKey = isDisambiguatedCloneKey(rawCleanKey, fp)
                val isCloneOrVariant = raw.isLocalChainClone() || hasDisambKey

                val finalNode: ProxyNodeRecord = if (!isCloneOrVariant) {
                    val prev = regularFpToExisting[fp]
                    val incomingChain = raw.chainDialerTarget?.trim()?.takeIf { it.isNotEmpty() }
                    if (prev != null) {
                        raw.copy(
                            id = prev.id,
                            fingerprint = fp,
                            enabled = prev.enabled,
                            preaccelOverride = raw.preaccelOverride ?: prev.preaccelOverride,
                            chainDialerTarget = incomingChain ?: prev.chainDialerTarget,
                            cloneKey = prev.cloneKey,
                            entryDirectVerified = raw.entryDirectVerified || prev.entryDirectVerified,
                            lastLatencyMs = prev.lastLatencyMs,
                            lastDownMbps = prev.lastDownMbps,
                            lastUpMbps = prev.lastUpMbps,
                            windsurfUnlocked = prev.windsurfUnlocked,
                            ipClean = prev.ipClean,
                            ipRiskLevel = prev.ipRiskLevel,
                            ipAsn = prev.ipAsn,
                        )
                    } else {
                        val chosenId = if (raw.id.isNotBlank() && !occupiedIds.contains(raw.id)) {
                            raw.id
                        } else {
                            allocateUniqueNodeId("node-${fp.take(12)}", occupiedIds)
                        }
                        raw.copy(
                            id = chosenId,
                            fingerprint = fp,
                            chainDialerTarget = incomingChain,
                            cloneKey = null,
                        )
                    }
                } else {
                    val effectiveCloneKey = rawCleanKey?.takeIf {
                        ShareBundleCodec.syncKeyMatchesFingerprint(it, fp)
                    }
                    val rawIsCloneRole = raw.isLocalChainClone()
                    var prev: ProxyNodeRecord? = null

                    // 1. Exact cloneKey match (isolated from ordinary nodes, other cloneKeys, and opposite role)
                    if (effectiveCloneKey != null) {
                        val hit = cloneKeyToExisting[effectiveCloneKey.lowercase()]
                        if (hit != null &&
                            hit.id !in claimedCloneIds &&
                            hit.fingerprint.equals(fp, ignoreCase = true)
                        ) {
                            val hitIsCloneRole = hit.subId == LOCAL_CHAIN_CLONES_SUB_ID || hit.isLocalChainClone()
                            if (rawIsCloneRole == hitIsCloneRole) {
                                prev = hit
                            }
                        }
                    }

                    // 2. Immutable #id- / #var- hash match for stable A -> B -> A roundtrips
                    if (prev == null && effectiveCloneKey != null) {
                        val parsedImm = ShareBundleCodec.parseImmutableSyncKey(effectiveCloneKey)
                        if (parsedImm != null) {
                            prev = findUniqueImmutableExistingMatch(
                                candidates = allExistingNodes,
                                baseFp = parsedImm.baseFp,
                                idHex = parsedImm.idHex,
                                preferCloneSub = parsedImm.isCloneId,
                                effectiveCloneKey = effectiveCloneKey,
                                claimedIds = claimedCloneIds,
                            )
                        }
                    }

                    // 3. Fallback for LOCAL_CHAIN_CLONES_SUB_ID by (fp, name), strictly refusing
                    //    ordinary rows and refusing rows already bound to a different cloneKey.
                    if (prev == null && raw.subId == LOCAL_CHAIN_CLONES_SUB_ID) {
                        val byFpName = cloneFpNameToExisting[fp to raw.name.trim()]
                        if (byFpName != null) {
                            prev = byFpName.firstOrNull { cand ->
                                if (cand.id in claimedCloneIds) return@firstOrNull false
                                val candKey = cand.cloneKey?.trim()?.takeIf { it.isNotEmpty() }
                                candKey == null || (effectiveCloneKey != null && candKey.equals(effectiveCloneKey, ignoreCase = true))
                            }
                        }
                    }

                    val matchedPrev = prev
                    val incomingChain = raw.chainDialerTarget?.trim()?.takeIf { it.isNotEmpty() }
                    val targetSubId = when {
                        raw.isLocalChainClone() -> LOCAL_CHAIN_CLONES_SUB_ID
                        matchedPrev != null && matchedPrev.subId != LOCAL_CHAIN_CLONES_SUB_ID -> matchedPrev.subId
                        else -> raw.subId
                    }
                    if (matchedPrev != null) {
                        raw.copy(
                            id = matchedPrev.id,
                            subId = targetSubId,
                            fingerprint = fp,
                            enabled = matchedPrev.enabled,
                            preaccelOverride = raw.preaccelOverride ?: matchedPrev.preaccelOverride,
                            chainDialerTarget = incomingChain ?: matchedPrev.chainDialerTarget,
                            cloneKey = effectiveCloneKey ?: matchedPrev.cloneKey,
                            entryDirectVerified = raw.entryDirectVerified || matchedPrev.entryDirectVerified,
                            lastLatencyMs = matchedPrev.lastLatencyMs,
                            lastDownMbps = matchedPrev.lastDownMbps,
                            lastUpMbps = matchedPrev.lastUpMbps,
                            windsurfUnlocked = matchedPrev.windsurfUnlocked,
                            ipClean = matchedPrev.ipClean,
                            ipRiskLevel = matchedPrev.ipRiskLevel,
                            ipAsn = matchedPrev.ipAsn,
                        )
                    } else {
                        val chosenId = if (raw.id.isNotBlank() && !occupiedIds.contains(raw.id)) {
                            raw.id
                        } else {
                            allocateUniqueNodeId("node-clone", occupiedIds)
                        }
                        raw.copy(
                            id = chosenId,
                            subId = targetSubId,
                            fingerprint = fp,
                            chainDialerTarget = incomingChain,
                            cloneKey = effectiveCloneKey,
                        )
                    }
                }

                db.insertWithOnConflict("nodes", null, nodeToContentValues(finalNode), SQLiteDatabase.CONFLICT_REPLACE)
                occupiedIds.add(finalNode.id)
                val oldSnapshot = existingById.put(finalNode.id, finalNode)
                if (oldSnapshot != null) {
                    val idxExisting = allExistingNodes.indexOfFirst { it.id == finalNode.id }
                    if (idxExisting >= 0) allExistingNodes[idxExisting] = finalNode else allExistingNodes.add(finalNode)
                    if (oldSnapshot.subId == LOCAL_CHAIN_CLONES_SUB_ID) {
                        cloneFpNameToExisting[oldSnapshot.fingerprint to oldSnapshot.name.trim()]
                            ?.removeAll { it.id == finalNode.id }
                    }
                } else {
                    allExistingNodes.add(finalNode)
                }

                if (!isCloneOrVariant) {
                    regularFpToExisting[fp] = finalNode
                    fpToNodeId[fp] = finalNode.id
                    syncKeyToNodeId[fp] = finalNode.id
                } else {
                    claimedCloneIds.add(finalNode.id)
                    finalNode.cloneKey?.trim()?.takeIf { it.isNotEmpty() }?.let { key ->
                        val keyLower = key.lowercase()
                        cloneKeyToExisting[keyLower] = finalNode
                        if (keyLower !in duplicateDisambKeysLower) {
                            syncKeyToNodeId[key] = finalNode.id
                        }
                    }
                    if (finalNode.subId == LOCAL_CHAIN_CLONES_SUB_ID) {
                        val bucket = cloneFpNameToExisting.getOrPut(fp to finalNode.name.trim()) { ArrayList() }
                        bucket.removeAll { it.id == finalNode.id }
                        bucket.add(finalNode)
                    }
                    fpToNodeId.putIfAbsent(fp, finalNode.id)
                }

                nodeIdByIncomingIndex[idx] = finalNode.id
                insertedOrUpdated++
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }

        return SyncNodesUpsertResult(
            count = insertedOrUpdated,
            fpToNodeId = fpToNodeId,
            syncKeyToNodeId = syncKeyToNodeId,
            nodeIdByIncomingIndex = nodeIdByIncomingIndex,
        )
    }

    fun upsertSingleNode(node: ProxyNodeRecord) {
        val fp = node.fingerprint.trim().lowercase().ifBlank { NodeFingerprint.computeNodeFingerprint(node) }
        val finalNode = node.copy(
            fingerprint = fp,
            chainDialerTarget = node.chainDialerTarget?.trim()?.takeIf { it.isNotEmpty() },
            cloneKey = node.cloneKey?.trim()?.takeIf { it.isNotEmpty() },
        )
        writableDatabase.insertWithOnConflict("nodes", null, nodeToContentValues(finalNode), SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun updateNodeChainDialer(nodeId: String, chainDialerTarget: String?) {
        val cleanId = nodeId.trim()
        if (cleanId.isEmpty()) return
        val cleanTarget = chainDialerTarget?.trim()?.takeIf { it.isNotEmpty() }
        val cv = ContentValues().apply {
            if (cleanTarget != null) put("chain_dialer_target", cleanTarget) else putNull("chain_dialer_target")
        }
        writableDatabase.update("nodes", cv, "id = ?", arrayOf(cleanId))
    }

    /**
     * Atomically delete [nodeId] and cascade-clean all surviving references:
     * 1. Clears `chain_dialer_target` on any other node pointing to `"node:<nodeId>"`.
     * 2. Removes [nodeId] from every group's `member_node_ids_json` and resets `active_node_id`
     *    if it pointed to [nodeId].
     *
     * @return count of surviving nodes whose `chain_dialer_target` reference was cleared.
     */
    fun deleteNodeWithChainCleanup(nodeId: String): Int {
        val cleanId = nodeId.trim()
        if (cleanId.isEmpty()) return 0
        val db = writableDatabase
        var clearedChainCount = 0
        db.beginTransaction()
        try {
            val deleted = db.delete("nodes", "id = ?", arrayOf(cleanId))
            if (deleted > 0) {
                val encodedTarget = ProxyNodeRecord.encodeNodeChainTarget(cleanId)
                val affectedDownstreams = ArrayList<Pair<String, String>>()
                db.rawQuery(
                    "SELECT id, raw_config_json FROM nodes WHERE chain_dialer_target = ?",
                    arrayOf(encodedTarget),
                ).use { c ->
                    while (c.moveToNext()) {
                        affectedDownstreams.add(c.getString(0) to c.getString(1))
                    }
                }
                for ((downId, rawJson) in affectedDownstreams) {
                    val strippedRaw = ShareBundleCodec.stripLegacyDialerProxyFromRawJson(rawJson)
                    val clearCv = ContentValues().apply {
                        put("chain_dialer_target", CHAIN_DIALER_CLEARED_SENTINEL)
                        if (strippedRaw != rawJson) {
                            put("raw_config_json", strippedRaw)
                        }
                    }
                    clearedChainCount += db.update("nodes", clearCv, "id = ?", arrayOf(downId))
                }

                val groupUpdates = ArrayList<Triple<String, List<String>, String?>>()
                db.rawQuery("SELECT id, member_node_ids_json, active_node_id FROM groups", null).use { c ->
                    while (c.moveToNext()) {
                        val gid = c.getString(0)
                        val members = parseJsonStringList(c.getString(1))
                        val active = if (c.isNull(2)) null else c.getString(2)?.trim()?.takeIf { it.isNotEmpty() }
                        val hasMember = members.any { it == cleanId }
                        val hasActive = active == cleanId
                        if (hasMember || hasActive) {
                            val nextMembers = members.filterNot { it == cleanId }
                            val nextActive = if (hasActive) nextMembers.firstOrNull() else active
                            groupUpdates.add(Triple(gid, nextMembers, nextActive))
                        }
                    }
                }
                for ((gid, nextMembers, nextActive) in groupUpdates) {
                    val gcv = ContentValues().apply {
                        put("member_node_ids_json", JSONArray(nextMembers).toString())
                        if (nextActive != null) put("active_node_id", nextActive) else putNull("active_node_id")
                    }
                    db.update("groups", gcv, "id = ?", arrayOf(gid))
                }
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return clearedChainCount
    }

    private fun isDisambiguatedCloneKey(cloneKey: String?, fp: String): Boolean {
        val clean = cloneKey?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        return ShareBundleCodec.isDisambiguatedSyncKey(clean) || !clean.equals(fp, ignoreCase = true)
    }

    private fun allocateUniqueNodeId(prefix: String, occupiedIds: MutableSet<String>): String {
        while (true) {
            val cand = "$prefix-${UUID.randomUUID().toString().replace("-", "").take(12)}"
            if (occupiedIds.add(cand)) return cand
        }
    }

    private fun findUniqueImmutableExistingMatch(
        candidates: List<ProxyNodeRecord>,
        baseFp: String,
        idHex: String,
        preferCloneSub: Boolean,
        effectiveCloneKey: String,
        claimedIds: Set<String>,
    ): ProxyNodeRecord? {
        val matched = ArrayList<ProxyNodeRecord>()
        for (cand in candidates) {
            val nid = cand.id.trim()
            if (nid.isEmpty() || nid in claimedIds) continue
            val candKey = cand.cloneKey?.trim()?.takeIf { it.isNotEmpty() }
            if (candKey != null && !candKey.equals(effectiveCloneKey, ignoreCase = true)) continue
            if (!cand.fingerprint.equals(baseFp, ignoreCase = true)) continue
            if (!ShareBundleCodec.shortSha256Hex(nid, idHex.length).equals(idHex, ignoreCase = true)) continue
            val isCloneSub = cand.subId == LOCAL_CHAIN_CLONES_SUB_ID
            if (isCloneSub != preferCloneSub) continue
            matched.add(cand)
        }
        return if (matched.size == 1) matched[0] else null
    }

    fun updateNodeMetrics(
        nodeId: String,
        latencyMs: Int?,
        downMbps: Double? = null,
        upMbps: Double? = null,
        clearLatency: Boolean = false,
    ) {
        val cv = ContentValues()
        if (latencyMs != null) {
            cv.put("last_latency_ms", latencyMs)
        } else if (clearLatency) {
            cv.putNull("last_latency_ms")
        }
        if (downMbps != null) cv.put("last_down_mbps", downMbps)
        if (upMbps != null) cv.put("last_up_mbps", upMbps)
        if (cv.size() > 0) {
            writableDatabase.update("nodes", cv, "id = ?", arrayOf(nodeId))
        }
    }

    fun updateNodePurityMetrics(
        nodeId: String,
        windsurfUnlocked: Boolean?,
        ipClean: Boolean?,
        ipRiskLevel: String?,
        ipAsn: String?,
    ) {
        val cv = ContentValues()
        if (windsurfUnlocked != null) cv.put("windsurf_unlocked", if (windsurfUnlocked) 1 else 0) else cv.putNull("windsurf_unlocked")
        if (ipClean != null) cv.put("ip_clean", if (ipClean) 1 else 0) else cv.putNull("ip_clean")
        if (!ipRiskLevel.isNullOrBlank()) cv.put("ip_risk_level", ipRiskLevel.trim()) else cv.putNull("ip_risk_level")
        if (!ipAsn.isNullOrBlank()) cv.put("ip_asn", ipAsn.trim()) else cv.putNull("ip_asn")
        writableDatabase.update("nodes", cv, "id = ?", arrayOf(nodeId))
    }

    fun deleteNode(nodeId: String) {
        deleteNodeWithChainCleanup(nodeId)
    }

    fun clearAllNodes() {
        writableDatabase.delete("nodes", null, null)
    }

    // ---- Relays ----

    fun listRelays(): List<PreAccelRelayRecord> {
        val out = ArrayList<PreAccelRelayRecord>()
        readableDatabase.rawQuery("SELECT * FROM relays ORDER BY priority ASC, id ASC", null).use { c ->
            while (c.moveToNext()) {
                val sniIdx = c.getColumnIndexOrThrow("sni")
                val expIdx = c.getColumnIndexOrThrow("expires_at")
                val probeIdx = c.getColumnIndexOrThrow("last_probe_ms")
                val ipv6Idx = c.getColumnIndex("supports_ipv6")
                out.add(
                    PreAccelRelayRecord(
                        id = c.getString(c.getColumnIndexOrThrow("id")),
                        name = c.getString(c.getColumnIndexOrThrow("name")),
                        provider = c.getString(c.getColumnIndexOrThrow("provider")),
                        region = c.getString(c.getColumnIndexOrThrow("region")),
                        server = c.getString(c.getColumnIndexOrThrow("server")),
                        port = c.getInt(c.getColumnIndexOrThrow("port")),
                        protocol = c.getString(c.getColumnIndexOrThrow("protocol")),
                        password = c.getString(c.getColumnIndexOrThrow("password")),
                        sni = if (c.isNull(sniIdx)) null else c.getString(sniIdx),
                        skipCertVerify = c.getInt(c.getColumnIndexOrThrow("skip_cert_verify")) != 0,
                        priority = c.getInt(c.getColumnIndexOrThrow("priority")),
                        expiresAt = if (c.isNull(expIdx)) null else c.getString(expIdx),
                        enabled = c.getInt(c.getColumnIndexOrThrow("enabled")) != 0,
                        lastProbeMs = if (c.isNull(probeIdx)) null else c.getInt(probeIdx),
                        supportsIpv6 = ipv6Idx >= 0 && !c.isNull(ipv6Idx) && c.getInt(ipv6Idx) != 0,
                    )
                )
            }
        }
        return out
    }

    fun upsertRelaysDedup(incoming: List<PreAccelRelayRecord>): Int {
        val existing = listRelays()
        val fpToPrev = HashMap<Triple<String, String, Int>, PreAccelRelayRecord>()
        for (r in existing) {
            fpToPrev[NodeFingerprint.relayDedupFingerprint(r)] = r
        }
        val db = writableDatabase
        var count = 0
        db.beginTransaction()
        try {
            for (r in incoming) {
                val fp = NodeFingerprint.relayDedupFingerprint(r)
                val prev = fpToPrev[fp]
                val finalRelay = if (prev != null) {
                    r.copy(
                        id = prev.id,
                        lastProbeMs = r.lastProbeMs ?: prev.lastProbeMs,
                    )
                } else {
                    r
                }
                db.insertWithOnConflict("relays", null, relayToContentValues(finalRelay), SQLiteDatabase.CONFLICT_REPLACE)
                fpToPrev[fp] = finalRelay
                count++
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return count
    }

    fun updateRelayLatency(relayId: String, latencyMs: Int?) {
        val cv = ContentValues()
        if (latencyMs != null) cv.put("last_probe_ms", latencyMs) else cv.putNull("last_probe_ms")
        writableDatabase.update("relays", cv, "id = ?", arrayOf(relayId))
    }

    fun deleteRelay(relayId: String) {
        writableDatabase.delete("relays", "id = ?", arrayOf(relayId))
    }

    // ---- Groups ----

    fun listGroups(): List<MultiGroupRecord> {
        val out = ArrayList<MultiGroupRecord>()
        readableDatabase.rawQuery("SELECT * FROM groups ORDER BY rowid ASC", null).use { c ->
            while (c.moveToNext()) {
                val dfIdx = c.getColumnIndexOrThrow("dynamic_filter_json")
                val ppIdx = c.getColumnIndexOrThrow("primary_probe_id")
                val fbIdx = c.getColumnIndexOrThrow("fallback_pool_id")
                val actIdx = c.getColumnIndexOrThrow("active_node_id")
                out.add(
                    MultiGroupRecord(
                        id = c.getString(c.getColumnIndexOrThrow("id")),
                        name = c.getString(c.getColumnIndexOrThrow("name")),
                        mode = c.getString(c.getColumnIndexOrThrow("mode")),
                        matchRules = parseJsonStringList(c.getString(c.getColumnIndexOrThrow("match_rules_json"))),
                        memberNodeIds = parseJsonStringList(c.getString(c.getColumnIndexOrThrow("member_node_ids_json"))),
                        dynamicFilterJson = if (c.isNull(dfIdx)) null else c.getString(dfIdx),
                        primaryProbeId = if (c.isNull(ppIdx)) null else c.getString(ppIdx),
                        hardGates = parseJsonStringList(c.getString(c.getColumnIndexOrThrow("hard_gates_json"))),
                        triggerRulesJson = c.getString(c.getColumnIndexOrThrow("trigger_rules_json")),
                        formulaExpr = c.getString(c.getColumnIndexOrThrow("formula_expr")),
                        fallbackPolicy = c.getString(c.getColumnIndexOrThrow("fallback_policy")),
                        fallbackPoolId = if (c.isNull(fbIdx)) null else c.getString(fbIdx),
                        recoverProbeIntervalSec = c.getLong(c.getColumnIndexOrThrow("recover_probe_interval_sec")),
                        switchMode = c.getString(c.getColumnIndexOrThrow("switch_mode")),
                        cooldownSec = c.getLong(c.getColumnIndexOrThrow("cooldown_sec")),
                        hysteresisPct = c.getDouble(c.getColumnIndexOrThrow("hysteresis_pct")),
                        activeNodeId = if (c.isNull(actIdx)) null else c.getString(actIdx),
                        independentRouting = c.getInt(c.getColumnIndexOrThrow("independent_routing")) != 0,
                    )
                )
            }
        }
        return out
    }

    fun replaceAllGroups(groups: List<MultiGroupRecord>) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            db.delete("groups", null, null)
            for (g in groups) {
                db.insertWithOnConflict("groups", null, groupToContentValues(g), SQLiteDatabase.CONFLICT_REPLACE)
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    /**
     * Atomically deletes a multi-group while clearing any node chain references (`group:<id>`)
     * and other groups' `fallback_pool_id` references pointing to the removed group.
     *
     * @return pair of `(clearedChainNodes, clearedFallbackGroups)`.
     */
    fun deleteGroupWithChainCleanup(groupId: String): Pair<Int, Int> {
        val cleanId = groupId.trim()
        if (cleanId.isEmpty()) return 0 to 0
        val db = writableDatabase
        var clearedChainNodes = 0
        var clearedFallbackGroups = 0
        db.beginTransaction()
        try {
            val deleted = db.delete("groups", "id = ?", arrayOf(cleanId))
            if (deleted > 0) {
                val encodedTarget = ProxyNodeRecord.encodeGroupChainTarget(cleanId)
                val affectedDownstreams = ArrayList<Pair<String, String>>()
                db.rawQuery(
                    "SELECT id, raw_config_json FROM nodes WHERE chain_dialer_target = ?",
                    arrayOf(encodedTarget),
                ).use { c ->
                    while (c.moveToNext()) {
                        affectedDownstreams.add(c.getString(0) to c.getString(1))
                    }
                }
                for ((downId, rawJson) in affectedDownstreams) {
                    val strippedRaw = ShareBundleCodec.stripLegacyDialerProxyFromRawJson(rawJson)
                    val clearCv = ContentValues().apply {
                        put("chain_dialer_target", CHAIN_DIALER_CLEARED_SENTINEL)
                        if (strippedRaw != rawJson) {
                            put("raw_config_json", strippedRaw)
                        }
                    }
                    clearedChainNodes += db.update("nodes", clearCv, "id = ?", arrayOf(downId))
                }

                val fbCv = ContentValues().apply { putNull("fallback_pool_id") }
                clearedFallbackGroups = db.update("groups", fbCv, "fallback_pool_id = ?", arrayOf(cleanId))
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return clearedChainNodes to clearedFallbackGroups
    }

    fun updateGroupActiveNode(groupId: String, nodeId: String?) {
        val cleanGroupId = groupId.trim()
        if (cleanGroupId.isEmpty()) return
        val cv = ContentValues().apply {
            if (nodeId.isNullOrBlank()) {
                putNull("active_node_id")
            } else {
                put("active_node_id", nodeId.trim())
            }
        }
        writableDatabase.update("groups", cv, "id = ?", arrayOf(cleanGroupId))
    }

    // ---- Settings ----

    fun loadSettings(): AppSettings {
        val jsonStr = readableDatabase.rawQuery(
            "SELECT v FROM settings WHERE k = ?",
            arrayOf(SETTINGS_KEY),
        ).use { c -> if (c.moveToFirst()) c.getString(0) else null }
        return parseSettingsJson(jsonStr)
    }

    fun saveSettings(s: AppSettings) {
        val o = encodeSettingsJson(s)
        val cv = ContentValues().apply {
            put("k", SETTINGS_KEY)
            put("v", o.toString())
        }
        writableDatabase.insertWithOnConflict("settings", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    // ---- Portable Encrypted Relay Box (max 3 items, <= 4 MiB each, 7-day auto-expiry) ----

    fun pruneExpiredRelayBox(nowMs: Long = System.currentTimeMillis()) {
        writableDatabase.delete("relay_box", "expires_at_ms <= ?", arrayOf(nowMs.toString()))
    }

    fun listRelayBoxItems(nowMs: Long = System.currentTimeMillis()): List<RelayBoxItem> {
        pruneExpiredRelayBox(nowMs)
        val out = ArrayList<RelayBoxItem>()
        readableDatabase.rawQuery(
            "SELECT id, name, created_at_ms, expires_at_ms, zip_fp, size_bytes, node_count, relay_count, group_count FROM relay_box ORDER BY created_at_ms DESC",
            null,
        ).use { c ->
            while (c.moveToNext()) {
                out.add(
                    RelayBoxItem(
                        id = c.getString(0),
                        name = c.getString(1),
                        createdAtMs = c.getLong(2),
                        expiresAtMs = c.getLong(3),
                        zipFp = c.getString(4),
                        sizeBytes = c.getInt(5),
                        nodeCount = c.getInt(6),
                        relayCount = c.getInt(7),
                        groupCount = c.getInt(8),
                    )
                )
            }
        }
        return out
    }

    fun saveRelayBoxEntry(
        id: String,
        name: String,
        zipFp: String,
        payloadBytes: ByteArray,
        nodeCount: Int,
        relayCount: Int,
        groupCount: Int,
        nowMs: Long = System.currentTimeMillis(),
    ) {
        require(payloadBytes.size <= MAX_RELAY_BOX_ITEM_BYTES) {
            "接力箱单份包体超过 4 MiB 上限 (${payloadBytes.size} bytes)"
        }
        val db = writableDatabase
        db.beginTransaction()
        try {
            db.delete("relay_box", "expires_at_ms <= ?", arrayOf(nowMs.toString()))
            val cv = ContentValues().apply {
                put("id", id)
                put("name", name)
                put("created_at_ms", nowMs)
                put("expires_at_ms", nowMs + RELAY_BOX_TTL_MS)
                put("zip_fp", zipFp)
                put("payload_bytes", payloadBytes)
                put("size_bytes", payloadBytes.size)
                put("node_count", nodeCount)
                put("relay_count", relayCount)
                put("group_count", groupCount)
            }
            db.insertWithOnConflict("relay_box", null, cv, SQLiteDatabase.CONFLICT_REPLACE)

            // Keep only the newest 3 items
            db.execSQL(
                """
                DELETE FROM relay_box WHERE id NOT IN (
                    SELECT id FROM relay_box ORDER BY created_at_ms DESC LIMIT $MAX_RELAY_BOX_ITEMS
                )
                """.trimIndent()
            )
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    fun readRelayBoxPayload(id: String): ByteArray? =
        readableDatabase.rawQuery("SELECT payload_bytes FROM relay_box WHERE id = ?", arrayOf(id)).use { c ->
            if (c.moveToFirst()) c.getBlob(0) else null
        }

    fun deleteRelayBoxEntry(id: String) {
        writableDatabase.delete("relay_box", "id = ?", arrayOf(id))
    }

    fun clearRelayBox() {
        writableDatabase.delete("relay_box", null, null)
    }

    // ---- Atomic 0600 files shared read-only with `:vpn` ----

    fun writeRuntimeConfigAtomically(yamlContent: String): File {
        val target = File(appContext.filesDir, RUNTIME_CONFIG_FILENAME)
        atomicWritePrivate(target, yamlContent.toByteArray(Charsets.UTF_8))
        return target
    }

    fun writeTempProbeConfigAtomically(yamlContent: String): File {
        val target = File(appContext.filesDir, TEMP_PROBE_CONFIG_FILENAME)
        atomicWritePrivate(target, yamlContent.toByteArray(Charsets.UTF_8))
        return target
    }

    fun clearTempProbeConfig() {
        runCatching { File(appContext.filesDir, TEMP_PROBE_CONFIG_FILENAME).delete() }
        runCatching { File(appContext.filesDir, "$TEMP_PROBE_CONFIG_FILENAME.tmp").delete() }
    }

    fun clearBootSnapshotAndRuntimeConfig() {
        runCatching { File(appContext.filesDir, BOOT_SNAPSHOT_FILENAME).delete() }
        runCatching { File(appContext.filesDir, "$BOOT_SNAPSHOT_FILENAME.tmp").delete() }
        runCatching { File(appContext.filesDir, RUNTIME_CONFIG_FILENAME).delete() }
        runCatching { File(appContext.filesDir, "$RUNTIME_CONFIG_FILENAME.tmp").delete() }
        clearTempProbeConfig()
    }

    fun writeBootSnapshotAtomically(
        configPath: String,
        settings: AppSettings,
        activeNodeName: String,
        activeNodeCount: Int,
        wasRunning: Boolean,
        controllerGroupName: String = activeNodeName,
        tunMtu: Int = 1500,
        routeMode: String = settings.routeMode.wireValue,
    ): File {
        val obj = JSONObject().apply {
            put("config_path", configPath)
            put("per_app_mode", settings.perAppMode.wireValue)
            put("per_app_packages", JSONArray(settings.perAppPackages))
            put("active_node_name", activeNodeName)
            put("controller_group_name", controllerGroupName)
            put("active_node_count", activeNodeCount)
            put("auto_start_on_boot", settings.autoStartOnBoot)
            put("was_running", wasRunning)
            put("tun_mtu", tunMtu.coerceIn(1280, 9000))
            put("route_mode", routeMode.trim().ifEmpty { settings.routeMode.wireValue })
        }
        val target = File(appContext.filesDir, BOOT_SNAPSHOT_FILENAME)
        atomicWritePrivate(target, obj.toString().toByteArray(Charsets.UTF_8))
        return target
    }

    private fun atomicWritePrivate(target: File, data: ByteArray) {
        val parent = target.parentFile ?: appContext.filesDir
        if (!parent.exists()) parent.mkdirs()
        val tmp = File(parent, "${target.name}.tmp")
        FileOutputStream(tmp).use { fos ->
            fos.write(data)
            fos.fd.sync()
        }
        tmp.setReadable(false, false)
        tmp.setReadable(true, true)
        tmp.setWritable(false, false)
        tmp.setWritable(true, true)
        if (!tmp.renameTo(target)) {
            target.delete()
            tmp.renameTo(target)
        }
    }

    private fun nodeToContentValues(n: ProxyNodeRecord) = ContentValues().apply {
        put("id", n.id)
        put("sub_id", n.subId)
        put("name", n.name)
        put("protocol", n.protocol)
        put("server", n.server)
        put("port", n.port)
        put("raw_config_json", n.rawConfigJson)
        put("region_code", n.regionCode)
        put("multiplier", n.multiplier)
        put("is_443_native", if (n.is443Native) 1 else 0)
        put("preaccel_eligible", if (n.preaccelEligible) 1 else 0)
        if (n.preaccelOverride != null) put("preaccel_override", if (n.preaccelOverride) 1 else 0) else putNull("preaccel_override")
        put("tags_json", JSONArray(n.tags).toString())
        put("enabled", if (n.enabled) 1 else 0)
        put("fingerprint", n.fingerprint)
        if (n.lastLatencyMs != null) put("last_latency_ms", n.lastLatencyMs) else putNull("last_latency_ms")
        if (n.lastDownMbps != null) put("last_down_mbps", n.lastDownMbps) else putNull("last_down_mbps")
        if (n.lastUpMbps != null) put("last_up_mbps", n.lastUpMbps) else putNull("last_up_mbps")
        if (n.windsurfUnlocked != null) put("windsurf_unlocked", if (n.windsurfUnlocked) 1 else 0) else putNull("windsurf_unlocked")
        if (n.ipClean != null) put("ip_clean", if (n.ipClean) 1 else 0) else putNull("ip_clean")
        if (n.ipRiskLevel != null) put("ip_risk_level", n.ipRiskLevel) else putNull("ip_risk_level")
        if (n.ipAsn != null) put("ip_asn", n.ipAsn) else putNull("ip_asn")
        val cleanChain = n.chainDialerTarget?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanChain != null) put("chain_dialer_target", cleanChain) else putNull("chain_dialer_target")
        val cleanCloneKey = n.cloneKey?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanCloneKey != null) put("clone_key", cleanCloneKey) else putNull("clone_key")
        put("entry_direct_verified", if (n.entryDirectVerified) 1 else 0)
    }

    private fun relayToContentValues(r: PreAccelRelayRecord) = ContentValues().apply {
        put("id", r.id)
        put("name", r.name)
        put("provider", r.provider)
        put("region", r.region)
        put("server", r.server)
        put("port", r.port)
        put("protocol", r.protocol)
        put("password", r.password)
        if (r.sni != null) put("sni", r.sni) else putNull("sni")
        put("skip_cert_verify", if (r.skipCertVerify) 1 else 0)
        put("priority", r.priority)
        if (r.expiresAt != null) put("expires_at", r.expiresAt) else putNull("expires_at")
        put("enabled", if (r.enabled) 1 else 0)
        if (r.lastProbeMs != null) put("last_probe_ms", r.lastProbeMs) else putNull("last_probe_ms")
        put("supports_ipv6", if (r.supportsIpv6) 1 else 0)
    }

    private fun groupToContentValues(g: MultiGroupRecord) = ContentValues().apply {
        put("id", g.id)
        put("name", g.name)
        put("mode", g.mode)
        put("match_rules_json", JSONArray(g.matchRules).toString())
        put("member_node_ids_json", JSONArray(g.memberNodeIds).toString())
        if (g.dynamicFilterJson != null) put("dynamic_filter_json", g.dynamicFilterJson) else putNull("dynamic_filter_json")
        if (g.primaryProbeId != null) put("primary_probe_id", g.primaryProbeId) else putNull("primary_probe_id")
        put("hard_gates_json", JSONArray(g.hardGates).toString())
        put("trigger_rules_json", g.triggerRulesJson)
        put("formula_expr", g.formulaExpr)
        put("fallback_policy", g.fallbackPolicy)
        if (g.fallbackPoolId != null) put("fallback_pool_id", g.fallbackPoolId) else putNull("fallback_pool_id")
        put("recover_probe_interval_sec", g.recoverProbeIntervalSec)
        put("switch_mode", g.switchMode)
        put("cooldown_sec", g.cooldownSec)
        put("hysteresis_pct", g.hysteresisPct)
        if (g.activeNodeId != null) put("active_node_id", g.activeNodeId) else putNull("active_node_id")
        put("independent_routing", if (g.independentRouting) 1 else 0)
    }

    companion object {
        const val DB_NAME = "catcloud_ui.db"
        const val DB_VERSION = 3
        private const val SETTINGS_KEY = "app_settings_v1"
        const val RUNTIME_CONFIG_FILENAME = "runtime_config.yaml"
        const val TEMP_PROBE_CONFIG_FILENAME = "runtime_probe_temp.yaml"
        const val BOOT_SNAPSHOT_FILENAME = "vpn_boot_snapshot.json"
        const val MAX_RELAY_BOX_ITEMS = 3
        const val MAX_RELAY_BOX_ITEM_BYTES = 4 * 1024 * 1024
        const val RELAY_BOX_TTL_MS = 7L * 24L * 3600L * 1000L

        private const val LEGACY_DEFAULT_LIGHT_START = "07:00"
        private const val LEGACY_DEFAULT_WARM_DARK_START = "18:30"
        private const val LEGACY_DEFAULT_MIDNIGHT_START = "22:30"
        private val CLOCK_HHMM_RE = Regex("^([01]?\\d|2[0-3]):([0-5]\\d)$")
        private val SAFE_FILENAME_RE = Regex("^[A-Za-z0-9._-]{1,120}$")
        private val ALLOWED_WALLPAPER_PRESETS = setOf(
            "none",
            "preset:solar-sky",
            "preset:midnight-star",
            "preset:sunset-cloud",
            "preset:moss-gold",
            "preset:warm-paper",
            "preset:summer-pink",
            "custom",
        )

        private fun parseJsonStringList(raw: String): List<String> {
            val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return emptyList()
            val list = ArrayList<String>(arr.length())
            for (i in 0 until arr.length()) {
                val s = arr.optString(i, "").trim()
                if (s.isNotEmpty()) list.add(s)
            }
            return list
        }

        internal fun parseSettingsJson(jsonStr: String?): AppSettings {
            if (jsonStr.isNullOrBlank()) return AppSettings()
            val o = runCatching { JSONObject(jsonStr) }.getOrNull() ?: return AppSettings()
            val defaults = AppSettings()
            val rawProbe = o.optString("preaccel_probe_url", "").trim()
            val resolvedProbe = when {
                rawProbe.isEmpty() -> defaults.preaccelProbeUrl
                rawProbe.equals("http://connectivitycheck.platform.hicloud.com/generate_204", ignoreCase = true) ->
                    defaults.preaccelProbeUrl
                else -> rawProbe
            }
            val rawFallbackProbe = o.optString("preaccel_fallback_probe_url", "").trim()
            val resolvedFallbackProbe = when {
                rawFallbackProbe.isEmpty() -> defaults.preaccelFallbackProbeUrl
                rawFallbackProbe.equals("http://connect.rom.miui.com/generate_204", ignoreCase = true) ->
                    defaults.preaccelFallbackProbeUrl
                else -> rawFallbackProbe
            }
            val rawTunStack = o.optString("tun_stack", defaults.tunStack).trim().lowercase()
            val resolvedTunStack = if (rawTunStack in setOf("gvisor", "mixed", "system")) rawTunStack else defaults.tunStack
            val rawLogLevel = o.optString("log_level", defaults.logLevel).trim().lowercase()
            val resolvedLogLevel = if (rawLogLevel in setOf("debug", "info", "warning", "error")) rawLogLevel else defaults.logLevel
            val resolvedLightStart = normalizeClockHhmm(
                o.optString("theme_light_start", defaults.themeLightStart),
                defaults.themeLightStart,
            )
            val resolvedWarmDarkStart = normalizeClockHhmm(
                o.optString("theme_warm_dark_start", defaults.themeWarmDarkStart),
                defaults.themeWarmDarkStart,
            )
            val resolvedMidnightStart = normalizeClockHhmm(
                o.optString("theme_midnight_start", defaults.themeMidnightStart),
                defaults.themeMidnightStart,
            )
            val resolvedScheduleMode = if (!o.has("theme_schedule_mode") || o.isNull("theme_schedule_mode")) {
                val hasCustomLegacyFixedTimes =
                    resolvedLightStart != LEGACY_DEFAULT_LIGHT_START ||
                        resolvedWarmDarkStart != LEGACY_DEFAULT_WARM_DARK_START ||
                        resolvedMidnightStart != LEGACY_DEFAULT_MIDNIGHT_START
                if (hasCustomLegacyFixedTimes) {
                    SolarScheduleCalculator.MODE_FIXED
                } else {
                    SolarScheduleCalculator.MODE_SOLAR
                }
            } else {
                SolarScheduleCalculator.normalizeScheduleMode(
                    o.optString("theme_schedule_mode", defaults.themeScheduleMode),
                )
            }
            return AppSettings(
                proxyMode = ProxyMode.fromWire(o.optString("proxy_mode", "rule")),
                routeMode = RouteMode.fromWire(o.optString("route_mode", "single")),
                activeSingleNodeId = o.optString("active_single_node_id", "").takeIf { it.isNotBlank() },
                activeGroupId = o.optString("active_group_id", "").takeIf { it.isNotBlank() },
                preaccelEnabled = o.optBoolean("preaccel_enabled", false),
                preaccelAutoFailover = o.optBoolean("preaccel_auto_failover", true),
                preaccelSkip443Native = o.optBoolean("preaccel_skip_443_native", true),
                preaccelActiveRelayId = o.optString("preaccel_active_relay_id", "").takeIf { it.isNotBlank() },
                preaccelProbeUrl = resolvedProbe,
                preaccelFallbackProbeUrl = resolvedFallbackProbe,
                preaccelProbeIntervalSec = o.optInt("preaccel_probe_interval_sec", 30),
                domesticDirectEnabled = o.optBoolean("domestic_direct_enabled", true),
                blockQuicUdp443 = o.optBoolean("block_quic_udp_443", true),
                campusDirectDomains = parseJsonStringList(o.optString("campus_direct_domains", "[]")),
                perAppMode = PerAppMode.fromWire(o.optString("per_app_mode", "bypass")),
                perAppPackages = parseJsonStringList(o.optString("per_app_packages", "[]")),
                theme = o.optString("theme", "").trim()
                    .takeIf { it.isNotEmpty() }
                    ?.let { ThemePreference.fromWire(it) }
                    ?: defaults.theme,
                themeScheduleMode = resolvedScheduleMode,
                themeSolarCityId = SolarScheduleCalculator.normalizeCityId(
                    o.optString("theme_solar_city_id", defaults.themeSolarCityId),
                ),
                themeLightStart = resolvedLightStart,
                themeWarmDarkStart = resolvedWarmDarkStart,
                themeMidnightStart = resolvedMidnightStart,
                wallpaperPresetId = normalizeWallpaperPresetId(o.optString("wallpaper_preset_id", defaults.wallpaperPresetId), defaults.wallpaperPresetId),
                customWallpaperFile = sanitizeSingleSegmentFileName(o.optString("custom_wallpaper_file", defaults.customWallpaperFile)),
                wallpaperBlurDp = o.optInt("wallpaper_blur_dp", defaults.wallpaperBlurDp).coerceIn(0, 24),
                wallpaperScrimAlpha = o.optDouble("wallpaper_scrim_alpha", defaults.wallpaperScrimAlpha.toDouble()).toFloat().coerceIn(0.10f, 0.85f),
                cardGlassAlpha = o.optDouble("card_glass_alpha", defaults.cardGlassAlpha.toDouble()).toFloat().coerceIn(0.55f, 0.98f),
                navGlassAlpha = o.optDouble("nav_glass_alpha", defaults.navGlassAlpha.toDouble()).toFloat().coerceIn(0.65f, 0.98f),
                autoCheckUpdate = o.optBoolean("auto_check_update", defaults.autoCheckUpdate),
                ignoredUpdateVersion = o.optString("ignored_update_version", "").trim().takeIf { it.isNotEmpty() },
                lastUpdateCheckMs = o.optLong("last_update_check_ms", defaults.lastUpdateCheckMs).coerceAtLeast(0L),
                autoStartOnBoot = o.optBoolean("auto_start_on_boot", false),
                lastVpnWasRunning = o.optBoolean("last_vpn_was_running", false),
                ignoredClipboardHash = o.optString("ignored_clipboard_hash", "").takeIf { it.isNotBlank() },
                preaccelDispatchStrategy = PreAccelDispatchStrategy.fromWire(o.optString("preaccel_dispatch_strategy", "auto")),
                preaccelLbStrategy = PreAccelLbStrategy.fromWire(o.optString("preaccel_lb_strategy", "consistent-hashing")),
                customRulesOnly = o.optBoolean("custom_rules_only", false),
                globalPrependRules = parseJsonStringList(o.optString("global_prepend_rules", "[]")),
                globalAppendRules = parseJsonStringList(o.optString("global_append_rules", "[]")),
                protectCatLinkDirect = o.optBoolean("protect_catlink_direct", defaults.protectCatLinkDirect),
                bypassDomesticApps = o.optBoolean("bypass_domestic_apps", defaults.bypassDomesticApps),
                tunStack = resolvedTunStack,
                logLevel = resolvedLogLevel,
            )
        }

        internal fun encodeSettingsJson(s: AppSettings): JSONObject = JSONObject().apply {
            put("proxy_mode", s.proxyMode.wireValue)
            put("route_mode", s.routeMode.wireValue)
            put("active_single_node_id", s.activeSingleNodeId ?: "")
            put("active_group_id", s.activeGroupId ?: "")
            put("preaccel_enabled", s.preaccelEnabled)
            put("preaccel_auto_failover", s.preaccelAutoFailover)
            put("preaccel_skip_443_native", s.preaccelSkip443Native)
            put("preaccel_active_relay_id", s.preaccelActiveRelayId ?: "")
            put("preaccel_probe_url", s.preaccelProbeUrl)
            put("preaccel_fallback_probe_url", s.preaccelFallbackProbeUrl)
            put("preaccel_probe_interval_sec", s.preaccelProbeIntervalSec)
            put("domestic_direct_enabled", s.domesticDirectEnabled)
            put("block_quic_udp_443", s.blockQuicUdp443)
            put("campus_direct_domains", JSONArray(s.campusDirectDomains).toString())
            put("per_app_mode", s.perAppMode.wireValue)
            put("per_app_packages", JSONArray(s.perAppPackages).toString())
            put("theme", s.theme.wireValue)
            put("theme_schedule_mode", SolarScheduleCalculator.normalizeScheduleMode(s.themeScheduleMode))
            put("theme_solar_city_id", SolarScheduleCalculator.normalizeCityId(s.themeSolarCityId))
            put("theme_light_start", normalizeClockHhmm(s.themeLightStart, "07:00"))
            put("theme_warm_dark_start", normalizeClockHhmm(s.themeWarmDarkStart, "18:30"))
            put("theme_midnight_start", normalizeClockHhmm(s.themeMidnightStart, "22:30"))
            put("wallpaper_preset_id", normalizeWallpaperPresetId(s.wallpaperPresetId, "preset:midnight-star"))
            put("custom_wallpaper_file", sanitizeSingleSegmentFileName(s.customWallpaperFile))
            put("wallpaper_blur_dp", s.wallpaperBlurDp.coerceIn(0, 24))
            put("wallpaper_scrim_alpha", s.wallpaperScrimAlpha.coerceIn(0.10f, 0.85f).toDouble())
            put("card_glass_alpha", s.cardGlassAlpha.coerceIn(0.55f, 0.98f).toDouble())
            put("nav_glass_alpha", s.navGlassAlpha.coerceIn(0.65f, 0.98f).toDouble())
            put("auto_check_update", s.autoCheckUpdate)
            put("ignored_update_version", s.ignoredUpdateVersion?.trim().orEmpty())
            put("last_update_check_ms", s.lastUpdateCheckMs.coerceAtLeast(0L))
            put("auto_start_on_boot", s.autoStartOnBoot)
            put("last_vpn_was_running", s.lastVpnWasRunning)
            put("ignored_clipboard_hash", s.ignoredClipboardHash ?: "")
            put("preaccel_dispatch_strategy", s.preaccelDispatchStrategy.wireValue)
            put("preaccel_lb_strategy", s.preaccelLbStrategy.wireValue)
            put("custom_rules_only", s.customRulesOnly)
            put("global_prepend_rules", JSONArray(s.globalPrependRules).toString())
            put("global_append_rules", JSONArray(s.globalAppendRules).toString())
            put("protect_catlink_direct", s.protectCatLinkDirect)
            put("bypass_domestic_apps", s.bypassDomesticApps)
            put("tun_stack", s.tunStack)
            put("log_level", s.logLevel)
        }

        internal fun normalizeClockHhmm(raw: String?, fallback: String): String {
            val trimmed = raw?.trim().orEmpty()
            val m = CLOCK_HHMM_RE.matchEntire(trimmed) ?: return fallback
            val hh = m.groupValues[1].padStart(2, '0')
            val mm = m.groupValues[2]
            return "$hh:$mm"
        }

        internal fun normalizeWallpaperPresetId(raw: String?, fallback: String): String {
            val trimmed = raw?.trim().orEmpty()
            return if (trimmed in ALLOWED_WALLPAPER_PRESETS) trimmed else fallback
        }

        internal fun sanitizeSingleSegmentFileName(raw: String?): String {
            val trimmed = raw?.trim().orEmpty()
            if (trimmed.isEmpty() || trimmed == "." || trimmed == ".." || trimmed.contains("..")) return ""
            return if (SAFE_FILENAME_RE.matches(trimmed)) trimmed else ""
        }
    }
}
