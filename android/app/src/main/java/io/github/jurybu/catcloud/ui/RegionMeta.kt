package io.github.jurybu.catcloud.ui

import io.github.jurybu.catcloud.data.NodeFingerprint
import io.github.jurybu.catcloud.data.ProxyNodeRecord

/**
 * Human-friendly region display metadata & ordering for mobile route pickers and node lists.
 * Replaces raw A-Z two-letter chip rails with popular-first Chinese labels, flags, counts, and search.
 */
data class RegionBucket(
    val code: String,
    val flag: String,
    val zhName: String,
    val count: Int,
    val popularRank: Int,
) {
    val chipLabel: String
        get() = "$flag $zhName ($count)"

    val compactLabel: String
        get() = "$flag $zhName"
}

object RegionMeta {

    const val ALL_CODE = "ALL"

    private data class RegionInfo(
        val flag: String,
        val zhName: String,
        val aliases: List<String> = emptyList(),
        val popularRank: Int = 999,
    )

    private val REGION_TABLE: Map<String, RegionInfo> = mapOf(
        "TW" to RegionInfo("🇹🇼", "台湾", listOf("taiwan", "台北", "高雄", "彰化", "hinet", "中华电信"), 1),
        "HK" to RegionInfo("🇭🇰", "香港", listOf("hongkong", "hong kong", "港"), 2),
        "JP" to RegionInfo("🇯🇵", "日本", listOf("japan", "东京", "大阪", "tokyo", "osaka"), 3),
        "SG" to RegionInfo("🇸🇬", "新加坡", listOf("singapore", "狮城", "坡"), 4),
        "US" to RegionInfo("🇺🇸", "美国", listOf("usa", "united states", "america", "洛杉矶", "圣何塞", "纽约", "西雅图"), 5),
        "KR" to RegionInfo("🇰🇷", "韩国", listOf("korea", "首尔", "seoul"), 6),
        "UK" to RegionInfo("🇬🇧", "英国", listOf("gb", "britain", "england", "伦敦", "london"), 7),
        "GB" to RegionInfo("🇬🇧", "英国", listOf("uk", "britain", "伦敦"), 7),
        "DE" to RegionInfo("🇩🇪", "德国", listOf("germany", "法兰克福", "frankfurt"), 8),
        "CA" to RegionInfo("🇨🇦", "加拿大", listOf("canada", "多伦多", "温哥华"), 9),
        "AU" to RegionInfo("🇦🇺", "澳大利亚", listOf("australia", "澳洲", "悉尼"), 10),
        "FR" to RegionInfo("🇫🇷", "法国", listOf("france", "巴黎"), 11),
        "NL" to RegionInfo("🇳🇱", "荷兰", listOf("netherlands", "阿姆斯特丹"), 12),
        "MO" to RegionInfo("🇲🇴", "澳门", listOf("macau", "macao"), 13),
        "MY" to RegionInfo("🇲🇾", "马来西亚", listOf("malaysia", "吉隆坡"), 14),
        "TH" to RegionInfo("🇹🇭", "泰国", listOf("thailand", "曼谷"), 15),
        "VN" to RegionInfo("🇻🇳", "越南", listOf("vietnam"), 16),
        "PH" to RegionInfo("🇵🇭", "菲律宾", listOf("philippines", "马尼拉"), 17),
        "ID" to RegionInfo("🇮🇩", "印度尼西亚", listOf("indonesia", "印尼", "雅加达"), 18),
        "IN" to RegionInfo("🇮🇳", "印度", listOf("india", "孟买"), 19),
        "TR" to RegionInfo("🇹🇷", "土耳其", listOf("turkey", "伊斯坦布尔"), 20),
        "RU" to RegionInfo("🇷🇺", "俄罗斯", listOf("russia", "莫斯科"), 21),
        "CH" to RegionInfo("🇨🇭", "瑞士", listOf("switzerland", "苏黎世"), 22),
        "SE" to RegionInfo("🇸🇪", "瑞典", listOf("sweden"), 23),
        "IT" to RegionInfo("🇮🇹", "意大利", listOf("italy", "米兰"), 24),
        "ES" to RegionInfo("🇪🇸", "西班牙", listOf("spain", "马德里"), 25),
        "PL" to RegionInfo("🇵🇱", "波兰", listOf("poland"), 26),
        "IE" to RegionInfo("🇮🇪", "爱尔兰", listOf("ireland"), 27),
        "FI" to RegionInfo("🇫🇮", "芬兰", listOf("finland"), 28),
        "NO" to RegionInfo("🇳🇴", "挪威", listOf("norway"), 29),
        "DK" to RegionInfo("🇩🇰", "丹麦", listOf("denmark"), 30),
        "AT" to RegionInfo("🇦🇹", "奥地利", listOf("austria"), 31),
        "BE" to RegionInfo("🇧🇪", "比利时", listOf("belgium"), 32),
        "BR" to RegionInfo("🇧🇷", "巴西", listOf("brazil", "圣保罗"), 33),
        "AR" to RegionInfo("🇦🇷", "阿根廷", listOf("argentina"), 34),
        "MX" to RegionInfo("🇲🇽", "墨西哥", listOf("mexico"), 35),
        "CL" to RegionInfo("🇨🇱", "智利", listOf("chile"), 36),
        "ZA" to RegionInfo("🇿🇦", "南非", listOf("south africa"), 37),
        "AE" to RegionInfo("🇦🇪", "阿联酋", listOf("uae", "迪拜", "dubai"), 38),
        "IL" to RegionInfo("🇮🇱", "以色列", listOf("israel"), 39),
        "NZ" to RegionInfo("🇳🇿", "新西兰", listOf("new zealand"), 40),
        "UA" to RegionInfo("🇺🇦", "乌克兰", listOf("ukraine"), 41),
        "LU" to RegionInfo("🇱🇺", "卢森堡", listOf("luxembourg"), 42),
        "CN" to RegionInfo("🇨🇳", "中国", listOf("china"), 900),
        "UNK" to RegionInfo("🌐", "其它", listOf("other", "unknown", "未知"), 9999),
    )

    fun normalizeCode(raw: String?): String {
        val code = raw?.trim()?.uppercase().orEmpty()
        if (code.isEmpty()) return "UNK"
        return if (code == "GB") "UK" else code
    }

    /**
     * Resolve effective display & filter region code, correcting legacy DB rows whose
     * `regionCode` was stored as `CN` or `UNK` despite carrying explicit region names
     * (e.g. `🇨🇳 台湾 06 | 2x` -> `TW`, `🇨🇳 香港 01` -> `HK`).
     */
    fun effectiveCodeOf(node: ProxyNodeRecord): String =
        normalizeCode(NodeFingerprint.effectiveRegionCode(node))

    fun flagOf(rawCode: String?): String {
        val norm = normalizeCode(rawCode)
        REGION_TABLE[norm]?.let { return it.flag }
        if (norm.length == 2 && norm[0] in 'A'..'Z' && norm[1] in 'A'..'Z') {
            val first = 0x1F1E6 + (norm[0] - 'A')
            val second = 0x1F1E6 + (norm[1] - 'A')
            return String(Character.toChars(first)) + String(Character.toChars(second))
        }
        return "🌐"
    }

    fun zhNameOf(rawCode: String?): String {
        val norm = normalizeCode(rawCode)
        return REGION_TABLE[norm]?.zhName ?: norm
    }

    fun popularRankOf(rawCode: String?): Int {
        val norm = normalizeCode(rawCode)
        return REGION_TABLE[norm]?.popularRank ?: 500
    }

    /**
     * Build enabled-node region buckets sorted by:
     * 1) Popular Asian/US/EU regions first (`TW -> HK -> JP -> SG -> US -> KR -> UK -> ...`),
     * 2) Higher enabled node count first for tie-breaking among non-popular regions,
     * 3) `UNK` always last.
     */
    fun buildBuckets(nodes: List<ProxyNodeRecord>, enabledOnly: Boolean = true): List<RegionBucket> {
        val counts = HashMap<String, Int>()
        for (n in nodes) {
            if (enabledOnly && !n.enabled) continue
            val code = effectiveCodeOf(n)
            counts[code] = (counts[code] ?: 0) + 1
        }
        return counts.entries
            .map { (code, cnt) ->
                RegionBucket(
                    code = code,
                    flag = flagOf(code),
                    zhName = zhNameOf(code),
                    count = cnt,
                    popularRank = popularRankOf(code),
                )
            }
            .sortedWith(
                compareBy<RegionBucket> { it.popularRank }
                    .thenByDescending { it.count }
                    .thenBy { it.code }
            )
    }

    fun matchesRegion(node: ProxyNodeRecord, selectedRegion: String): Boolean {
        if (selectedRegion == ALL_CODE) return true
        return effectiveCodeOf(node) == normalizeCode(selectedRegion)
    }

    fun matchesSearch(node: ProxyNodeRecord, rawQuery: String): Boolean {
        val q = rawQuery.trim().lowercase()
        if (q.isEmpty()) return true
        if (node.name.lowercase().contains(q)) return true
        if (node.protocol.lowercase().contains(q)) return true
        val norm = effectiveCodeOf(node)
        if (norm.lowercase().contains(q)) return true
        val info = REGION_TABLE[norm]
        if (info != null) {
            if (info.zhName.lowercase().contains(q)) return true
            if (info.aliases.any { it.contains(q) }) return true
        }
        return false
    }

    fun filterNodes(
        nodes: List<ProxyNodeRecord>,
        selectedRegion: String = ALL_CODE,
        searchQuery: String = "",
        enabledOnly: Boolean = true,
    ): List<ProxyNodeRecord> = nodes.filter { n ->
        (!enabledOnly || n.enabled) &&
            matchesRegion(n, selectedRegion) &&
            matchesSearch(n, searchQuery)
    }
}
