package io.github.jurybu.catcloud

import io.github.jurybu.catcloud.data.ProxyNodeRecord
import io.github.jurybu.catcloud.ui.RegionMeta
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RegionMetaTest {

    private fun sampleNode(
        id: String,
        name: String,
        region: String,
        enabled: Boolean = true,
        protocol: String = "trojan",
    ) = ProxyNodeRecord(
        id = id,
        name = name,
        protocol = protocol,
        server = "203.0.113.10",
        port = 443,
        rawConfigJson = "{}",
        regionCode = region,
        enabled = enabled,
    )

    @Test
    fun buildsPopularFirstRegionBucketsExcludingDisabledNodes() {
        val nodes = listOf(
            sampleNode("n-ae", "AE-01", "AE"),
            sampleNode("n-ar", "AR-01", "AR"),
            sampleNode("n-us", "US-01", "US"),
            sampleNode("n-tw1", "TW-01", "TW"),
            sampleNode("n-tw2", "TW-02", "TW"),
            sampleNode("n-tw-off", "TW-OFF", "TW", enabled = false),
            sampleNode("n-hk", "HK-01", "HK"),
            sampleNode("n-jp", "JP-01", "JP"),
            sampleNode("n-sg", "SG-01", "SG"),
            sampleNode("n-gb", "UK-01", "GB"),
            sampleNode("n-unk", "Misc-01", "UNK"),
        )
        val buckets = RegionMeta.buildBuckets(nodes, enabledOnly = true)
        val codes = buckets.map { it.code }
        assertEquals(listOf("TW", "HK", "JP", "SG", "US", "UK", "AR", "AE", "UNK"), codes)
        assertEquals(2, buckets.first { it.code == "TW" }.count)
        assertEquals("🇹🇼 台湾 (2)", buckets.first { it.code == "TW" }.chipLabel)
        assertEquals("🇬🇧 英国 (1)", buckets.first { it.code == "UK" }.chipLabel)
        assertEquals("🌐 其它 (1)", buckets.last().chipLabel)
    }

    @Test
    fun filtersByChineseRegionNameAliasesAndNormalizesGbToUk() {
        val nodes = listOf(
            sampleNode("n-tw", "台北家宽 04", "TW", protocol = "trojan"),
            sampleNode("n-jp", "Tokyo 01", "JP", protocol = "vless"),
            sampleNode("n-gb", "London Edge", "GB", protocol = "anytls"),
        )
        assertEquals(listOf("n-tw"), RegionMeta.filterNodes(nodes, searchQuery = "台湾").map { it.id })
        assertEquals(listOf("n-jp"), RegionMeta.filterNodes(nodes, searchQuery = "日本").map { it.id })
        assertEquals(listOf("n-jp"), RegionMeta.filterNodes(nodes, searchQuery = "vless").map { it.id })
        assertEquals(listOf("n-gb"), RegionMeta.filterNodes(nodes, selectedRegion = "UK").map { it.id })
        assertTrue(RegionMeta.matchesSearch(nodes[2], "英国"))
        assertFalse(RegionMeta.matchesSearch(nodes[0], "新加坡"))
    }

    @Test
    fun correctsLegacyCnAndUnkRegionCodesFromNodeNamesForDisplayBucketingAndSearch() {
        val twWithCnFlag = sampleNode("n-tw-legacy", "🇨🇳 台湾 06 | 2x", "CN")
        val hkWithCnFlag = sampleNode("n-hk-legacy", "🇨🇳 香港 02", "CN")
        val moWithCnFlag = sampleNode("n-mo-legacy", "🇨🇳 澳门 01", "CN")
        val realCn = sampleNode("n-cn-real", "🇨🇳 上海回国直连", "CN")
        val twUnk = sampleNode("n-tw-unk", "HiNet 家宽 01", "UNK")

        assertEquals("TW", RegionMeta.effectiveCodeOf(twWithCnFlag))
        assertEquals("🇹🇼", RegionMeta.flagOf(RegionMeta.effectiveCodeOf(twWithCnFlag)))
        assertEquals("台湾", RegionMeta.zhNameOf(RegionMeta.effectiveCodeOf(twWithCnFlag)))
        assertEquals("HK", RegionMeta.effectiveCodeOf(hkWithCnFlag))
        assertEquals("MO", RegionMeta.effectiveCodeOf(moWithCnFlag))
        assertEquals("CN", RegionMeta.effectiveCodeOf(realCn))
        assertEquals("TW", RegionMeta.effectiveCodeOf(twUnk))

        val all = listOf(twWithCnFlag, hkWithCnFlag, moWithCnFlag, realCn, twUnk)
        val buckets = RegionMeta.buildBuckets(all, enabledOnly = true)
        assertEquals(listOf("TW", "HK", "MO", "CN"), buckets.map { it.code })
        assertEquals(2, buckets.first { it.code == "TW" }.count)
        assertEquals(1, buckets.first { it.code == "CN" }.count)

        assertEquals(
            listOf("n-tw-legacy", "n-tw-unk"),
            RegionMeta.filterNodes(all, selectedRegion = "TW").map { it.id },
        )
        assertEquals(
            listOf("n-cn-real"),
            RegionMeta.filterNodes(all, selectedRegion = "CN").map { it.id },
        )
        assertTrue(RegionMeta.matchesSearch(twWithCnFlag, "TW"))
        assertTrue(RegionMeta.matchesSearch(twUnk, "台湾"))
    }
}
