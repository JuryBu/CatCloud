package io.github.jurybu.catcloud

import io.github.jurybu.catcloud.update.AndroidUpdateManifest
import io.github.jurybu.catcloud.update.AppUpdateValidator
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class AppUpdateModelsTest {

    private val validSha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    private val validApkUrl =
        "https://github.com/JuryBu/CatCloud/releases/download/android-v0.3.5/CatCloud-0.3.5-android-arm64-v8a.apk"

    private fun buildValidJson(
        version: Any? = "0.3.5",
        versionCode: Any? = 4,
        tag: Any? = "android-v0.3.5",
        pubDate: Any? = "2026-12-12T08:00:00Z",
        notes: Any? = "### 更新内容\n- 应用内更新支持",
        apkUrl: Any? = validApkUrl,
        sha256: Any? = validSha256,
        sizeBytes: Any? = 23_456_789L,
        minSdk: Any? = 26,
    ): String {
        val obj = JSONObject()
        if (version != null) obj.put("version", version)
        if (versionCode != null) obj.put("version_code", versionCode)
        if (tag != null) obj.put("tag", tag)
        if (pubDate != null) obj.put("pub_date", pubDate)
        if (notes != null) obj.put("notes", notes)
        if (apkUrl != null) obj.put("apk_url", apkUrl)
        if (sha256 != null) obj.put("sha256", sha256)
        if (sizeBytes != null) obj.put("size_bytes", sizeBytes)
        if (minSdk != null) obj.put("min_sdk", minSdk)
        return obj.toString()
    }

    @Test
    fun parseManifestJsonAcceptsValidSnakeAndCamelCaseManifests() {
        val parsed = AppUpdateValidator.parseManifestJson(buildValidJson())
        assertEquals("0.3.5", parsed.version)
        assertEquals(4, parsed.versionCode)
        assertEquals("android-v0.3.5", parsed.tag)
        assertEquals("2026-12-12T08:00:00Z", parsed.pubDate)
        assertEquals("### 更新内容\n- 应用内更新支持", parsed.notes)
        assertEquals(validApkUrl, parsed.apkUrl)
        assertEquals(validSha256, parsed.sha256)
        assertEquals(23_456_789L, parsed.sizeBytes)
        assertEquals(26, parsed.minSdk)

        // Leading 'v' is normalized and omitted min_sdk defaults to 26
        val withPrefixAndDefaultMinSdk = AppUpdateValidator.parseManifestJson(
            buildValidJson(version = "v0.3.6", minSdk = null, sizeBytes = AppUpdateValidator.MAX_APK_BYTES)
        )
        assertEquals("0.3.6", withPrefixAndDefaultMinSdk.version)
        assertEquals(26, withPrefixAndDefaultMinSdk.minSdk)
        assertEquals(AppUpdateValidator.MAX_APK_BYTES, withPrefixAndDefaultMinSdk.sizeBytes)

        // CamelCase fallback fields are also accepted
        val camelObj = JSONObject().apply {
            put("version", "0.4.0")
            put("versionCode", 5)
            put("tag", "android-v0.4.0")
            put("pubDate", "2026-12-20T00:00:00Z")
            put("notes", "Release 0.4.0")
            put("apkUrl", "https://objects.githubusercontent.com/github-production-release-asset/demo.apk")
            put("sha256", validSha256)
            put("sizeBytes", 18_000_000L)
            put("minSdk", 26)
        }
        val parsedCamel = AppUpdateValidator.parseManifestJson(camelObj.toString())
        assertEquals("0.4.0", parsedCamel.version)
        assertEquals(5, parsedCamel.versionCode)
        assertEquals(18_000_000L, parsedCamel.sizeBytes)
    }

    @Test
    fun parseManifestJsonRejectsInvalidJsonAndMissingOrMalformedFields() {
        val invalidPayloads = listOf(
            "",
            "   ",
            "{not valid json",
            "[]",
            buildValidJson(version = null),
            buildValidJson(version = ""),
            buildValidJson(version = "0.0.0"),
            buildValidJson(version = "abc"),
            buildValidJson(version = "../0.3.5"),
            buildValidJson(version = "0.3.5/../../evil"),
            buildValidJson(versionCode = null),
            buildValidJson(versionCode = 0),
            buildValidJson(versionCode = -2),
            buildValidJson(versionCode = "4"),
            buildValidJson(tag = null),
            buildValidJson(tag = "   "),
            buildValidJson(tag = "android-v0.3.5 bad"),
            buildValidJson(apkUrl = null),
            buildValidJson(apkUrl = "http://github.com/JuryBu/CatCloud/app.apk"),
            buildValidJson(apkUrl = "https://evil.example.com/app.apk"),
            buildValidJson(apkUrl = "https://github.com.evil.com/app.apk"),
            buildValidJson(apkUrl = "https://github.com:8443/JuryBu/CatCloud/app.apk"),
            buildValidJson(apkUrl = "https://user:pass@github.com/JuryBu/CatCloud/app.apk"),
            buildValidJson(apkUrl = "https://@github.com/JuryBu/CatCloud/app.apk"),
            buildValidJson(sha256 = null),
            buildValidJson(sha256 = validSha256.uppercase()),
            buildValidJson(sha256 = validSha256.dropLast(1)),
            buildValidJson(sha256 = validSha256 + "0"),
            buildValidJson(sha256 = "g" + validSha256.drop(1)),
            buildValidJson(sizeBytes = null),
            buildValidJson(sizeBytes = 0L),
            buildValidJson(sizeBytes = -100L),
            buildValidJson(sizeBytes = AppUpdateValidator.MAX_APK_BYTES + 1L),
            buildValidJson(minSdk = 19),
        )

        for (payload in invalidPayloads) {
            assertThrowsIllegalArgument("Expected parseManifestJson to reject: $payload") {
                AppUpdateValidator.parseManifestJson(payload)
            }
        }

        // Explicit JSON null must not be coerced to string "null"
        val explicitNullJson = JSONObject(buildValidJson()).apply {
            put("version", JSONObject.NULL)
        }.toString()
        assertThrowsIllegalArgument("Explicit JSON null version must be rejected") {
            AppUpdateValidator.parseManifestJson(explicitNullJson)
        }
    }

    @Test
    fun isNewerUpdateComparesVersionCodeFirstThenSemVerAndNeverDowngrades() {
        fun manifestOf(version: String, versionCode: Int): AndroidUpdateManifest =
            AndroidUpdateManifest(
                version = version,
                versionCode = versionCode,
                tag = "android-v$version",
                pubDate = "2026-12-12T00:00:00Z",
                notes = "",
                apkUrl = validApkUrl,
                sha256 = validSha256,
                sizeBytes = 10_000_000L,
            )

        // Higher versionCode always wins
        assertTrue(AppUpdateValidator.isNewerUpdate(manifestOf("0.3.5", 4), "0.3.4", 3))
        assertTrue(AppUpdateValidator.isNewerUpdate(manifestOf("0.3.4", 5), "0.3.4", 4))

        // Lower versionCode is never treated as newer, even with a higher version string
        assertFalse(AppUpdateValidator.isNewerUpdate(manifestOf("9.9.9", 3), "0.3.5", 4))
        assertFalse(AppUpdateValidator.isNewerUpdate(manifestOf("0.3.4", 3), "0.3.5", 4))

        // Equal versionCode compares semantic version major.minor.patch
        assertTrue(AppUpdateValidator.isNewerUpdate(manifestOf("0.3.5", 4), "0.3.4", 4))
        assertTrue(AppUpdateValidator.isNewerUpdate(manifestOf("0.4.0", 4), "0.3.9", 4))
        assertTrue(AppUpdateValidator.isNewerUpdate(manifestOf("1.0.0", 4), "0.9.9", 4))
        assertTrue(AppUpdateValidator.isNewerUpdate(manifestOf("v0.3.5", 4), "0.3.4", 4))

        // Same or older semantic version with equal versionCode returns false
        assertFalse(AppUpdateValidator.isNewerUpdate(manifestOf("0.3.5", 4), "0.3.5", 4))
        assertFalse(AppUpdateValidator.isNewerUpdate(manifestOf("0.3.4", 4), "0.3.5", 4))
        assertFalse(AppUpdateValidator.isNewerUpdate(manifestOf("0.2.9", 4), "0.3.0", 4))

        // SemVer pre-release ordering when versionCode matches
        assertTrue(AppUpdateValidator.isNewerUpdate(manifestOf("0.3.5", 4), "0.3.5-rc.1", 4))
        assertFalse(AppUpdateValidator.isNewerUpdate(manifestOf("0.3.5-rc.1", 4), "0.3.5", 4))
        assertTrue(AppUpdateValidator.isNewerUpdate(manifestOf("0.3.5-rc.2", 4), "0.3.5-rc.1", 4))
        assertFalse(AppUpdateValidator.isNewerUpdate(manifestOf("0.3.5-rc.1", 4), "0.3.5-rc.2", 4))

        // Malformed version with equal versionCode fails safely to false
        assertFalse(AppUpdateValidator.isNewerUpdate(manifestOf("invalid", 4), "0.3.5", 4))
        assertFalse(AppUpdateValidator.isNewerUpdate(manifestOf("0.3.5", 4), "invalid", 4))
    }

    @Test
    fun validateDownloadUrlEnforcesHttps443NoUserinfoAndExactHostAllowlist() {
        val allowed = listOf(
            AppUpdateValidator.DEFAULT_MANIFEST_URL,
            "https://github.com/JuryBu/CatCloud/releases/download/android-v0.3.5/CatCloud-0.3.5-android-arm64-v8a.apk",
            "https://github.com:443/JuryBu/CatCloud/releases/download/android-latest/android-latest.json",
            "HTTPS://GitHub.COM/JuryBu/CatCloud/releases/download/android-latest/android-latest.json",
            "https://objects.githubusercontent.com/github-production-release-asset-2e65be/demo.apk?X-Amz-Expires=300",
            "https://release-assets.githubusercontent.com/github-production-release-asset/demo.apk",
            "https://github-releases.githubusercontent.com/123456/demo.apk",
            "https://raw.githubusercontent.com/JuryBu/CatCloud/main/android/CHANGELOG.md",
        )
        for (url in allowed) {
            assertTrue("Expected allowed update URL: $url", AppUpdateValidator.validateDownloadUrl(url))
        }

        val rejected = listOf(
            "",
            "   ",
            "http://github.com/JuryBu/CatCloud/releases/download/android-latest/android-latest.json",
            "ftp://github.com/JuryBu/CatCloud/app.apk",
            "file:///data/local/tmp/app.apk",
            "https://api.github.com/repos/JuryBu/CatCloud/releases",
            "https://gist.githubusercontent.com/user/demo.apk",
            "https://evil-github.com/JuryBu/CatCloud/app.apk",
            "https://github.com.evil.org/JuryBu/CatCloud/app.apk",
            "https://sub.github.com/JuryBu/CatCloud/app.apk",
            "https://github.com./JuryBu/CatCloud/app.apk",
            "https://github.com:8443/JuryBu/CatCloud/app.apk",
            "https://github.com:80/JuryBu/CatCloud/app.apk",
            "https://github.com:/JuryBu/CatCloud/app.apk",
            "https://user:pass@github.com/JuryBu/CatCloud/app.apk",
            "https://user@github.com/JuryBu/CatCloud/app.apk",
            "https://@github.com/JuryBu/CatCloud/app.apk",
            "https://evil.com\\@github.com/app.apk",
            "https://github.com",
            "https://127.0.0.1/app.apk",
            "https://203.0.113.10/app.apk",
            "https://github.com/JuryBu/CatCloud/app.apk\nHeader: inject",
            "https://github.com/JuryBu/CatCloud/app with space.apk",
            "/relative/path/app.apk",
        )
        for (url in rejected) {
            assertFalse("Expected rejected update URL: $url", AppUpdateValidator.validateDownloadUrl(url))
        }
    }

    @Test
    fun formatFileSizeFormatsBoundaryValuesDeterministically() {
        assertEquals("0 B", AppUpdateValidator.formatFileSize(-5L))
        assertEquals("0 B", AppUpdateValidator.formatFileSize(0L))
        assertEquals("512 B", AppUpdateValidator.formatFileSize(512L))
        assertEquals("1.0 KB", AppUpdateValidator.formatFileSize(1024L))
        assertEquals("1.5 KB", AppUpdateValidator.formatFileSize(1536L))
        assertEquals("1.00 MB", AppUpdateValidator.formatFileSize(1024L * 1024L))
        assertEquals("23.50 MB", AppUpdateValidator.formatFileSize((23.5 * 1024.0 * 1024.0).toLong()))
    }

    @Test
    fun multiChannelTransportUrlsAllowTrustedAcceleratorsWhileKeepingManifestUrlGitHubOnly() {
        val expanded = AppUpdateValidator.buildCandidateTransportUrls(
            officialUrl = AppUpdateValidator.DEFAULT_MANIFEST_URL,
            cacheBustToken = "29999999",
        )
        // 5 trusted gh-proxy accelerators + 1 official GitHub URL
        assertEquals(AppUpdateValidator.TRUSTED_ACCELERATOR_PREFIXES.size + 1, expanded.size)
        assertTrue(expanded.first().startsWith("https://cdn.gh-proxy.org/https://github.com/"))
        assertTrue(expanded.first().endsWith("?_t=29999999"))
        assertEquals("${AppUpdateValidator.DEFAULT_MANIFEST_URL}?_t=29999999", expanded.last())

        // Every generated URL passes validateTransportUrl; accelerator URLs MUST STILL be rejected by
        // validateDownloadUrl so manifests can never point apk_url outside official GitHub hosts.
        for (url in expanded) {
            assertTrue("Expected transport URL allowed: $url", AppUpdateValidator.validateTransportUrl(url))
        }
        for (accelUrl in expanded.dropLast(1)) {
            assertFalse(
                "Manifest validateDownloadUrl must reject mirror host: $accelUrl",
                AppUpdateValidator.validateDownloadUrl(accelUrl),
            )
        }

        // APK URL without cache bust expands cleanly too
        val apkCandidates = AppUpdateValidator.buildCandidateTransportUrls(validApkUrl)
        assertEquals(AppUpdateValidator.TRUSTED_ACCELERATOR_PREFIXES.size + 1, apkCandidates.size)
        assertEquals(validApkUrl, apkCandidates.last())

        // Signed release-assets CDN URL is kept official-only (not double-wrapped by gh-proxy)
        val signedAssetUrl = "https://release-assets.githubusercontent.com/github-production-release-asset/demo.apk?sig=abc"
        assertEquals(listOf(signedAssetUrl), AppUpdateValidator.buildCandidateTransportUrls(signedAssetUrl))

        // Untrusted input produces empty candidate list
        assertTrue(AppUpdateValidator.buildCandidateTransportUrls("https://evil.example.com/a.apk").isEmpty())

        // Hardened transport URL checks reject HTTP / non-443 / userinfo / spoofed accelerator hosts
        val badTransportUrls = listOf(
            "http://cdn.gh-proxy.org/$validApkUrl",
            "https://cdn.gh-proxy.org:8443/$validApkUrl",
            "https://user:pass@cdn.gh-proxy.org/$validApkUrl",
            "https://evil.gh-proxy.org/$validApkUrl",
            "https://cdn.gh-proxy.org.evil.com/$validApkUrl",
            "https://cdn.gh-proxy.org./$validApkUrl",
        )
        for (bad in badTransportUrls) {
            assertFalse("Expected rejected transport URL: $bad", AppUpdateValidator.validateTransportUrl(bad))
        }

        // Channel labels & speed formatter
        assertEquals(
            "本机代理 · GitHub 官方",
            AppUpdateValidator.describeChannelLabel(validApkUrl, viaLocalProxy = true),
        )
        assertEquals(
            "优选加速 · CDN",
            AppUpdateValidator.describeChannelLabel("https://cdn.gh-proxy.org/$validApkUrl"),
        )
        assertEquals(
            "优选加速 · EdgeOne",
            AppUpdateValidator.describeChannelLabel("https://edgeone.gh-proxy.com/$validApkUrl"),
        )
        assertEquals(
            "优选加速 · 香港",
            AppUpdateValidator.describeChannelLabel("https://hk.gh-proxy.com/$validApkUrl"),
        )
        assertEquals(
            "GitHub 官方直连",
            AppUpdateValidator.describeChannelLabel(validApkUrl, viaLocalProxy = false),
        )
        assertEquals("", AppUpdateValidator.formatSpeed(0L))
        assertEquals("512 B/s", AppUpdateValidator.formatSpeed(512L))
        assertEquals("512.0 KB/s", AppUpdateValidator.formatSpeed(512L * 1024L))
        assertEquals("3.50 MB/s", AppUpdateValidator.formatSpeed((3.5 * 1024.0 * 1024.0).toLong()))
    }

    private fun assertThrowsIllegalArgument(message: String, block: () -> Unit) {
        try {
            block()
            fail(message)
        } catch (_: IllegalArgumentException) {
            // Expected
        }
    }
}
