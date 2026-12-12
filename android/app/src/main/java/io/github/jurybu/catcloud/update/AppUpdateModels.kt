package io.github.jurybu.catcloud.update

import androidx.compose.runtime.Immutable
import org.json.JSONObject
import java.net.URI
import java.util.Locale
import kotlin.math.floor

@Immutable
data class AndroidUpdateManifest(
    val version: String,
    val versionCode: Int,
    val tag: String,
    val pubDate: String,
    val notes: String,
    val apkUrl: String,
    val sha256: String,
    val sizeBytes: Long,
    val minSdk: Int = 26,
)

@Immutable
sealed class UpdateUiState {
    data object Idle : UpdateUiState()
    data object Checking : UpdateUiState()
    data class UpToDate(val currentVersion: String) : UpdateUiState()
    data class Available(
        val manifest: AndroidUpdateManifest,
        val downloadedApkPath: String? = null,
    ) : UpdateUiState()

    data class Downloading(
        val manifest: AndroidUpdateManifest,
        val downloadedBytes: Long,
        val totalBytes: Long,
        val channelLabel: String = "",
        val speedBytesPerSec: Long = 0L,
    ) : UpdateUiState()

    data class ReadyToInstall(
        val manifest: AndroidUpdateManifest,
        val apkPath: String,
    ) : UpdateUiState()

    data class Error(
        val message: String,
        val manifest: AndroidUpdateManifest? = null,
    ) : UpdateUiState()
}

/**
 * Pure-JVM validator and zero-reflection JSON parser for Android in-app update manifests.
 * Immune to R8 fullMode obfuscation/stripping (`org.json.JSONObject` manual field access only).
 */
object AppUpdateValidator {

    val ALLOWED_UPDATE_HOSTS: Set<String> = setOf(
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com",
        "raw.githubusercontent.com",
    )

    val TRUSTED_ACCELERATOR_PREFIXES: List<String> = listOf(
        "https://cdn.gh-proxy.org/",
        "https://edgeone.gh-proxy.com/",
        "https://hk.gh-proxy.com/",
        "https://gh-proxy.com/",
        "https://gh-proxy.org/",
    )

    val ALLOWED_ACCELERATOR_HOSTS: Set<String> = setOf(
        "cdn.gh-proxy.org",
        "edgeone.gh-proxy.com",
        "hk.gh-proxy.com",
        "gh-proxy.com",
        "gh-proxy.org",
    )

    val ALLOWED_TRANSPORT_HOSTS: Set<String> = ALLOWED_UPDATE_HOSTS + ALLOWED_ACCELERATOR_HOSTS

    const val MAX_APK_BYTES: Long = 40L * 1024L * 1024L
    const val MAX_REDIRECTS: Int = 5
    const val MAX_MANIFEST_BYTES: Int = 512 * 1024
    const val MAX_NOTES_LENGTH: Int = 64 * 1024
    const val DEFAULT_MANIFEST_URL: String =
        "https://github.com/JuryBu/CatCloud/releases/download/android-latest/android-latest.json"

    private data class ParsedSemVer(
        val major: Int,
        val minor: Int,
        val patch: Int,
        val preRelease: List<String>,
    ) : Comparable<ParsedSemVer> {
        override fun compareTo(other: ParsedSemVer): Int {
            if (major != other.major) return major.compareTo(other.major)
            if (minor != other.minor) return minor.compareTo(other.minor)
            if (patch != other.patch) return patch.compareTo(other.patch)
            if (preRelease.isEmpty() && other.preRelease.isEmpty()) return 0
            if (preRelease.isEmpty()) return 1
            if (other.preRelease.isEmpty()) return -1
            val minLen = minOf(preRelease.size, other.preRelease.size)
            for (i in 0 until minLen) {
                val a = preRelease[i]
                val b = other.preRelease[i]
                if (a == b) continue
                val aNum = a.toLongOrNull()
                val bNum = b.toLongOrNull()
                return when {
                    aNum != null && bNum != null -> aNum.compareTo(bNum)
                    aNum != null -> -1
                    bNum != null -> 1
                    else -> a.compareTo(b)
                }
            }
            return preRelease.size.compareTo(other.preRelease.size)
        }
    }

    fun parseManifestJson(rawJson: String): AndroidUpdateManifest {
        val trimmed = rawJson.trim()
        require(trimmed.isNotEmpty()) { "更新清单内容为空" }
        val obj = runCatching { JSONObject(trimmed) }.getOrElse {
            throw IllegalArgumentException("更新清单 JSON 解析失败: ${it.message}", it)
        }

        val rawVersion = readRequiredString(obj, "version")
        val normalizedVersion = rawVersion.removePrefix("v").removePrefix("V").trim()
        val parsedSemVer = parseSemVer(normalizedVersion)
            ?: throw IllegalArgumentException("更新清单版本号格式无效: $rawVersion")
        require(!(parsedSemVer.major == 0 && parsedSemVer.minor == 0 && parsedSemVer.patch == 0)) {
            "更新清单版本号不允许为 0.0.0"
        }
        require(
            normalizedVersion.length <= 48 &&
                !normalizedVersion.contains("..") &&
                normalizedVersion.all { it in '0'..'9' || it in 'a'..'z' || it in 'A'..'Z' || it == '.' || it == '-' || it == '_' }
        ) {
            "更新清单版本号包含非法字符: $rawVersion"
        }

        val versionCode = readOptionalInt(obj, "version_code", "versionCode")
            ?: throw IllegalArgumentException("更新清单缺少合法的 version_code")
        require(versionCode > 0) { "更新清单 version_code 必须大于 0 (实际: $versionCode)" }

        val tag = readRequiredString(obj, "tag")
        require(tag.none { it.isISOControl() || it.isWhitespace() }) {
            "更新清单 tag 格式无效: $tag"
        }

        val pubDate = readOptionalString(obj, "pub_date", "pubDate")?.trim().orEmpty()
        val rawNotes = readOptionalString(obj, "notes")?.trim().orEmpty()
        val notes = if (rawNotes.length > MAX_NOTES_LENGTH) {
            rawNotes.substring(0, MAX_NOTES_LENGTH)
        } else {
            rawNotes
        }

        val apkUrl = readRequiredString(obj, "apk_url", "apkUrl")
        require(validateDownloadUrl(apkUrl)) {
            "更新清单安装包下载地址不在受信任的 HTTPS 白名单内"
        }

        val sha256 = readRequiredString(obj, "sha256")
        require(isValidLowerSha256(sha256)) {
            "更新清单 sha256 必须为 64 位小写十六进制字符串"
        }

        val sizeBytes = readOptionalLong(obj, "size_bytes", "sizeBytes")
            ?: throw IllegalArgumentException("更新清单缺少合法的 size_bytes")
        require(sizeBytes in 1L..MAX_APK_BYTES) {
            "更新清单安装包大小超出允许范围 (1..$MAX_APK_BYTES, 实际: $sizeBytes)"
        }

        val minSdk = readOptionalInt(obj, "min_sdk", "minSdk") ?: 26
        require(minSdk in 21..99) {
            "更新清单 min_sdk 无效: $minSdk"
        }

        return AndroidUpdateManifest(
            version = normalizedVersion,
            versionCode = versionCode,
            tag = tag,
            pubDate = pubDate,
            notes = notes,
            apkUrl = apkUrl,
            sha256 = sha256,
            sizeBytes = sizeBytes,
            minSdk = minSdk,
        )
    }

    fun isNewerUpdate(
        manifest: AndroidUpdateManifest,
        currentVersion: String,
        currentVersionCode: Int,
    ): Boolean {
        if (manifest.versionCode > currentVersionCode) return true
        if (manifest.versionCode < currentVersionCode) return false
        val targetVer = parseSemVer(manifest.version) ?: return false
        val currentVer = parseSemVer(currentVersion) ?: return false
        return targetVer > currentVer
    }

    fun validateDownloadUrl(rawUrl: String): Boolean =
        validateHttpsUrlForHosts(rawUrl, ALLOWED_UPDATE_HOSTS)

    /**
     * Validates transport URLs generated by the updater itself (official GitHub hosts +
     * hardcoded trusted HTTPS acceleration prefixes). Manifest `apk_url` fields remain strictly
     * restricted to [validateDownloadUrl] (`ALLOWED_UPDATE_HOSTS` only).
     */
    fun validateTransportUrl(rawUrl: String): Boolean =
        validateHttpsUrlForHosts(rawUrl, ALLOWED_TRANSPORT_HOSTS)

    private fun validateHttpsUrlForHosts(rawUrl: String, allowedHosts: Set<String>): Boolean {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.length > 2048) return false
        if (trimmed.any { it.isISOControl() || it.isWhitespace() } || trimmed.contains('\\')) {
            return false
        }
        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return false
        if (uri.isOpaque) return false
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        if (uri.rawUserInfo != null) return false

        val rawAuthority = uri.rawAuthority ?: return false
        if (rawAuthority.isEmpty() || rawAuthority.contains('@')) return false

        val host = uri.host ?: return false
        if (host.isEmpty() || host.endsWith('.')) return false
        val lowerHost = host.lowercase(Locale.US)
        if (lowerHost !in allowedHosts) return false

        val port = uri.port
        if (port != -1 && port != 443) return false

        val expectedAuthority = if (port == 443) "$lowerHost:443" else lowerHost
        if (rawAuthority.lowercase(Locale.US) != expectedAuthority) return false

        val rawPath = uri.rawPath
        if (rawPath.isNullOrEmpty() || !rawPath.startsWith('/')) return false

        return true
    }

    /**
     * Expands an official GitHub release URL into hardened accelerator URLs followed by the
     * original official URL. All resulting URLs are verified against [validateTransportUrl].
     */
    fun buildCandidateTransportUrls(
        officialUrl: String,
        cacheBustToken: String? = null,
    ): List<String> {
        val base = officialUrl.trim()
        if (!validateDownloadUrl(base)) return emptyList()
        val withCacheBust = if (!cacheBustToken.isNullOrBlank()) {
            val sep = if (base.contains('?')) "&" else "?"
            "$base${sep}_t=${cacheBustToken.trim()}"
        } else {
            base
        }
        val out = LinkedHashSet<String>()
        val lowerHost = runCatching { URI(base).host?.lowercase(Locale.US).orEmpty() }.getOrDefault("")
        if (lowerHost == "github.com" || lowerHost == "raw.githubusercontent.com") {
            for (prefix in TRUSTED_ACCELERATOR_PREFIXES) {
                val wrapped = "$prefix$withCacheBust"
                if (validateTransportUrl(wrapped)) {
                    out.add(wrapped)
                }
            }
        }
        if (validateTransportUrl(withCacheBust)) {
            out.add(withCacheBust)
        }
        return out.toList()
    }

    fun describeChannelLabel(url: String, viaLocalProxy: Boolean = false): String {
        val host = runCatching { URI(url.trim()).host?.lowercase(Locale.US).orEmpty() }.getOrDefault("")
        if (viaLocalProxy) {
            return "本机代理 · GitHub 官方"
        }
        return when (host) {
            "cdn.gh-proxy.org" -> "优选加速 · CDN"
            "edgeone.gh-proxy.com" -> "优选加速 · EdgeOne"
            "hk.gh-proxy.com" -> "优选加速 · 香港"
            "gh-proxy.com", "gh-proxy.org" -> "优选加速通道"
            in ALLOWED_UPDATE_HOSTS -> "GitHub 官方直连"
            else -> "高速更新通道"
        }
    }

    fun formatSpeed(bytesPerSec: Long): String {
        if (bytesPerSec <= 0L) return ""
        return when {
            bytesPerSec < 1024L -> "$bytesPerSec B/s"
            bytesPerSec < 1024L * 1024L -> String.format(Locale.US, "%.1f KB/s", bytesPerSec / 1024.0)
            else -> String.format(Locale.US, "%.2f MB/s", bytesPerSec / (1024.0 * 1024.0))
        }
    }

    fun formatFileSize(bytes: Long): String {
        if (bytes <= 0L) return "0 B"
        return when {
            bytes < 1024L -> "$bytes B"
            bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
            else -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
        }
    }

    internal fun isValidLowerSha256(value: String): Boolean =
        value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' }

    private fun parseSemVer(raw: String): ParsedSemVer? {
        val cleaned = raw.trim().removePrefix("v").removePrefix("V")
        if (cleaned.isEmpty()) return null
        val withoutBuild = cleaned.substringBefore('+')
        if (withoutBuild.isEmpty()) return null
        val dashIdx = withoutBuild.indexOf('-')
        val corePart = if (dashIdx >= 0) withoutBuild.substring(0, dashIdx) else withoutBuild
        val prePart = if (dashIdx >= 0) withoutBuild.substring(dashIdx + 1) else ""
        if (dashIdx >= 0 && prePart.isEmpty()) return null

        val coreSegs = corePart.split('.')
        if (coreSegs.size !in 2..3) return null
        val nums = IntArray(3)
        for (i in coreSegs.indices) {
            val seg = coreSegs[i]
            if (seg.isEmpty() || seg.length > 9 || !seg.all { it in '0'..'9' }) return null
            val n = seg.toIntOrNull() ?: return null
            if (n < 0) return null
            nums[i] = n
        }

        val preIdentifiers = if (prePart.isEmpty()) {
            emptyList()
        } else {
            val parts = prePart.split('.')
            if (parts.any { id ->
                    id.isEmpty() || !id.all { ch ->
                        ch in '0'..'9' || ch in 'a'..'z' || ch in 'A'..'Z' || ch == '-'
                    }
                }
            ) {
                return null
            }
            parts
        }

        return ParsedSemVer(
            major = nums[0],
            minor = nums[1],
            patch = nums[2],
            preRelease = preIdentifiers,
        )
    }

    private fun readRequiredString(obj: JSONObject, vararg keys: String): String {
        val value = readOptionalString(obj, *keys)?.trim()
        require(!value.isNullOrEmpty()) {
            "更新清单缺少必填字段: ${keys.first()}"
        }
        return value
    }

    private fun readOptionalString(obj: JSONObject, vararg keys: String): String? {
        for (key in keys) {
            if (obj.has(key) && !obj.isNull(key)) {
                val value = obj.opt(key)
                if (value is String) return value
            }
        }
        return null
    }

    private fun readOptionalInt(obj: JSONObject, vararg keys: String): Int? {
        for (key in keys) {
            if (obj.has(key) && !obj.isNull(key)) {
                val v = obj.opt(key)
                return when (v) {
                    is Int -> v
                    is Long -> if (v in Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong()) v.toInt() else null
                    is Number -> {
                        val d = v.toDouble()
                        if (d.isFinite() && d == floor(d) && d >= Int.MIN_VALUE && d <= Int.MAX_VALUE) {
                            d.toInt()
                        } else {
                            null
                        }
                    }
                    else -> null
                }
            }
        }
        return null
    }

    private fun readOptionalLong(obj: JSONObject, vararg keys: String): Long? {
        for (key in keys) {
            if (obj.has(key) && !obj.isNull(key)) {
                val v = obj.opt(key)
                return when (v) {
                    is Long -> v
                    is Int -> v.toLong()
                    is Number -> {
                        val d = v.toDouble()
                        if (d.isFinite() && d == floor(d) && d >= Long.MIN_VALUE.toDouble() && d <= Long.MAX_VALUE.toDouble()) {
                            d.toLong()
                        } else {
                            null
                        }
                    }
                    else -> null
                }
            }
        }
        return null
    }
}
