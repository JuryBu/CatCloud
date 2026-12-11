package io.github.jurybu.catcloud.data

import android.util.Log
import java.io.File
import java.io.FileOutputStream
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Bounded sanitized rolling log store (`512 KiB x 2 <= 1 MiB` hard disk budget per process).
 * Automatically strips bearer tokens, passwords, UUIDs, `#k=` fragments, `mmrelay://` payloads,
 * and public IPv4 addresses while mirroring entries to Android logcat for release diagnostics.
 */
class LogRingStore(
    private val logDir: File,
    private val filePrefix: String = "catcloud-log",
) {

    private val lock = Any()
    private val slot0: File get() = File(logDir, "$filePrefix.0.txt")
    private val slot1: File get() = File(logDir, "$filePrefix.1.txt")
    private val androidLogTag: String =
        if (filePrefix == "catcloud-vpn") "CatCloudVPN" else "CatCloudUI"

    fun append(tag: String, message: String) {
        val sanitized = sanitizeLine(message)
        runCatching { Log.i(androidLogTag, "[$tag] $sanitized") }
        val ts = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(Date())
        val line = "[$ts][$tag] $sanitized\n"
        val bytes = line.toByteArray(Charsets.UTF_8)

        synchronized(lock) {
            if (!logDir.exists()) {
                logDir.mkdirs()
            }
            val current = slot0
            if (current.exists() && current.length() + bytes.size > MAX_SLOT_BYTES) {
                val backup = slot1
                if (backup.exists()) backup.delete()
                current.renameTo(backup)
            }
            try {
                FileOutputStream(slot0, true).use { fos ->
                    fos.write(bytes)
                }
            } catch (_: Throwable) {
                // Best-effort log write; never crash caller.
            }
        }
    }

    fun readRecentLines(maxLines: Int = 200): List<String> = synchronized(lock) {
        val collected = ArrayList<String>()
        if (slot1.isFile) {
            collected.addAll(runCatching { slot1.readLines(Charsets.UTF_8) }.getOrDefault(emptyList()))
        }
        if (slot0.isFile) {
            collected.addAll(runCatching { slot0.readLines(Charsets.UTF_8) }.getOrDefault(emptyList()))
        }
        if (collected.size <= maxLines) collected else collected.takeLast(maxLines)
    }

    fun totalDiskBytes(): Long = synchronized(lock) {
        (if (slot0.isFile) slot0.length() else 0L) +
            (if (slot1.isFile) slot1.length() else 0L)
    }

    fun clear() = synchronized(lock) {
        if (slot0.isFile) slot0.delete()
        if (slot1.isFile) slot1.delete()
    }

    fun buildDiagnosticSummary(
        appVersion: String,
        deviceModel: String,
        androidSdk: Int,
        vpnStatus: VpnRuntimeStatus,
        nodeCount: Int,
        relayCount: Int,
        groupCount: Int,
    ): String {
        val sb = StringBuilder()
        sb.appendLine("=== CatCloud Android Diagnostics ===")
        sb.appendLine("Version: $appVersion | Device: $deviceModel | API: $androidSdk")
        sb.appendLine("VPN: running=${vpnStatus.running}, state=${vpnStatus.state}, uptime=${vpnStatus.uptimeSec}s, watchdog=${vpnStatus.watchdogStatus}")
        sb.appendLine("Inventory: nodes=$nodeCount, relays=$relayCount, groups=$groupCount, activeNodes=${vpnStatus.activeNodeCount}")
        if (!vpnStatus.lastError.isNullOrBlank()) {
            sb.appendLine("LastError: ${sanitizeLine(vpnStatus.lastError)}")
        }
        val crashes = readLastCrashReports(logDir)
        if (crashes.isNotBlank()) {
            sb.appendLine("--- Last Crash Reports ---")
            sb.appendLine(crashes)
        }
        sb.appendLine("--- Recent Logs (up to $DIAGNOSTIC_LOG_LINES lines) ---")
        val merged = readMergedRecentLines(logDir, DIAGNOSTIC_LOG_LINES)
        val lines = if (merged.isNotEmpty()) merged else readRecentLines(DIAGNOSTIC_LOG_LINES)
        for (line in lines) {
            sb.appendLine(sanitizeLine(line))
        }
        return sb.toString()
    }

    companion object {
        const val MAX_SLOT_BYTES: Long = 512L * 1024L
        const val MAX_CRASH_REPORT_BYTES: Int = 64 * 1024
        const val MAX_EXPORTED_DIAG_FILES: Int = 5
        const val DIAGNOSTIC_LOG_LINES: Int = 200

        private val MERGED_PREFIXES = listOf("catcloud-ui", "catcloud-vpn", "catcloud-core", "catcloud-log")
        private val FULL_TS_MS_RE = Regex("^\\d{4}-\\d{2}-\\d{2}[ T]\\d{2}:\\d{2}:\\d{2}\\.\\d{3}")
        private val FULL_TS_SEC_RE = Regex("^\\d{4}-\\d{2}-\\d{2}[ T]\\d{2}:\\d{2}:\\d{2}$")
        private val LEGACY_TS_MS_RE = Regex("^\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}\\.\\d{3}$")
        private val LEGACY_TS_SEC_RE = Regex("^\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}$")
        private val SAFE_PROCESS_TAG_RE = Regex("[^A-Za-z0-9_-]")

        fun readMergedRecentLines(logDir: File, maxLines: Int = 200): List<String> {
            if (maxLines <= 0 || !logDir.isDirectory) return emptyList()
            val entries = ArrayList<Pair<String, String>>()
            for (prefix in MERGED_PREFIXES) {
                for (slot in listOf(1, 0)) {
                    val file = File(logDir, "$prefix.$slot.txt")
                    if (!file.isFile) continue
                    val lines = runCatching { file.readLines(Charsets.UTF_8) }.getOrDefault(emptyList())
                    for (line in lines) {
                        if (line.isBlank()) continue
                        val sortKey = extractTimestampKey(line)
                        entries.add(sortKey to line)
                    }
                }
            }
            if (entries.isEmpty()) return emptyList()
            val sorted = entries.sortedBy { it.first }.map { it.second }
            return if (sorted.size <= maxLines) sorted else sorted.takeLast(maxLines)
        }

        internal fun extractTimestampKey(line: String): String {
            if (line.length < 16 || line[0] != '[') return ""
            val closeIdx = line.indexOf(']', startIndex = 1)
            if (closeIdx !in 14..32) return ""
            val raw = line.substring(1, closeIdx).trim()
            return when {
                FULL_TS_MS_RE.containsMatchIn(raw) -> raw.substring(0, 23).replace('T', ' ')
                FULL_TS_SEC_RE.matches(raw) -> "${raw.replace('T', ' ')}.000"
                LEGACY_TS_MS_RE.matches(raw) -> "0000-$raw"
                LEGACY_TS_SEC_RE.matches(raw) -> "0000-$raw.000"
                else -> ""
            }
        }

        fun writeCrashReport(logDir: File, processTag: String, throwable: Throwable) {
            runCatching {
                if (!logDir.exists()) logDir.mkdirs()
                val safeTag = SAFE_PROCESS_TAG_RE.replace(processTag.trim().lowercase(), "")
                    .ifEmpty { "unknown" }
                val target = File(logDir, "crash-$safeTag.txt")
                val ts = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(Date())
                val sw = StringWriter()
                throwable.printStackTrace(PrintWriter(sw))
                val sanitizedTrace = sanitizeMultiline(sw.toString())
                val content = buildString {
                    appendLine("Timestamp: $ts")
                    appendLine("Process: $safeTag")
                    appendLine("Thread: ${sanitizeLine(Thread.currentThread().name)}")
                    appendLine("Exception: ${sanitizeLine(throwable.javaClass.name)}: ${sanitizeLine(throwable.message.orEmpty())}")
                    appendLine(sanitizedTrace)
                }
                val bytes = truncateUtf8(content, MAX_CRASH_REPORT_BYTES)
                FileOutputStream(target, false).use { fos ->
                    fos.write(bytes)
                    runCatching { fos.fd.sync() }
                }
            }
        }

        fun readLastCrashReports(logDir: File): String {
            if (!logDir.isDirectory) return ""
            val files = logDir.listFiles { f ->
                f.isFile && f.name.startsWith("crash-") && f.name.endsWith(".txt")
            }?.sortedBy { it.name } ?: return ""
            if (files.isEmpty()) return ""
            val sb = StringBuilder()
            for (file in files) {
                val raw = runCatching {
                    val bytes = file.readBytes()
                    val capped = if (bytes.size > MAX_CRASH_REPORT_BYTES) {
                        bytes.copyOf(MAX_CRASH_REPORT_BYTES)
                    } else {
                        bytes
                    }
                    capped.toString(Charsets.UTF_8).trim()
                }.getOrDefault("")
                if (raw.isEmpty()) continue
                if (sb.isNotEmpty()) sb.appendLine()
                sb.appendLine("[${file.name}]")
                sb.appendLine(sanitizeMultiline(raw))
            }
            return sb.toString().trim()
        }

        fun exportDiagnosticReport(targetDir: File, summaryText: String): File {
            if (!targetDir.exists()) targetDir.mkdirs()
            val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
            var target = File(targetDir, "catcloud-diag-$stamp.txt")
            var suffix = 1
            while (target.exists() && suffix <= 99) {
                target = File(targetDir, "catcloud-diag-$stamp-$suffix.txt")
                suffix++
            }
            FileOutputStream(target, false).use { fos ->
                fos.write(summaryText.toByteArray(Charsets.UTF_8))
                runCatching { fos.fd.sync() }
            }
            pruneExportedDiagnostics(targetDir, MAX_EXPORTED_DIAG_FILES)
            return target
        }

        private fun pruneExportedDiagnostics(targetDir: File, keepCount: Int) {
            val diagFiles = targetDir.listFiles { f ->
                f.isFile && f.name.startsWith("catcloud-diag-") && f.name.endsWith(".txt")
            } ?: return
            if (diagFiles.size <= keepCount) return
            val sortedNewestFirst = diagFiles.sortedWith(
                compareByDescending<File> { it.lastModified() }
                    .thenByDescending { diagnosticSortKey(it.name) }
            )
            for (old in sortedNewestFirst.drop(keepCount)) {
                runCatching { old.delete() }
            }
        }

        private fun diagnosticSortKey(fileName: String): String {
            val stem = fileName.removePrefix("catcloud-diag-").removeSuffix(".txt")
            // Format: yyyyMMdd-HHmmss or yyyyMMdd-HHmmss-<seq>
            val parts = stem.split('-')
            return if (parts.size >= 3) {
                val seq = parts[2].toIntOrNull() ?: 0
                "${parts[0]}-${parts[1]}-${seq.toString().padStart(4, '0')}"
            } else {
                "$stem-0000"
            }
        }

        private fun truncateUtf8(text: String, maxBytes: Int): ByteArray {
            val raw = text.toByteArray(Charsets.UTF_8)
            if (raw.size <= maxBytes) return raw
            var len = maxBytes
            // Avoid splitting a multi-byte UTF-8 sequence in half
            while (len > 0 && (raw[len].toInt() and 0xC0) == 0x80) {
                len--
            }
            return raw.copyOf(len.coerceAtLeast(0))
        }

        private fun sanitizeMultiline(raw: String): String =
            raw.lineSequence().joinToString("\n") { line ->
                val leading = line.takeWhile { it == ' ' || it == '\t' }
                val body = line.substring(leading.length)
                if (body.isEmpty()) "" else leading + sanitizeLine(body)
            }

        private val BEARER_RE = Regex("(?i)(Bearer\\s+)[A-Za-z0-9._~+/=-]{8,}")
        private val SECRET_KV_RE = Regex("(?i)((?:password|secret|token|uuid|auth-str|obfs-password|private-key|sub|subscribe|key|auth|pwd)\\s*[:=]\\s*[\"']?)([^\"',\\s}&]{4,})")
        private val KEY_FRAG_RE = Regex("(#(?:[^\\s]*&)?k=)[A-Za-z0-9_-]{8,}")
        private val MMRELAY_RE = Regex("(?i)mmrelay://v1/[A-Za-z0-9_=-]{8,}")
        private val PROXY_URI_RE = Regex("(?i)\\b(vless|vmess|trojan|ss|ssr|hy2|hysteria2|hysteria|tuic|anytls|wireguard|wg|socks5|socks)://[^\\s\"']+")
        private val URL_USERINFO_RE = Regex("(?i)(https?://)([^\\s/@\"']+:[^\\s/@\"']+@)")
        private val BARE_UUID_RE = Regex("(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b")
        private val IPV4_RE = Regex("(?<![\\d.])((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3})(?![\\d.])")

        private fun isAllowedDiagnosticIpv4(ip: String): Boolean =
            ip == "127.0.0.1" ||
                ip == "0.0.0.0" ||
                ip.startsWith("172.19.0.") ||
                ip.startsWith("192.168.") ||
                ip.startsWith("10.")

        fun sanitizeLine(raw: String): String {
            var s = raw.replace('\r', ' ').replace('\n', ' ').trim()
            s = BEARER_RE.replace(s, "$1<REDACTED>")
            s = SECRET_KV_RE.replace(s, "$1<REDACTED>")
            s = KEY_FRAG_RE.replace(s, "$1<REDACTED>")
            s = MMRELAY_RE.replace(s, "mmrelay://v1/<REDACTED>")
            s = PROXY_URI_RE.replace(s) { m -> "${m.groupValues[1]}://<REDACTED>" }
            s = URL_USERINFO_RE.replace(s, "$1<REDACTED>@")
            s = BARE_UUID_RE.replace(s, "<UUID>")
            s = IPV4_RE.replace(s) { m ->
                val ip = m.groupValues[1]
                if (isAllowedDiagnosticIpv4(ip)) ip else "<IP>"
            }
            return s
        }
    }
}
