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
 * and public IPv4/IPv6 addresses while mirroring entries to Android logcat for release diagnostics.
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

        private val TUN_IPV6_1_BYTES = byteArrayOf(
            0xFD.toByte(), 0xFE.toByte(), 0xDC.toByte(), 0xBA.toByte(),
            0x98.toByte(), 0x76.toByte(), 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x01,
        )
        private val TUN_IPV6_2_BYTES = byteArrayOf(
            0xFD.toByte(), 0xFE.toByte(), 0xDC.toByte(), 0xBA.toByte(),
            0x98.toByte(), 0x76.toByte(), 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x02,
        )

        private fun isAsciiHexChar(c: Char): Boolean =
            c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F'

        private fun isAsciiAlphaNumChar(c: Char): Boolean =
            c in '0'..'9' || c in 'a'..'z' || c in 'A'..'Z'

        private fun isIpv6BodyChar(c: Char): Boolean =
            isAsciiHexChar(c) || c == ':' || c == '.'

        private fun isIpv6ZoneChar(c: Char): Boolean =
            isAsciiAlphaNumChar(c) || c == '_' || c == '-' || c == '.'

        private fun parseLiteralIpv6BytesStrict(raw: String): ByteArray? {
            if (raw.length < 2 || raw.length > 45 || raw.endsWith('.')) return null
            if (!NodeFingerprint.isLiteralIpv6(raw)) return null

            val firstDouble = raw.indexOf("::")
            fun parseV4(seg: String): ByteArray? {
                val parts = seg.split('.')
                if (parts.size != 4) return null
                val out = ByteArray(4)
                for (k in 0 until 4) {
                    val v = parts[k].toIntOrNull() ?: return null
                    if (v !in 0..255) return null
                    out[k] = v.toByte()
                }
                return out
            }
            fun parseSide(seg: String, allowTrailingV4: Boolean): List<Int>? {
                if (seg.isEmpty()) return emptyList()
                val parts = seg.split(':')
                val out = ArrayList<Int>(parts.size + 1)
                for (idx in parts.indices) {
                    val p = parts[idx]
                    if (p.contains('.')) {
                        if (!allowTrailingV4 || idx != parts.lastIndex) return null
                        val v4 = parseV4(p) ?: return null
                        out.add(((v4[0].toInt() and 0xFF) shl 8) or (v4[1].toInt() and 0xFF))
                        out.add(((v4[2].toInt() and 0xFF) shl 8) or (v4[3].toInt() and 0xFF))
                    } else {
                        val h = p.toIntOrNull(16) ?: return null
                        out.add(h)
                    }
                }
                return out
            }

            val hextets = IntArray(8)
            if (firstDouble >= 0) {
                val left = parseSide(raw.substring(0, firstDouble), allowTrailingV4 = false) ?: return null
                val right = parseSide(raw.substring(firstDouble + 2), allowTrailingV4 = true) ?: return null
                if (left.size + right.size >= 8) return null
                for (idx in left.indices) hextets[idx] = left[idx]
                val rightStart = 8 - right.size
                for (idx in right.indices) hextets[rightStart + idx] = right[idx]
            } else {
                val all = parseSide(raw, allowTrailingV4 = true) ?: return null
                if (all.size != 8) return null
                for (idx in 0 until 8) hextets[idx] = all[idx]
            }

            val bytes = ByteArray(16)
            for (idx in 0 until 8) {
                bytes[idx * 2] = ((hextets[idx] ushr 8) and 0xFF).toByte()
                bytes[idx * 2 + 1] = (hextets[idx] and 0xFF).toByte()
            }
            return bytes
        }

        private fun isAllowedDiagnosticIpv6Bytes(b: ByteArray): Boolean {
            if (b.size != 16) return false
            // Unspecified `::` or loopback `::1`
            val first15Zero = (0 until 15).all { b[it] == 0.toByte() }
            if (first15Zero && (b[15] == 0.toByte() || b[15] == 1.toByte())) return true
            // Link-local `fe80::/10`
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            if (b0 == 0xFE && (b1 and 0xC0) == 0x80) return true
            // CatCloud TUN IPv6 (`fdfe:dcba:9876::1`) and TUN DNS (`fdfe:dcba:9876::2`)
            if (b.contentEquals(TUN_IPV6_1_BYTES) || b.contentEquals(TUN_IPV6_2_BYTES)) return true
            // IPv4-mapped IPv6 `::ffff:a.b.c.d` -> unmap and apply IPv4 allowlist
            val isV4Mapped = (0 until 10).all { b[it] == 0.toByte() } &&
                (b[10].toInt() and 0xFF) == 0xFF &&
                (b[11].toInt() and 0xFF) == 0xFF
            if (isV4Mapped) {
                val mapped = "${b[12].toInt() and 0xFF}.${b[13].toInt() and 0xFF}.${b[14].toInt() and 0xFF}.${b[15].toInt() and 0xFF}"
                return isAllowedDiagnosticIpv4(mapped)
            }
            return false
        }

        private fun parseIpv6WithOptionalZone(raw: String): ByteArray? {
            val pctIdx = raw.indexOf('%')
            val addrPart = if (pctIdx >= 0) {
                val zone = raw.substring(pctIdx + 1)
                if (zone.isEmpty() || zone.length > 32 || !zone.all { isIpv6ZoneChar(it) }) return null
                raw.substring(0, pctIdx)
            } else {
                raw
            }
            return parseLiteralIpv6BytesStrict(addrPart)
        }

        private data class MatchedUnbracketedIpv6(
            val bytes: ByteArray,
            val prefixStr: String,
            val afterPrefix: Int,
        )

        private fun tryMatchUnbracketedIpv6(
            s: String,
            i: Int,
            candEnd: Int,
            origBodyEnd: Int,
        ): MatchedUnbracketedIpv6? {
            val n = s.length
            if (candEnd - i < 2) return null
            val cand = s.substring(i, candEnd)
            if (!cand.contains(':')) return null
            val bytes = parseLiteralIpv6BytesStrict(cand) ?: return null

            var afterAddr = candEnd
            var prefixStr = ""
            var afterPrefix = afterAddr

            if (candEnd == origBodyEnd) {
                if (afterAddr < n && s[afterAddr] == '%') {
                    val zStart = afterAddr + 1
                    var zEnd = zStart
                    while (zEnd < n && isIpv6ZoneChar(s[zEnd])) zEnd++
                    if (zEnd > zStart) afterAddr = zEnd
                }
                afterPrefix = afterAddr
                if (afterAddr < n && s[afterAddr] == '/') {
                    val pStart = afterAddr + 1
                    var pEnd = pStart
                    while (pEnd < n && s[pEnd] in '0'..'9' && pEnd - pStart < 3) pEnd++
                    if (pEnd > pStart) {
                        val pVal = s.substring(pStart, pEnd).toIntOrNull()
                        if (pVal != null && pVal in 0..128) {
                            if (pEnd == n || (!isAsciiAlphaNumChar(s[pEnd]) && s[pEnd] != '_' && s[pEnd] != '.')) {
                                prefixStr = s.substring(afterAddr, pEnd)
                                afterPrefix = pEnd
                            }
                        }
                    }
                }
            }

            val nextOk = afterPrefix == n || (!isAsciiAlphaNumChar(s[afterPrefix]) && s[afterPrefix] != '_')
            if (!nextOk) return null
            return MatchedUnbracketedIpv6(bytes = bytes, prefixStr = prefixStr, afterPrefix = afterPrefix)
        }

        private fun sanitizePublicIpv6(s: String): String {
            if (!s.contains(':')) return s
            val n = s.length
            val out = StringBuilder(n)
            var i = 0
            while (i < n) {
                // 1. Bracketed IPv6 literal: `[2001:db8::1]:443`, `[fe80::1%wlan0]:53`
                if (s[i] == '[') {
                    var closeIdx = -1
                    val limit = minOf(n, i + 80)
                    var j = i + 1
                    while (j < limit) {
                        val ch = s[j]
                        if (ch == ']') {
                            closeIdx = j
                            break
                        }
                        if (ch == '[' || ch == ' ' || ch == '\t') break
                        j++
                    }
                    if (closeIdx > i + 2) {
                        val inner = s.substring(i + 1, closeIdx)
                        val bytes = parseIpv6WithOptionalZone(inner)
                        if (bytes != null) {
                            if (isAllowedDiagnosticIpv6Bytes(bytes)) {
                                out.append(s, i, closeIdx + 1)
                            } else {
                                out.append("[<IPv6>]")
                            }
                            i = closeIdx + 1
                            continue
                        }
                    }
                    out.append(s[i])
                    i++
                    continue
                }

                // 2. Unbracketed IPv6 literal with optional `%zone` and `/prefix`
                if (isAsciiHexChar(s[i]) || s[i] == ':') {
                    var prevOk = i == 0 || (!isAsciiAlphaNumChar(s[i - 1]) && s[i - 1] != '_' && s[i - 1] != '.')
                    // When preceded by `:`, scan left over the adjacent identifier (alnum + `_`):
                    // allow matching if it contains any non-hex char (log key such as `src:`, `remote:`,
                    // `node:`, `ipv6:`, `v6:`, `failed:`, `addr:`, `host:`), and suppress only for `::`
                    // or pure-hex chains (MAC `aa:bb:...`, timestamp `12:34:56`, prior IPv6 hextets).
                    if (prevOk && i > 0 && s[i - 1] == ':') {
                        if (i >= 2 && s[i - 2] == ':') {
                            prevOk = false
                        } else if (i >= 2 && (isAsciiAlphaNumChar(s[i - 2]) || s[i - 2] == '_')) {
                            var tokStart = i - 1
                            var hasNonHex = false
                            while (tokStart > 0 && (isAsciiAlphaNumChar(s[tokStart - 1]) || s[tokStart - 1] == '_')) {
                                tokStart--
                                if (!isAsciiHexChar(s[tokStart])) {
                                    hasNonHex = true
                                }
                            }
                            if (!hasNonHex) {
                                prevOk = false
                            }
                        }
                    }
                    if (prevOk) {
                        var j = i
                        while (j < n && isIpv6BodyChar(s[j])) j++
                        var bodyEnd = j
                        while (bodyEnd > i && s[bodyEnd - 1] == '.') bodyEnd--
                        if (bodyEnd - i >= 2 && s.substring(i, bodyEnd).contains(':')) {
                            var matched = tryMatchUnbracketedIpv6(s, i, bodyEnd, bodyEnd)
                            // Strip trailing log punctuation colon such as `dial 2001:db8::1: i/o timeout`
                            // or `prefix 2001:db8::: failed`.
                            var baseEnd = bodyEnd
                            if (matched == null && baseEnd - i >= 3 && s[baseEnd - 1] == ':') {
                                baseEnd--
                                matched = tryMatchUnbracketedIpv6(s, i, baseEnd, bodyEnd)
                            }
                            // Backtrack at most once across the final `:` to preserve trailing `:word`
                            // (e.g. `2001:0db8::1:error`, `2001:db8::1:eof`) or unbracketed 9-segment `:port`
                            // (e.g. `2001:db8:85a3:0:0:8a2e:370:7334:443`).
                            if (matched == null) {
                                val lastColonRel = s.substring(i, baseEnd).lastIndexOf(':')
                                if (lastColonRel > 0) {
                                    var cutEnd = i + lastColonRel
                                    while (cutEnd > i && s[cutEnd - 1] == '.') cutEnd--
                                    matched = tryMatchUnbracketedIpv6(s, i, cutEnd, bodyEnd)
                                }
                            }
                            if (matched != null) {
                                if (isAllowedDiagnosticIpv6Bytes(matched.bytes)) {
                                    out.append(s, i, matched.afterPrefix)
                                } else {
                                    out.append("<IPv6>")
                                    out.append(matched.prefixStr)
                                }
                                i = matched.afterPrefix
                                continue
                            }
                        }
                    }
                }

                out.append(s[i])
                i++
            }
            return out.toString()
        }

        fun sanitizeLine(raw: String): String {
            var s = raw.replace('\r', ' ').replace('\n', ' ').trim()
            s = BEARER_RE.replace(s, "$1<REDACTED>")
            s = SECRET_KV_RE.replace(s, "$1<REDACTED>")
            s = KEY_FRAG_RE.replace(s, "$1<REDACTED>")
            s = MMRELAY_RE.replace(s, "mmrelay://v1/<REDACTED>")
            s = PROXY_URI_RE.replace(s) { m -> "${m.groupValues[1]}://<REDACTED>" }
            s = URL_USERINFO_RE.replace(s, "$1<REDACTED>@")
            s = BARE_UUID_RE.replace(s, "<UUID>")
            s = sanitizePublicIpv6(s)
            s = IPV4_RE.replace(s) { m ->
                val ip = m.groupValues[1]
                if (isAllowedDiagnosticIpv4(ip)) ip else "<IP>"
            }
            return s
        }
    }
}
