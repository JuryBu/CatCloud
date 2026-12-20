package io.github.jurybu.catcloud.sync

import io.github.jurybu.catcloud.data.ShareBundleCodec
import io.github.jurybu.catcloud.data.ShareBundlePreview
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.Call
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.json.JSONObject
import java.io.IOException
import java.net.InetAddress
import java.net.URI
import java.net.UnknownHostException
import java.security.SecureRandom
import java.util.Base64
import java.util.Locale
import java.util.concurrent.TimeUnit

enum class SyncPullStage(val code: String, val zhLabel: String) {
    INFO("INFO", "局域网探测"),
    BUNDLE_HEADERS("BUNDLE_HEADERS", "获取同步响应头"),
    BUNDLE_READ("BUNDLE_READ", "读取加密同步包"),
    ENVELOPE_HEADER("ENVELOPE_HEADER", "校验加密包头"),
    AEAD_OPEN("AEAD_OPEN", "端到端解密"),
    FINGERPRINT("FINGERPRINT", "校验包指纹"),
    ZIP_CENTRAL("ZIP_CENTRAL", "校验压缩包索引"),
    ZIP_LOCAL("ZIP_LOCAL", "解压同步内容"),
    MANIFEST("MANIFEST", "解析配置清单"),
    YAML_INIT("YAML_INIT", "初始化节点解析器"),
    YAML_LOAD("YAML_LOAD", "解析节点列表"),
    NODE_CONVERT("NODE_CONVERT", "转换节点配置"),
    RELAY("RELAY", "解析国内中转"),
    GROUP("GROUP", "解析多选组"),
    META("META", "解析链式元数据"),
    PREFS("PREFS", "解析网络偏好"),
    ATTACH("ATTACH", "组装预览数据"),
    READY("READY", "准备完成"),
    PUSH_ENCRYPT("PUSH_ENCRYPT", "加密推送载荷"),
    PUSH_SEND("PUSH_SEND", "发送加密载荷");

    companion object {
        fun fromCode(code: String): SyncPullStage? =
            entries.firstOrNull { it.code.equals(code.trim(), ignoreCase = true) }
    }
}

class SyncDiagnosticException(
    val stage: SyncPullStage,
    val attemptId: String,
    val userMessage: String,
    val detailMeta: String = "",
    cause: Throwable? = null,
) : RuntimeException(userMessage.ifBlank { "阶段异常（${stage.code}）" }, cause)

/**
 * Redacted diagnostics formatter for cross-device sync failures:
 * - Never prints bare `null` in user-facing toasts.
 * - Never writes raw `stackTraceToString()` or credential-bearing exception messages into exportable logs.
 */
object SyncDiagnostics {
    private val random = SecureRandom()
    private val sensitiveClassTokens = listOf(
        "yaml", "snakeyaml", "json", "uri", "crypto", "cipher", "aead", "badtag", "pkcs", "key",
    )
    private val sensitiveMsgTokens = listOf(
        "password", "passwd", "secret", "token", "uuid", "#k=", "key=",
        "vless://", "vmess://", "trojan://", "ss://", "anytls://", "hy2://", "hysteria2://", "tuic://",
        "private", "auth", "bearer",
    )

    fun newAttemptId(): String {
        val bytes = ByteArray(4)
        random.nextBytes(bytes)
        return bytes.joinToString("") { String.format(Locale.US, "%02x", it.toInt() and 0xFF) }
    }

    fun isSensitiveThrowable(t: Throwable, rawMessage: String): Boolean {
        val clsLower = t.javaClass.name.lowercase(Locale.US)
        if (sensitiveClassTokens.any { clsLower.contains(it) }) return true
        val msgLower = rawMessage.lowercase(Locale.US)
        return sensitiveMsgTokens.any { msgLower.contains(it) }
    }

    fun classifyMessage(t: Throwable): String {
        val m = t.message ?: return "null"
        if (m.isBlank()) return "blank"
        if (isSensitiveThrowable(t, m)) return "redacted(len=${m.length})"
        val singleLine = m.replace('\r', ' ').replace('\n', ' ').trim()
        return if (singleLine.length > 120) singleLine.take(120) + "…" else singleLine
    }

    fun formatUserFacingMessage(err: Throwable, prefix: String): String {
        if (err is SyncDiagnosticException) {
            val clean = err.userMessage
                .takeIf { it.isNotBlank() && !it.equals("null", ignoreCase = true) }
                ?: "发生未提供原因的底层异常（${(err.cause ?: err).javaClass.simpleName.ifBlank { "Error" }}）"
            return "$prefix[${err.stage.zhLabel}]：$clean（编号 ${err.attemptId}）"
        }

        var cur: Throwable? = err
        var depth = 0
        while (cur != null && depth < 5) {
            val m = cur.message?.trim()
            if (!m.isNullOrEmpty() && !m.equals("null", ignoreCase = true)) {
                if (isSensitiveThrowable(cur, m)) {
                    val cls = cur.javaClass.simpleName.ifBlank { cur.javaClass.name }
                    return "$prefix：数据解析或解密校验失败（$cls）"
                }
                val safe = m.replace('\r', ' ').replace('\n', ' ').take(160)
                return "$prefix：$safe"
            }
            cur = cur.cause
            depth++
        }

        val cls = err.javaClass.simpleName.ifBlank { err.javaClass.name }
        return "$prefix：发生未提供原因的底层异常（$cls）"
    }

    fun formatSanitizedLogLine(operation: String, err: Throwable): String {
        val diag = err as? SyncDiagnosticException
        val root = diag?.cause ?: err
        val stageCode = diag?.stage?.code ?: "UNKNOWN"
        val attempt = diag?.attemptId ?: "none"
        val metaPart = diag?.detailMeta
            ?.replace('\r', ' ')
            ?.replace('\n', ' ')
            ?.trim()
            ?.take(120)
            ?.takeIf { it.isNotEmpty() }
            ?.let { " meta=$it" }
            ?: ""

        val causes = ArrayList<String>(4)
        var cur: Throwable? = root
        var depth = 0
        while (cur != null && depth < 4) {
            val name = cur.javaClass.simpleName.ifBlank { cur.javaClass.name }
            causes.add("$name(${classifyMessage(cur)})")
            cur = cur.cause
            depth++
        }

        val frameSource = root.stackTrace.takeIf { it.isNotEmpty() } ?: err.stackTrace
        val frames = frameSource.take(6).joinToString(" <- ") { el ->
            val shortCls = el.className.substringAfterLast('.')
            val file = el.fileName ?: "?"
            "$shortCls.${el.methodName}($file:${el.lineNumber})"
        }

        return "op=$operation attempt=$attempt stage=$stageCode$metaPart root=${root.javaClass.name} msg=${classifyMessage(root)} causes=[${causes.joinToString(" -> ")}] frames=[$frames]"
    }
}

/**
 * Hardened OkHttp [Dns] rejecting any hostname that resolves to even one private, loopback,
 * link-local, metadata, NAT64, or reserved IP address (prevents DNS rebinding SSRF).
 */
class PublicOnlyDns(
    private val resolver: (String) -> List<InetAddress> = { host ->
        InetAddress.getAllByName(host).toList()
    },
) : Dns {
    override fun lookup(hostname: String): List<InetAddress> {
        val addresses = try {
            resolver(hostname)
        } catch (uhe: UnknownHostException) {
            throw uhe
        } catch (t: Throwable) {
            throw UnknownHostException("DNS lookup failed for $hostname: ${t.message}").apply { initCause(t) }
        }
        if (addresses.isEmpty()) {
            throw UnknownHostException("Empty DNS response for $hostname")
        }
        for (addr in addresses) {
            if (SyncCrypto.isSpecialOrPrivateIp(addr)) {
                throw IOException("Blocked non-public relay IP: ${addr.hostAddress} ($hostname)")
            }
        }
        return addresses
    }
}

data class SyncPullResult(
    val zipBytes: ByteArray,
    val zipFpHex16: String,
    val preview: ShareBundlePreview,
    val sourceBaseUrl: String,
)

/**
 * Multi-NIC concurrent-race (`1500ms`) LAN/Relay sync client implementing Stage 18 Section 2.3:
 * - QR direct pull (`GET /sync/v1/bundle`)
 * - QR reverse push (`POST /sync/v1/bundle`, hard cap `<= 17 MiB`)
 * - 6-digit PIN `ECDH_P256` handshake (`GET /sync/v1/info` + `POST /sync/v1/pin-exchange`)
 * - Public zero-knowledge HTTPS relay download (`role=relay_url` + SSRF guard)
 * - Offline `.ccsync` + `file_key` decryption
 */
class LanSyncClient(
    private val raceClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(1500, TimeUnit.MILLISECONDS)
        .readTimeout(12_000, TimeUnit.MILLISECONDS)
        .writeTimeout(12_000, TimeUnit.MILLISECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .build(),
    private val relayClient: OkHttpClient = buildDefaultRelayClient(),
) {

    suspend fun pullBySyncUri(parsed: ParsedSyncUri): SyncPullResult = withContext(Dispatchers.IO) {
        val attemptId = SyncDiagnostics.newAttemptId()
        var stage = SyncPullStage.INFO
        var detailMeta = "role=${parsed.role.wireValue}"
        try {
            when (parsed.role) {
                SyncRole.PULL -> {
                    val baseUrls = buildCandidateBaseUrls(parsed.customEndpoint, parsed.hosts, parsed.port)
                    require(baseUrls.isNotEmpty()) { "同步二维码未提供可用的局域网或自定义地址" }
                    stage = SyncPullStage.INFO
                    detailMeta = "hosts=${baseUrls.size}"
                    val winnerBase = raceWinnerBaseUrlByInfo(
                        baseUrls = baseUrls,
                        expectedSid = parsed.sid,
                        expectedRole = SyncRole.PULL.wireValue,
                        attemptId = attemptId,
                    )
                    stage = SyncPullStage.BUNDLE_HEADERS
                    detailMeta = "winner_hosts=${baseUrls.size}"
                    val auth = SyncCrypto.computeAuthMac(parsed.keyBytes, "GET", "/sync/v1/bundle", parsed.sid)
                    val req = Request.Builder()
                        .url("$winnerBase/sync/v1/bundle")
                        .header("X-CatCloud-Sid", parsed.sid)
                        .header("X-CatCloud-Auth", auth)
                        .get()
                        .build()
                    val envelope = executeCallWithStats(
                        call = raceClient.newCall(req),
                        attemptId = attemptId,
                        headersStage = SyncPullStage.BUNDLE_HEADERS,
                        readStage = SyncPullStage.BUNDLE_READ,
                    )
                    detailMeta = "envelope_bytes=${envelope.size}"
                    val zipBytes = openRawEnvelopeWithStage(
                        envelope = envelope,
                        keyBytes = parsed.keyBytes,
                        expectedSid = parsed.sid,
                        attemptId = attemptId,
                    )
                    verifyAndBuildPullResult(
                        zipBytes = zipBytes,
                        expectedFp = parsed.fpHex,
                        sourceUrl = winnerBase,
                        attemptId = attemptId,
                    )
                }
                SyncRole.RELAY_URL -> {
                    val url = parsed.relayUrl ?: throw IllegalArgumentException("缺少公网中转 URL")
                    stage = SyncPullStage.BUNDLE_HEADERS
                    val (finalUrl, envelope) = executeRelayGetWithRedirects(url)
                    detailMeta = "envelope_bytes=${envelope.size}"
                    val zipBytes = openRawEnvelopeWithStage(
                        envelope = envelope,
                        keyBytes = parsed.keyBytes,
                        expectedSid = "",
                        attemptId = attemptId,
                    )
                    verifyAndBuildPullResult(
                        zipBytes = zipBytes,
                        expectedFp = parsed.fpHex,
                        sourceUrl = finalUrl,
                        attemptId = attemptId,
                    )
                }
                else -> throw IllegalArgumentException("当前 URI 角色 `${parsed.role.wireValue}` 不支持拉取")
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (sde: SyncDiagnosticException) {
            throw sde
        } catch (t: Throwable) {
            throw wrapStageError(stage, attemptId, detailMeta, t)
        }
    }

    suspend fun pushBySyncUri(parsed: ParsedSyncUri, zipBytes: ByteArray): String = withContext(Dispatchers.IO) {
        val attemptId = SyncDiagnostics.newAttemptId()
        var stage = SyncPullStage.PUSH_ENCRYPT
        var detailMeta = "zip_bytes=${zipBytes.size}"
        try {
            require(parsed.role == SyncRole.PUSH) { "仅支持 role=push 二维码反向推送" }
            val envelope = SyncCrypto.sealWithRawKey(zipBytes, parsed.keyBytes, sid = parsed.sid)
            require(envelope.size <= MAX_TRANSFER_BYTES) {
                "同步密文超过 17 MiB 传输上限 (${envelope.size} bytes)"
            }
            val baseUrls = buildCandidateBaseUrls(parsed.customEndpoint, parsed.hosts, parsed.port)
            require(baseUrls.isNotEmpty()) { "反推二维码未提供可用的接收端地址" }
            stage = SyncPullStage.INFO
            detailMeta = "hosts=${baseUrls.size} env_bytes=${envelope.size}"
            // First race read-only GET /sync/v1/info to elect a single winner, preventing duplicate POST delivery
            val winnerBase = raceWinnerBaseUrlByInfo(
                baseUrls = baseUrls,
                expectedSid = parsed.sid,
                expectedRole = SyncRole.PUSH.wireValue,
                attemptId = attemptId,
            )
            stage = SyncPullStage.PUSH_SEND
            val auth = SyncCrypto.computeAuthMac(parsed.keyBytes, "POST", "/sync/v1/bundle", parsed.sid)
            val req = Request.Builder()
                .url("$winnerBase/sync/v1/bundle")
                .header("X-CatCloud-Sid", parsed.sid)
                .header("X-CatCloud-Auth", auth)
                .post(envelope.toRequestBody(OCTET_MEDIA_TYPE))
                .build()
            executeCallWithStats(
                call = raceClient.newCall(req),
                attemptId = attemptId,
                headersStage = SyncPullStage.PUSH_SEND,
                readStage = SyncPullStage.PUSH_SEND,
            )
            winnerBase
        } catch (ce: CancellationException) {
            throw ce
        } catch (sde: SyncDiagnosticException) {
            throw sde
        } catch (t: Throwable) {
            throw wrapStageError(stage, attemptId, detailMeta, t)
        }
    }

    suspend fun pullWithPin(hostOrUrl: String, port: Int, pin: String): SyncPullResult = withContext(Dispatchers.IO) {
        val attemptId = SyncDiagnostics.newAttemptId()
        var stage = SyncPullStage.INFO
        var detailMeta = "mode=pin"
        try {
            val cleanPin = pin.trim()
            require(cleanPin.length >= 6) { "请输入完整的 6 位一次性配对码" }
            val base = normalizeSingleBaseUrl(hostOrUrl, port)
            val infoObj = fetchSyncInfo(base, attemptId)
            val sid = infoObj.getString("sid")
            val role = infoObj.optString("role", "pull")
            require(role.equals("pull", ignoreCase = true)) { "对端当前会话角色不是发送端 (role=$role)" }

            val challengeB64 = infoObj.getString("challenge_b64")
            val serverPubB64 = infoObj.getString("server_pub_p256_b64")
            val challengeBytes = Base64.getDecoder().decode(challengeB64)
            val serverPubKey = SyncCrypto.decodeP256PublicKeySec1(Base64.getDecoder().decode(serverPubB64))

            val clientKp = SyncCrypto.generateEcdhP256KeyPair()
            val clientPubB64 = Base64.getEncoder().encodeToString(SyncCrypto.encodeP256PublicKeySec1(clientKp.public))
            val proof = SyncCrypto.computePinProof(cleanPin, sid, challengeB64, serverPubB64, clientPubB64)

            val bodyJson = JSONObject().apply {
                put("sid", sid)
                put("client_pub_p256_b64", clientPubB64)
                put("proof", proof)
            }.toString()

            stage = SyncPullStage.BUNDLE_HEADERS
            val req = Request.Builder()
                .url("$base/sync/v1/pin-exchange")
                .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
                .build()
            val envelope = executeCallWithStats(
                call = raceClient.newCall(req),
                attemptId = attemptId,
                headersStage = SyncPullStage.BUNDLE_HEADERS,
                readStage = SyncPullStage.BUNDLE_READ,
            )
            detailMeta = "mode=pin envelope_bytes=${envelope.size}"

            stage = SyncPullStage.AEAD_OPEN
            val shared = SyncCrypto.computeEcdhSharedSecret(clientKp.private, serverPubKey)
            val kEphem = SyncCrypto.derivePinSessionKey(challengeBytes, shared, sid)
            val zipBytes = openRawEnvelopeWithStage(
                envelope = envelope,
                keyBytes = kEphem,
                expectedSid = sid,
                attemptId = attemptId,
            )
            verifyAndBuildPullResult(
                zipBytes = zipBytes,
                expectedFp = null,
                sourceUrl = base,
                attemptId = attemptId,
            )
        } catch (ce: CancellationException) {
            throw ce
        } catch (sde: SyncDiagnosticException) {
            throw sde
        } catch (t: Throwable) {
            throw wrapStageError(stage, attemptId, detailMeta, t)
        }
    }

    suspend fun pushWithPin(hostOrUrl: String, port: Int, pin: String, zipBytes: ByteArray): String =
        withContext(Dispatchers.IO) {
            val attemptId = SyncDiagnostics.newAttemptId()
            var stage = SyncPullStage.INFO
            var detailMeta = "mode=pin_push zip_bytes=${zipBytes.size}"
            try {
                val cleanPin = pin.trim()
                require(cleanPin.length >= 6) { "请输入完整的 6 位一次性配对码" }
                val base = normalizeSingleBaseUrl(hostOrUrl, port)
                val infoObj = fetchSyncInfo(base, attemptId)
                val sid = infoObj.getString("sid")
                val role = infoObj.optString("role", "push")
                require(role.equals("push", ignoreCase = true)) { "对端当前会话角色不是接收端 (role=$role)" }

                val challengeB64 = infoObj.getString("challenge_b64")
                val serverPubB64 = infoObj.getString("server_pub_p256_b64")
                val challengeBytes = Base64.getDecoder().decode(challengeB64)
                val serverPubKey = SyncCrypto.decodeP256PublicKeySec1(Base64.getDecoder().decode(serverPubB64))

                val clientKp = SyncCrypto.generateEcdhP256KeyPair()
                val clientPubB64 = Base64.getEncoder().encodeToString(SyncCrypto.encodeP256PublicKeySec1(clientKp.public))
                val proof = SyncCrypto.computePinProof(cleanPin, sid, challengeB64, serverPubB64, clientPubB64)

                val exchBody = JSONObject().apply {
                    put("sid", sid)
                    put("client_pub_p256_b64", clientPubB64)
                    put("proof", proof)
                }.toString()
                stage = SyncPullStage.PUSH_ENCRYPT
                val exchRespBytes = executeCallWithStats(
                    call = raceClient.newCall(
                        Request.Builder()
                            .url("$base/sync/v1/pin-exchange")
                            .post(exchBody.toRequestBody(JSON_MEDIA_TYPE))
                            .build(),
                    ),
                    attemptId = attemptId,
                    headersStage = SyncPullStage.INFO,
                    readStage = SyncPullStage.INFO,
                )
                val exchResp = JSONObject(exchRespBytes.toString(Charsets.UTF_8))
                require(exchResp.optBoolean("ok", false)) { "对端配对码校验未通过" }
                val sessionToken = exchResp.optString("session_token", "").trim()

                val shared = SyncCrypto.computeEcdhSharedSecret(clientKp.private, serverPubKey)
                val kEphem = SyncCrypto.derivePinSessionKey(challengeBytes, shared, sid)
                val envelope = SyncCrypto.sealWithRawKey(zipBytes, kEphem, sid = sid)
                require(envelope.size <= MAX_TRANSFER_BYTES) { "加密载荷超过 17 MiB 传输上限" }

                stage = SyncPullStage.PUSH_SEND
                detailMeta = "mode=pin_push env_bytes=${envelope.size}"
                val auth = SyncCrypto.computeAuthMac(kEphem, "POST", "/sync/v1/bundle", sid)
                val pushReqBuilder = Request.Builder()
                    .url("$base/sync/v1/bundle")
                    .header("X-CatCloud-Sid", sid)
                    .header("X-CatCloud-Auth", auth)
                    .post(envelope.toRequestBody(OCTET_MEDIA_TYPE))
                if (sessionToken.isNotEmpty()) {
                    pushReqBuilder.header("X-CatCloud-Session-Token", sessionToken)
                }
                executeCallWithStats(
                    call = raceClient.newCall(pushReqBuilder.build()),
                    attemptId = attemptId,
                    headersStage = SyncPullStage.PUSH_SEND,
                    readStage = SyncPullStage.PUSH_SEND,
                )
                base
            } catch (ce: CancellationException) {
                throw ce
            } catch (sde: SyncDiagnosticException) {
                throw sde
            } catch (t: Throwable) {
                throw wrapStageError(stage, attemptId, detailMeta, t)
            }
        }

    fun decryptOfflineCcsyncFile(
        ccsyncBytes: ByteArray,
        fileKeyUri: ParsedSyncUri? = null,
        password: String? = null,
    ): SyncPullResult {
        val attemptId = SyncDiagnostics.newAttemptId()
        var stage = SyncPullStage.ENVELOPE_HEADER
        val detailMeta = "offline_bytes=${ccsyncBytes.size}"
        try {
            val zipBytes = when {
                fileKeyUri != null -> {
                    require(fileKeyUri.role == SyncRole.FILE_KEY) { "需要 role=file_key 的密钥二维码" }
                    openRawEnvelopeWithStage(ccsyncBytes, fileKeyUri.keyBytes, expectedSid = "", attemptId = attemptId)
                }
                !password.isNullOrEmpty() -> {
                    validateEnvelopeMagicQuick(ccsyncBytes, attemptId)
                    stage = SyncPullStage.AEAD_OPEN
                    SyncCrypto.openWithPassword(ccsyncBytes, password, expectedSid = "")
                }
                else -> throw IllegalArgumentException("解密离线 .ccsync 文件需要密钥二维码或口令")
            }
            return verifyAndBuildPullResult(zipBytes, fileKeyUri?.fpHex, "offline:.ccsync", attemptId)
        } catch (ce: CancellationException) {
            throw ce
        } catch (sde: SyncDiagnosticException) {
            throw sde
        } catch (t: Throwable) {
            throw wrapStageError(stage, attemptId, detailMeta, t)
        }
    }

    private fun validateEnvelopeMagicQuick(envelope: ByteArray, attemptId: String) {
        val minLen = 30 + SyncCrypto.NONCE_LEN + SyncCrypto.TAG_LEN
        if (envelope.size < minLen) {
            throw SyncDiagnosticException(
                stage = SyncPullStage.ENVELOPE_HEADER,
                attemptId = attemptId,
                userMessage = "收到的加密包过短或已截断（仅 ${envelope.size} 字节）",
                detailMeta = "envelope_bytes=${envelope.size}",
            )
        }
        for (i in SyncCrypto.MAGIC.indices) {
            if (envelope[i] != SyncCrypto.MAGIC[i]) {
                throw SyncDiagnosticException(
                    stage = SyncPullStage.ENVELOPE_HEADER,
                    attemptId = attemptId,
                    userMessage = "加密同步包头标识无效，可能不是有效的 CatCloud 同步响应",
                    detailMeta = "envelope_bytes=${envelope.size}",
                )
            }
        }
    }

    private fun openRawEnvelopeWithStage(
        envelope: ByteArray,
        keyBytes: ByteArray,
        expectedSid: String?,
        attemptId: String,
    ): ByteArray {
        validateEnvelopeMagicQuick(envelope, attemptId)
        return try {
            SyncCrypto.openWithRawKey(envelope, keyBytes, expectedSid = expectedSid)
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            val stage = if (t is IllegalArgumentException) SyncPullStage.ENVELOPE_HEADER else SyncPullStage.AEAD_OPEN
            throw wrapStageError(stage, attemptId, "envelope_bytes=${envelope.size}", t)
        }
    }

    private fun fetchSyncInfo(base: String, attemptId: String): JSONObject {
        val req = Request.Builder().url("$base/sync/v1/info").get().build()
        val body = executeCallWithStats(
            call = raceClient.newCall(req),
            attemptId = attemptId,
            headersStage = SyncPullStage.INFO,
            readStage = SyncPullStage.INFO,
        )
        return JSONObject(body.toString(Charsets.UTF_8))
    }

    private fun verifyAndBuildPullResult(
        zipBytes: ByteArray,
        expectedFp: String?,
        sourceUrl: String,
        attemptId: String = SyncDiagnostics.newAttemptId(),
    ): SyncPullResult {
        var stage = SyncPullStage.FINGERPRINT
        val meta = "zip_bytes=${zipBytes.size}"
        try {
            val actualFp = SyncCrypto.bundleFingerprintHex16(zipBytes)
            if (!expectedFp.isNullOrBlank() && !actualFp.equals(expectedFp, ignoreCase = true)) {
                throw SyncDiagnosticException(
                    stage = SyncPullStage.FINGERPRINT,
                    attemptId = attemptId,
                    userMessage = "同步包完整性指纹校验失败 (expected=$expectedFp, actual=$actualFp)",
                    detailMeta = meta,
                )
            }
            stage = SyncPullStage.ZIP_CENTRAL
            val preview = ShareBundleCodec.previewShareBundleZip(zipBytes) { stageCode ->
                SyncPullStage.fromCode(stageCode)?.let { stage = it }
            }
            stage = SyncPullStage.READY
            return SyncPullResult(
                zipBytes = zipBytes,
                zipFpHex16 = actualFp,
                preview = preview,
                sourceBaseUrl = sourceUrl,
            )
        } catch (ce: CancellationException) {
            throw ce
        } catch (sde: SyncDiagnosticException) {
            throw sde
        } catch (t: Throwable) {
            throw wrapStageError(stage, attemptId, meta, t)
        }
    }

    private fun wrapStageError(
        stage: SyncPullStage,
        attemptId: String,
        detailMeta: String,
        cause: Throwable,
    ): SyncDiagnosticException {
        val raw = cause.message?.trim()
        val cls = cause.javaClass.simpleName.ifBlank { cause.javaClass.name }
        val userMsg = when {
            raw.isNullOrEmpty() || raw.equals("null", ignoreCase = true) -> {
                when (stage) {
                    SyncPullStage.BUNDLE_HEADERS, SyncPullStage.BUNDLE_READ ->
                        "局域网传输连接异常中断（$cls），请确认电脑与手机同网且未切换网络后重试"
                    SyncPullStage.AEAD_OPEN ->
                        "端到端解密校验失败（$cls），同步会话可能已过期或密钥不匹配"
                    else ->
                        "发生未提供原因的底层异常（$cls）"
                }
            }
            SyncDiagnostics.isSensitiveThrowable(cause, raw) -> {
                when (stage) {
                    SyncPullStage.AEAD_OPEN -> "端到端解密校验失败（$cls），请重新生成同步二维码后重试"
                    SyncPullStage.YAML_INIT, SyncPullStage.YAML_LOAD, SyncPullStage.NODE_CONVERT ->
                        "同步包内节点配置解析失败（$cls）"
                    else -> "数据格式解析校验失败（$cls）"
                }
            }
            else -> raw.replace('\r', ' ').replace('\n', ' ').take(160)
        }
        return SyncDiagnosticException(
            stage = stage,
            attemptId = attemptId,
            userMessage = userMsg,
            detailMeta = detailMeta,
            cause = cause,
        )
    }

    private fun buildCandidateBaseUrls(
        customEndpoint: String?,
        hosts: List<String>,
        port: Int?,
    ): List<String> {
        val out = LinkedHashSet<String>()
        if (!customEndpoint.isNullOrBlank()) {
            val clean = customEndpoint.trim().trimEnd('/')
            SyncCrypto.validateLanOrHttpsEndpoint(clean)
            out.add(clean)
        }
        if (port != null && port in 1..65535) {
            for (h in hosts) {
                val hostTrim = h.trim()
                if (hostTrim.isEmpty()) continue
                val formatted = if (hostTrim.contains(':') && !hostTrim.startsWith("[")) {
                    "http://[$hostTrim]:$port"
                } else {
                    "http://$hostTrim:$port"
                }
                if (runCatching { SyncCrypto.validateLanOrHttpsEndpoint(formatted) }.isSuccess) {
                    out.add(formatted)
                }
            }
        }
        return out.toList()
    }

    private fun normalizeSingleBaseUrl(hostOrUrl: String, port: Int): String {
        val trimmed = hostOrUrl.trim().trimEnd('/')
        val candidate = if (trimmed.startsWith("http://", true) || trimmed.startsWith("https://", true)) {
            trimmed
        } else {
            val h = if (trimmed.contains(':') && !trimmed.startsWith("[")) "[$trimmed]" else trimmed
            "http://$h:$port"
        }
        SyncCrypto.validateLanOrHttpsEndpoint(candidate)
        return candidate
    }

    /**
     * Execute a public HTTPS relay GET with automatic redirects strictly disabled.
     * Manually follows at most [MAX_RELAY_REDIRECTS] (3) 301/302/303/307/308 redirects,
     * resolving each hop via [URI.resolve] and re-validating via [SyncCrypto.validatePublicHttpsUrl].
     */
    internal fun executeRelayGetWithRedirects(initialUrl: String): Pair<String, ByteArray> {
        val strictClient = relayClient.newBuilder()
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
        var currentUrl = initialUrl.trim()
        var hops = 0
        while (true) {
            SyncCrypto.validatePublicHttpsUrl(currentUrl)
            val req = Request.Builder().url(currentUrl).get().build()
            strictClient.newCall(req).execute().use { resp ->
                if (resp.code in REDIRECT_STATUS_CODES) {
                    if (hops >= MAX_RELAY_REDIRECTS) {
                        throw IOException("公网中转重定向次数超过上限 ($MAX_RELAY_REDIRECTS)")
                    }
                    val location = resp.header("Location")?.trim()
                        ?.takeIf { it.isNotEmpty() }
                        ?: throw IOException("HTTP ${resp.code} 缺少 Location 重定向头")
                    val resolved = runCatching { URI(currentUrl).resolve(location).toString() }.getOrElse {
                        throw SecurityException("无效的重定向目标地址: $location")
                    }
                    SyncCrypto.validatePublicHttpsUrl(resolved)
                    currentUrl = resolved
                    hops++
                } else {
                    if (!resp.isSuccessful) {
                        throw IOException("HTTP ${resp.code}: ${resp.message}")
                    }
                    return currentUrl to readResponseBodyBounded(resp)
                }
            }
        }
    }

    /**
     * Concurrently probe read-only `GET /sync/v1/info` across all candidate NICs/endpoints,
     * verify `sid` (and optional `role`) match, and elect a single winning `baseUrl` before
     * executing any stateful GET/POST `/sync/v1/bundle`.
     */
    private suspend fun raceWinnerBaseUrlByInfo(
        baseUrls: List<String>,
        expectedSid: String,
        expectedRole: String? = null,
        attemptId: String = SyncDiagnostics.newAttemptId(),
    ): String = coroutineScope {
        val activeCalls = ArrayList<Pair<String, Call>>(baseUrls.size)
        val channel = Channel<Result<String>>(baseUrls.size)
        val remaining = java.util.concurrent.atomic.AtomicInteger(baseUrls.size)

        for (base in baseUrls) {
            val req = Request.Builder().url("$base/sync/v1/info").get().build()
            val call = raceClient.newCall(req)
            synchronized(activeCalls) { activeCalls.add(base to call) }
            launch(Dispatchers.IO) {
                try {
                    val res = try {
                        val body = executeCallBounded(call)
                        val obj = JSONObject(body.toString(Charsets.UTF_8))
                        val actualSid = obj.optString("sid", "").trim()
                        if (expectedSid.isNotEmpty() && actualSid != expectedSid) {
                            throw SecurityException("对端同步会话 sid 不匹配 (expected=$expectedSid, got=$actualSid)")
                        }
                        if (!expectedRole.isNullOrBlank()) {
                            val actualRole = obj.optString("role", "").trim()
                            if (actualRole.isNotEmpty() && !actualRole.equals(expectedRole, ignoreCase = true)) {
                                throw SecurityException("对端同步角色不匹配 (expected=$expectedRole, got=$actualRole)")
                            }
                        }
                        Result.success(base)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (t: Throwable) {
                        Result.failure(t)
                    }
                    channel.trySend(res)
                } finally {
                    if (remaining.decrementAndGet() == 0) {
                        channel.close()
                    }
                }
            }
        }

        var lastError: Throwable? = null
        var winner: String? = null
        try {
            for (res in channel) {
                if (res.isSuccess) {
                    winner = res.getOrThrow()
                    break
                } else {
                    lastError = res.exceptionOrNull()
                }
            }
        } finally {
            // Deterministically cancel any remaining in-flight sibling probe calls (skip winner)
            synchronized(activeCalls) {
                for ((base, c) in activeCalls) {
                    if (base != winner && !c.isCanceled()) c.cancel()
                }
            }
            coroutineContext.cancelChildren()
        }

        if (winner != null) {
            winner
        } else {
            val reason = lastError?.message?.takeIf { it.isNotBlank() && !it.equals("null", ignoreCase = true) }
                ?: lastError?.javaClass?.simpleName
                ?: "连接超时"
            throw SyncDiagnosticException(
                stage = SyncPullStage.INFO,
                attemptId = attemptId,
                userMessage = "无法连上电脑端（已探测 ${baseUrls.size} 个局域网地址：$reason），请确认同处同一 Wi-Fi 且电脑已放行局域网防火墙",
                detailMeta = "hosts=${baseUrls.size}",
                cause = lastError,
            )
        }
    }

    private fun executeCallWithStats(
        call: Call,
        attemptId: String,
        headersStage: SyncPullStage,
        readStage: SyncPullStage,
    ): ByteArray {
        var curStage = headersStage
        var httpCode = -1
        var declaredLen = -1L
        var totalRead = 0
        try {
            call.execute().use { resp ->
                httpCode = resp.code
                if (!resp.isSuccessful) {
                    val reason = resp.message.takeIf { it.isNotBlank() } ?: "status=$httpCode"
                    val hint = when (httpCode) {
                        410 -> "该一次性同步二维码已被使用或已过期，请在电脑端重新生成二维码"
                        403, 429 -> "身份校验未通过或会话已保护性销毁，请在电脑端重新生成二维码"
                        else -> "发送端返回 HTTP $httpCode（$reason）"
                    }
                    throw SyncDiagnosticException(
                        stage = headersStage,
                        attemptId = attemptId,
                        userMessage = hint,
                        detailMeta = "http=$httpCode",
                    )
                }
                val body = resp.body ?: throw SyncDiagnosticException(
                    stage = readStage,
                    attemptId = attemptId,
                    userMessage = "同步响应体为空",
                    detailMeta = "http=$httpCode",
                )
                declaredLen = body.contentLength()
                if (declaredLen > MAX_TRANSFER_BYTES) {
                    throw SyncDiagnosticException(
                        stage = readStage,
                        attemptId = attemptId,
                        userMessage = "响应体超过 17 MiB 安全上限（$declaredLen 字节）",
                        detailMeta = "http=$httpCode declared=$declaredLen",
                    )
                }
                curStage = readStage
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(8192)
                body.source().inputStream().use { ins ->
                    while (true) {
                        val n = ins.read(buf)
                        if (n < 0) break
                        totalRead += n
                        if (totalRead > MAX_TRANSFER_BYTES) {
                            throw SyncDiagnosticException(
                                stage = readStage,
                                attemptId = attemptId,
                                userMessage = "响应体超过 17 MiB 安全上限",
                                detailMeta = "http=$httpCode declared=$declaredLen read=$totalRead",
                            )
                        }
                        out.write(buf, 0, n)
                    }
                }
                if (declaredLen >= 0 && totalRead.toLong() != declaredLen) {
                    throw SyncDiagnosticException(
                        stage = readStage,
                        attemptId = attemptId,
                        userMessage = "同步数据包传输不完整（实收 $totalRead / 声明 $declaredLen 字节）",
                        detailMeta = "http=$httpCode declared=$declaredLen read=$totalRead",
                    )
                }
                return out.toByteArray()
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (sde: SyncDiagnosticException) {
            throw sde
        } catch (t: Throwable) {
            val meta = "http=$httpCode declared=$declaredLen read=$totalRead"
            throw wrapStageError(curStage, attemptId, meta, t)
        }
    }

    private fun executeCallBounded(call: Call): ByteArray {
        call.execute().use { resp ->
            if (!resp.isSuccessful) {
                throw IOException("HTTP ${resp.code}: ${resp.message}")
            }
            return readResponseBodyBounded(resp)
        }
    }

    private fun readResponseBodyBounded(resp: Response): ByteArray {
        val body = resp.body ?: throw IOException("空响应体")
        val source = body.source()
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        source.inputStream().use { ins ->
            while (true) {
                val n = ins.read(buf)
                if (n < 0) break
                total += n
                if (total > MAX_TRANSFER_BYTES) {
                    throw SecurityException("响应体超过 17 MiB 安全上限")
                }
                out.write(buf, 0, n)
            }
        }
        return out.toByteArray()
    }

    companion object {
        const val MAX_TRANSFER_BYTES = 17 * 1024 * 1024
        const val MAX_RELAY_REDIRECTS = 3
        private val REDIRECT_STATUS_CODES = setOf(301, 302, 303, 307, 308)
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
        private val OCTET_MEDIA_TYPE = "application/octet-stream".toMediaType()

        fun buildDefaultRelayClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(6000, TimeUnit.MILLISECONDS)
            .readTimeout(20_000, TimeUnit.MILLISECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .dns(PublicOnlyDns())
            .build()
    }
}
