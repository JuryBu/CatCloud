package io.github.jurybu.catcloud.update

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import androidx.annotation.RequiresApi
import androidx.core.content.FileProvider
import io.github.jurybu.catcloud.BuildConfig
import io.github.jurybu.catcloud.data.NodeFingerprint
import io.github.jurybu.catcloud.sync.PublicOnlyDns
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.Call
import okhttp3.Credentials
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URI
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * In-app APK update manager with strict SSRF & integrity enforcement:
 * - Manual hop-by-hop redirect tracking (`<= 5` hops), validating every hop against HTTPS:443
 *   and `AppUpdateValidator.ALLOWED_UPDATE_HOSTS`
 * - Direct connections use [PublicOnlyDns]; falls back to loopback HTTP proxy (`127.0.0.1:proxyPort`)
 *   with Basic auth (`catcloud` / `proxySecret`) only when direct transport fails
 * - Streaming APK download into `cacheDir/updates/<name>.apk.part` capped at 40 MiB with live SHA-256
 *   hashing, size verification, package archive validation (same package + no downgrade), and
 *   atomic rename
 */
class AppUpdateManager(
    private val appContext: Context,
) {

    private val directClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(8_000, TimeUnit.MILLISECONDS)
        .readTimeout(25_000, TimeUnit.MILLISECONDS)
        .writeTimeout(15_000, TimeUnit.MILLISECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .proxy(Proxy.NO_PROXY)
        .dns(PublicOnlyDns())
        .build()

    private val fastDirectClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(4_500, TimeUnit.MILLISECONDS)
        .readTimeout(7_500, TimeUnit.MILLISECONDS)
        .writeTimeout(6_000, TimeUnit.MILLISECONDS)
        .callTimeout(10_000, TimeUnit.MILLISECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .proxy(Proxy.NO_PROXY)
        .dns(PublicOnlyDns())
        .build()

    private val probeDirectClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(2_500, TimeUnit.MILLISECONDS)
        .readTimeout(3_500, TimeUnit.MILLISECONDS)
        .writeTimeout(2_500, TimeUnit.MILLISECONDS)
        .callTimeout(4_500, TimeUnit.MILLISECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .proxy(Proxy.NO_PROXY)
        .dns(PublicOnlyDns())
        .build()

    private val activeCalls = CopyOnWriteArraySet<Call>()
    private val downloadCancelled = AtomicBoolean(false)

    fun updatesDir(): File = File(appContext.cacheDir, UPDATES_SUBDIR)

    fun cleanupStaleDownloads(currentVersionCode: Int) {
        runCatching {
            val dir = updatesDir()
            if (!dir.isDirectory) return
            val files = dir.listFiles() ?: return
            val keptValidApks = ArrayList<File>()
            for (file in files) {
                if (!file.isFile) continue
                when {
                    file.name.endsWith(".part") || file.name.startsWith(STAGING_PREFIX) -> {
                        runCatching { file.delete() }
                    }
                    file.name.endsWith(".apk") -> {
                        val info = getPackageArchiveInfoCompat(appContext.packageManager, file.absolutePath)
                        val validUpgrade = info != null &&
                            info.packageName == appContext.packageName &&
                            getPackageVersionCodeCompat(info) > currentVersionCode.toLong()
                        if (validUpgrade) {
                            keptValidApks.add(file)
                        } else {
                            runCatching { file.delete() }
                        }
                    }
                    else -> {
                        runCatching { file.delete() }
                    }
                }
            }
            if (keptValidApks.size > 1) {
                keptValidApks
                    .sortedByDescending { it.lastModified() }
                    .drop(1)
                    .forEach { oldApk -> runCatching { oldApk.delete() } }
            }
        }
    }

    suspend fun checkForUpdate(
        currentVersion: String,
        currentVersionCode: Int,
        proxyPort: Int = 0,
        proxySecret: String = "",
        manifestUrl: String = AppUpdateValidator.DEFAULT_MANIFEST_URL,
    ): Result<AndroidUpdateManifest?> = withContext(Dispatchers.IO) {
        try {
            if (!AppUpdateValidator.validateDownloadUrl(manifestUrl)) {
                throw SecurityException("更新清单地址不在允许的 HTTPS 白名单内")
            }
            val manifest = fetchManifestMultiChannelRace(
                manifestUrl = manifestUrl,
                currentVersion = currentVersion,
                currentVersionCode = currentVersionCode,
                proxyPort = proxyPort,
                proxySecret = proxySecret,
            )
            val result = if (AppUpdateValidator.isNewerUpdate(manifest, currentVersion, currentVersionCode)) {
                manifest
            } else {
                null
            }
            Result.success(result)
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    fun findVerifiedCachedApk(manifest: AndroidUpdateManifest): File? {
        return runCatching {
            val dir = updatesDir()
            if (!dir.isDirectory) return@runCatching null
            val safeVersion = sanitizeVersionForFilename(manifest.version)
            val targetApk = File(dir, "CatCloud-$safeVersion-arm64-v8a.apk")
            if (targetApk.canonicalFile.parentFile != dir.canonicalFile) return@runCatching null
            if (targetApk.isFile && verifyExistingApk(targetApk, manifest)) targetApk else null
        }.getOrNull()
    }

    suspend fun downloadAndVerifyApk(
        manifest: AndroidUpdateManifest,
        proxyPort: Int = 0,
        proxySecret: String = "",
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit,
        onChannelProgress: ((downloadedBytes: Long, totalBytes: Long, channelLabel: String, speedBytesPerSec: Long) -> Unit)? = null,
    ): Result<File> = withContext(Dispatchers.IO) {
        downloadCancelled.set(false)
        var partFile: File? = null
        var stagingApk: File? = null
        var succeeded = false
        try {
            if (!AppUpdateValidator.validateDownloadUrl(manifest.apkUrl)) {
                throw SecurityException("安装包下载地址不在允许的 HTTPS 白名单内")
            }
            if (!AppUpdateValidator.isValidLowerSha256(manifest.sha256)) {
                throw SecurityException("安装包 SHA-256 校验值格式无效")
            }
            if (manifest.sizeBytes !in 1L..AppUpdateValidator.MAX_APK_BYTES) {
                throw SecurityException("安装包声明大小超出 40 MiB 安全上限")
            }

            val dir = updatesDir().apply {
                if (!exists() && !mkdirs()) {
                    throw IOException("无法创建更新缓存目录")
                }
            }
            val safeVersion = sanitizeVersionForFilename(manifest.version)
            val targetApk = File(dir, "CatCloud-$safeVersion-arm64-v8a.apk")
            if (targetApk.canonicalFile.parentFile != dir.canonicalFile) {
                throw SecurityException("非法的更新包目标路径")
            }

            if (targetApk.isFile) {
                if (verifyExistingApk(targetApk, manifest)) {
                    val total = targetApk.length()
                    onProgress(total, total)
                    onChannelProgress?.invoke(total, total, "已验证本地缓存", 0L)
                    succeeded = true
                    return@withContext Result.success(targetApk)
                } else {
                    runCatching { targetApk.delete() }
                }
            }

            val tmpPart = File(dir, "CatCloud-$safeVersion-arm64-v8a.apk.part")
            val tmpStaging = File(dir, "$STAGING_PREFIX$safeVersion-arm64-v8a.apk")
            if (tmpPart.canonicalFile.parentFile != dir.canonicalFile ||
                tmpStaging.canonicalFile.parentFile != dir.canonicalFile
            ) {
                throw SecurityException("非法的临时更新包路径")
            }
            partFile = tmpPart
            stagingApk = tmpStaging
            runCatching { if (tmpPart.exists()) tmpPart.delete() }
            runCatching { if (tmpStaging.exists()) tmpStaging.delete() }

            val hasProxy = proxyPort in 1..65535
            val proxyDownloadClient = if (hasProxy) buildProxyClient(proxyPort, proxySecret) else null
            val proxyProbeClient = if (hasProxy) buildProbeProxyClient(proxyPort, proxySecret) else null

            val transportUrls = AppUpdateValidator.buildCandidateTransportUrls(manifest.apkUrl)
            val rawChannels = buildList {
                if (hasProxy) {
                    add(
                        TransportChannel(
                            url = manifest.apkUrl,
                            viaProxy = true,
                            isOfficial = true,
                            label = AppUpdateValidator.describeChannelLabel(manifest.apkUrl, viaLocalProxy = true),
                        ),
                    )
                }
                for (u in transportUrls) {
                    val isOfficial = AppUpdateValidator.validateDownloadUrl(u)
                    add(
                        TransportChannel(
                            url = u,
                            viaProxy = false,
                            isOfficial = isOfficial,
                            label = AppUpdateValidator.describeChannelLabel(u, viaLocalProxy = false),
                        ),
                    )
                }
            }

            onChannelProgress?.invoke(0L, manifest.sizeBytes, "正在多通道测速择优…", 0L)
            val rankedChannels = probeFastestApkChannels(rawChannels, proxyProbeClient, manifest.sizeBytes)

            var lastError: Throwable? = null
            var downloadedOk = false
            for (ranked in rankedChannels) {
                val channel = ranked.channel
                if (downloadCancelled.get()) {
                    throw CancellationException("已取消下载")
                }
                runCatching { if (tmpPart.exists()) tmpPart.delete() }
                val client = if (channel.viaProxy) proxyDownloadClient!! else directClient
                try {
                    downloadAndVerifyPart(
                        client = client,
                        downloadUrl = channel.url,
                        channelLabel = channel.label,
                        manifest = manifest,
                        partFile = tmpPart,
                        supportsRange206 = ranked.supportsRange206,
                        onProgress = onProgress,
                        onChannelProgress = onChannelProgress,
                    )
                    downloadedOk = true
                    break
                } catch (ce: CancellationException) {
                    throw ce
                } catch (err: Throwable) {
                    runCatching { if (tmpPart.exists()) tmpPart.delete() }
                    lastError = err
                }
            }
            if (!downloadedOk) {
                throw lastError ?: IOException("所有下载通道均不可用，请稍后重试")
            }

            // PackageManager.getPackageArchiveInfo requires a `.apk` filename suffix on Android
            // (`PackageParser.isApkFile` / `ApkLiteParseUtils.isApkFile`); stage to `.apk` before parsing.
            atomicMoveToTarget(tmpPart, tmpStaging)
            verifyApkArchive(tmpStaging, manifest)
            atomicMoveToTarget(tmpStaging, targetApk)
            succeeded = true
            Result.success(targetApk)
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            Result.failure(t)
        } finally {
            if (!succeeded) {
                partFile?.let { f -> runCatching { if (f.exists()) f.delete() } }
                stagingApk?.let { f -> runCatching { if (f.exists()) f.delete() } }
            }
        }
    }

    fun cancelActiveDownload() {
        downloadCancelled.set(true)
        val snapshot = activeCalls.toList()
        activeCalls.clear()
        for (c in snapshot) {
            runCatching { c.cancel() }
        }
    }

    fun canRequestPackageInstalls(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            runCatching { appContext.packageManager.canRequestPackageInstalls() }.getOrDefault(false)
        } else {
            true
        }
    }

    fun buildUnknownSourcesPermissionIntent(): Intent {
        // Do NOT add FLAG_ACTIVITY_NEW_TASK: ActivityStarter immediately cancels startActivityForResult
        // when NEW_TASK is set, breaking auto-resume installation after granting unknown-sources permission.
        return Intent(
            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
            Uri.parse("package:${appContext.packageName}"),
        )
    }

    fun buildInstallApkIntent(apkFile: File): Intent {
        val apkUri = FileProvider.getUriForFile(
            appContext,
            "${BuildConfig.APPLICATION_ID}.fileprovider",
            apkFile,
        )
        return Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(apkUri, APK_MIME_TYPE)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            clipData = ClipData.newRawUri("apk", apkUri)
        }
    }

    private data class TransportChannel(
        val url: String,
        val viaProxy: Boolean,
        val isOfficial: Boolean,
        val label: String,
    )

    private data class ManifestRaceOutcome(
        val channel: TransportChannel,
        val manifest: AndroidUpdateManifest?,
        val error: Throwable?,
    )

    private data class RankedApkChannel(
        val channel: TransportChannel,
        val supportsRange206: Boolean,
    )

    private data class ApkProbeSample(
        val channel: TransportChannel,
        val originalIndex: Int,
        val reachable: Boolean,
        val supportsRange206: Boolean,
        val throughputBps: Long,
        val ttfbMs: Long,
    )

    private suspend fun fetchManifestMultiChannelRace(
        manifestUrl: String,
        currentVersion: String,
        currentVersionCode: Int,
        proxyPort: Int,
        proxySecret: String,
    ): AndroidUpdateManifest {
        val cacheBust = (System.currentTimeMillis() / 60_000L).toString()
        val hasProxy = proxyPort in 1..65535
        val proxyClient = if (hasProxy) buildFastProxyClient(proxyPort, proxySecret) else null

        val expandedUrls = AppUpdateValidator.buildCandidateTransportUrls(manifestUrl, cacheBustToken = cacheBust)
        val channels = buildList {
            if (hasProxy) {
                add(
                    TransportChannel(
                        url = manifestUrl,
                        viaProxy = true,
                        isOfficial = true,
                        label = AppUpdateValidator.describeChannelLabel(manifestUrl, viaLocalProxy = true),
                    ),
                )
            }
            for (u in expandedUrls) {
                val isOfficial = AppUpdateValidator.validateDownloadUrl(u)
                add(
                    TransportChannel(
                        url = u,
                        viaProxy = false,
                        isOfficial = isOfficial,
                        label = AppUpdateValidator.describeChannelLabel(u, viaLocalProxy = false),
                    ),
                )
            }
        }
        if (channels.isEmpty()) {
            throw SecurityException("没有可用的受信任更新通道")
        }

        return coroutineScope {
            val raceJob = SupervisorJob(coroutineContext[Job])
            val outcomeCh = Channel<ManifestRaceOutcome>(capacity = channels.size)
            for (ch in channels) {
                launch(Dispatchers.IO + raceJob) {
                    val outcome = try {
                        val client = if (ch.viaProxy) proxyClient!! else fastDirectClient
                        val rawJson = executeWithManualRedirects(
                            client = client,
                            initialUrl = ch.url,
                            acceptHeader = "application/json",
                            trackAsActiveDownload = false,
                        ) { resp ->
                            readBoundedUtf8(resp, AppUpdateValidator.MAX_MANIFEST_BYTES)
                        }
                        val parsed = AppUpdateValidator.parseManifestJson(rawJson)
                        ManifestRaceOutcome(ch, parsed, null)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (t: Throwable) {
                        ManifestRaceOutcome(ch, null, t)
                    }
                    outcomeCh.trySend(outcome)
                }
            }

            var bestManifest: AndroidUpdateManifest? = null
            var lastError: Throwable? = null
            var remaining = channels.size

            try {
                while (remaining > 0) {
                    val outcome = if (bestManifest != null) {
                        // Already have a valid up-to-date manifest from a mirror; allow a short
                        // 1.5s grace window for official/proxy channels to overtake stale mirrors.
                        withTimeoutOrNull(MANIFEST_STALE_GRACE_MS) { outcomeCh.receive() } ?: break
                    } else {
                        outcomeCh.receive()
                    }
                    remaining--
                    val m = outcome.manifest
                    if (m != null) {
                        val isBetter = bestManifest == null ||
                            AppUpdateValidator.isNewerUpdate(m, bestManifest.version, bestManifest.versionCode)
                        if (isBetter) {
                            bestManifest = m
                        }
                        if (outcome.channel.isOfficial ||
                            AppUpdateValidator.isNewerUpdate(m, currentVersion, currentVersionCode)
                        ) {
                            break
                        }
                    } else if (outcome.error != null) {
                        lastError = outcome.error
                    }
                }
            } finally {
                raceJob.cancelChildren()
                raceJob.cancel()
                outcomeCh.close()
            }

            bestManifest ?: throw IOException(
                "已并行尝试 ${channels.size} 条更新通道均未成功（${lastError?.message ?: "网络超时"}）",
                lastError,
            )
        }
    }

    private suspend fun probeFastestApkChannels(
        channels: List<TransportChannel>,
        proxyProbeClient: OkHttpClient?,
        expectedTotalBytes: Long,
    ): List<RankedApkChannel> {
        if (channels.size <= 1) {
            return channels.map { RankedApkChannel(it, supportsRange206 = expectedTotalBytes > 0L) }
        }
        return coroutineScope {
            val probeJob = SupervisorJob(coroutineContext[Job])
            val ch = Channel<ApkProbeSample>(capacity = channels.size)
            channels.forEachIndexed { idx, channel ->
                launch(Dispatchers.IO + probeJob) {
                    val sample = probeSingleApkChannel(
                        channel = channel,
                        originalIndex = idx,
                        client = if (channel.viaProxy) proxyProbeClient!! else probeDirectClient,
                        expectedTotalBytes = expectedTotalBytes,
                    )
                    ch.trySend(sample)
                }
            }

            val samplesByIndex = HashMap<Int, ApkProbeSample>(channels.size)
            try {
                withTimeoutOrNull(APK_PROBE_BUDGET_MS) {
                    repeat(channels.size) {
                        val s = ch.receive()
                        samplesByIndex[s.originalIndex] = s
                    }
                }
            } finally {
                probeJob.cancelChildren()
                probeJob.cancel()
                ch.close()
            }

            val allSamples = channels.mapIndexed { idx, channel ->
                samplesByIndex[idx] ?: ApkProbeSample(
                    channel = channel,
                    originalIndex = idx,
                    reachable = false,
                    supportsRange206 = false,
                    throughputBps = 0L,
                    ttfbMs = Long.MAX_VALUE,
                )
            }
            allSamples.sortedWith(
                compareByDescending<ApkProbeSample> { it.reachable }
                    .thenByDescending { it.throughputBps }
                    .thenByDescending { it.supportsRange206 }
                    .thenBy { it.ttfbMs }
                    .thenBy { it.originalIndex },
            ).map { RankedApkChannel(it.channel, it.supportsRange206) }
        }
    }

    private suspend fun probeSingleApkChannel(
        channel: TransportChannel,
        originalIndex: Int,
        client: OkHttpClient,
        expectedTotalBytes: Long,
    ): ApkProbeSample {
        val startedMs = SystemClock.elapsedRealtime()
        return try {
            executeWithManualRedirects(
                client = client,
                initialUrl = channel.url,
                acceptHeader = "application/octet-stream",
                trackAsActiveDownload = false,
                extraHeaders = mapOf(
                    "Range" to "bytes=0-${APK_PROBE_BYTES - 1}",
                    "Accept-Encoding" to "identity",
                ),
            ) { resp ->
                val body = resp.body ?: throw IOException("empty probe body")
                val rangeTotal = parseContentRangeTotal(resp.header("Content-Range"))
                val range206Ok = resp.code == 206 &&
                    (expectedTotalBytes <= 0L || rangeTotal == expectedTotalBytes)
                val buf = ByteArray(16 * 1024)
                val magic = ByteArray(4)
                var magicFilled = 0
                var readTotal = 0L
                var ttfbMs = -1L
                body.byteStream().use { input ->
                    while (readTotal < APK_PROBE_BYTES.toLong()) {
                        val want = minOf(buf.size, (APK_PROBE_BYTES.toLong() - readTotal).toInt())
                        val n = input.read(buf, 0, want)
                        if (n < 0) break
                        if (n == 0) continue
                        if (ttfbMs < 0L) {
                            ttfbMs = (SystemClock.elapsedRealtime() - startedMs).coerceAtLeast(1L)
                        }
                        if (magicFilled < 4) {
                            val take = minOf(4 - magicFilled, n)
                            System.arraycopy(buf, 0, magic, magicFilled, take)
                            magicFilled += take
                            if (magicFilled == 4 && !isZipMagic(magic)) {
                                throw IOException("non-APK probe header")
                            }
                        }
                        readTotal += n.toLong()
                    }
                }
                if (magicFilled < 4 || !isZipMagic(magic) || readTotal <= 0L) {
                    throw IOException("incomplete APK probe")
                }
                val elapsedMs = (SystemClock.elapsedRealtime() - startedMs).coerceAtLeast(1L)
                val effectiveTtfb = if (ttfbMs > 0L) ttfbMs else elapsedMs
                val bodyMs = (elapsedMs - effectiveTtfb).coerceAtLeast(20L)
                // Prefer sustained body transfer rate over pure TTFB so short-burst domestic mirrors
                // that throttle below 500 KB/s after the first window do not outrank fast proxy/official CDN.
                val bps = if (readTotal >= 64L * 1024L && elapsedMs > effectiveTtfb) {
                    (readTotal * 1000L) / bodyMs
                } else {
                    (readTotal * 1000L) / elapsedMs
                }
                ApkProbeSample(
                    channel = channel,
                    originalIndex = originalIndex,
                    reachable = true,
                    supportsRange206 = range206Ok,
                    throughputBps = bps,
                    ttfbMs = effectiveTtfb,
                )
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            ApkProbeSample(
                channel = channel,
                originalIndex = originalIndex,
                reachable = false,
                supportsRange206 = false,
                throughputBps = 0L,
                ttfbMs = Long.MAX_VALUE,
            )
        }
    }

    private fun parseContentRangeTotal(header: String?): Long? {
        val raw = header?.trim() ?: return null
        val slash = raw.lastIndexOf('/')
        if (slash < 0 || slash + 1 >= raw.length) return null
        return raw.substring(slash + 1).trim().toLongOrNull()
    }

    private fun isZipMagic(header: ByteArray): Boolean =
        header.size >= 4 &&
            header[0] == 0x50.toByte() &&
            header[1] == 0x4B.toByte() &&
            header[2] == 0x03.toByte() &&
            header[3] == 0x04.toByte()

    private suspend fun downloadAndVerifyPart(
        client: OkHttpClient,
        downloadUrl: String,
        channelLabel: String,
        manifest: AndroidUpdateManifest,
        partFile: File,
        supportsRange206: Boolean,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit,
        onChannelProgress: ((downloadedBytes: Long, totalBytes: Long, channelLabel: String, speedBytesPerSec: Long) -> Unit)? = null,
    ) {
        val canUseSegmented = supportsRange206 &&
            manifest.sizeBytes >= SEGMENTED_MIN_BYTES &&
            manifest.sizeBytes <= AppUpdateValidator.MAX_APK_BYTES
        if (canUseSegmented) {
            try {
                downloadSegmentedRangePart(
                    client = client,
                    downloadUrl = downloadUrl,
                    channelLabel = "$channelLabel · ${SEGMENT_CONCURRENCY}线程",
                    manifest = manifest,
                    partFile = partFile,
                    onProgress = onProgress,
                    onChannelProgress = onChannelProgress,
                )
                return
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                // Mirror or upstream may reject concurrent Range requests (e.g. 429/200);
                // clean partial file and fall back seamlessly to single-stream download.
                runCatching { if (partFile.exists()) partFile.delete() }
                if (downloadCancelled.get()) {
                    throw CancellationException("已取消下载")
                }
            }
        }
        downloadSingleStreamPart(
            client = client,
            downloadUrl = downloadUrl,
            channelLabel = channelLabel,
            manifest = manifest,
            partFile = partFile,
            onProgress = onProgress,
            onChannelProgress = onChannelProgress,
        )
    }

    private suspend fun downloadSegmentedRangePart(
        client: OkHttpClient,
        downloadUrl: String,
        channelLabel: String,
        manifest: AndroidUpdateManifest,
        partFile: File,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit,
        onChannelProgress: ((downloadedBytes: Long, totalBytes: Long, channelLabel: String, speedBytesPerSec: Long) -> Unit)?,
    ) {
        val totalBytes = manifest.sizeBytes
        val chunkCount = SEGMENT_CONCURRENCY
        val chunkSize = (totalBytes + chunkCount - 1L) / chunkCount
        val ranges = ArrayList<Pair<Long, Long>>(chunkCount)
        var cursor = 0L
        while (cursor < totalBytes) {
            val end = minOf(totalBytes - 1L, cursor + chunkSize - 1L)
            ranges.add(cursor to end)
            cursor = end + 1L
        }

        val downloadedTotal = AtomicLong(0L)
        val lastNotifyMs = AtomicLong(0L)
        val startedMs = SystemClock.elapsedRealtime()
        onProgress(0L, totalBytes)
        onChannelProgress?.invoke(0L, totalBytes, channelLabel, 0L)

        RandomAccessFile(partFile, "rw").use { raf ->
            raf.setLength(totalBytes)
            val fc = raf.channel
            coroutineScope {
                val jobs = ranges.map { (start, end) ->
                    val expectedLen = end - start + 1L
                    async(Dispatchers.IO) {
                        val ctx = currentCoroutineContext()
                        executeWithManualRedirects(
                            client = client,
                            initialUrl = downloadUrl,
                            acceptHeader = "application/octet-stream",
                            trackAsActiveDownload = true,
                            extraHeaders = mapOf(
                                "Range" to "bytes=$start-$end",
                                "Accept-Encoding" to "identity",
                            ),
                        ) { resp ->
                            if (resp.code != 206) {
                                throw IOException("通道不支持并发分片 (HTTP ${resp.code})")
                            }
                            val body = resp.body ?: throw IOException("分片响应体为空")
                            val buf = ByteArray(STREAM_BUFFER_BYTES)
                            var writePos = start
                            var chunkRead = 0L
                            body.byteStream().use { input ->
                                while (true) {
                                    if (downloadCancelled.get()) {
                                        throw CancellationException("已取消下载")
                                    }
                                    ctx.ensureActive()
                                    val n = input.read(buf)
                                    if (n < 0) break
                                    if (n == 0) continue
                                    chunkRead += n.toLong()
                                    if (chunkRead > expectedLen) {
                                        throw IOException("分片字节数超出请求范围")
                                    }
                                    val bb = ByteBuffer.wrap(buf, 0, n)
                                    while (bb.hasRemaining()) {
                                        val w = fc.write(bb, writePos)
                                        if (w <= 0) throw IOException("分片写盘失败")
                                        writePos += w.toLong()
                                    }
                                    val curDownloaded = downloadedTotal.addAndGet(n.toLong())
                                    val nowMs = SystemClock.elapsedRealtime()
                                    val prevMs = lastNotifyMs.get()
                                    if (nowMs - prevMs >= PROGRESS_NOTIFY_INTERVAL_MS &&
                                        lastNotifyMs.compareAndSet(prevMs, nowMs)
                                    ) {
                                        val elapsedMs = (nowMs - startedMs).coerceAtLeast(1L)
                                        val speedBps = (curDownloaded * 1000L) / elapsedMs
                                        onProgress(curDownloaded, totalBytes)
                                        onChannelProgress?.invoke(curDownloaded, totalBytes, channelLabel, speedBps)
                                    }
                                }
                            }
                            if (chunkRead != expectedLen) {
                                throw IOException("分片未完整到达（期望 $expectedLen，实收 $chunkRead）")
                            }
                        }
                    }
                }
                jobs.awaitAll()
            }
            runCatching { fc.force(true) }
        }

        val finalElapsedMs = (SystemClock.elapsedRealtime() - startedMs).coerceAtLeast(1L)
        val finalSpeed = (totalBytes * 1000L) / finalElapsedMs
        onProgress(totalBytes, totalBytes)
        onChannelProgress?.invoke(totalBytes, totalBytes, channelLabel, finalSpeed)

        if (partFile.length() != totalBytes) {
            throw IOException("安装包大小与清单不一致（期望 $totalBytes 字节，实际 ${partFile.length()} 字节）")
        }
        val actualSha = computeFileSha256(partFile)
        if (!actualSha.equals(manifest.sha256, ignoreCase = true)) {
            throw SecurityException("安装包 SHA-256 校验失败，已自动丢弃（防止中间人篡改或损坏）")
        }
    }

    private suspend fun downloadSingleStreamPart(
        client: OkHttpClient,
        downloadUrl: String,
        channelLabel: String,
        manifest: AndroidUpdateManifest,
        partFile: File,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit,
        onChannelProgress: ((downloadedBytes: Long, totalBytes: Long, channelLabel: String, speedBytesPerSec: Long) -> Unit)? = null,
    ) {
        val ctx = currentCoroutineContext()
        executeWithManualRedirects(
            client = client,
            initialUrl = downloadUrl,
            acceptHeader = "application/octet-stream",
            trackAsActiveDownload = true,
        ) { resp ->
            val body = resp.body ?: throw IOException("安装包响应体为空")
            val contentLen = body.contentLength()
            if (contentLen > AppUpdateValidator.MAX_APK_BYTES) {
                throw SecurityException("安装包体积超过 40 MiB 安全上限 ($contentLen bytes)")
            }
            val totalForUi = when {
                manifest.sizeBytes > 0L -> manifest.sizeBytes
                contentLen > 0L -> contentLen
                else -> 0L
            }

            val digest = MessageDigest.getInstance("SHA-256")
            val buffer = ByteArray(STREAM_BUFFER_BYTES)
            var downloaded = 0L
            var lastNotifyBytes = 0L
            var lastNotifyMs = 0L
            val startedMs = SystemClock.elapsedRealtime()

            onProgress(0L, totalForUi)
            onChannelProgress?.invoke(0L, totalForUi, channelLabel, 0L)

            body.byteStream().use { input ->
                FileOutputStream(partFile).use { fos ->
                    while (true) {
                        if (downloadCancelled.get()) {
                            throw CancellationException("已取消下载")
                        }
                        ctx.ensureActive()
                        val read = input.read(buffer)
                        if (read < 0) break
                        if (read == 0) continue

                        downloaded += read.toLong()
                        if (downloaded > AppUpdateValidator.MAX_APK_BYTES) {
                            throw SecurityException("安装包实际下载体积超过 40 MiB 安全上限")
                        }
                        digest.update(buffer, 0, read)
                        fos.write(buffer, 0, read)

                        val nowMs = SystemClock.elapsedRealtime()
                        if (downloaded - lastNotifyBytes >= PROGRESS_NOTIFY_STEP_BYTES ||
                            nowMs - lastNotifyMs >= PROGRESS_NOTIFY_INTERVAL_MS
                        ) {
                            val elapsedMs = (nowMs - startedMs).coerceAtLeast(1L)
                            val speedBps = (downloaded * 1000L) / elapsedMs
                            lastNotifyBytes = downloaded
                            lastNotifyMs = nowMs
                            onProgress(downloaded, totalForUi)
                            onChannelProgress?.invoke(downloaded, totalForUi, channelLabel, speedBps)
                        }
                    }
                    fos.flush()
                    runCatching { fos.fd.sync() }
                }
            }

            val finalElapsedMs = (SystemClock.elapsedRealtime() - startedMs).coerceAtLeast(1L)
            val finalSpeed = (downloaded * 1000L) / finalElapsedMs
            val uiTotal = if (totalForUi > 0L) totalForUi else downloaded
            onProgress(downloaded, uiTotal)
            onChannelProgress?.invoke(downloaded, uiTotal, channelLabel, finalSpeed)

            if (downloaded <= 0L) {
                throw IOException("下载的安装包为空")
            }
            if (manifest.sizeBytes > 0L && downloaded != manifest.sizeBytes) {
                throw IOException(
                    "安装包大小与清单不一致（期望 ${manifest.sizeBytes} 字节，实际 $downloaded 字节）",
                )
            }

            val actualSha256 = NodeFingerprint.toHexLower(digest.digest())
            if (actualSha256 != manifest.sha256) {
                throw SecurityException("安装包 SHA-256 完整性校验失败，已自动清理临时文件")
            }
        }
    }

    private suspend fun <T> executeWithManualRedirects(
        client: OkHttpClient,
        initialUrl: String,
        acceptHeader: String,
        trackAsActiveDownload: Boolean,
        extraHeaders: Map<String, String> = emptyMap(),
        handler: (Response) -> T,
    ): T {
        val ctx = currentCoroutineContext()
        var currentUrl = initialUrl.trim()
        var hops = 0

        while (true) {
            if (trackAsActiveDownload && downloadCancelled.get()) {
                throw CancellationException("已取消下载")
            }
            ctx.ensureActive()

            if (!AppUpdateValidator.validateTransportUrl(currentUrl)) {
                throw SecurityException("更新请求地址不在受信任的 HTTPS 白名单内")
            }

            val reqBuilder = Request.Builder()
                .url(currentUrl)
                .header("User-Agent", "CatCloud-Android/${BuildConfig.VERSION_NAME}")
                .header("Accept", acceptHeader)
                .get()
            for ((k, v) in extraHeaders) {
                reqBuilder.header(k, v)
            }
            val request = reqBuilder.build()

            val call = client.newCall(request)
            if (trackAsActiveDownload) {
                activeCalls.add(call)
                if (downloadCancelled.get()) {
                    call.cancel()
                    activeCalls.remove(call)
                    throw CancellationException("已取消下载")
                }
            }

            val cancelHandle = ctx[Job]?.invokeOnCompletion { cause ->
                if (cause != null) {
                    call.cancel()
                }
            }

            try {
                call.execute().use { resp ->
                    if (resp.code in REDIRECT_STATUS_CODES) {
                        if (hops >= AppUpdateValidator.MAX_REDIRECTS) {
                            throw IOException("更新请求重定向次数超过上限 (${AppUpdateValidator.MAX_REDIRECTS})")
                        }
                        val location = resp.header("Location")?.trim()
                            ?.takeIf { it.isNotEmpty() }
                            ?: throw IOException("HTTP ${resp.code} 响应缺少 Location 重定向头")
                        val resolved = runCatching { URI(currentUrl).resolve(location).toString() }.getOrElse {
                            throw SecurityException("无效的重定向目标地址")
                        }
                        if (!AppUpdateValidator.validateTransportUrl(resolved)) {
                            throw SecurityException("重定向目标不在允许的 HTTPS 更新白名单内")
                        }
                        currentUrl = resolved
                        hops++
                    } else {
                        if (!resp.isSuccessful) {
                            throw IOException("HTTP ${resp.code}: ${resp.message}")
                        }
                        return handler(resp)
                    }
                }
            } catch (ioe: IOException) {
                if (trackAsActiveDownload && downloadCancelled.get()) {
                    throw CancellationException("已取消下载")
                }
                ctx.ensureActive()
                throw ioe
            } finally {
                cancelHandle?.dispose()
                if (trackAsActiveDownload) {
                    activeCalls.remove(call)
                }
            }
        }
    }

    private fun buildProxyClient(proxyPort: Int, proxySecret: String): OkHttpClient =
        buildConfiguredProxyClient(proxyPort, proxySecret, connectMs = 10_000, readMs = 35_000, callMs = 0)

    private fun buildFastProxyClient(proxyPort: Int, proxySecret: String): OkHttpClient =
        buildConfiguredProxyClient(proxyPort, proxySecret, connectMs = 4_500, readMs = 7_500, callMs = 10_000)

    private fun buildProbeProxyClient(proxyPort: Int, proxySecret: String): OkHttpClient =
        buildConfiguredProxyClient(proxyPort, proxySecret, connectMs = 2_500, readMs = 3_500, callMs = 4_500)

    private fun buildConfiguredProxyClient(
        proxyPort: Int,
        proxySecret: String,
        connectMs: Long,
        readMs: Long,
        callMs: Long,
    ): OkHttpClient {
        val builder = OkHttpClient.Builder()
            .connectTimeout(connectMs, TimeUnit.MILLISECONDS)
            .readTimeout(readMs, TimeUnit.MILLISECONDS)
            .writeTimeout(15_000, TimeUnit.MILLISECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", proxyPort)))
        if (callMs > 0L) {
            builder.callTimeout(callMs, TimeUnit.MILLISECONDS)
        }
        if (proxySecret.isNotBlank()) {
            val basicCred = Credentials.basic("catcloud", proxySecret)
            builder.proxyAuthenticator { _, response ->
                if (response.request.header("Proxy-Authorization") != null) {
                    null
                } else {
                    response.request.newBuilder()
                        .header("Proxy-Authorization", basicCred)
                        .build()
                }
            }
        }
        return builder.build()
    }

    private fun readBoundedUtf8(resp: Response, maxBytes: Int): String {
        val body = resp.body ?: throw IOException("更新清单响应体为空")
        val contentLen = body.contentLength()
        if (contentLen > maxBytes.toLong()) {
            throw SecurityException("更新清单体积超过安全上限")
        }
        val out = ByteArrayOutputStream(minOf(maxBytes, 8192))
        val buf = ByteArray(4096)
        var total = 0
        body.byteStream().use { input ->
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                total += n
                if (total > maxBytes) {
                    throw SecurityException("更新清单实际体积超过安全上限")
                }
                out.write(buf, 0, n)
            }
        }
        return out.toByteArray().toString(Charsets.UTF_8)
    }

    private fun verifyExistingApk(apkFile: File, manifest: AndroidUpdateManifest): Boolean {
        return runCatching {
            val len = apkFile.length()
            if (len !in 1L..AppUpdateValidator.MAX_APK_BYTES) return false
            if (manifest.sizeBytes > 0L && len != manifest.sizeBytes) return false
            val sha = computeFileSha256(apkFile)
            if (sha != manifest.sha256) return false
            verifyApkArchive(apkFile, manifest)
            true
        }.getOrDefault(false)
    }

    private fun computeFileSha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(16 * 1024)
        FileInputStream(file).use { fis ->
            while (true) {
                val n = fis.read(buf)
                if (n < 0) break
                if (n > 0) digest.update(buf, 0, n)
            }
        }
        return NodeFingerprint.toHexLower(digest.digest())
    }

    private fun verifyApkArchive(apkFile: File, manifest: AndroidUpdateManifest) {
        val info = getPackageArchiveInfoCompat(appContext.packageManager, apkFile.absolutePath)
            ?: throw SecurityException("无法解析 APK 安装包元数据，文件可能损坏")
        if (info.packageName != appContext.packageName) {
            throw SecurityException("APK 包名与当前应用不一致 (${info.packageName})")
        }
        val archiveVersionCode = getPackageVersionCodeCompat(info)
        if (archiveVersionCode < BuildConfig.VERSION_CODE.toLong()) {
            throw SecurityException(
                "拒绝降级安装：安装包版本码 ($archiveVersionCode) 低于当前已安装版本 (${BuildConfig.VERSION_CODE})",
            )
        }
        if (archiveVersionCode < manifest.versionCode.toLong()) {
            throw SecurityException(
                "安装包版本码 ($archiveVersionCode) 低于清单声明版本码 (${manifest.versionCode})",
            )
        }
    }

    private fun atomicMoveToTarget(partFile: File, targetApk: File) {
        if (targetApk.exists() && !targetApk.delete()) {
            throw IOException("无法清理旧版缓存安装包")
        }
        if (partFile.renameTo(targetApk)) {
            return
        }
        try {
            Files.move(
                partFile.toPath(),
                targetApk.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        } catch (_: Throwable) {
            Files.move(
                partFile.toPath(),
                targetApk.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
            )
        }
    }

    private fun sanitizeVersionForFilename(version: String): String {
        val cleaned = version.trim()
        require(
            cleaned.isNotEmpty() &&
                cleaned.length <= 48 &&
                !cleaned.contains("..") &&
                cleaned.all { it in '0'..'9' || it in 'a'..'z' || it in 'A'..'Z' || it == '.' || it == '-' || it == '_' }
        ) {
            "更新版本号包含非法文件名字符"
        }
        return cleaned
    }

    private fun getPackageArchiveInfoCompat(pm: PackageManager, apkPath: String): PackageInfo? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            Api33PackageArchiveHelper.getArchiveInfo(pm, apkPath)
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageArchiveInfo(apkPath, 0)
        }
    }

    private fun getPackageVersionCodeCompat(info: PackageInfo): Long {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            Api28PackageVersionHelper.getLongVersionCode(info)
        } else {
            @Suppress("DEPRECATION")
            info.versionCode.toLong()
        }
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private object Api33PackageArchiveHelper {
        fun getArchiveInfo(pm: PackageManager, apkPath: String): PackageInfo? =
            pm.getPackageArchiveInfo(apkPath, PackageManager.PackageInfoFlags.of(0L))
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private object Api28PackageVersionHelper {
        fun getLongVersionCode(info: PackageInfo): Long = info.longVersionCode
    }

    companion object {
        private const val UPDATES_SUBDIR = "updates"
        private const val STAGING_PREFIX = ".staging-"
        private const val APK_MIME_TYPE = "application/vnd.android.package-archive"
        private const val PROGRESS_NOTIFY_STEP_BYTES = 64L * 1024L
        private const val PROGRESS_NOTIFY_INTERVAL_MS = 80L
        private const val MANIFEST_STALE_GRACE_MS = 1_500L
        private const val APK_PROBE_BUDGET_MS = 4_500L
        private const val APK_PROBE_BYTES = 256 * 1024
        private const val SEGMENT_CONCURRENCY = 4
        private const val SEGMENTED_MIN_BYTES = 2L * 1024L * 1024L
        private const val STREAM_BUFFER_BYTES = 64 * 1024
        private val REDIRECT_STATUS_CODES = setOf(301, 302, 303, 307, 308)
    }
}
