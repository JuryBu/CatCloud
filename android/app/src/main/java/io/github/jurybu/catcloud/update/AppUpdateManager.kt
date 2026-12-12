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
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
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
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URI
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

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
        .connectTimeout(10_000, TimeUnit.MILLISECONDS)
        .readTimeout(30_000, TimeUnit.MILLISECONDS)
        .writeTimeout(15_000, TimeUnit.MILLISECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .proxy(Proxy.NO_PROXY)
        .dns(PublicOnlyDns())
        .build()

    private val activeCall = AtomicReference<Call?>(null)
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
            val rawJson = fetchManifestWithFallback(manifestUrl, proxyPort, proxySecret)
            val manifest = AppUpdateValidator.parseManifestJson(rawJson)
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

            val directAttempt = try {
                downloadAndVerifyPart(directClient, manifest, tmpPart, onProgress)
                null
            } catch (ce: CancellationException) {
                throw ce
            } catch (se: SecurityException) {
                throw se
            } catch (err: Throwable) {
                runCatching { tmpPart.delete() }
                err
            }

            if (directAttempt != null) {
                if (downloadCancelled.get()) {
                    throw CancellationException("已取消下载")
                }
                if (proxyPort in 1..65535) {
                    val proxyClient = buildProxyClient(proxyPort, proxySecret)
                    try {
                        downloadAndVerifyPart(proxyClient, manifest, tmpPart, onProgress)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (se: SecurityException) {
                        runCatching { tmpPart.delete() }
                        throw se
                    } catch (proxyErr: Throwable) {
                        runCatching { tmpPart.delete() }
                        throw IOException(
                            "直连下载失败（${directAttempt.message}），通过本地代理回退也失败（${proxyErr.message}）",
                            proxyErr,
                        )
                    }
                } else {
                    throw directAttempt
                }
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
        activeCall.getAndSet(null)?.cancel()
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

    private suspend fun fetchManifestWithFallback(
        manifestUrl: String,
        proxyPort: Int,
        proxySecret: String,
    ): String {
        val directError = try {
            return executeWithManualRedirects(
                client = directClient,
                initialUrl = manifestUrl,
                acceptHeader = "application/json",
                trackAsActiveDownload = false,
            ) { resp ->
                readBoundedUtf8(resp, AppUpdateValidator.MAX_MANIFEST_BYTES)
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (se: SecurityException) {
            throw se
        } catch (err: Throwable) {
            err
        }

        if (proxyPort !in 1..65535) {
            throw directError
        }

        val proxyClient = buildProxyClient(proxyPort, proxySecret)
        return try {
            executeWithManualRedirects(
                client = proxyClient,
                initialUrl = manifestUrl,
                acceptHeader = "application/json",
                trackAsActiveDownload = false,
            ) { resp ->
                readBoundedUtf8(resp, AppUpdateValidator.MAX_MANIFEST_BYTES)
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (se: SecurityException) {
            throw se
        } catch (proxyErr: Throwable) {
            throw IOException(
                "检查更新直连失败（${directError.message}），代理回退也失败（${proxyErr.message}）",
                proxyErr,
            )
        }
    }

    private suspend fun downloadAndVerifyPart(
        client: OkHttpClient,
        manifest: AndroidUpdateManifest,
        partFile: File,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit,
    ) {
        val ctx = currentCoroutineContext()
        executeWithManualRedirects(
            client = client,
            initialUrl = manifest.apkUrl,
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
            val buffer = ByteArray(16 * 1024)
            var downloaded = 0L
            var lastNotifyBytes = 0L
            var lastNotifyMs = 0L

            onProgress(0L, totalForUi)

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
                            lastNotifyBytes = downloaded
                            lastNotifyMs = nowMs
                            onProgress(downloaded, totalForUi)
                        }
                    }
                    fos.flush()
                    runCatching { fos.fd.sync() }
                }
            }

            onProgress(downloaded, if (totalForUi > 0L) totalForUi else downloaded)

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

            if (!AppUpdateValidator.validateDownloadUrl(currentUrl)) {
                throw SecurityException("更新请求地址不在受信任的 HTTPS 白名单内")
            }

            val request = Request.Builder()
                .url(currentUrl)
                .header("User-Agent", "CatCloud-Android/${BuildConfig.VERSION_NAME}")
                .header("Accept", acceptHeader)
                .get()
                .build()

            val call = client.newCall(request)
            if (trackAsActiveDownload) {
                activeCall.set(call)
                if (downloadCancelled.get()) {
                    call.cancel()
                    activeCall.compareAndSet(call, null)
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
                        if (!AppUpdateValidator.validateDownloadUrl(resolved)) {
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
                    activeCall.compareAndSet(call, null)
                }
            }
        }
    }

    private fun buildProxyClient(proxyPort: Int, proxySecret: String): OkHttpClient {
        val builder = OkHttpClient.Builder()
            .connectTimeout(12_000, TimeUnit.MILLISECONDS)
            .readTimeout(45_000, TimeUnit.MILLISECONDS)
            .writeTimeout(15_000, TimeUnit.MILLISECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", proxyPort)))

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
        private val REDIRECT_STATUS_CODES = setOf(301, 302, 303, 307, 308)
    }
}
