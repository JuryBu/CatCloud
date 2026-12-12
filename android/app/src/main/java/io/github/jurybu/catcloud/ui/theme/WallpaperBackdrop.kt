package io.github.jurybu.catcloud.ui.theme

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ImageDecoder
import android.graphics.Matrix
import android.net.Uri
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.annotation.RequiresApi
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.BlurredEdgeTreatment
import androidx.compose.ui.draw.blur
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.unit.dp
import io.github.jurybu.catcloud.data.AppSettings
import io.github.jurybu.catcloud.data.ResolvedCatTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

@Immutable
data class WallpaperPresetSpec(
    val id: String,
    val label: String,
    val subtitle: String,
    val previewColors: List<Color>,
    val recommendedTheme: ResolvedCatTheme,
)

val WALLPAPER_PRESETS: List<WallpaperPresetSpec> = listOf(
    WallpaperPresetSpec(
        id = "preset:midnight-star",
        label = "午夜星海",
        subtitle = "深邃星夜与冰蓝星尘",
        previewColors = listOf(Color(0xFF070D1D), Color(0xFF142447), Color(0xFF223C6E)),
        recommendedTheme = ResolvedCatTheme.MIDNIGHT_BLUE,
    ),
    WallpaperPresetSpec(
        id = "preset:sunset-cloud",
        label = "晚霞猫云",
        subtitle = "暮色霞光与云海柔蓝",
        previewColors = listOf(Color(0xFF282038), Color(0xFF5E3F52), Color(0xFFC77D5C)),
        recommendedTheme = ResolvedCatTheme.WARM_DARK,
    ),
    WallpaperPresetSpec(
        id = "preset:moss-gold",
        label = "深苔流金",
        subtitle = "深炭松苔与琥珀暖金",
        previewColors = listOf(Color(0xFF101514), Color(0xFF1D2623), Color(0xFF33291D)),
        recommendedTheme = ResolvedCatTheme.WARM_DARK,
    ),
    WallpaperPresetSpec(
        id = "preset:warm-paper",
        label = "晨光暖雾",
        subtitle = "温润宣纸与晨曦暖雾",
        previewColors = listOf(Color(0xFFF8F1E4), Color(0xFFEADAC2), Color(0xFFDEC9AD)),
        recommendedTheme = ResolvedCatTheme.DAWN_LIGHT,
    ),
    WallpaperPresetSpec(
        id = "preset:summer-pink",
        label = "夏空粉霞",
        subtitle = "澄澈夏空与柔樱晚霞",
        previewColors = listOf(Color(0xFF9AC9FF), Color(0xFFEBE7F3), Color(0xFFFAD0C2)),
        recommendedTheme = ResolvedCatTheme.DAWN_LIGHT,
    ),
    WallpaperPresetSpec(
        id = "none",
        label = "纯净无图",
        subtitle = "极简主题纯色背景",
        previewColors = listOf(Color(0xFF1C2434), Color(0xFF131B2A)),
        recommendedTheme = ResolvedCatTheme.MIDNIGHT_BLUE,
    ),
)

/**
 * Pure Kotlin zero-dependency JPEG APP1/EXIF Orientation header parser (supports II & MM byte orders).
 * Returns standard EXIF orientation values 1..8, or 1 for non-JPEG / absent / malformed headers.
 */
internal object WallpaperExifParser {

    fun parseOrientation(bytes: ByteArray): Int {
        if (bytes.size < 4) return 1
        if (u8(bytes, 0) != 0xFF || u8(bytes, 1) != 0xD8) return 1

        var pos = 2
        while (pos + 3 < bytes.size) {
            if (u8(bytes, pos) != 0xFF) break
            while (pos < bytes.size && u8(bytes, pos) == 0xFF) {
                pos++
            }
            if (pos >= bytes.size) break
            val marker = u8(bytes, pos++)
            if (marker == 0xD9 || marker == 0xDA) break
            if (marker == 0x00 || marker == 0x01 || marker in 0xD0..0xD8) continue

            if (pos + 1 >= bytes.size) break
            val segLen = (u8(bytes, pos) shl 8) or u8(bytes, pos + 1)
            if (segLen < 2) break

            val payloadStart = pos + 2
            val payloadEnd = min(bytes.size, pos + segLen)
            if (marker == 0xE1 && payloadEnd - payloadStart >= 14) {
                val parsed = parseApp1Exif(bytes, payloadStart, payloadEnd)
                if (parsed in 1..8) return parsed
            }
            pos += segLen
        }
        return 1
    }

    private fun parseApp1Exif(bytes: ByteArray, start: Int, end: Int): Int {
        if (
            u8(bytes, start) != 0x45 || // 'E'
            u8(bytes, start + 1) != 0x78 || // 'x'
            u8(bytes, start + 2) != 0x69 || // 'i'
            u8(bytes, start + 3) != 0x66 || // 'f'
            u8(bytes, start + 4) != 0x00 ||
            u8(bytes, start + 5) != 0x00
        ) {
            return 0
        }
        val tiffStart = start + 6
        if (tiffStart + 8 > end) return 0

        val b0 = u8(bytes, tiffStart)
        val b1 = u8(bytes, tiffStart + 1)
        val littleEndian = when {
            b0 == 0x49 && b1 == 0x49 -> true // "II"
            b0 == 0x4D && b1 == 0x4D -> false // "MM"
            else -> return 0
        }
        if (readU16(bytes, tiffStart + 2, littleEndian) != 42) return 0

        val ifdOffset = readU32(bytes, tiffStart + 4, littleEndian)
        if (ifdOffset < 8L || ifdOffset > (end - tiffStart - 2).toLong()) return 0

        val ifdStart = tiffStart + ifdOffset.toInt()
        if (ifdStart + 2 > end) return 0

        val entryCount = readU16(bytes, ifdStart, littleEndian)
        for (i in 0 until entryCount) {
            val entryOffset = ifdStart + 2 + i * 12
            if (entryOffset + 12 > end) break
            val tag = readU16(bytes, entryOffset, littleEndian)
            if (tag == 0x0112) {
                val value = readU16(bytes, entryOffset + 8, littleEndian)
                return if (value in 1..8) value else 1
            }
        }
        return 1
    }

    private fun u8(bytes: ByteArray, index: Int): Int = bytes[index].toInt() and 0xFF

    private fun readU16(bytes: ByteArray, offset: Int, littleEndian: Boolean): Int {
        val b0 = u8(bytes, offset)
        val b1 = u8(bytes, offset + 1)
        return if (littleEndian) (b1 shl 8) or b0 else (b0 shl 8) or b1
    }

    private fun readU32(bytes: ByteArray, offset: Int, littleEndian: Boolean): Long {
        val b0 = u8(bytes, offset).toLong()
        val b1 = u8(bytes, offset + 1).toLong()
        val b2 = u8(bytes, offset + 2).toLong()
        val b3 = u8(bytes, offset + 3).toLong()
        return if (littleEndian) {
            (b3 shl 24) or (b2 shl 16) or (b1 shl 8) or b0
        } else {
            (b0 shl 24) or (b1 shl 16) or (b2 shl 8) or b3
        }
    }
}

/**
 * Pure Kotlin 3-pass separable box blur approximating Gaussian blur in O(width * height) time.
 * Used exclusively on API 26-30 for downscaled custom wallpaper bitmaps (<= 360px long edge).
 */
internal object WallpaperBoxBlur {

    fun blurPixelsInPlace(pixels: IntArray, width: Int, height: Int, radius: Int, passes: Int = 3) {
        if (width <= 1 || height <= 1 || radius <= 0 || pixels.size < width * height) return
        val effectiveRadius = radius.coerceAtMost(max(width, height) - 1).coerceAtLeast(1)
        val temp = IntArray(width * height)
        repeat(passes.coerceIn(1, 4)) {
            horizontalPass(pixels, temp, width, height, effectiveRadius)
            verticalPass(temp, pixels, width, height, effectiveRadius)
        }
    }

    private fun horizontalPass(src: IntArray, dst: IntArray, width: Int, height: Int, radius: Int) {
        val window = radius * 2 + 1
        val halfWindow = window / 2
        val maxX = width - 1
        for (y in 0 until height) {
            val rowOffset = y * width
            var rSum = 0
            var gSum = 0
            var bSum = 0
            for (k in -radius..radius) {
                val px = src[rowOffset + k.coerceIn(0, maxX)]
                rSum += (px ushr 16) and 0xFF
                gSum += (px ushr 8) and 0xFF
                bSum += px and 0xFF
            }
            for (x in 0 until width) {
                dst[rowOffset + x] =
                    (0xFF shl 24) or
                    (((rSum + halfWindow) / window) shl 16) or
                    (((gSum + halfWindow) / window) shl 8) or
                    ((bSum + halfWindow) / window)

                val removePx = src[rowOffset + (x - radius).coerceIn(0, maxX)]
                val addPx = src[rowOffset + (x + radius + 1).coerceIn(0, maxX)]
                rSum += ((addPx ushr 16) and 0xFF) - ((removePx ushr 16) and 0xFF)
                gSum += ((addPx ushr 8) and 0xFF) - ((removePx ushr 8) and 0xFF)
                bSum += (addPx and 0xFF) - (removePx and 0xFF)
            }
        }
    }

    private fun verticalPass(src: IntArray, dst: IntArray, width: Int, height: Int, radius: Int) {
        val window = radius * 2 + 1
        val halfWindow = window / 2
        val maxY = height - 1
        for (x in 0 until width) {
            var rSum = 0
            var gSum = 0
            var bSum = 0
            for (k in -radius..radius) {
                val px = src[k.coerceIn(0, maxY) * width + x]
                rSum += (px ushr 16) and 0xFF
                gSum += (px ushr 8) and 0xFF
                bSum += px and 0xFF
            }
            for (y in 0 until height) {
                dst[y * width + x] =
                    (0xFF shl 24) or
                    (((rSum + halfWindow) / window) shl 16) or
                    (((gSum + halfWindow) / window) shl 8) or
                    ((bSum + halfWindow) / window)

                val removePx = src[(y - radius).coerceIn(0, maxY) * width + x]
                val addPx = src[(y + radius + 1).coerceIn(0, maxY) * width + x]
                rSum += ((addPx ushr 16) and 0xFF) - ((removePx ushr 16) and 0xFF)
                gSum += ((addPx ushr 8) and 0xFF) - ((removePx ushr 8) and 0xFF)
                bSum += (addPx and 0xFF) - (removePx and 0xFF)
            }
        }
    }
}

object WallpaperStorage {

    private const val APPEARANCE_DIR_NAME = "appearance"
    private const val CUSTOM_FILE_PREFIX = "wallpaper_custom_"
    private const val MAX_WALLPAPER_EDGE_PX = 1600
    private const val MAX_EXIF_HEADER_BYTES = 128 * 1024
    private const val MAX_IMPORT_RAW_BYTES = 48L * 1024L * 1024L
    private const val JPEG_QUALITY = 88
    private val SAFE_FILENAME_RE = Regex("^[A-Za-z0-9._-]{1,120}$")

    fun wallpaperDir(context: Context): File =
        File(context.filesDir, APPEARANCE_DIR_NAME)

    internal fun sanitizeFileName(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed == "." || trimmed == ".." || trimmed.contains("..")) return ""
        return if (SAFE_FILENAME_RE.matches(trimmed)) trimmed else ""
    }

    internal fun copyStreamBounded(input: InputStream, dst: File, maxBytes: Long = MAX_IMPORT_RAW_BYTES): Long {
        var total = 0L
        val buf = ByteArray(16 * 1024)
        FileOutputStream(dst).use { fos ->
            while (true) {
                val read = input.read(buf)
                if (read < 0) break
                if (read == 0) continue
                total += read.toLong()
                if (total > maxBytes) {
                    throw IllegalArgumentException("所选图片体积过大（超过 ${maxBytes / (1024L * 1024L)} MiB）")
                }
                fos.write(buf, 0, read)
            }
            fos.flush()
        }
        if (total <= 0L) {
            throw IllegalArgumentException("所选图片文件为空")
        }
        return total
    }

    internal fun computeSampleAndTarget(
        rawW: Int,
        rawH: Int,
        maxEdge: Int = MAX_WALLPAPER_EDGE_PX,
    ): Triple<Int, Int, Int> {
        require(rawW > 0 && rawH > 0) { "不支持的图片格式，请选择常见相册图片" }
        var sampleSize = 1
        while (max(rawW / (sampleSize * 2), rawH / (sampleSize * 2)) >= maxEdge) {
            sampleSize *= 2
        }
        val longEdge = max(rawW, rawH)
        return if (longEdge > maxEdge) {
            val ratio = maxEdge.toFloat() / longEdge.toFloat()
            val targetW = (rawW * ratio).roundToInt().coerceAtLeast(1)
            val targetH = (rawH * ratio).roundToInt().coerceAtLeast(1)
            Triple(sampleSize, targetW, targetH)
        } else {
            Triple(sampleSize, rawW, rawH)
        }
    }

    suspend fun importCustomWallpaper(context: Context, uri: Uri): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                // Copy once into private cache so single-use/OEM content URIs never fail on re-open.
                val rawStaging = File(context.cacheDir, "wallpaper_import_${System.currentTimeMillis()}.bin")
                try {
                    val stream = openWallpaperInputStream(context, uri)
                        ?: throw IllegalArgumentException("无法读取所选图片文件")
                    stream.use { ins ->
                        copyStreamBounded(ins, rawStaging, MAX_IMPORT_RAW_BYTES)
                    }

                    val oriented = decodeAndOrientWallpaperFile(rawStaging)
                        ?: throw IllegalArgumentException("不支持的图片格式，请选择常见相册图片")

                    val dir = wallpaperDir(context)
                    if (!dir.exists() && !dir.mkdirs()) {
                        oriented.recycle()
                        throw IllegalStateException("无法创建壁纸存储目录")
                    }

                    val fileName = "${CUSTOM_FILE_PREFIX}${System.currentTimeMillis()}.jpg"
                    val targetFile = File(dir, fileName)
                    val tmpFile = File(dir, "$fileName.tmp")
                    try {
                        FileOutputStream(tmpFile).use { fos ->
                            val ok = oriented.compress(Bitmap.CompressFormat.JPEG, JPEG_QUALITY, fos)
                            if (!ok) throw IllegalStateException("壁纸编码写入失败")
                            fos.fd.sync()
                        }
                        tmpFile.setReadable(false, false)
                        tmpFile.setReadable(true, true)
                        tmpFile.setWritable(false, false)
                        tmpFile.setWritable(true, true)
                        if (!tmpFile.renameTo(targetFile)) {
                            targetFile.delete()
                            if (!tmpFile.renameTo(targetFile)) {
                                throw IllegalStateException("保存壁纸文件失败")
                            }
                        }
                    } finally {
                        oriented.recycle()
                        if (tmpFile.exists()) {
                            runCatching { tmpFile.delete() }
                        }
                    }

                    cleanupOldCustomFiles(dir, keepFileName = fileName)
                    fileName
                } finally {
                    if (rawStaging.exists()) {
                        runCatching { rawStaging.delete() }
                    }
                }
            }
        }

    private fun openWallpaperInputStream(context: Context, uri: Uri): InputStream? {
        runCatching { context.contentResolver.openInputStream(uri) }.getOrNull()?.let { return it }
        runCatching { context.contentResolver.openFileDescriptor(uri, "r") }.getOrNull()?.let { pfd ->
            return ParcelFileDescriptor.AutoCloseInputStream(pfd)
        }
        if (uri.scheme.equals("file", ignoreCase = true)) {
            val path = uri.path
            if (!path.isNullOrBlank()) {
                val f = File(path)
                if (f.isFile && f.canRead()) {
                    return runCatching { FileInputStream(f) }.getOrNull()
                }
            }
        }
        return null
    }

    private fun decodeAndOrientWallpaperFile(rawFile: File): Bitmap? {
        // API 28+: prefer ImageDecoder (handles JPEG/PNG/WebP/HEIC/HEIF/AVIF & auto-applies EXIF).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { Api28ImageDecoderHelper.decodeScaledSoftware(rawFile, MAX_WALLPAPER_EDGE_PX) }
                .getOrNull()
                ?.let { return it }
        }

        // Universal BitmapFactory fallback (never treat inJustDecodeBounds=true null return as an error!).
        val orientation = readExifOrientationFromFile(rawFile)
        val boundsOpts = BitmapFactory.Options().apply {
            inJustDecodeBounds = true
        }
        BitmapFactory.decodeFile(rawFile.absolutePath, boundsOpts)
        val rawW = boundsOpts.outWidth
        val rawH = boundsOpts.outHeight
        if (rawW <= 0 || rawH <= 0) {
            return null
        }

        val (sampleSize, _, _) = computeSampleAndTarget(rawW, rawH, MAX_WALLPAPER_EDGE_PX)
        val decodeOpts = BitmapFactory.Options().apply {
            inSampleSize = sampleSize
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        val sampled = BitmapFactory.decodeFile(rawFile.absolutePath, decodeOpts) ?: return null

        val scaled = try {
            val longEdge = max(sampled.width, sampled.height)
            if (longEdge > MAX_WALLPAPER_EDGE_PX) {
                val ratio = MAX_WALLPAPER_EDGE_PX.toFloat() / longEdge.toFloat()
                val targetW = (sampled.width * ratio).roundToInt().coerceAtLeast(1)
                val targetH = (sampled.height * ratio).roundToInt().coerceAtLeast(1)
                Bitmap.createScaledBitmap(sampled, targetW, targetH, true).also { next ->
                    if (next !== sampled) sampled.recycle()
                }
            } else {
                sampled
            }
        } catch (t: Throwable) {
            sampled.recycle()
            throw t
        }

        return try {
            applyExifOrientation(scaled, orientation)
        } catch (t: Throwable) {
            scaled.recycle()
            throw t
        }
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private object Api28ImageDecoderHelper {
        fun decodeScaledSoftware(file: File, maxEdge: Int): Bitmap {
            val source = ImageDecoder.createSource(file)
            return ImageDecoder.decodeBitmap(source) { decoder, info, _ ->
                decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                val w = info.size.width
                val h = info.size.height
                val longEdge = max(w, h)
                if (longEdge > maxEdge && w > 0 && h > 0) {
                    val ratio = maxEdge.toFloat() / longEdge.toFloat()
                    val targetW = (w * ratio).roundToInt().coerceAtLeast(1)
                    val targetH = (h * ratio).roundToInt().coerceAtLeast(1)
                    decoder.setTargetSize(targetW, targetH)
                }
            }
        }
    }

    suspend fun loadCustomWallpaperBitmap(context: Context, fileName: String): ImageBitmap? =
        withContext(Dispatchers.IO) {
            runCatching {
                val safeName = sanitizeFileName(fileName)
                if (safeName.isEmpty()) return@runCatching null
                val dir = wallpaperDir(context)
                val target = File(dir, safeName)
                if (!target.isFile) return@runCatching null
                val canonicalDir = dir.canonicalFile
                val canonicalTarget = target.canonicalFile
                if (canonicalTarget.parentFile != canonicalDir) return@runCatching null

                val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                BitmapFactory.decodeFile(canonicalTarget.absolutePath, bounds)
                val rawW = bounds.outWidth
                val rawH = bounds.outHeight
                if (rawW <= 0 || rawH <= 0) return@runCatching null

                var sampleSize = 1
                while (max(rawW / (sampleSize * 2), rawH / (sampleSize * 2)) >= MAX_WALLPAPER_EDGE_PX) {
                    sampleSize *= 2
                }
                val decodeOpts = BitmapFactory.Options().apply {
                    inSampleSize = sampleSize
                    inPreferredConfig = Bitmap.Config.ARGB_8888
                }
                val bitmap = BitmapFactory.decodeFile(canonicalTarget.absolutePath, decodeOpts)
                    ?: return@runCatching null
                bitmap.asImageBitmap()
            }.getOrNull()
        }

    fun clearCustomWallpapers(context: Context) {
        val dir = wallpaperDir(context)
        if (!dir.isDirectory) return
        dir.listFiles()?.forEach { file ->
            if (file.isFile && (file.name.startsWith(CUSTOM_FILE_PREFIX) || file.name.startsWith("wallpaper_custom"))) {
                runCatching { file.delete() }
            }
        }
        CompatBlurCache.clear()
    }

    private fun cleanupOldCustomFiles(dir: File, keepFileName: String) {
        dir.listFiles()?.forEach { file ->
            if (file.isFile && file.name != keepFileName && file.name.startsWith("wallpaper_custom")) {
                runCatching { file.delete() }
            }
        }
    }

    private fun readExifOrientationFromFile(file: File): Int = runCatching {
        FileInputStream(file).use { ins ->
            val out = ByteArrayOutputStream(8192)
            val buffer = ByteArray(4096)
            var total = 0
            while (total < MAX_EXIF_HEADER_BYTES) {
                val read = ins.read(buffer, 0, min(buffer.size, MAX_EXIF_HEADER_BYTES - total))
                if (read <= 0) break
                out.write(buffer, 0, read)
                total += read
            }
            WallpaperExifParser.parseOrientation(out.toByteArray())
        }
    }.getOrDefault(1)

    private fun applyExifOrientation(source: Bitmap, orientation: Int): Bitmap {
        val matrix = Matrix()
        when (orientation) {
            2 -> matrix.postScale(-1f, 1f)
            3 -> matrix.postRotate(180f)
            4 -> matrix.postScale(1f, -1f)
            5 -> {
                matrix.postRotate(90f)
                matrix.postScale(-1f, 1f)
            }
            6 -> matrix.postRotate(90f)
            7 -> {
                matrix.postRotate(270f)
                matrix.postScale(-1f, 1f)
            }
            8 -> matrix.postRotate(270f)
            else -> return source
        }
        val transformed = Bitmap.createBitmap(source, 0, 0, source.width, source.height, matrix, true)
        if (transformed !== source) {
            source.recycle()
        }
        return transformed
    }
}

/**
 * Shared single-slot cache so full-screen backdrop and live preview sandbox on API 26-30
 * reuse the exact same blurred ImageBitmap without running duplicate blur passes.
 */
private object CompatBlurCache {
    private var lastKey: String? = null
    private var lastBitmap: ImageBitmap? = null

    @Synchronized
    fun get(key: String): ImageBitmap? = if (lastKey == key) lastBitmap else null

    @Synchronized
    fun put(key: String, bitmap: ImageBitmap) {
        lastKey = key
        lastBitmap = bitmap
    }

    @Synchronized
    fun clear() {
        lastKey = null
        lastBitmap = null
    }
}

private const val COMPAT_BLUR_MAX_EDGE_PX = 360

private fun blurBitmapCompat(source: ImageBitmap, blurDp: Int): ImageBitmap {
    val androidSrc = source.asAndroidBitmap()
    val srcW = androidSrc.width.coerceAtLeast(1)
    val srcH = androidSrc.height.coerceAtLeast(1)
    val longEdge = max(srcW, srcH)
    val scale = if (longEdge > COMPAT_BLUR_MAX_EDGE_PX) {
        COMPAT_BLUR_MAX_EDGE_PX.toFloat() / longEdge.toFloat()
    } else {
        1f
    }
    val dstW = (srcW * scale).roundToInt().coerceAtLeast(2)
    val dstH = (srcH * scale).roundToInt().coerceAtLeast(2)

    val working = Bitmap.createScaledBitmap(androidSrc, dstW, dstH, true)
    val argb = if (working.config == Bitmap.Config.ARGB_8888) {
        working
    } else {
        working.copy(Bitmap.Config.ARGB_8888, true).also {
            if (working !== androidSrc) working.recycle()
        }
    }

    val pixels = IntArray(dstW * dstH)
    argb.getPixels(pixels, 0, dstW, 0, 0, dstW, dstH)
    if (argb !== androidSrc) argb.recycle()

    val radius = (blurDp * 0.55f).roundToInt().coerceIn(1, 16)
    WallpaperBoxBlur.blurPixelsInPlace(pixels, dstW, dstH, radius = radius, passes = 3)

    val output = Bitmap.createBitmap(dstW, dstH, Bitmap.Config.ARGB_8888)
    output.setPixels(pixels, 0, dstW, 0, 0, dstW, dstH)
    return output.asImageBitmap()
}

private data class StarPoint(
    val xFrac: Float,
    val yFrac: Float,
    val radiusDp: Float,
    val alpha: Float,
    val warmTint: Boolean = false,
    val crossGlow: Boolean = false,
)

private val MIDNIGHT_STARS: List<StarPoint> = listOf(
    StarPoint(0.11f, 0.09f, 1.5f, 0.72f, crossGlow = true),
    StarPoint(0.24f, 0.14f, 0.9f, 0.48f),
    StarPoint(0.39f, 0.07f, 1.1f, 0.55f),
    StarPoint(0.56f, 0.12f, 1.6f, 0.78f, warmTint = true, crossGlow = true),
    StarPoint(0.73f, 0.08f, 0.9f, 0.45f),
    StarPoint(0.87f, 0.16f, 1.3f, 0.64f),
    StarPoint(0.17f, 0.25f, 1.0f, 0.42f),
    StarPoint(0.33f, 0.22f, 0.8f, 0.36f),
    StarPoint(0.49f, 0.27f, 1.2f, 0.52f),
    StarPoint(0.68f, 0.24f, 0.9f, 0.40f),
    StarPoint(0.84f, 0.29f, 1.7f, 0.74f, crossGlow = true),
    StarPoint(0.08f, 0.38f, 1.1f, 0.44f),
    StarPoint(0.27f, 0.36f, 1.4f, 0.58f, warmTint = true),
    StarPoint(0.44f, 0.41f, 0.8f, 0.35f),
    StarPoint(0.62f, 0.37f, 1.0f, 0.48f),
    StarPoint(0.79f, 0.43f, 0.9f, 0.38f),
    StarPoint(0.93f, 0.40f, 1.2f, 0.50f),
    StarPoint(0.15f, 0.54f, 0.9f, 0.36f),
    StarPoint(0.35f, 0.52f, 1.1f, 0.42f),
    StarPoint(0.58f, 0.56f, 1.5f, 0.62f, warmTint = true, crossGlow = true),
    StarPoint(0.76f, 0.58f, 0.8f, 0.34f),
    StarPoint(0.90f, 0.61f, 1.0f, 0.46f),
    StarPoint(0.12f, 0.71f, 1.3f, 0.50f),
    StarPoint(0.29f, 0.68f, 0.9f, 0.34f),
    StarPoint(0.47f, 0.74f, 1.1f, 0.44f),
    StarPoint(0.66f, 0.72f, 0.8f, 0.36f),
    StarPoint(0.83f, 0.77f, 1.4f, 0.60f, warmTint = true),
    StarPoint(0.20f, 0.86f, 1.0f, 0.42f),
    StarPoint(0.41f, 0.89f, 0.8f, 0.32f),
    StarPoint(0.72f, 0.87f, 1.1f, 0.48f),
    StarPoint(0.88f, 0.91f, 0.9f, 0.38f),
)

private val MOSS_MOTE_POINTS: List<StarPoint> = listOf(
    StarPoint(0.18f, 0.16f, 1.4f, 0.44f, warmTint = true),
    StarPoint(0.42f, 0.24f, 1.0f, 0.30f, warmTint = true),
    StarPoint(0.76f, 0.19f, 1.5f, 0.38f, warmTint = true),
    StarPoint(0.28f, 0.48f, 1.2f, 0.28f, warmTint = true),
    StarPoint(0.67f, 0.55f, 1.6f, 0.34f, warmTint = true),
    StarPoint(0.84f, 0.71f, 1.1f, 0.32f, warmTint = true),
    StarPoint(0.22f, 0.78f, 1.3f, 0.36f, warmTint = true),
)

/**
 * Zero-bitmap procedural ambient wallpaper renderer using Compose Canvas and Brush.
 * Maintains 120Hz fluidity with zero APK asset footprint.
 */
@Composable
fun WallpaperPresetCanvas(
    presetId: String,
    modifier: Modifier = Modifier,
    isMiniPreview: Boolean = false,
) {
    val palette = LocalCatPalette.current
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        if (w <= 0f || h <= 0f) return@Canvas
        val diag = max(w, h).coerceAtLeast(1f)

        when (presetId) {
            "none" -> {
                drawRect(color = palette.background)
                if (isMiniPreview) {
                    drawRect(
                        brush = Brush.linearGradient(
                            colors = listOf(
                                palette.surfaceElevated.copy(alpha = 0.55f),
                                palette.background,
                            ),
                            start = Offset(0f, 0f),
                            end = Offset(w, h),
                        ),
                    )
                }
            }

            "preset:sunset-cloud" -> {
                drawRect(
                    brush = Brush.linearGradient(
                        colors = listOf(
                            Color(0xFF231C33),
                            Color(0xFF5A3B4F),
                            Color(0xFFC87D5B),
                        ),
                        start = Offset(0f, 0f),
                        end = Offset(w, h),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0x8CF2A572), Color.Transparent),
                        center = Offset(w * 0.18f, h * 0.20f),
                        radius = (diag * 0.62f).coerceAtLeast(1f),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0x8084B3E8), Color.Transparent),
                        center = Offset(w * 0.84f, h * 0.24f),
                        radius = (diag * 0.58f).coerceAtLeast(1f),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0x52FFD2A6), Color.Transparent),
                        center = Offset(w * 0.62f, h * 0.82f),
                        radius = (diag * 0.66f).coerceAtLeast(1f),
                    ),
                )
            }

            "preset:moss-gold" -> {
                drawRect(
                    brush = Brush.linearGradient(
                        colors = listOf(
                            Color(0xFF101514),
                            Color(0xFF1B2421),
                            Color(0xFF2D251B),
                        ),
                        start = Offset(0f, 0f),
                        end = Offset(w, h),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0x5CDFB782), Color.Transparent),
                        center = Offset(w * 0.20f, h * 0.22f),
                        radius = (diag * 0.58f).coerceAtLeast(1f),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0x4C7EB08E), Color.Transparent),
                        center = Offset(w * 0.80f, h * 0.74f),
                        radius = (diag * 0.64f).coerceAtLeast(1f),
                    ),
                )
                val motes = if (isMiniPreview) MOSS_MOTE_POINTS.take(4) else MOSS_MOTE_POINTS
                val scale = if (isMiniPreview) 0.75f else 1f
                for (pt in motes) {
                    val cx = w * pt.xFrac
                    val cy = h * pt.yFrac
                    val r = (pt.radiusDp * scale).dp.toPx()
                    drawCircle(
                        color = Color(0xFFECCCA0).copy(alpha = pt.alpha * 0.35f),
                        radius = r * 3.2f,
                        center = Offset(cx, cy),
                    )
                    drawCircle(
                        color = Color(0xFFF3DDB8).copy(alpha = pt.alpha),
                        radius = r,
                        center = Offset(cx, cy),
                    )
                }
            }

            "preset:warm-paper" -> {
                drawRect(
                    brush = Brush.linearGradient(
                        colors = listOf(
                            Color(0xFFF8F1E4),
                            Color(0xFFEBDAC2),
                            Color(0xFFDFCBB0),
                        ),
                        start = Offset(0f, 0f),
                        end = Offset(w, h),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0x80ECBD80), Color.Transparent),
                        center = Offset(w * 0.22f, h * 0.18f),
                        radius = (diag * 0.64f).coerceAtLeast(1f),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0x6BA4BF9F), Color.Transparent),
                        center = Offset(w * 0.82f, h * 0.78f),
                        radius = (diag * 0.60f).coerceAtLeast(1f),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0x59FFFFFF), Color.Transparent),
                        center = Offset(w * 0.56f, h * 0.36f),
                        radius = (diag * 0.48f).coerceAtLeast(1f),
                    ),
                )
            }

            "preset:summer-pink" -> {
                drawRect(
                    brush = Brush.linearGradient(
                        colors = listOf(
                            Color(0xFF8EC2FF),
                            Color(0xFFDDE7FA),
                            Color(0xFFF6DCE3),
                            Color(0xFFFACBBF),
                        ),
                        start = Offset(w * 0.2f, 0f),
                        end = Offset(w * 0.8f, h),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0x666AB2FF), Color.Transparent),
                        center = Offset(w * 0.24f, h * 0.12f),
                        radius = (diag * 0.56f).coerceAtLeast(1f),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0x78FFFFFF), Color.Transparent),
                        center = Offset(w * 0.55f, h * 0.46f),
                        radius = (diag * 0.52f).coerceAtLeast(1f),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0x78FFB3A1), Color.Transparent),
                        center = Offset(w * 0.76f, h * 0.88f),
                        radius = (diag * 0.62f).coerceAtLeast(1f),
                    ),
                )
            }

            else -> {
                // Default: "preset:midnight-star"
                drawRect(
                    brush = Brush.linearGradient(
                        colors = listOf(
                            Color(0xFF070D1D),
                            Color(0xFF112040),
                            Color(0xFF1C305B),
                        ),
                        start = Offset(0f, 0f),
                        end = Offset(w, h),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0x6660A5FA), Color.Transparent),
                        center = Offset(w * 0.22f, h * 0.20f),
                        radius = (diag * 0.56f).coerceAtLeast(1f),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0x45DFB782), Color.Transparent),
                        center = Offset(w * 0.82f, h * 0.76f),
                        radius = (diag * 0.58f).coerceAtLeast(1f),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0x334D65D6), Color.Transparent),
                        center = Offset(w * 0.52f, h * 0.48f),
                        radius = (diag * 0.54f).coerceAtLeast(1f),
                    ),
                )

                val stars = if (isMiniPreview) MIDNIGHT_STARS.filterIndexed { i, _ -> i % 2 == 0 } else MIDNIGHT_STARS
                val scale = if (isMiniPreview) 0.7f else 1f
                for (star in stars) {
                    val cx = w * star.xFrac
                    val cy = h * star.yFrac
                    val r = (star.radiusDp * scale).dp.toPx()
                    val starColor = if (star.warmTint) Color(0xFFF6DFB8) else Color(0xFFE6F0FF)
                    if (star.crossGlow) {
                        drawCircle(
                            color = starColor.copy(alpha = star.alpha * 0.22f),
                            radius = r * 3.4f,
                            center = Offset(cx, cy),
                        )
                        val arm = r * 2.8f
                        val strokeW = (0.7f * scale).dp.toPx()
                        drawLine(
                            color = starColor.copy(alpha = star.alpha * 0.55f),
                            start = Offset(cx - arm, cy),
                            end = Offset(cx + arm, cy),
                            strokeWidth = strokeW,
                        )
                        drawLine(
                            color = starColor.copy(alpha = star.alpha * 0.55f),
                            start = Offset(cx, cy - arm),
                            end = Offset(cx, cy + arm),
                            strokeWidth = strokeW,
                        )
                    }
                    drawCircle(
                        color = starColor.copy(alpha = star.alpha),
                        radius = r,
                        center = Offset(cx, cy),
                    )
                }
            }
        }
    }
}

/**
 * Edge-to-edge full-screen wallpaper backdrop with adaptive blur and theme-aware eye-comfort scrim.
 * - API 31+: hardware-accelerated Modifier.blur with clamped Rectangle edge treatment (zero edge borders).
 * - API 26-30: downscaled (<= 360px) async pure-Kotlin 3-pass box blur on Dispatchers.Default with 80ms debounce.
 */
@Composable
fun WallpaperBackdrop(
    settings: AppSettings,
    customBitmap: ImageBitmap?,
    modifier: Modifier = Modifier,
) {
    val palette = LocalCatPalette.current
    val presetId = settings.wallpaperPresetId
    val blurDp = settings.wallpaperBlurDp.coerceIn(0, 24)
    val scrimAlpha = settings.wallpaperScrimAlpha.coerceIn(0.10f, 0.85f)
    val useCustom = presetId == "custom" && customBitmap != null
    val fallbackPresetId = when (palette.resolvedTheme) {
        ResolvedCatTheme.DAWN_LIGHT -> "preset:warm-paper"
        ResolvedCatTheme.WARM_DARK -> "preset:moss-gold"
        ResolvedCatTheme.MIDNIGHT_BLUE -> "preset:midnight-star"
    }

    val isApi31Plus = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
    var compatBlurredBitmap by remember(customBitmap) { mutableStateOf<ImageBitmap?>(null) }

    LaunchedEffect(useCustom, customBitmap, blurDp, isApi31Plus) {
        if (isApi31Plus || !useCustom || customBitmap == null || blurDp <= 0) {
            compatBlurredBitmap = null
            return@LaunchedEffect
        }
        val cacheKey = "${System.identityHashCode(customBitmap)}:${customBitmap.width}x${customBitmap.height}:$blurDp"
        CompatBlurCache.get(cacheKey)?.let { cached ->
            compatBlurredBitmap = cached
            return@LaunchedEffect
        }
        delay(80L)
        val rendered = withContext(Dispatchers.Default) {
            runCatching { blurBitmapCompat(customBitmap, blurDp) }.getOrNull()
        }
        if (rendered != null) {
            CompatBlurCache.put(cacheKey, rendered)
            compatBlurredBitmap = rendered
        }
    }

    Box(modifier = modifier.fillMaxSize()) {
        if (presetId == "none") {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(palette.background),
            )
            return@Box
        }

        val blurModifier = if (isApi31Plus && blurDp > 0) {
            Modifier
                .fillMaxSize()
                .blur(radius = blurDp.dp, edgeTreatment = BlurredEdgeTreatment.Rectangle)
        } else {
            Modifier.fillMaxSize()
        }

        if (useCustom && customBitmap != null) {
            val activeBitmap = if (!isApi31Plus && blurDp > 0) {
                compatBlurredBitmap ?: customBitmap
            } else {
                customBitmap
            }
            Image(
                bitmap = activeBitmap,
                contentDescription = null,
                contentScale = ContentScale.Crop,
                modifier = blurModifier,
            )
        } else {
            val effectivePreset = if (presetId == "custom") fallbackPresetId else presetId
            WallpaperPresetCanvas(
                presetId = effectivePreset,
                modifier = blurModifier,
                isMiniPreview = false,
            )
        }

        // Theme-matched eye-comfort scrim for crisp foreground legibility over any wallpaper
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(palette.background.copy(alpha = scrimAlpha)),
        )

        // Subtle top status-bar contrast veil
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(
                    Brush.verticalGradient(
                        0.0f to palette.background.copy(alpha = if (palette.isDark) 0.24f else 0.16f),
                        0.14f to Color.Transparent,
                        0.86f to Color.Transparent,
                        1.0f to palette.background.copy(alpha = if (palette.isDark) 0.20f else 0.12f),
                    ),
                ),
        )
    }
}
