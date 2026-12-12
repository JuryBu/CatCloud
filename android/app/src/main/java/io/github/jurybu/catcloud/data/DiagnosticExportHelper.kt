package io.github.jurybu.catcloud.data

import android.content.ContentResolver
import android.content.ContentUris
import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.provider.MediaStore
import androidx.annotation.RequiresApi
import java.io.IOException

/**
 * Android-only companion helper for mirroring sanitized diagnostic exports into the public
 * `Download/CatCloud/` directory via MediaStore on Android 10+ (API 29+), keeping
 * [LogRingStore] free of Android storage dependencies for pure JVM unit testing.
 */
object DiagnosticExportHelper {

    const val PUBLIC_RELATIVE_SUBDIR = "Download/CatCloud/"
    const val MAX_PUBLIC_DIAG_FILES = LogRingStore.MAX_EXPORTED_DIAG_FILES

    private val SAFE_FILE_NAME_RE = Regex("^[A-Za-z0-9._-]{1,128}$")

    /**
     * Mirror a diagnostic report into public `Download/CatCloud/<fileName>` on API 29+.
     *
     * Uses `IS_PENDING = 1 -> 0` atomic visibility, deletes incomplete rows on failure,
     * and retains at most [MAX_PUBLIC_DIAG_FILES] newest `catcloud-diag-*.txt` files.
     *
     * @return `"Download/CatCloud/$safeName"` on success, or `null` on API < 29 or any error.
     */
    fun mirrorToPublicDownloads(
        context: Context,
        fileName: String,
        content: String,
    ): String? {
        val safeName = sanitizeFileName(fileName) ?: return null
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return null
        }
        return runCatching {
            Api29DownloadsHelper.mirrorToDownloads(
                context = context,
                fileName = safeName,
                content = content,
                keepCount = MAX_PUBLIC_DIAG_FILES,
            )
        }.getOrNull()
    }

    internal fun sanitizeFileName(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed == "." || trimmed == "..") return null
        if (trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..")) return null
        return if (SAFE_FILE_NAME_RE.matches(trimmed)) trimmed else null
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private object Api29DownloadsHelper {
        fun mirrorToDownloads(
            context: Context,
            fileName: String,
            content: String,
            keepCount: Int,
        ): String? {
            val resolver = (context.applicationContext ?: context).contentResolver
            val collection = MediaStore.Downloads.EXTERNAL_CONTENT_URI
            val values = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, fileName)
                put(MediaStore.MediaColumns.MIME_TYPE, "text/plain")
                put(MediaStore.MediaColumns.RELATIVE_PATH, PUBLIC_RELATIVE_SUBDIR)
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
            val uri = resolver.insert(collection, values) ?: return null
            try {
                val payload = content.toByteArray(Charsets.UTF_8)
                val stream = resolver.openOutputStream(uri, "w")
                    ?: throw IOException("Unable to open MediaStore Downloads output stream")
                stream.use { os ->
                    os.write(payload)
                    os.flush()
                }
                val finishValues = ContentValues().apply {
                    put(MediaStore.MediaColumns.IS_PENDING, 0)
                }
                resolver.update(uri, finishValues, null, null)
            } catch (err: Throwable) {
                runCatching { resolver.delete(uri, null, null) }
                return null
            }

            runCatching { pruneOldPublicDiagnostics(resolver, keepCount) }
            return "$PUBLIC_RELATIVE_SUBDIR$fileName"
        }

        private fun pruneOldPublicDiagnostics(resolver: ContentResolver, keepCount: Int) {
            if (keepCount <= 0) return
            val collection = MediaStore.Downloads.EXTERNAL_CONTENT_URI
            val projection = arrayOf(
                MediaStore.MediaColumns._ID,
                MediaStore.MediaColumns.DISPLAY_NAME,
                MediaStore.MediaColumns.RELATIVE_PATH,
                MediaStore.MediaColumns.DATE_ADDED,
            )
            val selection =
                "${MediaStore.MediaColumns.DISPLAY_NAME} LIKE ? AND ${MediaStore.MediaColumns.RELATIVE_PATH} LIKE ?"
            val selectionArgs = arrayOf("catcloud-diag-%.txt", "Download/CatCloud%")
            val sortOrder =
                "${MediaStore.MediaColumns.DATE_ADDED} DESC, ${MediaStore.MediaColumns._ID} DESC"

            val matchingIds = ArrayList<Long>()
            resolver.query(collection, projection, selection, selectionArgs, sortOrder)?.use { cursor ->
                val idIdx = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns._ID)
                val nameIdx = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.DISPLAY_NAME)
                val relIdx = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.RELATIVE_PATH)
                while (cursor.moveToNext()) {
                    val name = cursor.getString(nameIdx).orEmpty()
                    val rel = cursor.getString(relIdx).orEmpty().trimEnd('/')
                    if (rel.equals("Download/CatCloud", ignoreCase = true) &&
                        name.startsWith("catcloud-diag-") &&
                        name.endsWith(".txt")
                    ) {
                        matchingIds.add(cursor.getLong(idIdx))
                    }
                }
            }
            if (matchingIds.size <= keepCount) return
            for (oldId in matchingIds.drop(keepCount)) {
                val oldUri = ContentUris.withAppendedId(collection, oldId)
                runCatching { resolver.delete(oldUri, null, null) }
            }
        }
    }
}
