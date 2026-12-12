package io.github.jurybu.catcloud.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.github.jurybu.catcloud.ui.theme.CatCloudPalette
import io.github.jurybu.catcloud.ui.theme.LocalCatPalette
import io.github.jurybu.catcloud.update.AndroidUpdateManifest
import io.github.jurybu.catcloud.update.AppUpdateValidator
import io.github.jurybu.catcloud.update.UpdateUiState
import kotlin.math.roundToInt

@Composable
fun UpdateDialog(
    state: UpdateUiState,
    currentVersion: String,
    onDismiss: () -> Unit,
    onStartDownload: (AndroidUpdateManifest) -> Unit,
    onCancelDownload: () -> Unit,
    onInstallApk: (String) -> Unit,
    onIgnoreVersion: (String) -> Unit,
    onRetryCheck: () -> Unit,
) {
    if (state is UpdateUiState.Idle) return

    val palette = LocalCatPalette.current
    val canDismiss = state !is UpdateUiState.Downloading

    val headerSpec = when (state) {
        is UpdateUiState.Checking -> Triple("检查应用更新", "正在连接更新清单", palette.accentStarBlue)
        is UpdateUiState.UpToDate -> Triple("已是最新版本", "当前无需更新", palette.mintSingle)
        is UpdateUiState.Available -> Triple("发现新版本", "CatCloud Android 正式发布", palette.accentStarBlue)
        is UpdateUiState.Downloading -> Triple("正在下载更新", "流式下载并实时校验完整性", palette.accentStarBlue)
        is UpdateUiState.ReadyToInstall -> Triple("更新包已就绪", "已完成 SHA-256 与包签名核验", palette.mintSingle)
        is UpdateUiState.Error -> Triple("更新过程遇到问题", "请检查网络或切换代理后重试", palette.danger)
        is UpdateUiState.Idle -> Triple("", "", palette.accentStarBlue)
    }
    val headerIcon: ImageVector = when (state) {
        is UpdateUiState.Checking -> CatIcons.Refresh
        is UpdateUiState.UpToDate -> CatIcons.Check
        is UpdateUiState.Available -> CatIcons.Bolt
        is UpdateUiState.Downloading -> CatIcons.Refresh
        is UpdateUiState.ReadyToInstall -> CatIcons.Check
        is UpdateUiState.Error -> CatIcons.Shield
        is UpdateUiState.Idle -> CatIcons.Bolt
    }

    Dialog(
        onDismissRequest = { if (canDismiss) onDismiss() },
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = canDismiss,
            dismissOnClickOutside = canDismiss,
        ),
    ) {
        val glassSurface = palette.surface.copy(alpha = if (palette.isDark) 0.94f else 0.97f)
        val topGlow = headerSpec.third.copy(alpha = if (palette.isDark) 0.16f else 0.09f)

        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .widthIn(max = 420.dp),
            shape = RoundedCornerShape(24.dp),
            color = glassSurface,
            border = BorderStroke(1.dp, palette.border.copy(alpha = 0.9f)),
            shadowElevation = 18.dp,
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(
                        Brush.verticalGradient(
                            colors = listOf(topGlow, Color.Transparent),
                            endY = 220f,
                        ),
                    ),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    // Header row
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(40.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(headerSpec.third.copy(alpha = if (palette.isDark) 0.20f else 0.13f))
                                .border(
                                    width = 1.dp,
                                    color = headerSpec.third.copy(alpha = 0.35f),
                                    shape = RoundedCornerShape(12.dp),
                                ),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = headerIcon,
                                contentDescription = null,
                                tint = headerSpec.third,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = headerSpec.first,
                                color = palette.textPrimary,
                                fontSize = 17.sp,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = headerSpec.second,
                                color = palette.textSecondary,
                                fontSize = 12.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        if (canDismiss) {
                            IconButton(
                                onClick = onDismiss,
                                modifier = Modifier.size(32.dp),
                            ) {
                                Icon(
                                    imageVector = CatIcons.Close,
                                    contentDescription = "关闭",
                                    tint = palette.textSecondary,
                                    modifier = Modifier.size(18.dp),
                                )
                            }
                        }
                    }

                    when (state) {
                        is UpdateUiState.Checking -> {
                            CheckingContent(
                                currentVersion = currentVersion,
                                palette = palette,
                                onDismiss = onDismiss,
                            )
                        }
                        is UpdateUiState.UpToDate -> {
                            UpToDateContent(
                                version = state.currentVersion,
                                palette = palette,
                                onDismiss = onDismiss,
                                onRetryCheck = onRetryCheck,
                            )
                        }
                        is UpdateUiState.Available -> {
                            AvailableContent(
                                currentVersion = currentVersion,
                                manifest = state.manifest,
                                downloadedApkPath = state.downloadedApkPath,
                                palette = palette,
                                onStartDownload = onStartDownload,
                                onInstallApk = onInstallApk,
                                onIgnoreVersion = onIgnoreVersion,
                                onDismiss = onDismiss,
                            )
                        }
                        is UpdateUiState.Downloading -> {
                            DownloadingContent(
                                currentVersion = currentVersion,
                                state = state,
                                palette = palette,
                                onCancelDownload = onCancelDownload,
                            )
                        }
                        is UpdateUiState.ReadyToInstall -> {
                            ReadyToInstallContent(
                                currentVersion = currentVersion,
                                manifest = state.manifest,
                                apkPath = state.apkPath,
                                palette = palette,
                                onInstallApk = onInstallApk,
                                onDismiss = onDismiss,
                            )
                        }
                        is UpdateUiState.Error -> {
                            ErrorContent(
                                currentVersion = currentVersion,
                                state = state,
                                palette = palette,
                                onStartDownload = onStartDownload,
                                onRetryCheck = onRetryCheck,
                                onDismiss = onDismiss,
                            )
                        }
                        is UpdateUiState.Idle -> Unit
                    }
                }
            }
        }
    }
}

@Composable
private fun CheckingContent(
    currentVersion: String,
    palette: CatCloudPalette,
    onDismiss: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        CircularProgressIndicator(
            modifier = Modifier.size(34.dp),
            strokeWidth = 3.dp,
            color = palette.accentStarBlue,
        )
        Text(
            text = "正在获取最新版本信息…",
            color = palette.textPrimary,
            fontSize = 14.sp,
            fontWeight = FontWeight.Medium,
        )
        Text(
            text = "当前版本 v${normalizeDisplayVersion(currentVersion)}",
            color = palette.textSecondary,
            fontSize = 12.sp,
        )
    }
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.End,
    ) {
        TextButton(onClick = onDismiss) {
            Text("后台继续", color = palette.textSecondary)
        }
    }
}

@Composable
private fun UpToDateContent(
    version: String,
    palette: CatCloudPalette,
    onDismiss: () -> Unit,
    onRetryCheck: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = palette.mintSingleBg.copy(alpha = if (palette.isDark) 0.72f else 0.9f),
        border = BorderStroke(1.dp, palette.mintSingle.copy(alpha = 0.35f)),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "CatCloud Android v${normalizeDisplayVersion(version)}",
                    color = palette.textPrimary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = "当前已安装最新正式发布版本",
                    color = palette.textSecondary,
                    fontSize = 12.sp,
                )
            }
            Icon(
                imageVector = CatIcons.Check,
                contentDescription = null,
                tint = palette.mintSingle,
                modifier = Modifier.size(20.dp),
            )
        }
    }
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        OutlinedButton(
            onClick = onRetryCheck,
            modifier = Modifier.weight(1f),
            shape = RoundedCornerShape(12.dp),
        ) {
            Text("重新检查")
        }
        Button(
            onClick = onDismiss,
            modifier = Modifier.weight(1f),
            shape = RoundedCornerShape(12.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = palette.accentStarBlue,
                contentColor = Color.White,
            ),
        ) {
            Text("我知道了")
        }
    }
}

@Composable
private fun AvailableContent(
    currentVersion: String,
    manifest: AndroidUpdateManifest,
    downloadedApkPath: String?,
    palette: CatCloudPalette,
    onStartDownload: (AndroidUpdateManifest) -> Unit,
    onInstallApk: (String) -> Unit,
    onIgnoreVersion: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    VersionBannerCard(
        currentVersion = currentVersion,
        manifest = manifest,
        palette = palette,
    )

    ReleaseNotesCard(
        notes = manifest.notes,
        palette = palette,
    )

    PreserveDataNotice(
        text = "正式签名包将直接覆盖安装，保留全部本地节点、中转与外观设置。",
        palette = palette,
    )

    if (!downloadedApkPath.isNullOrBlank()) {
        Button(
            onClick = { onInstallApk(downloadedApkPath) },
            modifier = Modifier
                .fillMaxWidth()
                .height(46.dp),
            shape = RoundedCornerShape(13.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = palette.mintSingle,
                contentColor = if (palette.isDark) Color(0xFF061614) else Color.White,
            ),
        ) {
            Text(
                text = "已缓存安装包 · 立即覆盖安装",
                fontWeight = FontWeight.SemiBold,
                fontSize = 14.sp,
            )
        }
    } else {
        Button(
            onClick = { onStartDownload(manifest) },
            modifier = Modifier
                .fillMaxWidth()
                .height(46.dp),
            shape = RoundedCornerShape(13.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = palette.accentStarBlue,
                contentColor = Color.White,
            ),
        ) {
            Text(
                text = "立即下载更新 (${AppUpdateValidator.formatFileSize(manifest.sizeBytes)})",
                fontWeight = FontWeight.SemiBold,
                fontSize = 14.sp,
            )
        }
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        TextButton(onClick = { onIgnoreVersion(manifest.version) }) {
            Text(
                text = "忽略此版本",
                color = palette.textSecondary,
                fontSize = 13.sp,
            )
        }
        if (!downloadedApkPath.isNullOrBlank()) {
            TextButton(onClick = { onStartDownload(manifest) }) {
                Text(
                    text = "重新下载",
                    color = palette.accentStarBlue,
                    fontSize = 13.sp,
                )
            }
        }
        TextButton(onClick = onDismiss) {
            Text(
                text = "稍后再说",
                color = palette.textSecondary,
                fontSize = 13.sp,
            )
        }
    }
}

@Composable
private fun DownloadingContent(
    currentVersion: String,
    state: UpdateUiState.Downloading,
    palette: CatCloudPalette,
    onCancelDownload: () -> Unit,
) {
    val effectiveTotal = if (state.totalBytes > 0L) state.totalBytes else state.manifest.sizeBytes
    val hasDeterminate = effectiveTotal > 0L
    val fraction = if (hasDeterminate) {
        (state.downloadedBytes.toFloat() / effectiveTotal.toFloat()).coerceIn(0f, 1f)
    } else {
        0f
    }
    val percent = (fraction * 100f).roundToInt().coerceIn(0, 100)

    VersionBannerCard(
        currentVersion = currentVersion,
        manifest = state.manifest,
        palette = palette,
    )

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = palette.surfaceElevated.copy(alpha = 0.8f),
        border = BorderStroke(1.dp, palette.border.copy(alpha = 0.8f)),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = if (hasDeterminate) {
                        "${AppUpdateValidator.formatFileSize(state.downloadedBytes)} / ${AppUpdateValidator.formatFileSize(effectiveTotal)}"
                    } else {
                        "已下载 ${AppUpdateValidator.formatFileSize(state.downloadedBytes)}"
                    },
                    color = palette.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    fontFamily = FontFamily.Monospace,
                )
                Text(
                    text = if (hasDeterminate) "$percent%" else "下载中…",
                    color = palette.accentStarBlue,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                )
            }

            if (state.channelLabel.isNotBlank() || state.speedBytesPerSec > 0L) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = state.channelLabel.ifBlank { "优选加速通道" },
                        color = palette.textSecondary,
                        fontSize = 11.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    val speedText = AppUpdateValidator.formatSpeed(state.speedBytesPerSec)
                    if (speedText.isNotEmpty()) {
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = speedText,
                            color = palette.mintSingle,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }

            if (hasDeterminate) {
                LinearProgressIndicator(
                    progress = { fraction },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(8.dp)
                        .clip(CircleShape),
                    color = palette.accentStarBlue,
                    trackColor = palette.border.copy(alpha = 0.65f),
                )
            } else {
                LinearProgressIndicator(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(8.dp)
                        .clip(CircleShape),
                    color = palette.accentStarBlue,
                    trackColor = palette.border.copy(alpha = 0.65f),
                )
            }

            Text(
                text = "直连失败时将自动通过本机代理回退，下载完成自动核验 SHA-256 与应用包签名。",
                color = palette.textSecondary,
                fontSize = 11.sp,
                lineHeight = 16.sp,
            )
        }
    }

    OutlinedButton(
        onClick = onCancelDownload,
        modifier = Modifier
            .fillMaxWidth()
            .height(44.dp),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, palette.border),
    ) {
        Text(
            text = "取消下载",
            color = palette.textPrimary,
            fontSize = 14.sp,
            fontWeight = FontWeight.Medium,
        )
    }
}

@Composable
private fun ReadyToInstallContent(
    currentVersion: String,
    manifest: AndroidUpdateManifest,
    apkPath: String,
    palette: CatCloudPalette,
    onInstallApk: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    VersionBannerCard(
        currentVersion = currentVersion,
        manifest = manifest,
        palette = palette,
    )

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = palette.mintSingleBg.copy(alpha = if (palette.isDark) 0.72f else 0.9f),
        border = BorderStroke(1.dp, palette.mintSingle.copy(alpha = 0.4f)),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(
                    imageVector = CatIcons.Shield,
                    contentDescription = null,
                    tint = palette.mintSingle,
                    modifier = Modifier.size(16.dp),
                )
                Text(
                    text = "完整性与签名预检通过",
                    color = palette.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            Text(
                text = "SHA-256: ${manifest.sha256.take(16)}…",
                color = palette.textSecondary,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
            )
            Text(
                text = "直接覆盖安装将保留全部本地配置与节点数据，无需先卸载旧版本。",
                color = palette.textSecondary,
                fontSize = 12.sp,
                lineHeight = 17.sp,
            )
        }
    }

    Button(
        onClick = { onInstallApk(apkPath) },
        modifier = Modifier
            .fillMaxWidth()
            .height(46.dp),
        shape = RoundedCornerShape(13.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = palette.mintSingle,
            contentColor = if (palette.isDark) Color(0xFF061614) else Color.White,
        ),
    ) {
        Text(
            text = "立即覆盖安装",
            fontWeight = FontWeight.SemiBold,
            fontSize = 14.sp,
        )
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.End,
    ) {
        TextButton(onClick = onDismiss) {
            Text("稍后安装", color = palette.textSecondary)
        }
    }
}

@Composable
private fun ErrorContent(
    currentVersion: String,
    state: UpdateUiState.Error,
    palette: CatCloudPalette,
    onStartDownload: (AndroidUpdateManifest) -> Unit,
    onRetryCheck: () -> Unit,
    onDismiss: () -> Unit,
) {
    if (state.manifest != null) {
        VersionBannerCard(
            currentVersion = currentVersion,
            manifest = state.manifest,
            palette = palette,
        )
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = palette.danger.copy(alpha = if (palette.isDark) 0.14f else 0.08f),
        border = BorderStroke(1.dp, palette.danger.copy(alpha = 0.42f)),
    ) {
        Text(
            text = state.message.ifBlank { "更新操作失败，请稍后重试" },
            color = palette.textPrimary,
            fontSize = 13.sp,
            lineHeight = 19.sp,
            modifier = Modifier.padding(14.dp),
        )
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        OutlinedButton(
            onClick = onDismiss,
            modifier = Modifier.weight(1f),
            shape = RoundedCornerShape(12.dp),
        ) {
            Text("关闭")
        }
        val manifest = state.manifest
        Button(
            onClick = {
                if (manifest != null) {
                    onStartDownload(manifest)
                } else {
                    onRetryCheck()
                }
            },
            modifier = Modifier.weight(1f),
            shape = RoundedCornerShape(12.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = palette.accentStarBlue,
                contentColor = Color.White,
            ),
        ) {
            Text(if (manifest != null) "重试下载" else "重试检查")
        }
    }
}

@Composable
private fun VersionBannerCard(
    currentVersion: String,
    manifest: AndroidUpdateManifest,
    palette: CatCloudPalette,
) {
    val dateLabel = formatPubDate(manifest.pubDate)
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = palette.surfaceElevated.copy(alpha = 0.82f),
        border = BorderStroke(1.dp, palette.border.copy(alpha = 0.85f)),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 11.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    VersionChip(
                        text = "v${normalizeDisplayVersion(currentVersion)}",
                        container = palette.surface,
                        content = palette.textSecondary,
                    )
                    Text(
                        text = "→",
                        color = palette.textSecondary,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    VersionChip(
                        text = "v${normalizeDisplayVersion(manifest.version)}",
                        container = palette.accentStarBlue.copy(alpha = if (palette.isDark) 0.24f else 0.14f),
                        content = palette.accentStarBlue,
                    )
                }
                Text(
                    text = AppUpdateValidator.formatFileSize(manifest.sizeBytes),
                    color = palette.textSecondary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    fontFamily = FontFamily.Monospace,
                )
            }
            if (dateLabel.isNotEmpty()) {
                Text(
                    text = "发布日期：$dateLabel · arm64-v8a",
                    color = palette.textSecondary,
                    fontSize = 11.sp,
                )
            }
        }
    }
}

@Composable
private fun VersionChip(
    text: String,
    container: Color,
    content: Color,
) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(container)
            .padding(horizontal = 8.dp, vertical = 3.dp),
    ) {
        Text(
            text = text,
            color = content,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            fontFamily = FontFamily.Monospace,
        )
    }
}

@Composable
private fun ReleaseNotesCard(
    notes: String,
    palette: CatCloudPalette,
) {
    val lines = notes.lines().map { it.trim() }.filter { it.isNotEmpty() }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = palette.surfaceElevated.copy(alpha = 0.62f),
        border = BorderStroke(1.dp, palette.border.copy(alpha = 0.7f)),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 68.dp, max = 210.dp)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = "更新内容",
                color = palette.textPrimary,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
            )
            HorizontalDivider(color = palette.border.copy(alpha = 0.6f))
            if (lines.isEmpty()) {
                Text(
                    text = "包含体验优化与稳定性修复。",
                    color = palette.textSecondary,
                    fontSize = 12.sp,
                    lineHeight = 18.sp,
                )
            } else {
                lines.forEach { rawLine ->
                    when {
                        rawLine.startsWith("### ") || rawLine.startsWith("## ") -> {
                            val heading = rawLine.trimStart('#').trim()
                            Text(
                                text = heading,
                                color = palette.textPrimary,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.padding(top = 4.dp),
                            )
                        }
                        rawLine.startsWith("- ") || rawLine.startsWith("* ") -> {
                            val itemText = rawLine.substring(2).trim()
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.Top,
                            ) {
                                Text(
                                    text = "•",
                                    color = palette.accentStarBlue,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = itemText,
                                    color = palette.textSecondary,
                                    fontSize = 12.sp,
                                    lineHeight = 18.sp,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                        }
                        else -> {
                            Text(
                                text = rawLine,
                                color = palette.textSecondary,
                                fontSize = 12.sp,
                                lineHeight = 18.sp,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PreserveDataNotice(
    text: String,
    palette: CatCloudPalette,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(palette.mintSingleBg.copy(alpha = if (palette.isDark) 0.55f else 0.78f))
            .border(1.dp, palette.mintSingle.copy(alpha = 0.28f), RoundedCornerShape(12.dp))
            .padding(horizontal = 12.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Icon(
            imageVector = CatIcons.Shield,
            contentDescription = null,
            tint = palette.mintSingle,
            modifier = Modifier.size(16.dp),
        )
        Text(
            text = text,
            color = palette.textSecondary,
            fontSize = 11.sp,
            lineHeight = 16.sp,
            modifier = Modifier.weight(1f),
        )
    }
}

private fun normalizeDisplayVersion(raw: String): String =
    raw.trim().removePrefix("v").removePrefix("V").ifEmpty { "0.0.0" }

private fun formatPubDate(raw: String): String {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) return ""
    val tIdx = trimmed.indexOf('T')
    return if (tIdx >= 10) trimmed.substring(0, 10) else trimmed.take(16)
}
