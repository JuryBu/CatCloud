package io.github.jurybu.catcloud.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.jurybu.catcloud.data.AppSettings
import io.github.jurybu.catcloud.data.ResolvedCatTheme
import io.github.jurybu.catcloud.data.ThemePreference
import io.github.jurybu.catcloud.ui.theme.DawnLightPalette
import io.github.jurybu.catcloud.ui.theme.FloatingNavBarBottomClearance
import io.github.jurybu.catcloud.ui.theme.GlassCard
import io.github.jurybu.catcloud.ui.theme.LocalCatPalette
import io.github.jurybu.catcloud.ui.theme.LocalClockMinuteOfDay
import io.github.jurybu.catcloud.ui.theme.LocalSolarSchedule
import io.github.jurybu.catcloud.ui.theme.MidnightBluePalette
import io.github.jurybu.catcloud.ui.theme.SOLAR_CITY_PRESETS
import io.github.jurybu.catcloud.ui.theme.SolarCityPreset
import io.github.jurybu.catcloud.ui.theme.SolarDaySchedule
import io.github.jurybu.catcloud.ui.theme.SolarScheduleCalculator
import io.github.jurybu.catcloud.ui.theme.ThemeScheduleResolver
import io.github.jurybu.catcloud.ui.theme.WALLPAPER_PRESETS
import io.github.jurybu.catcloud.ui.theme.WallpaperBackdrop
import io.github.jurybu.catcloud.ui.theme.WallpaperPresetCanvas
import io.github.jurybu.catcloud.ui.theme.WallpaperPresetSpec
import io.github.jurybu.catcloud.ui.theme.WarmDarkPalette
import java.util.Calendar
import java.util.Locale
import kotlin.math.PI
import kotlin.math.roundToInt
import kotlin.math.sin

private enum class ScheduleSlot(val title: String, val subtitle: String, val accentColor: Color) {
    LIGHT("晨曦浅色起始", "日间清透宣纸暖白", DawnLightPalette.accentStarBlue),
    WARM_DARK("傍晚深苔起始", "晚间温润深炭暖金", WarmDarkPalette.accentStarBlue),
    MIDNIGHT("深夜星蓝起始", "午夜低眩星夜靛蓝", MidnightBluePalette.accentStarBlue),
}

private val HALF_HOUR_OPTIONS: List<String> = (0 until 48).map { idx ->
    val h = idx / 2
    val m = (idx % 2) * 30
    String.format(Locale.US, "%02d:%02d", h, m)
}

private val FEATURED_SOLAR_CITY_IDS: Set<String> = setOf(
    "auto_tz",
    "nanjing",
    "beijing",
    "shanghai",
    "hangzhou",
    "guangzhou",
    "chengdu",
    "urumqi",
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AppearanceTab(
    settings: AppSettings,
    customWallpaperBitmap: ImageBitmap?,
    onPreviewSettings: (AppSettings) -> Unit,
    onCommitSettings: (AppSettings) -> Unit,
    onPickCustomWallpaper: () -> Unit,
    onClearCustomWallpaper: () -> Unit,
    onResetDefaults: (() -> Unit)? = null,
) {
    val palette = LocalCatPalette.current
    val currentScheduleMode = SolarScheduleCalculator.normalizeScheduleMode(settings.themeScheduleMode)
    val currentSolarCityId = SolarScheduleCalculator.normalizeCityId(settings.themeSolarCityId)
    val isAutoSolarTheme = settings.theme == ThemePreference.AUTO_DAY_NIGHT &&
        currentScheduleMode == SolarScheduleCalculator.MODE_SOLAR
    var editingSlot by remember { mutableStateOf<ScheduleSlot?>(null) }
    var showResetConfirm by remember { mutableStateOf(false) }
    var cityListExpanded by remember { mutableStateOf(false) }
    var wallpaperCityExpanded by remember { mutableStateOf(false) }

    // Keep synchronous reference to the newest preview settings so Slider onValueChangeFinished
    // commits the exact final value even if finger-up arrives before parent recomposition settles.
    val latestDraftRef = remember { arrayOf(settings) }
    latestDraftRef[0] = settings

    val emitPreview: (AppSettings) -> Unit = { updated ->
        latestDraftRef[0] = updated
        onPreviewSettings(updated)
    }
    val emitCommitFinal: () -> Unit = {
        onCommitSettings(latestDraftRef[0])
    }

    val resolvedThemeLabel = when (palette.resolvedTheme) {
        ResolvedCatTheme.DAWN_LIGHT -> "晨曦暖纸"
        ResolvedCatTheme.WARM_DARK -> "深苔暖金"
        ResolvedCatTheme.MIDNIGHT_BLUE -> "午夜星蓝"
    }

    val bottomBarClearance = FloatingNavBarBottomClearance +
        WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .padding(horizontal = 16.dp),
        contentPadding = PaddingValues(top = 12.dp, bottom = bottomBarClearance + 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Top Header
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = CatIcons.Palette,
                        contentDescription = null,
                        tint = palette.accentStarBlue,
                        modifier = Modifier.size(22.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "外观与壁纸",
                        color = palette.textPrimary,
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Bold,
                    )
                }
                TextButton(onClick = { showResetConfirm = true }) {
                    Text(
                        text = "恢复默认",
                        color = palette.accentStarBlue,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
        }

        // Card 1: Real-Time Interface Preview Sandbox (16:10 mini phone showcase)
        item {
            GlassCard(modifier = Modifier.fillMaxWidth(), cornerRadius = 20.dp) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = CatIcons.Sparkles,
                                contentDescription = null,
                                tint = palette.accentStarBlue,
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = "实时界面预览沙盘",
                                color = palette.textPrimary,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = palette.accentStarBlue.copy(alpha = 0.16f),
                        ) {
                            Text(
                                text = resolvedThemeLabel,
                                color = palette.accentStarBlue,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.padding(horizontal = 9.dp, vertical = 3.dp),
                            )
                        }
                    }

                    Spacer(Modifier.height(10.dp))

                    LiveAppearancePreviewSandbox(
                        settings = settings,
                        customWallpaperBitmap = customWallpaperBitmap,
                    )

                    Spacer(Modifier.height(9.dp))

                    Text(
                        text = "模糊 ${settings.wallpaperBlurDp}dp · 遮罩 ${(settings.wallpaperScrimAlpha * 100).roundToInt()}% · 卡片 ${(settings.cardGlassAlpha * 100).roundToInt()}% · 底栏 ${(settings.navGlassAlpha * 100).roundToInt()}%",
                        color = palette.textSecondary,
                        fontSize = 11.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }

        // Card 2: Theme Mode & Auto Day/Night 3-Segment Schedule
        item {
            GlassCard(modifier = Modifier.fillMaxWidth(), cornerRadius = 20.dp) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = "主题模式",
                            color = palette.textPrimary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = "当前生效：$resolvedThemeLabel",
                            color = palette.textSecondary,
                            fontSize = 12.sp,
                        )
                    }

                    Spacer(Modifier.height(10.dp))

                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        val modes = listOf(
                            ThemePreference.AUTO_DAY_NIGHT to "自动昼夜",
                            ThemePreference.DAWN_LIGHT to "晨曦浅色",
                            ThemePreference.WARM_DARK to "深苔暖金",
                            ThemePreference.MIDNIGHT_BLUE to "午夜星蓝",
                            ThemePreference.SYSTEM to "跟随系统",
                        )
                        modes.forEach { (pref, label) ->
                            val selected = settings.theme == pref
                            ThemeChoiceChip(
                                label = label,
                                selected = selected,
                                onClick = {
                                    if (settings.theme != pref) {
                                        onCommitSettings(settings.copy(theme = pref))
                                    }
                                },
                            )
                        }
                    }

                    AnimatedVisibility(visible = settings.theme == ThemePreference.AUTO_DAY_NIGHT) {
                        Column(modifier = Modifier.fillMaxWidth()) {
                            Spacer(Modifier.height(14.dp))
                            HorizontalDivider(color = palette.border.copy(alpha = 0.65f))
                            Spacer(Modifier.height(12.dp))

                            ScheduleModeSegmentedControl(
                                selectedMode = currentScheduleMode,
                                onSelectMode = { nextMode ->
                                    if (currentScheduleMode != nextMode) {
                                        onCommitSettings(settings.copy(themeScheduleMode = nextMode))
                                    }
                                },
                            )

                            Spacer(Modifier.height(12.dp))

                            if (currentScheduleMode == SolarScheduleCalculator.MODE_SOLAR) {
                                LiveSolarScheduleSection(
                                    currentSolarCityId = currentSolarCityId,
                                    cityListExpanded = cityListExpanded,
                                    onToggleExpanded = { cityListExpanded = !cityListExpanded },
                                    onSelectCity = { cityId ->
                                        if (currentSolarCityId != cityId) {
                                            onCommitSettings(settings.copy(themeSolarCityId = cityId))
                                        }
                                    },
                                )
                            } else {
                                LiveFixedScheduleSection(
                                    lightStartHhmm = settings.themeLightStart,
                                    warmDarkStartHhmm = settings.themeWarmDarkStart,
                                    midnightStartHhmm = settings.themeMidnightStart,
                                    onEditSlot = { editingSlot = it },
                                )
                            }
                        }
                    }
                }
            }
        }

        // Card 3: Full-Screen Wallpaper (7 Built-in Procedural Presets + Custom Gallery Picker)
        item {
            GlassCard(modifier = Modifier.fillMaxWidth(), cornerRadius = 20.dp) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = CatIcons.Wallpaper,
                                contentDescription = null,
                                tint = palette.accentStarBlue,
                                modifier = Modifier.size(17.dp),
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = "全屏壁纸",
                                color = palette.textPrimary,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                        Text(
                            text = "全屏无白边沉浸",
                            color = palette.textSecondary,
                            fontSize = 11.sp,
                        )
                    }

                    Spacer(Modifier.height(12.dp))

                    val rows = remember { WALLPAPER_PRESETS.chunked(3) }
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        rows.forEach { rowPresets ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                rowPresets.forEach { preset ->
                                    WallpaperPresetTile(
                                        preset = preset,
                                        selected = settings.wallpaperPresetId == preset.id,
                                        modifier = Modifier.weight(1f),
                                        onClick = {
                                            if (settings.wallpaperPresetId != preset.id) {
                                                onCommitSettings(settings.copy(wallpaperPresetId = preset.id))
                                            }
                                        },
                                    )
                                }
                                repeat(3 - rowPresets.size) {
                                    Spacer(Modifier.weight(1f))
                                }
                            }
                        }
                    }

                    val showWallpaperSolarCityBar = settings.wallpaperPresetId == "preset:solar-sky" && !isAutoSolarTheme
                    AnimatedVisibility(visible = showWallpaperSolarCityBar) {
                        WallpaperSolarCityQuickBar(
                            currentSolarCityId = currentSolarCityId,
                            expanded = wallpaperCityExpanded,
                            onToggleExpanded = { wallpaperCityExpanded = !wallpaperCityExpanded },
                            onSelectCity = { cityId ->
                                if (currentSolarCityId != cityId) {
                                    onCommitSettings(settings.copy(themeSolarCityId = cityId))
                                }
                            },
                        )
                    }

                    val hasCustomFile = settings.customWallpaperFile.isNotBlank()
                    val customActive = settings.wallpaperPresetId == "custom" && hasCustomFile

                    if (hasCustomFile) {
                        Spacer(Modifier.height(12.dp))
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    if (!customActive) {
                                        onCommitSettings(settings.copy(wallpaperPresetId = "custom"))
                                    }
                                },
                            shape = RoundedCornerShape(14.dp),
                            color = if (customActive) {
                                palette.accentStarBlue.copy(alpha = 0.14f)
                            } else {
                                palette.surfaceElevated.copy(alpha = 0.65f)
                            },
                            border = BorderStroke(
                                width = if (customActive) 1.5.dp else 1.dp,
                                color = if (customActive) palette.accentStarBlue else palette.border,
                            ),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(44.dp)
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(palette.surfaceElevated),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    if (customWallpaperBitmap != null) {
                                        Image(
                                            bitmap = customWallpaperBitmap,
                                            contentDescription = "自定义壁纸预览",
                                            contentScale = ContentScale.Crop,
                                            modifier = Modifier.fillMaxSize(),
                                        )
                                    } else {
                                        Icon(
                                            imageVector = CatIcons.Wallpaper,
                                            contentDescription = null,
                                            tint = palette.textSecondary,
                                            modifier = Modifier.size(20.dp),
                                        )
                                    }
                                }
                                Spacer(Modifier.width(10.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = "自定义相册壁纸",
                                        color = palette.textPrimary,
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        text = if (customActive) "当前全局使用中" else "已保存在本地，轻点即可启用",
                                        color = if (customActive) palette.accentStarBlue else palette.textSecondary,
                                        fontSize = 11.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                Surface(
                                    shape = RoundedCornerShape(999.dp),
                                    color = if (customActive) {
                                        palette.accentStarBlue.copy(alpha = 0.16f)
                                    } else {
                                        palette.surfaceElevated
                                    },
                                ) {
                                    Text(
                                        text = if (customActive) "使用中" else "启用",
                                        color = if (customActive) palette.accentStarBlue else palette.textSecondary,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
                                    )
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(12.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Button(
                            onClick = onPickCustomWallpaper,
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(14.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                        ) {
                            Icon(
                                imageVector = CatIcons.Wallpaper,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = if (hasCustomFile) "更换自定义壁纸" else "从相册选择自定义壁纸",
                                fontSize = 13.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        if (hasCustomFile || settings.wallpaperPresetId == "custom") {
                            OutlinedButton(
                                onClick = onClearCustomWallpaper,
                                shape = RoundedCornerShape(14.dp),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = palette.danger),
                                border = BorderStroke(1.dp, palette.danger.copy(alpha = 0.5f)),
                            ) {
                                Text("清除", fontSize = 13.sp, maxLines = 1)
                            }
                        }
                    }
                }
            }
        }

        // Card 4: Glass & Translucency Fine-Tuning Sliders
        item {
            GlassCard(modifier = Modifier.fillMaxWidth(), cornerRadius = 20.dp) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Text(
                        text = "玻璃与通透精调",
                        color = palette.textPrimary,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = "拖动即刻同步上方沙盘与背景，松手后自动保存",
                        color = palette.textSecondary,
                        fontSize = 11.sp,
                    )

                    Spacer(Modifier.height(12.dp))

                    AppearanceSliderRow(
                        label = "壁纸模糊",
                        valueText = "${settings.wallpaperBlurDp} dp",
                        value = settings.wallpaperBlurDp.toFloat(),
                        valueRange = 0f..24f,
                        onValueChange = { raw ->
                            val nextBlur = raw.roundToInt().coerceIn(0, 24)
                            if (nextBlur != latestDraftRef[0].wallpaperBlurDp) {
                                emitPreview(latestDraftRef[0].copy(wallpaperBlurDp = nextBlur))
                            }
                        },
                        onValueChangeFinished = emitCommitFinal,
                    )

                    Spacer(Modifier.height(4.dp))

                    AppearanceSliderRow(
                        label = "阅读护眼遮罩",
                        valueText = "${(settings.wallpaperScrimAlpha * 100f).roundToInt()}%",
                        value = settings.wallpaperScrimAlpha.coerceIn(0.10f, 0.85f),
                        valueRange = 0.10f..0.85f,
                        onValueChange = { raw ->
                            val quantized = ((raw * 100f).roundToInt() / 100f).coerceIn(0.10f, 0.85f)
                            if (quantized != latestDraftRef[0].wallpaperScrimAlpha) {
                                emitPreview(latestDraftRef[0].copy(wallpaperScrimAlpha = quantized))
                            }
                        },
                        onValueChangeFinished = emitCommitFinal,
                    )

                    Spacer(Modifier.height(4.dp))

                    AppearanceSliderRow(
                        label = "卡片磨砂透明度",
                        valueText = "${(settings.cardGlassAlpha * 100f).roundToInt()}%",
                        value = settings.cardGlassAlpha.coerceIn(0.55f, 0.98f),
                        valueRange = 0.55f..0.98f,
                        onValueChange = { raw ->
                            val quantized = ((raw * 100f).roundToInt() / 100f).coerceIn(0.55f, 0.98f)
                            if (quantized != latestDraftRef[0].cardGlassAlpha) {
                                emitPreview(latestDraftRef[0].copy(cardGlassAlpha = quantized))
                            }
                        },
                        onValueChangeFinished = emitCommitFinal,
                    )

                    Spacer(Modifier.height(4.dp))

                    AppearanceSliderRow(
                        label = "底栏磨砂透明度",
                        valueText = "${(settings.navGlassAlpha * 100f).roundToInt()}%",
                        value = settings.navGlassAlpha.coerceIn(0.65f, 0.98f),
                        valueRange = 0.65f..0.98f,
                        onValueChange = { raw ->
                            val quantized = ((raw * 100f).roundToInt() / 100f).coerceIn(0.65f, 0.98f)
                            if (quantized != latestDraftRef[0].navGlassAlpha) {
                                emitPreview(latestDraftRef[0].copy(navGlassAlpha = quantized))
                            }
                        },
                        onValueChangeFinished = emitCommitFinal,
                    )
                }
            }
        }
    }

    // Half-hour schedule slot picker dialog
    editingSlot?.let { slot ->
        val currentValue = when (slot) {
            ScheduleSlot.LIGHT -> settings.themeLightStart
            ScheduleSlot.WARM_DARK -> settings.themeWarmDarkStart
            ScheduleSlot.MIDNIGHT -> settings.themeMidnightStart
        }
        AlertDialog(
            onDismissRequest = { editingSlot = null },
            title = { Text("调整${slot.title}") },
            text = {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = slot.subtitle,
                        color = palette.textSecondary,
                        fontSize = 12.sp,
                    )
                    Spacer(Modifier.height(10.dp))
                    LazyVerticalGrid(
                        columns = GridCells.Fixed(4),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(260.dp),
                    ) {
                        items(HALF_HOUR_OPTIONS, key = { it }) { option ->
                            val selected = option == currentValue
                            Surface(
                                onClick = {
                                    val updated = when (slot) {
                                        ScheduleSlot.LIGHT -> settings.copy(themeLightStart = option)
                                        ScheduleSlot.WARM_DARK -> settings.copy(themeWarmDarkStart = option)
                                        ScheduleSlot.MIDNIGHT -> settings.copy(themeMidnightStart = option)
                                    }
                                    editingSlot = null
                                    onCommitSettings(updated)
                                },
                                shape = RoundedCornerShape(10.dp),
                                color = if (selected) palette.accentStarBlue else palette.surfaceElevated,
                                border = BorderStroke(
                                    1.dp,
                                    if (selected) palette.accentStarBlue else palette.border,
                                ),
                            ) {
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(vertical = 8.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text(
                                        text = option,
                                        color = if (selected) {
                                            if (palette.resolvedTheme == ResolvedCatTheme.DAWN_LIGHT) Color.White else Color(0xFF10151F)
                                        } else {
                                            palette.textPrimary
                                        },
                                        fontSize = 12.sp,
                                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                                    )
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { editingSlot = null }) { Text("关闭") }
            },
        )
    }

    // Reset defaults confirmation dialog
    if (showResetConfirm) {
        AlertDialog(
            onDismissRequest = { showResetConfirm = false },
            title = { Text("恢复默认外观？") },
            text = {
                Text("将重置主题模式、自动昼夜日程、壁纸与玻璃透明度为默认配置，不影响节点与网络设置。")
            },
            confirmButton = {
                Button(onClick = {
                    showResetConfirm = false
                    if (onResetDefaults != null) {
                        onResetDefaults()
                    } else {
                        val defaults = AppSettings()
                        val resetSettings = settings.copy(
                            theme = defaults.theme,
                            themeScheduleMode = defaults.themeScheduleMode,
                            themeSolarCityId = defaults.themeSolarCityId,
                            themeLightStart = defaults.themeLightStart,
                            themeWarmDarkStart = defaults.themeWarmDarkStart,
                            themeMidnightStart = defaults.themeMidnightStart,
                            wallpaperPresetId = defaults.wallpaperPresetId,
                            customWallpaperFile = "",
                            wallpaperBlurDp = defaults.wallpaperBlurDp,
                            wallpaperScrimAlpha = defaults.wallpaperScrimAlpha,
                            cardGlassAlpha = defaults.cardGlassAlpha,
                            navGlassAlpha = defaults.navGlassAlpha,
                        )
                        onCommitSettings(resetSettings)
                        if (settings.customWallpaperFile.isNotBlank() || settings.wallpaperPresetId == "custom") {
                            onClearCustomWallpaper()
                        }
                    }
                }) { Text("恢复默认") }
            },
            dismissButton = {
                TextButton(onClick = { showResetConfirm = false }) { Text("取消") }
            },
        )
    }
}

@Composable
private fun LiveAppearancePreviewSandbox(
    settings: AppSettings,
    customWallpaperBitmap: ImageBitmap?,
) {
    val palette = LocalCatPalette.current
    val hasWallpaper = settings.wallpaperPresetId != "none" &&
        (settings.wallpaperPresetId != "custom" || customWallpaperBitmap != null)
    val cardAlpha = if (hasWallpaper) {
        settings.cardGlassAlpha.coerceIn(0.55f, 0.98f)
    } else {
        maxOf(settings.cardGlassAlpha, 0.95f)
    }
    val navAlpha = if (hasWallpaper) {
        settings.navGlassAlpha.coerceIn(0.65f, 0.98f)
    } else {
        maxOf(settings.navGlassAlpha, 0.95f)
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .aspectRatio(16f / 10f)
            .clip(RoundedCornerShape(18.dp))
            .border(1.5.dp, palette.glassBorder, RoundedCornerShape(18.dp)),
    ) {
        // Live backdrop sharing the exact same ImageBitmap & blur/scrim params
        WallpaperBackdrop(
            settings = settings,
            customBitmap = customWallpaperBitmap,
            modifier = Modifier.fillMaxSize(),
        )

        // Mini phone UI mockup
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.SpaceBetween,
        ) {
            // Simulated top status + brand row
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = "09:41",
                        color = palette.textPrimary,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "猫猫云梯",
                        color = palette.textPrimary,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(palette.mintSingle),
                    )
                    Text(
                        text = "已连接",
                        color = palette.mintSingle,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }

            // Simulated Glass Route Card + Connection Capsule
            Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    color = palette.surface.copy(alpha = cardAlpha),
                    border = BorderStroke(1.dp, palette.glassBorder),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(palette.mintSingle),
                            )
                            Spacer(Modifier.width(7.dp))
                            Column {
                                Text(
                                    text = "单节点直选",
                                    color = palette.mintSingle,
                                    fontSize = 9.sp,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    text = "香港 · 星夜专线 01",
                                    color = palette.textPrimary,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                        Text(
                            text = "42ms",
                            color = palette.latencyGood,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Surface(
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(11.dp),
                        color = palette.surface.copy(alpha = cardAlpha),
                        border = BorderStroke(1.dp, palette.glassBorder),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text("智能分流", color = palette.textPrimary, fontSize = 10.sp, fontWeight = FontWeight.Medium)
                            Box(
                                modifier = Modifier
                                    .size(16.dp)
                                    .clip(CircleShape)
                                    .background(palette.accentStarBlue.copy(alpha = 0.22f)),
                                contentAlignment = Alignment.Center,
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(6.dp)
                                        .clip(CircleShape)
                                        .background(palette.accentStarBlue),
                                )
                            }
                        }
                    }
                    Surface(
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(11.dp),
                        color = palette.surface.copy(alpha = cardAlpha),
                        border = BorderStroke(1.dp, palette.glassBorder),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text("国内提速", color = palette.textPrimary, fontSize = 10.sp, fontWeight = FontWeight.Medium)
                            Text("主备", color = palette.warmGoldGroup, fontSize = 9.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }

            // Simulated Floating Glass Pill Navigation Bar
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                color = palette.pillNavSurface.copy(alpha = navAlpha),
                border = BorderStroke(1.dp, palette.glassBorder),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 5.dp, vertical = 4.dp),
                    horizontalArrangement = Arrangement.SpaceEvenly,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    listOf("首页", "节点", "外观", "设置").forEachIndexed { idx, label ->
                        val active = idx == 2
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(14.dp))
                                .background(if (active) palette.pillNavActiveBg else Color.Transparent)
                                .padding(vertical = 4.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = label,
                                color = if (active) palette.pillNavActiveText else palette.textSecondary,
                                fontSize = 9.sp,
                                fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ThemeChoiceChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val palette = LocalCatPalette.current
    val selectedTextColor = if (palette.resolvedTheme == ResolvedCatTheme.DAWN_LIGHT) {
        Color.White
    } else {
        Color(0xFF10151F)
    }
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(999.dp),
        color = if (selected) palette.accentStarBlue else palette.surfaceElevated.copy(alpha = 0.72f),
        border = BorderStroke(
            width = 1.dp,
            color = if (selected) palette.accentStarBlue else palette.border,
        ),
    ) {
        Text(
            text = label,
            color = if (selected) selectedTextColor else palette.textPrimary,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            modifier = Modifier.padding(horizontal = 13.dp, vertical = 7.dp),
        )
    }
}

@Composable
private fun ScheduleModeSegmentedControl(
    selectedMode: String,
    onSelectMode: (String) -> Unit,
) {
    val palette = LocalCatPalette.current
    val selectedTextColor = if (palette.resolvedTheme == ResolvedCatTheme.DAWN_LIGHT) {
        Color.White
    } else {
        Color(0xFF10151F)
    }
    val options = listOf(
        SolarScheduleCalculator.MODE_SOLAR to "真实日出日落",
        SolarScheduleCalculator.MODE_FIXED to "固定时刻",
    )

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(13.dp),
        color = palette.surfaceElevated.copy(alpha = 0.72f),
        border = BorderStroke(1.dp, palette.border.copy(alpha = 0.8f)),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(3.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            options.forEach { (mode, label) ->
                val selected = selectedMode == mode
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(10.dp))
                        .background(if (selected) palette.accentStarBlue else Color.Transparent)
                        .clickable { onSelectMode(mode) }
                        .padding(vertical = 8.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = label,
                        color = if (selected) selectedTextColor else palette.textSecondary,
                        fontSize = 12.sp,
                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun LiveSolarScheduleSection(
    currentSolarCityId: String,
    cityListExpanded: Boolean,
    onToggleExpanded: () -> Unit,
    onSelectCity: (String) -> Unit,
) {
    val palette = LocalCatPalette.current
    val providedSolar = LocalSolarSchedule.current?.takeIf { it.cityId == currentSolarCityId }
    val liveSolarSchedule = providedSolar ?: run {
        val fallbackMinute = LocalClockMinuteOfDay.current
        remember(currentSolarCityId, fallbackMinute) {
            SolarScheduleCalculator.calculateForCalendar(currentSolarCityId)
        }
    }
    val localTzOffsetMinutes = remember(liveSolarSchedule.evaluatedMinuteOfDay, currentSolarCityId) {
        val cal = Calendar.getInstance()
        (cal.get(Calendar.ZONE_OFFSET) + cal.get(Calendar.DST_OFFSET)) / 60_000
    }
    val isCrossTimezone = liveSolarSchedule.cityId != SolarScheduleCalculator.AUTO_CITY_ID &&
        liveSolarSchedule.timeZoneOffsetMinutes != localTzOffsetMinutes

    SolarArcScheduleCard(
        solar = liveSolarSchedule,
        currentMinuteOfDay = liveSolarSchedule.evaluatedMinuteOfDay,
        isCrossTimezone = isCrossTimezone,
    )

    Spacer(Modifier.height(12.dp))

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = "校准城市（离线经纬度）",
            color = palette.textPrimary,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
        )
        Text(
            text = if (cityListExpanded) {
                "收起"
            } else {
                "全部 ${SOLAR_CITY_PRESETS.size} 城"
            },
            color = palette.accentStarBlue,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier
                .clip(RoundedCornerShape(8.dp))
                .clickable(onClick = onToggleExpanded)
                .padding(horizontal = 6.dp, vertical = 2.dp),
        )
    }

    Spacer(Modifier.height(8.dp))

    val visibleCities = remember(cityListExpanded, currentSolarCityId) {
        if (cityListExpanded) {
            SOLAR_CITY_PRESETS
        } else {
            val featured = SOLAR_CITY_PRESETS.filter {
                it.id in FEATURED_SOLAR_CITY_IDS
            }
            if (featured.any { it.id == currentSolarCityId }) {
                featured
            } else {
                featured + SolarScheduleCalculator.findCity(currentSolarCityId)
            }
        }
    }

    FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(7.dp),
        verticalArrangement = Arrangement.spacedBy(7.dp),
    ) {
        visibleCities.forEach { city ->
            SolarCityChip(
                city = city,
                selected = city.id == currentSolarCityId,
                onClick = { onSelectCity(city.id) },
            )
        }
    }

    Spacer(Modifier.height(10.dp))
    Text(
        text = if (isCrossTimezone) {
            "已按${liveSolarSchedule.cityName}当地时间（含夏令时）同步日出日落，纯离线计算零网络零定位。"
        } else {
            "纯离线 NOAA 天文公式计算，零网络请求与定位权限弹窗。"
        },
        color = palette.textSecondary,
        fontSize = 11.sp,
    )
}

@Composable
private fun LiveFixedScheduleSection(
    lightStartHhmm: String,
    warmDarkStartHhmm: String,
    midnightStartHhmm: String,
    onEditSlot: (ScheduleSlot) -> Unit,
) {
    val palette = LocalCatPalette.current
    val liveClockMinute = LocalClockMinuteOfDay.current

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = "三时段昼夜切换时刻（当地时间）",
            color = palette.textPrimary,
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium,
        )
        Text(
            text = SolarScheduleCalculator.formatMinuteOfDay(liveClockMinute),
            color = palette.textSecondary,
            fontSize = 11.sp,
        )
    }

    Spacer(Modifier.height(10.dp))

    DayNightTimelineBar(
        lightStartHhmm = lightStartHhmm,
        warmDarkStartHhmm = warmDarkStartHhmm,
        midnightStartHhmm = midnightStartHhmm,
        nowMinute = liveClockMinute,
    )

    Spacer(Modifier.height(12.dp))

    ScheduleTimeRow(
        slot = ScheduleSlot.LIGHT,
        hhmm = lightStartHhmm,
        onClick = { onEditSlot(ScheduleSlot.LIGHT) },
    )
    Spacer(Modifier.height(8.dp))
    ScheduleTimeRow(
        slot = ScheduleSlot.WARM_DARK,
        hhmm = warmDarkStartHhmm,
        onClick = { onEditSlot(ScheduleSlot.WARM_DARK) },
    )
    Spacer(Modifier.height(8.dp))
    ScheduleTimeRow(
        slot = ScheduleSlot.MIDNIGHT,
        hhmm = midnightStartHhmm,
        onClick = { onEditSlot(ScheduleSlot.MIDNIGHT) },
    )

    Spacer(Modifier.height(10.dp))
    Text(
        text = "纯本地时区计算，零网络请求与定位偷跑。",
        color = palette.textSecondary,
        fontSize = 11.sp,
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun WallpaperSolarCityQuickBar(
    currentSolarCityId: String,
    expanded: Boolean,
    onToggleExpanded: () -> Unit,
    onSelectCity: (String) -> Unit,
) {
    val palette = LocalCatPalette.current
    val providedSolar = LocalSolarSchedule.current?.takeIf { it.cityId == currentSolarCityId }
    val liveSolar = providedSolar ?: run {
        val fallbackMinute = LocalClockMinuteOfDay.current
        remember(currentSolarCityId, fallbackMinute) {
            SolarScheduleCalculator.calculateForCalendar(currentSolarCityId)
        }
    }
    val compactCities = remember(currentSolarCityId) {
        val featured = SOLAR_CITY_PRESETS.filter { it.id in FEATURED_SOLAR_CITY_IDS }
        if (featured.any { it.id == currentSolarCityId }) {
            featured
        } else {
            val selectedCity = SolarScheduleCalculator.findCity(currentSolarCityId)
            val autoCity = featured.firstOrNull { it.id == SolarScheduleCalculator.AUTO_CITY_ID }
            val rest = featured.filter { it.id != SolarScheduleCalculator.AUTO_CITY_ID }
            if (autoCity != null) listOf(autoCity, selectedCity) + rest else listOf(selectedCity) + rest
        }
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        Spacer(Modifier.height(12.dp))
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            color = palette.surfaceElevated.copy(alpha = 0.56f),
            border = BorderStroke(1.dp, palette.border.copy(alpha = 0.75f)),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(10.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "昼夜晴空参考城市 · ${liveSolar.cityName}（${liveSolar.sunriseHhmm}–${liveSolar.sunsetHhmm}）",
                        color = palette.textPrimary,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (expanded) "收起" else "全部 ${SOLAR_CITY_PRESETS.size} 城",
                        color = palette.accentStarBlue,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .clickable(onClick = onToggleExpanded)
                            .padding(horizontal = 6.dp, vertical = 2.dp),
                    )
                }
                Spacer(Modifier.height(8.dp))
                if (expanded) {
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(7.dp),
                        verticalArrangement = Arrangement.spacedBy(7.dp),
                    ) {
                        SOLAR_CITY_PRESETS.forEach { city ->
                            SolarCityChip(
                                city = city,
                                selected = city.id == currentSolarCityId,
                                onClick = { onSelectCity(city.id) },
                            )
                        }
                    }
                } else {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(7.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        compactCities.forEach { city ->
                            SolarCityChip(
                                city = city,
                                selected = city.id == currentSolarCityId,
                                onClick = { onSelectCity(city.id) },
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SolarArcScheduleCard(
    solar: SolarDaySchedule,
    currentMinuteOfDay: Int = solar.evaluatedMinuteOfDay,
    isCrossTimezone: Boolean = false,
) {
    val palette = LocalCatPalette.current
    val displayMinute = ((currentMinuteOfDay % 1440) + 1440) % 1440
    val isDaytimeNow = solar.sunsetMinute > solar.sunriseMinute &&
        displayMinute in solar.sunriseMinute until solar.sunsetMinute
    val displayElevationDeg = solar.solarElevationDeg.roundToInt().coerceAtLeast(0)
    val nowFormatted = SolarScheduleCalculator.formatMinuteOfDay(displayMinute)
    val statusBadge = when {
        solar.isPolarFallback -> "极区回退"
        isDaytimeNow -> "日间 · 仰角 ${displayElevationDeg}°"
        displayMinute in solar.sunsetMinute until solar.midnightMinute -> "暮色时段"
        else -> "星夜时段"
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = palette.surfaceElevated.copy(alpha = 0.62f),
        border = BorderStroke(1.dp, palette.border.copy(alpha = 0.8f)),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = palette.accentStarBlue.copy(alpha = 0.16f),
                    ) {
                        Text(
                            text = solar.cityName,
                            color = palette.accentStarBlue,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                        )
                    }
                    Text(
                        text = statusBadge,
                        color = palette.textSecondary,
                        fontSize = 11.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Spacer(Modifier.width(6.dp))
                Text(
                    text = if (isCrossTimezone) "当地 $nowFormatted" else nowFormatted,
                    color = palette.textPrimary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                )
            }

            Spacer(Modifier.height(10.dp))

            val canvasBackdropTop = if (palette.isDark) Color(0xFF0E172A) else Color(0xFFE7F0FB)
            val canvasBackdropBottom = if (palette.isDark) Color(0xFF1A2233) else Color(0xFFF6EFE2)
            val horizonLineColor = palette.textSecondary.copy(alpha = 0.35f)
            val nightArcColor = if (palette.isDark) {
                Color(0xFF5D7BB8).copy(alpha = 0.55f)
            } else {
                Color(0xFF5E739B).copy(alpha = 0.48f)
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(112.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(
                        Brush.verticalGradient(
                            colors = listOf(canvasBackdropTop, canvasBackdropBottom),
                        ),
                    ),
            ) {
                Canvas(modifier = Modifier.fillMaxSize()) {
                    val w = size.width
                    val h = size.height
                    if (w <= 0f || h <= 0f) return@Canvas

                    val padX = 14.dp.toPx()
                    val usableW = (w - padX * 2f).coerceAtLeast(1f)
                    val horizonY = h * 0.67f
                    val dayAmp = h * 0.48f
                    val nightAmp = h * 0.21f

                    val sr = solar.sunriseMinute.toFloat()
                    val ss = solar.sunsetMinute.toFloat()
                    val md = solar.midnightMinute.toFloat()
                    val daySpan = (ss - sr).coerceAtLeast(60f)
                    val nightSpan = (1440f - daySpan).coerceAtLeast(60f)

                    fun xOf(minute: Float): Float =
                        padX + (minute.coerceIn(0f, 1440f) / 1440f) * usableW

                    fun yOf(minute: Float): Float {
                        val m = minute.coerceIn(0f, 1440f)
                        return if (m in sr..ss) {
                            val p = ((m - sr) / daySpan).coerceIn(0f, 1f)
                            horizonY - sin(PI * p.toDouble()).toFloat() * dayAmp
                        } else {
                            val nightElapsed = if (m >= ss) m - ss else (1440f - ss) + m
                            val np = (nightElapsed / nightSpan).coerceIn(0f, 1f)
                            horizonY + sin(PI * np.toDouble()).toFloat() * nightAmp
                        }
                    }

                    // Soft sunlit glow fill beneath daytime arc
                    val dayFillPath = Path().apply {
                        moveTo(xOf(sr), horizonY)
                        val steps = 40
                        for (i in 0..steps) {
                            val m = sr + daySpan * (i.toFloat() / steps.toFloat())
                            lineTo(xOf(m), yOf(m))
                        }
                        lineTo(xOf(ss), horizonY)
                        close()
                    }
                    drawPath(
                        path = dayFillPath,
                        brush = Brush.verticalGradient(
                            colors = listOf(
                                Color(0x4DF5B96B),
                                Color(0x1E7EB8FA),
                                Color.Transparent,
                            ),
                            startY = horizonY - dayAmp,
                            endY = horizonY,
                        ),
                    )

                    // Dashed horizon line
                    drawLine(
                        color = horizonLineColor,
                        start = Offset(padX * 0.5f, horizonY),
                        end = Offset(w - padX * 0.5f, horizonY),
                        strokeWidth = 1.dp.toPx(),
                        pathEffect = PathEffect.dashPathEffect(floatArrayOf(9f, 7f), 0f),
                    )

                    // Night arcs below horizon (pre-dawn and post-sunset)
                    val nightStroke = Stroke(
                        width = 1.8.dp.toPx(),
                        cap = StrokeCap.Round,
                        pathEffect = PathEffect.dashPathEffect(floatArrayOf(6f, 6f), 0f),
                    )
                    if (sr > 0f) {
                        val preDawnPath = Path().apply {
                            val steps = 20
                            for (i in 0..steps) {
                                val m = sr * (i.toFloat() / steps.toFloat())
                                val px = xOf(m)
                                val py = yOf(m)
                                if (i == 0) moveTo(px, py) else lineTo(px, py)
                            }
                        }
                        drawPath(path = preDawnPath, color = nightArcColor, style = nightStroke)
                    }
                    if (ss < 1440f) {
                        val postSunsetPath = Path().apply {
                            val steps = 20
                            for (i in 0..steps) {
                                val m = ss + (1440f - ss) * (i.toFloat() / steps.toFloat())
                                val px = xOf(m)
                                val py = yOf(m)
                                if (i == 0) moveTo(px, py) else lineTo(px, py)
                            }
                        }
                        drawPath(path = postSunsetPath, color = nightArcColor, style = nightStroke)
                    }

                    // Daytime solar arc with dawn -> clear sky -> sunset gradient
                    val dayArcPath = Path().apply {
                        val steps = 44
                        for (i in 0..steps) {
                            val m = sr + daySpan * (i.toFloat() / steps.toFloat())
                            val px = xOf(m)
                            val py = yOf(m)
                            if (i == 0) moveTo(px, py) else lineTo(px, py)
                        }
                    }
                    drawPath(
                        path = dayArcPath,
                        brush = Brush.horizontalGradient(
                            colors = listOf(
                                Color(0xFFF6C47B),
                                Color(0xFF5FA8F5),
                                Color(0xFFED8E5A),
                            ),
                            startX = xOf(sr),
                            endX = xOf(ss),
                        ),
                        style = Stroke(width = 2.6.dp.toPx(), cap = StrokeCap.Round),
                    )

                    // Key schedule anchor dots (sunrise, sunset, midnight)
                    val anchorRadius = 3.2.dp.toPx()
                    drawCircle(
                        color = Color(0xFFF5B85C),
                        radius = anchorRadius,
                        center = Offset(xOf(sr), horizonY),
                    )
                    drawCircle(
                        color = Color(0xFFE68352),
                        radius = anchorRadius,
                        center = Offset(xOf(ss), horizonY),
                    )
                    drawCircle(
                        color = Color(0xFF60A5FA),
                        radius = anchorRadius,
                        center = Offset(xOf(md), yOf(md)),
                    )

                    // Current-time celestial marker (glowing sun by day, glowing crescent moon at night)
                    val nowM = displayMinute.toFloat()
                    val nowX = xOf(nowM)
                    val nowY = yOf(nowM)

                    drawLine(
                        color = palette.accentStarBlue.copy(alpha = 0.36f),
                        start = Offset(nowX, nowY),
                        end = Offset(nowX, horizonY),
                        strokeWidth = 1.dp.toPx(),
                        pathEffect = PathEffect.dashPathEffect(floatArrayOf(4f, 4f), 0f),
                    )

                    if (isDaytimeNow) {
                        val haloR = 16.dp.toPx()
                        drawCircle(
                            brush = Brush.radialGradient(
                                colors = listOf(
                                    Color(0xAAFFD27D),
                                    Color(0x38FFA84D),
                                    Color.Transparent,
                                ),
                                center = Offset(nowX, nowY),
                                radius = haloR,
                            ),
                            radius = haloR,
                            center = Offset(nowX, nowY),
                        )
                        drawCircle(
                            color = Color(0xFFFFC966),
                            radius = 6.5.dp.toPx(),
                            center = Offset(nowX, nowY),
                        )
                        drawCircle(
                            color = Color(0xFFFFF8E2),
                            radius = 3.6.dp.toPx(),
                            center = Offset(nowX, nowY),
                        )
                    } else {
                        val moonHaloR = 15.dp.toPx()
                        drawCircle(
                            brush = Brush.radialGradient(
                                colors = listOf(
                                    Color(0x8889B8FF),
                                    Color(0x2860A5FA),
                                    Color.Transparent,
                                ),
                                center = Offset(nowX, nowY),
                                radius = moonHaloR,
                            ),
                            radius = moonHaloR,
                            center = Offset(nowX, nowY),
                        )
                        val moonR = 5.4.dp.toPx()
                        val moonPath = Path().apply {
                            moveTo(nowX + moonR * 0.25f, nowY - moonR * 0.92f)
                            cubicTo(
                                nowX - moonR * 1.05f,
                                nowY - moonR * 0.65f,
                                nowX - moonR * 1.05f,
                                nowY + moonR * 0.72f,
                                nowX + moonR * 0.35f,
                                nowY + moonR * 0.92f,
                            )
                            cubicTo(
                                nowX - moonR * 0.30f,
                                nowY + moonR * 0.40f,
                                nowX - moonR * 0.30f,
                                nowY - moonR * 0.40f,
                                nowX + moonR * 0.25f,
                                nowY - moonR * 0.92f,
                            )
                            close()
                        }
                        drawPath(path = moonPath, color = Color(0xFFEAF3FF))
                    }
                }
            }

            Spacer(Modifier.height(10.dp))

            Text(
                text = "日出 ${solar.sunriseHhmm} · 日落 ${solar.sunsetHhmm} · 深夜 ${solar.midnightHhmm}",
                color = palette.textPrimary,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth(),
            )

            Spacer(Modifier.height(8.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                SolarPhasePill(
                    dotColor = Color(0xFFF5B85C),
                    title = "晨曦浅色",
                    timeText = solar.sunriseHhmm,
                    modifier = Modifier.weight(1f),
                )
                SolarPhasePill(
                    dotColor = Color(0xFFE68352),
                    title = "深苔暖金",
                    timeText = solar.sunsetHhmm,
                    modifier = Modifier.weight(1f),
                )
                SolarPhasePill(
                    dotColor = Color(0xFF60A5FA),
                    title = "午夜星蓝",
                    timeText = solar.midnightHhmm,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun SolarPhasePill(
    dotColor: Color,
    title: String,
    timeText: String,
    modifier: Modifier = Modifier,
) {
    val palette = LocalCatPalette.current
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(10.dp),
        color = palette.surface.copy(alpha = 0.72f),
        border = BorderStroke(1.dp, palette.border.copy(alpha = 0.65f)),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 6.dp, vertical = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(6.dp)
                        .clip(CircleShape)
                        .background(dotColor),
                )
                Text(
                    text = title,
                    color = palette.textSecondary,
                    fontSize = 10.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.height(2.dp))
            Text(
                text = timeText,
                color = palette.textPrimary,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
            )
        }
    }
}

@Composable
private fun SolarCityChip(
    city: SolarCityPreset,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val palette = LocalCatPalette.current
    val selectedTextColor = if (palette.resolvedTheme == ResolvedCatTheme.DAWN_LIGHT) {
        Color.White
    } else {
        Color(0xFF10151F)
    }
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(999.dp),
        color = if (selected) palette.accentStarBlue else palette.surfaceElevated.copy(alpha = 0.70f),
        border = BorderStroke(
            width = 1.dp,
            color = if (selected) palette.accentStarBlue else palette.border.copy(alpha = 0.8f),
        ),
    ) {
        Text(
            text = city.name,
            color = if (selected) selectedTextColor else palette.textPrimary,
            fontSize = 11.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp),
        )
    }
}

@Composable
private fun DayNightTimelineBar(
    lightStartHhmm: String,
    warmDarkStartHhmm: String,
    midnightStartHhmm: String,
    nowMinute: Int,
) {
    val palette = LocalCatPalette.current

    Column(modifier = Modifier.fillMaxWidth()) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(16.dp),
            contentAlignment = Alignment.Center,
        ) {
            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(9.dp)
                    .clip(RoundedCornerShape(999.dp)),
            ) {
                val w = size.width
                val h = size.height
                if (w <= 0f || h <= 0f) return@Canvas
                val segments = 96 // 15-minute resolution across 24h
                val segW = w / segments.toFloat()

                for (i in 0 until segments) {
                    val minute = i * 15 + 7
                    val resolved = ThemeScheduleResolver.resolveTheme(
                        preference = ThemePreference.AUTO_DAY_NIGHT,
                        lightStartHhmm = lightStartHhmm,
                        warmDarkStartHhmm = warmDarkStartHhmm,
                        midnightStartHhmm = midnightStartHhmm,
                        systemIsDark = true,
                        currentMinuteOfDay = minute,
                    )
                    val segColor = when (resolved) {
                        ResolvedCatTheme.DAWN_LIGHT -> Color(0xFF9AC9FF)
                        ResolvedCatTheme.WARM_DARK -> Color(0xFFC98C4E)
                        ResolvedCatTheme.MIDNIGHT_BLUE -> Color(0xFF17274A)
                    }
                    drawRect(
                        color = segColor,
                        topLeft = Offset(i * segW, 0f),
                        size = Size(segW + 0.8f, h),
                    )
                }
            }

            // Unclipped current-time indicator marker
            Canvas(modifier = Modifier.fillMaxSize()) {
                val w = size.width
                val h = size.height
                if (w <= 0f || h <= 0f) return@Canvas
                val outerR = 6.dp.toPx()
                val innerR = 3.5.dp.toPx()
                val indicatorX = ((nowMinute.coerceIn(0, 1439) / 1440f) * w).coerceIn(outerR, (w - outerR).coerceAtLeast(outerR))
                drawCircle(
                    color = Color.White,
                    radius = outerR,
                    center = Offset(indicatorX, h / 2f),
                )
                drawCircle(
                    color = palette.accentStarBlue,
                    radius = innerR,
                    center = Offset(indicatorX, h / 2f),
                )
            }
        }

        Spacer(Modifier.height(4.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            listOf("00:00", "06:00", "12:00", "18:00", "24:00").forEach { tick ->
                Text(
                    text = tick,
                    color = palette.textSecondary,
                    fontSize = 10.sp,
                )
            }
        }
    }
}

@Composable
private fun ScheduleTimeRow(
    slot: ScheduleSlot,
    hhmm: String,
    onClick: () -> Unit,
) {
    val palette = LocalCatPalette.current
    Surface(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(13.dp),
        color = palette.surfaceElevated.copy(alpha = 0.62f),
        border = BorderStroke(1.dp, palette.border.copy(alpha = 0.75f)),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(slot.accentColor),
                )
                Spacer(Modifier.width(9.dp))
                Column {
                    Text(
                        text = slot.title,
                        color = palette.textPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                    )
                    Text(
                        text = slot.subtitle,
                        color = palette.textSecondary,
                        fontSize = 11.sp,
                    )
                }
            }
            Surface(
                shape = RoundedCornerShape(9.dp),
                color = palette.accentStarBlue.copy(alpha = 0.15f),
            ) {
                Text(
                    text = hhmm,
                    color = palette.accentStarBlue,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                )
            }
        }
    }
}

@Composable
private fun WallpaperPresetTile(
    preset: WallpaperPresetSpec,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val palette = LocalCatPalette.current
    Column(
        modifier = modifier.clickable(onClick = onClick),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .aspectRatio(1.42f)
                .clip(RoundedCornerShape(14.dp))
                .border(
                    width = if (selected) 2.dp else 1.dp,
                    color = if (selected) palette.accentStarBlue else palette.border,
                    shape = RoundedCornerShape(14.dp),
                ),
        ) {
            WallpaperPresetCanvas(
                presetId = preset.id,
                modifier = Modifier.fillMaxSize(),
                isMiniPreview = true,
            )
            if (selected) {
                Box(
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .padding(6.dp)
                        .size(18.dp)
                        .clip(CircleShape)
                        .background(palette.accentStarBlue),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = CatIcons.Check,
                        contentDescription = "已选中",
                        tint = if (palette.resolvedTheme == ResolvedCatTheme.DAWN_LIGHT) Color.White else Color(0xFF0E1420),
                        modifier = Modifier.size(12.dp),
                    )
                }
            }
        }
        Spacer(Modifier.height(5.dp))
        Text(
            text = preset.label,
            color = if (selected) palette.accentStarBlue else palette.textPrimary,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun AppearanceSliderRow(
    label: String,
    valueText: String,
    value: Float,
    valueRange: ClosedFloatingPointRange<Float>,
    onValueChange: (Float) -> Unit,
    onValueChangeFinished: () -> Unit,
) {
    val palette = LocalCatPalette.current
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                color = palette.textPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
            )
            Text(
                text = valueText,
                color = palette.accentStarBlue,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
        Slider(
            value = value,
            onValueChange = onValueChange,
            onValueChangeFinished = onValueChangeFinished,
            valueRange = valueRange,
            colors = SliderDefaults.colors(
                thumbColor = palette.accentStarBlue,
                activeTrackColor = palette.accentStarBlue,
                inactiveTrackColor = palette.border.copy(alpha = 0.7f),
            ),
        )
    }
}
