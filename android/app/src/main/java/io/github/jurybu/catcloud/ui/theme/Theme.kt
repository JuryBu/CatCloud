package io.github.jurybu.catcloud.ui.theme

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.os.Build
import android.view.Window
import androidx.annotation.RequiresApi
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import io.github.jurybu.catcloud.data.AppSettings
import io.github.jurybu.catcloud.data.ResolvedCatTheme
import io.github.jurybu.catcloud.data.ThemePreference
import kotlinx.coroutines.delay
import java.util.Calendar

/**
 * Pure JVM 3-segment day/night theme scheduler supporting both offline NOAA solar sunrise/sunset
 * and user-customized fixed local-clock schedules.
 * Zero network requests, zero location permissions, zero Android framework dependencies.
 */
object ThemeScheduleResolver {

    private val HHMM_REGEX = Regex("^(\\d{1,2}):(\\d{2})$")
    private const val MINUTES_PER_DAY = 24 * 60
    private const val DEFAULT_LIGHT_MINUTES = 7 * 60
    private const val DEFAULT_WARM_DARK_MINUTES = 18 * 60 + 30
    private const val DEFAULT_MIDNIGHT_MINUTES = 22 * 60 + 30

    fun parseMinutesOfDay(hhmm: String, fallbackMinutes: Int): Int {
        val match = HHMM_REGEX.matchEntire(hhmm.trim()) ?: return fallbackMinutes
        val hour = match.groupValues[1].toIntOrNull() ?: return fallbackMinutes
        val minute = match.groupValues[2].toIntOrNull() ?: return fallbackMinutes
        if (hour !in 0..23 || minute !in 0..59) return fallbackMinutes
        return hour * 60 + minute
    }

    fun resolveTheme(
        preference: ThemePreference,
        lightStartHhmm: String,
        warmDarkStartHhmm: String,
        midnightStartHhmm: String,
        systemIsDark: Boolean,
        currentMinuteOfDay: Int,
    ): ResolvedCatTheme = when (preference) {
        ThemePreference.DAWN_LIGHT -> ResolvedCatTheme.DAWN_LIGHT
        ThemePreference.WARM_DARK -> ResolvedCatTheme.WARM_DARK
        ThemePreference.MIDNIGHT_BLUE -> ResolvedCatTheme.MIDNIGHT_BLUE
        ThemePreference.SYSTEM -> if (systemIsDark) ResolvedCatTheme.MIDNIGHT_BLUE else ResolvedCatTheme.DAWN_LIGHT
        ThemePreference.AUTO_DAY_NIGHT -> resolveFromMinutePoints(
            lightStartMinute = parseMinutesOfDay(lightStartHhmm, DEFAULT_LIGHT_MINUTES),
            warmDarkStartMinute = parseMinutesOfDay(warmDarkStartHhmm, DEFAULT_WARM_DARK_MINUTES),
            midnightStartMinute = parseMinutesOfDay(midnightStartHhmm, DEFAULT_MIDNIGHT_MINUTES),
            currentMinuteOfDay = currentMinuteOfDay,
        )
    }

    fun resolveTheme(
        preference: ThemePreference,
        scheduleMode: String,
        solarCityId: String,
        lightStartHhmm: String,
        warmDarkStartHhmm: String,
        midnightStartHhmm: String,
        systemIsDark: Boolean,
        nowCalendar: Calendar = Calendar.getInstance(),
    ): ResolvedCatTheme {
        val minuteOfDay = nowCalendar.get(Calendar.HOUR_OF_DAY) * 60 + nowCalendar.get(Calendar.MINUTE)
        if (preference != ThemePreference.AUTO_DAY_NIGHT) {
            return resolveTheme(
                preference = preference,
                lightStartHhmm = lightStartHhmm,
                warmDarkStartHhmm = warmDarkStartHhmm,
                midnightStartHhmm = midnightStartHhmm,
                systemIsDark = systemIsDark,
                currentMinuteOfDay = minuteOfDay,
            )
        }
        val normalizedMode = SolarScheduleCalculator.normalizeScheduleMode(scheduleMode)
        return if (normalizedMode == SolarScheduleCalculator.MODE_SOLAR) {
            val solar = SolarScheduleCalculator.calculateForCalendar(
                cityId = solarCityId,
                calendar = nowCalendar,
            )
            resolveForSolarSchedule(solar, solar.evaluatedMinuteOfDay)
        } else {
            resolveTheme(
                preference = preference,
                lightStartHhmm = lightStartHhmm,
                warmDarkStartHhmm = warmDarkStartHhmm,
                midnightStartHhmm = midnightStartHhmm,
                systemIsDark = systemIsDark,
                currentMinuteOfDay = minuteOfDay,
            )
        }
    }

    fun resolveForSolarSchedule(
        solar: SolarDaySchedule,
        currentMinuteOfDay: Int,
    ): ResolvedCatTheme = resolveFromMinutePoints(
        lightStartMinute = solar.sunriseMinute,
        warmDarkStartMinute = solar.sunsetMinute,
        midnightStartMinute = solar.midnightMinute,
        currentMinuteOfDay = currentMinuteOfDay,
    )

    fun resolveCurrentTheme(
        settings: AppSettings,
        systemIsDark: Boolean,
        nowCalendar: Calendar = Calendar.getInstance(),
    ): ResolvedCatTheme = resolveTheme(
        preference = settings.theme,
        scheduleMode = settings.themeScheduleMode,
        solarCityId = settings.themeSolarCityId,
        lightStartHhmm = settings.themeLightStart,
        warmDarkStartHhmm = settings.themeWarmDarkStart,
        midnightStartHhmm = settings.themeMidnightStart,
        systemIsDark = systemIsDark,
        nowCalendar = nowCalendar,
    )

    private fun resolveFromMinutePoints(
        lightStartMinute: Int,
        warmDarkStartMinute: Int,
        midnightStartMinute: Int,
        currentMinuteOfDay: Int,
    ): ResolvedCatTheme {
        val normalizedMinute = ((currentMinuteOfDay % MINUTES_PER_DAY) + MINUTES_PER_DAY) % MINUTES_PER_DAY
        val schedulePoints = listOf(
            lightStartMinute to ResolvedCatTheme.DAWN_LIGHT,
            warmDarkStartMinute to ResolvedCatTheme.WARM_DARK,
            midnightStartMinute to ResolvedCatTheme.MIDNIGHT_BLUE,
        ).sortedBy { it.first }

        var active = schedulePoints.last().second
        for ((startMinute, theme) in schedulePoints) {
            if (normalizedMinute >= startMinute) {
                active = theme
            }
        }
        return active
    }
}

@Immutable
data class CatCloudPalette(
    val isDark: Boolean,
    val background: Color,
    val surface: Color,
    val surfaceElevated: Color,
    val border: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val accentStarBlue: Color,
    val mintSingle: Color,
    val mintSingleBg: Color,
    val warmGoldGroup: Color,
    val warmGoldGroupBg: Color,
    val latencyGood: Color,
    val latencyWarn: Color,
    val danger: Color,
    val resolvedTheme: ResolvedCatTheme,
    val glassBorder: Color,
    val glassHighlight: Color,
    val pillNavSurface: Color,
    val pillNavActiveBg: Color,
    val pillNavActiveText: Color,
)

typealias CatColorPalette = CatCloudPalette

val DawnLightPalette = CatCloudPalette(
    isDark = false,
    background = Color(0xFFF6F3EC),
    surface = Color(0xFFFBF9F4),
    surfaceElevated = Color(0xFFEFEAE0),
    border = Color(0xFFE2DACB),
    textPrimary = Color(0xFF27231E),
    textSecondary = Color(0xFF635A4E),
    accentStarBlue = Color(0xFF2972BA),
    mintSingle = Color(0xFF2E8562),
    mintSingleBg = Color(0xFFE6F3EC),
    warmGoldGroup = Color(0xFFC4843D),
    warmGoldGroupBg = Color(0xFFFAF0E1),
    latencyGood = Color(0xFF2E8562),
    latencyWarn = Color(0xFFB8711D),
    danger = Color(0xFFB53D32),
    resolvedTheme = ResolvedCatTheme.DAWN_LIGHT,
    glassBorder = Color(0x88FFFFFF),
    glassHighlight = Color(0x52FFFFFF),
    pillNavSurface = Color(0xFFFCFBF8),
    pillNavActiveBg = Color(0x222972BA),
    pillNavActiveText = Color(0xFF1F62A5),
)

val WarmDarkPalette = CatCloudPalette(
    isDark = true,
    background = Color(0xFF161614),
    surface = Color(0xFF1E201E),
    surfaceElevated = Color(0xFF272A27),
    border = Color(0xFF3A403E),
    textPrimary = Color(0xFFF4EFE6),
    textSecondary = Color(0xFFB8B5AA),
    accentStarBlue = Color(0xFFE5B567),
    mintSingle = Color(0xFF8FD0AE),
    mintSingleBg = Color(0xFF1A2B24),
    warmGoldGroup = Color(0xFFE5B567),
    warmGoldGroupBg = Color(0xFF2D2518),
    latencyGood = Color(0xFF8FD0AE),
    latencyWarn = Color(0xFFE7B86E),
    danger = Color(0xFFE6A398),
    resolvedTheme = ResolvedCatTheme.WARM_DARK,
    glassBorder = Color(0x38E5B567),
    glassHighlight = Color(0x1EECCCA0),
    pillNavSurface = Color(0xFF1F221F),
    pillNavActiveBg = Color(0x2EE5B567),
    pillNavActiveText = Color(0xFFF0C982),
)

val MidnightBluePalette = CatCloudPalette(
    isDark = true,
    background = Color(0xFF0B1120),
    surface = Color(0xFF15203B),
    surfaceElevated = Color(0xFF1D2B4E),
    border = Color(0xFF2D3E66),
    textPrimary = Color(0xFFEAF1FF),
    textSecondary = Color(0xFF9EB0D2),
    accentStarBlue = Color(0xFF60A5FA),
    mintSingle = Color(0xFF67D8B4),
    mintSingleBg = Color(0xFF112C2D),
    warmGoldGroup = Color(0xFFDFB782),
    warmGoldGroupBg = Color(0xFF2B2419),
    latencyGood = Color(0xFF7DD3A8),
    latencyWarn = Color(0xFFEFC17A),
    danger = Color(0xFFF49797),
    resolvedTheme = ResolvedCatTheme.MIDNIGHT_BLUE,
    glassBorder = Color(0x387FB2FF),
    glassHighlight = Color(0x1EC4D1EA),
    pillNavSurface = Color(0xFF131E36),
    pillNavActiveBg = Color(0x2E60A5FA),
    pillNavActiveText = Color(0xFF93C5FD),
)

fun paletteForTheme(resolved: ResolvedCatTheme): CatCloudPalette = when (resolved) {
    ResolvedCatTheme.DAWN_LIGHT -> DawnLightPalette
    ResolvedCatTheme.WARM_DARK -> WarmDarkPalette
    ResolvedCatTheme.MIDNIGHT_BLUE -> MidnightBluePalette
}

val LocalCatPalette = staticCompositionLocalOf { MidnightBluePalette }
val LocalSolarSchedule = compositionLocalOf<SolarDaySchedule?> { null }
val LocalClockMinuteOfDay = compositionLocalOf { 12 * 60 }

@Immutable
private data class LocalClockMinute(
    val year: Int,
    val month: Int,
    val dayOfMonth: Int,
    val minuteOfDay: Int,
    val tzOffsetMinutes: Int,
    val epochMinute: Long,
)

@Composable
fun CatCloudTheme(
    settings: AppSettings,
    content: @Composable () -> Unit,
) {
    val systemIsDark = isSystemInDarkTheme()
    val lifecycleOwner = LocalLifecycleOwner.current
    var clockMinute by remember {
        mutableStateOf(captureLocalClockMinute())
    }
    val needsMinuteTicker = settings.theme == ThemePreference.AUTO_DAY_NIGHT ||
        settings.wallpaperPresetId == "preset:solar-sky"

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                val updated = captureLocalClockMinute()
                if (updated != clockMinute) {
                    clockMinute = updated
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    LaunchedEffect(needsMinuteTicker, settings.themeScheduleMode, settings.themeSolarCityId) {
        val initial = captureLocalClockMinute()
        if (initial != clockMinute) {
            clockMinute = initial
        }
        if (!needsMinuteTicker) return@LaunchedEffect
        while (true) {
            val waitMs = (60_000L - (System.currentTimeMillis() % 60_000L)).coerceIn(1_000L, 60_000L)
            delay(waitMs)
            val updated = captureLocalClockMinute()
            if (updated != clockMinute) {
                clockMinute = updated
            }
        }
    }

    val solarSchedule = remember(settings.themeSolarCityId, clockMinute) {
        val cal = Calendar.getInstance().apply {
            timeInMillis = clockMinute.epochMinute * 60_000L
        }
        SolarScheduleCalculator.calculateForCalendar(
            cityId = settings.themeSolarCityId,
            calendar = cal,
        )
    }

    val resolvedTheme = remember(
        settings.theme,
        settings.themeScheduleMode,
        solarSchedule,
        settings.themeLightStart,
        settings.themeWarmDarkStart,
        settings.themeMidnightStart,
        systemIsDark,
        clockMinute.minuteOfDay,
    ) {
        if (settings.theme == ThemePreference.AUTO_DAY_NIGHT &&
            SolarScheduleCalculator.normalizeScheduleMode(settings.themeScheduleMode) == SolarScheduleCalculator.MODE_SOLAR
        ) {
            ThemeScheduleResolver.resolveForSolarSchedule(
                solar = solarSchedule,
                currentMinuteOfDay = solarSchedule.evaluatedMinuteOfDay,
            )
        } else {
            ThemeScheduleResolver.resolveTheme(
                preference = settings.theme,
                lightStartHhmm = settings.themeLightStart,
                warmDarkStartHhmm = settings.themeWarmDarkStart,
                midnightStartHhmm = settings.themeMidnightStart,
                systemIsDark = systemIsDark,
                currentMinuteOfDay = clockMinute.minuteOfDay,
            )
        }
    }

    val palette = paletteForTheme(resolvedTheme)
    val hasWallpaper = settings.wallpaperPresetId != "none" &&
        (settings.wallpaperPresetId != "custom" || settings.customWallpaperFile.isNotBlank())
    val glassSettings = remember(settings.cardGlassAlpha, settings.navGlassAlpha, hasWallpaper) {
        CatGlassSettings(
            cardGlassAlpha = settings.cardGlassAlpha.coerceIn(0.55f, 0.98f),
            navGlassAlpha = settings.navGlassAlpha.coerceIn(0.65f, 0.98f),
            hasWallpaper = hasWallpaper,
        )
    }

    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = view.context.findActivity()?.window ?: return@SideEffect
            @Suppress("DEPRECATION")
            WindowCompat.setDecorFitsSystemWindows(window, false)
            @Suppress("DEPRECATION")
            run {
                window.statusBarColor = android.graphics.Color.TRANSPARENT
                window.navigationBarColor = android.graphics.Color.TRANSPARENT
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                Api29WindowHelper.disableContrastEnforcement(window)
            }
            val controller = WindowInsetsControllerCompat(window, view)
            controller.isAppearanceLightStatusBars = !palette.isDark
            controller.isAppearanceLightNavigationBars = !palette.isDark
        }
    }

    val colorScheme = if (palette.isDark) {
        val onPrimaryColor = when (resolvedTheme) {
            ResolvedCatTheme.WARM_DARK -> Color(0xFF1B1711)
            ResolvedCatTheme.MIDNIGHT_BLUE -> Color(0xFF0A1326)
            ResolvedCatTheme.DAWN_LIGHT -> Color.White
        }
        darkColorScheme(
            primary = palette.accentStarBlue,
            onPrimary = onPrimaryColor,
            secondary = palette.mintSingle,
            tertiary = palette.warmGoldGroup,
            background = palette.background,
            surface = palette.surface,
            surfaceVariant = palette.surfaceElevated,
            onBackground = palette.textPrimary,
            onSurface = palette.textPrimary,
            onSurfaceVariant = palette.textSecondary,
            outline = palette.border,
            error = palette.danger,
        )
    } else {
        lightColorScheme(
            primary = palette.accentStarBlue,
            onPrimary = Color.White,
            secondary = palette.mintSingle,
            tertiary = palette.warmGoldGroup,
            background = palette.background,
            surface = palette.surface,
            surfaceVariant = palette.surfaceElevated,
            onBackground = palette.textPrimary,
            onSurface = palette.textPrimary,
            onSurfaceVariant = palette.textSecondary,
            outline = palette.border,
            error = palette.danger,
        )
    }

    CompositionLocalProvider(
        LocalCatPalette provides palette,
        LocalCatGlassSettings provides glassSettings,
        LocalSolarSchedule provides solarSchedule,
        LocalClockMinuteOfDay provides clockMinute.minuteOfDay,
    ) {
        MaterialTheme(
            colorScheme = colorScheme,
            content = content,
        )
    }
}

@Composable
fun CatCloudTheme(
    preference: ThemePreference,
    content: @Composable () -> Unit,
) {
    CatCloudTheme(
        settings = AppSettings(theme = preference),
        content = content,
    )
}

private fun captureLocalClockMinute(): LocalClockMinute {
    val cal = Calendar.getInstance()
    val tzOffsetMinutes = (cal.get(Calendar.ZONE_OFFSET) + cal.get(Calendar.DST_OFFSET)) / 60_000
    return LocalClockMinute(
        year = cal.get(Calendar.YEAR),
        month = cal.get(Calendar.MONTH) + 1,
        dayOfMonth = cal.get(Calendar.DAY_OF_MONTH),
        minuteOfDay = cal.get(Calendar.HOUR_OF_DAY) * 60 + cal.get(Calendar.MINUTE),
        tzOffsetMinutes = tzOffsetMinutes,
        epochMinute = cal.timeInMillis / 60_000L,
    )
}

private tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}

@RequiresApi(Build.VERSION_CODES.Q)
private object Api29WindowHelper {
    fun disableContrastEnforcement(window: Window) {
        window.isNavigationBarContrastEnforced = false
        window.isStatusBarContrastEnforced = false
    }
}
