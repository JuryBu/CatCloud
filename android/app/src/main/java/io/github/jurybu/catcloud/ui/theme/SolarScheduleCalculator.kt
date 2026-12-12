package io.github.jurybu.catcloud.ui.theme

import java.util.Calendar
import java.util.Locale
import java.util.TimeZone
import kotlin.math.PI
import kotlin.math.acos
import kotlin.math.asin
import kotlin.math.cos
import kotlin.math.roundToInt
import kotlin.math.sin
import kotlin.math.tan

/**
 * Built-in offline city coordinate preset for NOAA solar calculation.
 * Pure Kotlin/JVM model with zero Android framework or location dependencies.
 */
data class SolarCityPreset(
    val id: String,
    val name: String,
    val region: String,
    val latitudeDeg: Double,
    val longitudeDeg: Double,
    val defaultTzOffsetMinutes: Int = 480,
    val timeZoneId: String = "",
    val observesDst: Boolean = false,
    val isAutoTimezone: Boolean = false,
)

/**
 * Computed daily solar schedule and real-time sun geometry for a given date/time and location.
 */
data class SolarDaySchedule(
    val cityId: String,
    val cityName: String,
    val sunriseMinute: Int,
    val sunsetMinute: Int,
    val midnightMinute: Int,
    val solarElevationDeg: Double,
    val solarDayProgress: Float,
    val isPolarFallback: Boolean = false,
    val evaluatedMinuteOfDay: Int = 0,
    val timeZoneOffsetMinutes: Int = 480,
) {
    val sunriseHhmm: String
        get() = SolarScheduleCalculator.formatMinuteOfDay(sunriseMinute)

    val sunsetHhmm: String
        get() = SolarScheduleCalculator.formatMinuteOfDay(sunsetMinute)

    val midnightHhmm: String
        get() = SolarScheduleCalculator.formatMinuteOfDay(midnightMinute)

    val isDaytime: Boolean
        get() {
            val normalizedMinute = ((evaluatedMinuteOfDay % 1440) + 1440) % 1440
            return sunsetMinute > sunriseMinute && normalizedMinute in sunriseMinute until sunsetMinute
        }
}

val SOLAR_CITY_PRESETS: List<SolarCityPreset> = listOf(
    SolarCityPreset(
        id = "auto_tz",
        name = "自动（按时区）",
        region = "本地",
        latitudeDeg = 32.0603,
        longitudeDeg = 118.7969,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "",
        isAutoTimezone = true,
    ),
    SolarCityPreset(
        id = "nanjing",
        name = "南京",
        region = "华东",
        latitudeDeg = 32.0603,
        longitudeDeg = 118.7969,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "Asia/Shanghai",
    ),
    SolarCityPreset(
        id = "beijing",
        name = "北京",
        region = "华北",
        latitudeDeg = 39.9042,
        longitudeDeg = 116.4074,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "Asia/Shanghai",
    ),
    SolarCityPreset(
        id = "shanghai",
        name = "上海",
        region = "华东",
        latitudeDeg = 31.2304,
        longitudeDeg = 121.4737,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "Asia/Shanghai",
    ),
    SolarCityPreset(
        id = "hangzhou",
        name = "杭州",
        region = "华东",
        latitudeDeg = 30.2741,
        longitudeDeg = 120.1551,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "Asia/Shanghai",
    ),
    SolarCityPreset(
        id = "guangzhou",
        name = "广州",
        region = "华南",
        latitudeDeg = 23.1291,
        longitudeDeg = 113.2644,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "Asia/Shanghai",
    ),
    SolarCityPreset(
        id = "shenzhen",
        name = "深圳",
        region = "华南",
        latitudeDeg = 22.5431,
        longitudeDeg = 114.0579,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "Asia/Shanghai",
    ),
    SolarCityPreset(
        id = "chengdu",
        name = "成都",
        region = "西南",
        latitudeDeg = 30.5728,
        longitudeDeg = 104.0668,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "Asia/Shanghai",
    ),
    SolarCityPreset(
        id = "wuhan",
        name = "武汉",
        region = "华中",
        latitudeDeg = 30.5928,
        longitudeDeg = 114.3055,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "Asia/Shanghai",
    ),
    SolarCityPreset(
        id = "xian",
        name = "西安",
        region = "西北",
        latitudeDeg = 34.3416,
        longitudeDeg = 108.9398,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "Asia/Shanghai",
    ),
    SolarCityPreset(
        id = "harbin",
        name = "哈尔滨",
        region = "东北",
        latitudeDeg = 45.8038,
        longitudeDeg = 126.5350,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "Asia/Shanghai",
    ),
    SolarCityPreset(
        id = "urumqi",
        name = "乌鲁木齐",
        region = "西北",
        latitudeDeg = 43.8256,
        longitudeDeg = 87.6168,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "Asia/Shanghai",
    ),
    SolarCityPreset(
        id = "taipei",
        name = "台北",
        region = "港澳台",
        latitudeDeg = 25.0330,
        longitudeDeg = 121.5654,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "Asia/Taipei",
    ),
    SolarCityPreset(
        id = "hongkong",
        name = "香港",
        region = "港澳台",
        latitudeDeg = 22.3193,
        longitudeDeg = 114.1694,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "Asia/Hong_Kong",
    ),
    SolarCityPreset(
        id = "tokyo",
        name = "东京",
        region = "海外",
        latitudeDeg = 35.6762,
        longitudeDeg = 139.6503,
        defaultTzOffsetMinutes = 540,
        timeZoneId = "Asia/Tokyo",
    ),
    SolarCityPreset(
        id = "singapore",
        name = "新加坡",
        region = "海外",
        latitudeDeg = 1.3521,
        longitudeDeg = 103.8198,
        defaultTzOffsetMinutes = 480,
        timeZoneId = "Asia/Singapore",
    ),
    SolarCityPreset(
        id = "san_francisco",
        name = "旧金山",
        region = "海外",
        latitudeDeg = 37.7749,
        longitudeDeg = -122.4194,
        defaultTzOffsetMinutes = -480,
        timeZoneId = "America/Los_Angeles",
        observesDst = true,
    ),
    SolarCityPreset(
        id = "new_york",
        name = "纽约",
        region = "海外",
        latitudeDeg = 40.7128,
        longitudeDeg = -74.0060,
        defaultTzOffsetMinutes = -300,
        timeZoneId = "America/New_York",
        observesDst = true,
    ),
    SolarCityPreset(
        id = "london",
        name = "伦敦",
        region = "海外",
        latitudeDeg = 51.5074,
        longitudeDeg = -0.1278,
        defaultTzOffsetMinutes = 0,
        timeZoneId = "Europe/London",
        observesDst = true,
    ),
)

/**
 * Pure Kotlin zero-dependency offline NOAA solar sunrise/sunset & solar elevation calculator.
 * Zero network calls, zero GPS/location permissions, 100% pure JVM testable.
 */
object SolarScheduleCalculator {

    const val MODE_SOLAR = "solar"
    const val MODE_FIXED = "fixed"
    const val AUTO_CITY_ID = "auto_tz"

    private const val MINUTES_PER_DAY = 24 * 60
    private const val DEFAULT_FALLBACK_SUNRISE = 7 * 60
    private const val DEFAULT_FALLBACK_SUNSET = 18 * 60 + 30
    private const val MIDNIGHT_OFFSET_AFTER_SUNSET = 150
    private const val MIN_MIDNIGHT_MINUTE = 21 * 60 // 21:00
    private const val MAX_MIDNIGHT_MINUTE = 23 * 60 + 30 // 23:30
    private const val MIN_WARM_DARK_DURATION_AFTER_SUNSET = 30
    private const val OFFICIAL_SUNRISE_ZENITH_DEG = 90.833 // Sun center -0.833 deg below horizon
    private const val UTC_PLUS_8_MINUTES = 8 * 60
    private const val DEFAULT_CHINA_LAT = 32.06
    private const val DEFAULT_CHINA_LON = 118.80
    private const val DEFAULT_ESTIMATED_LAT = 35.0

    private val PRESET_BY_ID: Map<String, SolarCityPreset> =
        SOLAR_CITY_PRESETS.associateBy { it.id }

    fun normalizeScheduleMode(raw: String?): String =
        if (raw?.trim().equals(MODE_FIXED, ignoreCase = true)) MODE_FIXED else MODE_SOLAR

    fun normalizeCityId(raw: String?): String {
        val cleaned = raw?.trim()?.lowercase(Locale.US).orEmpty()
        return if (cleaned in PRESET_BY_ID) cleaned else AUTO_CITY_ID
    }

    fun findCity(cityId: String?): SolarCityPreset =
        PRESET_BY_ID[normalizeCityId(cityId)] ?: SOLAR_CITY_PRESETS.first()

    /**
     * Resolves latitude/longitude for a city preset.
     * For `"auto_tz"`: UTC+8 defaults to Yangtze River Delta standard (32.06 N, 118.80 E);
     * other timezones estimate `lat = 35.0, lon = tzOffsetMinutes / 4.0`.
     */
    fun resolveCoordinates(cityId: String?, tzOffsetMinutes: Int): Pair<Double, Double> {
        val preset = findCity(cityId)
        if (!preset.isAutoTimezone) {
            return preset.latitudeDeg to preset.longitudeDeg
        }
        return if (tzOffsetMinutes == UTC_PLUS_8_MINUTES) {
            DEFAULT_CHINA_LAT to DEFAULT_CHINA_LON
        } else {
            val estLon = (tzOffsetMinutes / 4.0).coerceIn(-180.0, 180.0)
            DEFAULT_ESTIMATED_LAT to estLon
        }
    }

    fun formatMinuteOfDay(minuteOfDay: Int): String {
        val normalized = ((minuteOfDay % MINUTES_PER_DAY) + MINUTES_PER_DAY) % MINUTES_PER_DAY
        val h = normalized / 60
        val m = normalized % 60
        return String.format(Locale.US, "%02d:%02d", h, m)
    }

    fun calculateForCalendar(
        cityId: String?,
        calendar: Calendar = Calendar.getInstance(),
    ): SolarDaySchedule {
        val preset = findCity(cityId)
        val targetCalendar = if (!preset.isAutoTimezone && preset.timeZoneId.isNotBlank()) {
            val cityTz = resolveTimeZoneOrNull(preset.timeZoneId)
            if (cityTz != null) {
                Calendar.getInstance(cityTz).apply {
                    timeInMillis = calendar.timeInMillis
                }
            } else {
                calendar
            }
        } else {
            calendar
        }
        val year = targetCalendar.get(Calendar.YEAR)
        val month = targetCalendar.get(Calendar.MONTH) + 1
        val dayOfMonth = targetCalendar.get(Calendar.DAY_OF_MONTH)
        val minuteOfDay = targetCalendar.get(Calendar.HOUR_OF_DAY) * 60 + targetCalendar.get(Calendar.MINUTE)
        val tzOffsetMinutes =
            (targetCalendar.get(Calendar.ZONE_OFFSET) + targetCalendar.get(Calendar.DST_OFFSET)) / 60_000
        return calculateForCity(
            cityId = preset.id,
            year = year,
            month = month,
            dayOfMonth = dayOfMonth,
            minuteOfDay = minuteOfDay,
            tzOffsetMinutes = tzOffsetMinutes,
        )
    }

    fun calculateForCity(
        cityId: String?,
        year: Int,
        month: Int,
        dayOfMonth: Int,
        minuteOfDay: Int,
        tzOffsetMinutes: Int,
    ): SolarDaySchedule {
        val preset = findCity(cityId)
        val (lat, lon) = resolveCoordinates(preset.id, tzOffsetMinutes)
        val effectiveTzMinutes = if (preset.isAutoTimezone || preset.timeZoneId.isBlank()) {
            tzOffsetMinutes
        } else {
            resolveTimeZoneOffsetMinutesForDate(
                timeZoneId = preset.timeZoneId,
                year = year,
                month = month,
                dayOfMonth = dayOfMonth,
                fallbackOffsetMinutes = preset.defaultTzOffsetMinutes,
            )
        }
        return calculate(
            year = year,
            month = month,
            dayOfMonth = dayOfMonth,
            minuteOfDay = minuteOfDay,
            latitudeDeg = lat,
            longitudeDeg = lon,
            tzOffsetMinutes = effectiveTzMinutes,
            cityId = preset.id,
            cityName = preset.name,
        )
    }

    private fun resolveTimeZoneOrNull(timeZoneId: String): TimeZone? {
        val cleaned = timeZoneId.trim()
        if (cleaned.isEmpty()) return null
        val tz = TimeZone.getTimeZone(cleaned)
        if (tz.id == "GMT" &&
            !cleaned.equals("GMT", ignoreCase = true) &&
            !cleaned.equals("UTC", ignoreCase = true) &&
            !cleaned.equals("Etc/GMT", ignoreCase = true) &&
            !cleaned.equals("Etc/UTC", ignoreCase = true)
        ) {
            return null
        }
        return tz
    }

    /**
     * Resolves the true offline IANA UTC offset (including DST such as BST/EDT/PDT) at local solar noon
     * of the given calendar date, avoiding 1-hour shifts on DST transition days (00:00..01:59).
     */
    internal fun resolveTimeZoneOffsetMinutesForDate(
        timeZoneId: String,
        year: Int,
        month: Int,
        dayOfMonth: Int,
        fallbackOffsetMinutes: Int,
    ): Int {
        val tz = resolveTimeZoneOrNull(timeZoneId) ?: return fallbackOffsetMinutes
        val safeMonth = month.coerceIn(1, 12)
        val safeDay = dayOfMonth.coerceIn(1, monthLength(year, safeMonth))
        val utcCal = Calendar.getInstance(TimeZone.getTimeZone("UTC")).apply {
            clear()
            set(Calendar.YEAR, year)
            set(Calendar.MONTH, safeMonth - 1)
            set(Calendar.DAY_OF_MONTH, safeDay)
            set(Calendar.HOUR_OF_DAY, 12)
            set(Calendar.MINUTE, 0)
            set(Calendar.SECOND, 0)
            set(Calendar.MILLISECOND, 0)
        }
        val approxLocalNoonUtcMs = utcCal.timeInMillis - tz.rawOffset.toLong()
        return tz.getOffset(approxLocalNoonUtcMs) / 60_000
    }

    /**
     * Core NOAA solar calculation using fractional year, Equation of Time, and solar declination.
     * Month is 1..12; dayOfMonth is 1..31; minuteOfDay is 0..1439 (normalized safely).
     */
    fun calculate(
        year: Int,
        month: Int,
        dayOfMonth: Int,
        minuteOfDay: Int,
        latitudeDeg: Double,
        longitudeDeg: Double,
        tzOffsetMinutes: Int,
        cityId: String = AUTO_CITY_ID,
        cityName: String = findCity(cityId).name,
    ): SolarDaySchedule {
        val normalizedMinute = ((minuteOfDay % MINUTES_PER_DAY) + MINUTES_PER_DAY) % MINUTES_PER_DAY
        val (dayOfYear, daysInYear) = computeDayOfYear(year, month, dayOfMonth)
        val safeLat = latitudeDeg.coerceIn(-89.9, 89.9)
        val safeLon = longitudeDeg.coerceIn(-180.0, 180.0)
        val latRad = Math.toRadians(safeLat)

        // Evaluate Equation of Time & solar declination near local solar noon for daily sunrise/sunset.
        val noonUtcHour = 12.0 - (tzOffsetMinutes / 60.0)
        val gammaNoon = (2.0 * PI / daysInYear.toDouble()) *
            ((dayOfYear - 1).toDouble() + (noonUtcHour - 12.0) / 24.0)
        val (eqTimeNoon, declNoon) = equationOfTimeAndDeclination(gammaNoon)

        val zenithRad = Math.toRadians(OFFICIAL_SUNRISE_ZENITH_DEG)
        val denom = cos(latRad) * cos(declNoon)
        val cosHourAngle = if (denom == 0.0) {
            Double.NaN
        } else {
            (cos(zenithRad) / denom) - (tan(latRad) * tan(declNoon))
        }

        val isPolarFallback: Boolean
        val sunriseMinute: Int
        val sunsetMinute: Int
        if (!cosHourAngle.isFinite() || cosHourAngle > 1.0 || cosHourAngle < -1.0) {
            isPolarFallback = true
            sunriseMinute = DEFAULT_FALLBACK_SUNRISE
            sunsetMinute = DEFAULT_FALLBACK_SUNSET
        } else {
            val hourAngleDeg = Math.toDegrees(acos(cosHourAngle))
            val rawSunrise = (720.0 - 4.0 * (safeLon + hourAngleDeg) - eqTimeNoon + tzOffsetMinutes).roundToInt()
            val rawSunset = (720.0 - 4.0 * (safeLon - hourAngleDeg) - eqTimeNoon + tzOffsetMinutes).roundToInt()
            if (rawSunrise !in 0 until MINUTES_PER_DAY ||
                rawSunset !in 0 until MINUTES_PER_DAY ||
                rawSunset <= rawSunrise + 30
            ) {
                isPolarFallback = true
                sunriseMinute = DEFAULT_FALLBACK_SUNRISE
                sunsetMinute = DEFAULT_FALLBACK_SUNSET
            } else {
                isPolarFallback = false
                sunriseMinute = rawSunrise.coerceIn(0, MINUTES_PER_DAY - 62)
                sunsetMinute = rawSunset.coerceIn(sunriseMinute + 1, MINUTES_PER_DAY - 32)
            }
        }

        val rawMidnight = (sunsetMinute + MIDNIGHT_OFFSET_AFTER_SUNSET)
            .coerceIn(MIN_MIDNIGHT_MINUTE, MAX_MIDNIGHT_MINUTE)
        val midnightMinute = if (rawMidnight > sunsetMinute + MIN_WARM_DARK_DURATION_AFTER_SUNSET) {
            rawMidnight
        } else {
            (sunsetMinute + MIN_WARM_DARK_DURATION_AFTER_SUNSET + 1).coerceAtMost(MINUTES_PER_DAY - 1)
        }

        // Instantaneous solar elevation angle for current local minuteOfDay.
        val utcHourNow = (normalizedMinute - tzOffsetMinutes) / 60.0
        val gammaNow = (2.0 * PI / daysInYear.toDouble()) *
            ((dayOfYear - 1).toDouble() + (utcHourNow - 12.0) / 24.0)
        val (eqTimeNow, declNow) = equationOfTimeAndDeclination(gammaNow)
        val timeOffset = eqTimeNow + 4.0 * safeLon - tzOffsetMinutes.toDouble()
        val trueSolarTime = normalizedMinute.toDouble() + timeOffset
        val hourAngleNowRad = Math.toRadians(trueSolarTime / 4.0 - 180.0)
        val sinElevation = (sin(latRad) * sin(declNow)) +
            (cos(latRad) * cos(declNow) * cos(hourAngleNowRad))
        val elevationDeg = Math.toDegrees(asin(sinElevation.coerceIn(-1.0, 1.0)))
            .let { if (it.isFinite()) it else 0.0 }

        val solarDayProgress = if (
            sunsetMinute > sunriseMinute &&
            normalizedMinute in sunriseMinute..sunsetMinute
        ) {
            ((normalizedMinute - sunriseMinute).toFloat() / (sunsetMinute - sunriseMinute).toFloat())
                .coerceIn(0f, 1f)
        } else {
            -1f
        }

        return SolarDaySchedule(
            cityId = cityId,
            cityName = cityName,
            sunriseMinute = sunriseMinute,
            sunsetMinute = sunsetMinute,
            midnightMinute = midnightMinute,
            solarElevationDeg = elevationDeg,
            solarDayProgress = solarDayProgress,
            isPolarFallback = isPolarFallback,
            evaluatedMinuteOfDay = normalizedMinute,
            timeZoneOffsetMinutes = tzOffsetMinutes,
        )
    }

    private fun equationOfTimeAndDeclination(gamma: Double): Pair<Double, Double> {
        val cos1 = cos(gamma)
        val sin1 = sin(gamma)
        val cos2 = cos(2.0 * gamma)
        val sin2 = sin(2.0 * gamma)
        val cos3 = cos(3.0 * gamma)
        val sin3 = sin(3.0 * gamma)

        val eqTimeMinutes = 229.18 * (
            0.000075 +
                0.001868 * cos1 -
                0.032077 * sin1 -
                0.014615 * cos2 -
                0.040849 * sin2
            )
        val declRad = 0.006918 -
            0.399912 * cos1 +
            0.070257 * sin1 -
            0.006758 * cos2 +
            0.000907 * sin2 -
            0.002697 * cos3 +
            0.00148 * sin3
        return eqTimeMinutes to declRad
    }

    private fun isLeapYear(year: Int): Boolean =
        (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)

    private fun monthLength(year: Int, month: Int): Int = when (month.coerceIn(1, 12)) {
        1, 3, 5, 7, 8, 10, 12 -> 31
        4, 6, 9, 11 -> 30
        2 -> if (isLeapYear(year)) 29 else 28
        else -> 31
    }

    private fun computeDayOfYear(year: Int, month: Int, dayOfMonth: Int): Pair<Int, Int> {
        val isLeap = isLeapYear(year)
        val daysInYear = if (isLeap) 366 else 365
        val safeMonth = month.coerceIn(1, 12)
        val safeDay = dayOfMonth.coerceIn(1, monthLength(year, safeMonth))
        var doy = safeDay
        for (m in 1 until safeMonth) {
            doy += monthLength(year, m)
        }
        return doy to daysInYear
    }
}
