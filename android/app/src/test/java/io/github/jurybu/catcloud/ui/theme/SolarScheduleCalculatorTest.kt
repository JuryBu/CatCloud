package io.github.jurybu.catcloud.ui.theme

import io.github.jurybu.catcloud.data.AppDatabase
import io.github.jurybu.catcloud.data.AppSettings
import io.github.jurybu.catcloud.data.ResolvedCatTheme
import io.github.jurybu.catcloud.data.ThemePreference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Calendar
import java.util.TimeZone

class SolarScheduleCalculatorTest {

    private fun utcPlus8Calendar(
        year: Int,
        month: Int,
        day: Int,
        hour: Int,
        minute: Int,
    ): Calendar = Calendar.getInstance(TimeZone.getTimeZone("GMT+08:00")).apply {
        set(Calendar.YEAR, year)
        set(Calendar.MONTH, month - 1)
        set(Calendar.DAY_OF_MONTH, day)
        set(Calendar.HOUR_OF_DAY, hour)
        set(Calendar.MINUTE, minute)
        set(Calendar.SECOND, 0)
        set(Calendar.MILLISECOND, 0)
    }

    @Test
    fun solarCityPresetsContainRequiredCitiesWithUniqueIds() {
        assertTrue(SOLAR_CITY_PRESETS.size >= 16)
        val ids = SOLAR_CITY_PRESETS.map { it.id }
        assertEquals(ids.size, ids.toSet().size)
        val required = listOf(
            "auto_tz",
            "nanjing",
            "beijing",
            "shanghai",
            "hangzhou",
            "guangzhou",
            "shenzhen",
            "chengdu",
            "wuhan",
            "xian",
            "harbin",
            "urumqi",
            "taipei",
            "hongkong",
            "tokyo",
            "singapore",
            "san_francisco",
            "new_york",
            "london",
        )
        for (cityId in required) {
            assertTrue("Missing city preset: $cityId", cityId in ids)
        }
        for (preset in SOLAR_CITY_PRESETS) {
            if (preset.isAutoTimezone) {
                assertEquals("", preset.timeZoneId)
            } else {
                assertTrue("Named city ${preset.id} must have IANA timeZoneId", preset.timeZoneId.isNotBlank())
                val tz = TimeZone.getTimeZone(preset.timeZoneId)
                assertEquals("Invalid offline IANA tz for ${preset.id}", preset.timeZoneId, tz.id)
            }
        }
    }

    @Test
    fun nanjingSummerAndWinterSolsticeMatchAstronomicalRanges() {
        // Summer solstice: 2026-06-21, Nanjing (32.06N, 118.80E), UTC+8
        // Expected around sunrise ~04:59, sunset ~19:14, noon elevation ~81.4 deg
        val summer = SolarScheduleCalculator.calculateForCity(
            cityId = "nanjing",
            year = 2026,
            month = 6,
            dayOfMonth = 21,
            minuteOfDay = 12 * 60 + 6,
            tzOffsetMinutes = 480,
        )
        assertFalse(summer.isPolarFallback)
        assertTrue("Nanjing summer sunrise=${summer.sunriseHhmm}", summer.sunriseMinute in (4 * 60 + 50)..(5 * 60 + 10))
        assertTrue("Nanjing summer sunset=${summer.sunsetHhmm}", summer.sunsetMinute in (19 * 60 + 2)..(19 * 60 + 22))
        assertTrue("Nanjing summer midnight=${summer.midnightHhmm}", summer.midnightMinute in (21 * 60)..(23 * 60 + 30))
        assertTrue(summer.midnightMinute > summer.sunsetMinute + 30)
        assertTrue("Nanjing summer noon elev=${summer.solarElevationDeg}", summer.solarElevationDeg in 78.0..84.0)

        // Winter solstice: 2026-12-21, Nanjing, UTC+8
        // Expected around sunrise ~07:01, sunset ~17:04, noon elevation ~34.5 deg
        val winter = SolarScheduleCalculator.calculateForCity(
            cityId = "nanjing",
            year = 2026,
            month = 12,
            dayOfMonth = 21,
            minuteOfDay = 12 * 60 + 5,
            tzOffsetMinutes = 480,
        )
        assertFalse(winter.isPolarFallback)
        assertTrue("Nanjing winter sunrise=${winter.sunriseHhmm}", winter.sunriseMinute in (6 * 60 + 52)..(7 * 60 + 12))
        assertTrue("Nanjing winter sunset=${winter.sunsetHhmm}", winter.sunsetMinute in (16 * 60 + 54)..(17 * 60 + 14))
        assertEquals(21 * 60, winter.midnightMinute)
        assertTrue("Nanjing winter noon elev=${winter.solarElevationDeg}", winter.solarElevationDeg in 32.0..37.0)

        val summerDayLen = summer.sunsetMinute - summer.sunriseMinute
        val winterDayLen = winter.sunsetMinute - winter.sunriseMinute
        assertTrue("Expected >4h daylight difference between solstices", summerDayLen - winterDayLen > 240)
    }

    @Test
    fun beijingSummerAndWinterSolsticeMatchAstronomicalRanges() {
        val summer = SolarScheduleCalculator.calculateForCity(
            cityId = "beijing",
            year = 2026,
            month = 6,
            dayOfMonth = 21,
            minuteOfDay = 12 * 60,
            tzOffsetMinutes = 480,
        )
        val winter = SolarScheduleCalculator.calculateForCity(
            cityId = "beijing",
            year = 2026,
            month = 12,
            dayOfMonth = 21,
            minuteOfDay = 12 * 60,
            tzOffsetMinutes = 480,
        )
        assertTrue("Beijing summer sunrise=${summer.sunriseHhmm}", summer.sunriseMinute in (4 * 60 + 36)..(4 * 60 + 56))
        assertTrue("Beijing summer sunset=${summer.sunsetHhmm}", summer.sunsetMinute in (19 * 60 + 36)..(19 * 60 + 56))
        assertTrue("Beijing winter sunrise=${winter.sunriseHhmm}", winter.sunriseMinute in (7 * 60 + 22)..(7 * 60 + 42))
        assertTrue("Beijing winter sunset=${winter.sunsetHhmm}", winter.sunsetMinute in (16 * 60 + 42)..(17 * 60 + 2))
    }

    @Test
    fun harbinAndUrumqiReflectTrueLatitudeAndLongitudeDifferencesInUtcPlus8() {
        // Summer solstice: Harbin rises very early (~03:43) with >15h daylight
        val harbinSummer = SolarScheduleCalculator.calculateForCity(
            cityId = "harbin",
            year = 2026,
            month = 6,
            dayOfMonth = 21,
            minuteOfDay = 12 * 60,
            tzOffsetMinutes = 480,
        )
        val nanjingSummer = SolarScheduleCalculator.calculateForCity(
            cityId = "nanjing",
            year = 2026,
            month = 6,
            dayOfMonth = 21,
            minuteOfDay = 12 * 60,
            tzOffsetMinutes = 480,
        )
        val urumqiSummer = SolarScheduleCalculator.calculateForCity(
            cityId = "urumqi",
            year = 2026,
            month = 6,
            dayOfMonth = 21,
            minuteOfDay = 14 * 60,
            tzOffsetMinutes = 480,
        )

        assertTrue("Harbin summer sunrise=${harbinSummer.sunriseHhmm}", harbinSummer.sunriseMinute < nanjingSummer.sunriseMinute - 60)
        assertTrue("Harbin summer daylight > 15h", (harbinSummer.sunsetMinute - harbinSummer.sunriseMinute) > 15 * 60)
        assertTrue("Urumqi summer sunrise much later than Harbin", urumqiSummer.sunriseMinute - harbinSummer.sunriseMinute > 140)
        assertTrue("Urumqi summer sunset much later than Nanjing", urumqiSummer.sunsetMinute - nanjingSummer.sunsetMinute > 140)
        assertTrue(urumqiSummer.midnightMinute in (21 * 60)..(23 * 60 + 30))
        assertTrue(urumqiSummer.midnightMinute > urumqiSummer.sunsetMinute + 30)

        // Equinox: Urumqi (87.6E) vs Nanjing (118.8E) both on UTC+8 -> ~2 hours (~125 min) sunrise lag
        val nanjingEquinox = SolarScheduleCalculator.calculateForCity(
            cityId = "nanjing",
            year = 2026,
            month = 3,
            dayOfMonth = 21,
            minuteOfDay = 12 * 60,
            tzOffsetMinutes = 480,
        )
        val urumqiEquinox = SolarScheduleCalculator.calculateForCity(
            cityId = "urumqi",
            year = 2026,
            month = 3,
            dayOfMonth = 21,
            minuteOfDay = 12 * 60,
            tzOffsetMinutes = 480,
        )
        val sunriseDiff = urumqiEquinox.sunriseMinute - nanjingEquinox.sunriseMinute
        assertTrue("Expected ~2h sunrise lag for Urumqi vs Nanjing, got ${sunriseDiff}m", sunriseDiff in 110..140)
    }

    @Test
    fun polarCircleMidnightSunAndPolarNightFallBackSafelyWithoutNaN() {
        val cases = listOf(
            Triple(6, 21, 75.0),
            Triple(12, 21, 75.0),
            Triple(6, 21, -75.0),
            Triple(12, 21, -75.0),
            Triple(6, 21, 90.0),
            Triple(12, 21, -90.0),
        )
        for ((month, day, lat) in cases) {
            val result = SolarScheduleCalculator.calculate(
                year = 2026,
                month = month,
                dayOfMonth = day,
                minuteOfDay = 12 * 60,
                latitudeDeg = lat,
                longitudeDeg = 15.0,
                tzOffsetMinutes = 60,
            )
            assertTrue("Expected polar fallback for lat=$lat month=$month", result.isPolarFallback)
            assertFalse("Elevation must never be NaN", result.solarElevationDeg.isNaN())
            assertTrue("Elevation must be finite", result.solarElevationDeg.isFinite())
            assertFalse("Progress must never be NaN", result.solarDayProgress.isNaN())
            assertTrue(result.sunriseMinute in 0 until 1440)
            assertTrue(result.sunsetMinute in (result.sunriseMinute + 1) until 1440)
            assertTrue(result.midnightMinute > result.sunsetMinute + 30)
            assertTrue(result.midnightMinute < 1440)
        }
    }

    @Test
    fun autoTimezoneEstimatesYangtzeForUtc8AndOverseasLongitudeProperly() {
        val (latCn, lonCn) = SolarScheduleCalculator.resolveCoordinates("auto_tz", 480)
        assertEquals(32.06, latCn, 0.001)
        assertEquals(118.80, lonCn, 0.001)

        val autoCn = SolarScheduleCalculator.calculateForCity("auto_tz", 2026, 6, 21, 12 * 60, 480)
        val nanjing = SolarScheduleCalculator.calculateForCity("nanjing", 2026, 6, 21, 12 * 60, 480)
        assertTrue(kotlin.math.abs(autoCn.sunriseMinute - nanjing.sunriseMinute) <= 1)
        assertTrue(kotlin.math.abs(autoCn.sunsetMinute - nanjing.sunsetMinute) <= 1)

        val (latUs, lonUs) = SolarScheduleCalculator.resolveCoordinates("auto_tz", -480)
        assertEquals(35.0, latUs, 0.001)
        assertEquals(-120.0, lonUs, 0.001)

        val autoUsEquinox = SolarScheduleCalculator.calculateForCity("auto_tz", 2026, 3, 21, 12 * 60, -480)
        assertTrue("UTC-8 equinox sunrise=${autoUsEquinox.sunriseHhmm}", autoUsEquinox.sunriseMinute in (5 * 60 + 45)..(6 * 60 + 25))
        assertTrue("UTC-8 equinox sunset=${autoUsEquinox.sunsetHhmm}", autoUsEquinox.sunsetMinute in (17 * 60 + 50)..(18 * 60 + 30))

        val (latJp, lonJp) = SolarScheduleCalculator.resolveCoordinates("auto_tz", 540)
        assertEquals(35.0, latJp, 0.001)
        assertEquals(135.0, lonJp, 0.001)

        // Unknown values fall back safely
        assertEquals("auto_tz", SolarScheduleCalculator.normalizeCityId("nonexistent_city"))
        assertEquals("auto_tz", SolarScheduleCalculator.normalizeCityId(null))
        assertEquals("solar", SolarScheduleCalculator.normalizeScheduleMode("unknown_mode"))
        assertEquals("fixed", SolarScheduleCalculator.normalizeScheduleMode("FIXED"))
    }

    @Test
    fun londonAndNewYorkReflectTrueOfflineIanaDstAcrossSolsticesAndTransitionDays() {
        // Summer solstice: 2026-06-21, even when device reports UTC+8 (480)
        // London (Europe/London -> BST UTC+1): sunrise ~04:43, sunset ~21:21
        val londonSummer = SolarScheduleCalculator.calculateForCity(
            cityId = "london",
            year = 2026,
            month = 6,
            dayOfMonth = 21,
            minuteOfDay = 13 * 60,
            tzOffsetMinutes = 480,
        )
        assertFalse(londonSummer.isPolarFallback)
        assertEquals(60, londonSummer.timeZoneOffsetMinutes)
        assertTrue("London summer (BST) sunrise=${londonSummer.sunriseHhmm}", londonSummer.sunriseMinute in (4 * 60 + 35)..(4 * 60 + 52))
        assertTrue("London summer (BST) sunset=${londonSummer.sunsetHhmm}", londonSummer.sunsetMinute in (21 * 60 + 12)..(21 * 60 + 30))

        // New York (America/New_York -> EDT UTC-4): sunrise ~05:25, sunset ~20:30
        val newYorkSummer = SolarScheduleCalculator.calculateForCity(
            cityId = "new_york",
            year = 2026,
            month = 6,
            dayOfMonth = 21,
            minuteOfDay = 13 * 60,
            tzOffsetMinutes = 480,
        )
        assertFalse(newYorkSummer.isPolarFallback)
        assertEquals(-240, newYorkSummer.timeZoneOffsetMinutes)
        assertTrue("New York summer (EDT) sunrise=${newYorkSummer.sunriseHhmm}", newYorkSummer.sunriseMinute in (5 * 60 + 17)..(5 * 60 + 34))
        assertTrue("New York summer (EDT) sunset=${newYorkSummer.sunsetHhmm}", newYorkSummer.sunsetMinute in (20 * 60 + 22)..(20 * 60 + 39))

        // San Francisco (America/Los_Angeles -> PDT UTC-7)
        val sfSummer = SolarScheduleCalculator.calculateForCity(
            cityId = "san_francisco",
            year = 2026,
            month = 6,
            dayOfMonth = 21,
            minuteOfDay = 13 * 60,
            tzOffsetMinutes = 480,
        )
        assertEquals(-420, sfSummer.timeZoneOffsetMinutes)
        assertTrue("SF summer (PDT) sunrise=${sfSummer.sunriseHhmm}", sfSummer.sunriseMinute in (5 * 60 + 40)..(5 * 60 + 58))
        assertTrue("SF summer (PDT) sunset=${sfSummer.sunsetHhmm}", sfSummer.sunsetMinute in (20 * 60 + 25)..(20 * 60 + 45))

        // Winter solstice: 2026-12-21 reverts to standard time (GMT 0 / EST -300)
        val londonWinter = SolarScheduleCalculator.calculateForCity("london", 2026, 12, 21, 12 * 60, 480)
        val newYorkWinter = SolarScheduleCalculator.calculateForCity("new_york", 2026, 12, 21, 12 * 60, 480)
        assertEquals(0, londonWinter.timeZoneOffsetMinutes)
        assertEquals(-300, newYorkWinter.timeZoneOffsetMinutes)
        assertTrue("London winter (GMT) sunrise=${londonWinter.sunriseHhmm}", londonWinter.sunriseMinute in (7 * 60 + 55)..(8 * 60 + 15))
        assertTrue("London winter (GMT) sunset=${londonWinter.sunsetHhmm}", londonWinter.sunsetMinute in (15 * 60 + 45)..(16 * 60 + 5))
        assertTrue("NY winter (EST) sunrise=${newYorkWinter.sunriseHhmm}", newYorkWinter.sunriseMinute in (7 * 60 + 8)..(7 * 60 + 28))
        assertTrue("NY winter (EST) sunset=${newYorkWinter.sunsetHhmm}", newYorkWinter.sunsetMinute in (16 * 60 + 22)..(16 * 60 + 42))

        // DST transition day pre-transition hour (00:30 before 01:00/02:00 spring-forward) still uses noon DST offset
        val londonDstStartDay = SolarScheduleCalculator.calculateForCity("london", 2026, 3, 29, 30, 0)
        assertEquals(60, londonDstStartDay.timeZoneOffsetMinutes)
        val nyDstStartDay = SolarScheduleCalculator.calculateForCity("new_york", 2026, 3, 8, 30, -300)
        assertEquals(-240, nyDstStartDay.timeZoneOffsetMinutes)

        // Cross-timezone calculateForCalendar & ThemeScheduleResolver remain 100% consistent:
        // 2026-06-21 14:00 UTC+8 == 06:00 UTC == 07:00 BST in London (daytime) == 02:00 EDT in New York (midnight)
        val cnAfternoon = utcPlus8Calendar(2026, 6, 21, 14, 0)
        val londonAtCnAfternoon = SolarScheduleCalculator.calculateForCalendar("london", cnAfternoon)
        assertEquals(7 * 60, londonAtCnAfternoon.evaluatedMinuteOfDay)
        assertTrue(londonAtCnAfternoon.isDaytime)
        assertEquals(
            ResolvedCatTheme.DAWN_LIGHT,
            ThemeScheduleResolver.resolveCurrentTheme(
                AppSettings(theme = ThemePreference.AUTO_DAY_NIGHT, themeScheduleMode = "solar", themeSolarCityId = "london"),
                systemIsDark = true,
                nowCalendar = cnAfternoon,
            ),
        )

        val nyAtCnAfternoon = SolarScheduleCalculator.calculateForCalendar("new_york", cnAfternoon)
        assertEquals(2 * 60, nyAtCnAfternoon.evaluatedMinuteOfDay)
        assertFalse(nyAtCnAfternoon.isDaytime)
        assertEquals(
            ResolvedCatTheme.MIDNIGHT_BLUE,
            ThemeScheduleResolver.resolveCurrentTheme(
                AppSettings(theme = ThemePreference.AUTO_DAY_NIGHT, themeScheduleMode = "solar", themeSolarCityId = "new_york"),
                systemIsDark = false,
                nowCalendar = cnAfternoon,
            ),
        )
    }

    @Test
    fun solarDayProgressAndElevationTrackDayNightCycle() {
        val ref = SolarScheduleCalculator.calculateForCity("nanjing", 2026, 6, 21, 12 * 60, 480)

        val beforeSunrise = SolarScheduleCalculator.calculateForCity(
            "nanjing", 2026, 6, 21, ref.sunriseMinute - 30, 480,
        )
        assertEquals(-1f, beforeSunrise.solarDayProgress, 0.0001f)
        assertFalse(beforeSunrise.isDaytime)
        assertTrue(beforeSunrise.solarElevationDeg < 0.0)

        val atSunrise = SolarScheduleCalculator.calculateForCity(
            "nanjing", 2026, 6, 21, ref.sunriseMinute, 480,
        )
        assertEquals(0f, atSunrise.solarDayProgress, 0.0001f)
        assertTrue(atSunrise.isDaytime)

        val atMidday = SolarScheduleCalculator.calculateForCity(
            "nanjing", 2026, 6, 21, (ref.sunriseMinute + ref.sunsetMinute) / 2, 480,
        )
        assertEquals(0.5f, atMidday.solarDayProgress, 0.02f)
        assertTrue(atMidday.isDaytime)
        assertTrue(atMidday.solarElevationDeg > 75.0)

        val oneMinuteBeforeSunset = SolarScheduleCalculator.calculateForCity(
            "nanjing", 2026, 6, 21, ref.sunsetMinute - 1, 480,
        )
        assertTrue(oneMinuteBeforeSunset.isDaytime)
        assertEquals(
            ResolvedCatTheme.DAWN_LIGHT,
            ThemeScheduleResolver.resolveForSolarSchedule(oneMinuteBeforeSunset, ref.sunsetMinute - 1),
        )

        val atSunset = SolarScheduleCalculator.calculateForCity(
            "nanjing", 2026, 6, 21, ref.sunsetMinute, 480,
        )
        assertEquals(1f, atSunset.solarDayProgress, 0.0001f)
        assertFalse("sunsetMinute must already be non-daytime to match ThemeScheduleResolver", atSunset.isDaytime)
        assertFalse(SolarSkyPaletteResolver.resolve(atSunset, ref.sunsetMinute).isDaytimeGlow)
        assertEquals(
            ResolvedCatTheme.WARM_DARK,
            ThemeScheduleResolver.resolveForSolarSchedule(atSunset, ref.sunsetMinute),
        )

        val deepNight = SolarScheduleCalculator.calculateForCity(
            "nanjing", 2026, 6, 21, 0, 480,
        )
        assertEquals(-1f, deepNight.solarDayProgress, 0.0001f)
        assertFalse(deepNight.isDaytime)
        assertTrue(deepNight.solarElevationDeg < -25.0)
    }

    @Test
    fun themeScheduleResolverResolvesSolarAndFixedModesAccurately() {
        val solarRef = SolarScheduleCalculator.calculateForCity("nanjing", 2026, 6, 21, 12 * 60, 480)
        val solarSettings = AppSettings(
            theme = ThemePreference.AUTO_DAY_NIGHT,
            themeScheduleMode = "solar",
            themeSolarCityId = "nanjing",
            themeLightStart = "07:00",
            themeWarmDarkStart = "18:30",
            themeMidnightStart = "22:30",
        )
        val fixedSettings = solarSettings.copy(themeScheduleMode = "fixed")

        fun resolveAt(settings: AppSettings, minuteOfDay: Int): ResolvedCatTheme {
            val cal = utcPlus8Calendar(2026, 6, 21, minuteOfDay / 60, minuteOfDay % 60)
            return ThemeScheduleResolver.resolveCurrentTheme(settings, systemIsDark = false, nowCalendar = cal)
        }

        // Solar boundaries around Nanjing summer solstice (~04:59 / ~19:14 / ~21:44)
        assertEquals(ResolvedCatTheme.MIDNIGHT_BLUE, resolveAt(solarSettings, solarRef.sunriseMinute - 1))
        assertEquals(ResolvedCatTheme.DAWN_LIGHT, resolveAt(solarSettings, solarRef.sunriseMinute))
        assertEquals(ResolvedCatTheme.DAWN_LIGHT, resolveAt(solarSettings, 12 * 60))
        assertEquals(ResolvedCatTheme.DAWN_LIGHT, resolveAt(solarSettings, solarRef.sunsetMinute - 1))
        assertEquals(ResolvedCatTheme.WARM_DARK, resolveAt(solarSettings, solarRef.sunsetMinute))
        assertEquals(ResolvedCatTheme.WARM_DARK, resolveAt(solarSettings, solarRef.midnightMinute - 1))
        assertEquals(ResolvedCatTheme.MIDNIGHT_BLUE, resolveAt(solarSettings, solarRef.midnightMinute))

        // At 06:15 on Nanjing summer solstice: solar is already DAWN_LIGHT, fixed (07:00) is still MIDNIGHT_BLUE
        assertEquals(ResolvedCatTheme.DAWN_LIGHT, resolveAt(solarSettings, 6 * 60 + 15))
        assertEquals(ResolvedCatTheme.MIDNIGHT_BLUE, resolveAt(fixedSettings, 6 * 60 + 15))

        // At 18:45 on Nanjing summer solstice: solar is still DAWN_LIGHT (sunset ~19:14), fixed (18:30) is WARM_DARK
        assertEquals(ResolvedCatTheme.DAWN_LIGHT, resolveAt(solarSettings, 18 * 60 + 45))
        assertEquals(ResolvedCatTheme.WARM_DARK, resolveAt(fixedSettings, 18 * 60 + 45))

        // Explicit non-auto preferences override solar/fixed
        val forcedDark = solarSettings.copy(theme = ThemePreference.MIDNIGHT_BLUE)
        assertEquals(ResolvedCatTheme.MIDNIGHT_BLUE, resolveAt(forcedDark, 12 * 60))
    }

    @Test
    fun legacySettingsJsonMigrationPreservesCustomFixedTimesAndUpgradesDefaultsToSolar() {
        // Branch 1: Legacy user customized all 3 fixed times -> strictly preserve "fixed" mode
        val legacyCustomJson = """
            {
              "theme": "auto_day_night",
              "theme_light_start": "06:30",
              "theme_warm_dark_start": "19:00",
              "theme_midnight_start": "23:00",
              "wallpaper_preset_id": "preset:warm-paper",
              "wallpaper_blur_dp": 12
            }
        """.trimIndent()

        val parsedCustom = AppDatabase.parseSettingsJson(legacyCustomJson)
        assertEquals(ThemePreference.AUTO_DAY_NIGHT, parsedCustom.theme)
        assertEquals("fixed", parsedCustom.themeScheduleMode)
        assertEquals("auto_tz", parsedCustom.themeSolarCityId)
        assertEquals("06:30", parsedCustom.themeLightStart)
        assertEquals("19:00", parsedCustom.themeWarmDarkStart)
        assertEquals("23:00", parsedCustom.themeMidnightStart)
        assertEquals("preset:warm-paper", parsedCustom.wallpaperPresetId)
        assertEquals(12, parsedCustom.wallpaperBlurDp)

        // Branch 1b: Legacy user customized only ONE fixed time -> still preserve "fixed" mode
        val legacySingleCustomJson = """
            {
              "theme": "auto_day_night",
              "theme_light_start": "07:00",
              "theme_warm_dark_start": "18:30",
              "theme_midnight_start": "23:30"
            }
        """.trimIndent()
        val parsedSingleCustom = AppDatabase.parseSettingsJson(legacySingleCustomJson)
        assertEquals("fixed", parsedSingleCustom.themeScheduleMode)
        assertEquals("23:30", parsedSingleCustom.themeMidnightStart)

        // Branch 2: Legacy user kept old default fixed times (07:00 / 18:30 / 22:30) -> upgrade to "solar"
        val legacyDefaultTimesJson = """
            {
              "theme": "auto_day_night",
              "theme_light_start": "07:00",
              "theme_warm_dark_start": "18:30",
              "theme_midnight_start": "22:30",
              "wallpaper_preset_id": "preset:midnight-star"
            }
        """.trimIndent()
        val parsedDefaultTimes = AppDatabase.parseSettingsJson(legacyDefaultTimesJson)
        assertEquals("solar", parsedDefaultTimes.themeScheduleMode)
        assertEquals("07:00", parsedDefaultTimes.themeLightStart)
        assertEquals("18:30", parsedDefaultTimes.themeWarmDarkStart)
        assertEquals("22:30", parsedDefaultTimes.themeMidnightStart)

        // Branch 2b: Legacy JSON missing schedule time fields entirely -> upgrade to "solar"
        val legacyMissingTimesJson = """
            {
              "theme": "auto_day_night",
              "wallpaper_preset_id": "preset:warm-paper"
            }
        """.trimIndent()
        val parsedMissingTimes = AppDatabase.parseSettingsJson(legacyMissingTimesJson)
        assertEquals("solar", parsedMissingTimes.themeScheduleMode)
        assertEquals("auto_tz", parsedMissingTimes.themeSolarCityId)

        // Unknown / malformed values normalize safely
        val corruptedJson = """
            {
              "theme_schedule_mode": "lunar_magic",
              "theme_solar_city_id": "atlantis",
              "wallpaper_preset_id": "preset:does-not-exist"
            }
        """.trimIndent()
        val parsedCorrupted = AppDatabase.parseSettingsJson(corruptedJson)
        assertEquals("solar", parsedCorrupted.themeScheduleMode)
        assertEquals("auto_tz", parsedCorrupted.themeSolarCityId)
        assertEquals("preset:midnight-star", parsedCorrupted.wallpaperPresetId)

        // Round-trip new fields including preset:solar-sky
        val modern = AppSettings(
            theme = ThemePreference.AUTO_DAY_NIGHT,
            themeScheduleMode = "fixed",
            themeSolarCityId = "urumqi",
            wallpaperPresetId = "preset:solar-sky",
        )
        val encoded = AppDatabase.encodeSettingsJson(modern).toString()
        val decoded = AppDatabase.parseSettingsJson(encoded)
        assertEquals("fixed", decoded.themeScheduleMode)
        assertEquals("urumqi", decoded.themeSolarCityId)
        assertEquals("preset:solar-sky", decoded.wallpaperPresetId)
    }

    @Test
    fun solarSkyAtmosphereInterpolatesFiveStagesSmoothly() {
        val base = SolarScheduleCalculator.calculateForCity("nanjing", 2026, 6, 21, 12 * 60, 480)

        fun evalAt(minute: Int): SolarSkyAtmosphere {
            val s = SolarScheduleCalculator.calculateForCity("nanjing", 2026, 6, 21, minute, 480)
            return SolarSkyPaletteResolver.resolve(s, minute)
        }

        val midnight = evalAt(2 * 60)
        assertEquals(1.0f, midnight.starAlpha, 0.001f)
        assertFalse(midnight.isDaytimeGlow)

        val dawn = evalAt(base.sunriseMinute + 8)
        assertTrue("Dawn horizon should be warm (R > B)", dawn.horizon.red > dawn.horizon.blue)
        assertTrue(dawn.starAlpha in 0.0f..0.3f)

        val noon = evalAt(12 * 60 + 30)
        assertEquals(0.0f, noon.starAlpha, 0.001f)
        assertTrue(noon.isDaytimeGlow)
        assertTrue("Noon zenith should be azure blue (B > R)", noon.zenith.blue > noon.zenith.red)

        val sunset = evalAt(base.sunsetMinute - 4)
        assertTrue("Sunset horizon should be warm orange (R > B)", sunset.horizon.red > sunset.horizon.blue)

        val twilight = evalAt(base.sunsetMinute + 55)
        assertTrue("Twilight starAlpha should sit between sunset and midnight", twilight.starAlpha in 0.35f..0.75f)
        assertFalse(twilight.isDaytimeGlow)
    }
}
