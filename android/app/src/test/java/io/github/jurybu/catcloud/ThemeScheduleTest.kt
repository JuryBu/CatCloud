package io.github.jurybu.catcloud

import io.github.jurybu.catcloud.data.AppSettings
import io.github.jurybu.catcloud.data.ResolvedCatTheme
import io.github.jurybu.catcloud.data.ThemePreference
import io.github.jurybu.catcloud.ui.theme.ThemeScheduleResolver
import io.github.jurybu.catcloud.ui.theme.WallpaperBoxBlur
import io.github.jurybu.catcloud.ui.theme.WallpaperExifParser
import io.github.jurybu.catcloud.ui.theme.WallpaperStorage
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.util.Calendar

class ThemeScheduleTest {

    @Test
    fun parseMinutesOfDayHandlesValidAndInvalidInputs() {
        assertEquals(0, ThemeScheduleResolver.parseMinutesOfDay("00:00", 420))
        assertEquals(420, ThemeScheduleResolver.parseMinutesOfDay("07:00", 0))
        assertEquals(420, ThemeScheduleResolver.parseMinutesOfDay("7:00", 0))
        assertEquals(1110, ThemeScheduleResolver.parseMinutesOfDay(" 18:30 ", 0))
        assertEquals(1439, ThemeScheduleResolver.parseMinutesOfDay("23:59", 0))

        // Out-of-range and malformed values fall back safely
        assertEquals(420, ThemeScheduleResolver.parseMinutesOfDay("24:00", 420))
        assertEquals(420, ThemeScheduleResolver.parseMinutesOfDay("12:60", 420))
        assertEquals(420, ThemeScheduleResolver.parseMinutesOfDay("-1:00", 420))
        assertEquals(1110, ThemeScheduleResolver.parseMinutesOfDay("invalid", 1110))
        assertEquals(1350, ThemeScheduleResolver.parseMinutesOfDay("", 1350))
    }

    @Test
    fun autoDayNightCoversDefaultThreeSegmentsAndMidnightWraparound() {
        fun resolveAt(hour: Int, minute: Int): ResolvedCatTheme = ThemeScheduleResolver.resolveTheme(
            preference = ThemePreference.AUTO_DAY_NIGHT,
            lightStartHhmm = "07:00",
            warmDarkStartHhmm = "18:30",
            midnightStartHhmm = "22:30",
            systemIsDark = false,
            currentMinuteOfDay = hour * 60 + minute,
        )

        // Post-midnight early morning -> MIDNIGHT_BLUE
        assertEquals(ResolvedCatTheme.MIDNIGHT_BLUE, resolveAt(0, 0))
        assertEquals(ResolvedCatTheme.MIDNIGHT_BLUE, resolveAt(3, 15))
        assertEquals(ResolvedCatTheme.MIDNIGHT_BLUE, resolveAt(6, 59))

        // Daytime -> DAWN_LIGHT
        assertEquals(ResolvedCatTheme.DAWN_LIGHT, resolveAt(7, 0))
        assertEquals(ResolvedCatTheme.DAWN_LIGHT, resolveAt(12, 0))
        assertEquals(ResolvedCatTheme.DAWN_LIGHT, resolveAt(18, 29))

        // Evening -> WARM_DARK
        assertEquals(ResolvedCatTheme.WARM_DARK, resolveAt(18, 30))
        assertEquals(ResolvedCatTheme.WARM_DARK, resolveAt(20, 45))
        assertEquals(ResolvedCatTheme.WARM_DARK, resolveAt(22, 29))

        // Late night -> MIDNIGHT_BLUE
        assertEquals(ResolvedCatTheme.MIDNIGHT_BLUE, resolveAt(22, 30))
        assertEquals(ResolvedCatTheme.MIDNIGHT_BLUE, resolveAt(23, 59))
    }

    @Test
    fun autoDayNightSupportsArbitraryCustomSegmentOrderingAcrossMidnight() {
        // Midnight starts AFTER 00:00 (01:00), Light at 08:00, Warm Dark at 19:00
        fun resolveAt(hour: Int, minute: Int): ResolvedCatTheme = ThemeScheduleResolver.resolveTheme(
            preference = ThemePreference.AUTO_DAY_NIGHT,
            lightStartHhmm = "08:00",
            warmDarkStartHhmm = "19:00",
            midnightStartHhmm = "01:00",
            systemIsDark = true,
            currentMinuteOfDay = hour * 60 + minute,
        )

        // 00:00..00:59 wraps from 19:00 WARM_DARK
        assertEquals(ResolvedCatTheme.WARM_DARK, resolveAt(0, 0))
        assertEquals(ResolvedCatTheme.WARM_DARK, resolveAt(0, 59))
        // 01:00..07:59 -> MIDNIGHT_BLUE
        assertEquals(ResolvedCatTheme.MIDNIGHT_BLUE, resolveAt(1, 0))
        assertEquals(ResolvedCatTheme.MIDNIGHT_BLUE, resolveAt(7, 59))
        // 08:00..18:59 -> DAWN_LIGHT
        assertEquals(ResolvedCatTheme.DAWN_LIGHT, resolveAt(8, 0))
        assertEquals(ResolvedCatTheme.DAWN_LIGHT, resolveAt(18, 59))
        // 19:00..23:59 -> WARM_DARK
        assertEquals(ResolvedCatTheme.WARM_DARK, resolveAt(19, 0))
        assertEquals(ResolvedCatTheme.WARM_DARK, resolveAt(23, 59))
    }

    @Test
    fun explicitThemePreferencesOverrideClockAndSystem() {
        assertEquals(
            ResolvedCatTheme.DAWN_LIGHT,
            ThemeScheduleResolver.resolveTheme(
                preference = ThemePreference.DAWN_LIGHT,
                lightStartHhmm = "07:00",
                warmDarkStartHhmm = "18:30",
                midnightStartHhmm = "22:30",
                systemIsDark = true,
                currentMinuteOfDay = 23 * 60,
            ),
        )
        assertEquals(
            ResolvedCatTheme.WARM_DARK,
            ThemeScheduleResolver.resolveTheme(
                preference = ThemePreference.WARM_DARK,
                lightStartHhmm = "07:00",
                warmDarkStartHhmm = "18:30",
                midnightStartHhmm = "22:30",
                systemIsDark = false,
                currentMinuteOfDay = 10 * 60,
            ),
        )
        assertEquals(
            ResolvedCatTheme.MIDNIGHT_BLUE,
            ThemeScheduleResolver.resolveTheme(
                preference = ThemePreference.MIDNIGHT_BLUE,
                lightStartHhmm = "07:00",
                warmDarkStartHhmm = "18:30",
                midnightStartHhmm = "22:30",
                systemIsDark = false,
                currentMinuteOfDay = 12 * 60,
            ),
        )
    }

    @Test
    fun systemPreferenceFollowsSystemDarkFlag() {
        assertEquals(
            ResolvedCatTheme.MIDNIGHT_BLUE,
            ThemeScheduleResolver.resolveTheme(
                preference = ThemePreference.SYSTEM,
                lightStartHhmm = "07:00",
                warmDarkStartHhmm = "18:30",
                midnightStartHhmm = "22:30",
                systemIsDark = true,
                currentMinuteOfDay = 12 * 60,
            ),
        )
        assertEquals(
            ResolvedCatTheme.DAWN_LIGHT,
            ThemeScheduleResolver.resolveTheme(
                preference = ThemePreference.SYSTEM,
                lightStartHhmm = "07:00",
                warmDarkStartHhmm = "18:30",
                midnightStartHhmm = "22:30",
                systemIsDark = false,
                currentMinuteOfDay = 23 * 60,
            ),
        )
    }

    @Test
    fun resolveCurrentThemeReadsCalendarHourAndMinute() {
        val settings = AppSettings(
            theme = ThemePreference.AUTO_DAY_NIGHT,
            themeScheduleMode = "fixed",
            themeLightStart = "07:00",
            themeWarmDarkStart = "18:30",
            themeMidnightStart = "22:30",
        )
        val cal = Calendar.getInstance().apply {
            set(Calendar.HOUR_OF_DAY, 19)
            set(Calendar.MINUTE, 15)
        }
        assertEquals(
            ResolvedCatTheme.WARM_DARK,
            ThemeScheduleResolver.resolveCurrentTheme(settings, systemIsDark = false, nowCalendar = cal),
        )
    }

    @Test
    fun jpegExifParserReadsLittleEndianAndBigEndianOrientationSafely() {
        // Minimal JPEG SOI + APP1 Exif (Little Endian "II", Orientation = 6)
        val leJpeg = byteArrayOf(
            0xFF.toByte(), 0xD8.toByte(), // SOI
            0xFF.toByte(), 0xE1.toByte(), // APP1
            0x00, 0x22, // segment length = 34 (2 + 6 + 8 + 2 + 12 + 4)
            0x45, 0x78, 0x69, 0x66, 0x00, 0x00, // "Exif\0\0"
            0x49, 0x49, // "II" little-endian
            0x2A, 0x00, // 42
            0x08, 0x00, 0x00, 0x00, // IFD0 offset = 8
            0x01, 0x00, // 1 entry
            0x12, 0x01, // Tag 0x0112 (Orientation)
            0x03, 0x00, // Type SHORT (3)
            0x01, 0x00, 0x00, 0x00, // Count = 1
            0x06, 0x00, 0x00, 0x00, // Value = 6 (ROTATE_90)
            0x00, 0x00, 0x00, 0x00, // Next IFD = 0
        )
        assertEquals(6, WallpaperExifParser.parseOrientation(leJpeg))

        // Minimal JPEG SOI + APP1 Exif (Big Endian "MM", Orientation = 8)
        val beJpeg = byteArrayOf(
            0xFF.toByte(), 0xD8.toByte(),
            0xFF.toByte(), 0xE1.toByte(),
            0x00, 0x22,
            0x45, 0x78, 0x69, 0x66, 0x00, 0x00,
            0x4D, 0x4D, // "MM" big-endian
            0x00, 0x2A, // 42
            0x00, 0x00, 0x00, 0x08, // IFD0 offset = 8
            0x00, 0x01, // 1 entry
            0x01, 0x12, // Tag 0x0112
            0x00, 0x03, // Type SHORT
            0x00, 0x00, 0x00, 0x01, // Count = 1
            0x00, 0x08, 0x00, 0x00, // Value = 8 (ROTATE_270)
            0x00, 0x00, 0x00, 0x00,
        )
        assertEquals(8, WallpaperExifParser.parseOrientation(beJpeg))

        // Non-JPEG (PNG header) and truncated data return normal orientation (1)
        assertEquals(1, WallpaperExifParser.parseOrientation(byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47)))
        assertEquals(1, WallpaperExifParser.parseOrientation(ByteArray(0)))
    }

    @Test
    fun compatBoxBlurPreservesSolidColorAndSmoothsContrastWithoutCrashing() {
        val solidColor = 0xFF336699.toInt()
        val solid = IntArray(16 * 16) { solidColor }
        WallpaperBoxBlur.blurPixelsInPlace(solid, width = 16, height = 16, radius = 4)
        for (px in solid) {
            assertEquals(solidColor, px)
        }

        // High-contrast impulse diffuses smoothly to neighbors
        val impulse = IntArray(9 * 9) { 0xFF000000.toInt() }
        impulse[4 * 9 + 4] = 0xFFFFFFFF.toInt()
        WallpaperBoxBlur.blurPixelsInPlace(impulse, width = 9, height = 9, radius = 2)
        val centerRed = (impulse[4 * 9 + 4] ushr 16) and 0xFF
        val neighborRed = (impulse[4 * 9 + 5] ushr 16) and 0xFF
        assertTrue(centerRed in 1..254)
        assertTrue(neighborRed > 0)
    }

    @Test
    fun wallpaperStorageCopiesStreamBoundedAndComputesDownscaleTargetsSafely() {
        val tmp = File.createTempFile("catcloud-wp-test-", ".bin")
        try {
            val payload = ByteArray(2048) { idx -> (idx and 0xFF).toByte() }
            val copied = WallpaperStorage.copyStreamBounded(ByteArrayInputStream(payload), tmp, maxBytes = 4096L)
            assertEquals(2048L, copied)
            assertArrayEquals(payload, tmp.readBytes())

            // Empty input rejected
            try {
                WallpaperStorage.copyStreamBounded(ByteArrayInputStream(ByteArray(0)), tmp, maxBytes = 4096L)
                fail("Expected empty stream rejection")
            } catch (_: IllegalArgumentException) {
                // Expected
            }

            // Oversized input rejected
            try {
                WallpaperStorage.copyStreamBounded(ByteArrayInputStream(payload), tmp, maxBytes = 1024L)
                fail("Expected oversized stream rejection")
            } catch (_: IllegalArgumentException) {
                // Expected
            }
        } finally {
            tmp.delete()
        }

        // Scaling targets & inSampleSize calculation
        assertEquals(Triple(2, 1600, 1200), WallpaperStorage.computeSampleAndTarget(4000, 3000, maxEdge = 1600))
        assertEquals(Triple(1, 1080, 1600), WallpaperStorage.computeSampleAndTarget(1440, 2133, maxEdge = 1600))
        assertEquals(Triple(1, 1080, 1440), WallpaperStorage.computeSampleAndTarget(1080, 1440, maxEdge = 1600))
        try {
            WallpaperStorage.computeSampleAndTarget(0, 100, maxEdge = 1600)
            fail("Expected invalid image dimensions rejection")
        } catch (_: IllegalArgumentException) {
            // Expected
        }
    }
}
