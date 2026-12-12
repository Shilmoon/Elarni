package com.elarni

import androidx.compose.ui.graphics.Color
import kotlin.math.pow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ThemeAccentTest {
    private val lightAccents = mapOf(
        "evergreen" to Color(0xFF284D42),
        "teal" to Color(0xFF006B60),
        "purple" to Color(0xFF5546E8),
        "orange" to Color(0xFF8C5000),
        "blue" to Color(0xFF205BB5),
    )

    private fun relativeLuminance(color: Color): Double {
        fun linear(channel: Float): Double {
            val c = channel.toDouble()
            return if (c <= 0.04045) c / 12.92 else ((c + 0.055) / 1.055).pow(2.4)
        }
        return 0.2126 * linear(color.red) + 0.7152 * linear(color.green) + 0.0722 * linear(color.blue)
    }

    private fun contrastRatio(a: Color, b: Color): Double {
        val l1 = relativeLuminance(a)
        val l2 = relativeLuminance(b)
        return (maxOf(l1, l2) + 0.05) / (minOf(l1, l2) + 0.05)
    }

    @Test fun darkAccentsMeetContrastRequirements() {
        val darkSurface = Color(0xFF202124)
        val darkCard = Color(0xFF303238)
        for (name in lightAccents.keys) {
            val colors = accentColors(name, dark = true)
            val whiteOnFill = contrastRatio(Color.White, colors.fill)
            val tintOnSurface = contrastRatio(colors.tint, darkSurface)
            val tintOnCard = contrastRatio(colors.tint, darkCard)
            assertTrue("$name white on dark fill contrast $whiteOnFill < 4.5", whiteOnFill >= 4.5)
            assertTrue("$name dark tint on 0xFF202124 contrast $tintOnSurface < 4.5", tintOnSurface >= 4.5)
            assertTrue("$name dark tint on 0xFF303238 contrast $tintOnCard < 4.5", tintOnCard >= 4.5)
        }
    }

    @Test fun lightAccentsMatchExpectedValues() {
        for ((name, expected) in lightAccents) {
            val colors = accentColors(name, dark = false)
            assertEquals("$name light tint", expected, colors.tint)
            assertEquals("$name light fill", expected, colors.fill)
        }
    }

    @Test fun lightInversePrimaryKeepsTheValuesTheLightThemeHad() {
        val expected = mapOf("evergreen" to Color(0xFF89A69A), "teal" to Color(0xFF68DBCB), "purple" to Color(0xFFD2BCFF),
            "orange" to Color(0xFFFFB685), "blue" to Color(0xFFA8C7FF))
        for ((name, color) in expected) assertEquals("$name light inversePrimary", color, lightInversePrimary(name))
    }

    @Test fun disabledTilesTakeTheTextColorAtTheDisabledOpacity() {
        val text = Palette.text.light
        val danger = Palette.danger.light
        assertEquals(danger, tileInk(danger, enabled = true, text = text))
        assertEquals(text.copy(alpha = Palette.DISABLED_OPACITY), tileInk(danger, enabled = false, text = text))
    }
}
