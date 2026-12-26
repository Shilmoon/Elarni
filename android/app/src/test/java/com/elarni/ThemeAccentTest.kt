package com.elarni

import org.junit.Assert.assertEquals
import org.junit.Test

class ThemeAccentTest {
    @Test fun accentsTakeTheirColorsFromThePalette() {
        for ((name, accent) in Palette.accents) {
            assertEquals(name, AccentColors(accent.light, accent.light), accentColors(name, dark = false))
            assertEquals(name, AccentColors(accent.darkTint, accent.darkFill), accentColors(name, dark = true))
            assertEquals(name, accent.inverse, lightInversePrimary(name))
        }
    }

    @Test fun disabledTilesTakeTheTextColorAtTheDisabledOpacity() {
        val text = Palette.text.light
        val danger = Palette.danger.light
        assertEquals(danger, tileInk(danger, enabled = true, text = text))
        assertEquals(text.copy(alpha = Palette.DISABLED_OPACITY), tileInk(danger, enabled = false, text = text))
    }
}
