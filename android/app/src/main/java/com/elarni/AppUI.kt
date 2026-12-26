package com.elarni

import android.content.res.Configuration
import android.graphics.BitmapFactory
import android.util.Base64
import androidx.activity.compose.BackHandler
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import org.json.JSONArray
import org.json.JSONObject
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext

// Icons take their container's content color, so they match their neighbours and dim with a disabled button.
@Composable fun RouteIcon(kind: String, description: String? = null, color: Color = LocalContentColor.current, iconSize: Dp = 24.dp) {
    Canvas(Modifier.size(iconSize).then(if (description == null) Modifier else Modifier.semantics { contentDescription = description })) {
        val stroke = Stroke(1.8f, cap = StrokeCap.Round)
        scale(size.width / 24, size.height / 24, Offset.Zero) {
            fun line(x: Float, y: Float, a: Float, b: Float) = drawLine(color, Offset(x, y), Offset(a, b), 1.8f, StrokeCap.Round)
            when (kind) {
                "home" -> { line(2f, 11f, 12f, 3f); line(12f, 3f, 22f, 11f); line(5f, 9f, 5f, 21f); line(5f, 21f, 19f, 21f); line(19f, 21f, 19f, 9f); line(10f, 21f, 10f, 15f); line(10f, 15f, 14f, 15f); line(14f, 15f, 14f, 21f) }
                "power" -> { drawArc(color, -45f, 270f, false, Offset(4f, 5f), Size(16f, 16f), style = stroke); line(12f, 2f, 12f, 12f) }
                "sources" -> { drawRoundRect(color, Offset(3f, 3f), Size(18f, 7f), androidx.compose.ui.geometry.CornerRadius(2f), style = stroke); drawRoundRect(color, Offset(3f, 14f), Size(18f, 7f), androidx.compose.ui.geometry.CornerRadius(2f), style = stroke); line(7f, 6.5f, 7.1f, 6.5f); line(7f, 17.5f, 7.1f, 17.5f) }
                "routing" -> { drawCircle(color, 2.4f, Offset(5f, 5f), style = stroke); drawCircle(color, 2.4f, Offset(19f, 5f), style = stroke); drawCircle(color, 2.4f, Offset(12f, 19f), style = stroke); line(5f, 8f, 5f, 12f); line(19f, 8f, 19f, 12f); line(5f, 12f, 19f, 12f); line(12f, 12f, 12f, 16f) }
                "settings" -> { line(3f, 6f, 21f, 6f); line(3f, 12f, 21f, 12f); line(3f, 18f, 21f, 18f); drawCircle(color, 2.5f, Offset(8f, 6f)); drawCircle(color, 2.5f, Offset(16f, 12f)); drawCircle(color, 2.5f, Offset(10f, 18f)) }
                "add" -> { line(12f, 4f, 12f, 20f); line(4f, 12f, 20f, 12f) }
                "wifi" -> { listOf(15f, 10f, 5f).forEach { drawArc(color, -135f, 90f, false, Offset(12f - it, 19.5f - it), Size(it * 2, it * 2), style = stroke) }; drawCircle(color, 1.5f, Offset(12f, 19.5f)) }
                "expand" -> { line(6f, 9f, 12f, 15f); line(12f, 15f, 18f, 9f) }
                "unfold" -> { line(8f, 9.5f, 12f, 5.5f); line(12f, 5.5f, 16f, 9.5f); line(8f, 14.5f, 12f, 18.5f); line(12f, 18.5f, 16f, 14.5f) }
                "collapse" -> { line(6f, 15f, 12f, 9f); line(12f, 9f, 18f, 15f) }
                "back" -> { line(20f, 12f, 4f, 12f); line(4f, 12f, 11f, 5f); line(4f, 12f, 11f, 19f) }
                "more" -> { listOf(5f, 12f, 19f).forEach { drawCircle(color, 1.7f, Offset(12f, it)) } }
                "star", "star-filled" -> { val path = Path(); for (i in 0..9) { val a = Math.PI * (i / 5.0 - 0.5); val radius = if (i % 2 == 0) 10.0 else 4.5; val x = 12 + kotlin.math.cos(a) * radius; val y = 12 + kotlin.math.sin(a) * radius; if (i == 0) path.moveTo(x.toFloat(), y.toFloat()) else path.lineTo(x.toFloat(), y.toFloat()) }; path.close(); if (kind == "star-filled") drawPath(path, color) else drawPath(path, color, style = stroke) }
                "check" -> { line(4f, 12f, 9f, 17f); line(9f, 17f, 20f, 6f) }
                "block" -> { drawCircle(color, 8.5f, Offset(12f, 12f), style = stroke); line(6f, 6f, 18f, 18f) }
                "refresh" -> { drawArc(color, 35f, 290f, false, Offset(4f, 4f), Size(16f, 16f), style = stroke); line(20f, 3f, 20f, 9f); line(20f, 9f, 14f, 9f) }
                "pull" -> { line(12f, 4f, 12f, 19f); line(6f, 13f, 12f, 19f); line(18f, 13f, 12f, 19f) }
                "search" -> { drawCircle(color, 6.5f, Offset(10f, 10f), style = stroke); line(15f, 15f, 21f, 21f) }
                "import" -> { line(12f, 2f, 12f, 14f); line(7f, 9f, 12f, 14f); line(12f, 14f, 17f, 9f); line(4f, 13f, 4f, 21f); line(4f, 21f, 20f, 21f); line(20f, 21f, 20f, 13f) }
                "export" -> { line(12f, 14f, 12f, 2f); line(7f, 7f, 12f, 2f); line(12f, 2f, 17f, 7f); line(4f, 13f, 4f, 21f); line(4f, 21f, 20f, 21f); line(20f, 21f, 20f, 13f) }
                "ping" -> { line(2f, 12f, 7f, 12f); line(7f, 12f, 10f, 4f); line(10f, 4f, 14f, 20f); line(14f, 20f, 17f, 12f); line(17f, 12f, 22f, 12f) }
                "forward" -> { line(9f, 5f, 16f, 12f); line(16f, 12f, 9f, 19f) }
                "info" -> { drawCircle(color, 9f, Offset(12f, 12f), style = stroke); drawCircle(color, 1f, Offset(12f, 7f)); line(12f, 11f, 12f, 17f) }
                "lock" -> { drawRoundRect(color, Offset(5f, 10f), Size(14f, 11f), androidx.compose.ui.geometry.CornerRadius(2f), style = stroke); drawArc(color, 180f, 180f, false, Offset(8f, 2f), Size(8f, 14f), style = stroke); line(12f, 14f, 12f, 17f) }
                "dns" -> { drawCircle(color, 9f, Offset(12f, 12f), style = stroke); drawOval(color, Offset(8f, 3f), Size(8f, 18f), style = stroke); line(3f, 12f, 21f, 12f) }
                "appearance" -> { drawCircle(color, 9f, Offset(12f, 12f), style = stroke); drawArc(color, 90f, 180f, true, Offset(3f, 3f), Size(18f, 18f)) }
                "image" -> { drawRoundRect(color, Offset(3f, 3f), Size(18f, 18f), androidx.compose.ui.geometry.CornerRadius(2f), style = stroke); drawCircle(color, 2f, Offset(8f, 8f)); line(4f, 18f, 10f, 12f); line(10f, 12f, 14f, 16f); line(14f, 16f, 18f, 10f); line(18f, 10f, 21f, 13f) }
                "apps" -> { for (x in listOf(3f, 14f)) for (y in listOf(3f, 14f)) drawRoundRect(color, Offset(x, y), Size(7f, 7f), androidx.compose.ui.geometry.CornerRadius(1.5f), style = stroke) }
                "folder" -> { val path = Path(); path.moveTo(3f, 6f); path.lineTo(10f, 6f); path.lineTo(12f, 9f); path.lineTo(21f, 9f); path.lineTo(21f, 20f); path.lineTo(3f, 20f); path.close(); drawPath(path, color, style = stroke) }
                "shield" -> { val path = Path(); path.moveTo(12f, 3f); path.lineTo(21f, 7f); path.lineTo(19f, 16f); path.lineTo(12f, 21f); path.lineTo(5f, 16f); path.lineTo(3f, 7f); path.close(); drawPath(path, color, style = stroke); line(8f, 12f, 11f, 15f); line(11f, 15f, 16f, 9f) }
                "code" -> { line(8f, 7f, 3f, 12f); line(3f, 12f, 8f, 17f); line(16f, 7f, 21f, 12f); line(21f, 12f, 16f, 17f); line(14f, 5f, 10f, 19f) }
                "table" -> { drawRoundRect(color, Offset(3f, 4f), Size(18f, 16f), androidx.compose.ui.geometry.CornerRadius(2f), style = stroke); line(3f, 9.5f, 21f, 9.5f); line(3f, 14.5f, 21f, 14.5f); line(9.5f, 4f, 9.5f, 20f) }
                "pin" -> { line(8f, 3f, 16f, 3f); line(9f, 3f, 9f, 9f); line(15f, 3f, 15f, 9f); line(9f, 9f, 6f, 14f); line(15f, 9f, 18f, 14f); line(6f, 14f, 18f, 14f); line(12f, 14f, 12f, 22f) }
                "share" -> { drawCircle(color, 2.5f, Offset(6f, 12f), style = stroke); drawCircle(color, 2.5f, Offset(18f, 5f), style = stroke); drawCircle(color, 2.5f, Offset(18f, 19f), style = stroke); line(8.2f, 10.7f, 15.8f, 6.3f); line(8.2f, 13.3f, 15.8f, 17.7f) }
                "trash" -> { line(4f, 6f, 20f, 6f); line(9f, 6f, 9f, 3.5f); line(9f, 3.5f, 15f, 3.5f); line(15f, 3.5f, 15f, 6f); line(6f, 6f, 7f, 20f); line(7f, 20f, 17f, 20f); line(17f, 20f, 18f, 6f); line(10f, 10f, 10.3f, 16.5f); line(14f, 10f, 13.7f, 16.5f) }
                "edit" -> { line(4f, 20f, 5.5f, 15.5f); line(5.5f, 15.5f, 16.5f, 4.5f); line(16.5f, 4.5f, 19.5f, 7.5f); line(19.5f, 7.5f, 8.5f, 18.5f); line(8.5f, 18.5f, 4f, 20f); line(14f, 7f, 17f, 10f) }
                "open" -> { line(13f, 5f, 5f, 5f); line(5f, 5f, 5f, 19f); line(5f, 19f, 19f, 19f); line(19f, 19f, 19f, 11f); line(11f, 13f, 20f, 4f); line(14f, 4f, 20f, 4f); line(20f, 4f, 20f, 10f) }
                "reset" -> { drawArc(color, 215f, 290f, false, Offset(4f, 4f), Size(16f, 16f), style = stroke); line(4f, 3f, 4f, 9f); line(4f, 9f, 10f, 9f) }
                "list" -> { listOf(6f, 12f, 18f).forEach { y -> drawCircle(color, 1.2f, Offset(5f, y)); line(9f, y, 20f, y) } }
                "copy" -> { drawRoundRect(color, Offset(9f, 8f), Size(11f, 13f), androidx.compose.ui.geometry.CornerRadius(2f), style = stroke); line(16f, 8f, 16f, 5f); line(16f, 5f, 5f, 5f); line(5f, 5f, 5f, 17f); line(5f, 17f, 9f, 17f) }
                "hide" -> { val path = Path().apply { moveTo(2.5f, 12f); quadraticTo(12f, 4f, 21.5f, 12f); moveTo(2.5f, 12f); quadraticTo(12f, 20f, 21.5f, 12f) }; drawPath(path, color, style = stroke); drawCircle(color, 2.8f, Offset(12f, 12f), style = stroke); line(4f, 4f, 20f, 20f) }
                else -> { line(6f, 6f, 18f, 18f); line(18f, 6f, 6f, 18f) }
            }
        }
    }
}

internal data class AccentColors(val tint: Color, val fill: Color)

// design/palette.json; an unknown name gets blue, the last accent.
private fun paletteAccent(name: String) = Palette.accents[name] ?: Palette.accents.values.last()

internal fun accentColors(name: String, dark: Boolean): AccentColors = paletteAccent(name).let {
    if (dark) AccentColors(it.darkTint, it.darkFill) else AccentColors(it.light, it.light)
}

// The accent on the light theme's dark bars (snackbar, routing changes).
internal fun lightInversePrimary(name: String): Color = paletteAccent(name).inverse

internal val LocalAccentFill = staticCompositionLocalOf { paletteAccent("evergreen").light }
internal val LocalDarkTheme = staticCompositionLocalOf { false }

/** The palette color for the app's theme, which can differ from the system's. */
internal val PaletteColor.current: Color @Composable @ReadOnlyComposable get() = of(LocalDarkTheme.current)

@Composable internal fun accentButtonColors() = ButtonDefaults.buttonColors(containerColor = LocalAccentFill.current, contentColor = Palette.onAccent.current)
// Action icons in bars, headers and rows are grey; the accent is for primary actions, selection and links.
@Composable internal fun actionIconColors() = IconButtonDefaults.iconButtonColors(contentColor = MaterialTheme.colorScheme.onSurfaceVariant)
@Composable internal fun actionTextColors() = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.onSurfaceVariant)
// The checkmark on the chosen menu item is selection, so it takes the accent and dims with a disabled item.
@Composable internal fun checkedItemColors() = MenuDefaults.itemColors(trailingIconColor = MaterialTheme.colorScheme.primary)
@Composable internal fun accentSwitchColors() = SwitchDefaults.colors(checkedTrackColor = LocalAccentFill.current, checkedThumbColor = Palette.onAccent.current)

@Composable internal fun AppMenu(expanded: Boolean, onDismissRequest: () -> Unit, modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    if (LocalDarkTheme.current) DropdownMenu(expanded, onDismissRequest, modifier, containerColor = MaterialTheme.colorScheme.surfaceBright, shadowElevation = 8.dp,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.4f)), content = content)
    else DropdownMenu(expanded, onDismissRequest, modifier, content = content)
}

@Composable fun ElarniTheme(activity: MainActivity, settings: JSONObject, content: @Composable () -> Unit) {
    val dark = when (settings.string("theme", "system")) { "dark" -> true; "light" -> false; else -> isSystemInDarkTheme() }
    val accentName = settings.string("accent", "evergreen")
    val (accent, fill) = accentColors(accentName, dark)
    val surface = Palette.page.of(dark)
    val foreground = Palette.text.of(dark)
    val onTint = Palette.onTint.of(dark)
    val container = lerp(surface, accent, if (dark) 0.23f else 0.14f)
    val scheme = (if (dark) darkColorScheme() else lightColorScheme()).copy(
        primary = accent, onPrimary = onTint,
        primaryContainer = container, onPrimaryContainer = foreground,
        secondary = accent, onSecondary = onTint,
        secondaryContainer = container, onSecondaryContainer = foreground,
        tertiary = accent, tertiaryContainer = container, onTertiaryContainer = foreground,
        surface = surface, onSurface = foreground, background = surface, onBackground = foreground,
        inverseSurface = Palette.inverse.of(dark), inverseOnSurface = Palette.onInverse.of(dark),
        inversePrimary = if (dark) accentColors(accentName, false).tint else lightInversePrimary(accentName),
        surfaceDim = Palette.dim.of(dark), surfaceBright = Palette.bright.of(dark),
        surfaceContainerLowest = Palette.lowest.of(dark), surfaceVariant = Palette.field.of(dark),
        onSurfaceVariant = Palette.secondary.of(dark), surfaceContainer = Palette.container.of(dark),
        surfaceContainerLow = Palette.raised.of(dark), surfaceContainerHigh = Palette.tile.of(dark),
        surfaceContainerHighest = Palette.field.of(dark),
        surfaceTint = accent, outline = Palette.outline.of(dark), outlineVariant = Palette.border.of(dark),
        error = Palette.danger.of(dark), onError = Palette.dangerBackground.of(dark),
        errorContainer = Palette.dangerBackground.of(dark), onErrorContainer = Palette.danger.of(dark),
    )
    SideEffect {
        // Follow the app's explicit theme even when Android uses the other one.
        val bars = SystemBarStyle.auto(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT) { dark }
        activity.enableEdgeToEdge(statusBarStyle = bars, navigationBarStyle = bars)
    }
    CompositionLocalProvider(LocalAccentFill provides fill, LocalDarkTheme provides dark) {
        MaterialTheme(colorScheme = scheme, content = content)
    }
}

private data class Confirmation(val title: String, val text: String, val action: () -> Unit, val button: String = tr(R.string.delete), val destructive: Boolean = true)

// Counts taps on the current tab while it shows its own list.
private val LocalReselect = compositionLocalOf { 0 }
/** A tab's list state, which scrolls to the top when its tab is tapped again. */
@Composable internal fun tabListState(): androidx.compose.foundation.lazy.LazyListState {
    val list = androidx.compose.foundation.lazy.rememberLazyListState()
    val reselect = LocalReselect.current
    // A list that appears after earlier taps starts where it was left.
    var handled by remember { mutableIntStateOf(reselect) }
    LaunchedEffect(reselect) { if (reselect != handled) { handled = reselect; list.animateScrollToItem(0) } }
    return list
}

@Composable private fun ImportMenu(activity: MainActivity, enabled: Boolean, description: String = tr(R.string.import_profiles), scan: () -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        TextButton({ open = true }, enabled = enabled, modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = description }, colors = actionTextColors()) {
            RouteIcon("import"); Spacer(Modifier.width(8.dp)); Text(tr(R.string.import_action))
        }
        AppMenu(open, { open = false }) {
            DropdownMenuItem({ Text(tr(R.string.enter_subscription_url)) }, { open = false; activity.interaction.openSubscriptionURL() })
            DropdownMenuItem({ Text(tr(R.string.new_server)) }, { open = false; activity.interaction.openNewServer() })
            DropdownMenuItem({ Text(tr(R.string.import_from_clipboard)) }, { open = false; activity.paste() })
            DropdownMenuItem({ Text(tr(R.string.open_file)) }, { open = false; activity.pick("import") })
            DropdownMenuItem({ Text(tr(R.string.scan_qr_code)) }, { open = false; scan() })
        }
    }
}

/** Enter subscription URL: the typed link comes in only as a subscription ("addSubscription"), never as a server or a routing
 *  profile, and the clipboard stays as it is. A refusal stays under the field with the draft; a review or a saved subscription
 *  closes the dialog, as does a first download that fails, which opens the subscription it kept. */
@Composable private fun SubscriptionURLDialog(activity: MainActivity) {
    val interaction = activity.interaction
    val text = interaction.subscriptionURL ?: return
    val pending = interaction.subscriptionURLPending
    val error = interaction.subscriptionURLError
    fun submit() {
        if (interaction.subscriptionURLPending) return
        if (text.isBlank()) { interaction.subscriptionURLError = tr(R.string.enter_the_subscription_link); return }
        interaction.subscriptionURLPending = true; interaction.subscriptionURLError = null
        activity.run("addSubscription", obj("url" to text), failed = { failure ->
            interaction.subscriptionURLPending = false
            if (failure?.source != null) interaction.subscriptionURL = null
            else interaction.subscriptionURLError = errorMessage(failure?.code ?: "operation_failed")
        }) { interaction.subscriptionURLPending = false; interaction.subscriptionURL = null }
    }
    AlertDialog(onDismissRequest = { if (!pending) interaction.subscriptionURL = null }, title = { Text(tr(R.string.enter_subscription_url)) },
        text = {
            OutlinedTextField(text, { interaction.subscriptionURL = it; interaction.subscriptionURLError = null }, Modifier.fillMaxWidth().testTag("subscription-url-field"),
                enabled = !pending, singleLine = true, label = { Text(tr(R.string.subscription_url)) }, placeholder = { Text("https://") },
                isError = error != null, supportingText = error?.let { { Text(it) } },
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { submit() }))
        },
        confirmButton = { TextButton(::submit, enabled = !pending) { Text(tr(R.string.add_action)) } },
        dismissButton = { TextButton({ interaction.subscriptionURL = null }, enabled = !pending) { Text(tr(R.string.cancel)) } })
}

internal val newServerCiphers = listOf("2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305")
internal val newServerProtocols = listOf("vless", "vmess", "trojan", "shadowsocks", "socks", "http", "https")
internal val newServerTransports = listOf("tcp", "ws", "grpc")
internal fun newServerFlows(protocol: String) = if (protocol == "vless") listOf("", "xtls-rprx-vision") else emptyList()
internal fun newServerSecurities(protocol: String) = when (protocol) {
    "vless" -> listOf("none", "tls", "reality"); "vmess" -> listOf("none", "tls"); "trojan" -> listOf("tls"); else -> emptyList()
}

/** New server's form as the core reads it: only the fields of the chosen protocol. */
internal fun newServerFields(draft: Map<String, String>): JSONObject {
    fun value(key: String) = draft[key].orEmpty()
    fun trimmed(key: String) = value(key).trim()
    val protocol = value("protocol")
    val security = value("security")
    // An unreadable port is 0, which the core names as the field to fix.
    val fields = obj("protocol" to protocol, "name" to trimmed("name"), "host" to trimmed("host"), "port" to (trimmed("port").toIntOrNull() ?: 0))
    if (protocol in listOf("socks", "http", "https")) fields.put("username", value("username")).put("password", value("password"))
    if (protocol in listOf("trojan", "shadowsocks")) fields.put("password", value("password"))
    if (protocol == "shadowsocks") fields.put("method", value("method"))
    if (protocol in listOf("vless", "vmess")) fields.put("id", trimmed("id"))
    if (protocol == "vless" && value("flow").isNotEmpty()) fields.put("flow", value("flow"))
    if (newServerSecurities(protocol).isNotEmpty()) {
        fields.put("transport", value("transport")).put("security", security)
        if (value("transport") == "ws") fields.put("path", trimmed("path")).put("hostHeader", trimmed("hostHeader"))
        if (value("transport") == "grpc") fields.put("serviceName", trimmed("serviceName"))
        if (security != "none") fields.put("sni", trimmed("sni")).put("fingerprint", trimmed("fingerprint"))
        if (security == "reality") fields.put("publicKey", trimmed("publicKey")).put("shortId", trimmed("shortId"))
    }
    return fields
}

/** New server: a server typed field by field, or under Advanced as one link or Xray configuration. The core makes its link
 *  ("composeServer") and the import a pasted link takes adds it; nothing is downloaded. A refusal keeps the draft with the
 *  field to fix or the reason. */
@Composable private fun NewServerDialog(activity: MainActivity) {
    val interaction = activity.interaction
    val draft = interaction.newServer ?: return
    val pending = interaction.newServerPending
    val protocol = draft["protocol"].orEmpty()
    val advanced = draft["mode"] == "advanced"
    val securities = newServerSecurities(protocol)
    fun change(key: String, value: String) {
        var next = draft + (key to value)
        if (key == "protocol" && draft["security"] !in newServerSecurities(value)) next = next + ("security" to (newServerSecurities(value).firstOrNull() ?: "none"))
        interaction.newServer = next
        if (interaction.newServerField == key || interaction.newServerField == "server") interaction.newServerField = null
        interaction.newServerMessage = null
    }
    fun error(key: String): String? = when {
        interaction.newServerField != key -> null
        key == "config" -> tr(R.string.server_config_invalid)
        key == "port" -> tr(R.string.server_port_invalid)
        draft[key].isNullOrBlank() -> tr(R.string.server_field_required)
        else -> tr(R.string.server_field_invalid)
    }
    fun submit() {
        if (interaction.newServerPending) return
        interaction.newServerPending = true; interaction.newServerField = null; interaction.newServerMessage = null
        val payload = if (advanced) obj("text" to draft["config"].orEmpty()) else obj("fields" to newServerFields(draft))
        // On the repository's scope, which outlives a recreated activity, as the import it starts does.
        activity.repository.scope.launch {
            val composed = runCatching { Native.call("composeServer", payload) }.getOrNull()
            withContext(Dispatchers.Main) {
                val text = composed?.string("text").orEmpty()
                if (text.isEmpty()) {
                    interaction.newServerPending = false
                    interaction.newServerField = composed?.string("field")?.ifEmpty { null } ?: "server"
                    return@withContext
                }
                activity.run("import", obj("text" to text), failed = { failure ->
                    interaction.newServerPending = false
                    interaction.newServerMessage = errorMessage(failure?.code ?: "operation_failed")
                }) { interaction.newServerPending = false; interaction.newServer = null }
            }
        }
    }
    @Composable fun input(key: String, label: Int, secret: Boolean = false, type: KeyboardType = KeyboardType.Text, lines: Int = 1) =
        OutlinedTextField(draft[key].orEmpty(), { change(key, it) }, Modifier.fillMaxWidth().testTag("new-server-$key"),
            enabled = !pending, singleLine = lines == 1, minLines = lines, label = { Text(tr(label)) },
            isError = error(key) != null, supportingText = error(key)?.let { { Text(it) } },
            visualTransformation = if (secret) PasswordVisualTransformation() else VisualTransformation.None,
            keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false,
                keyboardType = if (secret) KeyboardType.Password else type))
    @Composable fun choice(key: String, label: Int, choices: List<String>, labels: List<String> = choices) {
        ChoiceField(tr(label), draft[key].orEmpty(), choices, labels, enabled = !pending) { change(key, it) }
        error(key)?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
    }
    AlertDialog(onDismissRequest = { if (!pending) interaction.newServer = null }, title = { Text(tr(R.string.new_server)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(tr(R.string.new_server_help), style = MaterialTheme.typography.bodyMedium)
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                    listOf("fields" to R.string.server_form_fields, "advanced" to R.string.server_form_advanced).forEachIndexed { index, (mode, label) ->
                        SegmentedButton(advanced == (mode == "advanced"), { change("mode", mode); interaction.newServerField = null },
                            SegmentedButtonDefaults.itemShape(index, 2), enabled = !pending) { Text(tr(label)) }
                    }
                }
                if (advanced) input("config", R.string.server_config_label, lines = 6)
                else {
                    input("name", R.string.server_name)
                    choice("protocol", R.string.server_protocol, newServerProtocols,
                        listOf("VLESS", "VMess", "Trojan", "Shadowsocks", "SOCKS5", "HTTP", "HTTPS"))
                    input("host", R.string.server_address, type = KeyboardType.Uri)
                    input("port", R.string.server_port, type = KeyboardType.Number)
                    if (protocol in listOf("socks", "http", "https")) { input("username", R.string.server_username); input("password", R.string.server_password, secret = true) }
                    if (protocol == "shadowsocks") choice("method", R.string.server_cipher, newServerCiphers)
                    if (protocol in listOf("trojan", "shadowsocks")) input("password", R.string.server_password, secret = true)
                    if (protocol in listOf("vless", "vmess")) input("id", R.string.server_uuid, secret = true)
                    if (protocol == "vless") choice("flow", R.string.server_flow, newServerFlows(protocol), listOf(tr(R.string.server_none), "xtls-rprx-vision"))
                    if (securities.isNotEmpty()) {
                        choice("transport", R.string.server_transport, newServerTransports, listOf("TCP", "WebSocket", "gRPC"))
                        if (draft["transport"] == "ws") { input("path", R.string.server_path); input("hostHeader", R.string.server_host_header) }
                        if (draft["transport"] == "grpc") input("serviceName", R.string.server_service_name)
                        choice("security", R.string.server_security, securities,
                            securities.map { when (it) { "tls" -> "TLS"; "reality" -> "REALITY"; else -> tr(R.string.server_none) } })
                        if (draft["security"] != "none") { input("sni", R.string.server_sni); input("fingerprint", R.string.server_fingerprint) }
                        if (draft["security"] == "reality") { input("publicKey", R.string.server_public_key, secret = true); input("shortId", R.string.server_short_id) }
                    }
                }
                val message = interaction.newServerMessage ?: tr(R.string.server_not_usable).takeIf { interaction.newServerField == "server" }
                message?.let { Text(it, Modifier.testTag("new-server-error"), color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = { TextButton(::submit, Modifier.testTag("new-server-add"), enabled = !pending) { Text(tr(R.string.add_action)) } },
        dismissButton = { TextButton({ interaction.newServer = null }, enabled = !pending) { Text(tr(R.string.cancel)) } })
}

@Composable private fun QRImportScreen(activity: MainActivity, busy: Boolean) {
    var allowed by remember { mutableStateOf(activity.cameraAllowed()) }
    var asked by rememberSaveable { mutableStateOf(false) }
    var unavailable by remember { mutableStateOf(false) }
    LifecycleResumeEffect(activity.cameraAnswers) { allowed = activity.cameraAllowed(); onPauseOrDispose {} }
    LaunchedEffect(Unit) { if (!allowed && !asked) { asked = true; activity.allowCamera() } }
    val hint = MaterialTheme.colorScheme.onSurfaceVariant
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Text(tr(R.string.scan_a_connection_qr_code), style = MaterialTheme.typography.headlineSmall, textAlign = TextAlign.Center)
        if (allowed && !unavailable) {
            val portrait = LocalConfiguration.current.orientation != Configuration.ORIENTATION_LANDSCAPE
            LiveQRPreview(Modifier.widthIn(max = 420.dp).fillMaxWidth().aspectRatio(if (portrait) 3f / 4f else 4f / 3f).clip(RoundedCornerShape(16.dp))
                .semantics { contentDescription = tr(R.string.camera_preview) }, { activity.interaction.incoming = it }) { unavailable = true }
            Text(tr(R.string.hold_the_code_inside_the_frame), textAlign = TextAlign.Center, color = hint)
        } else {
            RouteIcon("image", color = hint)
            Text(if (allowed) tr(R.string.the_camera_could_not_start_photograph)
                else tr(R.string.allow_camera_access_to_read_the), textAlign = TextAlign.Center, color = hint)
            if (!allowed) Button({ activity.allowCamera() }, enabled = !busy, colors = accentButtonColors()) { Text(tr(R.string.allow_camera)) }
        }
        // Android refuses the camera app to an app whose camera permission is off.
        if (allowed) OutlinedButton({ activity.photographQR() }, enabled = !busy) { Text(tr(R.string.photograph_qr)) }
    }
}

@Composable private fun OnboardingStep(number: Int, text: String, actions: @Composable () -> Unit = {}) {
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(Modifier.size(28.dp).background(MaterialTheme.colorScheme.secondaryContainer, RoundedCornerShape(50)), contentAlignment = Alignment.Center) {
            Text("$number", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSecondaryContainer)
        }
        Column(Modifier.weight(1f).padding(top = 3.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) { Text(text); actions() }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable fun ElarniUI(activity: MainActivity) {
    val state by activity.repository.state.collectAsStateWithLifecycle()
    val waits by remember { activity.repository.state.let { all -> waitStrip(all.map { it.waiting }, all.map { it.working }) } }.collectAsState(WaitStrip.NONE)
    val catalog = remember(state.catalog) { Catalog(state.catalog, snapshot = true) }
    var page by rememberSaveable { mutableStateOf("home") }
    var detail by rememberSaveable { mutableStateOf("") }
    var id by rememberSaveable { mutableStateOf("") }
    var history by rememberSaveable { mutableStateOf(emptyList<String>()) }
    var tabs by rememberSaveable { mutableStateOf(emptyMap<String, String>()) }
    // The routing profile the Routing tab shows when it is not the one in use; empty shows that one.
    var routingViewed by rememberSaveable { mutableStateOf("") }
    var routingConnectionsSheet by rememberSaveable { mutableStateOf(false) }
    var perAppSheet by rememberSaveable { mutableStateOf("") }
    val uiLifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(uiLifecycle) {
        uiLifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            activity.repository.reconcilePolicyGroups()
        }
    }
    var reselect by remember { mutableIntStateOf(0) }
    val screenStates = rememberSaveableStateHolder()
    var confirmation by remember { mutableStateOf<Confirmation?>(null) }
    fun confirmReset() { confirmation = Confirmation(tr(R.string.reset_elarni_2), tr(R.string.reset_elarni_body), activity::resetApp, tr(R.string.reset)) }
    val snackbar = remember { SnackbarHostState() }
    fun navigate(destination: String, target: String = "") {
        if (destination.isEmpty()) history = emptyList()
        else history = history + obj("detail" to detail, "id" to id).toString()
        detail = destination; id = target
    }
    fun primary(destination: String) {
        if (destination == page) return
        tabs = tabs + (page to obj("detail" to detail, "id" to id, "history" to JSONArray(history)).toString())
        val saved = tabs[destination]?.let(::JSONObject)
        page = destination; detail = saved?.string("detail").orEmpty(); id = saved?.string("id").orEmpty(); history = saved?.strings("history") ?: emptyList()
    }
    fun back() {
        val prefixes = when (detail) {
            "settingsEditor" -> listOf("settings-$id")
            "route", "routeDNS", "routeJSON" -> listOf("routing-")
            "policyGroup" -> listOf("policy-group-$id")
            "customDNS" -> listOf("custom-dns-")
            "credentials" -> listOf("proxy-")
            "automation" -> listOf("automation-")
            "perApp" -> listOf("per-app-")
            "backup", "restore" -> listOf("backup-")
            "ping", "sourcePing" -> listOf("ping-body-")
            "sourceOptions" -> listOf("source-options-$id", "source-fallback-$id")
            "nodeConfig" -> listOf("node-config-$id")
            else -> emptyList()
        }
        if (detail == "perApp") perAppSheet = ""
        screenStates.removeState("$page/$detail/$id")
        activity.interaction.discardDrafts(prefixes)
        val previous = history.lastOrNull()?.let(::JSONObject)
        detail = previous?.string("detail").orEmpty(); id = previous?.string("id").orEmpty(); history = history.dropLast(1)
        activity.interaction.restore = null
        activity.interaction.perAppImport = null
    }
    /** Makes a move: "back", "top" (close the tab's open pages), "tab <page>" or "open <detail> <id>". [saved] is set when an editor stored its draft for it. */
    fun go(move: String, saved: Boolean = false) {
        val parts = move.split(' ', limit = 3)
        when (parts[0]) {
            "back" -> back()
            "top" -> while (detail.isNotEmpty()) back()
            // A settings section saves in place and stays open in its tab; other editors close once saved, as with Save changes.
            "tab" -> { if (saved && detail != "settingsEditor") back(); primary(parts[1]) }
            "open" -> navigate(parts[1], parts.getOrElse(2) { "" })
        }
    }
    /** Leaving an editor saves its unsaved edits first and moves only once they are stored; a rejected draft stays open with its error. Cancel drops it. */
    fun leave(move: String) {
        val save = activity.interaction.leaveSave
        // A second tap while that save runs, or while its review waits for an answer, starts nothing new.
        if (save == null) go(move) else if (!state.busy && state.approval == null) save(move)
    }
    // Tapping the current tab closes its open pages, then scrolls its list to the top.
    fun tab(destination: String) {
        if (destination != page) leave("tab $destination")
        else if (detail.isNotEmpty()) leave("top")
        else reselect++
    }
    LaunchedEffect(activity.interaction.dismissEditor) {
        if (activity.interaction.dismissEditor) { activity.interaction.dismissEditor = false; back() }
    }
    LaunchedEffect(activity.interaction.leave) {
        activity.interaction.leave?.let { move -> activity.interaction.leave = null; go(move, saved = true) }
    }
    LaunchedEffect(activity.interaction.saveStatus) {
        if (activity.interaction.saveStatus == "saved") { delay(2000); activity.interaction.saveStatus = "" }
    }
    LaunchedEffect(activity.interaction.notice) {
        activity.interaction.notice?.let { notice ->
            snackbar.showSnackbar(notice, withDismissAction = true)
            if (activity.interaction.notice == notice) activity.interaction.notice = null
        }
    }
    LaunchedEffect(activity.interaction.incoming) {
        activity.interaction.incoming?.let { text ->
            activity.interaction.incoming = null
            if (detail == "scanQR") back()
            activity.run("import", obj("text" to text))
        }
    }
    // A rotation runs this again with the same file while its Restore screen is open.
    LaunchedEffect(activity.interaction.restore) { if (activity.interaction.restore != null && detail != "restore") navigate("restore") }
    LaunchedEffect(activity.interaction.importDestination) {
        activity.interaction.importDestination?.let { destination -> activity.interaction.importDestination = null; primary(destination) }
    }
    LaunchedEffect(state.event) {
        // The event's own code: a command that worked since may have cleared the state's error, which Troubleshooting shows.
        val opened = activity.interaction.openedEvent ?: state.event.also { activity.interaction.openedEvent = it }
        Repository.eventMessage(state, opened)?.let { error ->
            if (activity.interaction.lastErrorEvent != state.event) {
                activity.interaction.lastErrorEvent = state.event
                // A failed refresh names its provider and offers its support link.
                val source = state.eventSource?.let { id -> catalog.sources.firstOrNull { it.string("id") == id } }
                if (source == null) {
                    // Only a reset gets past a saved catalog that cannot be read, damaged or with its key gone; unavailable storage can come
                    // back by itself, so it offers Retry, and Troubleshooting the reset as well.
                    val unreadable = error in Repository.unreadable && activity.repository.catalogUnreadable
                    val retry = !unreadable && error == "storage_unavailable" && activity.repository.catalogUnavailable
                    val repairAction = !unreadable && !retry && error in setOf(PolicyRouting.ERR_IDENTITY_CHANGED, PolicyRouting.ERR_REFERENCE_MISSING, PolicyRouting.ERR_MEMBER_UNAVAILABLE)
                    val groupsAction = !unreadable && !retry && !repairAction && error == PolicyRouting.ERR_GROUP_IN_USE
                    val action = when {
                        unreadable -> tr(R.string.reset_elarni)
                        retry -> tr(R.string.retry)
                        repairAction -> tr(R.string.policy_review_and_repair)
                        groupsAction -> tr(R.string.policy_server_groups)
                        else -> null
                    }
                    if (snackbar.showSnackbar(errorMessage(error, unreadable, state.eventApps), action, withDismissAction = true) == SnackbarResult.ActionPerformed) {
                        when {
                            unreadable -> confirmReset()
                            retry -> activity.repository.scope.launch { activity.repository.retryOpen() }
                            repairAction -> navigate("policyRepair", "")
                            groupsAction -> navigate("policyGroups", "")
                        }
                    }
                    // A notice says that something is back to normal: once shown, it is no longer the state's error.
                    if (error in Repository.notices) activity.repository.clearError(error)
                } else {
                    val support = source.mapObject("links").string("support").takeIf { error in providerFaults && it.isNotEmpty() }
                    // A subscription without servers, one that never downloaded, has none to keep, as on desktop.
                    val failure = refreshFailure(error, source.string("name"))
                    val result = snackbar.showSnackbar(if (source.objects("nodes").isEmpty()) failure else tr(R.string.the_last_working_servers_were_kept, failure), support?.let { tr(R.string.contact_provider) }, withDismissAction = true)
                    if (result == SnackbarResult.ActionPerformed && support != null) activity.openURL(support)
                }
            // A rotation cut the notice's message short: it does not come back, so it must not stay as the error either.
            } else if (error in Repository.notices) activity.repository.clearError(error)
        }
    }
    LaunchedEffect(state.perAppTargetUnresolvedEvent, state.perAppTargetUnresolvedPending) {
        if (!state.perAppTargetUnresolvedPending) return@LaunchedEffect
        val noticeEvent = state.perAppTargetUnresolvedEvent
        val message = Repository.perAppTargetUnresolvedMessage(state, activity.interaction.lastUnresolvedNoticeEvent)
        if (message != null) {
            // Wait for any active snackbar (such as a lockdown notice) so a rotation before this notice appears
            // does not mark it already shown.
            snapshotFlow { snackbar.currentSnackbarData }.first { it == null }
            activity.interaction.lastUnresolvedNoticeEvent = noticeEvent
            try {
                snackbar.showSnackbar(errorMessage(message), withDismissAction = true)
            } finally {
                activity.repository.clearPerAppTargetUnresolved(noticeEvent)
            }
        } else {
            activity.repository.clearPerAppTargetUnresolved(noticeEvent)
        }
    }
    BackHandler(detail.isNotEmpty() || page != "home") { if (detail.isNotEmpty()) leave("back") else primary("home") }
    ElarniTheme(activity, catalog.settings) {
        Surface(Modifier.fillMaxSize()) {
            BoxWithConstraints {
                val expanded = maxWidth >= 600.dp
                val splitHome = maxWidth >= 840.dp || expanded && maxHeight < 480.dp
                val destinations = listOf("home" to tr(R.string.home), "sources" to tr(R.string.subscriptions), "routing" to tr(R.string.routing), "settings" to tr(R.string.settings))
                val title = when (detail) { "scanQR" -> tr(R.string.scan_qr_code); "backupSupport" -> tr(R.string.backup_and_repair); "source" -> catalog.sources.firstOrNull { it.string("id") == id }?.string("name") ?: tr(R.string.subscription); "node" -> tr(R.string.server_details); "nodeConfig" -> tr(R.string.configuration); "route", "routeDNS" -> if (id.isEmpty()) tr(R.string.new_profile) else catalog.routes.firstOrNull { it.string("id") == id }?.string("name") ?: tr(R.string.edit_routing); "routeJSON" -> tr(R.string.routing_json); "policyGroups" -> tr(R.string.policy_server_groups); "policyGroup" -> if (id.isEmpty()) tr(R.string.policy_new_server_group) else catalog.policyGroups.firstOrNull { it.string("id") == id }?.string("name") ?: tr(R.string.policy_target_group); "policyRepair" -> tr(R.string.policy_repair_title); "customDNS" -> tr(R.string.custom_dns); "routeDetail" -> catalog.routes.firstOrNull { it.string("id") == id }?.string("name") ?: tr(R.string.routing); "shortcuts" -> tr(R.string.shortcuts); "perApp" -> tr(R.string.per_app_routing); "automation" -> tr(R.string.connection_recovery); "trustedWiFi" -> tr(R.string.trusted_wi_fi_networks); "settingsEditor" -> Settings.sectionTitle(id); "credentials" -> tr(R.string.proxy_login); "backup" -> tr(R.string.create_encrypted_backup); "restore" -> tr(R.string.restore_backup); "ping" -> if (id.isEmpty()) tr(R.string.test_all_servers) else tr(R.string.test_server); "sourcePing" -> tr(R.string.test_subscription_servers); "sourceNodes" -> catalog.sources.firstOrNull { it.string("id") == id }?.string("name") ?: tr(R.string.subscription_servers); "sourceOptions" -> tr(R.string.download_options); "diagnostics" -> tr(R.string.troubleshooting); "logs" -> tr(R.string.logs); "systemInfo" -> tr(R.string.system_info); "routeTable" -> tr(R.string.route_table); "notices" -> tr(R.string.licenses_and_notices); else -> destinations.first { it.first == page }.second }
                Row(Modifier.fillMaxSize()) {
                    if (expanded) NavigationRail(Modifier.width(112.dp).fillMaxHeight().statusBarsPadding().verticalScroll(rememberScrollState()), containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                        Image(painterResource(R.drawable.elarni_icon), null, Modifier.padding(16.dp).size(36.dp).clip(MaterialTheme.shapes.small))
                        val railColors = if (LocalDarkTheme.current) NavigationRailItemDefaults.colors(
                            selectedIconColor = MaterialTheme.colorScheme.primary, selectedTextColor = MaterialTheme.colorScheme.primary,
                            unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant, unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant) else NavigationRailItemDefaults.colors()
                        destinations.forEach { (key, label) -> NavigationRailItem(page == key, { tab(key) }, { RouteIcon(key) }, label = { Text(label, textAlign = TextAlign.Center) }, colors = railColors) }
                    }
                    Scaffold(Modifier.weight(1f),
                        topBar = { TopAppBar(title = { if (page == "home" && detail.isEmpty()) Image(painterResource(R.drawable.elarni_icon), "Elarni", Modifier.size(36.dp).clip(MaterialTheme.shapes.small)) else Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                            navigationIcon = { if (detail.isNotEmpty()) IconButton({ leave("back") }) { RouteIcon("back", tr(R.string.back)) } },
                            colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
                            actions = {
                                activity.interaction.saveStatus.takeIf(String::isNotEmpty)?.let { status ->
                                    Text(if (status == "saving") tr(R.string.saving) else tr(R.string.saved), Modifier.padding(horizontal = 16.dp).testTag("save-status"),
                                        style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                // Every subscription with a link, from Home as on the iPhone; pull and the freshness line do the same.
                                if (detail.isEmpty() && page == "home") catalog.sources.filter { it.has("url") }.map { it.string("id") }.takeIf { it.isNotEmpty() }?.let { remote ->
                                    IconButton({ activity.refreshAll(remote) }, Modifier.testTag("refresh-all-subscriptions"), enabled = !state.loading && !state.busy,
                                        colors = actionIconColors()) {
                                        RouteIcon("refresh", tr(R.string.refresh_all_subscriptions), LocalContentColor.current)
                                    }
                                }
                                if (detail.isEmpty() && (page == "home" || page == "sources")) ImportMenu(activity, !state.loading && !state.busy) { navigate("scanQR") }
                                if (detail.isEmpty() && page == "routing" && !state.loading) {
                                    ImportMenu(activity, !state.busy) { navigate("scanQR") }
                                    RoutingActions(catalog, routingViewed, { routingViewed = it }, state.busy, expanded, activity, ::navigate,
                                        onShowConnections = { routingConnectionsSheet = true }) { titleText, text, button, action -> confirmation = Confirmation(titleText, text, action, button) }
                                }
                                if (detail == "scanQR") IconButton({ activity.pick("qr") }, enabled = !state.busy, colors = actionIconColors()) { RouteIcon("image", tr(R.string.choose_qr_image)) }
                                if (detail == "perApp") {
                                    var open by remember { mutableStateOf(false) }
                                    Box {
                                        IconButton({ open = true }, Modifier.testTag("per-app-menu"), colors = actionIconColors()) { RouteIcon("more", tr(R.string.actions_for, tr(R.string.per_app_routing))) }
                                        AppMenu(open, { open = false }) {
                                            DropdownMenuItem({ Text(tr(R.string.recent_connections)) }, { open = false; perAppSheet = "connections" },
                                                Modifier.testTag("per-app-connections"), enabled = !state.busy)
                                            DropdownMenuItem({ Text(tr(R.string.package_profile_tools)) }, { open = false; perAppSheet = "tools" },
                                                Modifier.testTag("per-app-tools"), enabled = !state.busy)
                                        }
                                    }
                                }
                                // The routing editor saves from the top bar, as its pages scroll under it.
                                if (detail == "route" || detail == "routeDNS" || detail == "customDNS" || detail == "policyGroup") TextButton({ activity.interaction.editorSave?.invoke() }, enabled = !state.busy,
                                    modifier = Modifier.testTag("routing-editor-save")) { Text(tr(R.string.save), fontWeight = FontWeight.SemiBold) }
                            }) },
                        bottomBar = { if (!expanded && detail != "scanQR") NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainerLow, tonalElevation = 0.dp) {
                            val barColors = if (LocalDarkTheme.current) NavigationBarItemDefaults.colors(
                                selectedIconColor = MaterialTheme.colorScheme.primary, selectedTextColor = MaterialTheme.colorScheme.primary,
                                unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant, unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant) else NavigationBarItemDefaults.colors()
                            destinations.forEach { (key, label) -> NavigationBarItem(page == key, { tab(key) }, { RouteIcon(key) }, label = {
                                // One line each; only a label that doesn't fit shrinks.
                                Text(label, textAlign = TextAlign.Center, maxLines = 1, softWrap = false,
                                    autoSize = TextAutoSize.StepBased(minFontSize = 9.sp, maxFontSize = LocalTextStyle.current.fontSize, stepSize = 0.5.sp))
                            }, colors = barColors) }
                        } },
                        snackbarHost = { SnackbarHost(snackbar) }) { padding ->
                        // The keyboard covers the navigation bar; without consuming its padding the content lost that height twice.
                        Box(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding).imePadding()) {
                            Box(Modifier.widthIn(max = if (page == "home" && detail.isEmpty()) androidx.compose.ui.unit.Dp.Infinity else 760.dp).fillMaxSize().align(Alignment.TopCenter)) {
                            if (state.loading) Column(Modifier.align(Alignment.Center), horizontalAlignment = Alignment.CenterHorizontally) { CircularProgressIndicator(); Text(tr(R.string.opening_your_catalog), Modifier.padding(16.dp)) }
                            else screenStates.SaveableStateProvider("$page/$detail/$id") { when (detail) {
                                "scanQR" -> QRImportScreen(activity, state.busy)
                                "source" -> SourceScreen(catalog, id, activity, state.busy, state.pings, state.dnsTunnels, ::navigate, { routingViewed = it }) { titleText, text, button, destructive, action -> confirmation = Confirmation(titleText, text, action, button, destructive) }
                                "node" -> NodeScreen(catalog, id, activity, state, ::navigate, ::back) { titleText, text, button, destructive, action -> confirmation = Confirmation(titleText, text, action, button, destructive) }
                                "nodeConfig" -> NodeConfigEditor(catalog, id, state.busy, activity) { back() }
                                "route" -> RoutingRulesEditor(catalog, catalog.routes.firstOrNull { it.string("id") == id }, state.busy, activity, navigate = ::navigate)
                                "routeDNS" -> RoutingRulesEditor(catalog, catalog.routes.firstOrNull { it.string("id") == id }, state.busy, activity, initialSection = "dns", navigate = ::navigate)
                                "policyGroups" -> PolicyGroupsListScreen(catalog, state, state.busy, activity, ::navigate)
                                "policyGroup" -> PolicyGroupEditorScreen(catalog, id, state.busy, activity, ::navigate) { back() }
                                "policyRepair" -> PolicyRepairScreen(catalog, state, state.busy, activity, ::navigate)
                                "customDNS" -> CustomDnsEditor(catalog, state.busy, activity)
                                "routeJSON" -> RoutingJsonEditor(catalog, catalog.routes.firstOrNull { it.string("id") == id }, state.busy, activity) { back() }
                                "routeDetail" -> RoutingDetailScreen(catalog, state, id, state.busy, activity, ::navigate) { titleText, text, action -> confirmation = Confirmation(titleText, text, action) }
                                // Each server with its subscription's name, read once per catalog (Catalog.targetServerList).
                                "perApp" -> PerAppEditor(catalog.settings, catalog.targetServerList, state.busy, activity, perAppSheet, { perAppSheet = "" }) { back() }
                                "automation" -> AutomationEditor(catalog, state.busy, activity) { back() }
                                "trustedWiFi" -> TrustedWiFiEditor(catalog, state.busy, activity)
                                "settingsEditor" -> SettingsEditor(catalog, id, state.busy, activity, { destination, target -> leave("open $destination $target") }, { leave("tab home") }) { back() }
                                "credentials" -> CredentialsEditor(catalog, state.busy, activity) { back() }
                                "backup", "restore" -> BackupEditor(detail == "restore", state.busy, activity) { back() }
                                "ping" -> PingEditor(id, state, activity)
                                "sourcePing" -> PingEditor("", state, activity, sourceId = id)
                                "sourceNodes" -> HomeScreen(catalog, state, false, activity, ::navigate, sourceId = id)
                                "sourceOptions" -> SourceOptionsEditor(catalog, id, state.busy, activity) { back() }
                                "diagnostics", "systemInfo", "routeTable" -> DiagnosticsScreen(detail, state, activity, ::navigate, ::confirmReset)
                                "logs" -> LogsScreen(catalog, state.busy, activity)
                                "notices" -> NoticesScreen(activity)
                                "backupSupport" -> BackupSupportScreen(state, activity, ::navigate)
                                "shortcuts" -> SettingsColumn {
                                    SettingsGroup {
                                        listOf(
                                            "connect" to R.string.copy_connect_link,
                                            "disconnect" to R.string.copy_disconnect_link,
                                            "toggle" to R.string.copy_toggle_link,
                                            "status" to R.string.copy_status_link,
                                        ).forEach { (action, label) -> ActionTile(tr(label), "copy", "elarni://$action") { activity.copy("elarni://$action") } }
                                    }
                                    SettingsGroup(tr(R.string.automation_apps), tr(R.string.automation_apps_footer)) {
                                        @Composable fun copyRow(title: String, shown: String, value: String = shown, sensitive: Boolean = false) {
                                            val copy = { activity.copy(value, sensitive = sensitive) }
                                            SettingsTile(title, shown, trailing = { TextButton(copy) { Text(tr(R.string.copy)) } }, onClick = copy)
                                        }
                                        copyRow(tr(R.string.package_name), activity.packageName)
                                        copyRow(tr(R.string.receiver), "com.elarni.RemoteControl")
                                        copyRow(tr(R.string.connect_action), ACTION_CONNECT)
                                        copyRow(tr(R.string.disconnect_action), ACTION_DISCONNECT)
                                        copyRow(tr(R.string.toggle_action), ACTION_TOGGLE)
                                        catalog.data.string("externalControlKey").takeIf(String::isNotEmpty)?.let { key ->
                                            copyRow(tr(R.string.control_key), "••••••••", key, sensitive = true)
                                        }
                                    }
                                }
                                else -> CompositionLocalProvider(LocalReselect provides reselect) { when (page) {
                                    "home" -> HomeScreen(catalog, state, splitHome, activity, ::navigate, openSettings = { tab("settings") })
                                    "sources" -> SourcesScreen(catalog, state.busy, state.refreshing, state.dnsTunnels, activity, ::navigate)
                                    "routing" -> RoutingScreen(
                                        catalog,
                                        state.busy,
                                        activity,
                                        routingViewed,
                                        { routingViewed = it },
                                        ::navigate,
                                        tunnelOpen = state.tunnelOpen,
                                        tunnelKeepDiscovery = state.keepDiscovery,
                                        lockdown = state.lockdown,
                                        appState = state,
                                        showConnections = routingConnectionsSheet,
                                        onShowConnections = { routingConnectionsSheet = true },
                                        onDismissConnections = { routingConnectionsSheet = false },
                                    )
                                    "settings" -> SettingsScreen(catalog, activity, ::navigate)
                                } }
                            } }
                            }
                            // A subscription update shows on the update line at the top of a page that has one; the strip is for
                            // every other operation, on its own background so the page under it does not show through. A change
                            // that waits for the app's own work has nothing to cancel, so the strip only says that it waits.
                            val updateLine = detail.isEmpty() && catalog.sources.any { it.has("url") } && (page == "sources" || page == "home" && catalog.nodes.isNotEmpty())
                            val runs = state.busy && !(state.refreshing && updateLine)
                            if (runs || waits != WaitStrip.NONE) Surface(Modifier.align(Alignment.BottomCenter).fillMaxWidth().testTag("busy-strip"), color = MaterialTheme.colorScheme.surfaceContainer) {
                                if (!runs && waits == WaitStrip.WORDS) WaitingLine()
                                else Row(Modifier.padding(horizontal = 12.dp, vertical = 4.dp).heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
                                    LinearProgressIndicator(Modifier.weight(1f))
                                    if (runs) TextButton({ if (state.refreshing) activity.repository.cancelUpdate() else activity.repository.cancel() }) { Text(tr(R.string.cancel)) }
                                }
                            }
                        }
                    }
                }
            }
        }
        confirmation?.let { value -> AlertDialog(onDismissRequest = { confirmation = null }, title = { Text(value.title) }, text = { Text(value.text) },
            confirmButton = { TextButton({ confirmation = null; value.action() },
                colors = if (value.destructive) ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error) else ButtonDefaults.textButtonColors()) { Text(value.button) } },
            dismissButton = { TextButton({ confirmation = null }) { Text(tr(R.string.cancel)) } }) }
        SubscriptionURLDialog(activity)
        NewServerDialog(activity)
        activity.interaction.linkImport?.let { (link, question) ->
            ImportQuestionDialog(question, cancel = { activity.interaction.linkImport = null }) {
                activity.interaction.linkImport = null; activity.interaction.incoming = link
            }
        }
        if (activity.interaction.linkConnect) AlertDialog(onDismissRequest = { activity.interaction.linkConnect = false }, title = { Text(tr(R.string.connect_elarni)) }, text = { Text(tr(R.string.a_link_asks_elarni_to_connect)) },
            confirmButton = { TextButton({ activity.interaction.linkConnect = false; activity.connect() }) { Text(tr(R.string.connect)) } }, dismissButton = { TextButton({ activity.interaction.linkConnect = false }) { Text(tr(R.string.cancel)) } })
        if (activity.interaction.linkStop) AlertDialog(onDismissRequest = { activity.interaction.linkStop = false }, title = { Text(tr(R.string.disconnect_elarni)) }, text = { Text(tr(R.string.a_link_asks_elarni_to_disconnect)) },
            confirmButton = { TextButton({ activity.interaction.linkStop = false; activity.repository.requestStop() }) { Text(tr(R.string.disconnect)) } }, dismissButton = { TextButton({ activity.interaction.linkStop = false }) { Text(tr(R.string.cancel)) } })
        state.approval?.let { warning -> AlertDialog(onDismissRequest = { if (!state.busy) activity.run("reject") }, title = { Text(tr(R.string.review_download_destination)) },
            text = { Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(tr(R.string.this_download_needs_your_approval_before))
                // "chain" holds approval fingerprints; the core names each hop's origin beside them.
                warning.strings("destinations").forEach { Text(it) }
                warning.strings("riskCodes").forEach { code -> Text(approvalRiskRes(code)?.let(::tr) ?: code.replace('_', ' ')) }
            } }, confirmButton = { TextButton({ activity.run(if (warning.string("mode") == "resource") "approveResource" else "approveSource", obj("token" to warning.getString("token"))) }, enabled = !state.busy) { Text(tr(R.string.approve_destination)) } },
            dismissButton = { TextButton({ activity.run("reject") }, enabled = !state.busy) { Text(tr(R.string.cancel)) } }) }
        activity.interaction.share?.let { result -> ShareDialog(result, activity) { activity.interaction.share = null } }
    }
}

/** The strip of a change that waits for its turn. A screen reader hears its words, and not that the line has no end. */
@Composable internal fun WaitingLine() = Column(Modifier.padding(horizontal = 16.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
    Text(tr(R.string.waiting), Modifier.semantics { liveRegion = LiveRegionMode.Polite }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    LinearProgressIndicator(Modifier.fillMaxWidth().clearAndSetSemantics { })
}

/** Asks before a link adds something: what, and from which address, each address whole on lines of its own. */
@Composable private fun ImportQuestionDialog(question: ImportQuestion, cancel: () -> Unit, add: () -> Unit) {
    val servers = question as? ImportQuestion.Servers
    val addresses = when (question) {
        is ImportQuestion.Subscription -> listOf(question.address)
        is ImportQuestion.Servers -> question.addresses
        is ImportQuestion.Routing -> listOfNotNull(question.name?.let { ImportAddress(it, null, null) })
        ImportQuestion.RoutingOff -> emptyList()
    }
    val beside = listOfNotNull(servers?.detail, servers?.more?.takeIf { it > 0 }?.let { trPlural(R.plurals.overlap_more, it) },
        servers?.routing?.let { listOfNotNull(tr(R.string.routing_profile), it.name).joinToString(" · ") })
    // Without a routing profile's name nothing is below the title.
    AlertDialog(onDismissRequest = cancel, title = { Text(when (question) {
        is ImportQuestion.Subscription -> tr(R.string.add_this_subscription)
        is ImportQuestion.Servers -> if (question.count == 1) tr(R.string.add_this_server) else trPlural(R.plurals.add_servers_question, question.count)
        is ImportQuestion.Routing -> tr(R.string.import_this_routing_profile)
        ImportQuestion.RoutingOff -> tr(R.string.turn_off_the_routing_profile)
    }) }, text = if (addresses.isEmpty()) null else ({ Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            addresses.forEach { address ->
                Text(address.text, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                address.network?.let { Text(it) }
            }
            beside.forEach { Text(it) }
        }
        addresses.firstNotNullOfOrNull { it.looksLike }?.let { name ->
            val ink = Palette.warning.current
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Palette.warningBackground.current).padding(horizontal = 16.dp, vertical = 12.dp)) {
                Text(tr(R.string.lookalike_address), style = MaterialTheme.typography.titleSmall, color = ink)
                Text(tr(R.string.looks_like_address, name), style = MaterialTheme.typography.bodyMedium, color = ink)
            }
        }
    } }), confirmButton = { TextButton(add) { Text(tr(when (question) {
        is ImportQuestion.Routing -> R.string.import_action
        ImportQuestion.RoutingOff -> R.string.turn_off_action
        else -> R.string.add_action
    })) } },
        dismissButton = { TextButton(cancel) { Text(tr(R.string.cancel)) } })
}

// Compact, so the server list starts on the first screen; Troubleshooting and recovery live in Settings.
@Composable private fun ConnectionPanel(catalog: Catalog, state: AppState, activity: MainActivity, scrollServers: () -> Unit, navigate: (String, String) -> Unit = { _, _ -> }, openSettings: () -> Unit = {}, freshness: @Composable () -> Unit = {}) {
    val active = state.controlConnection in listOf("connected", "connecting", "paused", "disconnecting")
    val selected = catalog.nodes.firstOrNull { it.string("id") == catalog.selected }
    val policyHealth = remember(catalog) { PolicyRouting.summarizePolicyHealth(catalog) }
    Column(Modifier.fillMaxWidth().padding(start = 24.dp, end = 24.dp, top = 8.dp, bottom = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        freshness()
        if (state.usingPreviousConfig) {
            HomeNotice(
                tr(R.string.policy_using_previous_configuration),
                trPlural(R.plurals.policy_repair_affected_count, policyHealth.affectedCount.coerceAtLeast(1), policyHealth.affectedCount.coerceAtLeast(1)),
                tr(R.string.policy_review_and_repair) to { navigate("policyRepair", "") },
            )
        }
        val prefs = remember { activity.getSharedPreferences("ui", android.content.Context.MODE_PRIVATE) }
        // Strict Private DNS sends apps' lookups to its provider over TLS, past the tunnel's DNS; hidden per provider.
        var hiddenPrivateDns by remember { mutableStateOf(prefs.getStringSet("hiddenPrivateDns", emptySet()).orEmpty().toSet()) }
        privateDnsNotice(state.connection, catalog.settings.optBoolean("xrayTunEnabled"), state.privateDnsHost, hiddenPrivateDns)?.let { host ->
            HomeNotice(tr(R.string.private_dns_on, host), tr(R.string.private_dns_rule_notice),
                tr(R.string.private_dns_open_settings) to { activity.networkSettings() },
                tr(R.string.hide_2) to { hiddenPrivateDns = hiddenPrivateDns + host; prefs.edit().putStringSet("hiddenPrivateDns", hiddenPrivateDns).apply() })
        }
        subscriptionMoves(catalog).forEach { source ->
            val moved = source.getJSONObject("moved")
            HomeNotice(tr(R.string.subscription_address_changed), "${source.string("name")}: ${moved.string("from")} → ${moved.string("to")}",
                tr(R.string.hide_2) to { activity.run("hideSubscriptionMove", obj("id" to source.string("id"))) })
        }
        var loginNoticeHidden by remember { mutableStateOf(prefs.getBoolean("loginWarningDismissed", false)) }
        // With System VPN on, the proxy always needs a login; only local proxy mode can be open.
        if (!catalog.settings.optBoolean("xrayTunEnabled") && !catalog.settings.optBoolean("inboundAuthEnabled") && !loginNoticeHidden)
            HomeNotice(tr(R.string.your_local_proxy_accepts_apps_without), tr(R.string.any_app_on_this_device_can),
                tr(R.string.require_a_login) to { activity.run("settings", obj("settings" to obj("inboundAuthEnabled" to true))) },
                tr(R.string.not_now) to { loginNoticeHidden = true; prefs.edit().putBoolean("loginWarningDismissed", true).apply() })
        // Doze may cut the tunnel of an app that is not exempt. Android's dialog answers with no result, so the answer is read on return.
        var batteryExempt by remember { mutableStateOf(true) }
        LifecycleResumeEffect(Unit) { batteryExempt = activity.batteryExempt(); onPauseOrDispose {} }
        var batteryNoticeHidden by remember { mutableStateOf(prefs.getBoolean("batteryNoticeDismissed", false)) }
        if (catalog.settings.optBoolean("xrayTunEnabled") && !batteryExempt && !batteryNoticeHidden)
            HomeNotice(tr(R.string.android_may_stop_the_vpn_while), tr(R.string.battery_optimization_lets_android_cut_the),
                tr(R.string.allow) to { activity.allowBackground() },
                tr(R.string.not_now) to { batteryNoticeHidden = true; prefs.edit().putBoolean("batteryNoticeDismissed", true).apply() })
        val feed = catalog.settings.string("updateFeedURL")
        val lifecycle = LocalLifecycleOwner.current.lifecycle
        // Each minute the app shows asks whether the day (or, while the feed is unreadable, the hour) has passed.
        val automatic = catalog.settings.optBoolean("autoUpdate", true)
        val application = activity.application as ElarniApplication
        // With automatic updates on, the release is downloaded while the app shows and installed once it does not.
        LaunchedEffect(feed, automatic, lifecycle) { lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            do { UpdateCheck.refresh(feed); UpdateCheck.prepare(application, automatic); delay(60_000) } while (feed.isNotEmpty())
        } }
        val update by UpdateCheck.available.collectAsStateWithLifecycle()
        val installable by UpdateCheck.installable.collectAsStateWithLifecycle()
        val updateStage by UpdateCheck.stage.collectAsStateWithLifecycle()
        var dismissedUpdate by remember { mutableStateOf(prefs.getString("dismissedUpdate", "") ?: "") }
        update?.takeIf { it.first != dismissedUpdate }?.let { (version, url) ->
            val later = tr(R.string.not_now) to { dismissedUpdate = version; prefs.edit().putString("dismissedUpdate", version).apply() }
            val title = tr(R.string.elarni_is_available, version)
            when {
                updateStage == "failed" -> HomeNotice(title, tr(R.string.android_did_not_install_the_update), tr(R.string.download) to { activity.openURL(url) }, later)
                // A release Elarni cannot install itself keeps the link to its page.
                !installable -> HomeNotice(title, tr(R.string.you_have_it_keeps_working_update, BuildConfig.VERSION_NAME), tr(R.string.download) to { activity.openURL(url) }, later)
                updateStage == "downloading" -> HomeNotice(title, tr(R.string.downloading_the_update), later)
                updateStage == "installing" -> HomeNotice(title, tr(R.string.installing_the_update))
                else -> HomeNotice(title, tr(R.string.you_have_installing_restarts_elarni, BuildConfig.VERSION_NAME),
                    tr(R.string.install) to { application.repository.scope.launch { UpdateCheck.installNow(application) } }, later)
            }
        }
        ResetSettings.names(catalog.data).takeIf(List<String>::isNotEmpty)?.let { names ->
            val settings = names.mapNotNull(Settings::named)
            val list = settings.joinToString(", ") { it.first }
            val title = when (settings.size) { 0 -> tr(R.string.settings_reset); 1 -> tr(R.string.setting_reset_named, list); else -> tr(R.string.settings_reset_named, list) }
            HomeNotice(title, null,
                tr(R.string.private_dns_open_settings) to { settings.singleOrNull()?.second?.let { (page, id) -> navigate(page, id) } ?: openSettings() },
                tr(R.string.hide_2) to { activity.run("hideResetSettings") })
        }
        val noTraffic = state.connection == "connected" && state.trafficState == "noTraffic"
        // Small probes pass, but the server's network cuts longer transfers off.
        val stalled = state.connection == "connected" && state.trafficState == "stalled"
        val serverUnused = state.connection == "connected" && state.trafficState == "serverUnused"
        val warned = serverUnused || noTraffic || stalled
        remember(catalog, state.activeNode, noTraffic, state.usingPreviousConfig) { state.trojanMux(catalog) }?.let { running ->
            if (catalog.configRefusal(running) == "sharing_disabled") HomeNotice(tr(R.string.mux_may_be_the_cause_provider), null)
            else HomeNotice(tr(R.string.mux_may_be_the_cause), null, tr(R.string.turn_mux_off) to { activity.run("turnTrojanMuxOff", obj("id" to running)) })
        }
        val warning = Palette.warning.current
        ConnectionArtwork(state.connection == "connected", state.connection == "failed", if (warned) warning else null)
        Text(when (state.connection) { "connected" -> if (serverUnused) tr(R.string.connected_server_not_used) else if (noTraffic) tr(R.string.connected_no_traffic) else if (stalled) tr(R.string.connected_transfers_cut_off) else tr(R.string.connected); "connecting" -> tr(R.string.connecting); "paused" -> tr(R.string.paused); "failed" -> tr(R.string.connection_failed); "disconnecting" -> tr(R.string.disconnecting); else -> tr(R.string.disconnected) }, style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center,
            // TalkBack hears each change; the artwork above stays decorative, as on iPhone and desktop.
            color = if (warned) warning else Color.Unspecified, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        if (serverUnused) Text(tr(R.string.sites_see_your_real_address), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        if (noTraffic) state.noTrafficSince?.let { since ->
            val time = android.text.format.DateFormat.getTimeFormat(LocalContext.current).format(java.util.Date(since))
            Text(tr(R.string.the_server_passed_no_traffic_at, time), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        }
        if (stalled) Text(tr(R.string.this_server_s_network_cuts_transfers_off), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        // No check names an XDNS server's outbound, so none says whether it carries traffic; the title is the VPN's own status.
        if (connectionUncheckable(state.connection, state.uncheckable) && !serverUnused) Text(tr(R.string.this_server_cannot_be_checked_so), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        // A provider group's core may use another of its servers than the selected entry: the name says which.
        val activeName = state.activeNode?.let { id -> catalog.nodes.firstOrNull { it.string("id") == id }?.string("name") }
        Text(selected?.string("name")?.let { name -> name + activeName?.let { tr(R.string.route_via, it) }.orEmpty() } ?: tr(R.string.no_server_selected), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center, modifier = Modifier.heightIn(min = 48.dp).clickable(enabled = selected != null, onClick = scrollServers).wrapContentHeight(), color = if (selected != null) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant)
        // A subscription update has its Cancel on the update line; Connect waits for it instead of turning into Stop.
        val stoppable = state.busy && !state.refreshing
        Button(onClick = { if (active) activity.repository.requestStop() else if (stoppable) activity.repository.cancel() else activity.connect() }, enabled = active || stoppable || selected != null && !state.refreshing,
            modifier = Modifier.widthIn(max = 320.dp).fillMaxWidth().heightIn(min = 48.dp), colors = accentButtonColors()) { Text(if (active) { if (state.connection == "connected") tr(R.string.disconnect) else tr(R.string.stop) } else if (stoppable) tr(R.string.stop) else tr(R.string.connect), style = MaterialTheme.typography.titleMedium) }
        // As on the widget, whatever the monitoring setting.
        state.rate?.takeIf { state.connection == "connected" }?.let { Text(tr(R.string.traffic_rates, bytes(it.down), bytes(it.up)), Modifier.testTag("traffic-rates"), style = MaterialTheme.typography.bodyMedium) }
        if (!catalog.settings.optBoolean("xrayTunEnabled")) Text("SOCKS 127.0.0.1:${catalog.settings.optInt("socksPort")}", style = MaterialTheme.typography.bodySmall)
        if (catalog.settings.optBoolean("monitoringEnabled") && state.connection == "connected") {
            val metrics = state.metrics
            Text(tr(R.string.sent_received, bytes(metrics.optLong("uplinkBytes")), bytes(metrics.optLong("downlinkBytes"))), style = MaterialTheme.typography.bodyMedium)
            Text(tr(R.string.tcp_udp_memory, metrics.optInt("activeTcpSessions"), metrics.optInt("activeUdpSessions"), bytes(metrics.optLong("heapAllocBytes"))), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (BuildConfig.ELARNI_RECORDING && catalog.settings.optBoolean("recordDiagnostics")) TextButton({ activity.markRecording() }, Modifier.heightIn(min = 48.dp)) { Text(tr(R.string.mark_a_problem_now)) }
    }
}

// An amber notice above the connection control, as on desktop Home.
@Composable private fun HomeNotice(title: String, body: String?, vararg actions: Pair<String, () -> Unit>) {
    val ink = Palette.warning.current
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Palette.warningBackground.current)
        .semantics { liveRegion = LiveRegionMode.Polite }.padding(start = 16.dp, end = 8.dp, top = 12.dp, bottom = if (actions.isEmpty()) 12.dp else 0.dp)) {
        Text(title, Modifier.padding(end = 8.dp), style = MaterialTheme.typography.titleSmall, color = ink)
        if (body != null) Text(body, Modifier.padding(end = 8.dp), style = MaterialTheme.typography.bodyMedium, color = ink)
        // Large text puts the second button on its own line.
        FlowRow(Modifier.align(Alignment.End), horizontalArrangement = Arrangement.End) { actions.forEach { (label, action) -> TextButton(action, colors = ButtonDefaults.textButtonColors(contentColor = ink)) { Text(label) } } }
    }
}

// A warning tint replaces the green: connected, but the server passes no traffic.
@Composable private fun ConnectionArtwork(connected: Boolean, failed: Boolean, warning: Color? = null) {
    val reveal by animateFloatAsState(if (connected && !failed && warning == null) 1f else 0f, tween(400, easing = LinearEasing), label = "Connection reveal")
    // iOS fades the whole symbol to 70%; an opaque blend keeps the hub and mast from darkening where they overlap.
    val ink by animateColorAsState(if (failed) MaterialTheme.colorScheme.error else warning ?: lerp(MaterialTheme.colorScheme.surface, MaterialTheme.colorScheme.onSurfaceVariant, 0.7f), tween(400, easing = LinearEasing), label = "Connection failure")
    val success = Palette.connected.current
    val scale = LocalDensity.current.fontScale.coerceIn(1f, 1.35f)
    Canvas(Modifier.size(74.dp * scale, 64.dp * scale)) {
        // The iPhone's antenna.radiowaves.left.and.right at 61 pt, measured in units of its outer wave radius.
        val unit = size.width / 2.53f
        val hub = Offset(size.width / 2, unit * 0.87f)
        fun antenna(color: Color) {
            val stroke = Stroke(unit * 0.16f, cap = StrokeCap.Round)
            drawLine(color, hub, Offset(hub.x, hub.y + unit * 1.1f), stroke.width, StrokeCap.Round)
            drawCircle(color, unit * 0.178f, hub)
            listOf(1f to 40f, 0.57f to 36f).forEach { (radius, sweep) ->
                val origin = Offset(hub.x - unit * radius, hub.y - unit * radius)
                val bounds = Size(unit * radius * 2, unit * radius * 2)
                drawArc(color, 180f - sweep, sweep * 2, false, origin, bounds, style = stroke)
                drawArc(color, -sweep, sweep * 2, false, origin, bounds, style = stroke)
            }
        }
        antenna(ink)
        val radius = kotlin.math.hypot(size.width, size.height) / 2
        if (!failed && reveal > 0f) clipPath(Path().apply { addOval(androidx.compose.ui.geometry.Rect(center, radius * reveal)) }) { antenna(success) }
    }
}

/** How long ago the servers were updated: [seconds] since the fetch. */
fun updatedAgo(seconds: Double): String = when {
    seconds < 60 -> tr(R.string.updated_just_now)
    seconds < 3600 -> trPlural(R.plurals.updated_minutes_ago, (seconds / 60).toInt())
    seconds < 86400 -> trPlural(R.plurals.updated_hours_ago, (seconds / 3600).toInt())
    else -> trPlural(R.plurals.updated_days_ago, (seconds / 86400).toInt())
}

// How old the subscriptions' servers are and how many the last update left out, first on Home, where a pull shows its
// spinner. Pulling is not shown anywhere else, and TalkBack cannot pull, so the line also refreshes when tapped.
/** While [refreshing], the line is the update's progress; with [cancel] it also ends the update. */
@Composable private fun FreshnessLine(fetched: Double?, failed: Int, clock: Double, refreshing: Boolean, hint: Boolean, enabled: Boolean, modifier: Modifier = Modifier, cancel: (() -> Unit)? = null, refresh: () -> Unit) {
    val primary = MaterialTheme.colorScheme.primary
    val error = MaterialTheme.colorScheme.error
    val age = buildAnnotatedString {
        append(when {
            refreshing -> tr(R.string.updating_subscriptions)
            fetched == null -> tr(R.string.not_updated_yet)
            else -> updatedAgo(clock - fetched)
        })
        // A list that was never fetched is "not updated yet" already.
        if (!refreshing && fetched != null && failed > 0) { append(" · "); withStyle(SpanStyle(color = error)) { append(trPlural(R.plurals.subscriptions_not_updated, failed)) } }
        if (refreshing && cancel != null) append(" ·")
    }
    Column(modifier.clip(MaterialTheme.shapes.small)
        .clickable(enabled = enabled, onClickLabel = tr(R.string.update_subscriptions), role = Role.Button, onClick = refresh)
        .heightIn(min = 48.dp).padding(horizontal = 8.dp).testTag("subscription-freshness"),
        verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            RouteIcon(if (hint) "pull" else "refresh", color = tileInk(primary, enabled, MaterialTheme.colorScheme.onSurface), iconSize = 16.dp)
            Text(age, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
            // A text button is at least 58 dp wide, which left Cancel adrift of the line it belongs to.
            if (refreshing && cancel != null) Text(tr(R.string.cancel), Modifier.clip(MaterialTheme.shapes.small).clickable(role = Role.Button, onClick = cancel)
                .sizeIn(minWidth = 48.dp, minHeight = 48.dp).wrapContentSize().testTag("cancel-update"), style = MaterialTheme.typography.bodySmall, color = primary, fontWeight = FontWeight.Medium)
        }
        if (hint && !refreshing) Text(tr(R.string.pull_down_to_update), style = MaterialTheme.typography.bodySmall, color = primary, fontWeight = FontWeight.Medium)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable private fun HomeScreen(catalog: Catalog, state: AppState, expanded: Boolean, activity: MainActivity, navigate: (String, String) -> Unit, sourceId: String = "", openSettings: () -> Unit = {}) {
    val tick by rememberClock()
    // A newly completed measurement must not be compared with the previous
    // 30-second timer tick (which would label it as a future/outdated result).
    val clock = remember(tick, state.pings) { now() }
    val locations = remember { ServerLocations(activity) }
    val locationByName = remember(catalog.nodes.map { it.string("name") }) { locations.resolve(catalog.nodes.map { it.string("name") }) }
    var search by rememberSaveable { mutableStateOf("") }
    var filter by rememberSaveable { mutableStateOf("all") }
    // Every subscription and country starts open; the closed ones are remembered across restarts.
    val prefs = remember { activity.getSharedPreferences("ui", android.content.Context.MODE_PRIVATE) }
    var closed by remember { mutableStateOf(prefs.getStringSet("closedGroups", null).orEmpty().toSet()) }
    val toggle: (String) -> Unit = { group ->
        closed = Catalog.toggledGroup(group, closed, catalog.sources.map { it.string("id") })
        prefs.edit().putStringSet("closedGroups", closed).apply()
    }
    var country by rememberSaveable { mutableStateOf("") }
    var options by remember { mutableStateOf(false) }
    val sort = catalog.settings.string("sort")
    val favoritesFirst = catalog.settings.optBoolean("favoritesFirst", true)
    // Clock ticks and test progress recompose Home often; its list changes only with these.
    val (sources, countries, rows, bySource, byCountry) = remember(catalog, sourceId, search, country, filter, if (sort == "latency") state.pings to clock else null) {
        buildHomeServerList(catalog.sources, locationByName, state.pings, clock, sourceId, search, country, filter, sort, favoritesFirst)
    }
    // A search shows what it found, also in a closed group.
    val open: (String) -> Boolean = { search.isNotBlank() || it !in closed }
    val shown = if (filter == "favorites") rows
        else (bySource.filter { open(it.source.string("id")) }.flatMap { it.countries } + byCountry).filter { open(it.key) }.flatMap { it.entries }
    val eligibleIds = shown.map { it.second }.filter { it.string("format") == "xrayProfile" }.map { it.string("id") }
    val listState = tabListState()
    val scope = rememberCoroutineScope()
    val scrollServers: () -> Unit = { scope.launch { listState.animateScrollToItem(if (!expanded && sourceId.isEmpty()) 1 else 0) } }
    // Only a subscription update shows the indicator, wherever it was started; connecting or testing keep their own progress bar.
    val refreshing = state.refreshing
    val remote = sources.filter { it.has("url") }
    val refreshable = remote.map { it.string("id") }
    val refresh: () -> Unit = { if (!state.busy && refreshable.isNotEmpty()) activity.refreshAll(refreshable) }
    // The freshness line says "pull down" until the user has pulled once.
    var pulled by remember { mutableStateOf(prefs.getBoolean("pulledToRefresh", false)) }
    PullToRefreshBox(isRefreshing = refreshing, onRefresh = {
        if (!pulled) { pulled = true; prefs.edit().putBoolean("pulledToRefresh", true).apply() }
        refresh()
    }) {
    Row(Modifier.fillMaxSize()) {
        // Where the connection panel shows, the line is its first row; a subscription's own list has no panel.
        val freshness: @Composable (Modifier) -> Unit = { modifier ->
            if (remote.isNotEmpty() && catalog.nodes.isNotEmpty()) {
                val (fetched, failed) = Catalog.freshness(remote)
                // A subscription's own list keeps the strip at the bottom: its narrow layout has no line.
                FreshnessLine(fetched, failed, clock, refreshing, hint = !pulled, enabled = !state.busy, modifier = modifier, cancel = if (sourceId.isEmpty()) {{ activity.repository.cancelUpdate() }} else null, refresh = refresh)
            }
        }
        if (expanded) Box(Modifier.widthIn(max = 360.dp).weight(0.38f).verticalScroll(rememberScrollState())) { ConnectionPanel(catalog, state, activity, scrollServers, navigate, openSettings) { freshness(Modifier) } }
        LazyColumn(Modifier.weight(if (expanded) 0.62f else 1f), state = listState, contentPadding = PaddingValues(bottom = 24.dp)) {
            if (!expanded && sourceId.isEmpty()) item { ConnectionPanel(catalog, state, activity, scrollServers, navigate, openSettings) { freshness(Modifier) } }
            if (sourceId.isNotEmpty()) item { TextButton({ navigate("sourcePing", sourceId) }, Modifier.padding(horizontal = 24.dp), enabled = !state.busy) { Text(tr(R.string.test_subscription_servers)) } }
            // Elarni ships no servers, so a new install starts with where one comes from.
            if (catalog.nodes.isEmpty()) item {
                Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    Text(tr(R.string.get_connected_in_three_steps), Modifier.semantics { heading() }, style = MaterialTheme.typography.titleLarge)
                    OnboardingStep(1, tr(R.string.get_a_subscription_link_or_qr))
                    OnboardingStep(2, tr(R.string.add_it_here)) {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton({ activity.interaction.openSubscriptionURL() }, enabled = !state.busy) { Text(tr(R.string.enter_subscription_url)) }
                            OutlinedButton({ activity.interaction.openNewServer() }, enabled = !state.busy) { Text(tr(R.string.new_server)) }
                            OutlinedButton({ activity.paste() }, enabled = !state.busy) { Text(tr(R.string.import_from_clipboard)) }
                            OutlinedButton({ navigate("scanQR", "") }, enabled = !state.busy) { Text(tr(R.string.scan_qr_code)) }
                            OutlinedButton({ activity.pick("import") }, enabled = !state.busy) { Text(tr(R.string.open_file)) }
                        }
                    }
                    OnboardingStep(3, if (catalog.settings.optBoolean("xrayTunEnabled", true)) tr(R.string.press_connect_android_asks_once_to)
                        else tr(R.string.press_connect_only_apps_set_to))
                }
            } else {
                item { Column(Modifier.padding(horizontal = 16.dp).padding(bottom = 4.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    // A subscription's own list is one subscription, so it has no list by country.
                    val filters = listOf("all" to tr(R.string.all), "favorites" to tr(R.string.favorites)) + if (sourceId.isEmpty()) listOf("country" to tr(R.string.by_country)) else emptyList()
                    // The filters take the place of a "Servers" title, which screen readers still hear.
                    Row(Modifier.semantics { heading(); contentDescription = tr(R.string.servers) }, verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (LocalDensity.current.fontScale > 1.2f) FlowRow(Modifier.weight(1f), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            filters.forEach { (key, title) -> FilterChip(filter == key, { filter = key }, label = { Text(title) }) }
                        } else SingleChoiceSegmentedButtonRow(Modifier.weight(1f)) {
                            filters.forEachIndexed { index, (key, title) -> SegmentedButton(filter == key, { filter = key }, shape = SegmentedButtonDefaults.itemShape(index, filters.size),
                                icon = {}, contentPadding = PaddingValues(horizontal = 4.dp),
                                label = { Text(title, maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis) }) }
                        }
                        // Home keeps just the lists; search, sort and favorites-first are on a subscription's server list and in Settings.
                        if (sourceId.isEmpty()) IconButton({ activity.testServers(eligibleIds, sourceId) }, enabled = !state.busy && eligibleIds.isNotEmpty(), colors = actionIconColors()) { RouteIcon("ping", tr(R.string.test_visible_servers)) }
                        else Box {
                            IconButton({ options = true }, colors = actionIconColors()) { RouteIcon("settings", tr(R.string.server_options)) }
                            AppMenu(options, { options = false }) {
                                Text(tr(R.string.country), Modifier.padding(horizontal = 16.dp, vertical = 8.dp), style = MaterialTheme.typography.labelLarge)
                                DropdownMenuItem({ Text(tr(R.string.all_locations)) }, { country = ""; options = false }, trailingIcon = { if (country.isEmpty()) RouteIcon("check") }, colors = checkedItemColors())
                                countries.forEach { location -> DropdownMenuItem({ Text(location.name) }, { country = location.code; options = false }, trailingIcon = { if (country == location.code) RouteIcon("check") }, colors = checkedItemColors()) }
                                if (sources.flatMap { it.objects("nodes") }.any { locationByName[it.string("name")] == null }) DropdownMenuItem({ Text(tr(R.string.other_locations)) }, { country = "other"; options = false })
                                HorizontalDivider()
                                Text(tr(R.string.sort), Modifier.padding(horizontal = 16.dp, vertical = 8.dp), style = MaterialTheme.typography.labelLarge)
                                listOf("provider" to tr(R.string.provider_order), "alphabet" to tr(R.string.alphabetical), "latency" to tr(R.string.lowest_latency)).forEach { (value, label) ->
                                    DropdownMenuItem({ Text(label) }, { options = false; activity.run("settings", obj("settings" to obj("sort" to value))) }, trailingIcon = { if (catalog.settings.string("sort") == value) RouteIcon("check") }, colors = checkedItemColors())
                                }
                                HorizontalDivider()
                                DropdownMenuItem({ Text(tr(R.string.favorites_first)) }, { options = false; activity.run("settings", obj("settings" to obj("favoritesFirst" to !favoritesFirst))) }, trailingIcon = { if (favoritesFirst) RouteIcon("check") }, colors = checkedItemColors())
                            }
                        }
                    }
                    if (sourceId.isNotEmpty()) Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextField(search, { search = it }, label = { Text(tr(R.string.search_servers)) }, leadingIcon = { RouteIcon("search", color = MaterialTheme.colorScheme.onSurfaceVariant) },
                            singleLine = true, shape = MaterialTheme.shapes.medium,
                            trailingIcon = if (search.isEmpty()) null else {{ IconButton({ search = "" }, colors = actionIconColors()) { RouteIcon("clear", tr(R.string.clear_search)) } }},
                            colors = TextFieldDefaults.colors(focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow, unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow), modifier = Modifier.weight(1f))
                        IconButton({ activity.testServers(eligibleIds, sourceId) }, enabled = !state.busy && eligibleIds.isNotEmpty(), colors = actionIconColors()) { RouteIcon("ping", tr(R.string.test_visible_servers)) }
                    }
                    if (country.isNotEmpty()) Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Text(countries.firstOrNull { it.code == country }?.name ?: tr(R.string.other_locations), Modifier.weight(1f), color = MaterialTheme.colorScheme.onSurfaceVariant)
                        TextButton({ country = "" }) { Text(tr(R.string.all_locations)) }
                    }
                    // As on the iPhone, a way back to the server that last worked; a tap on its row makes the same call.
                    if (sourceId.isEmpty()) remember(catalog) { Catalog.lastSuccessful(catalog.nodes, catalog.selected) }?.let { last ->
                        TextButton({ activity.run("select", obj("id" to last.string("id"))) }, Modifier.heightIn(min = 48.dp).testTag("use-last-successful"), enabled = !state.busy) {
                            Text(tr(R.string.use_last_successful_server))
                        }
                    }
                } }
                if (!expanded && sourceId.isNotEmpty()) item(key = "freshness") { freshness(Modifier.padding(horizontal = 16.dp)) }
                // A plain row: ListItem's 72dp two-line minimum made the list too tall.
                fun LazyListScope.serverItems(entries: List<Pair<JSONObject, JSONObject>>, first: Int, count: Int, provider: Boolean, flag: Boolean = false) =
                    itemsIndexed(entries, key = { _, entry -> entry.second.string("id") }) { index, (source, node) ->
                        val selected = node.string("id") == catalog.selected
                        val ping = state.pings[node.string("id")]
                        var menu by remember { mutableStateOf(false) }
                        val exit = state.exits[node.string("id")]
                        val shape = segmentShape(index + first, count)
                        Box(Modifier.padding(start = 16.dp, end = 16.dp, top = if (index + first == 0) 12.dp else 2.dp)) {
                        Row(Modifier.clip(shape).background(if (selected) MaterialTheme.colorScheme.secondaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh)
                            .then(if (selected && LocalDarkTheme.current) Modifier.border(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.45f), shape) else Modifier).semantics { this.selected = selected }
                            .clickable(enabled = !state.busy) { if (node.string("format") == "telegram") activity.openURL(node.mapObject("config").string("url"), true) else activity.run("select", obj("id" to node.string("id"))) }
                            .padding(start = 16.dp, end = 4.dp, top = 6.dp, bottom = 6.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            RadioButton(selected, null)
                            Column(Modifier.weight(1f)) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text(locations.displayName(node.string("name")), Modifier.weight(1f, fill = false), style = MaterialTheme.typography.bodyLarge, fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal)
                                    // Without a country above it, a favorite says where it is itself.
                                    val location = if (flag) locationByName[node.string("name")] else null
                                    location?.let { locations.flagImage(it.code) }?.let { image ->
                                        Image(image, location.name, Modifier.size(20.dp, 15.dp).clip(MaterialTheme.shapes.extraSmall)
                                            .border(0.5.dp, MaterialTheme.colorScheme.onSurface.copy(alpha = 0.16f), MaterialTheme.shapes.extraSmall).testTag("server-flag-${location.code}"))
                                    }
                                }
                                CompositionLocalProvider(LocalContentColor provides MaterialTheme.colorScheme.onSurfaceVariant, LocalTextStyle provides MaterialTheme.typography.bodyMedium) {
                                    // Under its subscription a server leaves the name out; across subscriptions it tells them apart.
                                    ServerProtocol(node, if (provider) source.string("name") else null, node.string("id") in state.dnsTunnels); if (exit != null) ExitLine(node, exit, locations)
                                }
                            }
                            // As on the iPhone, only a current test result shows, beside the menu.
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                if (ping != null && pingFresh(node, ping, clock)) {
                                    if (ping.string("status") == "success" && ping.optLong("latencyMs", -1) >= 0)
                                        LatencyBadge(ping.getLong("latencyMs"), Modifier.testTag("server-ping-${node.string("id")}"), trPlural(R.plurals.latency_with_scope, ping.getLong("latencyMs").toInt(), ping.getLong("latencyMs"), pingScope(ping)))
                                    // No check could run: the server's state is unknown, not failed.
                                    else if (pingUncheckable(ping)) Text(tr(R.string.cannot_check), Modifier.semantics { contentDescription = tr(R.string.this_server_cannot_be_checked_so) },
                                        style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    else Text(tr(R.string.failed), Modifier.semantics { contentDescription = tr(R.string.test_failed, pingScope(ping)) }, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.error)
                                }
                                if (node.optBoolean("favorite")) RouteIcon("star-filled", tr(R.string.favorite), MaterialTheme.colorScheme.primary)
                                Box {
                                    IconButton({ menu = true }, colors = actionIconColors()) { RouteIcon("more", tr(R.string.server_actions)) }
                                    AppMenu(menu, { menu = false }) {
                                        DropdownMenuItem({ Text(tr(R.string.server_details)) }, { menu = false; navigate("node", node.string("id")) })
                                        DropdownMenuItem({ Text(if (node.optBoolean("favorite")) tr(R.string.remove_favorite) else tr(R.string.add_favorite)) }, { menu = false; activity.run("favorite", obj("id" to node.string("id"), "value" to !node.optBoolean("favorite"))) }, enabled = !state.busy)
                                        if (node.string("format") != "telegram") DropdownMenuItem({ Text(tr(R.string.test_server)) }, { menu = false; activity.testServers(listOf(node.string("id"))) }, enabled = !state.busy)
                                        if (node.string("format") != "telegram") DropdownMenuItem({ Text(tr(R.string.check_exit)) }, { menu = false; activity.checkExit(node.string("id")) }, enabled = !state.busy)
                                        DropdownMenuItem({ Text(tr(R.string.share)) }, { menu = false; activity.run("share", obj("id" to node.string("id"))) { activity.interaction.share = it.put("kind", "server") } }, enabled = !state.busy)
                                    }
                                }
                            }
                        }
                        }
                    }
                fun LazyListScope.countryItems(group: CountryGroup, provider: Boolean) {
                    val (key, location, entries) = group
                    val code = location?.code ?: "other"
                    val isOpen = open(key)
                    val best = entries.mapNotNull { (_, node) -> state.pings[node.string("id")]?.takeIf { pingFresh(node, it, clock) && it.string("status") == "success" && it.optLong("latencyMs", -1) >= 0 }?.getLong("latencyMs") }.minOrNull()
                    // A country and its servers are one rounded group, as in Settings, so each header starts a visible block.
                    val count = if (isOpen) entries.size + 1 else 1
                    // The gaps sit outside each ListItem so its bounds, and TalkBack's outline, are the visible tile.
                    item(key = "country-$key") { Box(Modifier.padding(start = 16.dp, end = 16.dp, top = 12.dp)) {
                        ListItem(headlineContent = { Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                                Text(location?.name ?: tr(R.string.other_locations), Modifier.weight(1f, fill = false), style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text("· " + trPlural(R.plurals.server_count, entries.size), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                                if (best != null) LatencyBadge(best, Modifier.testTag("country-ping-$code"), trPlural(R.plurals.lowest_latency_ms, best.toInt()))
                            } },
                            leadingContent = {
                                val flag = location?.let { locations.flagImage(it.code) }
                                // A hairline keeps dark flag edges visible on the dark tile.
                                if (flag != null) Image(flag, null, Modifier.size(28.dp, 21.dp).clip(MaterialTheme.shapes.extraSmall)
                                    .border(0.5.dp, MaterialTheme.colorScheme.onSurface.copy(alpha = 0.16f), MaterialTheme.shapes.extraSmall))
                                else RouteIcon("dns")
                            },
                            trailingContent = { RouteIcon(if (isOpen) "collapse" else "expand") },
                            colors = ListItemDefaults.colors(containerColor = MaterialTheme.colorScheme.surfaceContainerHigh),
                            modifier = Modifier.clip(segmentShape(0, count)).testTag("country-$key")
                                .semantics { stateDescription = tr(if (isOpen) R.string.state_expanded else R.string.state_collapsed) }
                                .clickable(role = Role.Button) { toggle(key) })
                    } }
                    if (isOpen) serverItems(entries, 1, count, provider)
                }
                if (filter == "favorites") serverItems(rows, 0, rows.size, provider = sourceId.isEmpty(), flag = true)
                bySource.forEach { (source, groups) ->
                    val id = source.string("id")
                    val isOpen = open(id)
                    item(key = "source-$id") {
                        var menu by remember { mutableStateOf(false) }
                        Box(Modifier.padding(start = 16.dp, end = 16.dp, top = 12.dp)) {
                        SourceMenu(catalog, source, activity, state.busy, menu, state.dnsTunnels) { menu = false }
                        Column {
                        Row(Modifier.clip(MaterialTheme.shapes.medium).combinedClickable(onLongClick = { menu = true }) { toggle(id) }.heightIn(min = 48.dp)
                            .padding(start = 16.dp, end = 24.dp).testTag("source-$id"), verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(source.string("name"), Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(trPlural(R.plurals.server_count, groups.sumOf { it.entries.size }), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            RouteIcon(if (isOpen) "collapse" else "expand", color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        // The provider's message lines, such as the traffic left: text only, outside the header's tap target.
                        source.strings("notices").forEach { notice ->
                            Text(tr(R.string.provider_message_line, notice), Modifier.padding(start = 16.dp, end = 24.dp, bottom = 4.dp).testTag("source-notice-$id"),
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        }
                        }
                    }
                    if (isOpen) groups.forEach { countryItems(it, provider = false) }
                }
                byCountry.forEach { countryItems(it, provider = sourceId.isEmpty()) }
                if (rows.isEmpty()) item {
                    val hasServers = sources.any { it.objects("nodes").isNotEmpty() }
                    val hasFavorites = sources.any { s -> s.objects("nodes").any { it.optBoolean("favorite") } }
                    Text(tr(serverListEmptyRes(filter, search, country, hasServers, hasFavorites)), Modifier.padding(24.dp), color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                item { Row(Modifier.fillMaxWidth().padding(24.dp)) {
                    Text(if (search.isNotEmpty()) tr(R.string.search_results) else when (filter) { "favorites" -> tr(R.string.favorites); "country" -> tr(R.string.by_country); else -> tr(R.string.all_servers) }, Modifier.weight(1f), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(trPlural(R.plurals.server_count, rows.size), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                } }
            }
        }
    }
    }
}

// A country's servers, each with its subscription. `key` is what a closed group is remembered by:
// `<subscription>:<code>` under a subscription, `:<code>` in Home's list by country.
internal data class CountryGroup(val key: String, val location: ServerLocation?, val entries: List<Pair<JSONObject, JSONObject>>)
internal data class SourceGroup(val source: JSONObject, val countries: List<CountryGroup>)
internal data class HomeList(val sources: List<JSONObject>, val countries: List<ServerLocation>, val rows: List<Pair<JSONObject, JSONObject>>,
    val bySource: List<SourceGroup>, val byCountry: List<CountryGroup>)

internal fun buildHomeServerList(
    catalogSources: List<JSONObject>,
    locationByName: Map<String, ServerLocation?>,
    pings: Map<String, JSONObject>,
    clock: Double,
    sourceId: String = "",
    search: String = "",
    country: String = "",
    filter: String = "all",
    sort: String = "provider",
    favoritesFirst: Boolean = true,
): HomeList {
    val sources = catalogSources.filter { sourceId.isEmpty() || it.string("id") == sourceId }
    val countries = sources.flatMap { it.objects("nodes") }.mapNotNull { locationByName[it.string("name")] }.distinct().sortedBy { it.name }
    var rows = sources.sortedByDescending { it.optBoolean("pinned") }.flatMap { source -> source.objects("nodes").map { source to it } }
        .filter { (source, node) ->
            val location = locationByName[node.string("name")]
            val outbound = node.mapObject("config").objects("outbounds").firstOrNull { it.string("protocol") !in listOf("freedom", "blackhole", "dns") }
            val stream = outbound?.mapObject("streamSettings")
            val matches = listOf(source.string("name"), node.string("name"), location?.name.orEmpty(), outbound?.string("protocol").orEmpty(), if (outbound?.string("protocol") in listOf("tuic", "shadowquic")) "QUIC" else stream?.string("network").orEmpty(), stream?.string("security").orEmpty()).any { it.contains(search, true) }
            matches && (country.isEmpty() || country == (location?.code ?: "other")) && (filter != "favorites" || node.optBoolean("favorite"))
        }
    rows = when (sort) {
        "alphabet" -> rows.sortedWith(compareBy<Pair<JSONObject, JSONObject>> { !it.first.optBoolean("pinned") }.thenBy { it.second.string("name").lowercase() })
        "latency" -> rows.sortedWith(compareBy<Pair<JSONObject, JSONObject>> { !it.first.optBoolean("pinned") }.thenBy { (_, node) -> pings[node.string("id")]?.takeIf { pingFresh(node, it, clock) && it.string("status") == "success" }?.optLong("latencyMs", Long.MAX_VALUE) ?: Long.MAX_VALUE })
        else -> rows
    }.let { sorted ->
        // Stable, so the order chosen above holds among favorites and among the rest.
        if (favoritesFirst) sorted.sortedWith(compareBy<Pair<JSONObject, JSONObject>> { !it.first.optBoolean("pinned") }.thenBy { !it.second.optBoolean("favorite") }) else sorted
    }
    fun countryGroups(entries: List<Pair<JSONObject, JSONObject>>, owner: String): List<CountryGroup> {
        val grouped = entries.groupBy { locationByName[it.second.string("name")] }
        return grouped.keys.sortedWith(compareBy<ServerLocation?> { it == null }.thenBy { it?.name.orEmpty() }).map { CountryGroup("$owner:${it?.code ?: "other"}", it, grouped.getValue(it)) }
    }
    // Home's "all" lists each subscription with its countries; "country" and a subscription's own
    // list group by country alone; the favorites are one list without groups.
    val nested = sourceId.isEmpty() && filter == "all"
    return HomeList(sources, countries, rows,
        if (nested) sources.sortedByDescending { it.optBoolean("pinned") }.mapNotNull { source ->
            // A provider whose feed holds only messages keeps its header, so the messages show.
            rows.filter { it.first === source }.takeIf { it.isNotEmpty() || source.strings("notices").isNotEmpty() }?.let { SourceGroup(source, countryGroups(it, source.string("id"))) }
        } else emptyList(),
        if (nested || filter == "favorites") emptyList() else countryGroups(rows, sourceId))
}

// A provider's name is a label and the trace is evidence, so a disagreement is said.
@Composable private fun ExitLine(node: JSONObject, exit: JSONObject, locations: ServerLocations) {
    val muted = MaterialTheme.colorScheme.onSurfaceVariant
    when (exit.string("status")) {
        "pending" -> Text(tr(R.string.checking_exit), style = MaterialTheme.typography.bodySmall, color = muted)
        "success" -> {
            if (exit.string("configurationRevision") != node.string("configurationRevision", node.string("id"))) return
            val code = exit.mapObject("exit").string("country")
            val actual = locations.fromCode(code)
            val country = when (code) { "XX" -> tr(R.string.unknown_country); "T1" -> "Tor"; else -> actual?.name ?: code }
            Text(tr(R.string.exit, country, exit.mapObject("exit").string("ip")), style = MaterialTheme.typography.bodySmall, color = muted)
            val named = locations.fromName(node.string("name"))
            if (named != null && named.code != "EU" && actual != null && actual.code != named.code)
                Text(tr(R.string.s_name_says_but_its_exit, locations.displayName(node.string("name")), named.name, actual.name), style = MaterialTheme.typography.bodySmall,
                    color = Palette.warning.current)
        }
        else -> Text(tr(exitFailureRes(exit)), style = MaterialTheme.typography.bodySmall, color = muted)
    }
}

// Protocol, transport and security of a server's first proxy outbound; empty parts are "".
internal fun protocolParts(node: JSONObject): List<String> {
    val config = node.mapObject("config")
    val outbound = Catalog.summaryOutbound(config)?.let { config.objects("outbounds")[it] }
    val protocol = if (node.string("format") == "telegram") "Telegram" else outbound?.string("protocol").orEmpty()
    val stream = outbound?.mapObject("streamSettings")
    val quic = protocol in listOf("tuic", "shadowquic")
    val transport = if (quic) "QUIC" else stream?.string("network").orEmpty().takeUnless { it.lowercase(java.util.Locale.ROOT) in listOf("raw", "tcp") }.orEmpty()
    val security = if (quic) "TLS" else stream?.string("security").orEmpty().takeUnless { it == "none" }.orEmpty()
    return listOf(protocol, transport, security)
}

/** What a server's transport summary lists after its protocol: transport and security ([protocolParts]), then [dnsTunnel]
 *  ("DNS tunnel") for a server whose own profile is one ([AppState.dnsTunnels]), null for any other. */
internal fun transportParts(node: JSONObject, dnsTunnel: String?): List<String> {
    val (_, transport, security) = protocolParts(node)
    return listOfNotNull(transport, security, dnsTunnel).filter(String::isNotEmpty)
}

/** [dnsTunnel]: the server's own profile is a DNS tunnel ([AppState.dnsTunnels]). */
@Composable private fun ServerProtocol(node: JSONObject, provider: String? = null, dnsTunnel: Boolean = false) {
    val protocol = protocolParts(node).first()
    // Each server takes two lines, with Home's provider on this one. ListItem counts
    // differing first and last baselines as a third line, so both texts share one baseline.
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Surface(Modifier.alignByBaseline(), color = MaterialTheme.colorScheme.surfaceContainerLow, shape = MaterialTheme.shapes.extraSmall) {
            Text(protocol.uppercase(), Modifier.padding(horizontal = 6.dp, vertical = 3.dp), style = MaterialTheme.typography.labelSmall)
        }
        Text((transportParts(node, if (dnsTunnel) tr(R.string.dns_tunnel) else null) + provider.orEmpty()).filter(String::isNotEmpty).joinToString(" · "), Modifier.alignByBaseline(), style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable private fun LatencyBadge(milliseconds: Long, modifier: Modifier = Modifier, label: String = "$milliseconds milliseconds") {
    val (foreground, background) = when {
        milliseconds < 100 -> Palette.good.current to Palette.goodBackground.current
        milliseconds < 300 -> Palette.warning.current to Palette.warningBackground.current
        else -> Palette.danger.current to Palette.dangerBackground.current
    }
    Surface(modifier.semantics { contentDescription = label }, color = background, shape = androidx.compose.foundation.shape.RoundedCornerShape(6.dp)) {
        Text(tr(R.string.ms_value, milliseconds), Modifier.padding(horizontal = 5.dp, vertical = 2.dp), color = foreground, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold)
    }
}

@Composable private fun SourcesScreen(catalog: Catalog, busy: Boolean, refreshing: Boolean, dnsTunnels: Set<String>, activity: MainActivity, navigate: (String, String) -> Unit) {
    PullToRefreshBox(isRefreshing = refreshing, onRefresh = { if (!busy) activity.refreshAll(catalog.sources.filter { it.has("url") }.map { it.string("id") }) }) {
    val sources = catalog.sources.sortedByDescending { it.optBoolean("pinned") }
    LazyColumn(state = tabListState(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        if (catalog.sources.isEmpty()) item { Column(Modifier.fillMaxWidth().padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            RouteIcon("sources", color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(tr(R.string.no_subscriptions), style = MaterialTheme.typography.titleLarge)
            Text(tr(R.string.import_a_provider_link_or_local), color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton({ activity.interaction.openSubscriptionURL() }, enabled = !busy) { Text(tr(R.string.enter_subscription_url)) }
                OutlinedButton({ activity.interaction.openNewServer() }, enabled = !busy) { Text(tr(R.string.new_server)) }
                OutlinedButton({ activity.paste() }, enabled = !busy) { Text(tr(R.string.import_from_clipboard)) }
                OutlinedButton({ navigate("scanQR", "") }, enabled = !busy) { Text(tr(R.string.scan_qr_code)) }
                OutlinedButton({ activity.pick("import") }, enabled = !busy) { Text(tr(R.string.open_file)) }
            }
        } }
        // Keep a stable header key above keyed items so toggling refreshing does not shift the scroll anchor.
        item(key = "header") {
            if (refreshing) FreshnessLine(null, 0, 0.0, true, hint = false, enabled = false, modifier = Modifier.fillMaxWidth(), cancel = { activity.repository.cancelUpdate() }) {}
        }
        itemsIndexed(sources, key = { _, source -> source.string("id") }) { index, source ->
            var menu by remember { mutableStateOf(false) }
            Box {
            SourceMenu(catalog, source, activity, busy, menu, dnsTunnels) { menu = false }
            ListItem(headlineContent = { Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) { Text(source.string("name"), Modifier.weight(1f), style = MaterialTheme.typography.titleMedium); if (source.optBoolean("pinned")) RouteIcon("pin", tr(R.string.pinned_subscription), MaterialTheme.colorScheme.onSurfaceVariant) } },
                supportingContent = { Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    val count = source.objects("nodes").size
                    val attention = sourceAttention(source)
                    Text(buildAnnotatedString {
                        append(trPlural(R.plurals.server_count, count))
                        if (!source.has("url")) append(tr(R.string.local_group))
                        else if (attention != null) { append(" · "); withStyle(SpanStyle(color = attention.second, fontWeight = FontWeight.Medium)) { append(attention.first) } }
                    })
                    if (source.has("url")) SubscriptionQuota(source.mapObject("metadata"))
                } },
                leadingContent = { RouteIcon(if (source.has("url")) "shield" else "folder", color = MaterialTheme.colorScheme.onSurfaceVariant) }, trailingContent = { RouteIcon("forward", color = MaterialTheme.colorScheme.onSurfaceVariant) },
                colors = ListItemDefaults.colors(containerColor = MaterialTheme.colorScheme.surfaceContainerHigh),
                modifier = Modifier.clip(segmentShape(index, sources.size)).combinedClickable(onLongClick = { menu = true }) { navigate("source", source.string("id")) })
            }
        }
    }
    }
}

// A working provider shows no status; only one that needs attention does.
@Composable private fun sourceAttention(source: JSONObject): Pair<String, Color>? = when (source.string("status")) {
    "needsApproval" -> tr(R.string.needs_your_approval) to Palette.warning.current
    "failed" -> (if (source.isNull("refreshError")) tr(R.string.last_update_failed) else refreshLabel(source.getString("refreshError"))) to MaterialTheme.colorScheme.error
    else -> null
}

@Composable private fun DetailValue(label: String, value: String, caption: String? = null, actions: @Composable RowScope.() -> Unit = {}) {
    Column {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(label, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
            Text(value, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.End)
            actions()
        }
        if (caption != null) Text(caption, Modifier.fillMaxWidth(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.End)
    }
}

// Display-only fallback: fill missing traffic/expiry counters from the live account page without persisting them.
internal fun metadataWithAccountUsage(metadata: JSONObject, account: JSONObject?): JSONObject {
    val liveUsage = account?.optJSONObject("usage") ?: return metadata
    return metadata.copy().apply {
        listOf("upload", "download", "total", "expire").forEach { key ->
            if (!has(key) && !liveUsage.isNull(key)) put(key, liveUsage.get(key))
        }
    }
}

internal data class DeviceIDCacheKey(
    val id: String, val installationID: String, val url: String, val format: String,
    val formatLink: String, val lastSuccessfulFetch: String, val deviceSalt: String, val httpHost: String,
)

internal fun deviceIDCacheKey(id: String, installationID: String, source: JSONObject): DeviceIDCacheKey {
    val format = source.string("format", "source")
    val lastFetch = if (source.isNull("lastSuccessfulFetch")) "" else source.opt("lastSuccessfulFetch")?.toString() ?: ""
    return DeviceIDCacheKey(id, installationID, source.string("url"), format,
        source.mapObject("links").string(format), lastFetch, source.string("deviceSalt"), source.mapObject("fetchOptions").string("httpHost"))
}

// Caches only non-null results so a transient failure retries on the next recomposition instead of sticking.
internal class DeviceIDCache {
    private var lastKey: DeviceIDCacheKey? = null
    private var cached: String? = null
    fun resolve(key: DeviceIDCacheKey, load: () -> String): String? {
        if (key == lastKey && cached != null) return cached
        val value = runCatching(load).getOrNull()
        lastKey = key; cached = value
        return value
    }
}

// Time left, data left and the remaining fraction, as the provider reports them.
private fun quota(metadata: JSONObject): Triple<String, String, Float?> {
    val total = metadata.optLong("total", -1)
    val upload = metadata.optLong("upload", -1); val download = metadata.optLong("download", -1)
    val remaining = if (total > 0 && upload >= 0 && download >= 0) (total - minOf(total, upload) - minOf(total, download)).coerceAtLeast(0) else null
    val label = when { total == 0L -> tr(R.string.unlimited); remaining == null -> tr(R.string.not_provided); remaining == 0L -> tr(R.string.data_exhausted); else -> tr(R.string.bytes_left, bytes(remaining)) }
    val fraction = when { total == 0L -> 1f; remaining != null -> (remaining.toDouble() / total).toFloat(); else -> null }
    val expires = metadata.optDouble("expire", Double.NaN)
    val time = when { !expires.isFinite() || expires < 0 -> tr(R.string.not_provided); expires == 0.0 -> tr(R.string.no_expiry); expires <= now() -> tr(R.string.expired); else -> DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date((expires * 1000).toLong())) }
    return Triple(time, label, fraction)
}

@Composable private fun SubscriptionQuota(metadata: JSONObject) {
    val (time, label, fraction) = quota(metadata)
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        DetailValue(tr(R.string.time), time)
        DetailValue(tr(R.string.data), label)
        if (fraction != null) LinearProgressIndicator(progress = { fraction }, modifier = Modifier.fillMaxWidth().semantics { contentDescription = tr(R.string.data_remaining) })
    }
}

@Composable private fun RoutingAssignment(catalog: Catalog, sourceID: String, busy: Boolean, activity: MainActivity, viewRouting: (String) -> Unit, title: String = tr(R.string.routing_profile)) {
    var creating by rememberSaveable { mutableStateOf(false) }
    val provided = catalog.routes.any { it.string("id") == catalog.assignments.string(sourceID) && it.string("providerSubscriptionId") == sourceID }
    // Inside the tile: below it, the group's rounded clip cut the note's end.
    SettingsChoice(title, catalog.assignments.string(sourceID), listOf("") + catalog.routes.map { it.string("id") },
        labels = listOf(tr(R.string.provider_defaults)) + catalog.routes.map { it.string("name") }, enabled = !busy,
        below = if (provided) {{ Text(tr(R.string.set_by_your_provider), style = MaterialTheme.typography.bodySmall, fontSize = 11.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.8f)) }} else null) {
        activity.run("assignRouting", obj("id" to sourceID, "routeId" to it))
    }
    // Nothing to choose yet: New profile makes the first one, which the choice then offers and the Routing tab shows.
    if (catalog.routes.isEmpty()) SettingsTile(tr(R.string.new_profile), icon = "add", enabled = !busy) { creating = true }
    if (creating) NewRoutingProfileDialog(activity, busy, { creating = false }, viewRouting)
}

@OptIn(ExperimentalFoundationApi::class)
@Composable private fun SourceScreen(catalog: Catalog, id: String, activity: MainActivity, busy: Boolean, pings: Map<String, JSONObject>, dnsTunnels: Set<String>, navigate: (String, String) -> Unit, viewRouting: (String) -> Unit, confirm: (String, String, String, Boolean, () -> Unit) -> Unit) {
    val source = catalog.sources.firstOrNull { it.string("id") == id }
    if (source == null) { EmptyDetail(); return }
    var selecting by rememberSaveable(id) { mutableStateOf(false) }
    var chosen by rememberSaveable(id) { mutableStateOf(listOf<String>()) }
    var renaming by rememberSaveable { mutableStateOf(false) }
    var sharing by rememberSaveable { mutableStateOf(false) }
    var showingHidden by rememberSaveable { mutableStateOf(false) }
    var deletingSourceImpact by rememberSaveable { mutableStateOf(false) }
    var deletingNodesImpact by rememberSaveable { mutableStateOf<List<String>?>(null) }
    val hidden = source.objects("hiddenNodes")
    val metadata = source.mapObject("metadata")
    val remote = source.has("url")
    val nodes = source.objects("nodes")
    // D-4: whether the account is enabled and online is asked live from the provider's 3x-ui page each time the details
    // show, after each refresh too; nothing shows while it loads or when the provider has no such page.
    val account by produceState<JSONObject?>(null, id, remote, source.optDouble("lastSuccessfulFetch", 0.0)) {
        value = if (remote) activity.repository.accountInfo(id) else null
    }
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        item { Column(Modifier.padding(bottom = 6.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        val muted = MaterialTheme.colorScheme.onSurfaceVariant
        SettingsGroup {
            SettingsTile(tr(R.string.status), (if (!remote) tr(R.string.local_group_2) else sourceAttention(source)?.first ?: if (source.string("status") == "pending") tr(R.string.not_updated_yet) else tr(R.string.up_to_date)) +
                if (source.has("lastSuccessfulFetch")) " · " + tr(R.string.updated_on, date(source.optDouble("lastSuccessfulFetch"))) else "")
            // The time the shared schedule refreshes at, which a changed interval moves from the last update, not the stored one.
            val nextRefresh = remember(catalog, source) { if (source.isNull("nextRefreshAt")) null else runCatching { catalog.nextRefresh(source) }.getOrNull() }
            if (nextRefresh != null) SettingsTile(tr(R.string.next_refresh), date(nextRefresh))
            if (remote) refreshes(source, catalog).let { (value, caption) ->
                SettingsTile(tr(R.string.refreshes), value, below = { Text(caption, style = MaterialTheme.typography.bodySmall, color = muted) },
                    trailing = { TextButton({ navigate("sourceOptions", id) }, enabled = !busy) { Text(tr(R.string.change)) } })
            }
            if (!source.isNull("refreshError")) {
                val code = source.getString("refreshError")
                val support = source.mapObject("links").string("support")
                SettingsTile(tr(R.string.refresh, refreshFailure(code, source.string("name"))), titleColor = MaterialTheme.colorScheme.error,
                    below = if (code in providerFaults && support.isNotEmpty()) {{ TextButton({ activity.openURL(support) }) { Text(tr(R.string.contact_provider)) } }} else null)
            }
        }
        fun notice(key: String, text: (String) -> String = { it }) = metadata.string(key).takeIf(String::isNotEmpty)?.let(text)
        val moved = source.optJSONObject("moved")?.let {
            val time = android.text.format.DateUtils.formatDateTime(activity, (it.optDouble("at") * 1000).toLong(), android.text.format.DateUtils.FORMAT_SHOW_DATE or
                android.text.format.DateUtils.FORMAT_SHOW_TIME or android.text.format.DateUtils.FORMAT_ABBREV_MONTH or android.text.format.DateUtils.FORMAT_NO_YEAR)
            "$time: ${it.string("from")} → ${it.string("to")}"
        }
        val notices = listOf(tr(R.string.notice) to notice("announcement"), tr(R.string.configuration_notice) to notice("directiveNotice") { tr(R.string.unsupported_provider_directives) },
            tr(R.string.subscription_address_changed) to moved, tr(R.string.servers_not_added) to notice("skippedServers") { tr(R.string.servers_not_added_text, it, metadata.string("skippedKinds")) },
            "DNS" to notice("dnsNotice") { tr(R.string.provider_dns_notice) }, tr(R.string.message) to notice("bannerText")).mapNotNull { (title, text) -> text?.let { title to it } }
        val facts = listOf("enabled" to tr(R.string.account_enabled), "online" to tr(R.string.online)).mapNotNull { (key, title) -> (account?.opt(key) as? Boolean)?.let { title to it } }
        val links = source.mapObject("links").let { links -> listOf("support" to tr(R.string.support), "account" to tr(R.string.account), "banner" to metadata.string("bannerButtonText", tr(R.string.open_provider_page))).filter { links.string(it.first).isNotEmpty() }.map { (key, title) -> title to links.getString(key) } }
        if (remote || notices.isNotEmpty() || facts.isNotEmpty()) SettingsGroup(tr(R.string.provider)) {
            if (remote) {
                val (time, data, fraction) = quota(metadataWithAccountUsage(metadata, account))
                SettingsTile(tr(R.string.time), time)
                SettingsTile(tr(R.string.data), data, below = if (fraction == null) null else {{ LinearProgressIndicator(progress = { fraction }, modifier = Modifier.fillMaxWidth().padding(top = 8.dp).semantics { contentDescription = tr(R.string.data_remaining) }) }})
            }
            notices.forEach { (title, text) -> SettingsTile(title, text) }
            facts.forEach { (title, value) -> SettingsTile(title, if (value) tr(R.string.yes) else tr(R.string.no)) }
            if (metadata.has("routingEnabled") && !metadata.optBoolean("routingEnabled")) SettingsTile(tr(R.string.provider_routing_is_disabled))
        }
        if (remote) {
            val deviceIDCache = remember { DeviceIDCache() }
            val deviceID = deviceIDCache.resolve(deviceIDCacheKey(id, catalog.data.string("installationID"), source)) {
                catalog.deviceID(id)
            }
            SettingsGroup(footer = tr(R.string.elarni_sends_each_provider_a_different)) {
                SettingsTile(tr(R.string.device_id), deviceID?.let { "${it.take(8)}…${it.takeLast(4)}" } ?: tr(R.string.unavailable),
                    below = if (metadata.optBoolean("deviceRegistered")) {{ Text(tr(R.string.registered_set_by_your_provider), style = MaterialTheme.typography.bodySmall, color = muted) }} else null,
                    trailing = { Row {
                        TextButton({ deviceID?.let { activity.copy(it, sensitive = true) } }, enabled = deviceID != null) { Text(tr(R.string.copy)) }
                        TextButton({
                            val title = source.string("name")
                            confirm(tr(R.string.reset_device_id_for, title), tr(R.string.will_see_this_device_as_new, title), tr(R.string.reset), true) {
                                activity.run("resetDeviceID", obj("id" to id))
                            }
                        }, enabled = !busy) { Text(tr(R.string.reset)) }
                    } })
            }
        }
        // Provider links sit side by side, wrapping when a title does not fit.
        if (links.isNotEmpty()) FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            links.forEach { (title, url) -> FilledTonalButton({ activity.openURL(url) }, Modifier.heightIn(min = 48.dp)) { Text(title) } }
        }
        SettingsGroup(tr(R.string.routing)) { RoutingAssignment(catalog, id, busy, activity, viewRouting) }
        SettingsGroup {
            if (remote) {
                ActionTile(tr(R.string.refresh_2), "refresh", enabled = !busy) { activity.run("refresh", obj("id" to id)) }
                val formats = listOf("source", "raw", "json", "clash").filter { it == "source" || source.mapObject("links").has(it) }
                SettingsChoice(tr(R.string.download_format), source.string("format", "source"), formats, formats.map { when (it) { "source" -> tr(R.string.original); "raw" -> tr(R.string.share_links); "json" -> "Xray JSON"; else -> "Clash" } }, enabled = !busy) { activity.run("refresh", obj("id" to id, "format" to it)) }
                SettingsTile(tr(R.string.download_options), enabled = !busy) { navigate("sourceOptions", id) }
            }
            SettingsSwitch(tr(if (remote) R.string.pin_subscription else R.string.pin_group), source.optBoolean("pinned"), enabled = !busy) { activity.run("pinSource", obj("id" to id, "value" to it)) }
            ActionTile(tr(R.string.rename), "edit", enabled = !busy) { renaming = true }
            ActionTile(tr(R.string.share), "share", enabled = !busy) { if (remote) activity.run("share", obj("id" to id, "subscription" to true)) { activity.interaction.share = it.put("kind", "subscription") } else sharing = true }
        }
        SettingsGroup {
            ActionTile(tr(if (remote) R.string.delete_subscription else R.string.delete_group), "trash", enabled = !busy, destructive = true) {
                if (catalog.hasPolicyState) deletingSourceImpact = true
                else confirm(tr(if (remote) R.string.delete_this_subscription_and_its_servers else R.string.delete_this_group_and_its_servers), routedApps(tr(R.string.if_it_contains_the_selected_server), catalog, nodes.map { it.string("id") }), tr(R.string.delete), true) {
                    activity.run("deleteSource", obj("id" to id)) { navigate("", "") }
                }
            }
        }
        SettingsGroup(tr(R.string.servers)) {
            SettingsTile(tr(R.string.browse_subscription_servers), trPlural(R.plurals.server_count, nodes.size)) { navigate("sourceNodes", id) }
            if (!selecting) {
                SettingsTile(tr(R.string.test_subscription_servers), enabled = !busy) { navigate("sourcePing", id) }
                if (nodes.size > 1) SettingsTile(tr(R.string.select_servers), enabled = !busy) { selecting = true; chosen = emptyList() }
            }
        }
        } }
        if (selecting) stickyHeader(key = "select-bar") {
            val ids = nodes.map { it.string("id") }.filter { it in chosen }
            val count = trPlural(R.plurals.server_count, ids.size)
            Box(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface).padding(bottom = 6.dp)) {
                SettingsGroup {
                    SettingsTile(tr(R.string.selected_count, ids.size), below = { FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        // As on the desktop: a current test that failed to reach the server, and never the selected server, which the catalog keeps.
                        TextButton({
                            val time = now()
                            chosen = (chosen + nodes.filter { node -> node.string("id") != catalog.selected && pings[node.string("id")]?.let { pingUnreachable(node, it, time) } == true }.map { it.string("id") }).distinct()
                        }) { Text(tr(R.string.select_unreachable)) }
                        TextButton({
                            if (catalog.hasPolicyState) deletingNodesImpact = ids
                            else confirm(if (remote) tr(R.string.hide, count) else tr(R.string.delete_2, count), routedApps(if (remote) tr(R.string.they_stay_hidden_after_refreshes_show) else tr(R.string.they_are_removed_from, source.string("name")), catalog, ids), if (remote) tr(R.string.hide_2) else tr(R.string.delete), !remote) {
                                activity.run("deleteNodes", obj("ids" to JSONArray(ids))) { selecting = false; chosen = emptyList() }
                            }
                        }, enabled = !busy && ids.isNotEmpty() && ids.size < nodes.size, colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text(if (remote) tr(R.string.hide_2) else tr(R.string.delete)) }
                        TextButton({ selecting = false; chosen = emptyList() }) { Text(tr(R.string.cancel)) }
                    } })
                }
            }
        }
        itemsIndexed(nodes, key = { _, node -> node.string("id") }) { index, node ->
            val nodeID = node.string("id")
            val shape = Modifier.clip(segmentShape(index, nodes.size))
            val colors = ListItemDefaults.colors(containerColor = MaterialTheme.colorScheme.surfaceContainerHigh)
            if (selecting) {
                val enabled = nodeID != catalog.selected
                ListItem(headlineContent = { Text(node.string("name")) }, supportingContent = { ServerProtocol(node, dnsTunnel = nodeID in dnsTunnels) },
                    leadingContent = { Checkbox(nodeID in chosen, null, enabled = enabled) }, colors = colors,
                    modifier = shape.testTag("select-node-$nodeID").toggleable(nodeID in chosen, enabled = enabled, role = Role.Checkbox) { chosen = if (it) chosen + nodeID else chosen - nodeID })
            } else ListItem(headlineContent = { Text(node.string("name")) }, supportingContent = { ServerProtocol(node, dnsTunnel = nodeID in dnsTunnels) },
                trailingContent = { if (catalog.selected == nodeID) RouteIcon("check", color = MaterialTheme.colorScheme.primary) else RouteIcon("forward", color = MaterialTheme.colorScheme.onSurfaceVariant) }, colors = colors,
                modifier = shape.clickable { navigate("node", nodeID) })
        }
        if (hidden.isNotEmpty()) item {
            ListItem(headlineContent = { Text(tr(R.string.hidden_servers, hidden.size)) }, trailingContent = { TextButton({ showingHidden = true }, enabled = !busy) { Text(tr(R.string.show_again)) } })
        }
    }
    if (showingHidden && hidden.isNotEmpty()) AlertDialog(onDismissRequest = { showingHidden = false }, title = { Text(tr(R.string.hidden_servers_2)) }, text = {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            hidden.forEach { node ->
                Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(node.string("name"), Modifier.weight(1f))
                    TextButton({ showingHidden = false; activity.run("showNode", obj("id" to node.string("id"))) }, enabled = !busy) { Text(tr(R.string.show_again)) }
                }
            }
        }
    }, confirmButton = { TextButton({ showingHidden = false }) { Text(tr(R.string.close)) } })
    if (renaming) RenameSourceDialog(source, activity, busy) { renaming = false }
    if (sharing) ShareServersSheet(catalog, source, activity, busy, dnsTunnels) { sharing = false }
    if (deletingSourceImpact) {
        PolicyImpactDialog(
            catalog = catalog,
            title = tr(if (remote) R.string.delete_this_subscription_and_its_servers else R.string.delete_this_group_and_its_servers),
            baseMessage = remember(catalog, source) { routedApps(tr(R.string.if_it_contains_the_selected_server), catalog, nodes.map { it.string("id") }) },
            confirmLabel = tr(R.string.delete),
            destructive = true,
            mutations = listOf(obj("kind" to "removeSubscription", "subscriptionId" to id)),
            excludedRefs = (nodes + hidden).mapTo(HashSet()) { id to it.string("id") },
            busy = busy,
            activity = activity,
            onDismiss = { deletingSourceImpact = false },
            onProceed = { resolution, replacement ->
                deletingSourceImpact = false
                val args = obj("id" to id, "expectedRevision" to catalog.revision).apply {
                    if (resolution != null) put("policyResolution", resolution)
                    if (replacement != null) put("replacementServer", replacement)
                }
                activity.run("deleteSource", args) { navigate("", "") }
            },
        )
    }
    deletingNodesImpact?.let { ids ->
        val count = trPlural(R.plurals.server_count, ids.size)
        PolicyImpactDialog(
            catalog = catalog,
            title = if (remote) tr(R.string.hide, count) else tr(R.string.delete_2, count),
            baseMessage = remember(catalog, ids) { routedApps(if (remote) tr(R.string.they_stay_hidden_after_refreshes_show) else tr(R.string.they_are_removed_from, source.string("name")), catalog, ids) },
            confirmLabel = if (remote) tr(R.string.hide_2) else tr(R.string.delete),
            destructive = !remote,
            mutations = ids.map { nid -> obj("kind" to if (remote) "hideServer" else "deleteServer", "server" to obj("subscriptionId" to id, "nodeId" to nid)) },
            excludedRefs = ids.mapTo(HashSet()) { id to it },
            busy = busy,
            activity = activity,
            onDismiss = { deletingNodesImpact = null },
            onProceed = { resolution, replacement ->
                deletingNodesImpact = null
                val args = obj("ids" to JSONArray(ids), "expectedRevision" to catalog.revision).apply {
                    if (resolution != null) put("policyResolution", resolution)
                    if (replacement != null) put("replacementServer", replacement)
                }
                activity.run("deleteNodes", args) { selecting = false; chosen = emptyList() }
            },
        )
    }
}

internal fun nameValidationErrorRes(text: String): Int? = when (Repository.nameProblem(text)) {
    "empty" -> R.string.enter_a_name
    "too_long" -> R.string.name_too_long
    "control" -> R.string.name_contains_invalid_characters
    else -> null
}

private fun nameValidationError(text: String): String? = nameValidationErrorRes(text)?.let(::tr)

@Composable private fun RenameSourceDialog(source: JSONObject, activity: MainActivity, busy: Boolean, dismiss: () -> Unit) {
    val id = source.string("id")
    var name by rememberSaveable { mutableStateOf(source.string("name")) }
    var error by rememberSaveable { mutableStateOf<String?>(null) }
    AlertDialog(onDismissRequest = { if (!busy) dismiss() }, title = { Text(tr(R.string.rename_subscription)) }, text = {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedTextField(
                name,
                { typed ->
                    val cleaned = Repository.singleLineName(typed)
                    name = cleaned
                    val problem = nameValidationError(cleaned)
                    error = if (cleaned.trim().isEmpty()) error?.let { problem } else problem
                },
                label = { Text(tr(R.string.name)) },
                singleLine = true,
                isError = error != null,
                supportingText = error?.let { { Text(it) } },
                modifier = Modifier.fillMaxWidth().testTag("rename-source-field"),
            )
            if (source.has("url") && source.has("manualName")) TextButton({ dismiss(); activity.run("renameSource", obj("id" to id, "name" to "")) }, enabled = !busy) { Text(tr(R.string.use_provider_name)) }
        }
    }, confirmButton = {
        TextButton({
            val problem = nameValidationError(name)
            if (problem != null) error = problem
            else { dismiss(); activity.run("renameSource", obj("id" to id, "name" to name.trim())) }
        }, enabled = !busy) { Text(tr(R.string.save)) }
    }, dismissButton = { TextButton(dismiss, enabled = !busy) { Text(tr(R.string.cancel)) } })
}

// Touch and hold on a subscription, on Subscriptions and on Home: the actions of its page.
@Composable private fun SourceMenu(catalog: Catalog, source: JSONObject, activity: MainActivity, busy: Boolean, open: Boolean, dnsTunnels: Set<String>, dismiss: () -> Unit) {
    val id = source.string("id")
    val remote = source.has("url")
    val pinned = source.optBoolean("pinned")
    var renaming by rememberSaveable { mutableStateOf(false) }
    var sharing by rememberSaveable { mutableStateOf(false) }
    var deleting by rememberSaveable { mutableStateOf(false) }
    AppMenu(open, dismiss, Modifier.testTag("source-menu")) {
        if (remote) DropdownMenuItem({ Text(tr(R.string.refresh_2)) }, { dismiss(); activity.run("refresh", obj("id" to id)) }, enabled = !busy)
        DropdownMenuItem({ Text(tr(if (pinned) R.string.unpin else R.string.pin)) }, { dismiss(); activity.run("pinSource", obj("id" to id, "value" to !pinned)) }, enabled = !busy)
        DropdownMenuItem({ Text(tr(R.string.rename)) }, { dismiss(); renaming = true }, enabled = !busy)
        DropdownMenuItem({ Text(tr(R.string.share)) }, { dismiss(); if (remote) activity.run("share", obj("id" to id, "subscription" to true)) { activity.interaction.share = it.put("kind", "subscription") } else sharing = true }, enabled = !busy)
        DropdownMenuItem({ Text(tr(if (remote) R.string.delete_subscription else R.string.delete_group), color = if (busy) Color.Unspecified else MaterialTheme.colorScheme.error) }, { dismiss(); deleting = true }, enabled = !busy)
    }
    if (renaming) RenameSourceDialog(source, activity, busy) { renaming = false }
    if (sharing) ShareServersSheet(catalog, source, activity, busy, dnsTunnels) { sharing = false }
    if (deleting) {
        if (catalog.hasPolicyState) {
            val allNodes = source.objects("nodes") + source.objects("hiddenNodes")
            PolicyImpactDialog(
                catalog = catalog,
                title = tr(if (remote) R.string.delete_this_subscription_and_its_servers else R.string.delete_this_group_and_its_servers),
                baseMessage = remember(catalog, source) { routedApps(tr(R.string.if_it_contains_the_selected_server), catalog, source.objects("nodes").map { it.string("id") }) },
                confirmLabel = tr(R.string.delete),
                destructive = true,
                mutations = listOf(obj("kind" to "removeSubscription", "subscriptionId" to id)),
                excludedRefs = allNodes.mapTo(HashSet()) { id to it.string("id") },
                busy = busy,
                activity = activity,
                onDismiss = { deleting = false },
                onProceed = { resolution, replacement ->
                    deleting = false
                    val args = obj("id" to id, "expectedRevision" to catalog.revision).apply {
                        if (resolution != null) put("policyResolution", resolution)
                        if (replacement != null) put("replacementServer", replacement)
                    }
                    activity.run("deleteSource", args)
                },
            )
        } else AlertDialog(onDismissRequest = { deleting = false }, title = { Text(tr(if (remote) R.string.delete_this_subscription_and_its_servers else R.string.delete_this_group_and_its_servers)) },
            text = { Text(remember(catalog, source) { routedApps(tr(R.string.if_it_contains_the_selected_server), catalog, source.objects("nodes").map { it.string("id") }) }) },
            confirmButton = { TextButton({ deleting = false; activity.run("deleteSource", obj("id" to id)) },
                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text(tr(R.string.delete)) } },
            dismissButton = { TextButton({ deleting = false }) { Text(tr(R.string.cancel)) } })
    }
}

/** Explanation shown in ShareServersSheet when some servers in [source] are omitted from [linkableIds]; null when none are omitted. */
internal fun shareServersNotice(source: JSONObject, linkableIds: Set<String>): Int? {
    val omitted = source.objects("nodes").filter { it.string("id") !in linkableIds }
    if (omitted.isEmpty()) return null
    val sharingDisabled = source.mapObject("metadata").optBoolean("hideURL") || omitted.all { it.optBoolean("hideURL") }
    return if (sharingDisabled) R.string.the_provider_disabled_sharing_for_this else R.string.profiles_with_several_outbounds_are_shared
}

// A local group has no subscription link, so it shares the links of the servers chosen here.
@OptIn(ExperimentalMaterial3Api::class)
@Composable private fun ShareServersSheet(catalog: Catalog, source: JSONObject, activity: MainActivity, busy: Boolean, dnsTunnels: Set<String>, dismiss: () -> Unit) {
    val allNodes = source.objects("nodes")
    val linkable = remember(catalog, source) { catalog.linkableIds(allNodes) }
    val nodes = allNodes.filter { it.string("id") in linkable }
    val notice = shareServersNotice(source, linkable)
    var chosen by rememberSaveable(source.string("id")) { mutableStateOf(nodes.map { it.string("id") }) }
    val ids = nodes.map { it.string("id") }.filter { it in chosen }
    ModalBottomSheet(onDismissRequest = dismiss, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        Column(Modifier.fillMaxWidth().padding(start = 24.dp, end = 24.dp, bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(tr(R.string.share_servers), style = MaterialTheme.typography.headlineSmall)
                // Only says why some servers are missing from the list.
                if (notice != null) Text(tr(notice).trim(),
                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                nodes.forEach { node ->
                    val nodeId = node.string("id")
                    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).toggleable(nodeId in chosen, role = Role.Checkbox) { chosen = if (it) chosen + nodeId else chosen - nodeId },
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                        Checkbox(nodeId in chosen, null)
                        Text(node.string("name"), Modifier.weight(1f))
                        ServerProtocol(node, dnsTunnel = nodeId in dnsTunnels)
                    }
                }
            }
            Button({ activity.run("shareLinks", obj("ids" to JSONArray(ids))) { dismiss(); activity.interaction.share = it.put("kind", if (ids.size == 1) "server" else "servers") } },
                enabled = !busy && ids.isNotEmpty(), modifier = Modifier.fillMaxWidth().navigationBarsPadding().heightIn(min = 48.dp), colors = accentButtonColors()) {
                Text(trPlural(R.plurals.share_links, ids.size))
            }
        }
    }
}

@Composable private fun NodeScreen(catalog: Catalog, id: String, activity: MainActivity, state: AppState, navigate: (String, String) -> Unit, done: () -> Unit, confirm: (String, String, String, Boolean, () -> Unit) -> Unit) {
    val node = catalog.nodes.firstOrNull { it.string("id") == id }
    if (node == null) { EmptyDetail(); return }
    val telegram = node.string("format") == "telegram"
    val source = catalog.sourceFor(id)
    val sourceId = source.string("id")
    // A provider's server is hidden, so that its refresh keeps it out.
    val remote = source.has("url")
    val canDelete = catalog.selected != id && source.objects("nodes").size > 1
    var deletingNodeImpact by rememberSaveable(id) { mutableStateOf(false) }
    SettingsColumn {
        SettingsGroup {
            SettingsText(tr(R.string.name), node.string("name"), enabled = !state.busy, label = tr(R.string.name), dialogTitle = tr(R.string.rename_server), confirm = tr(R.string.save),
                sanitize = Repository::singleLineName, validate = ::nameValidationError) { activity.run("renameNode", obj("id" to id, "name" to it.trim())) }
            SettingsTile(tr(R.string.protocol), (listOf(protocolParts(node).first().uppercase()) + transportParts(node, if (id in state.dnsTunnels) tr(R.string.dns_tunnel) else null))
                .filter(String::isNotEmpty).joinToString(" · "))
            if (node.has("lastSuccessAt")) SettingsTile(tr(R.string.last_connected_title), date(node.optDouble("lastSuccessAt")))
        }
        if (telegram) Button({ activity.openURL(node.mapObject("config").string("url"), true) }, Modifier.fillMaxWidth().heightIn(min = 48.dp), colors = accentButtonColors()) { Text(tr(R.string.open_in_telegram)) }
        else if (catalog.selected == id) Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).semantics(mergeDescendants = true) {}, horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally), verticalAlignment = Alignment.CenterVertically) {
            RouteIcon("check", color = MaterialTheme.colorScheme.primary)
            Text(tr(R.string.selected), style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        }
        else Button({ activity.run("select", obj("id" to id)) { done() } }, Modifier.fillMaxWidth().heightIn(min = 48.dp), enabled = !state.busy, colors = accentButtonColors()) { Text(tr(R.string.use_server)) }
        SettingsGroup {
            SettingsSwitch(tr(R.string.favorite), node.optBoolean("favorite")) { activity.run("favorite", obj("id" to id, "value" to it)) }
            if (!telegram) {
                SettingsChoice(tr(R.string.ip_preference), node.string("ipPreference", "inherit"), listOf("inherit", "automatic", "ipv4", "ipv6"), listOf(tr(R.string.use_app_default), tr(R.string.automatic), "IPv4", "IPv6")) { activity.run("nodeIP", obj("id" to id, "value" to it)) }
                node.mapObject("config").objects("elarniGroups").forEach { group -> SettingsChoice(group.string("name"), group.string("selected"), group.strings("options")) { activity.run("group", obj("id" to id, "group" to group.string("name"), "choice" to it)) } }
                ActionTile(tr(R.string.test_server), "ping", enabled = !state.busy) { activity.testServers(listOf(id)) }
                ActionTile(tr(R.string.check_exit), "dns", enabled = !state.busy, below = state.exits[id]?.let { exit -> { ExitLine(node, exit, remember { ServerLocations(activity) }) } }) { activity.checkExit(id) }
            }
        }
        SettingsGroup {
            ActionTile(tr(R.string.share), "share", enabled = !state.busy) { activity.run("share", obj("id" to id)) { activity.interaction.share = it.put("kind", "server") } }
            // Shown and refused as sharing is: not offered where the provider hides it, and refused until a refresh says whether it does.
            val refusal = catalog.configRefusal(id)
            if (refusal == null || refusal == "sharing_refresh_required") SettingsTile(tr(R.string.configuration), enabled = !state.busy) {
                if (refusal == null) navigate("nodeConfig", id) else activity.repository.report(AppFailure(refusal))
            }
            if (canDelete) ActionTile(if (remote) tr(R.string.hide_server_2) else tr(R.string.delete_server_2), if (remote) "hide" else "trash", enabled = !state.busy, destructive = true) {
                if (catalog.hasPolicyState) deletingNodeImpact = true
                else if (remote) confirm(tr(R.string.hide_server), routedApps(tr(R.string.stays_hidden_after_refreshes_show_it, node.string("name")), catalog, listOf(id)), tr(R.string.hide_2), false) { activity.run("deleteNode", obj("id" to id)) { navigate("", "") } }
                else confirm(tr(R.string.delete_server), routedApps(tr(R.string.delete_2, node.string("name")), catalog, listOf(id)), tr(R.string.delete), true) { activity.run("deleteNode", obj("id" to id)) { navigate("", "") } }
            }
        }
    }
    if (deletingNodeImpact) {
        PolicyImpactDialog(
            catalog = catalog,
            title = if (remote) tr(R.string.hide_server) else tr(R.string.delete_server),
            baseMessage = remember(catalog, id) {
                routedApps(if (remote) tr(R.string.stays_hidden_after_refreshes_show_it, node.string("name")) else tr(R.string.delete_2, node.string("name")), catalog, listOf(id))
            },
            confirmLabel = if (remote) tr(R.string.hide_2) else tr(R.string.delete),
            destructive = !remote,
            mutations = listOf(obj("kind" to if (remote) "hideServer" else "deleteServer", "server" to obj("subscriptionId" to sourceId, "nodeId" to id))),
            excludedRefs = setOf(sourceId to id),
            busy = state.busy,
            activity = activity,
            onDismiss = { deletingNodeImpact = false },
            onProceed = { resolution, replacement ->
                deletingNodeImpact = false
                val args = obj("id" to id, "expectedRevision" to catalog.revision).apply {
                    if (resolution != null) put("policyResolution", resolution)
                    if (replacement != null) put("replacementServer", replacement)
                }
                activity.run("deleteNode", args) { navigate("", "") }
            },
        )
    }
}

@Composable private fun RoutingDetailScreen(catalog: Catalog, state: AppState, id: String, busy: Boolean, activity: MainActivity,
    navigate: (String, String) -> Unit, confirm: (String, String, () -> Unit) -> Unit) {
    val route = catalog.routes.firstOrNull { it.string("id") == id }
    if (route == null) { EmptyDetail(); return }
    var reset by remember { mutableStateOf(false) }
    var resetRemovedBindings by remember { mutableIntStateOf(0) }
    var assign by remember { mutableStateOf(false) }
    var exportAction by rememberSaveable(id) { mutableStateOf<String?>(null) }
    val assigned = catalog.sources.filter { catalog.assignments.string(it.string("id")) == id }
    val provider = route.string("providerSubscriptionId")
    val profileOn = route.optBoolean("enabled", true)
    val detailModifier = Modifier.alpha(if (profileOn) 1f else 0.55f)
    val policyHealth = remember(catalog) { PolicyRouting.summarizePolicyHealth(catalog) }
    val hasLocalPolicy = route.optJSONObject("policy") != null
    SettingsColumn {
        if (state.usingPreviousConfig || policyHealth.hasIssues) {
            PolicyRepairBanner(state.usingPreviousConfig, policyHealth.affectedCount.coerceAtLeast(1)) { navigate("policyRepair", "") }
        }
        SettingsGroup {
            SettingsSwitch(tr(R.string.profile_on), profileOn, enabled = !busy) { activity.run("enableRouting", obj("id" to id, "value" to it)) }
            if (provider.isNotEmpty()) SettingsTile(tr(R.string.provider), (catalog.sources.firstOrNull { it.string("id") == provider }?.string("name") ?: tr(R.string.unavailable)) + if (route.optBoolean("edited")) " · " + tr(R.string.local_override) else "")
        }
        SettingsGroup(modifier = detailModifier) {
            SettingsTile(tr(R.string.edit_routing_and_dns), icon = "settings", enabled = !busy) { navigate("route", id) }
            if (catalog.policyGroups.isNotEmpty() || hasLocalPolicy) {
                SettingsTile(tr(R.string.policy_server_groups), trPlural(R.plurals.policy_group_count, catalog.policyGroups.size, catalog.policyGroups.size), icon = "routing", enabled = !busy) { navigate("policyGroups", "") }
            }
            SettingsTile(tr(R.string.edit_json), icon = "code", enabled = !busy) { navigate("routeJSON", id) }
            ActionTile(tr(R.string.share_routing_profile), "share", enabled = !busy, modifier = Modifier.testTag("routing-detail-share")) { exportAction = "share" }
            ActionTile(tr(R.string.policy_copy_portable_json), "copy", enabled = !busy, modifier = Modifier.testTag("routing-detail-copy")) { exportAction = "copy" }
            ActionTile(tr(R.string.policy_share_qr_code), "image", enabled = !busy, modifier = Modifier.testTag("routing-detail-qr")) { exportAction = "qr" }
            ActionTile(tr(R.string.duplicate), "copy", enabled = !busy) { activity.run("duplicateRouting", obj("id" to id)) }
            ActionTile(tr(R.string.export_json), "export", enabled = !busy, modifier = Modifier.testTag("routing-detail-export")) { exportAction = "save" }
        }
        SettingsGroup(tr(R.string.assignments), modifier = detailModifier) {
            Box {
                SettingsTile(tr(R.string.assign_to_subscription), when { catalog.sources.isEmpty() -> tr(R.string.no_subscriptions); assigned.isEmpty() -> tr(R.string.not_assigned); else -> tr(R.string.assigned_to, assigned.joinToString { it.string("name") }) },
                    // The menu assigns and unassigns (#348), so it stays open while every subscription uses this profile.
                    enabled = !busy && catalog.sources.isNotEmpty()) { assign = true }
                AppMenu(assign, { assign = false }) {
                    catalog.sources.forEach { source ->
                        val sourceId = source.string("id")
                        val assignedRouteId = catalog.assignments.string(sourceId)
                        val isAssigned = assignedRouteId == id
                        DropdownMenuItem(
                            text = { Text(source.string("name")) },
                            onClick = {
                                assign = false
                                activity.run("assignRouting", obj("id" to sourceId, "routeId" to toggledRouteAssignment(assignedRouteId, id)))
                            },
                            enabled = !busy,
                            trailingIcon = if (isAssigned) {{ RouteIcon("check") }} else null,
                            colors = checkedItemColors(),
                        )
                    }
                }
            }
        }
        SettingsGroup(tr(R.string.routing_data), route.strings("skippedGeodata").takeIf { it.isNotEmpty() }?.let { tr(R.string.direct_block_and_domestic_dns_rules, it.joinToString(", ")) }.orEmpty(), modifier = detailModifier) {
            val geoStatus = route.string("geofileStatus")
            SettingsTile(tr(R.string.status), geofileStatusRes(geoStatus)?.let(::tr) ?: geoStatus)
            if (!route.isNull("geofileError")) SettingsTile(errorMessage(route.string("geofileError")), titleColor = MaterialTheme.colorScheme.error)
            route.objects("geofiles").forEach { file ->
                SettingsTile(file.string("name", tr(R.string.file)), listOfNotNull(file.string("source", tr(R.string.not_configured)), if (file.has("bytes")) bytes(file.optLong("bytes")) else null, if (file.has("updatedAt")) date(file.optDouble("updatedAt")) else tr(R.string.never)).joinToString("\n"),
                    trailing = { IconButton({ activity.run("refreshGeofiles", obj("id" to id, "kind" to file.string("name"))) }, enabled = !busy, colors = actionIconColors()) { RouteIcon("refresh", tr(R.string.refresh_2_2, file.string("name", "file"))) } })
            }
            ActionTile(tr(R.string.refresh_all_routing_data), "refresh", enabled = !busy) { activity.run("refreshGeofiles", obj("id" to id)) }
        }
        val sources = route.mapObject("profile").objects("ManagedSources")
        if (sources.isNotEmpty()) SettingsGroup(tr(R.string.managed_domain_lists), modifier = detailModifier) {
            if (!route.isNull("managedError")) SettingsTile(errorMessage(route.string("managedError")), titleColor = MaterialTheme.colorScheme.error)
            sources.forEach { source ->
                val host = android.net.Uri.parse(source.string("url")).host ?: tr(R.string.domain_list)
                val destination = when (source.string("destination")) { "block" -> tr(R.string.block_word); "direct" -> tr(R.string.direct_word); "proxy" -> tr(R.string.proxy_word); "dns" -> tr(R.string.direct_dns_word); else -> source.string("destination").replaceFirstChar { it.uppercase() } }
                SettingsTile(host, "$destination · ${if (source.string("matchMode") == "exact") tr(R.string.exact_domains_label) else tr(R.string.including_subdomains)}",
                    trailing = { IconButton({ activity.run("refreshManaged", obj("id" to id, "sourceId" to source.string("id"))) }, enabled = !busy, colors = actionIconColors()) { RouteIcon("refresh", tr(R.string.refresh_2_2, host)) } })
            }
            ActionTile(tr(R.string.refresh_lists), "refresh", enabled = !busy) { activity.run("refreshManaged", obj("id" to id)) }
        }
        SettingsGroup {
            if (provider.isNotEmpty() || route.optBoolean("edited")) ActionTile(if (provider.isNotEmpty()) tr(R.string.reset_to_subscription_version) else tr(R.string.reset_to_original), "reset", enabled = !busy, destructive = true) {
                resetRemovedBindings = route.optJSONObject("policy")?.objects("rules")?.count {
                    it.optJSONObject("target")?.string("kind") in setOf("server", "group", "unavailable")
                } ?: 0
                reset = true
            }
            ActionTile(tr(R.string.delete_routing_profile), "trash", enabled = !busy, destructive = true) { confirm(tr(R.string.delete_this_routing_profile), tr(R.string.subscriptions_using_it_return_to_their)) { activity.run("deleteRouting", obj("id" to id)) { navigate("", "") } } }
        }
    }
    exportAction?.let { action ->
        SafeRoutingExportDialog(id, action, busy, activity) { exportAction = null }
    }
    if (reset) AlertDialog(onDismissRequest = { reset = false }, title = { Text(tr(R.string.reset_routing_profile)) }, text = {
        Text(if (resetRemovedBindings > 0) {
            "${tr(R.string.this_discards_your_local_edits_and)} ${trPlural(R.plurals.policy_reset_removes_bindings, resetRemovedBindings, resetRemovedBindings)}"
        } else tr(R.string.this_discards_your_local_edits_and))
    },
        confirmButton = { TextButton({ reset = false; activity.run("resetRouting", obj("id" to id)) },
            colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text(tr(R.string.reset)) } },
        dismissButton = { TextButton({ reset = false }) { Text(tr(R.string.cancel)) } })
}

@Composable private fun SettingsScreen(catalog: Catalog, activity: MainActivity, navigate: (String, String) -> Unit) {
    LazyColumn(state = tabListState(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 32.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { SettingsGroup(tr(R.string.preferences)) {
            SettingsTile(Settings.sectionTitle("General"), icon = "settings") { navigate("settingsEditor", "General") }
            SettingsTile(Settings.sectionTitle("Appearance"), icon = "appearance") { navigate("settingsEditor", "Appearance") }
        } }
        item { SettingsGroup(tr(R.string.network)) {
            listOf("Connection", "DNS", "Apps & routes", "Advanced", "Server tests").forEach { section ->
                SettingsTile(Settings.sectionTitle(section), icon = when (section) { "DNS" -> "dns"; "Apps & routes" -> "routing"; "Connection" -> "power"; "Server tests" -> "ping"; "Advanced" -> "code"; else -> "settings" }) { navigate("settingsEditor", section) }
            }
        } }
        item { SettingsGroup(tr(R.string.support)) {
            SettingsTile(tr(R.string.backup_and_repair), icon = "lock") { navigate("backupSupport", "") }
            SettingsTile(tr(R.string.system_info), icon = "info") { navigate("systemInfo", "") }
            SettingsTile(tr(R.string.route_table), icon = "table") { navigate("routeTable", "") }
        } }
    }
}

// The reset stops a running tunnel, so it waits until the connection is down.
internal fun resetConnectionAllowed(connection: String, busy: Boolean) = !busy && connection !in listOf("connected", "connecting", "paused", "disconnecting")

@Composable private fun ResetConnectionTile(state: AppState, activity: MainActivity, summary: String = "") {
    var confirm by rememberSaveable { mutableStateOf(false) }
    ActionTile(tr(R.string.reset_connection), "reset", summary, enabled = resetConnectionAllowed(state.controlConnection, state.busy), destructive = true) { confirm = true }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false }, title = { Text(tr(R.string.reset_connection_2)) },
        text = { Text(tr(R.string.automatic_recovery_will_stop_your_saved)) },
        confirmButton = { TextButton({ confirm = false; activity.run("repair") { activity.interaction.notice = tr(R.string.connection_reset_tap_connect_when_you) } },
            colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text(tr(R.string.reset)) } },
        dismissButton = { TextButton({ confirm = false }) { Text(tr(R.string.cancel)) } })
}

@Composable private fun BackupSupportScreen(state: AppState, activity: MainActivity, navigate: (String, String) -> Unit) {
    val active = state.controlConnection in listOf("connected", "connecting", "paused", "disconnecting")
    SettingsColumn {
        SettingsGroup(tr(R.string.encrypted_backup), tr(R.string.backups_contain_subscriptions_servers_and_routing)) {
            SettingsTile(tr(R.string.create_encrypted_backup), enabled = !state.busy) { navigate("backup", "") }
            SettingsTile(tr(R.string.restore_backup), tr(R.string.replaces_the_catalog_disables_automatic_recovery), enabled = !state.busy && !active) { activity.pick("restore") }
        }
        SettingsGroup(tr(R.string.connection_repair)) {
            ResetConnectionTile(state, activity, tr(R.string.stops_automatic_recovery_and_clears_the))
            SettingsTile(tr(R.string.troubleshooting)) { navigate("diagnostics", "") }
            SettingsTile(tr(R.string.logs), tr(R.string.the_core_s_own_messages_with)) { navigate("logs", "") }
            ActionTile(tr(R.string.export_diagnostics), "export", enabled = !state.busy) { activity.run("diagnostics") { activity.save(it.getString("text"), "elarni-diagnostics.json") } }
        }
    }
}

private val noticeItem = Regex("""([-*]|\d+\.|\(?[a-z0-9]{1,3}\))\s.*""")
private val noticeColumns = Regex("""(?<![.!?:;)"'])\s{2,}""")

/**
 * Licence files are wrapped by hand at about 70 letters. A paragraph of such prose becomes one line; headings, lists,
 * tables and short lines stay as they are written.
 */
internal fun noticeParagraphs(text: String): List<String> = text.replace("\r\n", "\n")
    .split(Regex("\n[ \t]*\n+"))
    .map { it.trim('\n') }
    .filter { it.isNotBlank() }
    .map { paragraph ->
        val lines = paragraph.split('\n')
        val texts = lines.map { it.trim() }
        val indents = lines.map { line -> line.length - line.trimStart().length }
        val prose = lines.size > 1 && texts.none { it.isEmpty() || noticeColumns.containsMatchIn(it) } &&
            texts[0][0] !in "|#" && texts.drop(1).none { it[0] in "-*|#" } && texts.dropLast(1).all { it.length >= 40 } &&
            // Later lines sit deeper than the first in one list item. A centred heading has them deeper too, and stays.
            indents.drop(1).distinct().size == 1 && (indents[1] <= indents[0] || noticeItem.matches(texts[0]))
        if (prose) texts.joinToString(" ") else paragraph
    }

@Composable private fun NoticesScreen(activity: MainActivity) {
    val documents = listOf("NOTICE" to "Elarni", "LICENSE" to tr(R.string.gpl_license), "THIRD_PARTY_NOTICES" to tr(R.string.shared_components), "OPEN_SOURCE_NOTICES" to tr(R.string.android_components))
    var selected by rememberSaveable { mutableStateOf("NOTICE") }
    var paragraphs by remember { mutableStateOf<List<String>>(emptyList()) }
    LaunchedEffect(selected) {
        paragraphs = emptyList()
        paragraphs = withContext(Dispatchers.IO) {
            runCatching { noticeParagraphs(activity.assets.open(selected).bufferedReader().use { it.readText() }) }
                .getOrElse { listOf(tr(R.string.the_license_document_could_not_be)) }
        }
    }
    LazyColumn(contentPadding = PaddingValues(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        item { FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            documents.forEach { (file, label) -> FilterChip(selected == file, { selected = file }, label = { Text(label) }) }
        } }
        items(paragraphs) { paragraph -> SelectionContainer { Text(paragraph, style = MaterialTheme.typography.bodySmall) } }
    }
}

@Composable internal fun SecureWindow(activity: MainActivity) {
    DisposableEffect(activity) {
        activity.acquireSecureWindow()
        onDispose { activity.releaseSecureWindow() }
    }
}

@Composable private fun ShareDialog(result: JSONObject, activity: MainActivity, dismiss: () -> Unit) {
    SecureWindow(activity)
    val png = result.string("png")
    val bitmap = remember(png) { if (png.isEmpty()) null else runCatching { val bytes = Base64.decode(png, Base64.DEFAULT); BitmapFactory.decodeByteArray(bytes, 0, bytes.size).asImageBitmap() }.getOrNull() }
    val kind = result.string("kind")
    val isRouting = kind == "routing"
    val titleRes = when (kind) {
        "subscription" -> R.string.share_subscription
        "servers" -> R.string.share_servers
        "routing" -> R.string.share_routing_profile
        else -> R.string.share_server
    }
    AlertDialog(onDismissRequest = dismiss, title = { Text(tr(titleRes)) }, text = {
        val dialogView = LocalView.current
        DisposableEffect(dialogView) {
            val dialogWindow = (dialogView.parent as? DialogWindowProvider)?.window
            dialogWindow?.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
            onDispose { dialogWindow?.clearFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE) }
        }
        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(tr(if (isRouting) R.string.policy_share_routing_qr_note else R.string.anyone_with_this_profile_can_use))
        if (bitmap != null) Image(bitmap, tr(R.string.connection_qr_code), Modifier.fillMaxWidth().aspectRatio(1f)) else Text(tr(R.string.this_profile_is_too_large_for))
        TextButton({ activity.copy(result.getString("text"), sensitive = !isRouting) }) { Text(tr(R.string.copy_profile)) }
        TextButton({ activity.save(result.getString("text"), if (isRouting) "elarni-routing.json" else "elarni-profile.txt") }) { Text(tr(R.string.save_profile_file)) }
        if (bitmap != null) TextButton({ activity.shareQR(png) }) { Text(tr(R.string.share_qr_image)) }
    } }, confirmButton = { TextButton({ activity.shareText(result.getString("text")) }) { Text(tr(R.string.share_text)) } }, dismissButton = { TextButton(dismiss) { Text(tr(R.string.done)) } })
}

@Composable fun EmptyDetail() { Text(tr(R.string.item_no_longer_in_catalog), Modifier.padding(24.dp)) }
@Composable fun rememberClock(): State<Double> {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    // Ticks only while the app shows; back in view, it first catches up on a tick it missed.
    return produceState(now(), lifecycle) { lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) { while (true) { delay(((value + 30 - now()) * 1000).toLong().coerceIn(0, 30_000)); value = now() } } }
}
fun pingFresh(node: JSONObject, result: JSONObject, time: Double) = result.string("configurationRevision") == node.string("configurationRevision", node.string("id")) && time - result.optDouble("timestamp", 0.0) in 0.0..300.0
// Failures of a test that did not run against the server: another test or no connection, a test method or profile
// it does not support, a cancel, and settings, asset and storage checks. So is every "probe_" code, the core's scheduler's.
private val pingNotRun = setOf("not_connected", "unsupported_ping_method", "unsupported_profile", "per_app_target_missing", "per_app_target_chained", "assets_unavailable",
    "cancelled", "not_found", "input_too_large")
/** A failed test that no check could run for ([Engine.uncheckable]): the server's state is unknown, not failed. */
internal fun pingUncheckable(result: JSONObject) = result.string("status") == "failed" && result.optBoolean("uncheckable")
/** What an exit check's line says when it did not succeed: one refused because no check can verify the server
 *  ([pingUncheckable]) did not fail, and says the server cannot be checked. */
internal fun exitFailureRes(exit: JSONObject) = if (pingUncheckable(exit)) R.string.cannot_check else R.string.exit_check_failed
/** Whether Home says the selected server cannot be checked: the VPN is connected, and no check through its core says anything
 *  of that server ([AppState.uncheckable]), so none says whether it carries traffic. */
internal fun connectionUncheckable(connection: String, uncheckable: Boolean) = connection == "connected" && uncheckable
/** The subscriptions whose provider moved them to another host, which Home says until the user hides it. */
internal fun subscriptionMoves(catalog: Catalog) = catalog.sources.filter { it.optJSONObject("moved")?.optBoolean("hidden") == false }
/** What Select unreachable ticks: a current test that failed to reach the server. */
fun pingUnreachable(node: JSONObject, result: JSONObject, time: Double): Boolean {
    if (!pingFresh(node, result, time) || result.string("status") == "success" && result.optLong("latencyMs", -1) >= 0) return false
    val code = result.string("error")
    return code !in pingNotRun && listOf("invalid_", "storage_", "policy_", "probe_").none(code::startsWith)
}
internal fun connectionStatusRes(connection: String): Int? = when (connection) {
    "connected" -> R.string.connected
    "connecting" -> R.string.connecting_2
    "paused" -> R.string.paused
    "disconnecting" -> R.string.disconnecting_2
    "failed" -> R.string.connection_failed
    "disconnected" -> R.string.disconnected
    else -> null
}

/** [uncheckable]: no check can verify the selected server ([AppState.uncheckable]), so the "healthy" a start or switch sets
 *  vouches for nothing; recovery's schedule is its own. */
internal fun recoveryStatusRes(status: String, uncheckable: Boolean = false): Int? = when (status) {
    "disabled" -> R.string.off
    "stopped" -> R.string.recovery_stopped
    "healthy" -> if (uncheckable) R.string.cannot_check else R.string.recovery_healthy
    "retrying" -> R.string.recovery_retrying
    "exhausted" -> R.string.recovery_exhausted
    else -> null
}

internal fun geofileStatusRes(status: String): Int? = when (status) {
    "" -> R.string.not_downloaded
    "ready" -> R.string.geofile_status_ready
    "pending" -> R.string.geofile_status_pending
    "failed" -> R.string.failed
    else -> null
}

internal fun approvalRiskRes(code: String): Int? = when (code) {
    "cleartext_http" -> R.string.risk_cleartext_http
    "loopback_target" -> R.string.risk_loopback_target
    "private_target" -> R.string.risk_private_target
    else -> null
}

internal fun pingScopeRes(protocol: String): Int = when (protocol) {
    "tcp" -> R.string.direct_tcp
    "icmp" -> R.string.direct_icmp
    "activeProxy" -> R.string.active_proxy
    else -> R.string.proxy_scope
}

internal fun serverListEmptyRes(filter: String, search: String, country: String, hasServers: Boolean, hasFavorites: Boolean): Int = when {
    filter == "favorites" && !hasFavorites -> R.string.no_favorites_yet
    !hasServers && filter != "favorites" && search.isEmpty() && country.isEmpty() -> R.string.no_servers
    else -> R.string.no_servers_match_this_filter
}

fun pingScope(result: JSONObject) = tr(pingScopeRes(result.string("protocol")))

@Composable private fun DiagnosticsScreen(page: String, state: AppState, activity: MainActivity, navigate: (String, String) -> Unit, reset: () -> Unit) {
    var info by remember(page) { mutableStateOf<JSONObject?>(null) }
    var loadFailed by remember(page) { mutableStateOf(false) }
    fun refresh() {
        loadFailed = false
        activity.run(if (page == "diagnostics") "read" else page, failed = { loadFailed = true }) { info = it; loadFailed = false }
    }
    LaunchedEffect(page) { refresh() }
    SettingsColumn {
        if (page == "diagnostics") {
            SettingsGroup {
                SettingsTile(tr(R.string.connection_2), connectionStatusRes(state.connection)?.let(::tr) ?: state.connection)
                SettingsTile(tr(R.string.connection_recovery), recoveryStatusRes(state.automationStatus, state.uncheckable)?.let(::tr) ?: state.automationStatus)
                if (state.whitelistMode) SettingsTile(tr(R.string.whitelist_mode_russian_entry_servers_first))
                // As on the error's snackbar: only an unreadable catalog needs it.
                val unreadable = state.error in Repository.unreadable && activity.repository.catalogUnreadable
                // While it stands the error is the latest event's, so the apps it names are the event's; a message names
                // apps by their labels, read once per error rather than at each recomposition.
                val error = remember(state.error, unreadable, state.eventApps) { state.error?.let { errorMessage(it, unreadable, state.eventApps) } }
                error?.let { SettingsTile(it, titleColor = MaterialTheme.colorScheme.error) }
                // The reset stays while the catalog cannot be read, whatever error came since.
                if (activity.repository.catalogUnreadable) SettingsTile(tr(R.string.reset_elarni), enabled = !state.busy, titleColor = MaterialTheme.colorScheme.error, onClick = reset)
                // Storage that was unavailable may open now, whatever error came since; a reset would set aside what it holds,
                // so it comes second, for a Keystore fault that never clears (a key Android's update or reset broke).
                else if (activity.repository.catalogUnavailable) {
                    SettingsTile(tr(R.string.retry), enabled = !state.busy) { activity.repository.scope.launch { activity.repository.retryOpen() } }
                    SettingsTile(tr(R.string.reset_elarni), enabled = !state.busy, titleColor = MaterialTheme.colorScheme.error, onClick = reset)
                }
            }
            val selectedId = remember(state.catalog) { Catalog(state.catalog).selected }
            SettingsGroup {
                ActionTile(tr(R.string.retry_selected_server), "refresh", enabled = !state.busy && selectedId.isNotEmpty()) { activity.connect() }
                ActionTile(tr(R.string.check_selected_server), "ping", enabled = !state.busy && selectedId.isNotEmpty()) { navigate("ping", selectedId) }
                ResetConnectionTile(state, activity)
                ActionTile(tr(R.string.open_android_vpn_settings), "open") { activity.vpnSettings() }
            }
            SettingsGroup(tr(R.string.recent_issues)) {
                if (state.issues.isEmpty()) Text(tr(R.string.no_issues_recorded_in_this_app), Modifier.padding(horizontal = 20.dp, vertical = 12.dp), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                // Each names the apps it named when it was reported.
                val issues = remember(state.issues) { state.issues.map { errorMessage(it.string("code"), apps = it.strings("apps")) to it.optDouble("timestamp") } }
                issues.forEach { (message, time) -> SettingsTile(message, date(time)) }
            }
            SettingsGroup {
                ActionTile(tr(R.string.export_diagnostics), "export", enabled = !state.busy) { activity.run("diagnostics") { activity.save(it.getString("text"), "elarni-diagnostics.json") } }
                SettingsTile(tr(R.string.logs)) { navigate("logs", "") }
            }
            if (BuildConfig.ELARNI_RECORDING) SettingsGroup(tr(R.string.connection_recording), tr(R.string.turn_on_record_connection_diagnostics_in)) {
                SettingsTile(tr(R.string.mark_a_problem_now), enabled = remember(state.catalog) { Catalog(state.catalog).settings.optBoolean("recordDiagnostics") }) { activity.markRecording() }
                SettingsTile(tr(R.string.save_recording_as_zip)) { activity.saveRecording() }
            }
        } else {
            val value = info
            if (value == null) Text(
                tr(if (loadFailed) R.string.could_not_load_try_again else R.string.loading),
                Modifier.padding(horizontal = 20.dp),
                color = if (loadFailed) MaterialTheme.colorScheme.error else Color.Unspecified,
            )
            else if (page == "systemInfo") {
                SettingsGroup { listOf("platform" to tr(R.string.system), "sdk" to tr(R.string.api_level), "device" to tr(R.string.device), "app" to "Elarni", "core" to "Xray", "cores" to tr(R.string.cpu_cores)).forEach { (key, title) -> SettingsTile(title, value.opt(key).toString()) } }
                SettingsGroup {
                    SettingsTile(tr(R.string.vpn_permission), if (value.optBoolean("vpnConsent")) tr(R.string.granted) else tr(R.string.not_granted))
                    SettingsTile(tr(R.string.always_on_vpn), if (value.optBoolean("alwaysOn")) tr(R.string.on) else tr(R.string.off))
                    SettingsTile(tr(R.string.kill_switch), if (value.optBoolean("lockdown")) tr(R.string.on) else tr(R.string.off))
                    SettingsTile(tr(R.string.network), if (value.optBoolean("networkAvailable")) tr(R.string.available) else tr(R.string.unavailable))
                    SettingsTile(tr(R.string.architectures), value.strings("abis").joinToString())
                }
                SettingsGroup {
                    SettingsTile(tr(R.string.troubleshooting)) { navigate("diagnostics", "") }
                    ActionTile(tr(R.string.export_diagnostics), "export", enabled = !state.busy) { activity.run("diagnostics") { activity.save(it.getString("text"), "elarni-diagnostics.json") } }
                    SettingsTile(tr(R.string.licenses_and_notices)) { navigate("notices", "") }
                }
            } else {
                val networks = value.objects("networks")
                if (networks.isEmpty()) SettingsGroup { SettingsTile(tr(R.string.none)) }
                else networks.forEach { network ->
                    SettingsGroup("${network.string("interface")} · ${if (network.optBoolean("vpn")) "VPN" else tr(R.string.physical_network)}") {
                        network.objects("routes").forEach { SettingsTile(it.string("destination") + it.string("gateway").takeIf { address -> address.isNotEmpty() }?.let { address -> tr(R.string.route_via, address) }.orEmpty()) }
                        SettingsTile(tr(R.string.dns_label), network.strings("dns").joinToString().ifEmpty { tr(R.string.none) })
                    }
                }
            }
            SettingsGroup { ActionTile(tr(R.string.refresh_status), "refresh", enabled = !state.busy, onClick = ::refresh) }
        }
    }
}
// The core runs in this process, so the screen reads its redacted lines directly, outside the catalog lock.
@Composable private fun LogsScreen(catalog: Catalog, busy: Boolean, activity: MainActivity) {
    val level = catalog.settings.string("logLevel", "warning")
    var lines by remember { mutableStateOf(listOf<JSONObject>()) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    // Only while the app shows and logging is on: stop polling when level is Off (after reading buffered lines once).
    LaunchedEffect(lifecycle, level) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                val after = lines.lastOrNull()?.optLong("seq") ?: 0
                withContext(Dispatchers.IO) { runCatching { Native.call("readLogs", obj("after" to after)) }.getOrNull() }
                    ?.let { read -> lines = (lines + read.objects("entries")).takeLast(1000) }
                if (level == "none") break
                delay(1000)
            }
        }
    }
    fun text() = (listOf(tr(R.string.elarni_log_level, level)) + lines.map { "${java.time.Instant.ofEpochMilli(it.optLong("time"))} ${it.string("level").uppercase()} ${it.string("text")}" })
        .joinToString("\n")
    val clock = remember { DateFormat.getTimeInstance(DateFormat.MEDIUM) }
    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp).padding(top = 4.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        SettingsGroup(footer = tr(R.string.keys_addresses_host_names_and_user)) {
            SettingsChoice(tr(R.string.level), level, Settings.logLevels, listOf(tr(R.string.off), tr(R.string.error), tr(R.string.warning), tr(R.string.info), tr(R.string.debug)), enabled = !busy) {
                activity.run("settings", obj("settings" to obj("logLevel" to it)))
            }
        }
        Row(Modifier.padding(horizontal = 4.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton({ activity.copy(text()) }, enabled = lines.isNotEmpty()) { Text(tr(R.string.copy)) }
            TextButton({ activity.shareFile("elarni-log.txt", "text/plain", tr(R.string.share_log)) { text().toByteArray(Charsets.UTF_8) } }, enabled = lines.isNotEmpty()) { Text(tr(R.string.share)) }
        }
        if (level == "none") Text(tr(R.string.logging_is_off_choose_a_level), Modifier.padding(horizontal = 8.dp), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        else if (lines.isEmpty()) Text(tr(R.string.no_log_lines_yet_the_core), Modifier.padding(horizontal = 8.dp), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        SelectionContainer(Modifier.weight(1f).padding(horizontal = 8.dp)) {
            LazyColumn(contentPadding = PaddingValues(bottom = 100.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                items(lines.asReversed(), key = { it.optLong("seq") }) { line ->
                    Text("${clock.format(Date(line.optLong("time")))} ${line.string("level").uppercase()} ${line.string("text")}",
                        fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable fun FormColumn(modifier: Modifier = Modifier, bottomPadding: androidx.compose.ui.unit.Dp = 100.dp, content: @Composable ColumnScope.() -> Unit) { Column(modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 24.dp).padding(top = 12.dp, bottom = bottomPadding), verticalArrangement = Arrangement.spacedBy(16.dp), content = content) }
fun bytes(value: Long): String = when { value >= 1024L*1024*1024 -> tr(R.string.size_gb).format(value / (1024.0*1024*1024)); value >= 1024*1024 -> tr(R.string.size_mb).format(value / (1024.0*1024)); value >= 1024 -> tr(R.string.size_kb).format(value / 1024.0); else -> tr(R.string.size_b, value) }
fun date(seconds: Double) = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date((seconds * 1000).toLong()))
// Which interval schedules a subscription, as on desktop and iPhone.
private fun refreshes(source: JSONObject, catalog: Catalog): Pair<String, String> {
    val override = source.mapObject("fetchOptions").string("refreshHours").toIntOrNull()
    val provider = source.mapObject("metadata").optInt("updateIntervalHours")
    return when {
        override != null -> trPlural(R.plurals.every_hours, override) to tr(R.string.your_override_label)
        provider > 0 -> trPlural(R.plurals.every_hours, provider) to tr(R.string.set_by_provider_label)
        else -> trPlural(R.plurals.every_hours, catalog.settings.getInt("subscriptionAutoUpdateHours")) to tr(R.string.app_setting_label)
    }
}

// A failed download's short label, as on desktop and iPhone.
private fun refreshLabel(code: String) = when (code) {
    "fetch_failed" -> tr(R.string.download_failed)
    "dns_failed" -> tr(R.string.address_lookup_failed)
    "provider_unreachable" -> tr(R.string.provider_unreachable)
    "provider_error" -> tr(R.string.provider_error)
    "rate_limited" -> tr(R.string.rate_limited)
    "subscription_denied" -> tr(R.string.access_refused)
    "subscription_unavailable" -> tr(R.string.link_removed)
    "encrypted_feed" -> tr(R.string.encrypted_for_another_app)
    else -> tr(R.string.last_update_failed)
}
/** Failures only the provider can fix, which offer its support link. */
private val providerFaults = setOf("provider_unreachable", "provider_error", "subscription_denied", "subscription_unavailable", "encrypted_feed", "hwid_required", "hwid_limit")
/** A failed download in words that name the provider, so its outages are not reported as app bugs. */
private fun refreshFailure(code: String, provider: String) = when (code) {
    "hwid_required", "hwid_limit" -> tr(R.string.named_provider_device_limit, provider)
    "provider_unreachable" -> tr(R.string.named_provider_unreachable, provider)
    "provider_error" -> tr(R.string.named_provider_error, provider)
    "rate_limited" -> tr(R.string.named_provider_rate_limited, provider)
    "subscription_denied" -> tr(R.string.named_provider_denied, provider)
    "subscription_unavailable" -> tr(R.string.named_provider_link_removed, provider)
    "encrypted_feed" -> tr(R.string.named_provider_encrypted_feed, provider)
    "sharing_disabled" -> tr(R.string.named_provider_sharing_disabled, provider)
    else -> errorMessage(code)
}

/** Apps by their label, or by package name when not installed, in [packages]' order: three, then how many more. */
fun appNames(packages: List<String>): String {
    val manager = ElarniApplication.instance.packageManager
    return PerAppList.fewNames(packages, { name ->
        runCatching { manager.getApplicationLabel(manager.getApplicationInfo(name, 0)).toString() }.getOrNull()?.takeIf(String::isNotBlank) ?: name
    }) { shown, more -> trPlural(R.plurals.names_and_more, more, shown, more) }
}
/** The plural text [id] about [packages]: their count, then their names ([appNames]). */
fun appsText(id: Int, packages: List<String>) = trPlural(id, packages.size, packages.size, appNames(packages))
/** A delete's or hide's question [text], and the apps routed through the servers [ids] that then follow the routing rules.
 *  It reads the package manager: compute it once per catalog, not at each recomposition. */
private fun routedApps(text: String, catalog: Catalog, ids: Collection<String>) =
    Catalog.appsRoutedThrough(catalog.settings, ids).takeIf { it.isNotEmpty() }
        ?.let { "$text ${appsText(if (ids.size > 1) R.plurals.per_app_apps_follow_routing_servers else R.plurals.per_app_apps_follow_routing, it)}" } ?: text

/** Tapping an already-assigned subscription in Profile details unassigns the profile; tapping another assigns it. */
internal fun toggledRouteAssignment(assignedRouteId: String, targetRouteId: String): String =
    if (assignedRouteId == targetRouteId) "" else targetRouteId

/** Single-string resource mapping for [errorMessage], separate from dynamic/plural cases for JVM unit testing. */
internal fun errorMessageRes(code: String, unreadable: Boolean = false): Int? = when (code) {
    "cancelled", "fetch_cancelled", "probe_cancelled" -> R.string.operation_cancelled_your_saved_configuration_is
    "no_selection" -> R.string.select_a_server_before_connecting
    "vpn_consent_required" -> R.string.allow_elarni_to_create_a_vpn
    "vpn_revoked" -> R.string.android_revoked_vpn_access_open_elarni
    "vpn_network_unavailable" -> R.string.android_has_not_made_the_vpn
    "foreground_start_denied" -> R.string.android_could_not_start_the_service
    // A key gone for good comes only from loading the saved catalog; a damaged catalog may also be an edit that was refused.
    "storage_locked" -> R.string.elarni_cannot_read_its_saved_data
    "storage_corrupt" -> if (unreadable) R.string.elarni_cannot_read_its_saved_data else R.string.elarni_could_not_open_or_save_its
    "storage_unavailable" -> R.string.elarni_could_not_open_or_save_its
    "unsupported_profile" -> R.string.this_profile_could_not_be_imported
    "invalid_input" -> R.string.check_the_entered_value_and_try_again
    "invalid_target" -> R.string.check_the_entered_host_or_address
    "not_subscription_url" -> R.string.not_a_subscription_link
    "no_share_link" -> R.string.a_chosen_server_has_no_share
    "unencrypted_server" -> R.string.this_server_has_no_encryption
    "connection_failed" -> R.string.the_connection_could_not_start_check
    "invalid_settings" -> R.string.some_settings_are_invalid_check_port
    "invalid_update_feed" -> R.string.use_an_https_address_for_the
    "invalid_trusted_wifi" -> R.string.use_up_to_64_wi_fi
    "per_app_target_missing" -> R.string.an_app_in_per_app_routing
    "per_app_target_chained", "per_app_target_server_chained" -> R.string.an_app_in_per_app_routing_is
    "per_app_target_unresolved" -> R.string.per_app_target_unresolved
    "per_app_none_installed" -> R.string.none_of_the_apps_chosen_for_the_vpn
    "per_app_lockdown_on" -> R.string.android_s_block_connections_without_vpn
    "per_app_lockdown_off" -> R.string.block_connections_without_vpn_is_off
    "per_app_needs_vpn" -> R.string.per_app_needs_vpn
    "per_app_needs_app" -> R.string.per_app_needs_app
    "per_app_proxy_own_port" -> R.string.per_app_proxy_own_port
    "per_app_too_many" -> R.string.up_to_256_apps_can_be_listed
    "invalid_per_app", "app_unavailable" -> R.string.select_installed_android_apps_and_a
    "invalid_automation" -> R.string.check_the_automation_s_group_selected
    "inbound_credentials_required" -> R.string.save_a_proxy_username_and_password
    "invalid_backup" -> R.string.the_backup_or_password_is_invalid
    "invalid_backup_password" -> R.string.backup_passwords_need_12_to_1024
    "disconnect_first" -> R.string.disconnect_before_restoring_a_backup
    "backup_unsupported" -> R.string.this_catalog_cannot_be_backed_up
    "catalog_limit" -> R.string.elarni_keeps_up_to_1_024
    "sharing_disabled" -> R.string.the_provider_disabled_sharing_for_this
    "sharing_refresh_required" -> R.string.refresh_this_subscription_before_sharing_so
    "approval_expired" -> R.string.this_approval_expired_or_the_catalog
    "input_too_large" -> R.string.the_input_exceeds_the_supported_size
    "invalid_qr_image" -> R.string.no_readable_qr_code_was_found
    "camera_unavailable" -> R.string.no_camera_app_is_available_import
    "file_unavailable" -> R.string.the_file_could_not_be_read
    "picker_unavailable" -> R.string.no_app_on_this_device_can_open
    "system_screen_unavailable" -> R.string.android_on_this_device_cannot_open
    "recording_empty" -> R.string.nothing_is_recorded_yet_turn_on
    "recording_failed" -> R.string.the_recording_could_not_be_updated
    "export_expired" -> R.string.android_restarted_the_app_during_export
    "link_unavailable" -> R.string.no_app_could_open_this_link
    "ping_failed" -> R.string.the_server_test_failed_check_the
    "probe_busy" -> R.string.an_earlier_server_test_is_still
    "unsupported_ping_method" -> R.string.this_transport_does_not_support_that
    "hwid_required", "hwid_limit" -> R.string.the_provider_requires_device_registration_or
    "fetch_failed" -> R.string.the_download_failed_check_this_device
    "dns_failed" -> R.string.the_address_could_not_be_looked
    "provider_unreachable" -> R.string.the_provider_s_server_did_not
    "provider_error" -> R.string.the_provider_s_server_reported_an
    "rate_limited" -> R.string.the_provider_is_limiting_requests_elarni
    "subscription_denied" -> R.string.the_provider_refused_the_request_the
    "subscription_unavailable" -> R.string.the_provider_removed_or_changed_this
    "encrypted_feed" -> R.string.the_provider_encrypted_this_subscription_for
    "not_connected" -> R.string.connect_to_this_server_before_testing
    "assets_unavailable", "invalid_assets", "invalid_geodata" -> R.string.routing_data_is_missing_or_invalid
    PolicyRouting.ERR_POLICY_INVALID -> R.string.policy_error_invalid
    PolicyRouting.ERR_REFERENCE_MISSING -> R.string.policy_error_reference_missing
    PolicyRouting.ERR_IDENTITY_CHANGED -> R.string.policy_error_identity_changed
    PolicyRouting.ERR_TARGET_CHAINED -> R.string.policy_error_target_chained
    PolicyRouting.ERR_TARGET_AMBIGUOUS -> R.string.policy_error_target_ambiguous
    PolicyRouting.ERR_GROUP_CYCLE -> R.string.policy_error_group_cycle
    PolicyRouting.ERR_GROUP_EMPTY -> R.string.policy_error_group_empty
    PolicyRouting.ERR_GROUP_IN_USE -> R.string.policy_error_group_in_use
    PolicyRouting.ERR_MEMBER_UNAVAILABLE -> R.string.policy_error_member_unavailable
    PolicyRouting.ERR_GROUP_IMPORT_DISABLED, PolicyRouting.ERR_STRATEGY_UNSUPPORTED -> R.string.policy_error_strategy_unsupported
    PolicyRouting.ERR_BUDGET_EXCEEDED -> R.string.policy_error_budget_exceeded
    PolicyRouting.ERR_ASSETS_MISSING -> R.string.policy_error_assets_missing
    PolicyRouting.ERR_DNS_CONFLICT -> R.string.policy_error_dns_conflict
    PolicyRouting.ERR_RUNTIME_UNSUPPORTED -> R.string.policy_error_runtime_unsupported
    PolicyRouting.ERR_REVISION_CONFLICT, "revision_conflict" -> R.string.policy_error_revision_conflict
    PolicyRouting.ERR_SESSION_CHANGED -> R.string.policy_error_session_changed
    PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE -> R.string.policy_error_export_not_representable
    else -> null
}

/** [unreadable]: the code is the saved catalog's own, which cannot be read, rather than a refused change's. [apps]: the
 *  apps the failure named when it was reported ([AppFailure.apps]), such as those whose server target has no server;
 *  without them the text names none. It reads the package manager for their names: compute it once per code and apps. */
fun errorMessage(code: String, unreadable: Boolean = false, apps: List<String> = emptyList()): String = when {
    // The code itself names no app: it goes into the issue list and the diagnostics export.
    code == "per_app_target_missing" && apps.isNotEmpty() -> appsText(R.plurals.per_app_target_missing_named, apps)
    code == "per_app_target_chained" && apps.isNotEmpty() -> appsText(R.plurals.per_app_target_chained_named, apps)
    code == "per_app_target_server_chained" && apps.isNotEmpty() -> appsText(R.plurals.per_app_target_server_chained, apps)
    // RoutingAssets appends the missing codes to this code.
    code.startsWith("missing_geodata:") -> tr(R.string.proxy_rules_and_servers_need_codes, code.substringAfter(':').replace(",", ", "))
    else -> errorMessageRes(code, unreadable)?.let(::tr) ?: tr(R.string.the_operation_could_not_finish_check, code)
}
