package com.elarni

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.Image
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

// A settings row with the value and its menu on the trailing edge, like the iPhone's menu pickers.
@Composable fun ChoiceField(title: String, selected: String, choices: List<String>, labels: List<String> = choices, enabled: Boolean = true, change: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    val tint = if (enabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface.copy(alpha = Palette.DISABLED_OPACITY)
    Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).clickable(enabled = enabled, role = Role.DropdownList) { open = true },
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
        Text(title, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge, color = if (enabled) MaterialTheme.colorScheme.onSurface else tint)
        Box {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(labels.getOrNull(choices.indexOf(selected)) ?: selected, Modifier.widthIn(max = 200.dp), style = MaterialTheme.typography.bodyLarge, color = tint, textAlign = TextAlign.End)
                RouteIcon("unfold", color = tint)
            }
            AppMenu(open, { open = false }) { choices.forEachIndexed { index, value -> DropdownMenuItem({ Text(labels.getOrElse(index) { value }) }, { open = false; change(value) }, enabled = enabled, trailingIcon = { if (value == selected) RouteIcon("check") }, colors = checkedItemColors()) } }
        }
    }
}
// Settings pages use Android Settings' grouped look: a tile per row, rounder at each group's ends.
@Composable fun SettingsColumn(modifier: Modifier = Modifier, bottomPadding: androidx.compose.ui.unit.Dp = 100.dp, content: @Composable ColumnScope.() -> Unit) {
    Column(modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(top = 4.dp, bottom = bottomPadding), verticalArrangement = Arrangement.spacedBy(8.dp), content = content)
}
@Composable fun SectionHeading(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier.semantics { heading() }, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}
@Composable fun SettingsGroup(title: String = "", footer: String = "", modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(modifier) {
        if (title.isNotEmpty()) SectionHeading(title, Modifier.padding(start = 20.dp, end = 20.dp, top = 12.dp, bottom = 8.dp))
        // The group's clip rounds only the outer corners of its first and last tiles.
        Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp)), verticalArrangement = Arrangement.spacedBy(2.dp), content = content)
        if (footer.isNotEmpty()) Text(footer, Modifier.padding(start = 20.dp, end = 20.dp, top = 8.dp), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
@Composable fun SettingsTile(title: String, summary: String = "", icon: String = "", enabled: Boolean = true, titleColor: Color = MaterialTheme.colorScheme.onSurface,
    iconColor: Color = MaterialTheme.colorScheme.onSurfaceVariant, modifier: Modifier = Modifier, shape: Shape = RoundedCornerShape(4.dp),
    leading: (@Composable () -> Unit)? = null, trailing: (@Composable () -> Unit)? = null, below: (@Composable () -> Unit)? = null, onClick: (() -> Unit)? = null) {
    val alpha = if (enabled) 1f else Palette.DISABLED_OPACITY
    val text = MaterialTheme.colorScheme.onSurface
    Row(Modifier.fillMaxWidth().clip(shape).background(MaterialTheme.colorScheme.surfaceContainerHigh)
        .then(modifier).then(if (onClick != null) Modifier.clickable(enabled = enabled, role = Role.Button, onClick = onClick) else Modifier)
        .heightIn(min = 56.dp).padding(horizontal = 20.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
        if (leading != null) leading() else if (icon.isNotEmpty()) RouteIcon(icon, color = tileInk(iconColor, enabled, text))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge, color = tileInk(titleColor, enabled, text))
            if (summary.isNotEmpty()) Text(summary, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = alpha))
            below?.invoke()
        }
        trailing?.invoke()
    }
}
/** A tile's own color while it works; a disabled one, an accent or destructive tile too, takes the text color at the
 * palette's disabled opacity, as on the desktop and iPhone. */
internal fun tileInk(color: Color, enabled: Boolean, text: Color): Color = if (enabled) color else text.copy(alpha = Palette.DISABLED_OPACITY)
@Composable fun ActionTile(title: String, icon: String, summary: String = "", enabled: Boolean = true, destructive: Boolean = false,
    modifier: Modifier = Modifier, trailing: (@Composable () -> Unit)? = null, below: (@Composable () -> Unit)? = null, onClick: () -> Unit) {
    val tint = if (destructive) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
    SettingsTile(title, summary, icon, enabled, tint, tint, modifier, trailing = trailing, below = below, onClick = onClick)
}
// A group drawn one lazy-list row at a time: each row rounds only the group's outer corners, as SettingsGroup's clip does.
fun segmentShape(index: Int, count: Int): Shape {
    val top = if (index == 0) 24.dp else 4.dp; val bottom = if (index == count - 1) 24.dp else 4.dp
    return RoundedCornerShape(top, top, bottom, bottom)
}
@Composable fun SettingsSwitch(title: String, checked: Boolean, summary: String = "", enabled: Boolean = true, change: (Boolean) -> Unit) =
    SettingsTile(title, summary, enabled = enabled, modifier = Modifier.toggleable(checked, enabled, Role.Switch, onValueChange = change), trailing = { Switch(checked, null, enabled = enabled, colors = accentSwitchColors()) })
// Like Android's list preferences: the value is the summary and picking one closes the dialog.
@Composable fun SettingsChoice(title: String, selected: String, choices: List<String>, labels: List<String> = choices, enabled: Boolean = true,
    below: (@Composable () -> Unit)? = null, change: (String) -> Unit) {
    var open by rememberSaveable { mutableStateOf(false) }
    SettingsTile(title, labels.getOrNull(choices.indexOf(selected)) ?: selected, enabled = enabled, modifier = Modifier.clickable(enabled = enabled, role = Role.DropdownList) { open = true }, below = below)
    if (open) AlertDialog(onDismissRequest = { open = false }, title = { Text(title) }, confirmButton = {}, dismissButton = { TextButton({ open = false }) { Text(tr(R.string.cancel)) } },
        text = { Column(Modifier.verticalScroll(rememberScrollState()).selectableGroup()) { choices.forEachIndexed { index, value ->
            Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).selectable(value == selected, role = Role.RadioButton) { open = false; change(value) },
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                RadioButton(value == selected, null); Text(labels.getOrElse(index) { value }, style = MaterialTheme.typography.bodyLarge)
            }
        } } })
}
// Like Android's text preferences: the value is the summary and the dialog edits it.
@Composable fun SettingsText(title: String, value: String, summary: String = value, detail: String = "", number: Boolean = false, lines: Int = 1, enabled: Boolean = true, icon: String = "", label: String = "", dialogTitle: String = title, confirm: String = tr(R.string.ok), sanitize: ((String) -> String)? = null, validate: ((String) -> String?)? = null, change: (String) -> Unit) {
    var open by rememberSaveable { mutableStateOf(false) }
    var draft by rememberSaveable(stateSaver = TextFieldValue.Saver) { mutableStateOf(TextFieldValue()) }
    var error by rememberSaveable { mutableStateOf<String?>(null) }
    // The cursor starts after the value, as in Android's EditTextPreference.
    SettingsTile(title, summary.ifEmpty { tr(R.string.not_set) }, icon, enabled) { draft = TextFieldValue(value, TextRange(value.length)); error = null; open = true }
    if (open) {
        val focus = remember { FocusRequester() }
        AlertDialog(onDismissRequest = { open = false }, title = { Text(dialogTitle) },
            text = { Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(draft, { typed ->
                    val next = if (sanitize != null) {
                        val cleaned = sanitize(typed.text)
                        if (cleaned == typed.text) typed
                        else TextFieldValue(cleaned, TextRange(typed.selection.start.coerceIn(0, cleaned.length), typed.selection.end.coerceIn(0, cleaned.length)))
                    } else typed
                    draft = next
                    if (validate != null) {
                        val problem = validate(next.text)
                        error = if (next.text.trim().isEmpty()) error?.let { problem } else problem
                    }
                }, Modifier.fillMaxWidth().focusRequester(focus),
                    label = if (label.isEmpty()) null else {{ Text(label) }}, singleLine = lines == 1, minLines = lines, maxLines = if (lines == 1) 1 else 10,
                    isError = error != null, supportingText = error?.let { { Text(it) } },
                    keyboardOptions = KeyboardOptions(keyboardType = if (number) KeyboardType.Number else KeyboardType.Text, autoCorrectEnabled = false))
                if (detail.isNotEmpty()) Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                // The dialog composes in its own window, so focus is requested from inside it.
                LaunchedEffect(Unit) { focus.requestFocus() }
            } },
            confirmButton = { TextButton({
                val problem = validate?.invoke(draft.text)
                if (problem != null) error = problem
                else { change(draft.text); open = false }
            }) { Text(confirm) } },
            dismissButton = { TextButton({ open = false }) { Text(tr(R.string.cancel)) } })
    }
}

internal fun settingUnitSummary(
    key: String,
    value: String,
    seconds: (String) -> String = { "$it s" },
    megabytes: (String) -> String = { "$it MB" },
    automatic: String = "Automatic",
): String? {
    val trimmed = value.trim()
    val number = trimmed.toIntOrNull()
    return when (key) {
        "probeTimeout", "idleTimeoutSeconds" -> if (number != null) seconds(trimmed) else value
        "memoryLimitMB" -> when {
            number == 0 -> automatic
            number != null -> megabytes(trimmed)
            else -> value
        }
        else -> null
    }
}
/** The trusted Wi-Fi names: the joined network is trusted with one tap, another is typed. Each change is saved at once. */
@Composable fun TrustedWiFiEditor(catalog: Catalog, busy: Boolean, activity: MainActivity) {
    val trusted = catalog.settings.strings("trustedWiFiNetworks")
    var joined by remember { mutableStateOf<String?>(null) }
    // Asked again on return: the answer to a location request changes what Android shows.
    LifecycleResumeEffect(activity.wifiAnswers) { val stop = WiFiRule.watchName(activity) { joined = it }; onPauseOrDispose { stop(); joined = null } }
    fun save(names: List<String>) = activity.runShown("settings", obj("settings" to obj("trustedWiFiNetworks" to JSONArray(names))))
    SettingsColumn {
        joined?.let { name ->
            SettingsGroup(tr(R.string.connected_now)) {
                SettingsTile(name, tr(if (name in trusted) R.string.trusted_the_vpn_stays_as_it else R.string.not_trusted_the_vpn_connects_here), icon = "wifi",
                    trailing = if (name in trusted) null else {{ Button({ save(trusted + name) }, enabled = !busy, colors = accentButtonColors()) { Text(tr(R.string.trust)) } }})
            }
        }
        SettingsGroup(tr(R.string.trusted), footer = tr(R.string.joining_a_trusted_network_leaves)) {
            if (trusted.isEmpty()) SettingsTile(tr(R.string.none_every_wi_fi_network_connects))
            trusted.forEach { name ->
                SettingsTile(name, icon = "wifi", trailing = { IconButton({ save(trusted - name) }, enabled = !busy, colors = actionIconColors()) { RouteIcon("clear", tr(R.string.remove_name, name)) } })
            }
            SettingsText(tr(R.string.add_by_name), "", tr(R.string.for_a_network_that_is_not), detail = tr(R.string.for_a_network_that_is_not), icon = "add", label = tr(R.string.network_name)) { typed ->
                val name = typed.trim()
                if (name.isNotEmpty() && name !in trusted) save(trusted + name)
            }
        }
    }
}
@Composable private fun EditorActions(busy: Boolean, cancel: () -> Unit, save: () -> Unit, label: String, modifier: Modifier = Modifier) {
    Row(modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp, Alignment.End)) {
        TextButton(cancel, enabled = !busy) { Text(tr(R.string.cancel)) }
        Button(save, enabled = !busy, colors = accentButtonColors()) { Text(label) }
    }
}
@Composable internal fun SaveBar(busy: Boolean, cancel: () -> Unit, save: () -> Unit) {
    Surface(color = MaterialTheme.colorScheme.surfaceContainerLow) {
        Column(Modifier.fillMaxWidth()) {
            HorizontalDivider()
            EditorActions(busy, cancel, save, tr(R.string.save), Modifier.padding(horizontal = 24.dp, vertical = 12.dp))
        }
    }
}
@Composable private fun TextField(label: String, value: String, lines: Int = 1, change: (String) -> Unit) {
    OutlinedTextField(value, change, label = { Text(label) }, modifier = Modifier.fillMaxWidth(), minLines = lines, maxLines = if (lines == 1) 1 else 10,
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false))
}
private fun lines(value: String) = value.lines().map(String::trim).filter(String::isNotEmpty).distinct()
@Composable internal fun rememberDraft(activity: MainActivity, key: String, initial: () -> String) = remember(activity.interaction, key) { activity.interaction.draft(key, initial) }

/** How long a flipped switch waits before it saves, so several flipped in a row make one save. Instrumentation shortens it. */
@Volatile var autoApplyMillis = 1000L

/** Leaving the page with unsaved edits saves them first (AppUI's leave); [save] gets the move to make once they are stored. */
@Composable private fun SaveOnLeave(activity: MainActivity, dirty: Boolean, save: (String) -> Unit) {
    val latest by rememberUpdatedState(save)
    DisposableEffect(activity.interaction, dirty) {
        activity.interaction.leaveSave = if (dirty) { move -> latest(move) } else null
        onDispose { activity.interaction.leaveSave = null }
    }
}
/** Leaving the page with unsaved edits to [name] (Back, another tab) asks to discard them first. */
@Composable internal fun DiscardGuard(activity: MainActivity, dirty: Boolean, name: String) {
    var leaving by rememberSaveable { mutableStateOf<String?>(null) }
    DisposableEffect(activity.interaction, dirty) {
        activity.interaction.leaveSave = if (dirty) { move -> leaving = move } else null
        onDispose { activity.interaction.leaveSave = null }
    }
    leaving?.let { move ->
        AlertDialog({ leaving = null }, title = { Text(tr(R.string.discard_routing_changes)) }, text = { Text(tr(R.string.discard_routing_changes_message, name)) },
            confirmButton = { TextButton({ leaving = null; activity.interaction.leaveSave = null; activity.interaction.leave = move },
                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text(tr(R.string.discard)) } },
            dismissButton = { TextButton({ leaving = null }) { Text(tr(R.string.keep_editing)) } })
    }
}
/** Returns what a switch calls when flipped: [apply] runs once the switches have been left alone for [autoApplyMillis]. */
@Composable internal fun rememberAutoApply(activity: MainActivity, apply: () -> Unit): () -> Unit {
    var flips by rememberSaveable { mutableIntStateOf(0) }
    val latest by rememberUpdatedState(apply)
    LaunchedEffect(flips) { if (flips > 0) { delay(autoApplyMillis); latest() } }
    return { flips++; activity.interaction.saveStatus = "saving" }
}
internal fun canonical(json: String) = JSONObject(json).let { value -> value.keys().asSequence().sorted().joinToString("\u0000") { "$it\u0001${value.get(it)}" } }

@Composable fun SettingsEditor(catalog: Catalog, section: String, busy: Boolean, activity: MainActivity,
    navigate: (String, String) -> Unit, openServers: () -> Unit, done: () -> Unit) {
    val saved = catalog.settings
    // The titles come from resources; a new language is a new configuration.
    val fields = remember(section, LocalConfiguration.current) { Settings.fields.filter { it.section == section } }
    val current = buildMap {
        fields.forEach { put(it.key, saved.get(it.key).toString()) }
        listOf("includedRoutes", "excludedRoutes").forEach { put(it, saved.strings(it).joinToString("\n")) }
    }
    val values = remember(section, activity.interaction) { activity.interaction.fields("settings-$section") { current } }
    // What the draft started from: a save sends only the edits made here, so a setting changed elsewhere since, such as Home's sort, stays.
    val base = remember(section, activity.interaction) { activity.interaction.fields("settings-$section-base") { values.toMap() } }
    fun edited(key: String) = values[key] != base[key]
    // A setting saved elsewhere while this page is open, such as Custom DNS's Save choosing it, is where an unedited
    // field starts from, so picking the earlier value again is an edit to save.
    LaunchedEffect(current) {
        current.forEach { (key, value) -> if (key in values && !edited(key) && base[key] != value) { base[key] = value; values[key] = value } }
    }
    var localError by remember { mutableStateOf<String?>(null) }
    var routesOpen by rememberSaveable { mutableStateOf(false) }
    var askOpenProxy by rememberSaveable { mutableStateOf(false) }
    val immediate = if (section == "General") setOf("onDemandEnabled", "disconnectOnSleep", "connectOnUntrustedWiFi", "expiryReminders", "allowExternalControl", "autoUpdate") else emptySet()
    var namesAllowed by remember { mutableStateOf(true) }
    LifecycleResumeEffect(activity.wifiAnswers) { namesAllowed = WiFiRule.namesAllowed(activity); onPauseOrDispose {} }
    // Android's battery dialog answers with no result; back from it, the tile reads the answer again.
    var batteryExempt by remember { mutableStateOf(true) }
    LifecycleResumeEffect(Unit) { batteryExempt = activity.batteryExempt(); onPauseOrDispose {} }
    // Back from Android's notification dialog or its notification settings, the reminders tile reads them again.
    var remindersShown by remember { mutableStateOf(true) }
    LifecycleResumeEffect(activity.notificationAnswers) { remindersShown = ElarniApplication.instance.canShowReminders(); onPauseOrDispose {} }
    /** Saves the edits: only the flipped switches after their pause, or the whole draft for Save and for leaving ([move]). */
    fun apply(switchesOnly: Boolean, move: String? = null) {
        val edits = fields.filter { it.key !in immediate && edited(it.key) && (!switchesOnly || it.initial is Boolean) }
        val lists = if (switchesOnly) emptyList() else when (section) { "Apps & routes" -> listOf("includedRoutes", "excludedRoutes"); else -> emptyList() }.filter(::edited)
        if (edits.isEmpty() && lists.isEmpty()) {
            // Flipped back within the pause: nothing to save.
            if (switchesOnly && activity.interaction.saveStatus == "saving") activity.interaction.saveStatus = ""
            if (move != null) activity.interaction.leave = move
            return
        }
        try {
            val patch = JSONObject()
            edits.forEach { item -> patch.put(item.key, when (item.initial) {
                is Boolean -> values[item.key] == "true"
                is Int -> values[item.key]?.toIntOrNull() ?: throw AppFailure("invalid_settings")
                else -> values[item.key]
            }) }
            lists.forEach { patch.put(it, JSONArray(lines(values[it] ?: ""))) }
            localError = null
            // The editor stays open, so what it saved is where later edits start from.
            val sent = values.filterKeys { it in lists || edits.any { item -> item.key == it } }
            activity.runShown("settings", obj("settings" to patch), failed = {
                // A refused switch goes back to what is saved; typed values stay to be corrected.
                if (switchesOnly) sent.keys.forEach { key -> if (values[key] == sent[key]) base[key]?.let { values[key] = it } }
            }) { base.putAll(sent); if (move != null) activity.interaction.leave = move }
        } catch (_: Exception) {
            localError = tr(R.string.enter_valid_numbers_and_cidr_routes)
            if (move != null) activity.interaction.notice = localError
        }
    }
    val flipped = rememberAutoApply(activity) { apply(switchesOnly = true) }
    SaveOnLeave(activity, values.keys.any(::edited)) { move -> apply(switchesOnly = false, move = move) }
    // A flipped switch saves itself after its pause; the bar is for what is typed or picked.
    val typed = values.keys.any { key -> edited(key) && fields.none { it.key == key && it.initial is Boolean } }
    @Composable fun toggle(item: SettingField) = SettingsSwitch(item.title, saved.optBoolean(item.key), item.detail, enabled = !busy) {
        activity.runShown("settings", obj("settings" to obj(item.key to it)))
        if (item.key == "connectOnUntrustedWiFi" && it && !WiFiRule.namesAllowed(activity)) activity.allowWiFiNames()
        if (item.key == "expiryReminders" && it && activity.notificationsDenied()) activity.askNotifications()
    }
    @Composable fun field(field: SettingField) {
        val value = (if (edited(field.key)) values[field.key] else current[field.key]) ?: field.initial.toString()
        val tunOn = (if (edited("xrayTunEnabled")) values["xrayTunEnabled"] else current["xrayTunEnabled"]) == "true"
        val headMethod = (if (edited("probeMethod")) values["probeMethod"] else current["probeMethod"]) == "HEAD"
        when {
            // Shown inverted: dropping the login needs a warning; with System VPN on, the proxy always requires a login.
            field.key == "inboundAuthEnabled" -> SettingsSwitch(field.title, !tunOn && value != "true",
                if (tunOn) tr(R.string.system_vpn_always_needs_login) else field.detail, enabled = !busy && !tunOn) { allow ->
                if (allow) askOpenProxy = true else { values[field.key] = "true"; flipped() }
            }
            field.initial is Boolean -> {
                val authOn = (if (edited("inboundAuthEnabled")) values["inboundAuthEnabled"] else current["inboundAuthEnabled"]) == "true"
                SettingsSwitch(field.title, value == "true", field.detail,
                    enabled = !busy && (field.key != "allowLAN" || authOn || tunOn)) {
                    values[field.key] = it.toString()
                    if (field.key == "allowLAN" && it && !authOn) values["inboundAuthEnabled"] = "true"
                    flipped()
                }
            }
            field.choices.isNotEmpty() -> {
                val labels = when (field.key) {
                    "theme" -> listOf(tr(R.string.follow_system), tr(R.string.light), tr(R.string.dark))
                    "accent" -> listOf(tr(R.string.evergreen), tr(R.string.blue), tr(R.string.teal), tr(R.string.purple), tr(R.string.orange))
                    "preferredIP" -> listOf(tr(R.string.automatic), "IPv4", "IPv6")
                    "profilePreferredIP" -> listOf(tr(R.string.use_profile), tr(R.string.automatic), "IPv4", "IPv6")
                    "sort" -> listOf(tr(R.string.provider_order), tr(R.string.alphabetical), tr(R.string.lowest_latency))
                    "probeMode" -> listOf(tr(R.string.proxy), tr(R.string.direct_tcp_2), tr(R.string.direct_icmp_2))
                    "probeVariant" -> listOf(tr(R.string.single_request), tr(R.string.double_request), "Keep-alive")
                    "profileDNSMode" -> listOf(tr(R.string.provider_profile), "1.1.1.1", tr(R.string.routing_profile), tr(R.string.custom_dns))
                    "tlsFingerprint" -> listOf(tr(R.string.from_the_server), "Chrome", "Firefox", "Safari", tr(R.string.random_browser), tr(R.string.randomized))
                    else -> field.choices
                }
                val detail: (@Composable () -> Unit)? = if (field.detail.isEmpty()) null else {
                    { Text(field.detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                }
                SettingsChoice(field.title, value, field.choices, labels, below = detail) {
                    // Custom DNS not set up yet opens its editor, whose Save chooses it; a saved one is chosen again as it was.
                    if (field.key == "profileDNSMode" && it == "custom" && saved.optJSONObject("customDNS") == null) { navigate("customDNS", ""); return@SettingsChoice }
                    values[field.key] = it
                    if (field.key == "profilePreferredIP" && it != "inherit") values["preferredIP"] = it
                    if (field.key == "probeMethod" && it == "HEAD") values["probeExpectedBody"] = ""
                }
            }
            else -> {
                val bodyDisabled = field.key == "probeExpectedBody" && headMethod
                SettingsText(field.title, value, when {
                    bodyDisabled -> tr(R.string.head_no_response_body)
                    field.key == "subscriptionAutoUpdateHours" -> if (value == "1") tr(R.string.every_hour) else trPlural(R.plurals.every_n_hours, value.toIntOrNull() ?: 0, value)
                    field.key == "updateFeedURL" -> value.ifEmpty { tr(R.string.off) }
                    else -> settingUnitSummary(field.key, value, { tr(R.string.seconds_value, it) }, { tr(R.string.mb_value, it) }, tr(R.string.automatic)) ?: value
                }, field.detail, number = field.initial is Int, lines = if (field.key == "probeExpectedBody") 2 else 1, enabled = !busy && !bodyDisabled,
                    label = when (field.key) {
                        "subscriptionAutoUpdateHours" -> tr(R.string.hours)
                        "updateFeedURL" -> tr(R.string.address)
                        "probeTimeout" -> tr(R.string.seconds_1_15)
                        "idleTimeoutSeconds" -> tr(R.string.seconds)
                        "memoryLimitMB" -> tr(R.string.mb_0_automatic)
                        else -> ""
                    }) { values[field.key] = it }
            }
        }
    }
    // App-wide addressing; each server's own choice lives in its details.
    val addressing = listOf("preferredIP", "profilePreferredIP")
    val listed = fields.filter { item -> item.key !in immediate && item.key !in addressing && item.key != "updateFeedURL" && section != "Apps & routes" &&
        !(item.key == "httpPort" && values["httpInboundEnabled"] != "true" ||
            item.key in listOf("fragmentPackets", "fragmentLength", "fragmentInterval") && values["fragmentationEnabled"] != "true" ||
            section == "Server tests" && item.key in listOf("probeMethod", "probeVariant", "probeURL", "probeExpectedStatus", "probeExpectedBody") && values["probeMode"] != "proxy") }
    Column(Modifier.fillMaxSize()) {
    SettingsColumn(Modifier.weight(1f), bottomPadding = if (typed) 24.dp else 100.dp) {
        if (section == "General") SettingsGroup(tr(R.string.connection_2)) {
            SettingsTile(tr(R.string.connection_recovery), if (catalog.data.mapObject("automation").optBoolean("enabled")) tr(R.string.on) else tr(R.string.off)) { navigate("automation", "") }
            SettingsTile(tr(R.string.run_in_the_background), if (batteryExempt) tr(R.string.allowed) else tr(R.string.android_may_stop_the_vpn_while),
                trailing = if (batteryExempt) null else {{ TextButton({ activity.allowBackground() }) { Text(tr(R.string.allow)) } }})
            fields.filter { it.key in immediate && it.key !in setOf("expiryReminders", "allowExternalControl", "autoUpdate") }.forEach { toggle(it) }
            if (saved.optBoolean("connectOnUntrustedWiFi")) {
                SettingsTile(tr(R.string.trusted_wi_fi_networks), saved.strings("trustedWiFiNetworks").joinToString(", ")
                    .ifEmpty { tr(R.string.none_every_wi_fi_network_connects) }) { navigate("trustedWiFi", "") }
                if (!namesAllowed) SettingsTile(tr(R.string.allow_location_all_the_time), tr(R.string.android_shows_wi_fi_names_only),
                    trailing = { TextButton({ activity.allowWiFiNames() }) { Text(tr(R.string.allow)) } })
            }
        }
        if (listed.isNotEmpty()) SettingsGroup(if (section == "General") tr(R.string.subscriptions) else "") {
            listed.forEach { field(it) }
            if (section == "General") fields.filter { it.key == "expiryReminders" }.forEach {
                toggle(it)
                if (saved.optBoolean("expiryReminders") && !remindersShown) SettingsTile(tr(R.string.allow_notifications), tr(R.string.reminders_need_elarni_s_notifications),
                    trailing = { TextButton({ activity.allowNotifications() }) { Text(tr(R.string.allow)) } })
            }
            if (section == "Connection") {
                val tunOn = (if (edited("xrayTunEnabled")) values["xrayTunEnabled"] else current["xrayTunEnabled"]) == "true"
                val login = catalog.data.optJSONObject("inboundCredentials")
                var shown by rememberSaveable { mutableStateOf(false) }
                if (shown) SecureWindow(activity)
                SettingsTile(tr(R.string.proxy_login), login?.let { "${it.string("username")} · ${if (shown) it.string("password") else "••••••••••••"}" } ?: tr(R.string.not_configured),
                    trailing = login?.let { { Row {
                        TextButton({ shown = !shown }) { Text(if (shown) tr(R.string.hide_2) else tr(R.string.show)) }
                        TextButton({ activity.copy(it.string("password"), sensitive = true) }) { Text(tr(R.string.copy)) }
                    } } }) { navigate("credentials", "") }
                // Android owns the block; only a running VPN can read whether it is on.
                val lockdown = activity.repository.engine.service?.readLockdown?.invoke()
                SettingsTile(tr(R.string.kill_switch), if (!tunOn) tr(R.string.network_routes_in_mode, tr(R.string.system_vpn)) else listOfNotNull(lockdown?.let { if (it) tr(R.string.on) else tr(R.string.off) },
                    tr(R.string.android_manages_this_turn_on_always)).joinToString(" · "),
                    enabled = tunOn,
                    trailing = { TextButton({ activity.vpnSettings() }, enabled = tunOn) { Text(tr(R.string.open)) } })
            }
            if (section == "Server tests") ActionTile(tr(R.string.open_server_list), "list", onClick = openServers)
        }
        if (section == "General") SettingsGroup(tr(R.string.updates), tr(R.string.elarni_reads_this_address_once_a)) {
            fields.filter { it.key == "updateFeedURL" }.forEach { field(it) }
            val feedConfigured = (if (edited("updateFeedURL")) values["updateFeedURL"] else current["updateFeedURL"]).orEmpty().isNotBlank()
            // A recording build never replaces itself.
            if (!BuildConfig.ELARNI_RECORDING) fields.filter { it.key == "autoUpdate" }.forEach { item ->
                SettingsSwitch(item.title, feedConfigured && saved.optBoolean(item.key),
                    if (feedConfigured) item.detail else tr(R.string.auto_update_needs_feed), enabled = !busy && feedConfigured) {
                    activity.runShown("settings", obj("settings" to obj(item.key to it)))
                }
            }
        }
        if (section == "Connection") SettingsGroup(tr(R.string.server_addressing)) {
            fields.filter { it.key in addressing }.forEach { field(it) }
        }
        if (section == "Apps & routes") {
            val tunOn = saved.optBoolean("xrayTunEnabled", true)
            val routesDim = Modifier.alpha(if (tunOn) 1f else 0.55f)
            SettingsGroup(footer = if (tunOn) "" else tr(R.string.used_only_with_system_vpn)) {
                SettingsTile(tr(R.string.per_app_routing), when (saved.string("perAppMode")) { "bypass" -> tr(R.string.bypass_listed_apps); "proxyOnly" -> tr(R.string.only_listed_apps); else -> tr(R.string.off) }, modifier = routesDim) { navigate("perApp", "") }
                SettingsTile(tr(R.string.advanced_network_routes), tr(R.string.included_and_excluded_ip_ranges), modifier = routesDim, trailing = { RouteIcon(if (routesOpen) "collapse" else "expand", color = MaterialTheme.colorScheme.onSurfaceVariant) }) { routesOpen = !routesOpen }
            }
            if (routesOpen) SettingsGroup(footer = tr(R.string.excluded_routes_bypass_this_vpn_always), modifier = routesDim) {
                fields.forEach { field(it) }
                val captureAll = (if (edited("includeAllNetworks")) values["includeAllNetworks"] else current["includeAllNetworks"]) == "true"
                listOf("includedRoutes" to tr(R.string.included_cidrs), "excludedRoutes" to tr(R.string.excluded_cidrs)).forEach { (key, title) ->
                    val overridden = key == "includedRoutes" && captureAll
                    SettingsText(title, values[key] ?: "", if (overridden) tr(R.string.included_routes_overridden) else lines(values[key] ?: "").joinToString(", ").ifEmpty { tr(R.string.none) },
                        tr(R.string.one_per_line), lines = 3, enabled = !busy && !overridden) { values[key] = it }
                }
            }
        }
        // Opens with no server or profile, and keeps its resolvers while another choice is in force.
        if (section == "DNS") SettingsGroup(footer = tr(R.string.custom_dns_help)) {
            SettingsTile(tr(R.string.custom_dns), saved.optJSONObject("customDNS")?.let(DnsChoice::customSummary) ?: tr(R.string.custom_dns_not_set),
                modifier = Modifier.testTag("settings-custom-dns"), enabled = !busy) { navigate("customDNS", "") }
        }
        if (section == "DNS" && values["profileDNSMode"] == "routing") {
            val enabled = catalog.routes.filter { it.optBoolean("enabled", true) }
            SettingsGroup(tr(R.string.routing_profiles), if (enabled.isEmpty()) tr(R.string.no_enabled_routing_profiles_enable_a) else "") {
                enabled.forEach { route -> SettingsTile(route.string("name"), tr(R.string.edit_dns)) { navigate("routeDNS", route.string("id")) } }
                // A new profile opens on its DNS, which it has before it is used.
                if (enabled.isEmpty()) SettingsTile(tr(R.string.new_profile), icon = "add", enabled = !busy) { navigate("routeDNS", "") }
            }
        }
        if (section == "General") SettingsGroup(tr(R.string.android_integration)) {
            SettingsTile(tr(R.string.shortcuts)) { navigate("shortcuts", "") }
            fields.filter { it.key == "allowExternalControl" }.forEach { toggle(it) }
            catalog.data.string("externalControlKey").takeIf { saved.optBoolean("allowExternalControl") && it.isNotEmpty() }?.let { key ->
                var keyShown by rememberSaveable { mutableStateOf(false) }
                if (keyShown) SecureWindow(activity)
                SettingsTile(tr(R.string.control_key), if (keyShown) key else "••••••••••••", trailing = { Row {
                    TextButton({ keyShown = !keyShown }) { Text(if (keyShown) tr(R.string.hide_2) else tr(R.string.show)) }
                    TextButton({ activity.copy(key, sensitive = true) }) { Text(tr(R.string.copy)) }
                    TextButton({ activity.run("newControlKey") }, enabled = !busy) { Text(tr(R.string.new_key)) }
                } })
            }
            SettingsTile(tr(R.string.android_vpn_settings)) { activity.vpnSettings() }
            SettingsTile(tr(R.string.app_notifications_battery)) { activity.appSettings() }
            SettingsTile(tr(R.string.licenses_and_notices)) { navigate("notices", "") }
        }
        localError?.let { Text(it, Modifier.padding(horizontal = 20.dp), color = MaterialTheme.colorScheme.error) }
        if (askOpenProxy) {
            val ports = if (values["httpInboundEnabled"] == "true") tr(R.string.ports_a_and_b, values["socksPort"], values["httpPort"]) else tr(R.string.port_a, values["socksPort"])
            AlertDialog(onDismissRequest = { askOpenProxy = false }, title = { Text(tr(R.string.allow_apps_without_a_login)) },
                text = { Text(tr(R.string.in_local_proxy_mode_any_app, ports)) },
                confirmButton = { TextButton({ askOpenProxy = false; values["inboundAuthEnabled"] = "false"; values["allowLAN"] = "false"; flipped() },
                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text(tr(R.string.allow_without_login)) } },
                dismissButton = { TextButton({ askOpenProxy = false }) { Text(tr(R.string.cancel)) } })
        }
    }
    if (typed) SaveBar(busy, done) { apply(switchesOnly = false) }
    }
}

@Composable fun CredentialsEditor(catalog: Catalog, busy: Boolean, activity: MainActivity, done: () -> Unit) {
    SecureWindow(activity)
    val saved = catalog.data.optJSONObject("inboundCredentials")
    val savedUser = saved?.string("username").orEmpty()
    val savedPassword = saved?.string("password").orEmpty()
    var user by rememberDraft(activity, "proxy-user") { savedUser }
    var password by rememberDraft(activity, "proxy-password") { savedPassword }
    val dirty = user != savedUser || password != savedPassword
    fun save(move: String? = null) = activity.saveReviewed("credentials", obj("username" to user, "password" to password), move)
    SaveOnLeave(activity, dirty) { move -> save(move) }
    Column(Modifier.fillMaxSize()) {
        FormColumn(Modifier.weight(1f), bottomPadding = 24.dp) {
            TextField(tr(R.string.username), user) { user = it }
            OutlinedTextField(password, { password = it }, label = { Text(tr(R.string.password)) }, visualTransformation = PasswordVisualTransformation(), singleLine = true, modifier = Modifier.fillMaxWidth(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
        }
        if (dirty) SaveBar(busy, done) { save() }
    }
}

/** Russian apps that refuse or degrade service over a VPN, by store package. */
val RUSSIAN_APPS = listOf("ru.rostel" to "Gosuslugi", "ru.ozon.app.android" to "Ozon", "com.wildberries.ru" to "Wildberries", "ru.oneme.app" to "MAX",
    "ru.sberbankmobile" to "Sber", "com.idamob.tinkoff.android" to "T-Bank", "ru.vtb24.mobilebanking.android" to "VTB", "ru.alfabank.mobile.android" to "Alfa-Bank")
// Instrumentation swaps in apps the emulator has.
@Volatile var russianApps = RUSSIAN_APPS
/** The desktop's presets and more, by store package; a preset's chip shows its first app's brand unless it names a group. */
val APP_PRESETS = listOf("discord" to listOf("com.discord" to "Discord"),
    "telegram" to listOf("org.telegram.messenger" to "Telegram", "org.telegram.messenger.web" to "Telegram (telegram.org)", "org.thunderdog.challegram" to "Telegram X"),
    "claude" to listOf("com.anthropic.claude" to "Claude"),
    "steam" to listOf("com.valvesoftware.android.steam.community" to "Steam"),
    "browsers" to listOf("com.android.chrome" to "Google Chrome", "com.microsoft.emmx" to "Microsoft Edge", "org.mozilla.firefox" to "Firefox", "com.brave.browser" to "Brave",
        "com.opera.browser" to "Opera", "com.vivaldi.browser" to "Vivaldi", "com.yandex.browser" to "Yandex Browser"),
    "social" to listOf("com.google.android.youtube" to "YouTube", "com.instagram.android" to "Instagram", "com.twitter.android" to "X", "com.whatsapp" to "WhatsApp"))
// Instrumentation swaps in apps the emulator has.
@Volatile var appPresets = APP_PRESETS

private fun presetLabel(key: String, members: List<Pair<String, String>>) = when (key) {
    "russian" -> tr(R.string.russian_apps); "browsers" -> tr(R.string.browsers); "social" -> tr(R.string.social_and_video); else -> members.first().second
}

private fun targetMap(value: JSONObject?) = value?.let { map -> map.keys().asSequence().associateWith(map::getString) } ?: emptyMap()
/** Each server's name by its ID, once per server list: with another of its name, with what tells them apart
 *  ([PerAppList.serverLabels], [R.string.server_in_subscription]). The target menu and Recent connections name servers so. */
fun serverNames(servers: List<PerAppList.TargetServer>) =
    PerAppList.serverLabels(servers, { it }) { name, detail -> tr(R.string.server_in_subscription, name, detail) }

@OptIn(ExperimentalMaterial3Api::class)
@Composable fun PerAppEditor(saved: JSONObject, servers: List<PerAppList.TargetServer>, busy: Boolean, activity: MainActivity,
    sheetRequest: String = "", clearSheetRequest: () -> Unit = {}, offeredBy: String = "", offer: PerAppOffer? = null, done: () -> Unit) {
    var mode by rememberSaveable { mutableStateOf(saved.string("perAppMode")) }
    // Every way into the draft keeps each package once: a repeated one gave two rows one key, which crashes the list.
    var packages by rememberSaveable { mutableStateOf(saved.strings("perAppProcesses").distinct()) }
    var targets by rememberSaveable { mutableStateOf(targetMap(saved.optJSONObject("perAppTargets"))) }
    var proxyFor by rememberSaveable { mutableStateOf<String?>(null) }
    var showAddSheet by rememberSaveable { mutableStateOf(false) }
    var addTab by rememberSaveable { mutableStateOf("installed") }
    var ticked by rememberSaveable { mutableStateOf(emptyList<String>()) }
    var russianUsed by rememberSaveable { mutableStateOf(false) }
    var query by rememberSaveable { mutableStateOf("") }
    var apps by remember { mutableStateOf<List<JSONObject>>(emptyList()) }
    var loading by remember { mutableStateOf(true) }
    // Until it is edited, the package field shows the draft's list as it is now, so "Use package list" keeps an app added meanwhile.
    var typed by rememberDraft(activity, "per-app-manual") { "" }
    var typedEdited by rememberDraft(activity, "per-app-manual-edited") { "" }
    val manual = if (typedEdited.isEmpty()) packages.joinToString("\n") else typed
    var profile by rememberDraft(activity, "per-app-profile") { "" }
    // The installed apps' read and the package and profile tools fail apart: a tool's message never hides the list's.
    var loadError by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    fun problemText(problem: PerAppList.Problem?) = when (problem) {
        null -> null
        is PerAppList.NotAPackage -> tr(R.string.not_an_android_package_name, problem.entry.let { if (it.length > 80) it.take(80) + "…" else it })
        PerAppList.OwnApp -> tr(R.string.elarni_itself_cannot_be_listed, activity.packageName)
        PerAppList.TooMany -> tr(R.string.up_to_256_apps_can_be_listed)
    }
    // What saving would refuse, said before the draft takes it.
    fun listError(list: List<String>) = problemText(PerAppList.problem(list, activity.packageName))
    LaunchedEffect(sheetRequest) { if (sheetRequest == "connections") { addTab = "connections"; showAddSheet = true; clearSheetRequest() } }
    // True when the profile was loaded into the draft.
    fun loadProfile(text: String): Boolean {
        try {
            // Checked against these settings' ports, as Save will check it.
            val value = Settings.perAppProfile(text, saved)
            // The load's own check passes Elarni, listed alone too (settings drop it); the draft refuses it as the package list does.
            val listed = value.strings("processes").distinct()
            error = listError(listed)
            // Loaded, the package field follows the draft again: text typed before would replace the loaded list.
            if (error == null) { mode = value.getString("mode"); packages = listed; targets = targetMap(value.optJSONObject("targets")); typed = ""; typedEdited = "" }
        } catch (failure: Exception) {
            error = tr(if ((failure as? AppFailure)?.code == "per_app_proxy_own_port") R.string.that_is_elarni_s_own_proxy else R.string.use_a_valid_android_per_app)
        }
        return error == null
    }
    LaunchedEffect(activity.interaction.perAppImport) {
        activity.interaction.perAppImport?.let { imported ->
            activity.interaction.perAppImport = null
            profile = imported
            if (loadProfile(imported) && sheetRequest == "tools") clearSheetRequest()
        }
    }
    val list = androidx.compose.foundation.lazy.rememberLazyListState()
    val scope = rememberCoroutineScope()
    // Save never turns System VPN on: with it off, an active mode is refused here, and the line above the controls says why.
    val needsVpn = mode != "off" && !saved.optBoolean("xrayTunEnabled")
    // A move away from such a draft (Back, a tab, the top bar's back) asks whether to turn System VPN on and save, or to
    // discard the draft: a move that did nothing kept the user in the editor whose line sent them to Settings.
    var leaving by rememberSaveable { mutableStateOf<String?>(null) }
    // The provider's suggestion this draft was filled with, also after a refresh withdraws or changes it in the catalog.
    val reviewed = rememberSaveable { offer?.json()?.toString().orEmpty() }
    // A removed app takes its target with it.
    fun save(move: String? = null, turnOnVpn: Boolean = false) {
        if (needsVpn && !turnOnVpn) {
            // Nothing is sent; saved from further down, the line comes into view.
            if (move == null) scope.launch { list.animateScrollToItem(0) } else leaving = move
            return
        }
        activity.saveReviewed("settings", obj("settings" to obj("perAppMode" to mode, "perAppProcesses" to JSONArray(packages),
            "perAppTargets" to JSONObject(targets.filterKeys { it in packages })).apply { if (turnOnVpn) put("xrayTunEnabled", true) },
            "perAppOffer" to if (reviewed.isEmpty()) JSONObject.NULL else obj("id" to offeredBy, "offer" to JSONObject(reviewed))), move)
    }
    fun edits() = listOf(mode, packages, targets.filterKeys { it in packages }.toSortedMap()).toString()
    val opened = rememberSaveable { edits() }
    // A provider's suggestion fills the draft once; saving it is the user's to do.
    var offered by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        if (offer != null && !offered) { packages = offer.packages(mode, packages, activity.packageName); mode = offer.mode }
        offered = true
    }
    val dirty = edits() != opened
    // Leaving saves the user's own edits; a provider's list only its Save does, so leaving asks to discard it.
    if (reviewed.isNotEmpty()) DiscardGuard(activity, dirty, tr(R.string.per_app_routing)) else SaveOnLeave(activity, dirty) { move -> save(move) }
    // The vendor's permission to read the installed apps, denied: the list holds few apps, often only the system's own.
    var appsHidden by remember { mutableStateOf(false) }
    var reads by remember { mutableIntStateOf(0) }
    LaunchedEffect(reads) {
        // A read that works after one that failed shows the apps, and the chosen ones that are not installed, again.
        loading = true; loadError = null
        // Without the repository's lock, so a refresh that holds it does not keep the list waiting.
        try { apps = activity.repository.installedApps(saved.strings("perAppProcesses")).objects("apps") }
        catch (_: Exception) { loadError = tr(R.string.couldn_t_load_installed_apps_reopen) }
        finally { loading = false }
    }
    // Allowed in the system's settings meanwhile: the list is read again.
    LifecycleResumeEffect(Unit) { val hidden = activity.installedAppsHidden(); if (appsHidden && !hidden) reads++; appsHidden = hidden; onPauseOrDispose {} }
    val selectedApps = apps.filter { it.string("package") in packages }
    // Rules name apps by UID: an app's row names the installed apps that take its rule with it.
    val sharing = remember(apps) { PerAppList.sharingUid(apps) }
    // Read once per list, not per listed app on every search keystroke.
    val installedNames = remember(apps) { apps.mapTo(HashSet()) { it.string("package") } }
    val uids = remember(apps) { apps.associate { it.string("package") to it.optInt("uid") } }
    // A listed package that is not installed matches nothing; it stays listed so it can be removed.
    // A set, so the rows' keys stay unique whatever the draft holds.
    val missingApps: Set<String> = if (loading || loadError != null) emptySet() else packages.filterTo(LinkedHashSet()) { it !in installedNames }
    // A not-installed app whose row showed a picker keeps it, also once the mode's own target is picked (which takes the
    // app out of targets): the app cannot be re-added, so the picker could not come back.
    var missingPickers by rememberSaveable { mutableStateOf(targets.keys.toList()) }
    val available = apps.filter { it.string("package") !in packages && PerAppList.matches(it.string("name"), it.string("package"), query) }
    fun select(name: String, selected: Boolean) { packages = if (selected) (packages + name).distinct() else packages.filter { it != name } }
    // An app without a target of its own follows the mode.
    val modeTarget = if (mode == "bypass") "direct" else "routing"
    fun setTarget(app: String, target: String) {
        if (app in targets && app !in missingPickers) missingPickers = missingPickers + app
        targets = targets - app + (if (target == modeTarget) emptyMap() else mapOf(app to target))
    }
    // Listed apps that share a UID take the target of the first of them listed with one; the others' rows say so.
    val targetFrom = PerAppList.targetFrom(packages, targets.keys, uids::get)
    // Two servers of one name each name what tells them apart; the target menu and Recent connections name them alike.
    val serverNames = remember(servers) { serverNames(servers) }
    fun label(target: String) = when {
        target == "direct" -> tr(R.string.direct)
        target == "routing" -> tr(R.string.follow_routing_rules)
        target == "block" -> tr(R.string.block)
        target.startsWith("proxy:") -> tr(R.string.local_proxy, PerAppList.proxyAddress(target.substring(6)))
        target.startsWith("node:") -> serverNames[target.substring(5)]?.let { tr(R.string.server, it) } ?: tr(R.string.missing_server)
        else -> target
    }
    fun targetChoices(current: String) = listOf("direct", "routing", "block") + servers.map { "node:${it.id}" } +
        listOfNotNull(current.takeIf { it.startsWith("proxy:") || it.startsWith("node:") && servers.none { server -> "node:${server.id}" == it } }) + "ask-proxy"
    fun closeAddSheet() { showAddSheet = false; query = ""; ticked = emptyList(); russianUsed = false }

    Column(Modifier.fillMaxSize()) {
        LazyColumn(Modifier.weight(1f).testTag("per-app-list"), list, contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp)) {
            item(key = "mode") {
                Column(Modifier.fillMaxWidth().padding(bottom = 12.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    if (needsVpn) Text(tr(R.string.per_app_turn_on_system_vpn_first), Modifier.testTag("per-app-needs-vpn"), color = MaterialTheme.colorScheme.error)
                    Segments(listOf("off" to tr(R.string.off), "bypass" to tr(R.string.per_app_mode_bypass), "proxyOnly" to tr(R.string.per_app_mode_only_listed)),
                        mode, !busy, "per-app-mode", Modifier.fillMaxWidth(),
                        mapOf("bypass" to tr(R.string.bypass_listed_apps), "proxyOnly" to tr(R.string.only_listed_apps))) { mode = it }
                }
            }
            item(key = "summary") {
                val (summaryLine, summaryDetail) = when (mode) {
                    "bypass" -> tr(R.string.per_app_summary_bypass) to tr(R.string.per_app_summary_bypass_other)
                    "proxyOnly" -> tr(R.string.per_app_summary_only) to tr(R.string.per_app_summary_only_other)
                    else -> tr(R.string.per_app_summary_off) to if (packages.isNotEmpty()) tr(R.string.per_app_summary_off_kept) else null
                }
                Column(Modifier.fillMaxWidth().padding(bottom = 12.dp).testTag("per-app-summary").clip(RoundedCornerShape(14.dp))
                    .background(MaterialTheme.colorScheme.primaryContainer).padding(horizontal = 14.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(summaryLine, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onPrimaryContainer)
                    if (summaryDetail != null) Text(summaryDetail, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            item(key = "header") {
                Column(Modifier.fillMaxWidth().padding(bottom = 12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(tr(R.string.selected_apps, selectedApps.size + missingApps.size), Modifier.weight(1f).semantics { heading() }, style = MaterialTheme.typography.titleMedium)
                        Button({ addTab = "installed"; showAddSheet = true }, enabled = !busy && !loading, modifier = Modifier.testTag("per-app-add"),
                            colors = accentButtonColors(), contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)) {
                            RouteIcon("add", iconSize = 18.dp); Spacer(Modifier.width(6.dp)); Text(tr(R.string.add_apps_action))
                        }
                    }
                    if (loading) Text(tr(R.string.loading_app_list), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            val missingList = missingApps.toList()
            val totalListed = missingList.size + selectedApps.size
            if (totalListed == 0 && !loading && packages.isEmpty()) {
                item(key = "empty") { Text(tr(R.string.no_apps_listed_yet), Modifier.padding(bottom = 12.dp).testTag("per-app-empty"), color = MaterialTheme.colorScheme.onSurfaceVariant) }
            } else {
                itemsIndexed(missingList, key = { _, name -> "missing-$name" }) { index, name ->
                    val showPicker = mode != "off" && (name in targets || name in missingPickers)
                    val current = targets[name] ?: modeTarget
                    ListedAppCardRow(index, totalListed, "per-app-missing-$name", name, name, tr(R.string.app_not_installed), true, null,
                        showPicker, current, if (showPicker) targetChoices(current) else emptyList(), ::label, !busy, null, null,
                        { value -> if (value == "ask-proxy") proxyFor = name else setTarget(name, value) }) { select(name, false) }
                }
                itemsIndexed(selectedApps, key = { _, app -> app.string("package") }) { offset, app ->
                    val name = app.string("package")
                    val from = targetFrom[name]
                    val showPicker = mode != "off" && from == null
                    val current = targets[name] ?: modeTarget
                    val shares = sharing[name].orEmpty()
                    val sharesText = shares.takeIf { it.isNotEmpty() }?.let { tr(R.string.shares_one_rule_with, PerAppList.fewNames(it) { shown, more -> trPlural(R.plurals.names_and_more, more, shown, more) }) }
                    val fromText = if (mode != "off" && from != null) tr(R.string.traffic_as_set_for, label(targets.getValue(from)), apps.firstOrNull { it.string("package") == from }?.string("name") ?: from) else null
                    var icon by remember(name) { mutableStateOf<ImageBitmap?>(null) }
                    LaunchedEffect(name) { icon = withContext(Dispatchers.IO) { runCatching { activity.packageManager.getApplicationIcon(name).toBitmap(96, 96).asImageBitmap() }.getOrNull() } }
                    ListedAppCardRow(missingList.size + offset, totalListed, "per-app-$name", name, app.string("name"), sharesText, false, fromText,
                        showPicker, current, if (showPicker) targetChoices(current) else emptyList(), ::label, !busy, icon, tr(R.string.app_icon, app.string("name")),
                        { value -> if (value == "ask-proxy") proxyFor = name else setTarget(name, value) }) { select(name, false) }
                }
            }
            if (mode != "off") item(key = "other-apps") {
                Column(Modifier.fillMaxWidth().padding(top = if (totalListed > 0) 12.dp else 0.dp, bottom = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp)).background(MaterialTheme.colorScheme.surfaceContainer)
                        .heightIn(min = 56.dp).padding(horizontal = 14.dp, vertical = 8.dp).testTag("per-app-other-apps"),
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Box(Modifier.size(40.dp).clip(RoundedCornerShape(10.dp)).background(MaterialTheme.colorScheme.surfaceContainerHighest), contentAlignment = Alignment.Center) {
                            RouteIcon("apps", color = MaterialTheme.colorScheme.onSurfaceVariant, iconSize = 20.dp)
                        }
                        Text(tr(R.string.all_other_apps), Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
                        Text(if (mode == "proxyOnly") tr(R.string.direct) else tr(R.string.follow_routing_rules), style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.End)
                    }
                    Text(tr(R.string.each_app_can_connect_directly_follow), Modifier.padding(horizontal = 4.dp),
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            val missing = packages.filter { it !in installedNames }
            if (loadError != null || (!loading && missing.isNotEmpty())) item(key = "errors") {
                Column(Modifier.fillMaxWidth().padding(top = if (mode == "off" && totalListed > 0) 12.dp else 0.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    // Without the installed apps nothing says which listed ones are missing: the list is only named.
                    loadError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                    if (!loading && missing.isNotEmpty()) {
                        if (loadError == null) Text(tr(R.string.not_currently_visible_remove_unavailable_apps, missing.joinToString()), color = MaterialTheme.colorScheme.error)
                        else Text(tr(R.string.listed_apps, missing.joinToString()), color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        if (dirty) SaveBar(busy, done) { save() }
    }

    if (showAddSheet) {
        val scheme = MaterialTheme.colorScheme
        val addSheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        val pending = ticked.filter { it !in packages && it in installedNames }
        val pendingSet = pending.toSet()
        val russianSet = russianApps.mapTo(HashSet()) { it.first }
        // Only listed apps already sends unlisted apps directly, so it offers no Russian preset; each preset offers its installed unlisted candidates.
        val offeredPresets = ((if (mode != "proxyOnly") listOf("russian" to russianApps) else emptyList()) + appPresets).mapNotNull { (key, members) ->
            val candidates = members.map { it.first }.filter { it in installedNames && it !in packages }.distinct()
            if (candidates.isEmpty()) null else Triple(key, members, candidates)
        }
        ModalBottomSheet(onDismissRequest = ::closeAddSheet, modifier = Modifier.testTag("per-app-add-sheet"), sheetState = addSheetState) {
            Column(Modifier.fillMaxWidth().fillMaxHeight(0.88f).padding(horizontal = 18.dp)) {
                Row(Modifier.fillMaxWidth().padding(bottom = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(tr(R.string.add_apps_title), Modifier.weight(1f).semantics { heading() }, style = MaterialTheme.typography.titleLarge)
                    IconButton(::closeAddSheet, colors = actionIconColors()) { RouteIcon("close", tr(R.string.close), iconSize = 20.dp) }
                }
                androidx.compose.material3.TextField(query, { query = it; if (addTab != "installed") addTab = "installed" },
                    Modifier.fillMaxWidth().padding(bottom = 8.dp).semantics { contentDescription = tr(R.string.search_installed_apps) }, singleLine = true,
                    placeholder = { Text(tr(R.string.search_installed_apps), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    leadingIcon = { RouteIcon("search", color = scheme.onSurfaceVariant, iconSize = 20.dp) },
                    trailingIcon = if (query.isEmpty()) null else {{ IconButton({ query = "" }, colors = actionIconColors()) { RouteIcon("close", tr(R.string.clear_search), iconSize = 20.dp) } }},
                    shape = RoundedCornerShape(28.dp), keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search, autoCorrectEnabled = false),
                    colors = TextFieldDefaults.colors(focusedIndicatorColor = Color.Transparent, unfocusedIndicatorColor = Color.Transparent,
                        focusedContainerColor = scheme.surfaceContainerHighest, unfocusedContainerColor = scheme.surfaceContainerHighest))
                if (offeredPresets.isNotEmpty()) Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(bottom = 6.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    offeredPresets.forEach { (key, members, candidates) ->
                        val selected = candidates.all { it in pendingSet }
                        val baseLabel = presetLabel(key, members)
                        FilterChip(selected, {
                            if (addTab != "installed") addTab = "installed"
                            if (selected) { ticked = ticked.filter { it !in candidates }; if (key == "russian") russianUsed = false }
                            else { ticked = (ticked + candidates).distinct(); if (key == "russian") russianUsed = true }
                        }, {
                            Text(buildAnnotatedString {
                                append(baseLabel)
                                if (candidates.size > 1) { append(" "); withStyle(SpanStyle(color = scheme.primary, fontWeight = FontWeight.Medium)) { append("${candidates.size}") } }
                            }, maxLines = 1)
                        }, Modifier.testTag("per-app-preset-$key"), enabled = !busy)
                    }
                }
                PrimaryTabRow(if (addTab == "connections") 1 else 0, containerColor = Color.Transparent, divider = { HorizontalDivider(color = scheme.outlineVariant) }) {
                    Tab(addTab != "connections", { addTab = "installed" }, Modifier.testTag("per-app-tab-installed"),
                        text = { Text(tr(R.string.installed), maxLines = 1, overflow = TextOverflow.Ellipsis) }, unselectedContentColor = scheme.onSurfaceVariant)
                    Tab(addTab == "connections", { addTab = "connections" }, Modifier.testTag("per-app-tab-connections"),
                        text = { Text(tr(R.string.recent_connections), maxLines = 1, overflow = TextOverflow.Ellipsis) }, unselectedContentColor = scheme.onSurfaceVariant)
                }
                if (addTab == "connections") {
                    ConnectionsTab(activity, apps, loading, packages, saved, servers, serverNames, { pkg -> select(pkg, true); ticked = ticked.filter { it != pkg } }, Modifier.weight(1f))
                } else {
                    LazyColumn(Modifier.weight(1f).fillMaxWidth().testTag("per-app-installed-list"), contentPadding = PaddingValues(vertical = 8.dp)) {
                        // Above the list: with the permission denied, HyperOS and MIUI often still list their own apps, not the user's.
                        if (!loading && appsHidden) item(key = "hidden") {
                            Column(Modifier.padding(bottom = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text(tr(R.string.the_system_on_this_phone_keeps), color = scheme.onSurfaceVariant)
                                OutlinedButton({ activity.appSettings() }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("per-app-allow-list")) { Text(tr(R.string.open_app_settings)) }
                            }
                        }
                        // An app not listed yet names the apps it shares a rule with too: a listed one among them takes it in already.
                        items(available, key = { it.string("package") }) { app ->
                            val pkg = app.string("package")
                            InstalledAppRow(app, pkg in pendingSet, !busy, activity, sharing[pkg].orEmpty()) { checked ->
                                ticked = if (checked) (ticked + pkg).distinct() else ticked.filter { it != pkg }
                            }
                        }
                        // With none to show while the permission is denied, the hint above says why instead.
                        if (available.isEmpty() && !loading && !(query.isBlank() && appsHidden)) item(key = "none") {
                            Text(if (query.isBlank()) tr(R.string.no_other_installed_apps) else tr(R.string.no_apps_match_your_search), Modifier.padding(vertical = 12.dp), color = scheme.onSurfaceVariant)
                        }
                        // Where a user looks for an app the list lacks, whatever the mode and the list hold.
                        if (!loading) item(key = "profiles-note") {
                            Text(tr(R.string.apps_in_a_work_profile_or_private_space), Modifier.padding(top = 8.dp).testTag("per-app-profiles-note"),
                                style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant)
                        }
                    }
                    Column(Modifier.fillMaxWidth().padding(top = 8.dp, bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        if (mode != "proxyOnly" && pending.any { it in russianSet }) {
                            val dark = LocalDarkTheme.current
                            Text(tr(R.string.these_apps_connect_directly_but_they),
                                Modifier.fillMaxWidth().testTag("per-app-russian-note").clip(RoundedCornerShape(12.dp))
                                    .background(Palette.warningBackground.of(dark)).padding(12.dp),
                                color = Palette.warning.of(dark), style = MaterialTheme.typography.bodyMedium)
                        }
                        Button({
                            val russianChipSelected = offeredPresets.firstOrNull { it.first == "russian" }?.third?.all { it in pendingSet } == true
                            val applyRussianBypass = mode == "off" && (russianChipSelected || (russianUsed && pending.any { it in russianSet }))
                            packages = (packages + pending).distinct()
                            if (applyRussianBypass) mode = "bypass"
                            closeAddSheet()
                        }, Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("per-app-add-confirm"), enabled = !busy && pending.isNotEmpty(), colors = accentButtonColors()) {
                            Text(trPlural(R.plurals.add_apps, pending.size))
                        }
                    }
                }
            }
        }
    }

    if (sheetRequest == "tools") {
        val toolsSheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        fun closeTools() { error = null; clearSheetRequest() }
        ModalBottomSheet(onDismissRequest = ::closeTools, modifier = Modifier.testTag("per-app-tools-sheet"), sheetState = toolsSheetState) {
            Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(start = 20.dp, end = 20.dp, bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(tr(R.string.package_profile_tools), Modifier.weight(1f).semantics { heading() }, style = MaterialTheme.typography.titleLarge)
                    IconButton(::closeTools, colors = actionIconColors()) { RouteIcon("close", tr(R.string.close), iconSize = 20.dp) }
                }
                TextField(tr(R.string.android_packages_one_per_line), manual, 4) { typed = it; typedEdited = "true" }
                TextButton({
                    val list = lines(manual)
                    error = listError(list)
                    // Taken, the field follows the draft again.
                    if (error == null) { packages = list; typed = ""; typedEdited = ""; closeTools() }
                }) { Text(tr(R.string.use_package_list)) }
                TextField(tr(R.string.android_per_app_profile_json), profile, 4) { profile = it }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton({ if (loadProfile(profile)) closeTools() }, enabled = !busy) { Text(tr(R.string.load_into_draft)) }
                    TextButton({ activity.pick("perApp") }, enabled = !busy, modifier = Modifier.testTag("per-app-load-file")) { Text(tr(R.string.load_from_file)) }
                }
                TextButton({
                    when (val result = PerAppList.exportDraft(mode, packages, targets, activity.packageName)) {
                        is PerAppList.DraftExport.Ready -> {
                            error = null
                            activity.save(result.json, "elarni-android-apps.json")
                        }
                        is PerAppList.DraftExport.Refused -> {
                            error = problemText(result.problem)
                                ?: tr(if (result.code == "per_app_proxy_own_port") R.string.that_is_elarni_s_own_proxy else R.string.use_a_valid_android_per_app)
                        }
                    }
                }, enabled = !busy) { Text(tr(R.string.export_draft_profile)) }
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        }
    }

    leaving?.let { move ->
        AlertDialog(onDismissRequest = { leaving = null }, title = { Text(tr(R.string.per_app_leave_needs_vpn_title)) },
            text = { Text(tr(R.string.per_app_leave_needs_vpn)) },
            // Three choices, each on its own line.
            confirmButton = { Column(horizontalAlignment = Alignment.End) {
                TextButton({ leaving = null; save(move, turnOnVpn = true) }, enabled = !busy, modifier = Modifier.testTag("per-app-leave-turn-on")) { Text(tr(R.string.turn_system_vpn_on_and_save)) }
                // AppUI makes the move as after a save: the editor closes and its draft goes.
                TextButton({ leaving = null; activity.interaction.leave = move }, modifier = Modifier.testTag("per-app-leave-discard"),
                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text(tr(R.string.discard_changes)) }
                TextButton({ leaving = null }, modifier = Modifier.testTag("per-app-leave-keep")) { Text(tr(R.string.keep_editing)) }
            } })
    }
    proxyFor?.let { app ->
        ProxyDialog(targets[app]?.takeIf { it.startsWith("proxy:") }?.substring(6) ?: "socks5://127.0.0.1:1080", saved, { proxyFor = null }) { setTarget(app, "proxy:$it"); proxyFor = null }
    }
}

@Composable private fun ListedAppCardRow(index: Int, count: Int, tag: String, packageName: String, title: String, subtitle: String?, subtitleError: Boolean,
    targetFromText: String?, showPicker: Boolean, currentTarget: String, choices: List<String>, targetLabel: (String) -> String, enabled: Boolean,
    icon: ImageBitmap?, iconDescription: String?, onPickTarget: (String) -> Unit, onRemove: () -> Unit) {
    var menuOpen by remember { mutableStateOf(false) }
    val top = if (index == 0) 18.dp else 0.dp
    val bottom = if (index == count - 1) 18.dp else 0.dp
    val tint = if (enabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface.copy(alpha = Palette.DISABLED_OPACITY)
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(top, top, bottom, bottom)).background(MaterialTheme.colorScheme.surfaceContainer)) {
        if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 14.dp), color = MaterialTheme.colorScheme.outlineVariant)
        Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).testTag(tag).clickable(enabled = enabled, role = if (showPicker) Role.DropdownList else Role.Button) { menuOpen = true }
            .padding(horizontal = 14.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            if (icon != null) Image(icon, iconDescription, Modifier.size(40.dp))
            else Box(Modifier.size(40.dp).then(if (iconDescription == null) Modifier else Modifier.semantics { contentDescription = iconDescription }), contentAlignment = Alignment.Center) {
                RouteIcon("apps", color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(title, style = MaterialTheme.typography.bodyLarge, maxLines = 2, overflow = TextOverflow.Ellipsis)
                if (subtitle != null) Text(subtitle, style = MaterialTheme.typography.bodySmall, color = if (subtitleError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
                if (targetFromText != null) Text(targetFromText, Modifier.testTag("per-app-target-from-$packageName"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Box {
                if (showPicker) Row(Modifier.testTag("per-app-target-$packageName"), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(targetLabel(currentTarget), Modifier.widthIn(max = 150.dp), style = MaterialTheme.typography.bodyMedium, color = tint, textAlign = TextAlign.End, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    RouteIcon("unfold", color = tint, iconSize = 18.dp)
                }
                AppMenu(menuOpen, { menuOpen = false }) {
                    if (showPicker) {
                        choices.forEach { value ->
                            DropdownMenuItem({ Text(if (value == "ask-proxy") tr(R.string.local_proxy_2) else targetLabel(value)) },
                                { menuOpen = false; onPickTarget(value) }, enabled = enabled, trailingIcon = { if (value == currentTarget) RouteIcon("check") }, colors = checkedItemColors())
                        }
                        HorizontalDivider()
                    }
                    DropdownMenuItem({ Text(tr(R.string.remove_from_list), color = if (enabled) MaterialTheme.colorScheme.error else Color.Unspecified) },
                        { menuOpen = false; onRemove() }, Modifier.testTag("per-app-remove-$packageName"), enabled = enabled)
                }
            }
        }
    }
}

@Composable private fun ProxyDialog(initial: String, settings: JSONObject, dismiss: () -> Unit, use: (String) -> Unit) {
    var text by rememberSaveable { mutableStateOf(initial) }
    val error = Settings.perAppProxyError(text, settings)
    AlertDialog(onDismissRequest = dismiss, title = { Text(tr(R.string.local_proxy_2_2)) },
        confirmButton = { TextButton({ use(text.trim()) }, enabled = error == null) { Text(tr(R.string.use_proxy)) } },
        dismissButton = { TextButton(dismiss) { Text(tr(R.string.cancel)) } },
        text = { Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(tr(R.string.a_socks5_or_http_proxy_on))
            OutlinedTextField(text, { text = it }, label = { Text(tr(R.string.proxy_address)) }, singleLine = true, isError = error != null, modifier = Modifier.fillMaxWidth())
            error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
        } })
}

/** Formats one private dispatch-time policy exit (never reconstructed from today's active group choice). */
internal fun formatHistoricalExit(exit: HistoricalExitView): String = when {
    exit.unavailable -> exit.groupName?.let { tr(R.string.connection_through_group_unavailable, it) } ?: tr(R.string.connection_exit_unavailable)
    exit.groupName != null && exit.serverLabel != null -> tr(R.string.connection_through_group_member, exit.groupName, exit.serverLabel)
    exit.serverLabel != null -> tr(R.string.connection_through_named, exit.serverLabel)
    exit.groupName != null -> tr(R.string.connection_through_group_unavailable, exit.groupName)
    else -> tr(R.string.connection_exit_unavailable)
}

// The core runs in this process, so the list reads its recent routing decisions directly. An entry
// names its app by UID: the lookup per-app routing already made for it. A listed app's own server or proxy is named by
// the [saved] settings, which the running core was built from, not by the draft. Policy exits keep their immutable
// dispatch-time labels resolved from the matching revision map rather than today's active member.
@Composable private fun ConnectionsTab(
    activity: MainActivity,
    apps: List<JSONObject>,
    loading: Boolean,
    packages: List<String>,
    saved: JSONObject,
    servers: List<PerAppList.TargetServer>,
    serverNames: Map<String, String>,
    add: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val perAppOff = saved.string("perAppMode") == "off"
    // Read once per list, not at each poll of the connections.
    val listed = remember(saved) { saved.strings("perAppProcesses") }
    val savedTargets = remember(saved) { targetMap(saved.optJSONObject("perAppTargets")) }
    val shown = remember(servers) { servers.mapTo(HashSet()) { it.id } }
    val recent = rememberRecentConnections(activity.repository)
    val byUid = apps.groupBy { it.optInt("uid").toString() }
    val clock = remember { java.text.DateFormat.getTimeInstance(java.text.DateFormat.MEDIUM) }
    Column(modifier.fillMaxSize().padding(top = 12.dp, bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(tr(R.string.recent_connections_help), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (perAppOff) Text(tr(R.string.per_app_off_connections), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        when {
            !recent.read || loading -> LinearProgressIndicator(Modifier.fillMaxWidth())
            recent.epoch == 0L -> Text(tr(R.string.connect_to_see_connections), Modifier.testTag("per-app-connections-disconnected"))
            recent.entries.isEmpty() -> Text(tr(R.string.no_connections_yet))
            else -> LazyColumn(Modifier.weight(1f).fillMaxWidth().testTag("per-app-connections-list")) {
                items(recent.entries.values.sortedByDescending { it.optLong("key") }.take(200), key = { it.optLong("key") }) { entry ->
                    val rules = entry.strings("rules")
                    // Each listed per-app rule is numbered, and one target can have several: elarni-per-app-listed-0, -1, ...
                    val listedRule = rules.any { it.startsWith("elarni-per-app-listed") }
                    val app = if (entry.string("owner") == "found") byUid[entry.string("name")]?.firstOrNull() else null
                    val title = when (entry.string("owner")) {
                        "found" -> app?.string("name") ?: tr(R.string.connection_uid, entry.string("name"))
                        "unknown" -> tr(R.string.unidentified_traffic)
                        else -> tr(R.string.app_not_looked_up)
                    }
                    val host = entry.string("host").let { if (':' in it) "[$it]" else it }
                    val uidPackages = if (entry.string("owner") == "found") byUid[entry.string("name")].orEmpty().map { it.string("package") } else emptyList()
                    val key = entry.optLong("key")
                    val historical = recent.exits[key]
                    val route = listOfNotNull(when (entry.string("kind")) {
                        "direct" -> tr(R.string.direct); "block" -> tr(R.string.connection_blocked); "dns" -> tr(R.string.connection_dns)
                        "routing" -> tr(R.string.connection_routing)
                        else -> historical?.let(::formatHistoricalExit) ?: when (val through = PerAppList.connectionTarget(entry.string("outbound"), uidPackages, listed, savedTargets, shown)) {
                            is PerAppList.Through.Server -> tr(R.string.connection_through_named, serverNames.getValue(through.id))
                            is PerAppList.Through.Proxy -> tr(R.string.connection_through_proxy, through.address)
                            null -> tr(R.string.connection_through_server)
                        }
                    }, tr(R.string.connection_per_app_rule).takeIf { listedRule },
                        tr(R.string.connection_not_listed).takeIf { "elarni-per-app-other" in rules }).joinToString(" · ")
                    val pkg = app?.string("package")
                    Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).testTag("per-app-connection-$key"), verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Column(Modifier.weight(1f)) {
                            Text(title, style = MaterialTheme.typography.bodyLarge)
                            Text("$host:${entry.optInt("port")} · ${entry.string("network").uppercase()} · ${clock.format(java.util.Date(entry.optLong("time")))}",
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(route, Modifier.testTag("connection-exit-$key"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if (pkg != null && pkg !in packages && !listedRule) {
                            TextButton({ add(pkg) }, modifier = Modifier.testTag("per-app-add-connection-$key")) { Text(tr(R.string.add_to_list)) }
                        }
                    }
                }
            }
        }
    }
}

/** [shares] names the other installed apps with this app's UID, which share one rule with it. */
@Composable private fun InstalledAppRow(app: JSONObject, selected: Boolean, enabled: Boolean, activity: MainActivity, shares: List<String> = emptyList(), change: (Boolean) -> Unit) {
    val packageName = app.string("package")
    var icon by remember(packageName) { mutableStateOf<ImageBitmap?>(null) }
    LaunchedEffect(packageName) {
        icon = withContext(Dispatchers.IO) { runCatching { activity.packageManager.getApplicationIcon(packageName).toBitmap(96, 96).asImageBitmap() }.getOrNull() }
    }
    Row(Modifier.fillMaxWidth().heightIn(min = 64.dp).testTag("per-app-$packageName").toggleable(selected, enabled = enabled, role = Role.Checkbox, onValueChange = change),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        val description = tr(R.string.app_icon, app.string("name"))
        if (icon != null) Image(icon!!, description, Modifier.size(40.dp))
        else Box(Modifier.size(40.dp).semantics { contentDescription = description }, contentAlignment = Alignment.Center) { RouteIcon("apps", color = MaterialTheme.colorScheme.onSurfaceVariant) }
        Column(Modifier.weight(1f)) {
            Text(app.string("name"), style = MaterialTheme.typography.bodyLarge)
            Text(packageName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (shares.isNotEmpty()) {
                val names = PerAppList.fewNames(shares) { shown, more -> trPlural(R.plurals.names_and_more, more, shown, more) }
                Text(tr(R.string.shares_one_rule_with, names), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Checkbox(selected, null, enabled = enabled)
    }
}

internal fun prettyJson(value: JSONObject): String =
    Regex("""\\(.)""").replace(value.toString(2)) { if (it.groupValues[1] == "/") "/" else it.value }

/** The routing profile's JSON, as on the desktop; Rules, DNS and Advanced are in [RoutingRulesEditor]. */
@Composable fun RoutingJsonEditor(catalog: Catalog, record: JSONObject?, busy: Boolean, activity: MainActivity, done: () -> Unit) {
    val existing = record?.mapObject("profile")
    val original = if (existing != null) existing else {
        val presetsState by rememberRoutingPresets()
        val presets = (presetsState as? PresetsState.Ready)?.data ?: run {
            PresetsFallback(presetsState)
            return
        }
        presets.profileDefaults
    }
    RoutingJsonEditorContent(catalog, original, record, busy, activity, done)
}

@Composable private fun RoutingJsonEditorContent(catalog: Catalog, original: JSONObject, record: JSONObject?, busy: Boolean, activity: MainActivity, done: () -> Unit) {
    val id = record?.string("id") ?: ""
    val hasLocalPolicy = record?.optJSONObject("policy") != null
    var raw by rememberDraft(activity, "routing-json-$id") { prettyJson(original) }
    val openedText = rememberDraft(activity, "routing-opened-text-$id") { raw }.value
    val openedRevision = rememberDraft(activity, "routing-json-rev-$id") { catalog.revision.toString() }.value
    val openedProfile = rememberDraft(activity, "routing-json-stored-$id") { PolicyEditingSupport.storedProfile(record).toString() }.value
    val dirty = raw != openedText
    fun save(move: String? = null) = activity.saveReviewed("saveRouting", obj("id" to id, "text" to raw).apply {
        if (id.isNotEmpty()) put("expectedRevision", PolicyEditingSupport.revisionToSave(openedRevision.toLong(), JSONObject(openedProfile), catalog.revision, PolicyEditingSupport.storedProfile(record)))
    }, move)
    SaveOnLeave(activity, dirty) { move -> save(move) }
    Column(Modifier.fillMaxSize()) {
        FormColumn(Modifier.weight(1f), bottomPadding = 24.dp) {
            if (hasLocalPolicy) {
                Text(
                    tr(R.string.policy_json_portable_only_note),
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(Palette.infoBackground.current)
                        .padding(12.dp).testTag("routing-json-policy-note"),
                    style = MaterialTheme.typography.bodySmall,
                    color = Palette.info.current,
                )
            }
            OutlinedTextField(raw, { raw = it }, Modifier.fillMaxWidth(), label = { Text(tr(R.string.routing_json)) }, minLines = 12, maxLines = 22,
                textStyle = LocalTextStyle.current.copy(fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace), keyboardOptions = KeyboardOptions(autoCorrectEnabled = false))
        }
        if (dirty) SaveBar(busy, done) { save() }
    }
}

/** A server's stored Xray JSON, as on the desktop; saving checks that it is still one server the compiler takes. */
@Composable fun NodeConfigEditor(catalog: Catalog, id: String, busy: Boolean, activity: MainActivity, done: () -> Unit) {
    SecureWindow(activity)
    // A refresh can take the server away, or its provider can start hiding it, while this is open.
    if (catalog.nodeOrNull(id) == null || catalog.configRefusal(id) != null) { EmptyDetail(); return }
    val original = remember(id) { prettyJson(catalog.node(id).getJSONObject("config")) }
    var text by rememberDraft(activity, "node-config-$id") { original }
    val dirty = text != original
    fun save(move: String? = null) = activity.saveReviewed("updateNodeConfig", obj("id" to id, "text" to text), move)
    SaveOnLeave(activity, dirty) { move -> save(move) }
    Column(Modifier.fillMaxSize()) {
        FormColumn(Modifier.weight(1f), bottomPadding = 24.dp) {
            OutlinedTextField(text, { text = it }, Modifier.fillMaxWidth().testTag("node-config-json"), label = { Text("Xray JSON") }, minLines = 12, maxLines = 22,
                textStyle = LocalTextStyle.current.copy(fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace), keyboardOptions = KeyboardOptions(autoCorrectEnabled = false))
            val source = catalog.sourceFor(id)
            if (source.has("url")) Text(tr(R.string.next_refresh_replaces_your_edits, source.string("name")), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            // It holds the server's keys, so Android 13 and later keep it out of the clipboard preview.
            TextButton({ activity.copy(text, sensitive = true) }) { Text(tr(R.string.copy)) }
        }
        if (dirty) SaveBar(busy, done) { save() }
    }
}

/** What a saved backup left out and why, in one message, as on the desktop; null when it left out nothing. */
fun backupLeftOut(excluded: List<JSONObject>): String? {
    val (forbidden, unrefreshed) = excluded.partition { it.string("reason") == "sharing_disabled" }.let { (a, b) -> a.map { it.string("name") } to b.map { it.string("name") } }
    return listOfNotNull(
        forbidden.takeIf { it.isNotEmpty() }?.let { trPlural(R.plurals.backup_saved_without_forbidden, it.size, it.size, it.joinToString(", ")) },
        unrefreshed.takeIf { it.isNotEmpty() }?.let {
            trPlural(if (forbidden.isEmpty()) R.plurals.backup_saved_without_unrefreshed else R.plurals.backup_also_without_unrefreshed, it.size, it.size, it.joinToString(", "))
        },
    ).joinToString(" ").ifEmpty { null }
}

@Composable fun BackupEditor(restore: Boolean, busy: Boolean, activity: MainActivity, done: () -> Unit) {
    SecureWindow(activity)
    var password by rememberDraft(activity, "backup-password") { "" }; var repeat by rememberDraft(activity, "backup-repeat") { "" }; var error by remember { mutableStateOf<String?>(null) }
    FormColumn {
        Text(if (restore) tr(R.string.restore_replaces_this_device_s_subscriptions) else tr(R.string.the_encrypted_backup_contains_subscriptions_servers), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        OutlinedTextField(password, { password = it }, label = { Text(tr(R.string.backup_password)) }, visualTransformation = PasswordVisualTransformation(), singleLine = true, modifier = Modifier.fillMaxWidth(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
        if (!restore) OutlinedTextField(repeat, { repeat = it }, label = { Text(tr(R.string.repeat_password)) }, visualTransformation = PasswordVisualTransformation(), singleLine = true, modifier = Modifier.fillMaxWidth(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
        Text(tr(R.string.use_at_least_12_characters), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        EditorActions(busy, done, {
            if (!restore && password != repeat) error = tr(R.string.the_passwords_do_not_match)
            else if (restore) activity.saveReviewed("restore", obj("text" to (activity.interaction.restore ?: ""), "password" to password))
            else activity.run("backup", obj("password" to password)) { password = ""; repeat = ""; activity.save(it.getString("text"), "elarni-backup.rvbackup", backupLeftOut(it.objects("excluded"))); done() }
        }, if (restore) tr(R.string.restore) else tr(R.string.export_backup))
    }
}

private val sourceAdvancedKeys = listOf("userAgent", "connectAddress", "httpHost", "fragmentLength", "fragmentInterval")

internal fun sourceAdvancedCount(values: Map<String, String>): Int =
    sourceAdvancedKeys.count { !values[it].isNullOrEmpty() }

/** The download options to save: what the editor holds, and of the [saved] ones what the subscription's page changes instead. */
internal fun sourceOptionsPayload(saved: JSONObject, customRefresh: Boolean, values: Map<String, String>): JSONObject = JSONObject().apply {
    if (customRefresh) put("refreshHours", values["refreshHours"].orEmpty())
    sourceAdvancedKeys.forEach { key -> values[key]?.takeIf(String::isNotEmpty)?.let { put(key, it) } }
    if (!sendsDeviceData(saved)) put("deviceData", "off")
}

/** Whether downloads with these [options] name this device to the provider. */
internal fun sendsDeviceData(options: JSONObject): Boolean = options.string("deviceData") != "off"

/** The arguments of "sourceOptions" that change only whether [source]'s downloads name this device. */
internal fun deviceDataChange(source: JSONObject, send: Boolean): JSONObject = obj("id" to source.string("id"),
    "options" to source.mapObject("fetchOptions").copy().apply { if (send) remove("deviceData") else put("deviceData", "off") },
    "fallbackHosts" to (source.optJSONArray("fallbackHosts") ?: JSONArray()))

@Composable fun SourceOptionsEditor(catalog: Catalog, id: String, busy: Boolean, activity: MainActivity, done: () -> Unit) {
    val source = catalog.sources.firstOrNull { it.string("id") == id }
    if (source == null) { EmptyDetail(); return }
    val options = source.mapObject("fetchOptions")
    val values = remember(id, activity.interaction) {
        activity.interaction.fields("source-options-$id") {
            buildMap {
                val savedRefresh = options.string("refreshHours")
                put("refreshHours", savedRefresh)
                put("customRefresh", savedRefresh.isNotEmpty().toString())
                sourceAdvancedKeys.forEach { put(it, options.string(it)) }
            }
        }
    }
    var fallback by rememberDraft(activity, "source-fallback-$id") { source.strings("fallbackHosts").joinToString("\n") }
    val customRefresh = values["customRefresh"] == "true"
    val advancedCount = sourceAdvancedCount(values)
    var advancedOpen by rememberSaveable(id) { mutableStateOf(advancedCount > 0) }
    val provider = source.mapObject("metadata").optInt("updateIntervalHours")
    val scheduleHours = if (provider > 0) provider else catalog.settings.getInt("subscriptionAutoUpdateHours")
    val advancedFields = listOf(
        Triple("userAgent", tr(R.string.user_agent), tr(R.string.app_default)),
        Triple("connectAddress", tr(R.string.connect_address), tr(R.string.same_as_the_link)),
        Triple("httpHost", tr(R.string.http_host), tr(R.string.same_as_the_link)),
        Triple("fragmentLength", tr(R.string.tls_fragment_length), tr(R.string.off)),
        Triple("fragmentInterval", tr(R.string.tls_fragment_interval), tr(R.string.off)),
    )
    fun save(move: String? = null) {
        if (sourceAdvancedCount(values) > 0) advancedOpen = true
        activity.saveReviewed("sourceOptions", obj("id" to id, "options" to sourceOptionsPayload(options, customRefresh, values), "fallbackHosts" to JSONArray(lines(fallback))), move)
    }
    val opened = rememberDraft(activity, "source-options-$id-opened") { values.toSortedMap().toString() + fallback }.value
    val dirty = values.toSortedMap().toString() + fallback != opened
    SaveOnLeave(activity, dirty) { move -> save(move) }
    Column(Modifier.fillMaxSize()) {
    FormColumn(Modifier.weight(1f), bottomPadding = 24.dp) {
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(tr(R.string.source_refresh_section), Modifier.semantics { heading() }, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
            Column(Modifier.selectableGroup()) {
                Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(RoundedCornerShape(8.dp))
                    .selectable(!customRefresh, role = Role.RadioButton) { values["customRefresh"] = "false" }.padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    RadioButton(!customRefresh, null)
                    Column(Modifier.weight(1f)) {
                        Text(tr(if (provider > 0) R.string.provider_schedule else R.string.app_schedule), style = MaterialTheme.typography.bodyLarge)
                        Text(trPlural(R.plurals.every_hours, scheduleHours), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(RoundedCornerShape(8.dp))
                    .selectable(customRefresh, role = Role.RadioButton) { values["customRefresh"] = "true" }.padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    RadioButton(customRefresh, null)
                    Text(tr(R.string.my_own), Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
                }
            }
            if (customRefresh) {
                OutlinedTextField(values["refreshHours"].orEmpty(), { values["refreshHours"] = it }, Modifier.fillMaxWidth().padding(top = 4.dp),
                    label = { Text(tr(R.string.hours_1_168)) }, singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number, autoCorrectEnabled = false))
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(tr(R.string.fallback_hosts), Modifier.semantics { heading() }, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
            TextField(tr(R.string.one_host_per_line), fallback, 3) { fallback = it }
            Text(tr(R.string.fallback_hosts_help), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        val boxShape = RoundedCornerShape(12.dp)
        Column(Modifier.fillMaxWidth().clip(boxShape).border(1.dp, MaterialTheme.colorScheme.outlineVariant, boxShape)) {
            Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).testTag("source-advanced")
                .semantics { stateDescription = tr(if (advancedOpen) R.string.expanded else R.string.collapsed) }
                .clickable(role = Role.Button) { advancedOpen = !advancedOpen }.padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(tr(R.string.advanced), style = MaterialTheme.typography.bodyLarge)
                    Text(tr(R.string.source_advanced_help), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Text(if (advancedCount == 0) tr(R.string.none_set) else tr(R.string.source_advanced_set_count, advancedCount),
                    Modifier.clip(RoundedCornerShape(99.dp)).background(MaterialTheme.colorScheme.surfaceContainerHigh).padding(horizontal = 8.dp, vertical = 3.dp),
                    style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                RouteIcon(if (advancedOpen) "collapse" else "expand", color = MaterialTheme.colorScheme.onSurfaceVariant, iconSize = 20.dp)
            }
            if (advancedOpen) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    advancedFields.forEach { (key, label, placeholder) ->
                        OutlinedTextField(values[key].orEmpty(), { values[key] = it }, Modifier.fillMaxWidth(),
                            label = { Text(label) }, placeholder = { Text(placeholder) }, singleLine = true,
                            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false))
                    }
                }
            }
        }
    }
    if (dirty) SaveBar(busy, done) { save() }
    }
}

@Composable fun AutomationEditor(catalog: Catalog, busy: Boolean, activity: MainActivity, done: () -> Unit) {
    val saved = catalog.data.optJSONObject("automation") ?: Automation.defaults()
    val savedTargets = remember(saved) { saved.objects("targets") }
    val initialAutomatic = remember(savedTargets) { Automation.targetsAreAutomatic(savedTargets) }
    val available = remember(catalog) { catalog.nodes.filter { it.string("format") == "xrayProfile" }.map { it.string("id") }.toSet() }
    var enabled by rememberSaveable { mutableStateOf(saved.optBoolean("enabled")) }
    var fastest by rememberSaveable { mutableStateOf(saved.string("policy") == "lowestLatency") }
    var chosen by rememberSaveable { mutableStateOf(Automation.planDraftNodes(saved, available)) }
    var automatic by rememberSaveable { mutableStateOf(initialAutomatic) }
    val customId = rememberDraft(activity, "automation-target-id") { if (initialAutomatic) newId() else savedTargets.first().string("id") }.value
    var customUrl by rememberDraft(activity, "automation-target-url") { if (initialAutomatic) "" else savedTargets.first().string("url") }
    var customStatus by rememberDraft(activity, "automation-target-status") { if (initialAutomatic) "204" else savedTargets.first().opt("expectedStatus")?.toString() ?: "204" }
    var customBody by rememberDraft(activity, "automation-target-body") { if (initialAutomatic) "" else savedTargets.first().string("expectedBody") }
    val keptSecondJSON = rememberDraft(activity, "automation-kept-second") { if (initialAutomatic) "" else savedTargets.getOrNull(1)?.toString() ?: "" }.value
    val keptSecond = remember(keptSecondJSON) { keptSecondJSON.takeIf(String::isNotEmpty)?.let(::JSONObject) }
    var pickingBackup by rememberSaveable { mutableStateOf(false) }
    val locations = remember { ServerLocations(activity) }
    // A provider refresh can remove a chosen server, which then has no row to clear it with.
    val backups = Automation.planBackups(chosen, catalog.selected, available)
    fun setBackups(next: List<String>) { chosen = listOf(catalog.selected).filter { it in available } + next }
    val primaryTarget = obj("id" to customId, "url" to customUrl, "expectedStatus" to (customStatus.toIntOrNull() ?: customStatus), "expectedBody" to customBody)
    val planned = remember(automatic, backups.isNotEmpty(), customId, customUrl, customStatus, customBody, keptSecondJSON) {
        Automation.planTargets(automatic, backups.isNotEmpty(), primaryTarget, keptSecond)
    }
    fun planState(nodes: List<String> = chosen) = listOf(fastest, nodes, automatic, customUrl, customStatus, customBody).toString()
    fun draftState(nodes: List<String> = chosen) = "$enabled:${planState(nodes)}"
    // The switch saves itself with the page as it stands: turning recovery on alone would save it without its servers.
    var opened by rememberDraft(activity, "automation-opened") { draftState() }
    fun save(move: String? = null, stay: Boolean = false) {
        val source = catalog.sources.firstOrNull { it.objects("nodes").any { n -> n.string("id") == catalog.selected } }?.string("id") ?: ""
        val result = Automation.planSave(saved, enabled, fastest, chosen, catalog.selected, available, planned.targets, planState() != opened.substringAfter(':'))
        val russian = result.nodeIDs.filter { locations.russianEntry(catalog.node(it).string("name")) }
        val args = obj("configuration" to obj("schemaVersion" to 1, "enabled" to enabled, "policy" to result.policy, "subscriptionID" to source,
            "nodeIDs" to JSONArray(result.nodeIDs), "russianEntryNodeIDs" to JSONArray(russian), "targets" to JSONArray(result.targets)))
        val sent = draftState(); val flippedTo = enabled
        // A refused switch goes back; the rest of the page stays to be corrected.
        if (stay) activity.runShown("automation", args, failed = { if (enabled == flippedTo) enabled = !flippedTo }) {
            if (draftState() == sent) {
                val nextNodes = if (result.policy == "fixed") emptyList() else result.nodeIDs
                chosen = nextNodes; opened = draftState(nextNodes)
            } else opened = sent
        }
        else activity.saveReviewed("automation", args, move)
    }
    val flipped = rememberAutoApply(activity) {
        if (draftState() != opened) save(stay = true)
        else if (activity.interaction.saveStatus == "saving") activity.interaction.saveStatus = ""
    }
    val dirty = draftState() != opened
    SaveOnLeave(activity, dirty) { move -> save(move) }
    // The switch saves itself after its pause; the bar is for the rest of the page.
    val typed = dirty && "${!enabled}:${planState()}" != opened
    val canEnable = catalog.selected in available
    Column(Modifier.fillMaxSize()) {
    SettingsColumn(Modifier.weight(1f), bottomPadding = 24.dp) {
        SettingsGroup {
            SettingsSwitch(tr(R.string.restore_connection_automatically), enabled,
                if (!enabled && !canEnable) tr(R.string.recovery_select_server_first) else tr(R.string.stop_always_cancels_it),
                enabled = !busy && (enabled || canEnable)) { enabled = it; flipped() }
        }
        if (enabled) {
            val selectedName = catalog.nodeOrNull(catalog.selected)?.string("name") ?: tr(R.string.no_server_selected)
            val listed = backups.toSet() + catalog.selected
            val unlisted = catalog.sources.mapNotNull { source ->
                val rest = source.objects("nodes").filter { it.string("format") == "xrayProfile" && it.string("id") !in listed }
                rest.takeIf { it.isNotEmpty() }?.let { source to it }
            }
            @Composable fun stepBadge(number: Int) {
                Box(Modifier.defaultMinSize(24.dp, 24.dp).background(MaterialTheme.colorScheme.primaryContainer, RoundedCornerShape(50)).padding(horizontal = 4.dp), contentAlignment = Alignment.Center) {
                    Text("$number", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
                }
            }
            SettingsGroup(tr(R.string.if_the_connection_drops),
                footer = if (backups.isNotEmpty()) "${tr(R.string.if_none_works_elarni_stops)} ${tr(R.string.backups_on_tcp_443_are_tried_first)}" else "") {
                SettingsTile(tr(R.string.reconnect_to_server, selectedName), tr(R.string.your_selected_server), leading = { stepBadge(1) })
                backups.forEachIndexed { position, id ->
                    SettingsTile(tr(R.string.then_try_server, catalog.node(id).string("name")), catalog.sourceFor(id).string("name"),
                        leading = { stepBadge(position + 2) },
                        trailing = {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                if (backups.size > 1) {
                                    val canUp = position > 0
                                    val canDown = position < backups.lastIndex
                                    IconButton({ val items = backups.toMutableList(); items[position] = items[position - 1]; items[position - 1] = id; setBackups(items) }, enabled = canUp, colors = actionIconColors()) {
                                        RouteIcon("collapse", tr(R.string.move_group_up), iconSize = 20.dp)
                                    }
                                    IconButton({ val items = backups.toMutableList(); items[position] = items[position + 1]; items[position + 1] = id; setBackups(items) }, enabled = canDown, colors = actionIconColors()) {
                                        RouteIcon("expand", tr(R.string.move_group_down), iconSize = 20.dp)
                                    }
                                }
                                IconButton({ setBackups(backups - id) }, colors = actionIconColors()) {
                                    RouteIcon("close", tr(R.string.remove_backup), iconSize = 20.dp)
                                }
                            }
                        })
                }
                if (unlisted.isNotEmpty()) SettingsTile(tr(R.string.add_a_backup_server), titleColor = MaterialTheme.colorScheme.primary,
                    leading = { RouteIcon("add", color = MaterialTheme.colorScheme.primary) }) { pickingBackup = true }
            }
            if (pickingBackup && unlisted.isNotEmpty()) AlertDialog(
                onDismissRequest = { pickingBackup = false },
                title = { Text(tr(R.string.add_a_backup_server)) },
                confirmButton = {},
                dismissButton = { TextButton({ pickingBackup = false }) { Text(tr(R.string.cancel)) } },
                text = {
                    Column(Modifier.verticalScroll(rememberScrollState()).selectableGroup()) {
                        unlisted.forEachIndexed { groupIndex, (source, rest) ->
                            Text(source.string("name"), Modifier.padding(top = if (groupIndex == 0) 0.dp else 12.dp, bottom = 4.dp),
                                style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            rest.forEach { node ->
                                Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).selectable(false, role = Role.RadioButton) { setBackups(backups + node.string("id")); pickingBackup = false },
                                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                                    RadioButton(false, null)
                                    Text(node.string("name"), style = MaterialTheme.typography.bodyLarge)
                                }
                            }
                        }
                    }
                },
            )
            if (backups.isNotEmpty()) SettingsGroup {
                SettingsSwitch(tr(R.string.use_fastest_backup_instead_of_order), fastest) { fastest = it }
            }
            val checkFooter = if (automatic) tr(if (backups.isEmpty()) R.string.check_automatic_single else R.string.check_automatic_pair)
            else planned.secondHost?.let { host -> tr(if (planned.secondAutomatic) R.string.second_check_added_automatically else R.string.second_check_host, host) }.orEmpty()
            SettingsGroup(footer = checkFooter) {
                SettingsChoice(tr(R.string.how_the_connection_is_checked), if (automatic) "auto" else "custom",
                    listOf("auto", "custom"), listOf(tr(R.string.automatic), tr(R.string.my_own_address))) { automatic = it == "auto" }
            }
            if (!automatic) SettingsGroup {
                SettingsText(tr(R.string.target_url), customUrl, customUrl) { customUrl = it }
                SettingsText(tr(R.string.expected_http_status), customStatus, customStatus, number = true) { customStatus = it }
                SettingsText(tr(R.string.expected_response_body), customBody, customBody, lines = 2) { customBody = it }
            }
        }
    }
    if (typed) SaveBar(busy, done) { save() }
    }
}

@Composable fun PingEditor(id: String, state: AppState, activity: MainActivity, sourceId: String = "") {
    val catalog = remember(state.catalog) { Catalog(state.catalog, snapshot = true) }
    val saved = catalog.settings
    var protocol by rememberSaveable { mutableStateOf(saved.string("probeMode", "proxy")) }; var url by rememberSaveable { mutableStateOf(saved.string("probeURL", "https://www.gstatic.com/generate_204")) }
    var timeout by rememberSaveable { mutableStateOf(saved.optInt("probeTimeout", 5).toString()) }; var method by rememberSaveable { mutableStateOf(saved.string("probeMethod", "GET")) }
    var mode by rememberSaveable { mutableStateOf(saved.string("probeVariant", "default")) }
    val clock by rememberClock()
    var expected by rememberSaveable { mutableStateOf(saved.optInt("probeExpectedStatus", 204).toString()) }; var body by rememberDraft(activity, "ping-body-$id") { saved.string("probeExpectedBody") }
    SettingsColumn {
        SettingsGroup {
            SettingsChoice(tr(R.string.test_method), protocol, listOf("proxy", "tcp", "icmp"), listOf(tr(R.string.proxy), tr(R.string.direct_tcp_2), tr(R.string.direct_icmp_2)), enabled = !state.busy) { protocol = it }
            SettingsText(tr(R.string.timeout_1_15_s), timeout, settingUnitSummary("probeTimeout", timeout, { tr(R.string.seconds_value, it) }) ?: timeout, number = true, enabled = !state.busy, label = tr(R.string.seconds_1_15)) { timeout = it }
            if (protocol == "proxy") {
                SettingsText(tr(R.string.test_url), url, url, enabled = !state.busy) { url = it }
                SettingsChoice(tr(R.string.http_method), method, listOf("HEAD", "GET"), enabled = !state.busy) {
                    method = it
                    if (it == "HEAD") body = ""
                }
                SettingsChoice(tr(R.string.test_mode), mode, listOf("default", "double", "keepalive"), listOf(tr(R.string.single_request), tr(R.string.double_request), "Keep-alive"), enabled = !state.busy) { mode = it }
                SettingsText(tr(R.string.expected_http_status), expected, expected, number = true, enabled = !state.busy) { expected = it }
                val headMethod = method == "HEAD"
                SettingsText(tr(R.string.expected_response_body), body, if (headMethod) tr(R.string.head_no_response_body) else body, lines = 2, enabled = !state.busy && !headMethod) { body = it }
            }
        }
        Button({
            // The core requires both expectations (an empty body expects an empty response) and admits 1–15 s.
            activity.run("ping", obj("id" to id, "sourceId" to sourceId, "protocol" to protocol, "timeout" to (timeout.toIntOrNull()?.coerceIn(1, 15) ?: 0), "url" to url,
                "method" to method, "mode" to mode, "expectedStatus" to (expected.toIntOrNull() ?: 0), "expectedBody" to if (method == "HEAD") "" else body))
        }, Modifier.fillMaxWidth().padding(top = 4.dp), enabled = !state.busy, colors = accentButtonColors()) { Text(tr(R.string.run_test)) }
        val scopedIds = remember(catalog, sourceId) { catalog.sources.firstOrNull { it.string("id") == sourceId }?.objects("nodes")?.map { it.string("id") }?.toSet() ?: emptySet() }
        val results = state.pings.filterKeys { (id.isEmpty() || it == id) && (sourceId.isEmpty() || it in scopedIds) }
        if (results.isNotEmpty()) SettingsGroup {
            results.forEach { (nodeID, result) ->
                val node = catalog.nodeOrNull(nodeID)
                // A failure names the apps it named; their labels are read once per result, not at each tick of the clock.
                val outcome = key(nodeID) { remember(result) { if (result.string("status") == "success") tr(R.string.ms_value, result.optLong("latencyMs"))
                    else if (pingUncheckable(result)) tr(R.string.this_server_cannot_be_checked_so) else errorMessage(result.string("error"), apps = result.strings("apps")) } }
                SettingsTile("${node?.string("name") ?: tr(R.string.server_word)}: $outcome",
                    "${pingScope(result)} · ${date(result.optDouble("timestamp"))}${if (node == null || !pingFresh(node, result, clock)) " · " + tr(R.string.outdated) else ""}")
            }
        }
    }
}
