package com.elarni

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.SubcomposeLayout
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsPropertyKey
import androidx.compose.ui.semantics.SemanticsPropertyReceiver
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONObject

/*
 * The Routing tab: the checks a connection passes, in the order Elarni makes them (network routes, the Apps list, the
 * profile's rules, everything else), with the profile's DNS under them, as the desktop page shows them
 * (lib/routing_overview.dart). The domain library reads the profile (routingOverview) and checks a typed site or address
 * (routingCheck) off the main thread; this file renders and localizes what it says.
 */

/** Whether a part of the path is dimmed because a check stops elsewhere; tests read it, TalkBack does not. */
val RoutingDimmed = SemanticsPropertyKey<Boolean>("RoutingDimmed")
private var SemanticsPropertyReceiver.routingDimmed by RoutingDimmed
/** Whether a chip is ringed because a check stops at its rule. */
val RoutingRinged = SemanticsPropertyKey<Boolean>("RoutingRinged")
private var SemanticsPropertyReceiver.routingRinged by RoutingRinged

private const val FADED = 0.38f

/** Which profile the tab shows: the one picked to look at ([viewed]), else the one the chosen server's subscription runs. */
class RoutingShown(catalog: Catalog, viewed: String) {
    private val source = catalog.selected.takeIf(String::isNotEmpty)?.let { runCatching { catalog.sourceFor(it) }.getOrNull() }
    /** The chosen server's subscription ID and name; null when no server is chosen. */
    val subscriptionId: String? = source?.string("id")
    val subscriptionName: String? = source?.string("name")
    val assignedId: String? = source?.let { catalog.assignments.string(it.string("id")) }?.takeIf(String::isNotEmpty)
    val assigned: JSONObject? = catalog.routes.firstOrNull { it.string("id") == assignedId }
    val shown: JSONObject? = catalog.routes.firstOrNull { it.string("id") == viewed } ?: assigned
    /** Whether the tab shows a profile the subscription does not run. */
    val viewing = subscriptionName != null && shown != null && shown.string("id") != assignedId
    /** The shown profile when it is on: off, its rules apply nowhere. */
    val active: JSONObject? = shown?.takeIf { it.optBoolean("enabled", true) }
}

private fun appLocale() = ElarniApplication.instance.resources.configuration.locales[0]
private fun countryName(code: String) = runCatching { java.util.Locale.Builder().setRegion(code).build().getDisplayCountry(appLocale()) }.getOrNull()
    ?.takeIf { it.isNotBlank() && !it.equals(code, true) } ?: code
internal fun formatted(count: Int) = java.text.NumberFormat.getIntegerInstance(appLocale()).format(count)

/** A rule's name as a chip shows it ([PathLabel], as the desktop's ruleLabel names it). */
internal fun ruleLabelText(label: PathLabel) = when (label.kind) {
    "private" -> tr(R.string.local_network)
    "country" -> countryName(label.value)
    "tld" -> tr(R.string.all_tld_sites, label.value)
    else -> label.value
}
/** A rule's name as a chip shows it, wrapping inverted geoip lists as "Not <name>". */
internal fun ruleLabelText(rule: PathRule): String {
    val base = ruleLabelText(rule.label)
    return if (rule.inverted && rule.listKind != null) tr(R.string.routing_outside, base) else base
}
/** What a list rule holds, with its size when its file is read; null for a rule that names no list. */
internal fun ruleSize(rule: PathRule): String? = when (rule.listKind) {
    "sites" -> rule.count?.let { trPlural(R.plurals.routing_sites_count, it, formatted(it)) } ?: tr(R.string.routing_sites_kind)
    "networks" -> rule.count?.let { trPlural(R.plurals.routing_networks_count, it, formatted(it)) } ?: tr(R.string.routing_networks_kind)
    else -> null
}
internal fun ruleName(rule: PathRule) = ruleSize(rule)?.let { tr(R.string.routing_list_label, ruleLabelText(rule), it) } ?: ruleLabelText(rule)
internal fun listName(url: String) = tr(R.string.routing_managed_list, runCatching { java.net.URI(url).host }.getOrNull()?.takeIf(String::isNotEmpty) ?: url)
/** A rule a check names: a downloaded list by its host, a profile rule by its name. */
private fun checkedName(rule: String, overview: PathOverview?) =
    if (Regex("^https?://", RegexOption.IGNORE_CASE).containsMatchIn(rule)) listName(rule) else overview?.rule(rule)?.let(::ruleName) ?: rule
/** Up to three [items], else two and how many more. */
private fun joined(items: List<String>) = if (items.size <= 3) items.joinToString(", ")
    else trPlural(R.plurals.names_and_more, items.size - 2, items.take(2).joinToString(", "), items.size - 2)

internal fun actionName(action: PathAction) = when (action) {
    PathAction.Block -> tr(R.string.rule_group_block); PathAction.Direct -> tr(R.string.rule_group_direct); PathAction.Proxy -> tr(R.string.rule_group_proxy)
}
// Block, Direct and Proxy keep their colours whatever the accent, so a group reads at a glance; the word says it too.
@Composable internal fun outcomeColors(action: PathAction): Pair<Color, Color> = when (action) {
    PathAction.Block -> Palette.dangerBackground.current to Palette.danger.current
    PathAction.Direct -> Palette.infoBackground.current to Palette.info.current
    PathAction.Proxy -> Palette.goodBackground.current to Palette.good.current
}
@Composable internal fun cautionColors() = Palette.warningBackground.current to Palette.warning.current
@Composable private fun failureColors() = Palette.dangerBackground.current to Palette.danger.current

@Composable internal fun PathTag(label: String, colors: Pair<Color, Color>, icon: String? = null, modifier: Modifier = Modifier) {
    Row(modifier.background(colors.first, RoundedCornerShape(50)).padding(start = if (icon == null) 8.dp else 7.dp, end = 8.dp, top = 2.dp, bottom = 2.dp),
        verticalAlignment = Alignment.CenterVertically) {
        if (icon != null) { RouteIcon(icon, color = colors.second, iconSize = 12.dp); Spacer(Modifier.width(4.dp)) }
        Text(label, color = colors.second, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}
@Composable internal fun Outcome(action: PathAction, compact: Boolean = false) =
    PathTag(actionName(action), outcomeColors(action), if (compact) null else when (action) { PathAction.Block -> "block"; PathAction.Direct -> "forward"; PathAction.Proxy -> "lock" })

/** What a chip shows: [label], with a list's [detail] after it; [ring] when a check stops at it, [required] to keep it out of "N more". */
private data class ChipSpec(val key: String, val label: String, val detail: String? = null, val ring: Boolean = false, val dim: Boolean = false,
    val overlap: PathOverlap? = null, val tail: Boolean = false) {
    val required get() = ring || tail
}

@Composable private fun PathChip(chip: ChipSpec, modifier: Modifier = Modifier) {
    val scheme = MaterialTheme.colorScheme
    Row(modifier.testTag("routing-chip:${chip.key}").semantics { routingRinged = chip.ring; routingDimmed = chip.dim }.alpha(if (chip.dim) FADED else 1f)
        .border(if (chip.ring) 2.dp else 1.dp, if (chip.ring) scheme.primary else if (chip.overlap != null) cautionColors().second.copy(alpha = 0.45f) else scheme.outlineVariant, RoundedCornerShape(8.dp))
        .padding(horizontal = if (chip.ring) 7.dp else 8.dp, vertical = if (chip.ring) 3.dp else 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(buildAnnotatedString {
            append(chip.label)
            chip.detail?.let { withStyle(SpanStyle(color = scheme.onSurfaceVariant)) { append(" · $it") } }
        }, Modifier.weight(1f, fill = false), fontSize = 12.5.sp, maxLines = if (chip.tail) 2 else 1, overflow = TextOverflow.Ellipsis)
        chip.overlap?.let { overlap ->
            val (background, foreground) = cautionColors()
            Spacer(Modifier.width(5.dp))
            Text("⚠ " + if (overlap.never) tr(R.string.overlap_never_short) else "${overlap.taken}",
                Modifier.background(background, RoundedCornerShape(50)).padding(horizontal = 5.dp)
                    .semantics { contentDescription = if (overlap.never) tr(R.string.overlap_never_short) else trPlural(R.plurals.overlap_label, overlap.taken, overlap.taken) },
                color = foreground, fontSize = 11.sp, fontWeight = FontWeight.Bold, maxLines = 1)
        }
    }
}

/**
 * [chips] in at most [maxRows] rows, then a chip that says how many more ([more]). A required chip (one a check rings, or a
 * [ChipSpec.tail]) always shows, so a matched rule comes out of "N more"; tail chips come after it. Only the first chips
 * are measured: two rows never hold more of them.
 */
@Composable private fun ChipRows(chips: List<ChipSpec>, more: (Int) -> String, maxRows: Int = 2, moreKey: String = "more") {
    val candidates = remember(chips) {
        val required = chips.filter { it.required }
        (chips.filter { !it.required }.take(40) + required).let { kept -> chips.filter { it in kept } }
    }
    SubcomposeLayout(Modifier.fillMaxWidth()) { constraints ->
        val gap = 6.dp.roundToPx()
        val width = constraints.maxWidth
        val loose = Constraints(maxWidth = width)
        val measured = candidates.mapIndexed { index, chip -> subcompose(index) { PathChip(chip) }.first().measure(loose) }
        // The widest "N more" it can be, measured apart and without semantics; only the one placed is composed with them.
        val moreWidth by lazy { subcompose("estimate") { Box(Modifier.clearAndSetSemantics {}) { PathChip(ChipSpec(moreKey, more(chips.size))) } }.first().measure(loose).width }
        val optional = candidates.indices.filter { !candidates[it].required }
        // The chips shown with the first [k] optional ones, in their order, the more chip before the tail ones.
        fun pick(k: Int): List<Int> { val kept = optional.take(k).toSet(); return candidates.indices.filter { it in kept || candidates[it].required } }
        fun rows(items: List<Int>, moreWidth: Int?): Int {
            var rows = 1; var x = 0
            fun place(w: Int) { if (x > 0 && x + gap + w > width) { rows++; x = w } else x += (if (x > 0) gap else 0) + w }
            val tailStart = items.indexOfFirst { candidates[it].tail }.let { if (it < 0) items.size else it }
            items.forEachIndexed { i, index -> if (i == tailStart && moreWidth != null) place(moreWidth); place(measured[index].width) }
            if (tailStart == items.size && moreWidth != null) place(moreWidth)
            return rows
        }
        val hiddenAll = chips.size - candidates.size
        var shown = pick(optional.size)
        var moreCount = hiddenAll
        if (rows(shown, if (hiddenAll > 0) moreWidth else null) > maxRows) {
            // The most optional chips that fit with the more chip.
            var low = 0; var high = optional.size - 1
            while (low < high) {
                val mid = (low + high + 1) / 2
                if (rows(pick(mid), moreWidth) <= maxRows) low = mid else high = mid - 1
            }
            shown = pick(low); moreCount = chips.size - shown.size
        }
        val morePlaceable = if (moreCount > 0) subcompose("more") { PathChip(ChipSpec(moreKey, more(moreCount))) }.first().measure(loose) else null
        val tailStart = shown.indexOfFirst { candidates[it].tail }.let { if (it < 0) shown.size else it }
        val order = shown.take(tailStart).map { measured[it] } + listOfNotNull(morePlaceable) + shown.drop(tailStart).map { measured[it] }
        val positions = mutableListOf<Pair<Int, Int>>(); var x = 0; var y = 0; var rowHeight = 0
        order.forEach { placeable ->
            if (x > 0 && x + gap + placeable.width > width) { x = 0; y += rowHeight + gap; rowHeight = 0 }
            else if (x > 0) x += gap
            positions += x to y; x += placeable.width; rowHeight = maxOf(rowHeight, placeable.height)
        }
        layout(width, if (order.isEmpty()) 0 else y + rowHeight) { order.forEachIndexed { i, placeable -> placeable.place(positions[i].first, positions[i].second) } }
    }
}

/** A row of the path: [tag] in a column of its own, at most [tagMax] wide, beside [chips]. */
@Composable private fun Lane(tag: @Composable () -> Unit, chips: List<ChipSpec>, dim: Boolean, testTag: String, tagMax: Dp = Dp.Unspecified,
    more: (Int) -> String = { trPlural(R.plurals.routing_more_rules, it, it) }) {
    val alpha by animateFloatAsState(if (dim) FADED else 1f, label = "lane")
    Row(Modifier.fillMaxWidth().testTag(testTag).semantics { routingDimmed = dim }.alpha(alpha).padding(vertical = 6.dp)) {
        Box(Modifier.widthIn(min = 84.dp, max = tagMax).padding(end = 8.dp, top = 2.dp)) { tag() }
        Box(Modifier.weight(1f)) { ChipRows(chips, more, moreKey = "$testTag-more") }
    }
}

/** One check of the path: its number, and a card that opens its editor. [number] null leaves the number's place empty; [badge] follows the title, below it on a narrow screen. */
@Composable private fun PathStep(number: Int?, title: String, testTag: String, stop: Boolean = false, dim: Boolean = false, subtitle: String? = null,
    badge: (@Composable () -> Unit)? = null, trailing: (@Composable () -> Unit)? = null, onClick: (() -> Unit)? = null, content: @Composable ColumnScope.() -> Unit = {}) {
    val scheme = MaterialTheme.colorScheme
    val alpha by animateFloatAsState(if (dim) FADED else 1f, label = "step")
    Row(Modifier.fillMaxWidth().padding(start = 12.dp, end = 16.dp, bottom = 10.dp).testTag(testTag).semantics { routingDimmed = dim }.alpha(alpha),
        horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Box(Modifier.padding(top = 12.dp).size(26.dp).then(if (number == null) Modifier else Modifier.background(if (stop) scheme.primary else scheme.surfaceContainerHighest, CircleShape)),
            contentAlignment = Alignment.Center) {
            if (number != null) Text("$number", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = if (stop) scheme.onPrimary else scheme.onSurface)
        }
        Column(Modifier.weight(1f).clip(RoundedCornerShape(16.dp)).background(scheme.surfaceContainer)
            .then(if (onClick != null) Modifier.clickable(role = Role.Button, onClick = onClick) else Modifier).padding(horizontal = 14.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                val name = @Composable { Text(title, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold) }
                // The badge goes below the title when the two do not fit in one row, so a narrow screen does not cut its text.
                if (badge == null) name() else FlowRow(Modifier.weight(1f), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp),
                    itemVerticalAlignment = Alignment.CenterVertically) { name(); badge() }
                if (subtitle != null) Text(subtitle, Modifier.weight(1f), style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                else if (badge == null) Spacer(Modifier.weight(1f))
                trailing?.invoke()
                if (onClick != null) RouteIcon("forward", color = scheme.onSurfaceVariant, iconSize = 18.dp)
            }
            content()
        }
    }
}

@Composable internal fun Subtle(text: String, modifier: Modifier = Modifier) =
    Text(text, modifier, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)

/** Where the first proxy outbound of [node] carries UDP: an HTTP proxy does not. */
internal fun serverCarriesUdp(node: JSONObject) = node.mapObject("config").objects("outbounds")
    .firstOrNull { it.string("protocol") !in listOf("freedom", "blackhole", "dns") }?.string("protocol") != "http"

/** New profile: asks only for its name. Create adds a profile of the editor's defaults under it and gives [created] its
 *  id; nothing is assigned, and the screen it was asked on stays. */
@Composable internal fun NewRoutingProfileDialog(activity: MainActivity, busy: Boolean, dismiss: () -> Unit, created: (String) -> Unit) {
    val presetsState by rememberRoutingPresets()
    val presets = (presetsState as? PresetsState.Ready)?.data ?: run {
        if (presetsState is PresetsState.Failed) {
            AlertDialog(onDismissRequest = { if (!busy) dismiss() }, title = { Text(tr(R.string.new_profile)) }, text = {
                Text(tr(R.string.could_not_load_try_again), Modifier.testTag("routing-presets-error"), color = MaterialTheme.colorScheme.error)
            }, confirmButton = { TextButton(dismiss) { Text(tr(R.string.close)) } })
        }
        return
    }
    NewRoutingProfileDialogContent(presets, activity, busy, dismiss, created)
}

@Composable private fun NewRoutingProfileDialogContent(presets: RoutingPresetsData, activity: MainActivity, busy: Boolean, dismiss: () -> Unit, created: (String) -> Unit) {
    val initial = presets.profileDefaults.string("Name")
    // The name is ready to be typed over.
    var name by rememberSaveable(stateSaver = TextFieldValue.Saver) { mutableStateOf(TextFieldValue(initial, TextRange(0, initial.length))) }
    val focus = remember { FocusRequester() }
    LaunchedEffect(Unit) { focus.requestFocus() }
    AlertDialog(onDismissRequest = { if (!busy) dismiss() }, title = { Text(tr(R.string.new_profile)) }, text = {
        OutlinedTextField(name, { typed ->
            val text = Repository.singleLineName(typed.text)
            // The domain takes a name of at most 128 bytes.
            if (text.trim().toByteArray().size <= 128) name = typed.copy(text = text)
        }, Modifier.fillMaxWidth().focusRequester(focus).testTag("routing-new-profile-name"), label = { Text(tr(R.string.profile_name)) }, singleLine = true)
    }, confirmButton = {
        TextButton({
            dismiss()
            // What the editor's Save writes of a new profile under that name.
            activity.run("saveRouting", obj("id" to "", "text" to RoutingDraft.open(null, defaults = presets.profileDefaults).set("Name", name.text.trim()).compose(strict = true).toString())) { result ->
                result.optString("routeId").takeIf(String::isNotEmpty)?.let(created)
            }
        }, Modifier.testTag("routing-new-profile-create"), enabled = !busy && name.text.isNotBlank()) { Text(tr(R.string.create)) }
    }, dismissButton = { TextButton(dismiss, enabled = !busy) { Text(tr(R.string.cancel)) } })
}

/** The toolbar of the Routing tab: Import, a refresh of the shown profile's routing data and the menu of what else can be
 *  done to it. Without a shown profile, New profile in the menu's place. */
@Composable fun RoutingActions(catalog: Catalog, viewed: String, view: (String) -> Unit, busy: Boolean, expanded: Boolean, activity: MainActivity,
    navigate: (String, String) -> Unit, onShowConnections: () -> Unit = {}, confirm: (String, String, String, () -> Unit) -> Unit) {
    val state = remember(catalog, viewed) { RoutingShown(catalog, viewed) }
    val shown = state.shown
    var creating by rememberSaveable { mutableStateOf(false) }
    if (creating) NewRoutingProfileDialog(activity, busy, { creating = false }, view)
    if (shown == null) {
        if (expanded) TextButton({ creating = true }, enabled = !busy, modifier = Modifier.heightIn(min = 48.dp), colors = actionTextColors()) {
            RouteIcon("add"); Spacer(Modifier.width(8.dp)); Text(tr(R.string.new_profile))
        } else IconButton({ creating = true }, enabled = !busy, colors = actionIconColors()) {
            RouteIcon("add", tr(R.string.new_profile))
        }
        return
    }
    val id = shown.string("id")
    var open by remember { mutableStateOf(false) }
    var exportAction by rememberSaveable(id) { mutableStateOf<String?>(null) }
    IconButton({ activity.run("refreshRouting", obj("id" to id)) }, enabled = !busy, colors = actionIconColors()) { RouteIcon("refresh", tr(R.string.refresh_routing_data)) }
    Box {
        IconButton({ open = true }, Modifier.testTag("routing-actions"), colors = actionIconColors()) { RouteIcon("more", tr(R.string.actions_for, shown.string("name"))) }
        AppMenu(open, { open = false }) {
            @Composable fun Item(label: String, color: Color = Color.Unspecified, action: () -> Unit) =
                DropdownMenuItem({ Text(label, color = if (busy) Color.Unspecified else color) }, { open = false; action() }, enabled = !busy)
            Item(tr(R.string.edit_routing_and_dns)) { navigate("route", id) }
            if (catalog.policyGroups.isNotEmpty() || PolicyRouting.isPolicyActive(shown)) {
                Item(tr(R.string.policy_server_groups)) { navigate("policyGroups", "") }
            }
            Item(tr(R.string.recent_connections)) { onShowConnections() }
            Item(tr(R.string.edit_json)) { navigate("routeJSON", id) }
            Item(tr(R.string.profile_details)) { navigate("routeDetail", id) }
            val subscriptionId = state.subscriptionId
            val subscriptionName = state.subscriptionName
            if (subscriptionId != null && subscriptionName != null && state.assignedId == id) {
                Item(tr(R.string.routing_stop_using_for, subscriptionName)) {
                    activity.run("assignRouting", obj("id" to subscriptionId, "routeId" to "")) { view("") }
                }
            }
            HorizontalDivider()
            Item(tr(R.string.share_routing_profile)) { exportAction = "share" }
            Item(tr(R.string.policy_copy_portable_json)) { exportAction = "copy" }
            Item(tr(R.string.policy_share_qr_code)) { exportAction = "qr" }
            Item(tr(R.string.export_json)) { exportAction = "save" }
            Item(tr(R.string.duplicate)) {
                val before = catalog.routes.map { it.string("id") }.toSet()
                // The copy is shown, as on the desktop.
                activity.run("duplicateRouting", obj("id" to id)) {
                    Catalog(activity.repository.state.value.catalog).routes.firstOrNull { it.string("id") !in before }?.let { copy -> view(copy.string("id")) }
                }
            }
            Item(tr(R.string.new_profile)) { creating = true }
            val provider = shown.string("providerSubscriptionId").isNotEmpty()
            if (provider || shown.optBoolean("edited")) {
                HorizontalDivider()
                Item(tr(if (provider) R.string.reset_to_subscription_version else R.string.reset_to_original)) {
                    confirm(tr(R.string.reset_routing_profile), tr(R.string.this_discards_your_local_edits_and), tr(R.string.reset)) { activity.run("resetRouting", obj("id" to id)) }
                }
            }
            HorizontalDivider()
            Item(tr(R.string.delete), MaterialTheme.colorScheme.error) {
                confirm(tr(R.string.delete_this_routing_profile), tr(R.string.subscriptions_using_it_return_to_their), tr(R.string.delete)) {
                    activity.run("deleteRouting", obj("id" to id)) { if (viewed == id) view("") }
                }
            }
        }
    }
    exportAction?.let { action ->
        SafeRoutingExportDialog(id, action, busy, activity) { exportAction = null }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable fun RoutingScreen(
    catalog: Catalog,
    busy: Boolean,
    activity: MainActivity,
    viewed: String,
    view: (String) -> Unit,
    navigate: (String, String) -> Unit,
    tunnelOpen: Boolean = false,
    tunnelKeepDiscovery: Boolean = false,
    lockdown: Boolean = false,
    appState: AppState = AppState(catalog.data),
    showConnections: Boolean = false,
    onShowConnections: () -> Unit = {},
    onDismissConnections: () -> Unit = {},
) {
    val context = LocalContext.current
    val state = remember(catalog, viewed) { RoutingShown(catalog, viewed) }
    val settings = catalog.settings
    val listedProcesses = remember(settings) { settings.strings("perAppProcesses") }
    // The listed apps' names and UIDs, so shared-UID targets match Catalog.perAppTargets compilation.
    val appInfo by produceState(emptyMap<String, Pair<String, Int?>>(), listedProcesses) {
        value = withContext(Dispatchers.IO) {
            val manager = context.packageManager
            listedProcesses.associateWith { name ->
                val info = runCatching { manager.getApplicationInfo(name, 0) }.getOrNull()
                val display = info?.let { runCatching { manager.getApplicationLabel(it).toString() }.getOrNull() }?.takeIf(String::isNotBlank) ?: name
                display to info?.uid
            }
        }
    }
    val appUids = remember(appInfo) { appInfo.mapNotNull { (pkg, pair) -> pair.second?.let { pkg to it } }.toMap() }
    val apps = remember(settings, appUids) { PathApps.of(settings, appUids) }
    fun label(app: String) = appInfo[app]?.first ?: app
    val node = catalog.nodeOrNull(catalog.selected)
    val udp = node?.let(::serverCarriesUdp) ?: true
    // A full Xray configuration with its own rules or multi-outbound/direct graph decides any
    // connection delegated to Proxy (with or without a routing profile active).
    val nodeConfig = node?.mapObject("config")
    val nodeOutbounds = nodeConfig?.objects("outbounds").orEmpty()
    val serverRouting = (nodeConfig?.mapObject("routing")?.optJSONArray("rules")?.length() ?: 0) > 0 ||
        nodeOutbounds.size > 1 ||
        nodeOutbounds.firstOrNull()?.string("protocol") in setOf("freedom", "blackhole")
    val shown = state.shown
    val active = state.active
    val profileText = remember(active) { active?.mapObject("profile")?.toString() }
    val policyText = remember(active) { active?.optJSONObject("policy")?.toString() }
    val connected = appState.connection == "connected"
    val policyHealth = remember(catalog) { PolicyRouting.summarizePolicyHealth(catalog) }
    val usePolicyExplain = active != null && (PolicyRouting.isPolicyActive(active) || catalog.policyGroups.isNotEmpty() || appState.isPolicySession)
    val liveSnapshot = remember(
        appState.policyGroupsSnapshot, connected, appState.isPolicySession, catalog.revision,
        appState.runningCatalogRevision, appState.installedPolicyRevision, appState.usingPreviousConfig, appState.policySnapshotError,
    ) {
        PolicyLiveSnapshot.parse(
            raw = appState.policyGroupsSnapshot,
            connected = connected,
            expectPolicySession = appState.isPolicySession,
            catalogRevision = catalog.revision,
            runningCatalogRevision = appState.runningCatalogRevision,
            installedPolicyRevision = appState.installedPolicyRevision,
            usingPreviousConfig = appState.usingPreviousConfig,
            snapshotError = appState.policySnapshotError,
        )
    }
    val revisionDiverged = connected && appState.runningCatalogRevision > 0L && appState.pendingCatalogRevision > appState.runningCatalogRevision
    val revLabels = remember(liveSnapshot?.revision, liveSnapshot?.policySequence, catalog.revision, connected) {
        activity.repository.revisionLabelsSnapshot()
    }

    // The shown profile's overview, read off the main thread from its full geofiles (v2 when policy-aware, v1 when pure legacy).
    val overviewKey = active?.let {
        listOf(
            it.string("id"), profileText, policyText, it.string("assetRevision"), it.string("originalAssetRevision"),
            udp, usePolicyExplain, catalog.revision, !state.viewing,
            if (!state.viewing) liveSnapshot?.policySequence else null,
            if (!state.viewing) liveSnapshot?.stale else null,
            if (!state.viewing) liveSnapshot?.unknown else null,
            appState.usingPreviousConfig,
            catalog.policyGroups.toString(),
        )
    }
    var loadedLegacy by remember { mutableStateOf<Pair<Any?, Pair<PathOverview?, String?>>?>(null) }
    var loadedPolicy by remember { mutableStateOf<Pair<Any?, RoutingExplainResult<PolicyPathOverview>>?>(null) }
    LaunchedEffect(overviewKey) {
        if (active == null || profileText == null) return@LaunchedEffect
        if (usePolicyExplain) {
            val result = withContext(Dispatchers.IO) {
                val files = runCatching { RoutingAssets(context).originals(active) }.getOrDefault(JSONObject())
                val req = RoutingExplain.policyOverviewRequest(
                    catalog = catalog,
                    route = active,
                    files = files,
                    node = node,
                    serverRouting = serverRouting,
                    serverCarriesUdp = udp,
                    systemDnsUnavailable = false,
                    liveSnapshot = if (!state.viewing) liveSnapshot else null,
                    includeRuntime = !state.viewing,
                )
                RoutingExplain.policyOverviewResult(req) { Native.domain("routingOverview", it) }
            }
            loadedPolicy = overviewKey to result
        } else {
            val outcome = withContext(Dispatchers.IO) {
                val files = runCatching { RoutingAssets(context).originals(active) }.getOrDefault(JSONObject())
                try {
                    RoutingExplain.overview(RoutingExplain.overviewRequest(profileText, files, udp)) { Native.domain("routingOverview", it) } to null
                } catch (err: AppFailure) {
                    null to err.code
                }
            }
            loadedLegacy = overviewKey to outcome
        }
    }
    val policyReady = loadedPolicy?.takeIf { it.first == overviewKey && active != null && usePolicyExplain }
    val policyOverview = (policyReady?.second as? RoutingExplainResult.Ok)?.value
    val policyOverviewError = (policyReady?.second as? RoutingExplainResult.Error)?.code
    val legacyReady = loadedLegacy?.takeIf { it.first == overviewKey && active != null && !usePolicyExplain }
    val overview = legacyReady?.second?.first
    val legacyError = legacyReady?.second?.second
    val unreadable = (!usePolicyExplain && legacyReady != null && overview == null && legacyError == null)
    val overviewError = policyOverviewError ?: legacyError

    // Direct provenance via Rust directSources (for the active assigned profile of the selected server).
    // Uses the shared content-bearing key so legacy v1 (revision == 0) profile/fallback edits recompute immediately.
    val directSourcesKey = if (!state.viewing && node != null) {
        RoutingExplain.directSourcesCacheKey(catalog, node, state.assigned, settings, liveSnapshot, strictKillSwitch = false)
    } else null
    val directSourcesResult by produceState<RoutingExplainResult<List<DirectSourceView>>?>(null, directSourcesKey) {
        value = if (directSourcesKey == null) null else activity.repository.directSources(strictKillSwitch = false)
    }

    // Each profile's rule count for the picker, read without its files: the count does not need them.
    val routesKey = catalog.routes.map { Triple(it.string("id"), it.mapObject("profile").toString(), it.optJSONObject("policy")?.toString()) }
    val counts by produceState(emptyMap<String, Int>(), routesKey, catalog.policyGroups.toString()) {
        value = withContext(Dispatchers.IO) {
            catalog.routes.mapNotNull { route ->
                val id = route.string("id")
                val count = if (PolicyRouting.isPolicyActive(route)) {
                    val req = RoutingExplain.policyOverviewRequest(catalog, route, JSONObject(), node, serverRouting, true, includeRuntime = false)
                    (RoutingExplain.policyOverviewResult(req) { Native.domain("routingOverview", it) } as? RoutingExplainResult.Ok)?.value?.ruleCount
                } else {
                    runCatching { RoutingExplain.overview(RoutingExplain.overviewRequest(route.mapObject("profile").toString(), JSONObject(), true)) { Native.domain("routingOverview", it) } }.getOrNull()?.ruleCount
                }
                count?.let { id to it }
            }.toMap()
        }
    }

    var query by rememberSaveable { mutableStateOf("") }
    var picking by rememberSaveable { mutableStateOf(false) }
    var liveGroupSheetId by rememberSaveable { mutableStateOf<String?>(null) }

    val keepDiscovery = RoutingExplain.keepDiscovery(
        tunnelOpen = tunnelOpen,
        tunnelKeepDiscovery = tunnelKeepDiscovery,
        lockdown = lockdown,
    )
    val routes = remember(settings, keepDiscovery) {
        RoutingExplain.routes(settings, lockdown = keepDiscovery)
    }

    val namedLegacy = { word: String -> RoutingPathCheck.namedRule(overview, word, ::ruleName, ::listName) }
    val namedPolicy = { word: String -> RoutingPathCheck.namedPolicyRule(policyOverview, word, { ruleName(it.asPathRule()) }, ::listName) }
    val firstLegacy = if (!usePolicyExplain) RoutingPathCheck.find(query, apps, ::label, namedLegacy, null) else null
    val firstPolicy = if (usePolicyExplain) RoutingPathCheck.findPolicy(query, apps, ::label, namedPolicy, null, overviewError = overviewError) else null
    val needsCheck = if (overviewError != null || unreadable) false else if (usePolicyExplain) firstPolicy?.pending == true else firstLegacy?.pending == true
    val checkKey = if (needsCheck) listOf(query.trim(), overviewKey, routes?.toString(), usePolicyExplain) else null

    var checkedLegacy by remember { mutableStateOf<Pair<Any?, Pair<PathCheck?, String?>>?>(null) }
    var checkedPolicy by remember { mutableStateOf<Pair<Any?, RoutingExplainResult<PolicyPathCheck>>?>(null) }
    LaunchedEffect(checkKey) {
        if (checkKey == null) return@LaunchedEffect
        // Typing settles before the lists are read.
        delay(150)
        if (usePolicyExplain) {
            val result = withContext(Dispatchers.IO) {
                val files = runCatching { RoutingAssets(context).originals(active) }.getOrDefault(JSONObject())
                val req = RoutingExplain.policyCheckRequest(
                    catalog = catalog,
                    route = active,
                    files = files,
                    target = query.trim(),
                    routes = routes,
                    node = node,
                    serverRouting = serverRouting,
                    serverCarriesUdp = udp,
                    systemDnsUnavailable = false,
                    liveSnapshot = if (!state.viewing) liveSnapshot else null,
                    includeRuntime = !state.viewing,
                )
                RoutingExplain.policyCheckResult(req) { Native.domain("routingCheck", it) }
            }
            checkedPolicy = checkKey to result
        } else {
            val result = withContext(Dispatchers.IO) {
                val files = active?.let { runCatching { RoutingAssets(context).originals(it) }.getOrDefault(JSONObject()) } ?: JSONObject()
                try {
                    (RoutingExplain.check(RoutingExplain.checkRequest(profileText, files, query.trim(), routes)) { Native.domain("routingCheck", it) }
                        ?: PathCheck(null, null, false, null, null, emptyList(), null)) to null
                } catch (err: AppFailure) {
                    null to err.code
                }
            }
            checkedLegacy = checkKey to result
        }
    }

    val legacyCheckPair = checkedLegacy?.takeIf { it.first == checkKey }?.second
    val policyCheckOutcome = checkedPolicy?.takeIf { it.first == checkKey }?.second
    val effectiveLegacyCheckError = RoutingPathCheck.effectiveCheckError(overviewError, legacyCheckPair?.second, profileUnreadable = unreadable)
    val foundLegacy = if (!usePolicyExplain) RoutingPathCheck.find(query, apps, ::label, namedLegacy, if (effectiveLegacyCheckError == null) legacyCheckPair?.first else null) else null
    val displayLegacyCheckError = if (foundLegacy != null && foundLegacy.step != 2 && !foundLegacy.word) effectiveLegacyCheckError else null
    val foundPolicy = if (usePolicyExplain) RoutingPathCheck.findPolicy(
        query, apps, ::label, namedPolicy,
        check = (policyCheckOutcome as? RoutingExplainResult.Ok)?.value,
        checkError = (policyCheckOutcome as? RoutingExplainResult.Error)?.code,
        overviewError = overviewError,
    ) else null

    val step = if (usePolicyExplain) foundPolicy?.step else foundLegacy?.step
    val foundApp = if (usePolicyExplain) foundPolicy?.app else foundLegacy?.app
    val markedLegacy = foundLegacy?.marked
    val fallback = if (overview == null || overview.proxyFallback) PathAction.Proxy else PathAction.Direct
    val restKnown = active == null || overview != null || policyOverview != null
    // Whether the selected server's own rules, where they take what no step here does, send it Direct: a true answer under its key.
    val fallbackTarget = policyOverview?.fallback
    val serverTakesRest = if (usePolicyExplain) fallbackTarget is PolicyExplainTarget.Proxy && (serverRouting || fallbackTarget.defaultProxyKind == "providerProfile")
        else serverRouting && fallback == PathAction.Proxy
    val serverKey = node?.let { it.string("id") to it.string("configurationRevision") }
    var directRest by remember { mutableStateOf<Any?>(null) }
    LaunchedEffect(serverKey, serverTakesRest) {
        if (nodeConfig != null && serverTakesRest && withContext(Dispatchers.Default) {
                runCatching { Native.domain("serverDefault", obj("profile" to nodeConfig)).optBoolean("direct") }.getOrDefault(false) }) directRest = serverKey
    }
    val serverRestDirect = serverTakesRest && serverKey != null && directRest == serverKey
    val servers = remember(catalog) { serverNames(catalog.targetServerList) }
    fun targetLabel(target: String) = when {
        target == "direct" -> tr(R.string.direct); target == "block" -> tr(R.string.block); target == "routing" -> tr(R.string.follow_routing_rules)
        target.startsWith("proxy:") -> tr(R.string.local_proxy, PerAppList.proxyAddress(target.substring(6)))
        target.startsWith("node:") -> servers[target.substring(5)] ?: tr(R.string.missing_server)
        else -> target
    }
    @Composable fun TargetTag(target: String) = when (target) {
        "direct" -> Outcome(PathAction.Direct); "block" -> Outcome(PathAction.Block)
        else -> PathTag(targetLabel(target), outcomeColors(PathAction.Proxy), "lock")
    }
    var creating by rememberSaveable { mutableStateOf(false) }

    val noProfiles = catalog.routes.isEmpty()
    val profileInactive = active == null
    val tunOff = !apps.tun
    val activeGroupsForCard = remember(policyOverview, catalog.policyGroups, liveSnapshot, state.viewing) {
        val referencedIds = policyOverview?.referencedGroups()?.mapNotNull { it.groupId }?.toSet().orEmpty()
        val liveIds = if (!state.viewing) liveSnapshot?.groups?.map { it.groupId }?.toSet().orEmpty() else emptySet()
        val ids = (referencedIds + liveIds)
        catalog.policyGroups.filter { it.string("id") in ids }.ifEmpty {
            if (!state.viewing && liveSnapshot != null) catalog.policyGroups else emptyList()
        }
    }

    LazyColumn(state = tabListState(), contentPadding = PaddingValues(top = 4.dp, bottom = 32.dp)) {
        item(key = "check") {
            Box(Modifier.alpha(if (noProfiles && query.isEmpty()) FADED else 1f)) {
                if (usePolicyExplain) {
                    PolicyCheckField(
                        query = query,
                        change = { query = it },
                        found = foundPolicy,
                        overview = policyOverview,
                        apps = apps,
                        label = ::label,
                        targetTag = { TargetTag(it) },
                        profileDns = settings.optBoolean("useDNSFromJSON", true) && settings.optString("profileDNSMode") != "custom",
                        onOpenGroup = { liveGroupSheetId = it },
                    )
                } else {
                    CheckField(query, { query = it }, foundLegacy, overview, apps, ::label, { TargetTag(it) }, serverRouting, fallback,
                        settings.optBoolean("useDNSFromJSON", true), checkError = displayLegacyCheckError)
                }
            }
        }
        item(key = "profile") {
            Column(Modifier.padding(bottom = 10.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                // New profile is in the toolbar while no profile is shown.
                if (noProfiles) NoProfiles()
                else {
                    ProfilePicker(catalog, state, counts) { picking = true }
                    if (shown != null) EnabledSwitch(shown, busy) { on -> activity.run("enableRouting", obj("id" to shown.string("id"), "value" to on)) }
                    if (shown != null) ProblemNote(shown, busy, activity, navigate)
                    if (state.viewing && shown != null) ViewingStrip(state, shown, busy, { view("") }) {
                        val id = shown.string("id")
                        val source = catalog.sourceFor(catalog.selected).string("id")
                        // A turned-off profile would run for no one: enable and assign atomically.
                        activity.run("assignRouting", obj("id" to source, "routeId" to id, "enable" to !shown.optBoolean("enabled", true))) { view("") }
                    }
                    if (!state.viewing && (appState.usingPreviousConfig || policyHealth.hasIssues)) {
                        PolicyRepairBanner(appState.usingPreviousConfig, policyHealth.affectedCount.coerceAtLeast(1), Modifier.padding(horizontal = 16.dp)) { navigate("policyRepair", "") }
                    }
                    if (!state.viewing && (liveSnapshot?.stale == true || revisionDiverged)) {
                        PolicyStaleBanner(
                            runningRevision = appState.runningCatalogRevision,
                            pendingRevision = appState.pendingCatalogRevision,
                            busy = busy,
                            onRefresh = { activity.run("readPolicyGroups") },
                            onRepair = { navigate("policyRepair", "") },
                        )
                    }
                    if (!state.viewing && liveSnapshot?.unknown == true) {
                        PolicyUnknownLiveBanner(
                            errorCode = liveSnapshot.errorCode,
                            busy = busy,
                            onRefresh = { activity.run("readPolicyGroups") },
                        )
                    }
                }
            }
        }
        if (activeGroupsForCard.isNotEmpty()) {
            item(key = "live-groups") {
                LivePolicyGroupsSection(
                    catalog = catalog,
                    groups = activeGroupsForCard,
                    liveSnapshot = if (!state.viewing) liveSnapshot else null,
                    vpnConnected = connected,
                    viewingPreview = state.viewing,
                    usingPreviousConfig = appState.usingPreviousConfig,
                    revisionLabels = revLabels,
                    busy = busy,
                    onOpenSwitch = { liveGroupSheetId = it },
                    onCheckGroup = { gid ->
                        PolicyLiveSelectionGuard.buildCheckCommandArgs(connected, state.viewing, liveSnapshot, gid, appState.usingPreviousConfig)
                            ?.let { activity.run("checkPolicyGroup", it) }
                    },
                    onEditGroup = { navigate("policyGroup", it) },
                    onOpenConnections = if (connected) onShowConnections else null,
                )
            }
        }
        item(key = "network") {
            PathStep(1, tr(R.string.network_routes), "routing-step-network", stop = step == 1, dim = if (step != null) step != 1 else noProfiles || tunOff,
                onClick = { navigate("settingsEditor", "Apps & routes") }) { NetworkRoutes(settings) }
        }
        // The Apps list is in use: step 2 sorts the listed apps by where they go, and a row after it says which go on to the rules.
        val appList = apps.tun && apps.listed
        item(key = "apps") {
            val scheme = MaterialTheme.colorScheme
            // The app the check names is marked in it.
            PathStep(2, tr(R.string.routing_step_apps), "routing-step-apps", stop = step == 2, dim = if (step != null) step != 2 && foundApp == null else noProfiles || tunOff,
                badge = if (!appList) null else {{
                    PathTag("${tr(if (apps.mode == "bypass") R.string.per_app_bypass_selected else R.string.per_app_only_selected)} · ${formatted(apps.processes.size)}",
                        scheme.primary.copy(alpha = 0.16f) to scheme.primary, modifier = Modifier.testTag("routing-apps-mode"))
                }},
                onClick = { navigate("perApp", "") }) {
                when {
                    !apps.tun -> Subtle(tr(R.string.per_app_turn_on_system_vpn_first))
                    !apps.listed -> Subtle(tr(R.string.per_app_all_follow_rules))
                    else -> {
                        val others = step == 2 && foundApp == null
                        val neutral = scheme.surfaceContainerHighest to scheme.onSurface
                        // One lane per target; the last one holds the apps outside the list.
                        apps.lanes().forEachIndexed { index, lane ->
                            if (index > 0) HorizontalDivider(color = scheme.outlineVariant)
                            Lane({ if (lane.target == "routing") PathTag(tr(R.string.routing_by_rules), neutral) else TargetTag(lane.target) },
                                lane.apps.map { ChipSpec("app:$it", label(it), ring = it == foundApp) } +
                                    listOfNotNull(if (lane.others) ChipSpec("other-apps", tr(R.string.all_other_apps), ring = others, tail = true) else null),
                                dim = false, testTag = "routing-lane-apps-$index", tagMax = 160.dp) { trPlural(R.plurals.routing_more_apps, it, it) }
                        }
                    }
                }
            }
        }
        if (appList) item(key = "fork") {
            val scheme = MaterialTheme.colorScheme
            val dim = step == 1 || step == 2
            val alpha by animateFloatAsState(if (dim) FADED else 1f, label = "fork")
            fun names(list: List<String>) = list.joinToString(", ", transform = ::label)
            // Only selected: the listed apps that follow the rules go on. Bypass selected: every app but the listed ones with a target of their own.
            val (lead, rest) = if (apps.mode == "proxyOnly") apps.followers.let { followers -> when {
                followers.isEmpty() -> tr(R.string.routing_fork_none) to null
                followers.size <= 3 -> trPlural(R.plurals.routing_fork_only, followers.size, names(followers)) to tr(R.string.routing_fork_only_rest)
                else -> trPlural(R.plurals.routing_fork_only_count, followers.size, followers.size) to tr(R.string.routing_fork_only_rest)
            } } else apps.leavers.let { leavers -> when {
                leavers.isEmpty() -> tr(R.string.routing_fork_all) to null
                leavers.size <= 3 -> tr(R.string.routing_fork_except, names(leavers)) to null
                else -> trPlural(R.plurals.routing_fork_except_count, leavers.size, leavers.size) to null
            } }
            Text(buildAnnotatedString { append(lead); rest?.let { withStyle(SpanStyle(color = scheme.onSurfaceVariant)) { append(" $it") } } },
                Modifier.padding(start = (12 + 26 + 10).dp, end = 16.dp, bottom = 10.dp).fillMaxWidth().testTag("routing-apps-fork").semantics { routingDimmed = dim }.alpha(alpha)
                    .border(1.dp, scheme.primary.copy(alpha = 0.45f), RoundedCornerShape(12.dp)).background(scheme.primary.copy(alpha = 0.08f), RoundedCornerShape(12.dp))
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                color = scheme.onSurface, style = MaterialTheme.typography.bodySmall)
        }
        item(key = "rules") {
            PathStep(3, tr(R.string.routing_step_rules), "routing-step-rules", stop = step == 3, dim = if (step != null) step != 3 else profileInactive,
                subtitle = state.subscriptionName?.takeIf { !state.viewing }?.let { tr(R.string.routing_for_subscription, it) },
                // A profile that is off opens too: it is edited before it is turned on.
                onClick = shown?.takeIf { !busy }?.let { { navigate("route", it.string("id")) } }) {
                if (overviewError != null) {
                    OverviewErrorBox(overviewError)
                } else if (usePolicyExplain) {
                    PolicyRules(state, policyOverview, if (step == 3) foundPolicy?.markedRuleId else null, if (step == 3) foundPolicy?.markedMatcher else null,
                        onOpenGroup = { liveGroupSheetId = it })
                } else {
                    Rules(state, overview, unreadable, if (step == 3) markedLegacy else null)
                }
            }
        }
        item(key = "other") {
            PathStep(4, tr(R.string.routing_step_other), "routing-step-other", stop = step == 4, dim = if (step != null) step != 4 else profileInactive, trailing = {
                if (!restKnown) {
                    // As on the rules' step, a profile not read yet, or one that cannot be, says nothing.
                } else if (serverRestDirect) {
                    Outcome(PathAction.Direct)
                } else if (usePolicyExplain && policyOverview != null) {
                    ExplainTargetTag(policyOverview.fallback)
                } else if (serverRouting && fallback == PathAction.Proxy) {
                    PathTag(tr(R.string.routing_server_rules), MaterialTheme.colorScheme.surfaceContainerHighest to MaterialTheme.colorScheme.onSurface)
                } else {
                    Outcome(fallback)
                }
            }) { if (restKnown && serverRestDirect) Subtle(tr(R.string.routing_server_rules)) }
        }
        item(key = "dns") {
            val custom = settings.optString("profileDNSMode") == "custom"
            val fromProfile = settings.optBoolean("useDNSFromJSON", true) && !custom
            // Custom DNS holds with or without a profile, so it is not dimmed with one off.
            PathStep(null, Settings.sectionTitle("DNS"), "routing-dns", dim = profileInactive && !custom,
                onClick = active?.takeIf { !busy && fromProfile }?.let { { navigate("routeDNS", it.string("id")) } }) {
                if (custom) {
                    Subtle(tr(R.string.routing_dns_custom))
                    settings.optJSONObject("customDNS")?.let { Text(DnsChoice.customSummary(it), Modifier.testTag("routing-dns-custom-summary"), style = MaterialTheme.typography.bodyMedium) }
                } else if (usePolicyExplain) {
                    PolicyDns(fromProfile, policyOverview, policyReady == null)
                } else {
                    Dns(fromProfile, overview, active != null && legacyReady == null)
                }
                // Always an action: the shown profile's DNS (one that is off is edited without turning it on), and Custom DNS for every server and profile.
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (fromProfile) shown?.let { profile ->
                        TextButton({ navigate("routeDNS", profile.string("id")) }, Modifier.testTag("routing-dns-edit-profile"), enabled = !busy) { Text(tr(R.string.edit_profile_dns)) }
                    }
                    TextButton({ navigate("customDNS", "") }, Modifier.testTag("routing-dns-custom"), enabled = !busy) { Text(tr(R.string.custom_dns)) }
                }
            }
        }
        val ds = directSourcesResult
        if (ds != null && (ds is RoutingExplainResult.Error || (ds as? RoutingExplainResult.Ok)?.value?.isNotEmpty() == true)) {
            item(key = "direct-provenance") {
                DirectProvenanceStep(ds, lockdown)
            }
        }
    }
    if (picking) ModalBottomSheet(onDismissRequest = { picking = false }, modifier = Modifier.testTag("routing-picker-sheet")) {
        val unassign = state.subscriptionId?.takeIf { state.assignedId != null }?.let { sourceId ->
            {
                picking = false
                activity.run("assignRouting", obj("id" to sourceId, "routeId" to "")) { view("") }
            }
        }
        ProfileSheet(catalog, state, counts, busy, { id -> picking = false; view(if (id == state.assignedId) "" else id) }, unassign) { picking = false; creating = true }
    }
    if (creating) NewRoutingProfileDialog(activity, busy, { creating = false }, view)
    liveGroupSheetId?.let { gid ->
        val groupObj = catalog.policyGroups.firstOrNull { it.string("id") == gid }
        if (groupObj == null) {
            liveGroupSheetId = null
        } else {
            LiveGroupControlSheet(
                catalog = catalog,
                group = groupObj,
                liveSnapshot = if (!state.viewing) liveSnapshot else null,
                vpnConnected = connected,
                viewingPreview = state.viewing,
                usingPreviousConfig = appState.usingPreviousConfig,
                revisionLabels = revLabels,
                busy = busy,
                onDismiss = { liveGroupSheetId = null },
                onSelectMember = { memberId ->
                    val args = PolicyLiveSelectionGuard.buildSelectCommandArgs(
                        vpnConnected = connected,
                        viewingPreview = state.viewing,
                        liveSnapshot = liveSnapshot,
                        groupId = gid,
                        memberId = memberId,
                        usingPreviousConfig = appState.usingPreviousConfig,
                    ) ?: return@LiveGroupControlSheet
                    activity.run("selectPolicyMember", args) { liveGroupSheetId = null }
                },
                onCheckGroup = {
                    val args = PolicyLiveSelectionGuard.buildCheckCommandArgs(
                        vpnConnected = connected,
                        viewingPreview = state.viewing,
                        liveSnapshot = liveSnapshot,
                        groupId = gid,
                        usingPreviousConfig = appState.usingPreviousConfig,
                    ) ?: return@LiveGroupControlSheet
                    activity.run("checkPolicyGroup", args)
                },
                onEditGroup = { liveGroupSheetId = null; navigate("policyGroup", gid) },
            )
        }
    }
    if (showConnections) {
        RoutingConnectionsSheet(catalog, activity, onDismissConnections)
    }
}

/** The field above the path that checks a site, an address or an app, and the one answer: where the path stops. */
@Composable private fun CheckField(query: String, change: (String) -> Unit, found: PathFound?, overview: PathOverview?, apps: PathApps, label: (String) -> String,
    targetTag: @Composable (String) -> Unit, serverRouting: Boolean, fallback: PathAction, profileDns: Boolean, checkError: String? = null) {
    val scheme = MaterialTheme.colorScheme
    val hint = tr(R.string.routing_check_hint_apps)
    Column(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        TextField(query, change, Modifier.fillMaxWidth().testTag("routing-check").semantics { contentDescription = hint }, singleLine = true,
            placeholder = { Text(hint, maxLines = 1, overflow = TextOverflow.Ellipsis) }, leadingIcon = { RouteIcon("search", color = scheme.onSurfaceVariant, iconSize = 20.dp) },
            trailingIcon = if (query.isEmpty()) null else {{ IconButton({ change("") }, Modifier.testTag("routing-check-clear"), colors = actionIconColors()) { RouteIcon("close", tr(R.string.clear_check), iconSize = 20.dp) } }},
            shape = RoundedCornerShape(28.dp), keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
            colors = TextFieldDefaults.colors(focusedIndicatorColor = Color.Transparent, unfocusedIndicatorColor = Color.Transparent,
                focusedContainerColor = scheme.surfaceContainerHigh, unfocusedContainerColor = scheme.surfaceContainerHigh))
        if (found == null) return@Column
        val text = query.trim()
        val subtle = scheme.onSurfaceVariant
        @Composable fun Line(value: String) = Text(value, style = MaterialTheme.typography.bodySmall, color = subtle)
        @Composable fun OutcomeOrServer(action: PathAction) {
            if (serverRouting && action == PathAction.Proxy) PathTag(tr(R.string.routing_server_rules), scheme.surfaceContainerHighest to scheme.onSurface)
            else Outcome(action)
        }
        @Composable fun Stops(step: Int, tag: (@Composable () -> Unit)?, rest: String, uncertain: Boolean = false, lead: String? = null) =
            FlowRow(Modifier.testTag("routing-check-result").semantics(mergeDescendants = true) {}, horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp), itemVerticalAlignment = Alignment.CenterVertically) {
                Text(lead ?: tr(if (uncertain) R.string.check_may_stop_at else R.string.check_stops_at, step), style = MaterialTheme.typography.bodyMedium)
                tag?.invoke()
                if (rest.isNotEmpty()) Text(rest, style = MaterialTheme.typography.bodyMedium)
            }
        @Composable fun Answer(value: String) = Text(value, Modifier.testTag("routing-check-result"), style = MaterialTheme.typography.bodyMedium)
        val name = { rule: String -> checkedName(rule, overview) }
        val app = found.app
        val namedOverlap = found.named?.let { overview?.overlaps?.get(it.action to it.rule) }
        Column(Modifier.fillMaxWidth().testTag("routing-check-box").background(scheme.surfaceContainerLow, RoundedCornerShape(12.dp)).padding(horizontal = 12.dp, vertical = 9.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (app != null && !apps.tun) Line(tr(R.string.check_app_off, label(app), tr(R.string.system_vpn)))
            val site = found.check
            // The check gives one answer with one tag: where the path stops.
            // Explicit Per-App step-2 targets do not depend on profile rules and always precede overview/site errors.
            when {
                found.step == 2 -> if (app == null) Stops(2, { targetTag("direct") }, tr(R.string.check_not_listed_own, text))
                    else Stops(2, { targetTag(apps.target(app)) }, tr(R.string.check_app_listed, label(app)))
                checkError != null -> Text(errorMessage(checkError), Modifier.testTag("routing-check-error"), style = MaterialTheme.typography.bodyMedium, color = Palette.danger.current)
                found.named != null -> Stops(3, { OutcomeOrServer(found.named.action) }, name(found.named.rule) + ".", lead = tr(R.string.check_named_rule, 3))
                site != null && found.siteStep == 1 -> Stops(1, null, tr(R.string.check_outside_vpn))
                site != null -> {
                    val action = site.hit?.first ?: site.action ?: fallback
                    val providerHandled = serverRouting && action == PathAction.Proxy
                    Stops(found.siteStep!!, { OutcomeOrServer(action) },
                        site.hit?.let { tr(R.string.check_by, name(it.second)) + "." } ?: if (providerHandled) "" else tr(R.string.check_stops_no_rule),
                        uncertain = site.uncertain)
                }
                found.pending -> Line(tr(R.string.check_reading))
                // A listed app outside System VPN is named in the line above.
                app != null -> if (apps.tun) Answer(tr(R.string.check_app_follows, label(app)))
                found.word -> Answer(if (apps.tun && apps.listed) tr(R.string.check_nothing_named, text) else tr(R.string.check_no_named_rules, text))
                else -> Line(if (apps.listed) tr(R.string.check_invalid_apps) else tr(R.string.check_invalid))
            }
            if (namedOverlap != null) Line(tr(if (namedOverlap.never) R.string.check_named_rule_overridden else R.string.check_named_rule_partial))
            if (found.word && found.step == null) Line(tr(R.string.check_app_type_site))
            // What may change the answer: the address checked next, lists not read yet, apps the rules never see.
            if (site != null) {
                when (site.note) { "addressNext" -> Line(tr(R.string.check_address_next)); "addressFirst" -> Line(tr(R.string.check_address_first)) }
                if (site.unchecked.isNotEmpty()) Line(tr(R.string.check_unchecked, site.unchecked.joinToString(", ") { name(it) }))
                // How the name is looked up, when the profile's DNS is in use.
                site.dns?.takeIf { it.fixed != null || (profileDns && it.resolvers.isNotEmpty()) }?.let { Text(checkDnsText(it, overview?.dns), Modifier.testTag("routing-check-dns"), style = MaterialTheme.typography.bodySmall, color = subtle) }
            }
            if ((found.siteStep != null && found.siteStep != 1 || found.named != null && app == null) && apps.tun && apps.listed && apps.mode == "proxyOnly")
                Line(tr(R.string.check_only_listed_apps))
        }
    }
}

@Composable private fun NoProfiles() {
    Row(Modifier.padding(horizontal = 16.dp).fillMaxWidth().testTag("routing-no-profiles").clip(RoundedCornerShape(16.dp)).background(MaterialTheme.colorScheme.surfaceContainer)
        .padding(horizontal = 16.dp, vertical = 12.dp), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
        RouteIcon("routing", color = MaterialTheme.colorScheme.onSurfaceVariant)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(tr(R.string.no_routing_profiles), fontWeight = FontWeight.SemiBold)
            Subtle(tr(R.string.routing_empty_help))
        }
    }
}

/** Why a profile's lists may be out of date, or null. */
private fun problemOf(route: JSONObject) = when {
    !route.isNull("geofileError") -> tr(R.string.download_needs_attention)
    !route.isNull("managedError") -> tr(R.string.managed_lists_need_attention)
    else -> null
}

/** A profile as the picker shows it: its name; where it is from, its rules and where it is used, or what is wrong with it
 *  unless [problem] is false; In use on the one the subscription runs, Off on that one turned off. */
@Composable private fun ProfileItem(catalog: Catalog, route: JSONObject, state: RoutingShown, counts: Map<String, Int>, problem: Boolean, modifier: Modifier = Modifier, mark: Boolean = false) {
    val scheme = MaterialTheme.colorScheme
    val id = route.string("id")
    val enabled = route.optBoolean("enabled", true)
    val assigned = state.subscriptionName != null && id == state.assignedId
    // A turned-off profile runs for no one, assigned or not.
    val inUse = assigned && enabled
    // In use says it for the chosen server's subscription.
    val used = catalog.sources.filter { catalog.assignments.string(it.string("id")) == id }.map { it.string("name") }.filter { !inUse || it != state.subscriptionName }
    val line = listOfNotNull(
        tr(if (route.string("providerSubscriptionId").isEmpty()) R.string.profile_custom else R.string.profile_from_subscription),
        if (route.optBoolean("edited")) tr(R.string.profile_edited) else null,
        counts[id]?.let { if (it == 0) tr(R.string.profile_no_rules) else trPlural(R.plurals.profile_rule_count, it, it) },
        // The assigned one says it in its tag.
        if (!enabled) (if (!assigned) tr(R.string.profile_turned_off) else null)
        else if (used.isNotEmpty()) tr(R.string.profile_used_for, joined(used)) else if (!inUse) tr(R.string.profile_not_used) else null,
    ).joinToString(" · ")
    val wrong = if (problem) problemOf(route) else null
    Row(modifier, verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        // A turned-off profile is listed dimmed.
        Column(Modifier.weight(1f).alpha(if (enabled) 1f else 0.55f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(route.string("name"), Modifier.weight(1f, fill = false), fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                if (mark) { Spacer(Modifier.width(6.dp)); RouteIcon("check", color = scheme.primary, iconSize = 18.dp) }
            }
            Text(wrong ?: line, style = MaterialTheme.typography.bodySmall, color = if (wrong != null) scheme.error else scheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        if (inUse) PathTag(tr(R.string.profile_in_use), outcomeColors(PathAction.Proxy), "check")
        else if (assigned) PathTag(tr(R.string.profile_off), cautionColors(), modifier = Modifier.testTag("routing-profile-off-tag"))
    }
}

/** The picker over the path: the profile shown, which opens the list of every profile. */
@Composable private fun ProfilePicker(catalog: Catalog, state: RoutingShown, counts: Map<String, Int>, open: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    Row(Modifier.padding(horizontal = 16.dp).fillMaxWidth().clip(RoundedCornerShape(12.dp)).border(1.dp, scheme.outline, RoundedCornerShape(12.dp))
        .clickable(role = Role.Button, onClick = open).testTag("routing-profile-picker").padding(start = 12.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically) {
        val shown = state.shown
        // What is wrong with the profile shown is said under the picker.
        if (shown != null) ProfileItem(catalog, shown, state, counts, problem = false, modifier = Modifier.weight(1f))
        else Text(tr(if (state.subscriptionName == null) R.string.routing_view_profile_hint else R.string.no_custom_routing), Modifier.weight(1f).padding(vertical = 8.dp),
            color = scheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Spacer(Modifier.width(6.dp))
        RouteIcon("unfold", color = scheme.onSurfaceVariant, iconSize = 20.dp)
    }
}

/** Every profile, each subscription's under its name and then the others, with headers only when there are two lists or more. */
@Composable private fun ProfileSheet(catalog: Catalog, state: RoutingShown, counts: Map<String, Int>, busy: Boolean, pick: (String) -> Unit, unassign: (() -> Unit)?, create: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    val subscriptions = catalog.sources.associate { it.string("id") to it.string("name") }
    val owned = catalog.routes.groupBy { route -> route.string("providerSubscriptionId").takeIf { it in subscriptions } }
    val groups = subscriptions.mapNotNull { (id, name) -> owned[id]?.let { name to it } } + listOfNotNull(owned[null]?.let { tr(R.string.other_profiles) to it })
    Column(Modifier.verticalScroll(rememberScrollState()).padding(start = 16.dp, end = 16.dp, bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(tr(R.string.routing_profile), Modifier.padding(start = 4.dp, bottom = 8.dp).semantics { heading() }, style = MaterialTheme.typography.titleLarge)
        if (unassign != null && state.subscriptionName != null) {
            val shape = RoundedCornerShape(24.dp)
            Column(Modifier.fillMaxWidth().padding(bottom = 10.dp).clip(shape).background(scheme.surfaceContainerHigh)
                .clickable(enabled = !busy, role = Role.Button, onClick = unassign).testTag("routing-picker-none").heightIn(min = 56.dp).padding(horizontal = 16.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.Center) {
                Text(tr(R.string.no_custom_routing), fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(tr(R.string.routing_for_subscription, state.subscriptionName), style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        groups.forEachIndexed { index, (title, routes) ->
            if (groups.size > 1) Text(title, Modifier.padding(start = 4.dp, top = if (index == 0) 4.dp else 14.dp, bottom = 6.dp).semantics { heading() },
                style = MaterialTheme.typography.labelLarge, color = scheme.onSurfaceVariant)
            routes.forEachIndexed { i, route ->
                val id = route.string("id")
                val selected = id == state.shown?.string("id")
                val shape = segmentShape(i, routes.size)
                ProfileItem(catalog, route, state, counts, problem = true, mark = selected,
                    modifier = Modifier.fillMaxWidth().clip(shape).background(if (selected) scheme.primaryContainer else scheme.surfaceContainerHigh)
                        .then(if (selected && LocalDarkTheme.current) Modifier.border(1.dp, scheme.primary.copy(alpha = 0.45f), shape) else Modifier)
                        .clickable(role = Role.Button) { pick(id) }.testTag("routing-picker-item:$id").heightIn(min = 56.dp).padding(horizontal = 16.dp, vertical = 10.dp))
            }
        }
        TextButton(create, Modifier.padding(top = 10.dp).heightIn(min = 48.dp)) {
            RouteIcon("add"); Spacer(Modifier.width(8.dp)); Text(tr(R.string.new_profile))
        }
    }
}

/** Turns the shown profile on or off; off, its rules apply nowhere. */
@Composable private fun EnabledSwitch(route: JSONObject, busy: Boolean, change: (Boolean) -> Unit) {
    val on = route.optBoolean("enabled", true)
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.End) {
        Row(Modifier.clip(RoundedCornerShape(8.dp)).toggleable(on, enabled = !busy, role = Role.Switch, onValueChange = change).testTag("routing-profile-enabled")
            .semantics { contentDescription = tr(if (on) R.string.turn_off_profile else R.string.turn_on_profile) }.heightIn(min = 48.dp).padding(horizontal = 6.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(tr(if (on) R.string.profile_on else R.string.profile_off))
            Switch(on, null, enabled = !busy, colors = accentSwitchColors())
        }
    }
}

/** Under the picker when the shown profile's lists failed to download: what failed, the refresh that fixes it and its details. */
@Composable private fun ProblemNote(route: JSONObject, busy: Boolean, activity: MainActivity, navigate: (String, String) -> Unit) {
    val text = problemOf(route) ?: return
    val (background, foreground) = failureColors()
    val id = route.string("id")
    FlowRow(Modifier.padding(horizontal = 16.dp).fillMaxWidth().testTag("routing-profile-problem").background(background, RoundedCornerShape(12.dp)).padding(horizontal = 12.dp, vertical = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp), itemVerticalAlignment = Alignment.CenterVertically) {
        Text(text, color = foreground, fontWeight = FontWeight.SemiBold)
        TextButton({ activity.run("refreshRouting", obj("id" to id)) }, enabled = !busy) { Text(tr(R.string.refresh_routing_data), color = foreground) }
        TextButton({ navigate("routeDetail", id) }) { Text(tr(R.string.profile_details), color = foreground) }
    }
}

/** Under the picker while it shows a profile the subscription does not run: which one runs, and a button that gives the
 *  subscription this one. */
@Composable private fun ViewingStrip(state: RoutingShown, shown: JSONObject, busy: Boolean, back: () -> Unit, use: () -> Unit) {
    val (background, foreground) = cautionColors()
    val subscription = state.subscriptionName ?: return
    val name = shown.string("name")
    val assigned = state.assigned
    Column(Modifier.padding(horizontal = 16.dp).fillMaxWidth().testTag("routing-viewing").background(background, RoundedCornerShape(12.dp)).padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(when {
            assigned == null -> tr(R.string.routing_viewing_none, name, subscription)
            assigned.optBoolean("enabled", true) -> tr(R.string.routing_viewing, name, subscription, assigned.string("name"))
            else -> tr(R.string.routing_viewing_off, name, subscription, assigned.string("name"))
        }, color = foreground)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), itemVerticalAlignment = Alignment.CenterVertically) {
            // A turned-off profile would run for no one: using it turns it on.
            FilledTonalButton(use, enabled = !busy, modifier = Modifier.testTag("routing-use-profile")) {
                Text(tr(if (shown.optBoolean("enabled", true)) R.string.routing_use_for else R.string.routing_turn_on_and_use_for, subscription))
            }
            TextButton(back, Modifier.testTag("routing-view-current")) { Text(tr(R.string.routing_back_to_current), color = foreground) }
        }
    }
}

@Composable private fun NetworkRoutes(settings: JSONObject) {
    // Outside System VPN the network routes do not apply.
    if (!settings.optBoolean("xrayTunEnabled", true)) { Subtle(tr(R.string.network_routes_in_mode, tr(R.string.system_vpn))); return }
    val included = settings.strings("includedRoutes"); val excluded = settings.strings("excludedRoutes")
    val all = settings.optBoolean("includeAllNetworks") || included.containsAll(listOf("0.0.0.0/0", "::/0"))
    if (all && excluded.isEmpty()) { Subtle(tr(R.string.network_routes_all)); return }
    Subtle("${tr(R.string.included_routes)}: ${if (all) tr(R.string.network_routes_all_addresses) else joined(included)}")
    Subtle("${tr(R.string.excluded_routes)}: ${if (excluded.isEmpty()) tr(R.string.none) else joined(excluded)}")
}

/** The rules step: each group in run order, then the downloaded lists, then how a name meets the network lists. A check that
 *  stops here rings its rule ([marked]) and dims the rest. */
@Composable private fun Rules(state: RoutingShown, overview: PathOverview?, unreadable: Boolean, marked: PathNamed?) {
    val shown = state.shown
    when {
        shown == null && state.subscriptionName == null -> { Subtle(tr(R.string.routing_no_server)); return }
        shown == null -> { Subtle(tr(R.string.routing_no_profile)); return }
        !shown.optBoolean("enabled", true) -> { Subtle(tr(R.string.routing_profile_off, shown.string("name"))); return }
        unreadable -> { Subtle(tr(R.string.routing_profile_unreadable), Modifier.testTag("routing-profile-unreadable")); return }
        overview == null -> { Subtle(tr(R.string.loading)); return }
        overview.groups.isEmpty() && overview.managed.isEmpty() -> { Subtle(tr(R.string.routing_profile_empty)); return }
    }
    val divider = MaterialTheme.colorScheme.outlineVariant
    // A part of the path fades while a check stops elsewhere.
    fun dim(action: PathAction, rules: List<String>) = marked != null && !(marked.action == action && marked.rule in rules)
    overview.groups.forEachIndexed { index, group ->
        if (index > 0) HorizontalDivider(color = divider)
        val texts = group.rules.map { it.text }
        val laneDim = dim(group.action, texts)
        val inLane = marked != null && !laneDim
        // The ringed rule comes first, out of "N more".
        val chips = group.rules.map { rule ->
            val ring = inLane && rule.text == marked.rule
            ChipSpec(rule.text, ruleLabelText(rule), ruleSize(rule), ring = ring, dim = inLane && !ring, overlap = overview.overlaps[group.action to rule.text])
        }.sortedByDescending { it.ring }
        Lane({ Outcome(group.action) }, chips, laneDim, "routing-lane-${group.action.name.lowercase()}")
    }
    // Runs of downloaded lists that go the same way, in the profile's order: the core checks them after every rule above.
    val runs = mutableListOf<Pair<PathAction, MutableList<String>>>()
    overview.managed.forEach { list -> if (runs.lastOrNull()?.first == list.action) runs.last().second += list.url else runs += list.action to mutableListOf(list.url) }
    if (runs.isNotEmpty()) {
        if (overview.groups.isNotEmpty()) HorizontalDivider(color = divider)
        Text(tr(R.string.routing_managed_section), Modifier.padding(top = 6.dp), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        runs.forEachIndexed { index, (action, urls) ->
            val laneDim = dim(action, urls)
            Lane({ Outcome(action) }, urls.map { ChipSpec(it, listName(it), ring = marked?.rule == it && !laneDim, dim = marked != null && !laneDim && marked.rule != it) },
                laneDim, "routing-lists-$index")
        }
    }
    // How a name meets the network lists matters only when there are any.
    overview.networkNote?.let { strategy ->
        Text(tr(when (strategy) { "AsIs" -> R.string.routing_network_as_is; "IPOnDemand" -> R.string.routing_network_on_demand; else -> R.string.routing_network_if_no_match }),
            Modifier.padding(top = 4.dp).testTag("routing-network-matching"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** What resolver [index] of [resolvers] is asked for, under its address: nothing to say for the first asked for every name. */
private fun resolverCaption(resolvers: List<PathResolver>, index: Int): String? {
    val resolver = resolvers[index]
    return when (resolver.answers) {
        // A site list set but empty leaves it no site, and the core skips it as a fallback too.
        "none" -> tr(R.string.routing_dns_no_sites)
        "sites" -> (resolver.sites.map(::ruleName) + resolver.lists.map(::listName)).takeIf { it.isNotEmpty() }?.let { tr(R.string.routing_dns_for, joined(it)) }
        // A later one asked for every name stands in for those before it.
        else -> when (resolvers.take(index).count { it.answers == "all" }) { 0 -> null; 1 -> tr(R.string.routing_dns_second); else -> tr(R.string.routing_dns_later) }
    }
}

/** How a checked name is looked up, in one line: the fixed address that answers it, else the network (System DNS) and the
 *  resolvers asked in turn, named as [view] lists them. */
internal fun checkDnsText(dns: PathDnsCheck, view: PathDns?): String {
    dns.fixed?.let { return tr(R.string.check_dns_fixed, it.address, it.name) }
    val servers = view?.resolvers.orEmpty()
    val names = dns.resolvers.joinToString(" → ") { index -> servers.getOrNull(index)?.host?.takeIf(String::isNotEmpty) ?: tr(R.string.dns_resolver_number, index + 1) }
    return listOfNotNull(dns.system?.let { tr(R.string.check_dns_system, it, names) } ?: tr(R.string.check_dns_resolvers, names),
        tr(R.string.check_dns_fake).takeIf { dns.fake }, tr(R.string.check_dns_uncertain).takeIf { dns.uncertain }).joinToString(" ")
}

/** The profile's DNS: one fact a row, with where each resolver's own lookups go. */
@Composable private fun Dns(fromProfile: Boolean, overview: PathOverview?, loading: Boolean) {
    var hostsOpen by rememberSaveable { mutableStateOf(false) }
    val subtle = MaterialTheme.colorScheme.onSurfaceVariant
    when {
        !fromProfile -> { Subtle(tr(R.string.routing_dns_from_settings)); return }
        loading -> { Subtle(tr(R.string.loading)); return }
        overview == null -> { Subtle(tr(R.string.routing_dns_no_profile)); return }
    }
    val dns = overview.dns
    @Composable fun Fact(label: String, tag: String, content: @Composable ColumnScope.() -> Unit) =
        Row(Modifier.fillMaxWidth().testTag(tag).padding(top = 4.dp)) {
            // Wide enough for the longest label's longest word («Постоянные»), so a label breaks between words only.
            Text(label, Modifier.width(96.dp).padding(end = 8.dp).alignByBaseline(), style = MaterialTheme.typography.bodyMedium, color = subtle)
            Column(Modifier.weight(1f).alignByBaseline(), verticalArrangement = Arrangement.spacedBy(3.dp), content = content)
        }
    dns.system?.let { names ->
        Fact(tr(R.string.dns_system_title), "routing-dns-system") {
            Text(joined(names), style = MaterialTheme.typography.bodyMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(tr(R.string.dns_system_only), style = MaterialTheme.typography.bodySmall, color = subtle)
        }
    }
    Fact(tr(R.string.routing_dns_lookups), "routing-dns-lookups") {
        dns.resolvers.forEachIndexed { index, resolver ->
            Row(Modifier.testTag("routing-dns-server-$index"), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("${resolver.host} · ${if (resolver.type == "DoH") "DoH" else "UDP"}", Modifier.weight(1f, fill = false), style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                resolver.route?.let { Outcome(it, compact = true) }
            }
            resolverCaption(dns.resolvers, index)?.let { Text(it, Modifier.testTag("routing-dns-caption-$index"), style = MaterialTheme.typography.bodySmall, color = subtle) }
        }
    }
    if (dns.hosts.isNotEmpty()) Fact(tr(R.string.dns_fixed_addresses), "routing-dns-hosts") {
        Row(Modifier.clip(RoundedCornerShape(6.dp)).clickable(role = Role.Button) { hostsOpen = !hostsOpen }.heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(trPlural(R.plurals.routing_sites_count, dns.hosts.size, formatted(dns.hosts.size)), style = MaterialTheme.typography.bodyMedium)
            RouteIcon(if (hostsOpen) "collapse" else "expand", color = subtle, iconSize = 18.dp)
        }
        if (hostsOpen) {
            dns.hosts.take(8).forEach { (host, address) ->
                Row { Text(host, Modifier.weight(1f), style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis); Text(address, style = MaterialTheme.typography.bodySmall, color = subtle) }
            }
            if (dns.hosts.size > 8) Text(trPlural(R.plurals.routing_more_hosts, dns.hosts.size - 8, dns.hosts.size - 8), style = MaterialTheme.typography.bodySmall, color = subtle)
        }
    }
    Fact(tr(R.string.routing_dns_fake), "routing-dns-fake") { Text(tr(if (dns.fakeDns) R.string.on else R.string.off), style = MaterialTheme.typography.bodyMedium) }
}

// --- PR 35D · Policy v2 Overview, Check a site, live server group controls, Direct provenance & historical exits ---

internal fun policyLiveStateLabel(state: String): String = when (state) {
    "ready" -> tr(R.string.policy_state_ready)
    "degraded" -> tr(R.string.policy_state_degraded)
    "blocked" -> tr(R.string.policy_state_blocked)
    "checking", "probing" -> tr(R.string.policy_state_checking)
    "inactive" -> tr(R.string.policy_state_inactive)
    else -> tr(R.string.policy_state_unknown)
}

internal fun policyMemberStateLabel(state: String): String = when (state) {
    "active" -> tr(R.string.policy_member_state_active)
    "available" -> tr(R.string.policy_member_state_available)
    "probing" -> tr(R.string.policy_member_state_probing)
    "blocked" -> tr(R.string.policy_member_state_blocked)
    "unavailable" -> tr(R.string.unavailable)
    else -> tr(R.string.policy_state_unknown)
}

private fun policyReason(reason: String?): Int? = when (reason) {
    "missing" -> R.string.policy_unavailable_missing
    "identityChanged" -> R.string.policy_unavailable_identity_changed
    "unsupportedChain" -> R.string.policy_unavailable_chained
    "excluded" -> R.string.policy_unavailable_excluded
    "unresolved" -> R.string.policy_reason_unresolved
    "unprepared" -> R.string.policy_reason_not_prepared
    "empty_group" -> R.string.policy_reason_empty_group
    "no_available_members" -> R.string.policy_no_available_servers
    "all_members_failed" -> R.string.policy_reason_all_failed
    "member_unavailable" -> R.string.policy_reason_selected_unavailable
    "unselected" -> R.string.policy_reason_unselected
    "higher_priority_unavailable" -> R.string.policy_reason_higher_priority
    "stalled" -> R.string.policy_reason_stalled
    "probe" -> R.string.policy_reason_probe_failed
    "dial" -> R.string.connection_failed
    "silent" -> R.string.policy_reason_silent
    else -> null
}

internal fun policyReasonLabel(reason: String?): String? =
    if (reason.isNullOrEmpty()) null else tr(policyReason(reason) ?: R.string.unavailable)

/** Why a server group blocks its traffic, by the core's reason. Whatever shows it already says that it does. */
internal fun policyGroupReason(reason: String?): Int = policyReason(reason) ?: R.string.policy_no_available_servers

private fun policyGroupBlocked(reason: String?) = "${tr(R.string.policy_state_blocked)} · ${tr(policyGroupReason(reason))}"

internal fun formatSampleAge(ageMs: Long): String {
    val secs = (ageMs / 1000L).coerceAtLeast(0L)
    return when {
        secs < 60L -> tr(R.string.policy_age_seconds, secs.toInt())
        secs < 3600L -> tr(R.string.policy_age_minutes, (secs / 60L).toInt())
        else -> tr(R.string.policy_age_hours, (secs / 3600L).toInt())
    }
}

@Composable private fun liveStateColors(state: String): Pair<Color, Color> = when (state) {
    "ready", "active", "available" -> Palette.goodBackground.current to Palette.good.current
    "degraded", "unknown" -> Palette.warningBackground.current to Palette.warning.current
    "blocked", "unavailable" -> Palette.dangerBackground.current to Palette.danger.current
    "checking", "probing" -> Palette.infoBackground.current to Palette.info.current
    else -> MaterialTheme.colorScheme.surfaceContainerHighest to MaterialTheme.colorScheme.onSurfaceVariant
}

internal fun explainTargetLabel(target: PolicyExplainTarget): String = when (target) {
    PolicyExplainTarget.Block -> tr(R.string.rule_group_block)
    PolicyExplainTarget.Direct -> tr(R.string.rule_group_direct)
    is PolicyExplainTarget.Proxy -> if (target.defaultProxyKind == "providerProfile") {
        target.label?.let { tr(R.string.policy_provider_routing_named, it) } ?: tr(R.string.routing_server_rules)
    } else tr(R.string.policy_target_default_proxy)
    is PolicyExplainTarget.Server -> listOfNotNull(target.label, target.sourceLabel).joinToString(" · ").ifEmpty { tr(R.string.missing_server) }
    is PolicyExplainTarget.Group -> target.name?.takeIf(String::isNotEmpty) ?: tr(R.string.policy_missing_group)
    is PolicyExplainTarget.Unavailable -> tr(R.string.policy_traffic_is_blocked)
}

@Composable private fun ExplainTargetTag(
    target: PolicyExplainTarget,
    compact: Boolean = false,
    onClick: (() -> Unit)? = null,
) {
    val colors: Pair<Color, Color> = when (target) {
        PolicyExplainTarget.Block, is PolicyExplainTarget.Unavailable -> Palette.dangerBackground.current to Palette.danger.current
        PolicyExplainTarget.Direct -> Palette.infoBackground.current to Palette.info.current
        is PolicyExplainTarget.Proxy -> if (target.defaultProxyKind == "providerProfile") {
            MaterialTheme.colorScheme.surfaceContainerHighest to MaterialTheme.colorScheme.onSurface
        } else Palette.goodBackground.current to Palette.good.current
        is PolicyExplainTarget.Server -> if (target.blocked || !target.available) Palette.dangerBackground.current to Palette.danger.current
            else Palette.goodBackground.current to Palette.good.current
        is PolicyExplainTarget.Group -> when {
            target.blocked || target.state == "blocked" -> Palette.dangerBackground.current to Palette.danger.current
            target.state == "degraded" -> Palette.warningBackground.current to Palette.warning.current
            target.state == "checking" -> Palette.infoBackground.current to Palette.info.current
            else -> Palette.goodBackground.current to Palette.good.current
        }
    }
    val icon = if (compact) null else when (target) {
        PolicyExplainTarget.Block, is PolicyExplainTarget.Unavailable -> "block"
        PolicyExplainTarget.Direct -> "forward"
        is PolicyExplainTarget.Proxy, is PolicyExplainTarget.Server -> "lock"
        is PolicyExplainTarget.Group -> "routing"
    }
    val label = explainTargetLabel(target)
    val a11y = when (target) {
        is PolicyExplainTarget.Server -> "${tr(R.string.policy_target_server)}: $label" + if (target.blocked) ", ${tr(R.string.policy_traffic_is_blocked)}" else ""
        is PolicyExplainTarget.Group -> "${tr(R.string.policy_target_group)}: $label, ${policyLiveStateLabel(target.state)}"
        is PolicyExplainTarget.Unavailable -> "${tr(R.string.policy_traffic_is_blocked)}: ${policyUnavailableReasonText(target.reason)}"
        else -> label
    }
    val mod = Modifier.semantics { contentDescription = a11y }
        .then(if (onClick != null) Modifier.clip(RoundedCornerShape(50)).clickable(role = Role.Button, onClick = onClick) else Modifier)
    PathTag(label, colors, icon, mod)
}

@Composable private fun OverviewErrorBox(code: String) {
    val (bg, fg) = failureColors()
    Column(
        Modifier.fillMaxWidth().testTag("routing-overview-error").clip(RoundedCornerShape(12.dp)).background(bg).padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(tr(R.string.policy_explain_error_title), fontWeight = FontWeight.SemiBold, color = fg, style = MaterialTheme.typography.titleSmall)
        Text(errorMessage(code), color = fg, style = MaterialTheme.typography.bodySmall)
    }
}

@Composable private fun PolicyStaleBanner(
    runningRevision: Long,
    pendingRevision: Long,
    busy: Boolean,
    onRefresh: () -> Unit,
    onRepair: () -> Unit,
) {
    val (bg, fg) = cautionColors()
    Column(
        Modifier.padding(horizontal = 16.dp).fillMaxWidth().testTag("routing-policy-stale-banner")
            .clip(RoundedCornerShape(12.dp)).background(bg).padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(tr(R.string.policy_stale_status_title), Modifier.semantics { heading() }, fontWeight = FontWeight.SemiBold, color = fg, style = MaterialTheme.typography.titleSmall)
        Text(
            if (runningRevision > 0L && pendingRevision > 0L && runningRevision != pendingRevision) {
                tr(R.string.policy_revision_lag_detail, runningRevision.toInt(), pendingRevision.toInt())
            } else tr(R.string.policy_stale_status_detail),
            color = fg,
            style = MaterialTheme.typography.bodySmall,
        )
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onRefresh, enabled = !busy, modifier = Modifier.testTag("routing-policy-refresh-status")) {
                Text(tr(R.string.refresh_status), color = fg)
            }
            TextButton(onRepair, enabled = !busy) { Text(tr(R.string.policy_review_and_repair), color = fg) }
        }
    }
}

@Composable private fun PolicyUnknownLiveBanner(errorCode: String?, busy: Boolean, onRefresh: () -> Unit) {
    val (bg, fg) = cautionColors()
    Column(
        Modifier.padding(horizontal = 16.dp).fillMaxWidth().testTag("routing-policy-unknown-banner")
            .clip(RoundedCornerShape(12.dp)).background(bg).padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(tr(R.string.policy_live_unknown_title), Modifier.semantics { heading() }, fontWeight = FontWeight.SemiBold, color = fg, style = MaterialTheme.typography.titleSmall)
        Text(
            errorCode?.let { errorMessage(it) } ?: tr(R.string.policy_live_unknown_detail),
            color = fg,
            style = MaterialTheme.typography.bodySmall,
        )
        TextButton(onRefresh, enabled = !busy, modifier = Modifier.testTag("routing-policy-unknown-refresh")) {
            Text(tr(R.string.refresh_status), color = fg)
        }
    }
}

@Composable private fun LivePolicyGroupsSection(
    catalog: Catalog,
    groups: List<JSONObject>,
    liveSnapshot: PolicyLiveSnapshot?,
    vpnConnected: Boolean,
    viewingPreview: Boolean,
    usingPreviousConfig: Boolean,
    revisionLabels: Map<Long, PolicyRevisionLabels>,
    busy: Boolean,
    onOpenSwitch: (String) -> Unit,
    onCheckGroup: (String) -> Unit,
    onEditGroup: (String) -> Unit,
    onOpenConnections: (() -> Unit)?,
) {
    val scheme = MaterialTheme.colorScheme
    val serverLabels = remember(catalog) { PolicyPickerHelper.serverCandidates(catalog, includeHidden = true).associate { it.ref to it.displayLabel } }
    val activeConnected = vpnConnected && !viewingPreview
    Column(
        Modifier.padding(horizontal = 16.dp).padding(bottom = 12.dp).fillMaxWidth().testTag("routing-live-groups")
            .clip(RoundedCornerShape(16.dp)).background(scheme.surfaceContainer).padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(tr(R.string.policy_server_groups), Modifier.weight(1f).semantics { heading() }, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            if (liveSnapshot?.stale == true) {
                PathTag(tr(R.string.policy_stale_badge), cautionColors(), modifier = Modifier.testTag("routing-live-stale-badge"))
            }
            if (onOpenConnections != null) {
                TextButton(onOpenConnections, Modifier.testTag("routing-connections-open")) { Text(tr(R.string.recent_connections)) }
            }
        }
        groups.forEachIndexed { idx, group ->
            if (idx > 0) HorizontalDivider(color = scheme.outlineVariant)
            val gid = group.string("id")
            val name = group.string("name")
            val strategy = group.string("strategy", "select")
            val members = group.objects("members")
            val live = liveSnapshot?.takeUnless { it.unknown }?.group(gid)
            val exitDisplay = PolicyLiveDisplayResolver.resolveActiveExit(
                catalog = catalog,
                group = group,
                liveSnapshot = liveSnapshot,
                connected = activeConnected,
                usingPreviousConfig = usingPreviousConfig,
                revisionLabels = revisionLabels,
                catalogServerLabels = serverLabels,
            )
            val stateStr = exitDisplay.state
            val activeServerLabel = exitDisplay.serverLabel
            val activeLiveMember = live?.active
            val blocked = stateStr == "blocked"
            val reason = live?.reason ?: group.string("blockedReason").takeIf(String::isNotEmpty)
            val metaLine = listOfNotNull(
                policyStrategyName(strategy),
                activeLiveMember?.latencyMs?.let { tr(R.string.policy_latency_ms, it.toInt()) },
                activeLiveMember?.sampleAgeMs?.let(::formatSampleAge),
                policyReasonLabel(reason).takeUnless { blocked },
            ).joinToString(" · ")
            val talkBack = listOfNotNull(
                name,
                policyLiveStateLabel(stateStr),
                if (blocked) tr(policyGroupReason(reason)) else activeServerLabel?.let { "${tr(R.string.policy_active_server)}: $it" },
                metaLine.takeIf(String::isNotEmpty),
            ).joinToString(". ")
            val canSwitch = PolicyLiveSelectionGuard.canSelect(vpnConnected, viewingPreview, liveSnapshot, gid, usingPreviousConfig)
            val canCheck = PolicyLiveSelectionGuard.canCheck(vpnConnected, viewingPreview, liveSnapshot, gid, usingPreviousConfig)
            Column(
                Modifier.fillMaxWidth().testTag("routing-live-group:$gid").semantics { contentDescription = talkBack },
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(name, Modifier.weight(1f), fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    PathTag(policyLiveStateLabel(stateStr), liveStateColors(stateStr), modifier = Modifier.testTag("routing-live-group-state:$gid"))
                }
                if (blocked) {
                    Text(tr(policyGroupReason(reason)), Modifier.testTag("routing-live-group-blocked:$gid"), style = MaterialTheme.typography.bodySmall, color = Palette.danger.current)
                } else if (activeServerLabel != null) {
                    Text("${tr(R.string.policy_active_server)}: $activeServerLabel", style = MaterialTheme.typography.bodyMedium)
                } else if (stateStr == "unknown") {
                    Text(tr(R.string.policy_state_unknown), style = MaterialTheme.typography.bodySmall, color = Palette.warning.current)
                }
                if (metaLine.isNotEmpty()) {
                    Text(metaLine, style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant)
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (strategy == "select" && members.isNotEmpty()) {
                        FilledTonalButton({ onOpenSwitch(gid) }, enabled = !busy && canSwitch, modifier = Modifier.testTag("routing-group-switch:$gid")) {
                            Text(tr(R.string.policy_switch_server))
                        }
                    } else if (strategy != "select" && canCheck) {
                        FilledTonalButton({ onCheckGroup(gid) }, enabled = !busy, modifier = Modifier.testTag("routing-group-check:$gid")) {
                            Text(tr(R.string.policy_check_now))
                        }
                    }
                    TextButton({ onEditGroup(gid) }, enabled = !busy) { Text(tr(R.string.edit)) }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable private fun LiveGroupControlSheet(
    catalog: Catalog,
    group: JSONObject,
    liveSnapshot: PolicyLiveSnapshot?,
    vpnConnected: Boolean,
    viewingPreview: Boolean,
    usingPreviousConfig: Boolean,
    revisionLabels: Map<Long, PolicyRevisionLabels>,
    busy: Boolean,
    onDismiss: () -> Unit,
    onSelectMember: (String) -> Unit,
    onCheckGroup: () -> Unit,
    onEditGroup: () -> Unit,
) {
    val scheme = MaterialTheme.colorScheme
    val gid = group.string("id")
    val name = group.string("name")
    val strategy = group.string("strategy", "select")
    val members = group.objects("members")
    val activeConnected = vpnConnected && !viewingPreview
    val live = liveSnapshot?.takeUnless { it.unknown }?.group(gid)
    val serverLabels = remember(catalog) { PolicyPickerHelper.serverCandidates(catalog, includeHidden = true).associate { it.ref to it.displayLabel } }
    val selectedId = if (activeConnected) live?.activeMemberId else group.string("selectedMemberId").takeIf(String::isNotEmpty)
    val canSelectGroup = PolicyLiveSelectionGuard.canSelect(vpnConnected, viewingPreview, liveSnapshot, gid, usingPreviousConfig)
    val canCheckGroup = PolicyLiveSelectionGuard.canCheck(vpnConnected, viewingPreview, liveSnapshot, gid, usingPreviousConfig)
    ModalBottomSheet(onDismissRequest = onDismiss, modifier = Modifier.testTag("routing-live-group-sheet")) {
        Column(
            Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(start = 20.dp, end = 20.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(name, Modifier.weight(1f).semantics { heading() }, style = MaterialTheme.typography.titleLarge)
                if (live != null) PathTag(policyLiveStateLabel(live.state), liveStateColors(live.state))
                IconButton(onDismiss, colors = actionIconColors()) { RouteIcon("close", tr(R.string.close), iconSize = 20.dp) }
            }
            Subtle(policyStrategyName(strategy))
            if (vpnConnected && viewingPreview) {
                Text(tr(R.string.policy_stale_status_detail), style = MaterialTheme.typography.bodySmall, color = Palette.warning.current)
            } else if (liveSnapshot?.stale == true) {
                Text(tr(R.string.policy_stale_status_detail), style = MaterialTheme.typography.bodySmall, color = Palette.warning.current)
            }
            if (activeConnected && (liveSnapshot == null || liveSnapshot.unknown)) {
                Text(tr(R.string.policy_live_unknown_detail), style = MaterialTheme.typography.bodySmall, color = Palette.warning.current)
            }
            members.forEach { m ->
                val mid = m.string("id")
                val srv = m.optJSONObject("server")
                val ref = srv?.let { s ->
                    val sid = s.string("subscriptionId"); val nid = s.string("nodeId")
                    if (sid.isNotEmpty() && nid.isNotEmpty()) sid to nid else null
                }
                val liveMember = live?.members?.firstOrNull { it.memberId == mid }
                val label = PolicyLiveDisplayResolver.resolveMemberLabel(
                    groupId = gid,
                    memberId = mid,
                    catalogServerRef = ref,
                    liveMember = liveMember,
                    liveSnapshot = liveSnapshot,
                    connected = activeConnected,
                    usingPreviousConfig = usingPreviousConfig,
                    catalogRevision = catalog.revision,
                    revisionLabels = revisionLabels,
                    catalogServerLabels = serverLabels,
                ) ?: tr(R.string.policy_state_unknown)
                val isActive = mid == selectedId || liveMember?.state == "active"
                val memberState = liveMember?.state ?: if (activeConnected && (liveSnapshot == null || liveSnapshot.unknown || live == null)) "unknown" else if (isActive) "active" else "available"
                val unavailable = memberState in setOf("unavailable", "blocked", "unknown")
                val detail = listOfNotNull(
                    policyMemberStateLabel(memberState),
                    liveMember?.latencyMs?.let { tr(R.string.policy_latency_ms, it.toInt()) },
                    liveMember?.sampleAgeMs?.let(::formatSampleAge),
                    policyReasonLabel(liveMember?.reason),
                ).joinToString(" · ")
                val canSelect = strategy == "select" && !busy && !unavailable && !isActive && canSelectGroup
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 56.dp).clip(RoundedCornerShape(12.dp))
                        .background(if (isActive) scheme.primaryContainer else scheme.surfaceContainerHigh)
                        .testTag("routing-live-member:$mid")
                        .semantics {
                            contentDescription = "$label. $detail"
                            if (isActive) stateDescription = tr(R.string.policy_active_server)
                        }
                        .clickable(enabled = canSelect, role = Role.Button) { onSelectMember(mid) }
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    if (strategy == "select") RadioButton(isActive, null, enabled = canSelect || isActive)
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(label, fontWeight = if (isActive) FontWeight.SemiBold else FontWeight.Normal, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(detail, style = MaterialTheme.typography.bodySmall, color = if (unavailable) Palette.danger.current else scheme.onSurfaceVariant)
                    }
                    PathTag(policyMemberStateLabel(memberState), liveStateColors(memberState))
                }
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (strategy != "select" && canCheckGroup) {
                    FilledTonalButton(onCheckGroup, enabled = !busy, modifier = Modifier.testTag("routing-live-sheet-check")) {
                        Text(tr(R.string.policy_check_now))
                    }
                }
                TextButton(onEditGroup, enabled = !busy) { Text(tr(R.string.policy_manage_server_groups)) }
            }
        }
    }
}

@Composable private fun PolicyRules(
    state: RoutingShown,
    overview: PolicyPathOverview?,
    markedRuleId: String?,
    markedMatcher: String?,
    onOpenGroup: (String) -> Unit,
) {
    val shown = state.shown
    when {
        shown == null && state.subscriptionName == null -> { Subtle(tr(R.string.routing_no_server)); return }
        shown == null -> { Subtle(tr(R.string.routing_no_profile)); return }
        !shown.optBoolean("enabled", true) -> { Subtle(tr(R.string.routing_profile_off, shown.string("name"))); return }
        overview == null -> { Subtle(tr(R.string.loading)); return }
        overview.rules.isEmpty() -> { Subtle(tr(R.string.routing_profile_empty)); return }
    }
    val scheme = MaterialTheme.colorScheme
    overview.rules.forEachIndexed { index, row ->
        if (index > 0) HorizontalDivider(color = scheme.outlineVariant)
        val laneDim = markedRuleId != null && row.id != markedRuleId
        val inLane = markedRuleId != null && row.id == markedRuleId
        val rowTestTag = when (val origin = row.origin) {
            is PolicyRuleOrigin.Builtin -> "routing-lane-${origin.action.name.lowercase()}"
            else -> "routing-lane-rule:${row.id}"
        }
        val managedOrigin = row.origin as? PolicyRuleOrigin.Managed
        val chips = if (managedOrigin != null && row.matchers.isEmpty()) {
            val label = managedOrigin.url?.let(::listName) ?: managedOrigin.sourceId
            listOf(ChipSpec(managedOrigin.url ?: row.id, label, detail = row.managedStatus?.let {
                if (it == "missing") tr(R.string.policy_managed_missing) else tr(R.string.policy_managed_empty)
            }, ring = inLane))
        } else {
            row.matchers.map { m ->
                val ring = inLane && (m.text == markedMatcher || m.normalized == markedMatcher)
                val ov = overview.overlapFor(row.id, m.field, m.normalized)
                val chipOverlap = ov?.let { PathOverlap(it.never, it.taken, it.sites) }
                val pr = m.asPathRule()
                ChipSpec(m.text, ruleLabelText(pr), ruleSize(pr), ring = ring, dim = inLane && !ring, overlap = chipOverlap)
            }.sortedByDescending { it.ring }
        }
        val groupTarget = row.target as? PolicyExplainTarget.Group
        val serverTarget = row.target as? PolicyExplainTarget.Server
        val unavailTarget = row.target as? PolicyExplainTarget.Unavailable
        Lane(
            tag = {
                ExplainTargetTag(
                    target = row.target,
                    onClick = groupTarget?.groupId?.let { gid -> { onOpenGroup(gid) } },
                )
            },
            chips = chips,
            dim = laneDim,
            testTag = rowTestTag,
            tagMax = 150.dp,
        )
        // Explain group live choice / blocked reason / unavailable reason directly beneath its lane.
        if (groupTarget != null) {
            val detail = when {
                groupTarget.blocked || groupTarget.state == "blocked" -> policyGroupBlocked(groupTarget.reason)
                groupTarget.activeMember?.label != null -> listOfNotNull(
                    "${tr(R.string.policy_active_server)}: ${groupTarget.activeMember.label}",
                    groupTarget.activeMember.latencyMs?.let { tr(R.string.policy_latency_ms, it.toInt()) },
                    groupTarget.strategy?.let(::policyStrategyName),
                ).joinToString(" · ")
                groupTarget.intendedMember?.label != null -> "${tr(R.string.policy_intended_server)}: ${groupTarget.intendedMember.label}"
                else -> groupTarget.strategy?.let(::policyStrategyName)
            }
            if (detail != null) {
                Text(detail, Modifier.padding(bottom = 4.dp), style = MaterialTheme.typography.bodySmall,
                    color = if (groupTarget.blocked) Palette.danger.current else scheme.onSurfaceVariant)
            }
        } else if (serverTarget != null && serverTarget.blocked) {
            Text(policyReasonLabel(serverTarget.reason) ?: tr(R.string.policy_traffic_is_blocked),
                Modifier.padding(bottom = 4.dp), style = MaterialTheme.typography.bodySmall, color = Palette.danger.current)
        } else if (unavailTarget != null) {
            Text(policyUnavailableReasonText(unavailTarget.reason),
                Modifier.padding(bottom = 4.dp), style = MaterialTheme.typography.bodySmall, color = Palette.danger.current)
        }
        // Compact overlap evidence for this row (distinguishing identicalTextDifferentTarget, shadowed, duplicateSameTarget).
        val rowOverlaps = overview.overlaps.filter { it.ruleId == row.id }.take(2)
        rowOverlaps.forEach { ov ->
            val kindText = when (ov.kind) {
                "identicalTextDifferentTarget" -> tr(R.string.policy_overlap_conflict)
                "duplicateSameTarget" -> tr(R.string.policy_overlap_duplicate)
                else -> tr(R.string.policy_overlap_shadowed)
            }
            val ex = ov.examples.firstOrNull()
            val detail = if (ex != null) "$kindText · ${tr(R.string.policy_overlap_taken_by, ex.item, explainTargetLabel(ex.target))}" else kindText
            Text(detail, Modifier.padding(bottom = 4.dp).testTag("routing-overlap:${row.id}"), style = MaterialTheme.typography.bodySmall, color = Palette.warning.current)
        }
    }
    // A blocked target says why beneath its own rule.
    val warnings = overview.warnings.filterNot { it.code in setOf(PolicyRouting.ERR_MEMBER_UNAVAILABLE, PolicyRouting.ERR_GROUP_EMPTY, PolicyRouting.ERR_REFERENCE_MISSING) }
    if (warnings.isNotEmpty()) {
        Column(Modifier.padding(top = 6.dp).testTag("routing-overview-warnings"), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            warnings.take(4).forEach { w ->
                Text(errorMessage(w.code), style = MaterialTheme.typography.bodySmall, color = Palette.warning.current)
            }
        }
    }
    overview.networkNote?.let { strategy ->
        Text(tr(when (strategy) { "AsIs" -> R.string.routing_network_as_is; "IPOnDemand" -> R.string.routing_network_on_demand; else -> R.string.routing_network_if_no_match }),
            Modifier.padding(top = 4.dp).testTag("routing-network-matching"), style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant)
    }
}

@Composable private fun PolicyDns(fromProfile: Boolean, overview: PolicyPathOverview?, loading: Boolean) {
    var hostsOpen by rememberSaveable { mutableStateOf(false) }
    val subtle = MaterialTheme.colorScheme.onSurfaceVariant
    when {
        !fromProfile -> { Subtle(tr(R.string.routing_dns_from_settings)); return }
        loading -> { Subtle(tr(R.string.loading)); return }
        overview == null -> { Subtle(tr(R.string.routing_dns_no_profile)); return }
    }
    val dns = overview.dns
    @Composable fun Fact(label: String, tag: String, content: @Composable ColumnScope.() -> Unit) =
        Row(Modifier.fillMaxWidth().testTag(tag).padding(top = 4.dp)) {
            Text(label, Modifier.width(96.dp).padding(end = 8.dp).alignByBaseline(), style = MaterialTheme.typography.bodyMedium, color = subtle)
            Column(Modifier.weight(1f).alignByBaseline(), verticalArrangement = Arrangement.spacedBy(3.dp), content = content)
        }
    if (dns.systemDisabledByStrict) {
        Text(tr(R.string.policy_dns_system_strict), Modifier.testTag("routing-dns-system-strict"), style = MaterialTheme.typography.bodySmall, color = Palette.warning.current)
    }
    dns.system?.let { names ->
        Fact(tr(R.string.dns_system_title), "routing-dns-system") {
            Text(joined(names), style = MaterialTheme.typography.bodyMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(tr(R.string.dns_system_only), style = MaterialTheme.typography.bodySmall, color = subtle)
        }
    }
    if (dns.systemSuppressed.isNotEmpty()) {
        val suppressedDomains = joined(dns.systemSuppressed.map { it.domain }.distinct())
        Text(tr(R.string.policy_dns_system_suppressed, suppressedDomains), Modifier.testTag("routing-dns-system-suppressed"),
            style = MaterialTheme.typography.bodySmall, color = Palette.warning.current)
    }
    Fact(tr(R.string.routing_dns_lookups), "routing-dns-lookups") {
        dns.resolvers.forEachIndexed { index, resolver ->
            val proto = when (resolver.type) { "DoH" -> "DoH"; "Tcp" -> "TCP"; else -> "UDP" }
            Row(Modifier.testTag("routing-dns-server-$index"), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("${resolver.host} · $proto", Modifier.weight(1f, fill = false), style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                resolver.route?.let { ExplainTargetTag(it, compact = true) }
            }
            val caption = when (resolver.answers) {
                "none" -> tr(R.string.routing_dns_no_sites)
                "sites" -> (resolver.sites.map { ruleName(it.asPathRule()) } + resolver.lists.map(::listName)).takeIf { it.isNotEmpty() }?.let { tr(R.string.routing_dns_for, joined(it)) }
                else -> when (dns.resolvers.take(index).count { it.answers == "all" }) { 0 -> null; 1 -> tr(R.string.routing_dns_second); else -> tr(R.string.routing_dns_later) }
            }
            caption?.let { Text(it, Modifier.testTag("routing-dns-caption-$index"), style = MaterialTheme.typography.bodySmall, color = subtle) }
        }
    }
    if (dns.preliminaryLookupPossible) {
        Text(tr(R.string.policy_dns_preliminary_note), Modifier.testTag("routing-dns-preliminary"), style = MaterialTheme.typography.bodySmall, color = subtle)
    }
    if (dns.hosts.isNotEmpty()) Fact(tr(R.string.dns_fixed_addresses), "routing-dns-hosts") {
        Row(Modifier.clip(RoundedCornerShape(6.dp)).clickable(role = Role.Button) { hostsOpen = !hostsOpen }.heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(trPlural(R.plurals.routing_sites_count, dns.hosts.size, formatted(dns.hosts.size)), style = MaterialTheme.typography.bodyMedium)
            RouteIcon(if (hostsOpen) "collapse" else "expand", color = subtle, iconSize = 18.dp)
        }
        if (hostsOpen) {
            dns.hosts.take(8).forEach { (host, address) ->
                Row { Text(host, Modifier.weight(1f), style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis); Text(address, style = MaterialTheme.typography.bodySmall, color = subtle) }
            }
            if (dns.hosts.size > 8) Text(trPlural(R.plurals.routing_more_hosts, dns.hosts.size - 8, dns.hosts.size - 8), style = MaterialTheme.typography.bodySmall, color = subtle)
        }
    }
    Fact(tr(R.string.routing_dns_fake), "routing-dns-fake") { Text(tr(if (dns.fakeDns) R.string.on else R.string.off), style = MaterialTheme.typography.bodyMedium) }
}

@Composable private fun DirectProvenanceStep(result: RoutingExplainResult<List<DirectSourceView>>, lockdown: Boolean) {
    PathStep(null, tr(R.string.policy_direct_provenance_title), "routing-direct-provenance") {
        when (result) {
            is RoutingExplainResult.Error -> Text(errorMessage(result.code), style = MaterialTheme.typography.bodySmall, color = Palette.danger.current)
            is RoutingExplainResult.Ok -> {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    result.value.forEach { src ->
                        val sourceLabel = when (src.id) {
                            "rules" -> tr(R.string.policy_direct_source_rules)
                            "defaultRoute" -> tr(R.string.policy_direct_source_default)
                            "dns" -> tr(R.string.policy_direct_source_dns)
                            "perApp" -> tr(R.string.policy_direct_source_per_app)
                            else -> tr(R.string.policy_direct_source_profile)
                        }
                        val cert = if (src.certainty == "certain") tr(R.string.policy_direct_certain) else tr(R.string.policy_direct_possible)
                        val colors = if (src.certainty == "certain") Palette.infoBackground.current to Palette.info.current else cautionColors()
                        PathTag("$sourceLabel · $cert", colors, modifier = Modifier.testTag("routing-direct-source:${src.id}"))
                    }
                }
                Subtle(tr(if (lockdown) R.string.policy_direct_provenance_lockdown_note else R.string.policy_direct_provenance_note))
            }
        }
    }
}

internal fun policyChoiceLabel(choice: PolicyExplainChoice): String = when (choice) {
    PolicyExplainChoice.Block -> tr(R.string.rule_group_block)
    PolicyExplainChoice.Direct -> tr(R.string.rule_group_direct)
    is PolicyExplainChoice.Proxy -> if (choice.defaultProxyKind == "providerProfile") {
        choice.label?.let { tr(R.string.policy_provider_routing_named, it) } ?: tr(R.string.routing_server_rules)
    } else choice.label ?: tr(R.string.policy_target_default_proxy)
    is PolicyExplainChoice.Server -> listOfNotNull(choice.label, choice.sourceLabel).joinToString(" · ").ifEmpty { tr(R.string.missing_server) }
    is PolicyExplainChoice.GroupMember -> listOfNotNull(
        choice.groupName,
        choice.member.label,
        choice.member.latencyMs?.let { tr(R.string.policy_latency_ms, it.toInt()) },
    ).joinToString(" · ")
    is PolicyExplainChoice.Blocked -> if (choice.groupName != null) policyGroupBlocked(choice.reason)
        else policyReasonLabel(choice.reason) ?: tr(R.string.policy_traffic_is_blocked)
}

internal fun policyOriginLabel(origin: PolicyRuleOrigin): String = when (origin) {
    is PolicyRuleOrigin.Builtin -> tr(R.string.policy_origin_builtin)
    is PolicyRuleOrigin.Custom -> tr(R.string.policy_origin_custom)
    is PolicyRuleOrigin.Managed -> origin.url?.let(::listName) ?: tr(R.string.policy_origin_managed)
    PolicyRuleOrigin.Fallback -> tr(R.string.policy_origin_fallback)
}

internal fun policyCheckDnsText(dns: PolicyDnsCheck, view: PolicyPathDns?): String {
    dns.fixed?.let { return tr(R.string.check_dns_fixed, it.address, it.name) }
    val servers = view?.resolvers.orEmpty()
    val names = dns.resolvers.joinToString(" → ") { idx -> servers.getOrNull(idx)?.host?.takeIf(String::isNotEmpty) ?: tr(R.string.dns_resolver_number, idx + 1) }
    val main = when (dns.path) {
        "blocked" -> tr(R.string.policy_check_dns_blocked)
        "pinnedToTarget" -> dns.pinnedTarget?.let { tr(R.string.policy_check_dns_pinned, explainTargetLabel(it), names) } ?: tr(R.string.check_dns_resolvers, names)
        "preliminaryPrimaryRemote" -> tr(R.string.policy_check_dns_preliminary, names)
        "systemThenResolvers" -> dns.system?.let { tr(R.string.check_dns_system, it, names) } ?: tr(R.string.check_dns_resolvers, names)
        else -> if (names.isNotEmpty()) tr(R.string.check_dns_resolvers, names) else ""
    }
    return listOfNotNull(
        main.takeIf(String::isNotEmpty),
        tr(R.string.policy_check_dns_suppressed).takeIf { dns.systemSuppressed },
        tr(R.string.policy_dns_system_strict).takeIf { dns.systemDisabledByStrict },
        tr(R.string.check_dns_fake).takeIf { dns.fake },
        tr(R.string.check_dns_uncertain).takeIf { dns.uncertain },
    ).joinToString(" ")
}

@Composable private fun PolicyCheckField(
    query: String,
    change: (String) -> Unit,
    found: PolicyPathFound?,
    overview: PolicyPathOverview?,
    apps: PathApps,
    label: (String) -> String,
    targetTag: @Composable (String) -> Unit,
    profileDns: Boolean,
    onOpenGroup: (String) -> Unit,
) {
    val scheme = MaterialTheme.colorScheme
    val hint = tr(R.string.routing_check_hint_apps)
    Column(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        TextField(query, change, Modifier.fillMaxWidth().testTag("routing-check").semantics { contentDescription = hint }, singleLine = true,
            placeholder = { Text(hint, maxLines = 1, overflow = TextOverflow.Ellipsis) }, leadingIcon = { RouteIcon("search", color = scheme.onSurfaceVariant, iconSize = 20.dp) },
            trailingIcon = if (query.isEmpty()) null else {{ IconButton({ change("") }, Modifier.testTag("routing-check-clear"), colors = actionIconColors()) { RouteIcon("close", tr(R.string.clear_check), iconSize = 20.dp) } }},
            shape = RoundedCornerShape(28.dp), keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
            colors = TextFieldDefaults.colors(focusedIndicatorColor = Color.Transparent, unfocusedIndicatorColor = Color.Transparent,
                focusedContainerColor = scheme.surfaceContainerHigh, unfocusedContainerColor = scheme.surfaceContainerHigh))
        if (found == null) return@Column
        val text = query.trim()
        val subtle = scheme.onSurfaceVariant
        @Composable fun Line(value: String, color: Color = subtle, tag: String? = null) =
            Text(value, if (tag != null) Modifier.testTag(tag) else Modifier, style = MaterialTheme.typography.bodySmall, color = color)
        @Composable fun Stops(step: Int, tag: (@Composable () -> Unit)?, rest: String, uncertain: Boolean = false, lead: String? = null) =
            FlowRow(Modifier.testTag("routing-check-result").semantics(mergeDescendants = true) {}, horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp), itemVerticalAlignment = Alignment.CenterVertically) {
                Text(lead ?: tr(if (uncertain) R.string.check_may_stop_at else R.string.check_stops_at, step), style = MaterialTheme.typography.bodyMedium)
                tag?.invoke()
                if (rest.isNotEmpty()) Text(rest, style = MaterialTheme.typography.bodyMedium)
            }
        val app = found.app
        val site = found.check
        Column(Modifier.fillMaxWidth().testTag("routing-check-box").background(scheme.surfaceContainerLow, RoundedCornerShape(12.dp)).padding(horizontal = 12.dp, vertical = 9.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (app != null && !apps.tun) Line(tr(R.string.check_app_off, label(app), tr(R.string.system_vpn)))
            when {
                found.step == 2 -> if (app == null) Stops(2, { targetTag("direct") }, tr(R.string.check_not_listed_own, text))
                    else Stops(2, { targetTag(apps.target(app)) }, tr(R.string.check_app_listed, label(app)))
                found.checkError != null -> Line(errorMessage(found.checkError), Palette.danger.current, "routing-check-error")
                found.named != null -> Stops(3, { ExplainTargetTag(found.named.target) }, found.named.matcher + ".", lead = tr(R.string.check_named_rule, 3))
                site != null && found.siteStep == 1 -> Stops(1, null, tr(R.string.check_outside_vpn))
                site != null && site.decision != null -> {
                    val dec = site.decision
                    val groupId = (dec.target as? PolicyExplainTarget.Group)?.groupId
                    val hitRule = site.hit?.let { h ->
                        val ruleLabel = overview?.matcher(h.matcher)?.let { ruleName(it.asPathRule()) } ?: h.matcher
                        "${tr(R.string.check_by, ruleLabel)} (${policyOriginLabel(h.origin)})."
                    } ?: tr(R.string.check_stops_no_rule)
                    Stops(found.siteStep!!, { ExplainTargetTag(dec.target, onClick = groupId?.let { id -> { onOpenGroup(id) } }) }, hitRule, uncertain = site.uncertain)
                    dec.actualChoice?.let { choice ->
                        val blocked = choice as? PolicyExplainChoice.Blocked
                        Line(if (blocked?.groupName != null) policyChoiceLabel(choice) else tr(R.string.policy_check_actual_choice, policyChoiceLabel(choice)),
                            if (blocked != null) Palette.danger.current else subtle, "routing-check-actual")
                    } ?: dec.intendedChoice?.let { choice ->
                        Line(tr(R.string.policy_check_intended_choice, policyChoiceLabel(choice)), subtle, "routing-check-intended")
                    }
                    if (dec.blocked && dec.actualChoice !is PolicyExplainChoice.Blocked) {
                        val msg = if (dec.target is PolicyExplainTarget.Group) policyGroupBlocked(dec.blockedReason)
                            else policyReasonLabel(dec.blockedReason) ?: tr(R.string.policy_traffic_is_blocked)
                        Line(msg, Palette.danger.current, "routing-check-blocked")
                    }
                    val alts = dec.possibleChoices.filter { it != dec.actualChoice }.take(3)
                    if (alts.isNotEmpty()) {
                        Line(tr(R.string.policy_check_alternatives, alts.joinToString(", ", transform = ::policyChoiceLabel)), subtle, "routing-check-alternatives")
                    }
                }
                found.pending -> Line(tr(R.string.check_reading))
                app != null -> if (apps.tun) Text(tr(R.string.check_app_follows, label(app)), Modifier.testTag("routing-check-result"), style = MaterialTheme.typography.bodyMedium)
                found.word -> Text(if (apps.tun && apps.listed) tr(R.string.check_nothing_named, text) else tr(R.string.check_no_named_rules, text), Modifier.testTag("routing-check-result"), style = MaterialTheme.typography.bodyMedium)
                else -> Line(if (apps.listed) tr(R.string.check_invalid_apps) else tr(R.string.check_invalid))
            }
            if (site != null) {
                when (site.note) { "addressNext" -> Line(tr(R.string.check_address_next)); "addressFirst" -> Line(tr(R.string.check_address_first)) }
                if (site.alsoMatch.isNotEmpty()) {
                    val alsoSummary = site.alsoMatch.take(3).joinToString(", ") { "${it.matcher} → ${explainTargetLabel(it.target)}" }
                    Line(tr(R.string.policy_check_also_matches, alsoSummary), Palette.warning.current, "routing-check-also")
                }
                if (site.unchecked.isNotEmpty()) {
                    Line(tr(R.string.check_unchecked, site.unchecked.joinToString(", ") { it.matcher }))
                }
                site.dns?.takeIf { it.fixed != null || it.path == "blocked" || (profileDns && (it.resolvers.isNotEmpty() || it.systemSuppressed || it.systemDisabledByStrict)) }?.let { d ->
                    Line(policyCheckDnsText(d, overview?.dns), if (d.path == "blocked") Palette.danger.current else subtle, "routing-check-dns")
                }
            }
            if ((found.siteStep != null && found.siteStep != 1 || found.named != null && app == null) && apps.tun && apps.listed && apps.mode == "proxyOnly") {
                Line(tr(R.string.check_only_listed_apps))
            }
        }
    }
}

/** Private in-memory recent connections sheet showing immutable dispatch-time policy exits (never exported). */
@OptIn(ExperimentalMaterial3Api::class)
@Composable private fun RoutingConnectionsSheet(catalog: Catalog, activity: MainActivity, onDismiss: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    var epoch by remember { mutableLongStateOf(0L) }
    var seq by remember { mutableLongStateOf(0L) }
    var read by remember { mutableStateOf(false) }
    var entries by remember { mutableStateOf(mapOf<Long, JSONObject>()) }
    var exits by remember { mutableStateOf(mapOf<Long, HistoricalExitView>()) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                val result = withContext(Dispatchers.IO) { runCatching { activity.repository.readConnectionsSnapshot(epoch, seq) }.getOrNull() }
                if (result == null) {
                    entries = emptyMap(); exits = emptyMap(); epoch = 0L; seq = 0L
                } else {
                    val (nextEpoch, nextEntries, nextExits) = ConnectionHistoryResolver.mergePage(
                        epoch, entries, exits, result, activity.repository.revisionLabelsSnapshot(), catalog,
                    )
                    entries = nextEntries; exits = nextExits; epoch = nextEpoch; seq = result.optLong("seq")
                }
                read = true
                delay(1000)
            }
        }
    }
    val clock = remember { java.text.DateFormat.getTimeInstance(java.text.DateFormat.MEDIUM) }
    ModalBottomSheet(onDismissRequest = onDismiss, modifier = Modifier.testTag("routing-connections-sheet"),
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        Column(Modifier.fillMaxWidth().fillMaxHeight(0.8f).padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(tr(R.string.recent_connections), Modifier.weight(1f).semantics { heading() }, style = MaterialTheme.typography.titleLarge)
                IconButton(onDismiss, colors = actionIconColors()) { RouteIcon("close", tr(R.string.close), iconSize = 20.dp) }
            }
            Subtle(tr(R.string.policy_connections_private_note))
            when {
                !read -> LinearProgressIndicator(Modifier.fillMaxWidth())
                epoch == 0L -> Text(tr(R.string.connect_to_see_connections), Modifier.testTag("routing-connections-disconnected"))
                entries.isEmpty() -> Text(tr(R.string.no_connections_yet))
                else -> LazyColumn(Modifier.weight(1f).fillMaxWidth().testTag("routing-connections-list"), contentPadding = PaddingValues(bottom = 24.dp)) {
                    items(entries.values.sortedByDescending { it.optLong("key") }.take(200), key = { it.optLong("key") }) { entry ->
                        val key = entry.optLong("key")
                        val host = entry.string("host").let { if (':' in it) "[$it]" else it }
                        val exit = exits[key]
                        val route = when (entry.string("kind")) {
                            "direct" -> tr(R.string.direct)
                            "block" -> tr(R.string.connection_blocked)
                            "dns" -> tr(R.string.connection_dns)
                            "routing" -> tr(R.string.connection_routing)
                            else -> exit?.let(::formatHistoricalExit) ?: tr(R.string.connection_through_server)
                        }
                        Column(Modifier.fillMaxWidth().padding(vertical = 8.dp).testTag("routing-connection-$key")) {
                            Text("$host:${entry.optInt("port")}", style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text("${entry.string("network").uppercase()} · ${clock.format(java.util.Date(entry.optLong("time")))}", style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant)
                            Text(route, Modifier.testTag("routing-connection-exit-$key"), style = MaterialTheme.typography.bodySmall,
                                color = if (exit?.unavailable == true) Palette.warning.current else scheme.onSurfaceVariant)
                        }
                        HorizontalDivider(color = scheme.outlineVariant)
                    }
                }
            }
        }
    }
}
