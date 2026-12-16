package com.elarni

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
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
    navigate: (String, String) -> Unit, confirm: (String, String, String, () -> Unit) -> Unit) {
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
    IconButton({ activity.run("refreshRouting", obj("id" to id)) }, enabled = !busy, colors = actionIconColors()) { RouteIcon("refresh", tr(R.string.refresh_routing_data)) }
    Box {
        IconButton({ open = true }, Modifier.testTag("routing-actions"), colors = actionIconColors()) { RouteIcon("more", tr(R.string.actions_for, shown.string("name"))) }
        AppMenu(open, { open = false }) {
            @Composable fun Item(label: String, color: Color = Color.Unspecified, action: () -> Unit) =
                DropdownMenuItem({ Text(label, color = if (busy) Color.Unspecified else color) }, { open = false; action() }, enabled = !busy)
            Item(tr(R.string.edit_routing_and_dns)) { navigate("route", id) }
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
            Item(tr(R.string.share_routing_profile)) { activity.run("exportRouting", obj("id" to id)) { activity.shareText(it.getString("text")) } }
            Item(tr(R.string.export_json)) { activity.run("exportRouting", obj("id" to id)) { activity.save(it.getString("text"), "elarni-routing.json") } }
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
) {
    val context = LocalContext.current
    val state = remember(catalog, viewed) { RoutingShown(catalog, viewed) }
    val settings = catalog.settings
    val apps = remember(settings) { PathApps.of(settings) }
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

    // The shown profile's overview, read off the main thread from its full geofiles.
    val overviewKey = active?.let { listOf(it.string("id"), profileText, it.string("assetRevision"), it.string("originalAssetRevision"), udp) }
    var loaded by remember { mutableStateOf<Pair<Any?, PathOverview?>?>(null) }
    LaunchedEffect(overviewKey) {
        if (active == null || profileText == null) return@LaunchedEffect
        val value = withContext(Dispatchers.IO) {
            runCatching {
                val files = RoutingAssets(context).originals(active)
                RoutingExplain.overview(RoutingExplain.overviewRequest(profileText, files, udp)) { Native.domain("routingOverview", it) }
            }.getOrNull()
        }
        loaded = overviewKey to value
    }
    val ready = loaded?.takeIf { it.first == overviewKey && active != null }
    val overview = ready?.second
    val unreadable = ready != null && overview == null

    // Each profile's rule count for the picker, read without its files: the count does not need them.
    val routesKey = catalog.routes.map { it.string("id") to it.mapObject("profile").toString() }
    val counts by produceState(emptyMap<String, Int>(), routesKey) {
        value = withContext(Dispatchers.IO) {
            routesKey.mapNotNull { (id, text) ->
                runCatching { RoutingExplain.overview(RoutingExplain.overviewRequest(text, JSONObject(), true)) { Native.domain("routingOverview", it) } }.getOrNull()?.let { id to it.ruleCount }
            }.toMap()
        }
    }
    // The listed apps' names, as the per-app editor shows them.
    val labels by produceState(emptyMap<String, String>(), apps.processes) {
        value = withContext(Dispatchers.IO) {
            val manager = context.packageManager
            apps.processes.associateWith { name -> runCatching { manager.getApplicationLabel(manager.getApplicationInfo(name, 0)).toString() }.getOrNull()?.takeIf(String::isNotBlank) ?: name }
        }
    }
    fun label(app: String) = labels[app] ?: app

    var query by rememberSaveable { mutableStateOf("") }
    val named = { word: String -> RoutingPathCheck.namedRule(overview, word, ::ruleName, ::listName) }
    val first = RoutingPathCheck.find(query, apps, ::label, named, null)
    val keepDiscovery = RoutingExplain.keepDiscovery(
        tunnelOpen = tunnelOpen,
        tunnelKeepDiscovery = tunnelKeepDiscovery,
        lockdown = lockdown,
    )
    val routes = remember(settings, keepDiscovery) {
        RoutingExplain.routes(settings, lockdown = keepDiscovery)
    }
    val checkKey = if (first?.pending == true) listOf(query.trim(), overviewKey, unreadable, routes?.toString()) else null
    var checked by remember { mutableStateOf<Pair<Any?, PathCheck>?>(null) }
    LaunchedEffect(checkKey) {
        if (checkKey == null) return@LaunchedEffect
        // Typing settles before the lists are read.
        delay(150)
        val result = withContext(Dispatchers.IO) {
            runCatching {
                val files = active?.let { RoutingAssets(context).originals(it) } ?: JSONObject()
                RoutingExplain.check(RoutingExplain.checkRequest(profileText?.takeIf { !unreadable }, files, query.trim(), routes)) { Native.domain("routingCheck", it) }
            }.getOrNull()
        }
        checked = checkKey to (result ?: PathCheck(null, null, false, null, null, emptyList(), null))
    }
    val found = RoutingPathCheck.find(query, apps, ::label, named, checked?.takeIf { it.first == checkKey }?.second)
    val step = found?.step
    val marked = found?.marked
    val fallback = if (overview == null || overview.proxyFallback) PathAction.Proxy else PathAction.Direct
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
    var picking by rememberSaveable { mutableStateOf(false) }
    var creating by rememberSaveable { mutableStateOf(false) }

    val noProfiles = catalog.routes.isEmpty()
    val profileInactive = active == null
    val tunOff = !apps.tun
    LazyColumn(state = tabListState(), contentPadding = PaddingValues(top = 4.dp, bottom = 32.dp)) {
        item(key = "check") {
            Box(Modifier.alpha(if (noProfiles && query.isEmpty()) FADED else 1f)) {
                CheckField(query, { query = it }, found, overview, apps, ::label, { TargetTag(it) }, serverRouting, fallback, settings.optBoolean("useDNSFromJSON", true))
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
                }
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
            PathStep(2, tr(R.string.routing_step_apps), "routing-step-apps", stop = step == 2, dim = if (step != null) step != 2 && found.app == null else noProfiles || tunOff,
                badge = if (!appList) null else {{
                    PathTag("${tr(if (apps.mode == "bypass") R.string.per_app_bypass_selected else R.string.per_app_only_selected)} · ${formatted(apps.processes.size)}",
                        scheme.primary.copy(alpha = 0.16f) to scheme.primary, modifier = Modifier.testTag("routing-apps-mode"))
                }},
                onClick = { navigate("perApp", "") }) {
                when {
                    !apps.tun -> Subtle(tr(R.string.per_app_turn_on_system_vpn_first))
                    !apps.listed -> Subtle(tr(R.string.per_app_all_follow_rules))
                    else -> {
                        val others = step == 2 && found.app == null
                        val neutral = scheme.surfaceContainerHighest to scheme.onSurface
                        // One lane per target; the last one holds the apps outside the list.
                        apps.lanes().forEachIndexed { index, lane ->
                            if (index > 0) HorizontalDivider(color = scheme.outlineVariant)
                            Lane({ if (lane.target == "routing") PathTag(tr(R.string.routing_by_rules), neutral) else TargetTag(lane.target) },
                                lane.apps.map { ChipSpec("app:$it", label(it), ring = it == found?.app) } +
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
                Rules(state, overview, unreadable, if (step == 3) marked else null)
            }
        }
        item(key = "other") {
            PathStep(4, tr(R.string.routing_step_other), "routing-step-other", stop = step == 4, dim = if (step != null) step != 4 else profileInactive, trailing = {
                if (serverRouting && fallback == PathAction.Proxy) PathTag(tr(R.string.routing_server_rules), MaterialTheme.colorScheme.surfaceContainerHighest to MaterialTheme.colorScheme.onSurface)
                else Outcome(fallback)
            })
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
                } else Dns(fromProfile, overview, active != null && ready == null)
                // Always an action: the shown profile's DNS (one that is off is edited without turning it on), and Custom DNS for every server and profile.
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (fromProfile) shown?.let { profile ->
                        TextButton({ navigate("routeDNS", profile.string("id")) }, Modifier.testTag("routing-dns-edit-profile"), enabled = !busy) { Text(tr(R.string.edit_profile_dns)) }
                    }
                    TextButton({ navigate("customDNS", "") }, Modifier.testTag("routing-dns-custom"), enabled = !busy) { Text(tr(R.string.custom_dns)) }
                }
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
}

/** The field above the path that checks a site, an address or an app, and the one answer: where the path stops. */
@Composable private fun CheckField(query: String, change: (String) -> Unit, found: PathFound?, overview: PathOverview?, apps: PathApps, label: (String) -> String,
    targetTag: @Composable (String) -> Unit, serverRouting: Boolean, fallback: PathAction, profileDns: Boolean) {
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
            when {
                found.step == 2 -> if (app == null) Stops(2, { targetTag("direct") }, tr(R.string.check_not_listed_own, text))
                    else Stops(2, { targetTag(apps.target(app)) }, tr(R.string.check_app_listed, label(app)))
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
