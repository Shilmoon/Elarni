package com.elarni

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/*
 * A routing profile's editor: its rule groups in the order they are checked, each rule a chip that says what it is, with
 * a check of a site against the rules as edited and what Save will change; then its DNS and advanced settings. Ported
 * from the desktop editor (lib/routing_editor.dart, lib/routing_rules_editor.dart). The domain library names and sizes the
 * rules, finds their overlaps, checks a site, lists the profile's lists and explains a typed rule (routingOverview,
 * routingCheck, routingLists, routingEntries, routingDescribe), always off the main thread; this file renders and
 * localizes what it says. The draft and its changes are RoutingDraft.kt's.
 */

private const val SHOWN_SINGLES = 8
private fun isLink(text: String) = Regex("^https?://", RegexOption.IGNORE_CASE).containsMatchIn(text)
private fun destinationName(value: String?) = PathAction.of(value)?.let(::actionName) ?: tr(R.string.direct_dns)

/** What a typed rule matches, in words (desktop describeRule). */
internal fun meaningText(meaning: PathMeaning): String = when (meaning.form) {
    "managedList" -> tr(R.string.rule_managed, meaning.value, tr(if (meaning.matchMode == "exact") R.string.exact_domains else R.string.include_subdomains))
    "list" -> {
        val sites = meaning.kind != "networks"
        val words = when (meaning.state) {
            "read" -> {
                val count = meaning.count ?: 0
                val size = trPlural(if (sites) R.plurals.routing_sites_count else R.plurals.routing_networks_count, count, formatted(count))
                val examples = meaning.examples.joinToString(", ")
                if (examples.isEmpty()) tr(if (sites) R.string.rule_site_list_size else R.string.rule_network_list_size, size)
                else tr(if (sites) R.string.rule_site_list else R.string.rule_network_list, size, examples)
            }
            "missing" -> tr(R.string.rule_list_missing, meaning.value)
            else -> tr(if (sites) R.string.rule_site_list_not_read else R.string.rule_network_list_not_read)
        }
        if (meaning.inverted) "${tr(R.string.rule_outside_list)} $words" else words
    }
    "extFile" -> tr(R.string.rule_ext_file, meaning.value)
    "notNetwork" -> tr(R.string.rule_not_network, meaning.value)
    "network" -> tr(R.string.rule_network, meaning.value)
    "address" -> tr(R.string.rule_address, meaning.value)
    "regexp" -> tr(R.string.rule_regexp, meaning.value)
    "tld" -> tr(R.string.rule_tld, meaning.value)
    "domain" -> tr(R.string.rule_domain, meaning.value)
    "full" -> tr(R.string.rule_full, meaning.value)
    "keyword" -> tr(R.string.rule_keyword, meaning.value)
    "dotless" -> tr(R.string.rule_dotless, meaning.value)
    else -> tr(R.string.rule_plain, meaning.value)
}

private fun settingName(label: String) = when (label) {
    "profileName" -> tr(R.string.profile_name); "remoteDns" -> tr(R.string.remote_dns); "directDns" -> tr(R.string.direct_dns)
    "domainsUsingDirectDns" -> tr(R.string.domains_using_direct_dns); "keepDomainIdentity" -> tr(R.string.keep_domain_identity)
    "staticDnsHosts" -> tr(R.string.static_dns_hosts); "resolveDomainsForRouting" -> tr(R.string.resolve_domains_for_routing)
    "reduceRoutingDataSize" -> tr(R.string.reduce_routing_data_size); "geoipUrl" -> tr(R.string.geoip_url); "geositeUrl" -> tr(R.string.geosite_url)
    "managedSourcesOrder" -> tr(R.string.downloaded_lists_order); "dnsLookups" -> tr(R.string.routing_dns_lookups)
    "policyRuleOrder" -> tr(R.string.policy_rule_order)
    else -> label
}
/** A change in words, as the desktop's change list says it; [name] names a rule. */
internal fun changeText(change: RoutingChange, name: (String, Boolean) -> String): String {
    val subject = if (change.rule) name(change.subject, change.network) else change.subject
    val from = change.fromLabel ?: destinationName(change.from)
    val to = change.toLabel ?: destinationName(change.to)
    return when (change.kind) {
        ChangeKind.Added -> tr(R.string.change_added, subject, to)
        ChangeKind.Removed -> tr(R.string.change_removed, subject, from)
        ChangeKind.Moved -> tr(R.string.change_moved, subject, from, to)
        ChangeKind.Order -> tr(R.string.change_order, change.order.joinToString(" → ", transform = ::actionName))
        ChangeKind.Fallback -> tr(R.string.change_fallback, tr(if (change.proxy) R.string.use_proxy else R.string.connect_directly))
        ChangeKind.Setting -> tr(R.string.change_setting, if (change.rawKey) change.subject else settingName(change.subject))
        ChangeKind.Edited -> tr(R.string.change_setting, subject)
    }
}

/** A rule as a chip: its name, what it holds, and a mark when groups checked earlier take some of it. */
@Composable private fun RuleChip(label: String, detail: String?, overlap: PathOverlap?, warn: Boolean, tag: String, onClick: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    val caution = cautionColors()
    Row(Modifier.minimumInteractiveComponentSize().testTag(tag).clip(RoundedCornerShape(8.dp))
        .background(if (warn) caution.first.copy(alpha = 0.55f) else Color.Transparent)
        .border(1.dp, if (overlap != null) caution.second.copy(alpha = 0.45f) else scheme.outlineVariant, RoundedCornerShape(8.dp))
        .clickable(role = Role.Button, onClick = onClick).padding(horizontal = 9.dp, vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(buildAnnotatedString {
            append(label)
            detail?.let { withStyle(SpanStyle(color = scheme.onSurfaceVariant)) { append(" · $it") } }
        }, Modifier.weight(1f, fill = false), fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        overlap?.let {
            Spacer(Modifier.width(5.dp))
            Text("⚠ " + if (it.never) tr(R.string.overlap_never_short) else "${it.taken}",
                Modifier.background(caution.first, RoundedCornerShape(50)).padding(horizontal = 5.dp)
                    .semantics { contentDescription = if (it.never) tr(R.string.overlap_never_short) else trPlural(R.plurals.overlap_label, it.taken, it.taken) },
                color = caution.second, fontSize = 11.sp, fontWeight = FontWeight.Bold, maxLines = 1)
        }
    }
}

/** A part of a tab: a titled card, with a hint beside the title and a control at its end. */
@Composable private fun EditorSection(title: String? = null, hint: String? = null, help: String? = null, tag: String = "", trailing: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit) {
    var helpOpen by rememberSaveable(title) { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth().then(if (tag.isEmpty()) Modifier else Modifier.testTag(tag)).clip(RoundedCornerShape(16.dp))
        .background(MaterialTheme.colorScheme.surfaceContainer).padding(horizontal = 14.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (title != null || trailing != null) Row(verticalAlignment = Alignment.CenterVertically) {
            FlowRow(Modifier.weight(1f), horizontalArrangement = Arrangement.spacedBy(8.dp), itemVerticalAlignment = Alignment.CenterVertically) {
                if (title != null) Text(title, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                if (hint != null) Text(hint, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (help != null) IconButton({ helpOpen = !helpOpen }, colors = actionIconColors()) { RouteIcon("info", tr(R.string.help_for, title.orEmpty()), iconSize = 20.dp) }
            trailing?.invoke()
        }
        if (help != null && helpOpen) Subtle(help)
        content()
    }
}

/** A switch row whose row is the switch, with what it does under its title and a help line it opens. */
@Composable private fun EditorSwitch(title: String, checked: Boolean, enabled: Boolean, tag: String, summary: String = "", help: String? = null, change: (Boolean) -> Unit) {
    var helpOpen by rememberSaveable(title) { mutableStateOf(false) }
    Column {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Row(Modifier.weight(1f).heightIn(min = 48.dp).toggleable(checked, enabled, Role.Switch, onValueChange = change).testTag(tag),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Column(Modifier.weight(1f)) {
                    Text(title, style = MaterialTheme.typography.bodyLarge)
                    if (summary.isNotEmpty()) Text(summary, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Switch(checked, null, enabled = enabled, colors = accentSwitchColors())
            }
            if (help != null) IconButton({ helpOpen = !helpOpen }, colors = actionIconColors()) { RouteIcon("info", tr(R.string.help_for, title), iconSize = 20.dp) }
        }
        if (help != null && helpOpen) Subtle(help)
    }
}

@Composable private fun EditorField(label: String, value: String, tag: String, placeholder: String? = null, keyboard: KeyboardType = KeyboardType.Uri, enabled: Boolean = true, change: (String) -> Unit) =
    OutlinedTextField(value, change, Modifier.fillMaxWidth().testTag(tag), enabled = enabled, label = { Text(label) }, placeholder = placeholder?.let { { Text(it) } }, singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = keyboard, autoCorrectEnabled = false))

internal fun dnsProblemStringRes(problem: DnsProblem): Int = when (problem) {
    DnsProblem.Unsupported -> R.string.dns_lookups_unsupported
    DnsProblem.NoGeneral -> R.string.dns_keep_one_general
    DnsProblem.MissingListOwner -> R.string.dns_move_lists_first
    DnsProblem.NoSystemName -> R.string.dns_system_needs_name
    DnsProblem.TooManySystemNames -> R.string.dns_system_too_many
    is DnsProblem.BadName -> R.string.dns_name_invalid
    is DnsProblem.InvalidHost -> R.string.enter_a_unique_hostname_and_an
    is DnsProblem.InvalidResolver, is DnsProblem.Other -> R.string.check_the_entered_value_and_try_again
}

internal fun dnsProblemText(problem: DnsProblem): String = when (problem) {
    DnsProblem.TooManySystemNames -> tr(R.string.dns_system_too_many, DnsDomain.MAX_SYSTEM_NAMES)
    is DnsProblem.BadName -> tr(R.string.dns_name_invalid, problem.name)
    else -> tr(dnsProblemStringRes(problem))
}

/** A row of choices with one chosen, such as DoH | UDP. A longer label ("Дополнительно" on a phone) fits by narrower
 *  padding, then by a smaller size down to 12 sp, before it is cut. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable internal fun <T> Segments(
    choices: List<Pair<T, String>>,
    selected: T?,
    enabled: Boolean,
    tag: String,
    modifier: Modifier = Modifier,
    descriptions: Map<T, String> = emptyMap(),
    pick: (T) -> Unit,
) {
    val largest = MaterialTheme.typography.labelLarge.fontSize
    SingleChoiceSegmentedButtonRow(modifier.heightIn(min = 48.dp)) {
        choices.forEachIndexed { index, (value, label) ->
            val description = descriptions[value]
            SegmentedButton(selected = value == selected, onClick = { if (value != selected) pick(value) }, enabled = enabled, shape = SegmentedButtonDefaults.itemShape(index, choices.size),
                modifier = Modifier.testTag("$tag:$value").then(if (description == null) Modifier else Modifier.semantics { contentDescription = description }),
                contentPadding = PaddingValues(horizontal = 4.dp), icon = {}) {
                Text(label, maxLines = 1, overflow = TextOverflow.Ellipsis, autoSize = TextAutoSize.StepBased(12.sp, largest, 0.5.sp))
            }
        }
    }
}

internal sealed interface PresetsState {
    data object Loading : PresetsState
    data class Ready(val data: RoutingPresetsData) : PresetsState
    data object Failed : PresetsState
}

@Composable internal fun rememberRoutingPresets(): State<PresetsState> {
    val initial = remember { RoutingPresets.peek()?.let(PresetsState::Ready) ?: PresetsState.Loading }
    return produceState(initial) {
        if (value is PresetsState.Ready) return@produceState
        value = withContext(Dispatchers.IO) {
            runCatching { RoutingPresets.load() }.fold(
                onSuccess = PresetsState::Ready,
                onFailure = { PresetsState.Failed },
            )
        }
    }
}

@Composable internal fun PresetsFallback(state: PresetsState) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        when (state) {
            PresetsState.Loading -> CircularProgressIndicator()
            PresetsState.Failed -> Text(
                tr(R.string.could_not_load_try_again),
                Modifier.padding(24.dp).testTag("routing-presets-error"),
                color = MaterialTheme.colorScheme.error,
            )
            is PresetsState.Ready -> Unit
        }
    }
}

internal fun applyEditAsText(
    encoded: String,
    original: JSONObject?,
    originalPolicy: JSONObject?,
    action: PathAction,
    sites: String,
    networks: String,
    domain: (String, JSONObject) -> JSONObject = Native::domain,
): RoutingDraft = DnsEditorBoundary.decode(encoded, original, policy = originalPolicy, domain = domain).text(action, sites, networks)

@OptIn(ExperimentalMaterial3Api::class)
@Composable fun RoutingRulesEditor(
    catalog: Catalog,
    record: JSONObject?,
    busy: Boolean,
    activity: MainActivity,
    initialSection: String = "",
    navigate: (String, String) -> Unit = { _, _ -> },
) {
    val original = record?.mapObject("profile")
    val presetsState by rememberRoutingPresets()
    val presets = (presetsState as? PresetsState.Ready)?.data
    if (original == null && presets == null) {
        PresetsFallback(presetsState)
        return
    }
    RoutingRulesEditorContent(catalog, record, original, presets?.profileDefaults, presets, busy, activity, initialSection, navigate)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable private fun RoutingRulesEditorContent(
    catalog: Catalog,
    record: JSONObject?,
    original: JSONObject?,
    defaults: JSONObject?,
    presets: RoutingPresetsData?,
    busy: Boolean,
    activity: MainActivity,
    initialSection: String,
    navigate: (String, String) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val id = record?.string("id") ?: ""
    val originalPolicy = record?.optJSONObject("policy")
    var encoded by rememberDraft(activity, "routing-draft-$id") { DnsEditorBoundary.open(original, policy = originalPolicy, defaults = defaults).encode() }
    val openedEncoded by rememberDraft(activity, "routing-open-$id") { encoded }
    val openedDraft = remember(openedEncoded) { DnsEditorBoundary.decode(openedEncoded, original, policy = originalPolicy) }
    var historyEncoded by rememberDraft(activity, "routing-history-$id") { RoutingDraftHistory().encode() }
    val draftState = remember(encoded) { encoded to DnsEditorBoundary.decode(encoded, original, policy = originalPolicy) }
    val draft = draftState.second
    val history = remember(historyEncoded) { RoutingDraftHistory.decode(historyEncoded) }
    fun update(next: RoutingDraft) {
        val nextEncoded = next.encode()
        if (nextEncoded != encoded) {
            historyEncoded = RoutingDraftHistory.decode(historyEncoded).push(encoded).encode()
            encoded = nextEncoded
        }
    }
    fun undoStep() {
        RoutingDraftHistory.decode(historyEncoded).undo(encoded)?.let { (prev, nextHistory) ->
            encoded = prev; historyEncoded = nextHistory.encode()
        }
    }
    fun redoStep() {
        RoutingDraftHistory.decode(historyEncoded).redo(encoded)?.let { (next, nextHistory) ->
            encoded = next; historyEncoded = nextHistory.encode()
        }
    }
    // What Save compares with: the profile as it opened, moved along by each switch that saved itself.
    var baselineText by rememberDraft(activity, "routing-base-$id") { DnsEditorBoundary.baseline(original, policy = originalPolicy, defaults = defaults).toString() }
    var baselinePolicyText by rememberDraft(activity, "routing-base-policy-$id") { DnsEditorBoundary.open(original, policy = originalPolicy, defaults = defaults).composePolicy()?.toString().orEmpty() }
    // The catalog revision and the stored profile this draft opened with (kept across rotation), moved along by each
    // switch that saved itself.
    var draftRevisionText by rememberDraft(activity, "routing-rev-$id") { catalog.revision.toString() }
    var storedText by rememberDraft(activity, "routing-stored-$id") { PolicyEditingSupport.storedProfile(record).toString() }
    fun revisionToSave() = PolicyEditingSupport.revisionToSave(draftRevisionText.toLong(), JSONObject(storedText), catalog.revision, PolicyEditingSupport.storedProfile(record))
    val draftOpenedV2Text by rememberDraft(activity, "routing-v2-$id") { if (catalog.isV2) "1" else "0" }
    var section by rememberDraft(activity, "routing-section-$id") { if (initialSection == "dns") "dns" else "rules" }
    val dnsPreview = remember(encoded) { DnsEditorBoundary.preview(draft) }
    val composed = dnsPreview.profile
    val composedText = remember(composed) { composed.toString() }
    val composedPolicy = remember(encoded) { draft.composePolicy() }
    val composedPolicyText = remember(composedPolicy) { composedPolicy?.toString().orEmpty() }
    val baseline = remember(baselineText) { JSONObject(baselineText) }
    val baselinePolicy = remember(baselinePolicyText) { baselinePolicyText.takeIf(String::isNotEmpty)?.let(::JSONObject) }
    val changesResult = remember(composedText, baselineText, composedPolicyText, baselinePolicyText, catalog) {
        runCatching { RoutingChanges.describe(baseline, composed, baselinePolicy, composedPolicy) { policyDestinationLabel(it, catalog) } }
    }
    val changes = changesResult.getOrDefault(emptyList())
    val describeFailed = changesResult.isFailure
    // What Save would write, whether or not the change list names it, plus uncomposed DNS/host edits on preview failure.
    val dirty = DnsEditorBoundary.isDirty(draft, dnsPreview, baseline, openedDraft, hasChanges = changes.isNotEmpty()) ||
        !RoutingChanges.same(composedPolicy, baselinePolicy)

    // The full geofiles of the profile; a list file whose link is edited here is not downloaded yet.
    val revision = record?.let { it.string("assetRevision") + "/" + it.string("originalAssetRevision") }
    val files by produceState(JSONObject(), revision) {
        value = withContext(Dispatchers.IO) { record?.let { runCatching { RoutingAssets(context).originals(it) }.getOrNull() } ?: JSONObject() }
    }
    val draftFiles = remember(files, draft.string("Geositeurl"), draft.string("Geoipurl")) {
        JSONObject(files.toString()).apply {
            if (draft.string("Geositeurl").trim() != original?.string("Geositeurl").orEmpty().trim()) remove("sites")
            if (draft.string("Geoipurl").trim() != original?.string("Geoipurl").orEmpty().trim()) remove("networks")
        }
    }
    val udp = catalog.nodeOrNull(catalog.selected)?.let(::serverCarriesUdp) ?: true

    // The draft's overview, read off the main thread once typing settles; keyed by (field, rule) so site and IP rules with identical text stay distinct.
    val labels = remember { mutableStateMapOf<Pair<String, String>, PathRule>() }
    val overviewKey = listOf(composedText, draftFiles.toString(), udp)
    var read by remember { mutableStateOf<Pair<Any?, PathOverview?>?>(null) }
    var lastGood by remember { mutableStateOf<PathOverview?>(null) }
    LaunchedEffect(overviewKey) {
        val request = RoutingExplain.overviewRequest(composedText, draftFiles, udp)
        val value = RoutingExplain.cached(request)?.getOrNull() ?: run {
            delay(150)
            withContext(Dispatchers.IO) { runCatching { RoutingExplain.overview(request) { Native.domain("routingOverview", it) } }.getOrNull() }
        }
        read = overviewKey to value
        if (value != null) {
            lastGood = value
            value.groups.forEach { group -> group.rules.forEach { labels[it.field to it.text] = it } }
            value.dns.resolvers.forEach { resolver -> resolver.sites.forEach { labels[it.field to it.text] = it } }
        }
    }
    val current = read?.takeIf { it.first == overviewKey }
    val unreadable = current != null && current.second == null
    val overview = if (unreadable) null else current?.second ?: lastGood
    fun nameOf(rule: String, network: Boolean) = if (isLink(rule)) listName(rule) else {
        val primary = if (network) "ips" else "sites"
        val fallback = if (network) "sites" else "ips"
        (labels[primary to rule] ?: labels[fallback to rule])?.let(::ruleName) ?: rule
    }
    fun nameOf(rule: String) = nameOf(rule, false)

    // A saved profile's switch saves itself onto the stored profile; the rest waits for Save, as in the earlier editor.
    var flippedKeys by rememberSaveable { mutableStateOf(emptyList<String>()) }
    val flipped = rememberAutoApply(activity) {
        val keys = flippedKeys; flippedKeys = emptyList()
        if (original == null) return@rememberAutoApply
        // Only the switches go onto the stored profile; typed values wait for Save.
        val stored = original.copy()
        keys.forEach { key -> if (composed.has(key)) stored.put(key, composed.get(key)) else stored.remove(key) }
        if (keys.isEmpty() || canonical(stored.toString()) == canonical(original.toString())) { if (activity.interaction.saveStatus == "saving") activity.interaction.saveStatus = "" }
        else {
            val flipArgs = obj("id" to id, "text" to stored.toString()).apply {
                if (draftOpenedV2Text == "1" || originalPolicy != null) put("expectedRevision", revisionToSave())
            }
            activity.runShown("saveRouting", flipArgs, failed = {
                // A refused switch goes back to what is stored.
                encoded = DnsEditorBoundary.decode(encoded, original, policy = originalPolicy).carry(keys, original).encode()
            }) { reply ->
                draftRevisionText = PolicyEditingSupport.advanceDraftRevision(draftRevisionText.toLong(), reply).toString()
                storedText = reply.getJSONObject("stored").toString()
                baselineText = JSONObject(baselineText).apply { keys.forEach { key -> if (stored.has(key)) put(key, stored.get(key)) else remove(key) } }.toString()
            }
        }
    }
    fun flip(keys: List<String>, next: RoutingDraft) {
        update(next)
        if (id.isNotEmpty()) { flippedKeys = (flippedKeys + keys).distinct(); flipped() }
    }

    var error by remember { mutableStateOf<String?>(null) }
    var pendingPresets by remember { mutableStateOf(0) }
    fun save() {
        if (pendingPresets > 0) return
        val current = if (draftState.first == encoded) draft else DnsEditorBoundary.decode(encoded, original, policy = originalPolicy)
        val preservedUnavailable = PolicyRouting.unavailableRuleReasons(baselinePolicy)
        val unpreservedUnavailable = PolicyRouting.unavailableRuleReasons(current.composePolicy(strict = false))
            .any { (k, reason) -> preservedUnavailable[k] != reason }
        if (unpreservedUnavailable) {
            error = tr(R.string.policy_repair_unavailable_before_save)
            section = "rules"; return
        }
        val text = when (val result = DnsEditorBoundary.save(current)) {
            is DnsEditorBoundary.SaveResult.Rejected -> { error = dnsProblemText(result.problem); section = "dns"; return }
            is DnsEditorBoundary.SaveResult.Saved -> result.profile.toString()
        }
        val policy = try { current.composePolicy(strict = true, allowPreservedUnavailable = preservedUnavailable) }
            catch (failure: AppFailure) { error = errorMessage(failure.code); section = "rules"; return }
        error = null
        val args = PolicyEditingSupport.saveRoutingArgs(
            id = id,
            text = text,
            policy = policy,
            draftRevision = revisionToSave(),
            openedV2 = draftOpenedV2Text == "1",
        )
        activity.saveReviewed("saveRouting", args)
    }
    val latestSave by rememberUpdatedState(::save)
    DisposableEffect(activity.interaction, pendingPresets) {
        activity.interaction.editorSave = if (pendingPresets == 0) { { latestSave() } } else null
        onDispose { activity.interaction.editorSave = null }
    }
    // Leaving with unsaved changes (Back, another tab) asks first.
    var leaving by rememberSaveable { mutableStateOf<String?>(null) }
    DisposableEffect(activity.interaction, dirty) {
        activity.interaction.leaveSave = if (dirty) { move -> leaving = move } else null
        onDispose { activity.interaction.leaveSave = null }
    }

    var adding by rememberSaveable { mutableStateOf<String?>(null) }
    var chip by rememberSaveable { mutableStateOf<List<String>?>(null) }
    var asText by rememberSaveable { mutableStateOf<String?>(null) }
    var showChanges by rememberSaveable { mutableStateOf(false) }
    var customRuleEditId by rememberSaveable { mutableStateOf<String?>(null) } // "" for new custom rule, else existing rule ID
    var pickingManagedTargetId by rememberSaveable { mutableStateOf<String?>(null) }
    var pickingCustomTargetId by rememberSaveable { mutableStateOf<String?>(null) }
    var pickingChipTarget by rememberSaveable { mutableStateOf<List<String>?>(null) } // [actionName, rule]
    var advancedSurfaced by rememberSaveable { mutableStateOf(false) }

    val visibleError = error ?: if (dnsPreview.transportFailed) dnsProblemText(DnsProblem.Other("dns_failed")) else null
    Column(Modifier.fillMaxSize().testTag("routing-editor")) {
        Segments(listOf("rules" to tr(R.string.rules), "dns" to tr(R.string.dns_label), "advanced" to tr(R.string.advanced)), section, true, "routing-editor-section",
            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp)) { section = it }
        if (history.canUndo || history.canRedo) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End), verticalAlignment = Alignment.CenterVertically) {
                TextButton(::undoStep, Modifier.testTag("routing-undo-step"), enabled = !busy && history.canUndo) {
                    RouteIcon("reset", null, iconSize = 16.dp); Spacer(Modifier.width(4.dp)); Text(tr(R.string.undo_change))
                }
                TextButton(::redoStep, Modifier.testTag("routing-redo-step"), enabled = !busy && history.canRedo) {
                    Text(tr(R.string.policy_redo))
                }
            }
        }
        visibleError?.let { Text(it, Modifier.padding(horizontal = 20.dp, vertical = 4.dp).testTag("routing-editor-error"), color = MaterialTheme.colorScheme.error) }
        Box(Modifier.weight(1f)) {
            when (section) {
                "rules" -> RulesTab(
                    catalog = catalog,
                    draft = draft,
                    overview = overview,
                    labels = labels,
                    unreadable = unreadable,
                    profileText = composedText,
                    files = draftFiles,
                    busy = busy,
                    showGroupsCard = catalog.policyGroups.isNotEmpty() || draft.usesAdvancedTargets || advancedSurfaced,
                    nameOf = ::nameOf,
                    update = ::update,
                    fallback = { flip(listOf("GlobalProxy"), it) },
                    addRussianSites = {
                        val loaded = presets ?: RoutingPresets.peek()
                        if (loaded != null) {
                            update(DnsEditorBoundary.decode(encoded, original, policy = originalPolicy).addRussianSites(loaded.russianSites))
                        } else {
                            pendingPresets++
                            scope.launch {
                                try {
                                    val fetched = withContext(Dispatchers.IO) { runCatching { RoutingPresets.load() }.getOrNull() }
                                    if (fetched != null) update(DnsEditorBoundary.decode(encoded, original, policy = originalPolicy).addRussianSites(fetched.russianSites))
                                    else error = tr(R.string.could_not_load_try_again)
                                } finally {
                                    pendingPresets--
                                }
                            }
                        }
                    },
                    add = { adding = it.name },
                    open = { action, rule -> chip = listOf(action.name, rule) },
                    asText = { asText = it.name },
                    addCustomRule = { advancedSurfaced = true; customRuleEditId = "" },
                    editCustomRule = { advancedSurfaced = true; customRuleEditId = it },
                    pickCustomTarget = { advancedSurfaced = true; pickingCustomTargetId = it },
                    pickManagedTarget = { advancedSurfaced = true; pickingManagedTargetId = it },
                    openGroups = { navigate("policyGroups", "") },
                )
                "dns" -> DnsTab(draft, dnsPreview.rows, overview, labels, busy, ::update) { keys, next -> flip(keys, next) }
                else -> AdvancedTab(catalog, draft, busy, ::update, { keys, next -> flip(keys, next) }) { sid ->
                    advancedSurfaced = true; pickingManagedTargetId = sid
                }
            }
        }
        if (dirty) Surface({ showChanges = true }, Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp).testTag("routing-changes-bar"),
            shape = RoundedCornerShape(16.dp), color = MaterialTheme.colorScheme.inverseSurface) {
            Row(Modifier.padding(start = 16.dp, end = 8.dp).heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    when {
                        describeFailed -> tr(R.string.could_not_load_try_again)
                        changes.isEmpty() -> tr(R.string.routing_no_changes)
                        else -> trPlural(R.plurals.routing_changes, changes.size, changes.size)
                    },
                    Modifier.weight(1f),
                    color = MaterialTheme.colorScheme.inverseOnSurface,
                )
                Text(tr(R.string.show), Modifier.padding(horizontal = 8.dp), color = MaterialTheme.colorScheme.inversePrimary, fontWeight = FontWeight.SemiBold)
            }
        }
    }

    adding?.let { name ->
        val action = PathAction.valueOf(name)
        ModalBottomSheet({ adding = null }, Modifier.testTag("routing-add-sheet")) {
            AddSheet(action, draft, draftFiles, { adding = null }) { editFn -> update(editFn(DnsEditorBoundary.decode(encoded, original, policy = originalPolicy))) }
        }
    }
    chip?.let { (name, rule) ->
        val action = PathAction.valueOf(name)
        // A rule moved or removed elsewhere (an undo) closes its sheet.
        if (rule !in draft.rules(action)) { LaunchedEffect(Unit) { chip = null }; return@let }
        ModalBottomSheet({ chip = null }, Modifier.testTag("routing-chip-sheet")) {
            ChipSheet(action, rule, RoutingExplain.editorView(rule, draft.sites(action), labels), overview?.overlaps?.get(action to rule), draftFiles, busy, ::nameOf,
                { to -> update(DnsEditorBoundary.decode(encoded, original, policy = originalPolicy).move(action, to, rule)); chip = listOf(to.name, rule) },
                { next -> update(DnsEditorBoundary.decode(encoded, original, policy = originalPolicy).replace(action, rule, next)); chip = null },
                { update(DnsEditorBoundary.decode(encoded, original, policy = originalPolicy).remove(action, rule)); chip = null },
                { chip = null; advancedSurfaced = true; pickingChipTarget = listOf(action.name, rule) })
        }
    }
    pickingChipTarget?.let { (actionName, rule) ->
        val from = PathAction.valueOf(actionName)
        val isNetwork = rule !in draft.sites(from) && rule in draft.list(RoutingDraft.key(from, true))
        PolicyDestinationPickerSheet(
            catalog = catalog,
            title = tr(R.string.policy_choose_destination),
            current = PolicyDestination.fromAction(from),
            busy = busy,
            onDismiss = { pickingChipTarget = null },
            onPick = { target ->
                pickingChipTarget = null
                try { update(RoutingDraft.decode(encoded).moveChipToTarget(from, rule, isNetwork, target)); error = null }
                catch (failure: AppFailure) { error = errorMessage(failure.code) }
            },
            onManageGroups = { navigate("policyGroups", "") },
        )
    }
    pickingManagedTargetId?.let { sid ->
        PolicyDestinationPickerSheet(
            catalog = catalog,
            title = tr(R.string.policy_choose_destination),
            current = draft.managedTarget(sid),
            busy = busy,
            onDismiss = { pickingManagedTargetId = null },
            onPick = { target ->
                pickingManagedTargetId = null
                try { update(RoutingDraft.decode(encoded).setManagedTarget(sid, target)); error = null }
                catch (failure: AppFailure) { error = errorMessage(failure.code) }
            },
            onManageGroups = { navigate("policyGroups", "") },
        )
    }
    pickingCustomTargetId?.let { rid ->
        val currentTarget = draft.policyRules().firstOrNull { it.string("kind") == "custom" && it.string("id") == rid }
            ?.optJSONObject("target")?.let(PolicyDestination::fromJson)
        PolicyDestinationPickerSheet(
            catalog = catalog,
            title = tr(R.string.policy_choose_destination),
            current = currentTarget,
            busy = busy,
            onDismiss = { pickingCustomTargetId = null },
            onPick = { target ->
                pickingCustomTargetId = null
                try { update(RoutingDraft.decode(encoded).setCustomRuleTarget(rid, target)); error = null }
                catch (failure: AppFailure) { error = errorMessage(failure.code) }
            },
            onManageGroups = { navigate("policyGroups", "") },
        )
    }
    customRuleEditId?.let { rid ->
        val existingRule = if (rid.isEmpty()) null else draft.policyRules().firstOrNull { it.string("kind") == "custom" && it.string("id") == rid }
        CustomRuleSheet(
            catalog = catalog,
            existingRule = existingRule,
            busy = busy,
            onDismiss = { customRuleEditId = null },
            onManageGroups = { customRuleEditId = null; navigate("policyGroups", "") },
            onSave = { domains, ips, target ->
                val next = if (rid.isEmpty()) RoutingDraft.decode(encoded).addCustomRule(domains, ips, target)
                else RoutingDraft.decode(encoded).updateCustomRule(rid, domains, ips, target)
                update(next); error = null; customRuleEditId = null
            },
        )
    }
    asText?.let { name ->
        val action = PathAction.valueOf(name)
        var sites by rememberSaveable(name) { mutableStateOf(draft.text(action, false)) }
        var networks by rememberSaveable(name) { mutableStateOf(draft.text(action, true)) }
        AlertDialog({ asText = null }, title = { Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) { Text(tr(R.string.edit_as_text), Modifier.weight(1f, fill = false), maxLines = 1, overflow = TextOverflow.Ellipsis); Outcome(action) } },
            text = { Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(sites, { sites = it }, Modifier.fillMaxWidth().testTag("routing-text-sites"), label = { Text(tr(R.string.domains)) },
                    supportingText = { Text(tr(R.string.domain_rules_hint)) }, minLines = 3, maxLines = 10, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false))
                OutlinedTextField(networks, { networks = it }, Modifier.fillMaxWidth().testTag("routing-text-networks"), label = { Text(tr(R.string.ip_addresses_and_networks)) },
                    supportingText = { Text(tr(R.string.ip_rules_hint)) }, minLines = 3, maxLines = 10, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false))
            } },
            confirmButton = { TextButton({ update(applyEditAsText(encoded, original, originalPolicy, action, sites, networks)); asText = null }, Modifier.testTag("routing-text-done")) { Text(tr(R.string.ok)) } },
            dismissButton = { TextButton({ asText = null }) { Text(tr(R.string.cancel)) } })
    }
    if (showChanges) ModalBottomSheet({ showChanges = false }, Modifier.testTag("routing-changes-sheet")) {
        Column(Modifier.verticalScroll(rememberScrollState()).padding(start = 20.dp, end = 20.dp, bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                when {
                    describeFailed -> tr(R.string.could_not_load_try_again)
                    changes.isEmpty() -> tr(R.string.routing_no_changes)
                    else -> trPlural(R.plurals.routing_changes, changes.size, changes.size)
                },
                Modifier.padding(bottom = 6.dp).semantics { heading() }.let {
                    if (describeFailed) it.testTag("routing-changes-error") else it
                },
                style = MaterialTheme.typography.titleLarge,
                color = if (describeFailed) MaterialTheme.colorScheme.error else Color.Unspecified,
            )
            changes.forEachIndexed { index, change ->
                Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("routing-change:$index"), verticalAlignment = Alignment.CenterVertically) {
                    Text("${change.sign} ${changeText(change, ::nameOf)}", Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge,
                        color = when (change.sign) { '+' -> MaterialTheme.colorScheme.primary; '−' -> MaterialTheme.colorScheme.error; else -> MaterialTheme.colorScheme.onSurface })
                    TextButton({
                        val current = DnsEditorBoundary.decode(encoded, original, policy = originalPolicy)
                        val loaded = runCatching { change.revertDraft(current) }.getOrNull()
                        if (loaded != null) update(loaded) else error = tr(R.string.check_the_entered_value_and_try_again)
                    }, Modifier.testTag("routing-undo:$index")) { Text(tr(R.string.undo_change)) }
                }
            }
            Row(Modifier.fillMaxWidth().padding(top = 12.dp), horizontalArrangement = Arrangement.spacedBy(12.dp, Alignment.End)) {
                OutlinedButton({
                    val loaded = DnsEditorBoundary.load(baseline, DnsEditorBoundary.decode(encoded, original, policy = originalPolicy), policy = baselinePolicy)
                    if (loaded != null) update(loaded) else error = tr(R.string.check_the_entered_value_and_try_again)
                    showChanges = false
                }, Modifier.testTag("routing-changes-discard")) { Text(tr(R.string.discard_all)) }
                Button({ showChanges = false; save() }, enabled = !busy && pendingPresets == 0, modifier = Modifier.testTag("routing-changes-save"), colors = accentButtonColors()) { Text(tr(R.string.save)) }
            }
        }
    }
    LaunchedEffect(dirty) { if (!dirty) showChanges = false }
    leaving?.let { move ->
        val name = draft.string("Name").ifBlank { record?.string("name").orEmpty() }
        AlertDialog({ leaving = null }, title = { Text(tr(R.string.discard_routing_changes)) }, text = { Text(tr(R.string.discard_routing_changes_message, name)) },
            confirmButton = { TextButton({ leaving = null; activity.interaction.leaveSave = null; activity.interaction.leave = move },
                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text(tr(R.string.discard)) } },
            dismissButton = { TextButton({ leaving = null }) { Text(tr(R.string.keep_editing)) } })
    }
}

/** Settings > DNS's Custom DNS: the routing editor's DNS tab for resolvers used with every server and profile, which need
 *  no routing profile. Save stores them and chooses Custom DNS; Back drops the draft. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable fun CustomDnsEditor(catalog: Catalog, busy: Boolean, activity: MainActivity) {
    val presetsState by rememberRoutingPresets()
    val presets = (presetsState as? PresetsState.Ready)?.data ?: run {
        PresetsFallback(presetsState)
        return
    }
    CustomDnsEditorContent(catalog, presets, busy, activity)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable private fun CustomDnsEditorContent(catalog: Catalog, presets: RoutingPresetsData, busy: Boolean, activity: MainActivity) {
    val original = remember(presets) { DnsChoice.customFields(catalog.settings.optJSONObject("customDNS") ?: presets.customDnsDefaults, presets.customDnsFields) }
    var encoded by rememberDraft(activity, "custom-dns-draft") { DnsEditorBoundary.open(original, defaults = presets.customDnsDefaults, customDns = true).encode() }
    val openedEncoded by rememberDraft(activity, "custom-dns-open") { encoded }
    val openedDraft = remember(openedEncoded) { DnsEditorBoundary.decode(openedEncoded, original, customDns = true) }
    val draftState = remember(encoded) { encoded to DnsEditorBoundary.decode(encoded, original, customDns = true) }
    val draft = draftState.second
    fun update(next: RoutingDraft) { encoded = next.encode() }
    val baseline = remember(presets) { DnsChoice.customFields(DnsEditorBoundary.baseline(original, defaults = presets.customDnsDefaults, customDns = true), presets.customDnsFields) }
    val dnsPreview = remember(encoded) { DnsEditorBoundary.preview(draft) }
    val dirty = remember(draft, dnsPreview, baseline, openedDraft, presets) {
        DnsEditorBoundary.isDirty(draft, dnsPreview.copy(profile = DnsChoice.customFields(dnsPreview.profile, presets.customDnsFields)), baseline, openedDraft)
    }
    var error by remember { mutableStateOf<String?>(null) }
    fun save() {
        val current = if (draftState.first == encoded) draft else DnsEditorBoundary.decode(encoded, original, customDns = true)
        when (val result = DnsEditorBoundary.save(current)) {
            is DnsEditorBoundary.SaveResult.Rejected -> { error = dnsProblemText(result.problem); return }
            is DnsEditorBoundary.SaveResult.Saved -> {
                error = null
                val fields = DnsChoice.customFields(result.profile, presets.customDnsFields)
                // The settings check refuses resolvers the tunnel could not read; the editor then stays open with the draft.
                activity.saveReviewed("settings", obj("settings" to obj("customDNS" to fields, "profileDNSMode" to "custom")))
            }
        }
    }
    val latestSave by rememberUpdatedState(::save)
    DisposableEffect(activity.interaction) {
        activity.interaction.editorSave = { latestSave() }
        onDispose { activity.interaction.editorSave = null }
    }
    var leaving by rememberSaveable { mutableStateOf<String?>(null) }
    DisposableEffect(activity.interaction, dirty) {
        activity.interaction.leaveSave = if (dirty) { move -> leaving = move } else null
        onDispose { activity.interaction.leaveSave = null }
    }
    val visibleError = error ?: if (dnsPreview.transportFailed) dnsProblemText(DnsProblem.Other("dns_failed")) else null
    Column(Modifier.fillMaxSize().testTag("custom-dns-editor")) {
        // Its scope before Save: every server and profile, and only while it is chosen.
        Text(tr(R.string.custom_dns_scope), Modifier.padding(horizontal = 20.dp, vertical = 4.dp).testTag("custom-dns-scope"),
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        visibleError?.let { Text(it, Modifier.padding(horizontal = 20.dp, vertical = 4.dp).testTag("routing-editor-error"), color = MaterialTheme.colorScheme.error) }
        Box(Modifier.weight(1f)) { DnsTab(draft, dnsPreview.rows, null, emptyMap(), busy, ::update) { _, next -> update(next) } }
    }
    leaving?.let { move ->
        AlertDialog({ leaving = null }, title = { Text(tr(R.string.discard_routing_changes)) }, text = { Text(tr(R.string.discard_routing_changes_message, tr(R.string.custom_dns))) },
            confirmButton = { TextButton({ leaving = null; activity.interaction.leaveSave = null; activity.interaction.leave = move },
                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text(tr(R.string.discard)) } },
            dismissButton = { TextButton({ leaving = null }) { Text(tr(R.string.keep_editing)) } })
    }
}

/** The Rules tab: a check of a site, ordered built-in/custom/managed rules, server groups entry point, and fallback. */
@Composable private fun RulesTab(
    catalog: Catalog,
    draft: RoutingDraft,
    overview: PathOverview?,
    labels: Map<Pair<String, String>, PathRule>,
    unreadable: Boolean,
    profileText: String,
    files: JSONObject,
    busy: Boolean,
    showGroupsCard: Boolean,
    nameOf: (String) -> String,
    update: (RoutingDraft) -> Unit,
    fallback: (RoutingDraft) -> Unit,
    addRussianSites: () -> Unit,
    add: (PathAction) -> Unit,
    open: (PathAction, String) -> Unit,
    asText: (PathAction) -> Unit,
    addCustomRule: () -> Unit,
    editCustomRule: (String) -> Unit,
    pickCustomTarget: (String) -> Unit,
    pickManagedTarget: (String) -> Unit,
    openGroups: () -> Unit,
) {
    var showAll by rememberSaveable { mutableStateOf(emptyList<String>()) }
    val order = draft.order
    val sourcesById = remember(draft) { draft.sources.associateBy { it.string("id") } }
    val policyRules = remember(draft) { if (draft.hasPolicy) draft.policyRules() else emptyList() }

    @Composable fun BuiltinGroupCard(action: PathAction, canUp: Boolean, canDown: Boolean, onUp: () -> Unit, onDown: () -> Unit) {
        val rules = draft.rules(action)
        val sites = draft.sites(action)
        val (named, singles) = rules.partition { RoutingExplain.editorView(it, sites, labels)?.listKind != null }
        val collapse = singles.size > SHOWN_SINGLES && action.name !in showAll
        var menu by remember { mutableStateOf(false) }
        Column(Modifier.fillMaxWidth().testTag("routing-editor-group:${action.name.lowercase()}").clip(RoundedCornerShape(16.dp))
            .background(MaterialTheme.colorScheme.surfaceContainer).padding(start = 14.dp, end = 4.dp, top = 6.dp, bottom = 6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Outcome(action)
                Text(if (rules.isEmpty()) tr(R.string.routing_no_rules) else trPlural(R.plurals.profile_rule_count, rules.size, rules.size), Modifier.weight(1f),
                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Box {
                    IconButton({ menu = true }, Modifier.testTag("routing-editor-menu:${action.name.lowercase()}"), enabled = !busy, colors = actionIconColors()) { RouteIcon("more", tr(R.string.actions_for, actionName(action))) }
                    AppMenu(menu, { menu = false }) {
                        DropdownMenuItem({ Text(tr(R.string.move_group_up)) }, { menu = false; onUp() }, enabled = canUp)
                        DropdownMenuItem({ Text(tr(R.string.move_group_down)) }, { menu = false; onDown() }, enabled = canDown)
                        DropdownMenuItem({ Text(tr(R.string.edit_as_text)) }, { menu = false; asText(action) })
                        if (action == PathAction.Direct) DropdownMenuItem({ Column {
                            Text(tr(R.string.russian_sites_direct))
                            Text(tr(R.string.russian_sites_preset_help), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        } }, { menu = false; addRussianSites() })
                    }
                }
            }
            if (rules.isNotEmpty()) FlowRow(Modifier.padding(end = 10.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                (named + if (collapse) singles.take(SHOWN_SINGLES) else singles).forEach { rule ->
                    val view = RoutingExplain.editorView(rule, sites, labels)
                    val plain = view?.plain == true
                    RuleChip(view?.let(::ruleLabelText) ?: rule, if (plain) tr(R.string.routing_contains) else view?.let(::ruleSize), overview?.overlaps?.get(action to rule),
                        plain, "routing-editor-chip:${action.name.lowercase()}:$rule") { open(action, rule) }
                }
                if (collapse) RuleChip(trPlural(R.plurals.routing_more_rules, singles.size - SHOWN_SINGLES, singles.size - SHOWN_SINGLES), null, null, false,
                    "routing-editor-more:${action.name.lowercase()}") { showAll = showAll + action.name }
            }
            TextButton({ add(action) }, Modifier.testTag("routing-editor-add:${action.name.lowercase()}"), enabled = !busy) {
                RouteIcon("add", iconSize = 18.dp); Spacer(Modifier.width(6.dp)); Text(tr(R.string.add_rule))
            }
        }
    }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item(key = "check") { RuleCheck(profileText, files, unreadable, draft.proxyFallback, overview?.dns, nameOf) }
        item(key = "hint") { Subtle(tr(R.string.routing_lanes_hint)) }
        if (draft.hasUnavailableTargets) item(key = "unavailable-warn") {
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(Palette.dangerBackground.current).padding(12.dp).testTag("routing-editor-unavailable-banner"),
                verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(tr(R.string.policy_traffic_is_blocked), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, color = Palette.danger.current)
                Text(tr(R.string.policy_repair_unavailable_before_save), style = MaterialTheme.typography.bodySmall, color = Palette.danger.current)
            }
        }

        if (!draft.hasPolicy) {
            items(order, key = { "group:${it.name}" }) { action ->
                BuiltinGroupCard(action, order.first() != action, order.last() != action, { update(draft.shift(action, -1)) }, { update(draft.shift(action, 1)) })
            }
            val managed = draft.sources.filter { it.string("destination") != "dns" }
            if (managed.isNotEmpty()) item(key = "managed") {
                EditorSection(tr(R.string.routing_managed_section), tag = "routing-editor-managed") {
                    managed.forEach { source ->
                        val sid = source.string("id")
                        val url = source.string("url").trim()
                        val target = draft.managedTarget(sid)
                        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            PolicyTargetTag(target, catalog, compact = true, modifier = Modifier.minimumInteractiveComponentSize().clickable(enabled = !busy, role = Role.Button) { pickManagedTarget(sid) }.testTag("routing-managed-target:$sid"))
                            Text(if (url.isEmpty()) tr(R.string.routing_downloaded_list) else listName(url), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            TextButton({ pickManagedTarget(sid) }, enabled = !busy, modifier = Modifier.testTag("routing-managed-pick:$sid")) { Text(tr(R.string.policy_change_destination)) }
                        }
                    }
                }
            }
        } else {
            items(policyRules.indices.toList(), key = { idx ->
                val r = policyRules[idx]
                when (r.string("kind")) {
                    "builtin" -> "group:${r.string("action")}"
                    "custom" -> "custom:${r.string("id")}"
                    "managed" -> "managed:${r.string("sourceId")}"
                    else -> "rule:$idx"
                }
            }) { index ->
                val rule = policyRules[index]
                val canUp = !busy && index > 0
                val canDown = !busy && index < policyRules.lastIndex
                when (rule.string("kind")) {
                    "builtin" -> {
                        val action = PathAction.of(rule.string("action")) ?: return@items
                        BuiltinGroupCard(action, canUp, canDown, { update(draft.shiftPolicyRule(index, -1)) }, { update(draft.shiftPolicyRule(index, 1)) })
                    }
                    "custom" -> {
                        val rid = rule.string("id")
                        val target = PolicyDestination.fromJson(rule.optJSONObject("target")) ?: PolicyDestination.Block
                        val matchers = rule.strings("domains") + rule.strings("ips")
                        var menu by remember { mutableStateOf(false) }
                        Column(Modifier.fillMaxWidth().testTag("routing-editor-custom:$rid").clip(RoundedCornerShape(16.dp))
                            .background(MaterialTheme.colorScheme.surfaceContainer).padding(start = 14.dp, end = 4.dp, top = 6.dp, bottom = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                PolicyTargetTag(target, catalog, modifier = Modifier.minimumInteractiveComponentSize().clickable(enabled = !busy, role = Role.Button) { pickCustomTarget(rid) }.testTag("routing-custom-target:$rid"))
                                Text(trPlural(R.plurals.profile_rule_count, matchers.size, matchers.size), Modifier.weight(1f),
                                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Box {
                                    IconButton({ menu = true }, Modifier.testTag("routing-custom-menu:$rid"), enabled = !busy, colors = actionIconColors()) {
                                        RouteIcon("more", tr(R.string.actions_for, policyDestinationLabel(target, catalog)))
                                    }
                                    AppMenu(menu, { menu = false }) {
                                        DropdownMenuItem({ Text(tr(R.string.move_group_up)) }, { menu = false; update(draft.shiftPolicyRule(index, -1)) }, enabled = canUp)
                                        DropdownMenuItem({ Text(tr(R.string.move_group_down)) }, { menu = false; update(draft.shiftPolicyRule(index, 1)) }, enabled = canDown)
                                        DropdownMenuItem({ Text(tr(R.string.policy_change_destination)) }, { menu = false; pickCustomTarget(rid) })
                                        DropdownMenuItem({ Text(tr(R.string.policy_edit_rule)) }, { menu = false; editCustomRule(rid) })
                                        DropdownMenuItem({ Text(tr(R.string.remove), color = MaterialTheme.colorScheme.error) }, { menu = false; update(draft.removeCustomRule(rid)) })
                                    }
                                }
                            }
                            FlowRow(Modifier.padding(end = 10.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                matchers.forEach { m ->
                                    RuleChip(m, null, null, false, "routing-custom-chip:$rid:$m") { editCustomRule(rid) }
                                }
                            }
                            if (target is PolicyDestination.Unavailable) {
                                Row(Modifier.fillMaxWidth().padding(end = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                                    Text(policyUnavailableReasonText(target.reason), Modifier.weight(1f), style = MaterialTheme.typography.bodySmall, color = Palette.danger.current)
                                    TextButton({ pickCustomTarget(rid) }, Modifier.testTag("routing-custom-replace:$rid"), enabled = !busy) { Text(tr(R.string.policy_choose_replacement)) }
                                }
                            }
                        }
                    }
                    "managed" -> {
                        val sid = rule.string("sourceId")
                        val src = sourcesById[sid]
                        val url = src?.string("url").orEmpty().trim()
                        val target = PolicyDestination.fromJson(rule.optJSONObject("target")) ?: PolicyDestination.Block
                        Column(Modifier.fillMaxWidth().testTag("routing-editor-managed-rule:$sid").clip(RoundedCornerShape(16.dp))
                            .background(MaterialTheme.colorScheme.surfaceContainer).padding(start = 14.dp, end = 4.dp, top = 6.dp, bottom = 6.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                PolicyTargetTag(target, catalog, compact = true, modifier = Modifier.minimumInteractiveComponentSize().clickable(enabled = !busy, role = Role.Button) { pickManagedTarget(sid) }.testTag("routing-managed-target:$sid"))
                                Text(if (url.isEmpty()) tr(R.string.routing_downloaded_list) else listName(url), Modifier.weight(1f),
                                    style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                IconButton({ update(draft.shiftPolicyRule(index, -1)) }, Modifier.testTag("routing-managed-up:$sid"), enabled = canUp, colors = actionIconColors()) {
                                    RouteIcon("collapse", tr(R.string.move_group_up), iconSize = 18.dp)
                                }
                                IconButton({ update(draft.shiftPolicyRule(index, 1)) }, Modifier.testTag("routing-managed-down:$sid"), enabled = canDown, colors = actionIconColors()) {
                                    RouteIcon("expand", tr(R.string.move_group_down), iconSize = 18.dp)
                                }
                            }
                            if (target is PolicyDestination.Unavailable) {
                                Row(Modifier.fillMaxWidth().padding(end = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                                    Text(policyUnavailableReasonText(target.reason), Modifier.weight(1f), style = MaterialTheme.typography.bodySmall, color = Palette.danger.current)
                                    TextButton({ pickManagedTarget(sid) }, Modifier.testTag("routing-managed-replace:$sid"), enabled = !busy) { Text(tr(R.string.policy_choose_replacement)) }
                                }
                            }
                        }
                    }
                }
            }
        }

        item(key = "add-custom") {
            OutlinedButton(addCustomRule, Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("routing-editor-add-custom"), enabled = !busy) {
                RouteIcon("add", iconSize = 18.dp); Spacer(Modifier.width(8.dp)); Text(tr(R.string.policy_add_destination_rule))
            }
        }
        if (showGroupsCard) item(key = "server-groups") {
            val groupCount = catalog.policyGroups.size
            val blockedCount = catalog.policyGroups.count { g ->
                g.objects("members").isEmpty() || g.string("blockedReason").isNotEmpty() || (g.string("strategy") == "select" && g.string("selectedMemberId").isEmpty())
            }
            SettingsTile(
                title = tr(R.string.policy_server_groups),
                summary = if (groupCount == 0) tr(R.string.policy_no_groups_yet)
                else listOfNotNull(
                    trPlural(R.plurals.policy_group_count, groupCount, groupCount),
                    if (blockedCount > 0) tr(R.string.policy_no_available_servers) else null,
                ).joinToString(" · "),
                icon = "routing",
                enabled = !busy,
                modifier = Modifier.clip(RoundedCornerShape(16.dp)).testTag("routing-editor-server-groups"),
                trailing = { RouteIcon("forward", color = MaterialTheme.colorScheme.onSurfaceVariant, iconSize = 18.dp) },
                onClick = openGroups,
            )
        }
        item(key = "fallback") {
            Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(MaterialTheme.colorScheme.surfaceContainer).padding(horizontal = 14.dp).testTag("routing-fallback")) {
                ChoiceField(tr(R.string.routing_step_other), if (draft.proxyFallback) "proxy" else "direct", listOf("proxy", "direct"),
                    listOf(tr(R.string.use_proxy), tr(R.string.connect_directly)), enabled = !busy) { fallback(draft.fallbackTo(it == "proxy")) }
            }
        }
    }
}
private fun RoutingDraft.fallbackTo(proxy: Boolean) = flag("GlobalProxy", proxy)

/** Sheet for adding or editing a custom policy rule with a typed destination and validated domain/IP matchers. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable private fun CustomRuleSheet(
    catalog: Catalog,
    existingRule: JSONObject?,
    busy: Boolean,
    onDismiss: () -> Unit,
    onManageGroups: () -> Unit,
    onSave: (domains: List<String>, ips: List<String>, target: PolicyDestination) -> Unit,
) {
    val initialTarget = remember(existingRule) {
        existingRule?.optJSONObject("target")?.let(PolicyDestination::fromJson)?.takeIf { it.isUserSelectable }
    }
    var targetJson by rememberSaveable(existingRule?.string("id")) { mutableStateOf(initialTarget?.toJson()?.toString().orEmpty()) }
    var domainsText by rememberSaveable(existingRule?.string("id")) { mutableStateOf(existingRule?.strings("domains")?.joinToString("\n").orEmpty()) }
    var ipsText by rememberSaveable(existingRule?.string("id")) { mutableStateOf(existingRule?.strings("ips")?.joinToString("\n").orEmpty()) }
    var error by rememberSaveable { mutableStateOf<String?>(null) }
    var pickingDestination by rememberSaveable { mutableStateOf(false) }

    val target = remember(targetJson) { targetJson.takeIf(String::isNotEmpty)?.let { runCatching { PolicyDestination.fromJson(JSONObject(it)) }.getOrNull() } }

    if (pickingDestination) {
        PolicyDestinationPickerSheet(
            catalog = catalog,
            title = tr(R.string.policy_choose_destination),
            current = target,
            busy = busy,
            onDismiss = { pickingDestination = false },
            onPick = { picked -> targetJson = picked.toJson().toString(); pickingDestination = false; error = null },
            onManageGroups = { pickingDestination = false; onManageGroups() },
        )
        return
    }

    ModalBottomSheet(onDismissRequest = onDismiss, modifier = Modifier.testTag("routing-custom-rule-sheet"),
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(start = 20.dp, end = 20.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(if (existingRule == null) tr(R.string.policy_add_destination_rule) else tr(R.string.policy_edit_rule),
                    Modifier.weight(1f).semantics { heading() }, style = MaterialTheme.typography.titleLarge)
                IconButton(onDismiss, colors = actionIconColors()) { RouteIcon("close", tr(R.string.close), iconSize = 20.dp) }
            }
            SettingsTile(
                title = tr(R.string.policy_destination),
                summary = target?.let { policyDestinationLabel(it, catalog) } ?: tr(R.string.policy_choose_destination),
                icon = "routing",
                enabled = !busy,
                modifier = Modifier.clip(RoundedCornerShape(14.dp)).testTag("routing-custom-rule-dest"),
                trailing = { RouteIcon("unfold", color = MaterialTheme.colorScheme.primary, iconSize = 18.dp) },
            ) { pickingDestination = true }
            OutlinedTextField(
                domainsText, { domainsText = it; error = null },
                Modifier.fillMaxWidth().testTag("routing-custom-rule-domains"),
                label = { Text(tr(R.string.domains)) },
                supportingText = { Text(tr(R.string.domain_rules_hint)) },
                minLines = 2, maxLines = 6,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
            )
            OutlinedTextField(
                ipsText, { ipsText = it; error = null },
                Modifier.fillMaxWidth().testTag("routing-custom-rule-ips"),
                label = { Text(tr(R.string.ip_addresses_and_networks)) },
                supportingText = { Text(tr(R.string.ip_rules_hint)) },
                minLines = 2, maxLines = 6,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
            )
            error?.let { Text(it, Modifier.testTag("routing-custom-rule-error"), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp, Alignment.End)) {
                TextButton(onDismiss) { Text(tr(R.string.cancel)) }
                Button({
                    val chosen = target
                    if (chosen == null || !chosen.isUserSelectable) { error = tr(R.string.policy_choose_destination); return@Button }
                    val domains = RoutingDraft.lines(domainsText)
                    val ips = RoutingDraft.lines(ipsText)
                    if (domains.isEmpty() && ips.isEmpty()) { error = tr(R.string.policy_enter_rule_matcher); return@Button }
                    val badDomain = domains.firstOrNull { !PolicyRouting.validMatcher(it, false) }
                    if (badDomain != null) { error = tr(R.string.rule_invalid_address, badDomain); return@Button }
                    val badIp = ips.firstOrNull { !PolicyRouting.validMatcher(it, true) }
                    if (badIp != null) { error = tr(R.string.rule_invalid_address, badIp); return@Button }
                    try { onSave(domains, ips, chosen) }
                    catch (failure: AppFailure) { error = errorMessage(failure.code) }
                }, Modifier.testTag("routing-custom-rule-save"), enabled = !busy, colors = accentButtonColors()) { Text(tr(R.string.save)) }
            }
        }
    }
}

/** Checks where a site or an address goes under the rules as edited. */
@Composable private fun RuleCheck(profileText: String, files: JSONObject, unreadable: Boolean, proxyFallback: Boolean, dns: PathDns?, nameOf: (String) -> String) {
    val scheme = MaterialTheme.colorScheme
    var query by rememberSaveable { mutableStateOf("") }
    val text = query.trim()
    val key = if (text.isEmpty() || unreadable) null else listOf(text, profileText, files.toString())
    var checked by remember { mutableStateOf<Pair<Any?, PathCheck?>?>(null) }
    LaunchedEffect(key) {
        if (key == null) return@LaunchedEffect
        delay(150)
        checked = key to withContext(Dispatchers.IO) {
            runCatching { RoutingExplain.check(RoutingExplain.checkRequest(profileText, files, text, null)) { Native.domain("routingCheck", it) } }.getOrNull()
        }
    }
    val result = checked?.takeIf { it.first == key }
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        TextField(query, { query = it }, Modifier.fillMaxWidth().testTag("routing-editor-check"), singleLine = true,
            placeholder = { Text(tr(R.string.check_a_site), maxLines = 1, overflow = TextOverflow.Ellipsis) }, leadingIcon = { RouteIcon("search", color = scheme.onSurfaceVariant, iconSize = 20.dp) },
            trailingIcon = if (query.isEmpty()) null else {{ IconButton({ query = "" }, colors = actionIconColors()) { RouteIcon("close", tr(R.string.clear_check), iconSize = 20.dp) } }},
            shape = RoundedCornerShape(28.dp), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Search, autoCorrectEnabled = false),
            colors = TextFieldDefaults.colors(focusedIndicatorColor = Color.Transparent, unfocusedIndicatorColor = Color.Transparent,
                focusedContainerColor = scheme.surfaceContainerHigh, unfocusedContainerColor = scheme.surfaceContainerHigh))
        if (text.isEmpty()) return@Column
        @Composable fun Line(value: String) = Text(value, style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant)
        Column(Modifier.fillMaxWidth().testTag("routing-editor-check-box").background(scheme.surfaceContainerLow, RoundedCornerShape(12.dp)).padding(horizontal = 12.dp, vertical = 9.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)) {
            val check = result?.second
            when {
                // The draft cannot be read: no check, and no crash.
                unreadable || result != null && check == null -> Line(tr(R.string.routing_check_unreadable))
                check == null -> Line(tr(R.string.check_reading))
                !check.valid -> Line(tr(R.string.check_invalid))
                else -> {
                    val action = check.hit?.first ?: check.action ?: if (proxyFallback) PathAction.Proxy else PathAction.Direct
                    FlowRow(Modifier.testTag("routing-editor-check-result").semantics(mergeDescendants = true) {}, horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp), itemVerticalAlignment = Alignment.CenterVertically) {
                        if (check.uncertain) Text(tr(R.string.check_may_be), style = MaterialTheme.typography.bodyMedium)
                        Outcome(action)
                        Text(check.hit?.let { tr(R.string.check_by, nameOf(it.second)) } ?: tr(R.string.check_no_rule), style = MaterialTheme.typography.bodyMedium)
                    }
                    check.also.forEach { (group, rule) -> Line(tr(R.string.check_also, nameOf(rule), actionName(group), actionName(action))) }
                    when (check.note) { "addressNext" -> Line(tr(R.string.check_address_next)); "addressFirst" -> Line(tr(R.string.check_address_first)) }
                    if (check.unchecked.isNotEmpty()) Line(tr(R.string.check_unchecked, check.unchecked.joinToString(", ", transform = nameOf)))
                    check.dns?.let { Text(checkDnsText(it, dns), Modifier.testTag("routing-editor-check-dns"), style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant) }
                }
            }
        }
    }
}

/** What a chip's rule is, and where it can go. */
@Composable private fun ChipSheet(action: PathAction, rule: String, view: PathRule?, overlap: PathOverlap?, files: JSONObject, busy: Boolean, nameOf: (String) -> String,
    move: (PathAction) -> Unit, replace: (String) -> Unit, remove: () -> Unit, moveAdvanced: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    val entries by produceState<PathEntries?>(null, rule, files.toString()) {
        value = if (view?.listKind == null) null else withContext(Dispatchers.IO) {
            runCatching { RoutingExplain.entries(RoutingExplain.entriesRequest(files, rule)) { Native.domain("routingEntries", it) } }.getOrNull()
        }
    }
    val meaning by produceState<PathMeaning?>(RoutingExplain.chipMeaning(rule, view, null), rule, view?.plain, files.toString()) {
        value = if (view?.plain == true) RoutingExplain.chipMeaning(rule, view, null) else withContext(Dispatchers.IO) {
            RoutingExplain.chipMeaning(rule, view, runCatching { RoutingExplain.meaning(RoutingExplain.describeRequest(rule, files)) { Native.domain("routingDescribe", it) } }.getOrNull())
        }
    }
    val examples = entries?.takeIf { !it.unread && !it.missing && !it.inverted && it.examples.isNotEmpty() }?.let { (it.examples + if (it.count > it.examples.size) listOf("…") else emptyList()).joinToString(" · ") }
    Column(Modifier.verticalScroll(rememberScrollState()).padding(start = 20.dp, end = 20.dp, bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(buildAnnotatedString {
            withStyle(SpanStyle(fontWeight = FontWeight.SemiBold)) { append(view?.let(::ruleLabelText) ?: rule) }
            if (view?.plain == true) withStyle(SpanStyle(color = scheme.onSurfaceVariant)) { append("   " + tr(R.string.routing_contains)) }
            else view?.let(::ruleSize)?.let { withStyle(SpanStyle(color = scheme.onSurfaceVariant)) { append("   $it") } }
        }, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium)
        if (examples != null) Text(examples, Modifier.testTag("routing-chip-examples"), style = MaterialTheme.typography.bodyMedium, color = scheme.onSurfaceVariant)
        // With its examples above, a read list's words need not repeat them.
        meaning?.let { Text(meaningText(if (examples != null) it.copy(examples = emptyList()) else it), Modifier.testTag("routing-chip-describe"), style = MaterialTheme.typography.bodyMedium, color = scheme.onSurfaceVariant) }
        if (meaning?.form == "plain") meaning?.suggestion?.let { suggestion ->
            TextButton({ replace(suggestion) }, Modifier.testTag("routing-chip-use-domain"), enabled = !busy) { Text(tr(R.string.use_rule, suggestion)) }
        }
        overlap?.let { OverlapBox(it, nameOf) }
        Segments(PathAction.entries.map { it to actionName(it) }, action, !busy, "routing-chip-move", Modifier.fillMaxWidth(), pick = move)
        OutlinedButton(moveAdvanced, Modifier.fillMaxWidth().testTag("routing-chip-move-advanced"), enabled = !busy) {
            RouteIcon("routing", iconSize = 18.dp); Spacer(Modifier.width(8.dp)); Text(tr(R.string.policy_send_to_server_or_group))
        }
        TextButton(remove, Modifier.testTag("routing-chip-remove"), enabled = !busy, colors = ButtonDefaults.textButtonColors(contentColor = scheme.error)) { Text(tr(R.string.remove)) }
    }
}

/** What groups checked earlier take of a rule, with where each goes. */
@Composable private fun OverlapBox(overlap: PathOverlap, nameOf: (String) -> String) {
    val (background, foreground) = cautionColors()
    Column(Modifier.fillMaxWidth().testTag("routing-chip-overlap").background(background.copy(alpha = 0.6f), RoundedCornerShape(10.dp)).padding(horizontal = 12.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(if (overlap.never) tr(R.string.overlap_never) else trPlural(if (overlap.sites) R.plurals.overlap_sites else R.plurals.overlap_networks, overlap.taken, overlap.taken),
            color = foreground, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyMedium)
        overlap.examples.forEach { example ->
            FlowRow(horizontalArrangement = Arrangement.spacedBy(5.dp), itemVerticalAlignment = Alignment.CenterVertically) {
                Text("${example.item} →", style = MaterialTheme.typography.bodyMedium)
                Outcome(example.action, compact = true)
                Text(tr(R.string.check_by, nameOf(example.rule)), style = MaterialTheme.typography.bodyMedium)
            }
        }
        if (overlap.taken > overlap.examples.size) Text(trPlural(R.plurals.overlap_more, overlap.taken - overlap.examples.size, overlap.taken - overlap.examples.size),
            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** Adds a typed rule, a link to a downloaded list, or one of the profile's lists to [action]'s group. */
@Composable private fun AddSheet(action: PathAction, draft: RoutingDraft, files: JSONObject, close: () -> Unit, edit: ((RoutingDraft) -> RoutingDraft) -> Unit) {
    val scope = rememberCoroutineScope()
    val scheme = MaterialTheme.colorScheme
    var text by rememberSaveable { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    val typed = text.trim().split(Regex("\\s+")).first()
    var meaning by remember { mutableStateOf<Pair<String, PathMeaning?>?>(null) }
    LaunchedEffect(typed, files.toString()) {
        if (typed.isEmpty()) { meaning = null; return@LaunchedEffect }
        // Typing settles before the lists are read.
        delay(150)
        meaning = typed to withContext(Dispatchers.IO) { runCatching { RoutingExplain.meaning(RoutingExplain.describeRequest(typed, files)) { Native.domain("routingDescribe", it) } }.getOrNull() }
    }
    val listsState by produceState<Pair<Boolean, PathLists?>>(false to null, files.toString()) {
        value = false to null
        value = true to withContext(Dispatchers.IO) { runCatching { RoutingExplain.lists(RoutingExplain.listsRequest(files)) { Native.domain("routingLists", it) } }.getOrNull() }
    }
    val (listsDone, lists) = listsState
    // The lists already in a group, by rule.
    val used = remember(draft) { PathAction.entries.flatMap { group -> draft.rules(group).map { it to group } }.toMap() }
    fun addTyped() {
        val items = text.split(Regex("\\s+")).filter(String::isNotEmpty)
        if (items.isEmpty()) return
        scope.launch {
            val meanings = withContext(Dispatchers.IO) {
                items.map { item -> if (isLink(item)) null else runCatching { RoutingExplain.meaning(RoutingExplain.describeRequest(item, files)) { Native.domain("routingDescribe", it) } }.getOrNull() }
            }
            // Nothing is added when one is wrong.
            items.zip(meanings).firstOrNull { (item, found) -> !isLink(item) && found?.invalidAddress == true }?.let { error = tr(R.string.rule_invalid_address, it.first); return@launch }
            var full = false
            edit { start ->
                items.zip(meanings).fold(start) { next, (item, found) ->
                    if (isLink(item)) next.addSource(item, action.name.lowercase()) ?: next.also { full = true }
                    else next.add(action, item, network = found?.network == true)
                }
            }
            if (full) error = tr(R.string.routing_list_limit) else close()
        }
    }
    val query = text.trim().lowercase()
    fun shown(items: List<PathListItem>?) = items.orEmpty().filter { query.isEmpty() || query in it.rule || ruleLabelText(it.label).lowercase().contains(query) }
        .sortedBy { ruleLabelText(it.label).lowercase() }
    val sites = shown(lists?.sites); val networks = shown(lists?.networks)
    LazyColumn(Modifier.fillMaxWidth(), contentPadding = PaddingValues(start = 20.dp, end = 20.dp, bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        item(key = "field") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(tr(R.string.add_rule), Modifier.semantics { heading() }, style = MaterialTheme.typography.titleLarge); Outcome(action)
                }
                OutlinedTextField(text, { text = it; error = null }, Modifier.fillMaxWidth().testTag("routing-add-field"), label = { Text(tr(R.string.add_rule_hint)) },
                    minLines = 1, maxLines = 4, isError = error != null, supportingText = error?.let { { Text(it) } },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done, autoCorrectEnabled = false))
                val found = meaning?.takeIf { it.first == typed }?.second
                if (typed.isNotEmpty() && error == null && found != null) Column(Modifier.fillMaxWidth().testTag("routing-add-explain").background(scheme.surfaceContainerLow, RoundedCornerShape(10.dp))
                    .padding(horizontal = 12.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(meaningText(found), style = MaterialTheme.typography.bodyMedium)
                    if (found.form == "plain") found.suggestion?.let { suggestion ->
                        Text(tr(R.string.rule_plain_hint, typed), style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant)
                        TextButton({ text = suggestion }, Modifier.testTag("routing-add-suggestion")) { Text(tr(R.string.use_rule, suggestion)) }
                    }
                }
                Button(::addTyped, Modifier.align(Alignment.End).testTag("routing-add-confirm"), enabled = typed.isNotEmpty(), colors = accentButtonColors()) { Text(tr(R.string.add_rule)) }
            }
        }
        if (listsDone && lists == null) item(key = "failed") { Text(tr(R.string.could_not_load_try_again), Modifier.padding(top = 12.dp), style = MaterialTheme.typography.bodyMedium, color = scheme.error) }
        else if (lists != null && lists.sites == null && lists.networks == null) item(key = "unread") { Subtle(tr(R.string.lists_not_read), Modifier.padding(top = 12.dp)) }
        for ((kind, found) in listOf("sites" to sites, "networks" to networks)) {
            if (found.isEmpty()) continue
            item(key = "header:$kind") {
                Text(tr(if (kind == "sites") R.string.list_section_sites else R.string.list_section_networks), Modifier.padding(top = 14.dp, bottom = 6.dp).semantics { heading() },
                    style = MaterialTheme.typography.labelLarge, color = scheme.onSurfaceVariant)
            }
            items(found, key = { "list:${it.rule}" }) { item ->
                val name = ruleLabelText(item.label)
                val group = used[item.rule]
                val size = trPlural(if (kind == "sites") R.plurals.routing_sites_count else R.plurals.routing_networks_count, item.count, formatted(item.count))
                Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(scheme.surfaceContainerHigh)
                    .clickable(enabled = group == null, role = Role.Button) { edit { it.add(action, item.rule, kind == "networks") }; close() }
                    .testTag("routing-add-list:${item.rule}").heightIn(min = 56.dp).padding(horizontal = 16.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Column(Modifier.weight(1f)) {
                        Text(name, color = if (group == null) scheme.onSurface else scheme.onSurface.copy(alpha = Palette.DISABLED_OPACITY))
                        Text(listOfNotNull(item.rule.takeIf { name.lowercase() != item.code }, size, group?.let { tr(R.string.in_group, actionName(it)) }).joinToString(" · "),
                            style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant)
                    }
                    if (group == null) RouteIcon("add", color = scheme.primary, iconSize = 20.dp)
                }
            }
        }
    }
}

/** The DNS tab: System DNS and the resolvers in the order they are asked, each with the names it answers and where its own
 *  lookups go; the addresses answered without a lookup; and Fake DNS. Resolver edits wait for Save, as typed values do. */
@Composable private fun DnsTab(draft: RoutingDraft, rows: List<DnsRow>, overview: PathOverview?, labels: Map<Pair<String, String>, PathRule>, busy: Boolean, update: (RoutingDraft) -> Unit, flip: (List<String>, RoutingDraft) -> Unit) {
    val scheme = MaterialTheme.colorScheme
    val dnsLocked = busy || draft.dns.unsupported || draft.transportFailed
    fun mutate(edit: (RoutingDraft) -> RoutingDraft?) { DnsEditorBoundary.mutate(draft, edit)?.let(update) }
    val generals = rows.count(DnsRow::general)
    val listUrls = draft.sources.filter { it.string("destination") == "dns" }.associate { it.string("id") to it.string("url").trim() }
    fun listLabel(id: String) = listUrls[id]?.takeIf(String::isNotEmpty)?.let(::listName) ?: tr(R.string.routing_downloaded_list)
    @Composable fun Badge(content: @Composable BoxScope.() -> Unit) =
        Box(Modifier.padding(top = 12.dp).size(24.dp).background(scheme.surfaceContainerHighest, CircleShape), contentAlignment = Alignment.Center, content = content)
    @Composable fun Action(icon: String, description: String, tag: String, enabled: Boolean, onClick: () -> Unit) =
        IconButton(onClick, Modifier.testTag(tag), enabled = enabled, colors = actionIconColors()) { RouteIcon(icon, description, iconSize = 18.dp) }
    // Names typed into a field, added by the button or the keyboard's Done.
    @Composable fun Adder(value: String, change: (String) -> Unit, hint: String, tag: String, add: () -> Unit) =
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            OutlinedTextField(value, change, Modifier.fillMaxWidth().testTag("$tag-field"), enabled = !dnsLocked, label = { Text(hint) }, singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done, autoCorrectEnabled = false),
                keyboardActions = KeyboardActions(onDone = { if (!dnsLocked && value.isNotBlank()) add() }))
            FilledTonalButton(add, Modifier.align(Alignment.End).testTag(tag), enabled = !dnsLocked && value.isNotBlank()) { Text(tr(R.string.add_rule)) }
        }
    @Composable fun Chip(label: String, removal: String, tag: String, remove: () -> Unit) =
        InputChip(true, remove, { Text(label, maxLines = 1, overflow = TextOverflow.Ellipsis) }, Modifier.testTag(tag), enabled = !dnsLocked,
            trailingIcon = { RouteIcon("close", tr(R.string.remove_name, removal), iconSize = 16.dp) },
            colors = InputChipDefaults.inputChipColors(selectedContainerColor = scheme.surfaceContainerHigh, selectedTrailingIconColor = scheme.onSurfaceVariant))

    @Composable fun Resolver(index: Int, row: DnsRow) {
        val siteAdd = row.pending
        val lastGeneral = row.general && generals == 1
        val earlier = rows.take(index).count(DnsRow::general)
        val caption = when {
            row.general && earlier == 0 -> tr(if (index == 0) R.string.dns_asked_first else R.string.dns_asked_for_others)
            row.general && earlier == 1 -> tr(R.string.routing_dns_second)
            row.general -> tr(R.string.routing_dns_later)
            row.domains.isNullOrEmpty() && row.lists.isEmpty() -> tr(R.string.routing_dns_no_sites)
            else -> tr(R.string.dns_asked_for_sites)
        }
        val goes = overview?.dns?.resolvers?.getOrNull(index)?.route
        val type = row.type ?: "DoU"
        val others = rows.indices.filter { it != index && !rows[it].general }
        Row(Modifier.fillMaxWidth().testTag("routing-dns:$index"), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Badge { Text("${index + 1}", fontSize = 12.sp, fontWeight = FontWeight.Bold) }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    // The caption, and the lookups' route on a line of its own under it, as on iOS.
                    Column(Modifier.weight(1f).heightIn(min = 40.dp), verticalArrangement = Arrangement.spacedBy(4.dp, Alignment.CenterVertically)) {
                        Text(caption, Modifier.testTag("routing-dns-caption:$index"), style = MaterialTheme.typography.bodyLarge)
                        if (goes != null) Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                            Text(tr(R.string.dns_lookups_go), style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant); Outcome(goes, compact = true)
                        }
                    }
                    Action("collapse", tr(R.string.dns_move_up), "routing-dns-up:$index", !dnsLocked && index > 0) { mutate { it.moveDnsRow(index, -1) } }
                    Action("expand", tr(R.string.dns_move_down), "routing-dns-down:$index", !dnsLocked && index < rows.lastIndex) { mutate { it.moveDnsRow(index, 1) } }
                    Action("close", when { lastGeneral -> tr(R.string.dns_keep_one_general); row.lists.isNotEmpty() -> tr(R.string.dns_move_lists_first); else -> tr(R.string.dns_remove_resolver) },
                        "routing-dns-remove:$index", !dnsLocked && !lastGeneral && row.lists.isEmpty() && rows.size > 1) { mutate { it.removeDnsRow(index) } }
                }
                Segments(listOf("DoH" to tr(R.string.dns_type_doh), "DoU" to tr(R.string.dns_type_udp)), row.type.takeIf { it == "DoH" || it == "DoU" }, !dnsLocked, "routing-dns-type:$index") { picked ->
                    update(draft.dnsRow(index) { it.copy(type = picked) })
                }
                if (type == "DoH") {
                    EditorField(tr(R.string.https_url), row.url, "routing-dns-url:$index", enabled = !dnsLocked) { text -> update(draft.dnsRow(index) { it.copy(url = text) }) }
                    EditorField(tr(R.string.bootstrap_ip), row.ip, "routing-dns-ip:$index", enabled = !dnsLocked) { text -> update(draft.dnsRow(index) { it.copy(ip = text) }) }
                } else EditorField(tr(R.string.resolver_ip), row.ip, "routing-dns-ip:$index", enabled = !dnsLocked) { text -> update(draft.dnsRow(index) { it.copy(ip = text) }) }
                EditorSwitch(tr(R.string.dns_only_some_sites), !row.general, !dnsLocked && !lastGeneral && row.lists.isEmpty(), "routing-dns-explicit:$index",
                    help = when { lastGeneral -> tr(R.string.dns_keep_one_general); row.lists.isNotEmpty() -> tr(R.string.dns_move_lists_first); else -> tr(R.string.dns_only_some_sites_help) }) {
                    mutate { current -> current.dnsScope(index, it) }
                }
                val sites = row.domains ?: return@Column
                if (sites.isNotEmpty() || row.lists.isNotEmpty()) FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    sites.forEach { site ->
                        val view = labels["sites" to site]
                        Chip(view?.let(::ruleName) ?: site, view?.let { ruleLabelText(it.label) } ?: site, "routing-dns-site:$index:$site") { mutate { it.dnsSites(index, sites - site) } }
                    }
                    row.lists.forEach { id ->
                        var open by remember { mutableStateOf(false) }
                        Box {
                            AssistChip({ open = true }, { Text(listLabel(id), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                                Modifier.testTag("routing-dns-list:$index:$id").semantics { contentDescription = tr(if (others.isEmpty()) R.string.dns_list_only_here else R.string.dns_list_move) },
                                enabled = !dnsLocked && others.isNotEmpty(), trailingIcon = if (others.isEmpty()) null else {{ RouteIcon("expand", null, iconSize = 16.dp) }},
                                colors = AssistChipDefaults.assistChipColors(trailingIconContentColor = scheme.onSurfaceVariant))
                            DropdownMenu(open, { open = false }) {
                                others.forEach { other ->
                                    DropdownMenuItem({ Text(tr(R.string.dns_list_answered_by, other + 1)) }, { open = false; mutate { it.moveDnsList(id, other) } },
                                        Modifier.testTag("routing-dns-list-to:$id:$other"))
                                }
                            }
                        }
                    }
                }
                Adder(siteAdd, { text -> update(draft.dnsRow(index) { it.copy(pending = text) }) }, tr(R.string.dns_add_site_hint), "routing-dns-add:$index") {
                    val added = siteAdd.split(Regex("\\s+")).filter(String::isNotEmpty)
                    mutate { it.dnsSites(index, sites + added.filter { s -> s !in sites }).dnsRow(index) { r -> r.copy(pending = "") } }
                }
            }
        }
    }

    @Composable fun System(names: List<String>) {
        var add by rememberSaveable { mutableStateOf("") }
        var invalid by rememberSaveable { mutableStateOf<String?>(null) }
        Row(Modifier.fillMaxWidth().testTag("routing-dns-system"), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Badge { RouteIcon("wifi", null, scheme.onSurface, 14.dp) }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(Modifier.heightIn(min = 40.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(tr(R.string.dns_system_title), Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
                    Action("close", tr(R.string.dns_system_remove), "routing-dns-system-remove", !dnsLocked) { update(draft.system(null)) }
                }
                Subtle(tr(R.string.dns_system_only)); Subtle(tr(R.string.dns_system_fallback))
                if (names.isNotEmpty()) FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    names.forEach { name -> Chip(name, name, "routing-dns-system:$name") { update(draft.system(names - name)) } }
                }
                // Each name once, ignoring case and a final dot; invalid input stays in the field.
                Adder(add, { add = it; invalid = null }, tr(R.string.dns_system_add_hint), "routing-dns-system-add") {
                    when (val result = runCatching { draft.addSystemNames(add) }.getOrElse { AddSystemNamesResult.Rejected(DnsProblem.Other("invalid_input")) }) {
                        is AddSystemNamesResult.Added -> { update(result.draft); add = ""; invalid = null }
                        is AddSystemNamesResult.Rejected -> invalid = dnsProblemText(result.problem)
                    }
                }
                invalid?.let { Text(it, Modifier.testTag("routing-dns-system-error"), style = MaterialTheme.typography.bodySmall, color = scheme.error) }
            }
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(top = 8.dp, bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        EditorSection(tr(R.string.routing_dns_lookups), tr(R.string.dns_lookups_hint)) {
            if (draft.dns.unsupported) {
                Text(tr(R.string.dns_lookups_unsupported), Modifier.testTag("routing-dns-unsupported"), style = MaterialTheme.typography.bodySmall, color = scheme.error)
            }
            draft.dns.system?.let { System(it); HorizontalDivider(Modifier.padding(vertical = 6.dp)) }
            rows.forEachIndexed { index, row ->
                if (index > 0) HorizontalDivider(Modifier.padding(vertical = 6.dp))
                key(index) { Resolver(index, row) }
            }
            if (listUrls.isNotEmpty() && rows.all(DnsRow::general)) Subtle(tr(R.string.dns_lists_need_sites), Modifier.testTag("routing-dns-lists-unused"))
            var adding by remember { mutableStateOf(false) }
            Box {
                TextButton({ adding = true }, Modifier.testTag("routing-dns-add-lookup"), enabled = !dnsLocked) {
                    RouteIcon("add", iconSize = 18.dp); Spacer(Modifier.width(6.dp)); Text(tr(R.string.dns_add_lookup))
                }
                DropdownMenu(adding, { adding = false }) {
                    DropdownMenuItem({ Text(tr(R.string.dns_add_resolver)) }, { adding = false; mutate { it.addDnsRow() } }, Modifier.testTag("routing-dns-add-resolver"),
                        enabled = !dnsLocked && rows.size < DnsDomain.MAX_ROWS)
                    DropdownMenuItem({ Column { Text(tr(R.string.dns_system_title)); Text(tr(R.string.dns_system_only), style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant) } },
                        { adding = false; update(draft.system(emptyList())) }, Modifier.testTag("routing-dns-add-system"), enabled = !dnsLocked && draft.dns.system == null)
                }
            }
        }
        EditorSection(tr(R.string.dns_fixed_addresses), tr(R.string.dns_fixed_hint), tag = "routing-dns-hosts") {
            draft.hosts.forEachIndexed { index, (host, address) ->
                fun row(value: Pair<String, String>) = update(draft.hosts(draft.hosts.mapIndexed { at, it -> if (at == index) value else it }))
                if (index > 0) HorizontalDivider(Modifier.padding(vertical = 4.dp))
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedTextField(host, { row(it to address) }, Modifier.fillMaxWidth().testTag("routing-host:$index"), enabled = !dnsLocked, label = { Text(tr(R.string.hostname)) }, placeholder = { Text(tr(R.string.dns_host_name_hint)) },
                            singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false))
                        OutlinedTextField(address, { row(host to it) }, Modifier.fillMaxWidth().testTag("routing-host-address:$index"), enabled = !dnsLocked, label = { Text(tr(R.string.ipv4_or_ipv6_address)) }, singleLine = true,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false))
                    }
                    IconButton({ update(draft.hosts(draft.hosts.filterIndexed { at, _ -> at != index })) }, Modifier.testTag("routing-host-remove:$index"), enabled = !dnsLocked, colors = actionIconColors()) {
                        RouteIcon("close", tr(R.string.remove_host), iconSize = 18.dp)
                    }
                }
            }
            TextButton({ update(draft.hosts(draft.hosts + ("" to ""))) }, Modifier.testTag("routing-host-add"), enabled = !dnsLocked) {
                RouteIcon("add", iconSize = 18.dp); Spacer(Modifier.width(6.dp)); Text(tr(R.string.add_dns_host))
            }
        }
        EditorSection {
            EditorSwitch(tr(R.string.routing_dns_fake), draft.flag("FakeDNS"), !dnsLocked, "routing-fake-dns", tr(R.string.fake_dns_help), tr(R.string.keep_domain_identity_help)) {
                flip(listOf("FakeDNS", "FakeDns"), draft.flag("FakeDNS", it))
            }
        }
    }
}

/** The Advanced tab: the name, when network lists see a site's address, the list files, and the downloaded lists. */
@Composable private fun AdvancedTab(
    catalog: Catalog,
    draft: RoutingDraft,
    busy: Boolean,
    update: (RoutingDraft) -> Unit,
    flip: (List<String>, RoutingDraft) -> Unit,
    pickManagedTarget: (String) -> Unit,
) {
    val scheme = MaterialTheme.colorScheme
    // The core resolves a name when no rule matches it unless told otherwise.
    val strategy = draft.string("DomainStrategy").takeIf { it == "AsIs" || it == "IPOnDemand" } ?: "IPIfNonMatch"
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(top = 8.dp, bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        EditorSection {
            OutlinedTextField(draft.string("Name"), { update(draft.set("Name", it)) }, Modifier.fillMaxWidth().testTag("routing-name"), label = { Text(tr(R.string.profile_name)) }, singleLine = true)
        }
        EditorSection(tr(R.string.network_lists_title), help = tr(R.string.network_lists_help)) {
            Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(Triple("AsIs", R.string.strategy_as_is, null), Triple("IPIfNonMatch", R.string.strategy_if_no_match, R.string.strategy_if_no_match_note),
                    Triple("IPOnDemand", R.string.strategy_on_demand, null)).forEach { (value, label, note) ->
                    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).selectable(value == strategy, enabled = !busy, role = Role.RadioButton) { update(draft.set("DomainStrategy", value)) }
                        .testTag("routing-strategy:$value"), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        RadioButton(value == strategy, null, enabled = !busy)
                        Column(Modifier.weight(1f)) {
                            Text(tr(label), style = MaterialTheme.typography.bodyMedium)
                            if (note != null) Text(tr(note), style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }
        EditorSection(tr(R.string.list_files_title)) {
            EditorField(tr(R.string.list_section_sites), draft.string("Geositeurl"), "routing-geosite", tr(R.string.list_url)) { update(draft.set("Geositeurl", it)) }
            EditorField(tr(R.string.list_section_networks), draft.string("Geoipurl"), "routing-geoip", tr(R.string.list_url)) { update(draft.set("Geoipurl", it)) }
            EditorSwitch(tr(R.string.reduce_routing_data_size), draft.flag("UseChunkFiles"), !busy, "routing-chunk-files", help = tr(R.string.reduce_routing_data_help)) {
                flip(listOf("UseChunkFiles"), draft.flag("UseChunkFiles", it))
            }
        }
        val sources = draft.sources
        EditorSection(tr(R.string.downloaded_lists), help = tr(R.string.use_a_trusted_public_https_source), tag = "routing-sources") {
            if (sources.isEmpty()) Subtle(tr(R.string.downloaded_lists_none))
            sources.forEachIndexed { index, source ->
                key(source.string("id")) {
                    fun change(key: String, value: String) = update(draft.sources(sources.mapIndexed { at, item -> if (at == index) item.copy().put(key, value) else item }))
                    if (index > 0) HorizontalDivider(Modifier.padding(vertical = 4.dp))
                    val sid = source.string("id")
                    val url = source.string("url").trim()
                    val isDns = source.string("destination") == "dns"
                    val managedTarget = if (isDns) null else draft.managedTarget(sid)
                    val canUp = !busy && index > 0
                    val canDown = !busy && index < sources.lastIndex
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(if (url.isEmpty()) tr(R.string.routing_downloaded_list) else listName(url), Modifier.weight(1f),
                            style = MaterialTheme.typography.labelLarge, color = scheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        // With a policy, the order of its rules decides, and each list has its arrows there.
                        if (!draft.hasPolicy) {
                            IconButton({ update(draft.shiftSource(index, -1)) }, Modifier.testTag("routing-source-up:$index"), enabled = canUp, colors = actionIconColors()) {
                                RouteIcon("collapse", tr(R.string.move_group_up), iconSize = 18.dp)
                            }
                            IconButton({ update(draft.shiftSource(index, 1)) }, Modifier.testTag("routing-source-down:$index"), enabled = canDown, colors = actionIconColors()) {
                                RouteIcon("expand", tr(R.string.move_group_down), iconSize = 18.dp)
                            }
                        }
                        IconButton({ update(draft.sources(sources.filterIndexed { at, _ -> at != index })) }, Modifier.testTag("routing-source-remove:$index"), enabled = !busy, colors = actionIconColors()) {
                            RouteIcon("close", tr(R.string.remove_list), iconSize = 18.dp)
                        }
                    }
                    EditorField(tr(R.string.list_url), source.string("url"), "routing-source-url:$index") { change("url", it) }
                    if (managedTarget != null && managedTarget.isLocalBinding) {
                        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(tr(R.string.sites_go_to), Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
                            PolicyTargetTag(managedTarget, catalog, compact = true)
                            TextButton({ pickManagedTarget(sid) }, enabled = !busy, modifier = Modifier.testTag("routing-source-policy-target:$index")) { Text(tr(R.string.policy_change_destination)) }
                        }
                    } else {
                        ChoiceField(tr(R.string.sites_go_to), source.string("destination"), listOf("block", "direct", "proxy", "dns"),
                            listOf(tr(R.string.block), tr(R.string.direct), tr(R.string.policy_target_default_proxy), tr(R.string.direct_dns)), enabled = !busy) { change("destination", it) }
                        if (!isDns) {
                            TextButton({ pickManagedTarget(sid) }, enabled = !busy, modifier = Modifier.testTag("routing-source-policy-target:$index")) {
                                RouteIcon("routing", iconSize = 16.dp); Spacer(Modifier.width(6.dp)); Text(tr(R.string.policy_send_to_server_or_group))
                            }
                        }
                    }
                    ChoiceField(tr(R.string.match), source.string("matchMode"), listOf("exact", "subdomains"), listOf(tr(R.string.exact_domains), tr(R.string.include_subdomains)), enabled = !busy) {
                        change("matchMode", it)
                    }
                }
            }
            TextButton({ draft.addSource("", "block")?.let(update) }, Modifier.testTag("routing-source-add"), enabled = !busy && sources.size < RoutingDraft.MAX_SOURCES) {
                RouteIcon("add", iconSize = 18.dp); Spacer(Modifier.width(6.dp)); Text(tr(R.string.add_list))
            }
        }
    }
}
