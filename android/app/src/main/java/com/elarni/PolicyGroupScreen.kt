package com.elarni

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/*
 * Shared policy server groups editor, searchable server & destination pickers, cross-source impact
 * confirmation, identity/unavailable-target repair, and safe portable routing export preview/consent
 * (PER_RULE_ROUTING_PLAN §§2.1, 2.4, 2.6, 3.1, 3.3, 4.7 PR 35C).
 */

/** One ordered member in a [PolicyGroupDraft], keeping a stable [id] across reorders. */
data class PolicyGroupMemberDraft(
    val id: String,
    val subscriptionId: String,
    val nodeId: String,
) {
    val ref: Pair<String, String> get() = subscriptionId to nodeId
    fun toJson(): JSONObject = obj("id" to id, "server" to obj("subscriptionId" to subscriptionId, "nodeId" to nodeId))
}

/** Pure, serializable draft for creating or editing a catalog-level shared server group. */
data class PolicyGroupDraft(
    val id: String,
    val isNew: Boolean,
    val name: String,
    val strategy: String,
    val members: List<PolicyGroupMemberDraft>,
    val selectedMemberId: String?,
    val blockedReason: String? = null,
    val baseRevision: Long = 0L,
) {
    fun rename(next: String): PolicyGroupDraft = copy(name = next)

    fun setStrategy(next: String): PolicyGroupDraft {
        if (next !in PolicyRouting.VALID_STRATEGIES || next == strategy) return this
        return when (next) {
            "select" -> {
                val chosen = selectedMemberId?.takeIf { sel -> members.any { it.id == sel } } ?: members.firstOrNull()?.id
                copy(strategy = next, selectedMemberId = chosen, blockedReason = if (chosen != null) null else blockedReason)
            }
            else -> copy(strategy = next, selectedMemberId = null, blockedReason = if (members.isNotEmpty()) null else blockedReason)
        }
    }

    /** Appends [subscriptionId]/[nodeId] unless already present or at catalog cap; returns null on duplicate/cap. */
    fun addMember(subscriptionId: String, nodeId: String, memberId: String = newId()): PolicyGroupDraft? {
        if (members.size >= PolicyRouting.MAX_POLICY_GROUP_MEMBERS) return null
        if (members.any { it.subscriptionId == subscriptionId && it.nodeId == nodeId }) return null
        val nextMembers = members + PolicyGroupMemberDraft(memberId, subscriptionId, nodeId)
        val nextSelected = if (strategy == "select") selectedMemberId ?: memberId else null
        return copy(members = nextMembers, selectedMemberId = nextSelected, blockedReason = null)
    }

    fun removeMember(memberId: String): PolicyGroupDraft {
        val nextMembers = members.filterNot { it.id == memberId }
        if (nextMembers.size == members.size) return this
        val nextSelected = if (strategy == "select") {
            if (selectedMemberId == memberId) nextMembers.firstOrNull()?.id else selectedMemberId
        } else null
        return copy(members = nextMembers, selectedMemberId = nextSelected, blockedReason = if (nextMembers.isEmpty()) blockedReason else null)
    }

    /** Reorders member at [index] by [step] (-1 up, +1 down), keeping every member ID stable. */
    fun moveMember(index: Int, step: Int): PolicyGroupDraft {
        val to = index + step
        if (index !in members.indices || to !in members.indices || step == 0) return this
        val next = members.toMutableList()
        next.add(to, next.removeAt(index))
        return copy(members = next)
    }

    fun selectMember(memberId: String): PolicyGroupDraft {
        if (strategy != "select" || members.none { it.id == memberId }) return this
        return copy(selectedMemberId = memberId, blockedReason = null)
    }

    /** Replaces a single member's backing server while preserving its stable member ID and position. */
    fun replaceMember(memberId: String, subscriptionId: String, nodeId: String): PolicyGroupDraft? {
        if (members.any { it.id != memberId && it.subscriptionId == subscriptionId && it.nodeId == nodeId }) return null
        val nextMembers = members.map { if (it.id == memberId) it.copy(subscriptionId = subscriptionId, nodeId = nodeId) else it }
        return copy(members = nextMembers, blockedReason = null)
    }

    fun nameErrorCode(): String? {
        val trimmed = name.trim()
        return when {
            trimmed.isEmpty() -> "empty"
            name.any(Char::isISOControl) -> "control"
            trimmed.toByteArray(Charsets.UTF_8).size > PolicyRouting.MAX_POLICY_GROUP_NAME_BYTES -> "too_long"
            else -> null
        }
    }

    fun validationErrorCode(): String? {
        nameErrorCode()?.let { return "name_$it" }
        if (strategy !in PolicyRouting.VALID_STRATEGIES) return PolicyRouting.ERR_STRATEGY_UNSUPPORTED
        if (members.isEmpty()) return PolicyRouting.ERR_GROUP_EMPTY
        if (members.map { it.ref }.toSet().size != members.size) return "duplicate_member"
        if (strategy == "select" && (selectedMemberId == null || members.none { it.id == selectedMemberId })) {
            return PolicyRouting.ERR_MEMBER_UNAVAILABLE
        }
        return null
    }

    fun toJson(): JSONObject {
        val out = obj(
            "id" to id,
            "name" to name.trim(),
            "strategy" to strategy,
            "members" to JSONArray(members.map(PolicyGroupMemberDraft::toJson)),
        )
        if (strategy == "select" && !selectedMemberId.isNullOrEmpty()) {
            out.put("selectedMemberId", selectedMemberId)
        }
        return out
    }

    fun encode(): String = obj(
        "id" to id,
        "isNew" to isNew,
        "name" to name,
        "strategy" to strategy,
        "members" to JSONArray(members.map(PolicyGroupMemberDraft::toJson)),
        "baseRevision" to baseRevision,
    ).apply {
        selectedMemberId?.let { put("selectedMemberId", it) }
        blockedReason?.let { put("blockedReason", it) }
    }.toString()

    companion object {
        fun create(id: String = newId(), baseRevision: Long = 0L): PolicyGroupDraft = PolicyGroupDraft(
            id = id, isNew = true, name = "", strategy = "select", members = emptyList(), selectedMemberId = null, baseRevision = baseRevision,
        )

        fun open(group: JSONObject, baseRevision: Long = 0L): PolicyGroupDraft = PolicyGroupDraft(
            id = group.string("id"),
            isNew = false,
            name = group.string("name"),
            strategy = group.string("strategy", "select"),
            members = group.objects("members").mapNotNull { m ->
                val s = m.optJSONObject("server") ?: return@mapNotNull null
                PolicyGroupMemberDraft(m.string("id"), s.string("subscriptionId"), s.string("nodeId"))
            },
            selectedMemberId = group.string("selectedMemberId").takeIf(String::isNotEmpty),
            blockedReason = group.string("blockedReason").takeIf(String::isNotEmpty),
            baseRevision = baseRevision,
        )

        fun decode(text: String): PolicyGroupDraft {
            val json = JSONObject(text)
            return PolicyGroupDraft(
                id = json.string("id"),
                isNew = json.optBoolean("isNew"),
                name = json.string("name"),
                strategy = json.string("strategy", "select"),
                members = json.objects("members").mapNotNull { m ->
                    val s = m.optJSONObject("server") ?: return@mapNotNull null
                    PolicyGroupMemberDraft(m.string("id"), s.string("subscriptionId"), s.string("nodeId"))
                },
                selectedMemberId = json.string("selectedMemberId").takeIf(String::isNotEmpty),
                blockedReason = json.string("blockedReason").takeIf(String::isNotEmpty),
                baseRevision = json.optLong("baseRevision", 0L),
            )
        }

        /** All routing profiles (enabled and disabled) referencing [groupId]. */
        fun linkedProfiles(catalog: Catalog, groupId: String): List<JSONObject> = catalog.routes.filter { route ->
            route.optJSONObject("policy")?.objects("rules")?.any {
                it.optJSONObject("target")?.let { t -> t.string("kind") == "group" && t.string("groupId") == groupId } == true
            } == true
        }
    }
}

/** Repair items surfaced from catalog v2 pending identity changes, unavailable targets, and blocked/empty groups. */
sealed interface PolicyRepairItem {
    data class PendingIdentity(
        val locator: JSONObject,
        val originalLabel: String,
        val candidateSubId: String,
        val candidateNodeId: String,
        val candidateLabel: String,
        val candidateDigest: String,
        val reason: String,
        val locationLabel: String,
    ) : PolicyRepairItem

    data class UnavailableRule(
        val profileId: String,
        val profileName: String,
        val ruleKind: String,
        val ruleId: String?,
        val sourceId: String?,
        val ruleLabel: String,
        val reason: String,
    ) : PolicyRepairItem

    data class BlockedGroup(
        val groupId: String,
        val groupName: String,
        val strategy: String,
        val memberCount: Int,
        val blockedReason: String?,
    ) : PolicyRepairItem
}

/** Pure, JVM-testable helpers for repair collection, confirmation payloads, safe export previews, and impact reports. */
object PolicyEditingSupport {
    fun collectRepairItems(catalog: Catalog): List<PolicyRepairItem> {
        val out = mutableListOf<PolicyRepairItem>()
        val routesById = catalog.routes.associateBy { it.string("id") }
        val groupsById = catalog.policyGroups.associateBy { it.string("id") }
        val labels = PolicyPickerHelper.serverCandidates(catalog, includeHidden = true).associate { it.ref to it.displayLabel }

        catalog.policyBindings.forEach { binding ->
            val pending = binding.optJSONObject("pending") ?: return@forEach
            val locator = binding.optJSONObject("locator") ?: return@forEach
            val ev = binding.optJSONObject("evidence") ?: return@forEach
            val candSrv = pending.optJSONObject("candidateServer") ?: return@forEach
            val cSub = candSrv.string("subscriptionId"); val cNode = candSrv.string("nodeId")
            val evSrv = ev.optJSONObject("server")
            val origLabel = ev.string("label").ifEmpty {
                evSrv?.let { labels[it.string("subscriptionId") to it.string("nodeId")] }.orEmpty()
            }.ifEmpty { evSrv?.string("nodeId").orEmpty() }
            val candLabel = pending.string("candidateLabel").ifEmpty { labels[cSub to cNode].orEmpty() }.ifEmpty { cNode }
            val location = when (locator.string("kind")) {
                "customRule" -> routesById[locator.string("profileId")]?.string("name").orEmpty().ifEmpty { locator.string("profileId") }
                "managedRule" -> routesById[locator.string("profileId")]?.string("name").orEmpty().ifEmpty { locator.string("profileId") }
                "groupMember" -> groupsById[locator.string("groupId")]?.string("name").orEmpty().ifEmpty { locator.string("groupId") }
                else -> ""
            }
            out += PolicyRepairItem.PendingIdentity(
                locator = locator.copy(),
                originalLabel = origLabel,
                candidateSubId = cSub,
                candidateNodeId = cNode,
                candidateLabel = candLabel,
                candidateDigest = pending.string("candidateIdentityDigest"),
                reason = pending.string("reason", "identityMismatch"),
                locationLabel = location,
            )
        }

        catalog.routes.forEach { route ->
            val pid = route.string("id"); val pname = route.string("name")
            val managedHosts = route.mapObject("profile").objects("ManagedSources").associate {
                it.string("id") to (runCatching { java.net.URI(it.string("url").trim()).host }.getOrNull()?.takeIf(String::isNotEmpty) ?: it.string("url"))
            }
            route.optJSONObject("policy")?.objects("rules")?.forEach { rule ->
                val target = rule.optJSONObject("target") ?: return@forEach
                if (target.string("kind") != "unavailable") return@forEach
                val kind = rule.string("kind")
                val label = when (kind) {
                    "custom" -> (rule.strings("domains") + rule.strings("ips")).firstOrNull() ?: rule.string("id")
                    "managed" -> managedHosts[rule.string("sourceId")] ?: rule.string("sourceId")
                    else -> ""
                }
                out += PolicyRepairItem.UnavailableRule(
                    profileId = pid,
                    profileName = pname,
                    ruleKind = kind,
                    ruleId = rule.string("id").takeIf { kind == "custom" && it.isNotEmpty() },
                    sourceId = rule.string("sourceId").takeIf { kind == "managed" && it.isNotEmpty() },
                    ruleLabel = label,
                    reason = target.string("reason", "missing"),
                )
            }
        }

        catalog.policyGroups.forEach { group ->
            val members = group.objects("members")
            val reason = group.string("blockedReason").takeIf(String::isNotEmpty)
            val selectBroken = group.string("strategy") == "select" && group.string("selectedMemberId").isEmpty()
            if (members.isEmpty() || reason != null || selectBroken) {
                out += PolicyRepairItem.BlockedGroup(
                    groupId = group.string("id"),
                    groupName = group.string("name"),
                    strategy = group.string("strategy", "select"),
                    memberCount = members.size,
                    blockedReason = reason,
                )
            }
        }
        return out
    }

    /** Builds a revision-bound `IdentityConfirmation` payload for `confirmPolicyTarget` (Plan §§2.4, 3.8). */
    fun buildIdentityConfirmation(
        item: PolicyRepairItem.PendingIdentity,
        expectedRevision: Long,
        decision: JSONObject,
    ): JSONObject = obj(
        "locator" to item.locator.copy(),
        "expectedRevision" to expectedRevision,
        "candidateServer" to obj("subscriptionId" to item.candidateSubId, "nodeId" to item.candidateNodeId),
        "candidateIdentityDigest" to item.candidateDigest,
        "decision" to decision,
    )

    /** Applies an explicit replacement or Block target to one unavailable rule and returns the updated policy JSON. */
    fun repairUnavailableRulePolicy(
        route: JSONObject,
        item: PolicyRepairItem.UnavailableRule,
        newTarget: PolicyDestination,
    ): JSONObject {
        if (!newTarget.isUserSelectable) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
        val policy = route.optJSONObject("policy")?.copy() ?: throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
        val updated = policy.objects("rules").map { rule ->
            val matches = when (item.ruleKind) {
                "custom" -> rule.string("kind") == "custom" && rule.string("id") == item.ruleId
                "managed" -> rule.string("kind") == "managed" && rule.string("sourceId") == item.sourceId
                else -> false
            }
            if (matches) rule.copy().put("target", newTarget.toJson()) else rule.copy()
        }
        return policy.put("rules", JSONArray(updated))
    }

    data class SafeExportPreview(
        val status: String,
        val representable: Boolean,
        val requiresLossConsent: Boolean,
        val requiresManagedSnapshotConsent: Boolean,
        val downgradedServerRules: Int,
        val downgradedGroupRules: Int,
        val downgradedUnavailableRules: Int,
        val downgradedManagedRules: Int,
        val snapshottedManagedSources: Int,
        val strippedSystemDnsDomains: Int,
        val strippedUnknownFields: Int,
        val refusalReason: String?,
        val refusalCode: String?,
    ) {
        /** Total downgraded local bindings without double-counting `downgradedManagedRules`
         *  (a subset of the three target-kind counters in Rust `routing_export.rs:2107–2123`). */
        val totalDowngradedRules: Int get() = downgradedServerRules + downgradedGroupRules + downgradedUnavailableRules
    }

    /** Whether [group] is healthy and selectable for a new rule binding (forbids empty/blocked/unselected repair groups). */
    fun isGroupSelectableForBinding(group: JSONObject): Boolean {
        if (group.objects("members").isEmpty()) return false
        if (group.string("blockedReason").isNotEmpty()) return false
        if (group.string("strategy", "select") == "select" && group.string("selectedMemberId").isEmpty()) return false
        return true
    }

    /** Builds revision-bound `saveRouting` arguments pinned to the draft's original catalog revision. */
    fun saveRoutingArgs(id: String, text: String, policy: JSONObject?, draftRevision: Long, openedV2: Boolean): JSONObject =
        obj("id" to id, "text" to text).apply {
            if (policy != null) {
                put("policy", policy)
                put("expectedRevision", draftRevision)
            } else if (openedV2) {
                put("expectedRevision", draftRevision)
            }
        }

    /** What a routing editor edits of the stored profile [record]. */
    fun storedProfile(record: JSONObject?): JSONObject = obj("profile" to record?.optJSONObject("profile"), "policy" to record?.optJSONObject("policy"))

    /** The revision a save names for a draft of [opened], stored at revision [openedAt] when it opened. A change elsewhere in
     *  the catalog, such as a refreshed subscription or a group made from the editor, does not hold the save up; one of
     *  what it edits, stored as [stored] at [revision] now, does. */
    fun revisionToSave(openedAt: Long, opened: JSONObject, revision: Long, stored: JSONObject): Long =
        if (RoutingChanges.same(opened, stored)) revision else openedAt

    /** Advances a routing editor draft's pinned revision from a successful `saveRouting` reply. */
    fun advanceDraftRevision(currentRevision: Long, saveReply: JSONObject): Long =
        if (saveReply.has("revision")) saveReply.optLong("revision", currentRevision) else currentRevision

    /** Builds revision-bound `upsertPolicyGroup` arguments pinned to the draft's original catalog revision. */
    fun upsertGroupArgs(draft: PolicyGroupDraft): JSONObject =
        obj("group" to draft.toJson(), "expectedRevision" to draft.baseRevision)

    fun parseExportPreview(reply: JSONObject): SafeExportPreview {
        val loss = reply.mapObject("loss")
        return SafeExportPreview(
            status = reply.string("status"),
            representable = reply.optBoolean("representable", false),
            requiresLossConsent = loss.optBoolean("requiresLossConsent", false),
            requiresManagedSnapshotConsent = loss.optBoolean("requiresManagedSnapshotConsent", false),
            downgradedServerRules = loss.optInt("downgradedServerRules"),
            downgradedGroupRules = loss.optInt("downgradedGroupRules"),
            downgradedUnavailableRules = loss.optInt("downgradedUnavailableRules"),
            downgradedManagedRules = loss.optInt("downgradedManagedRules"),
            snapshottedManagedSources = loss.optInt("snapshottedManagedSources"),
            strippedSystemDnsDomains = loss.optInt("strippedSystemDnsDomains"),
            strippedUnknownFields = loss.optInt("strippedUnknownFields"),
            refusalReason = reply.string("refusalReason").takeIf(String::isNotEmpty),
            refusalCode = reply.string("refusalCode").takeIf(String::isNotEmpty),
        )
    }

    data class ImpactSummary(
        val hasImpact: Boolean,
        val requiresResolution: Boolean,
        val blockingError: String?,
        val affectedProfiles: List<JSONObject>,
        val affectedGroups: List<JSONObject>,
        val affectedPerApp: List<JSONObject>,
        val affectedAssignments: List<JSONObject>,
    ) {
        val totalAffectedRules: Int get() = affectedProfiles.sumOf { it.objects("affectedRules").size }
    }

    fun parseImpactReport(reply: JSONObject): ImpactSummary = ImpactSummary(
        hasImpact = reply.optBoolean("hasImpact", false),
        requiresResolution = reply.optBoolean("requiresResolution", false),
        blockingError = reply.string("blockingError").takeIf(String::isNotEmpty),
        affectedProfiles = reply.objects("affectedProfiles"),
        affectedGroups = reply.objects("affectedGroups"),
        affectedPerApp = reply.objects("affectedPerApp"),
        affectedAssignments = reply.objects("affectedAssignments"),
    )
}

internal fun policyStrategyName(strategy: String): String = when (strategy) {
    "select" -> tr(R.string.policy_strategy_select)
    "fallback" -> tr(R.string.policy_strategy_fallback)
    "url-test" -> tr(R.string.policy_strategy_url_test)
    else -> strategy
}

internal fun policyIneligibleReasonText(reason: String): String = when (reason) {
    "chained" -> tr(R.string.policy_server_ineligible_chained)
    "ambiguous" -> tr(R.string.policy_server_ineligible_ambiguous)
    "hidden" -> tr(R.string.policy_server_ineligible_hidden)
    "groupCycle" -> tr(R.string.policy_server_ineligible_cycle)
    else -> tr(R.string.policy_server_ineligible_unsupported)
}

internal fun policyUnavailableReasonText(reason: String): String = when (reason) {
    "identityChanged" -> tr(R.string.policy_unavailable_identity_changed)
    "unsupportedChain" -> tr(R.string.policy_unavailable_chained)
    "excluded" -> tr(R.string.policy_unavailable_excluded)
    else -> tr(R.string.policy_unavailable_missing)
}

internal fun policyIdentityReasonText(reason: String): String = when (reason) {
    "weakMatchTransportAndName" -> tr(R.string.policy_identity_weak_transport_name)
    "weakMatchNameOnly" -> tr(R.string.policy_identity_weak_name)
    "ambiguousMatch" -> tr(R.string.policy_identity_ambiguous)
    else -> tr(R.string.policy_identity_mismatch)
}

internal fun policyExportRefusalText(reason: String?): String = when (reason) {
    "unsafeRuleOrdering" -> tr(R.string.policy_export_refused_order)
    "managedSnapshotMissing", "unknownManagedList" -> tr(R.string.policy_export_refused_managed)
    "sensitiveUrl" -> tr(R.string.policy_export_refused_url)
    "unsafeProfileName" -> tr(R.string.policy_export_refused_name)
    "dnsOverlapUnsafe" -> tr(R.string.policy_export_refused_dns)
    "sizeLimitExceeded" -> tr(R.string.policy_export_refused_size)
    else -> tr(R.string.policy_error_export_not_representable)
}

internal fun policyDestinationLabel(target: PolicyDestination, catalog: Catalog): String = when (target) {
    PolicyDestination.Block -> tr(R.string.rule_group_block)
    PolicyDestination.Direct -> tr(R.string.rule_group_direct)
    PolicyDestination.Proxy -> tr(R.string.policy_target_default_proxy)
    is PolicyDestination.Server -> PolicyPickerHelper.serverLabel(catalog, target.subscriptionId, target.nodeId)
        ?: tr(R.string.missing_server)
    is PolicyDestination.Group -> catalog.policyGroups.firstOrNull { it.string("id") == target.groupId }?.string("name")
        ?: tr(R.string.policy_missing_group)
    is PolicyDestination.Unavailable -> tr(R.string.policy_traffic_is_blocked)
}

@Composable internal fun PolicyTargetTag(
    target: PolicyDestination,
    catalog: Catalog,
    compact: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val groupObj = (target as? PolicyDestination.Group)?.let { g ->
        catalog.policyGroups.firstOrNull { it.string("id") == g.groupId }
    }
    val groupBlocked = groupObj == null && target is PolicyDestination.Group ||
        (groupObj != null && (groupObj.objects("members").isEmpty() || groupObj.string("blockedReason").isNotEmpty() ||
            groupObj.string("strategy") == "select" && groupObj.string("selectedMemberId").isEmpty()))
    val colors: Pair<Color, Color> = when (target) {
        PolicyDestination.Block, is PolicyDestination.Unavailable -> Palette.dangerBackground.current to Palette.danger.current
        PolicyDestination.Direct -> Palette.infoBackground.current to Palette.info.current
        PolicyDestination.Proxy, is PolicyDestination.Server -> Palette.goodBackground.current to Palette.good.current
        is PolicyDestination.Group -> if (groupBlocked) Palette.dangerBackground.current to Palette.danger.current
            else Palette.goodBackground.current to Palette.good.current
    }
    val icon = if (compact) null else when (target) {
        PolicyDestination.Block, is PolicyDestination.Unavailable -> "block"
        PolicyDestination.Direct -> "forward"
        PolicyDestination.Proxy, is PolicyDestination.Server -> "lock"
        is PolicyDestination.Group -> "routing"
    }
    val label = policyDestinationLabel(target, catalog)
    val a11y = when (target) {
        is PolicyDestination.Server -> "${tr(R.string.policy_target_server)}: $label"
        is PolicyDestination.Group -> "${tr(R.string.policy_target_group)}: $label" + if (groupBlocked) ", ${tr(R.string.policy_traffic_is_blocked)}" else ""
        is PolicyDestination.Unavailable -> "${tr(R.string.policy_traffic_is_blocked)}: ${policyUnavailableReasonText(target.reason)}"
        else -> label
    }
    PathTag(label, colors, icon, modifier.semantics { contentDescription = a11y })
}

/** Warning banner surfaced whenever the running tunnel stayed on the previous config or policy repair items exist. */
@Composable internal fun PolicyRepairBanner(
    usingPreviousConfig: Boolean,
    affectedCount: Int,
    modifier: Modifier = Modifier,
    onRepair: () -> Unit,
) {
    val bg = Palette.warningBackground.current
    val ink = Palette.warning.current
    Column(
        modifier.fillMaxWidth().testTag("policy-repair-banner").clip(RoundedCornerShape(16.dp))
            .background(bg).padding(start = 16.dp, end = 8.dp, top = 12.dp, bottom = 6.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(
            if (usingPreviousConfig) tr(R.string.policy_using_previous_configuration) else tr(R.string.policy_repair_needed),
            Modifier.padding(end = 8.dp).semantics { heading() },
            style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, color = ink,
        )
        Text(
            trPlural(R.plurals.policy_repair_affected_count, affectedCount, affectedCount),
            Modifier.padding(end = 8.dp),
            style = MaterialTheme.typography.bodyMedium, color = ink,
        )
        Row(Modifier.align(Alignment.End)) {
            TextButton(onRepair, Modifier.testTag("policy-repair-open"), colors = ButtonDefaults.textButtonColors(contentColor = ink)) {
                Text(tr(R.string.policy_review_and_repair))
            }
        }
    }
}

/** Reusable searchable server picker with cross-subscription source disambiguation and disabled ineligible nodes. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable fun PolicyServerPickerSheet(
    catalog: Catalog,
    title: String,
    selectedRef: Pair<String, String>? = null,
    excludeRefs: Set<Pair<String, String>> = emptySet(),
    busy: Boolean = false,
    onDismiss: () -> Unit,
    onPick: (String, String) -> Unit,
) {
    val scheme = MaterialTheme.colorScheme
    var query by rememberSaveable { mutableStateOf("") }
    val all = remember(catalog) { PolicyPickerHelper.serverCandidates(catalog, includeHidden = true) }
    val filtered = remember(all, query) { PolicyPickerHelper.filterCandidates(all, query) }
    ModalBottomSheet(onDismissRequest = onDismiss, modifier = Modifier.testTag("policy-server-picker"),
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        Column(Modifier.fillMaxWidth().fillMaxHeight(0.85f).padding(horizontal = 20.dp)) {
            Row(Modifier.fillMaxWidth().padding(bottom = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(title, Modifier.weight(1f).semantics { heading() }, style = MaterialTheme.typography.titleLarge)
                IconButton(onDismiss, colors = actionIconColors()) { RouteIcon("close", tr(R.string.close), iconSize = 20.dp) }
            }
            TextField(
                query, { query = it },
                Modifier.fillMaxWidth().padding(bottom = 10.dp).testTag("policy-server-search"),
                singleLine = true,
                placeholder = { Text(tr(R.string.policy_search_servers), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                leadingIcon = { RouteIcon("search", color = scheme.onSurfaceVariant, iconSize = 20.dp) },
                trailingIcon = if (query.isEmpty()) null else {{ IconButton({ query = "" }, colors = actionIconColors()) { RouteIcon("close", tr(R.string.clear_search), iconSize = 20.dp) } }},
                shape = RoundedCornerShape(28.dp),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search, autoCorrectEnabled = false),
                colors = TextFieldDefaults.colors(
                    focusedIndicatorColor = Color.Transparent, unfocusedIndicatorColor = Color.Transparent,
                    focusedContainerColor = scheme.surfaceContainerHigh, unfocusedContainerColor = scheme.surfaceContainerHigh,
                ),
            )
            LazyColumn(Modifier.weight(1f).fillMaxWidth(), contentPadding = PaddingValues(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (filtered.isEmpty()) {
                    item(key = "empty") {
                        Text(
                            if (all.isEmpty()) tr(R.string.no_servers) else tr(R.string.no_servers_match_this_filter),
                            Modifier.padding(vertical = 16.dp),
                            color = scheme.onSurfaceVariant,
                        )
                    }
                }
                items(filtered, key = { "${it.subscriptionId}:${it.nodeId}" }) { item ->
                    val alreadyExcluded = item.ref in excludeRefs
                    val selectable = !busy && item.eligible && !alreadyExcluded
                    val chosen = item.ref == selectedRef
                    val reasonText = when {
                        !item.eligible -> policyIneligibleReasonText(item.ineligibleReason.orEmpty())
                        alreadyExcluded -> tr(R.string.policy_already_in_group)
                        else -> null
                    }
                    val subtitle = listOfNotNull(
                        item.subscriptionName.takeIf(String::isNotEmpty),
                        item.endpoint.takeIf { it.isNotEmpty() && item.disambiguation != null },
                    ).joinToString(" · ")
                    val talkBack = listOfNotNull(item.displayLabel, reasonText).joinToString(". ")
                    Row(
                        Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(RoundedCornerShape(12.dp)).background(scheme.surfaceContainerHigh)
                            .testTag("policy-server-option:${item.subscriptionId}:${item.nodeId}")
                            .semantics {
                                contentDescription = talkBack
                                if (chosen) stateDescription = tr(R.string.selected)
                            }
                            .clickable(enabled = selectable, role = Role.Button) { onPick(item.subscriptionId, item.nodeId) }
                            .padding(horizontal = 16.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                item.displayLabel,
                                color = if (selectable) scheme.onSurface else scheme.onSurface.copy(alpha = Palette.DISABLED_OPACITY),
                                style = MaterialTheme.typography.bodyLarge,
                                maxLines = 1, overflow = TextOverflow.Ellipsis,
                            )
                            if (subtitle.isNotEmpty()) {
                                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            if (reasonText != null) {
                                Text(reasonText, style = MaterialTheme.typography.bodySmall, color = Palette.warning.current)
                            }
                        }
                        if (chosen) RouteIcon("check", tr(R.string.selected), color = scheme.primary, iconSize = 20.dp)
                    }
                }
            }
        }
    }
}

/** Destination picker keeping Block, Direct, Default proxy first, followed by Server and Server group (Plan §2.6). */
@OptIn(ExperimentalMaterial3Api::class)
@Composable fun PolicyDestinationPickerSheet(
    catalog: Catalog,
    title: String,
    current: PolicyDestination?,
    busy: Boolean = false,
    onDismiss: () -> Unit,
    onPick: (PolicyDestination) -> Unit,
    onManageGroups: () -> Unit,
) {
    val scheme = MaterialTheme.colorScheme
    var pickingServer by rememberSaveable { mutableStateOf(false) }
    var pickingGroup by rememberSaveable { mutableStateOf(false) }
    if (pickingServer) {
        PolicyServerPickerSheet(
            catalog = catalog,
            title = tr(R.string.policy_choose_server),
            selectedRef = (current as? PolicyDestination.Server)?.let { it.subscriptionId to it.nodeId },
            busy = busy,
            onDismiss = { pickingServer = false },
            onPick = { sid, nid -> pickingServer = false; onPick(PolicyDestination.Server(sid, nid)) },
        )
        return
    }
    if (pickingGroup) {
        ModalBottomSheet(onDismissRequest = { pickingGroup = false }, modifier = Modifier.testTag("policy-group-picker")) {
            Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(start = 20.dp, end = 20.dp, bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(tr(R.string.policy_choose_server_group), Modifier.weight(1f).semantics { heading() }, style = MaterialTheme.typography.titleLarge)
                    IconButton({ pickingGroup = false }, colors = actionIconColors()) { RouteIcon("close", tr(R.string.close), iconSize = 20.dp) }
                }
                if (catalog.policyGroups.isEmpty()) {
                    Subtle(tr(R.string.policy_no_groups_yet))
                } else {
                    catalog.policyGroups.forEach { group ->
                        val gid = group.string("id")
                        val count = group.objects("members").size
                        val chosen = (current as? PolicyDestination.Group)?.groupId == gid
                        val selectable = PolicyEditingSupport.isGroupSelectableForBinding(group)
                        val blocked = !selectable
                        val groupName = group.string("name")
                        val statusText = listOfNotNull(
                            policyStrategyName(group.string("strategy", "select")),
                            trPlural(R.plurals.server_count, count, count),
                            tr(R.string.policy_no_available_servers).takeIf { blocked },
                            tr(R.string.policy_traffic_is_blocked).takeIf { blocked },
                        ).joinToString(" · ")
                        SettingsTile(
                            title = groupName,
                            summary = statusText,
                            icon = "routing",
                            enabled = !busy && selectable,
                            modifier = Modifier.testTag("policy-group-option:$gid").semantics {
                                if (blocked) contentDescription = "$groupName. ${tr(R.string.policy_no_available_servers)}. ${tr(R.string.policy_traffic_is_blocked)}"
                            },
                            trailing = if (chosen) {{ RouteIcon("check", tr(R.string.selected), color = scheme.primary, iconSize = 20.dp) }} else null,
                        ) { pickingGroup = false; onPick(PolicyDestination.Group(gid)) }
                    }
                }
                OutlinedButton(
                    { pickingGroup = false; onDismiss(); onManageGroups() },
                    Modifier.fillMaxWidth().padding(top = 4.dp).testTag("policy-group-picker-manage"),
                    enabled = !busy,
                ) {
                    RouteIcon("add", iconSize = 18.dp); Spacer(Modifier.width(6.dp))
                    Text(if (catalog.policyGroups.isEmpty()) tr(R.string.policy_new_server_group) else tr(R.string.policy_manage_server_groups))
                }
            }
        }
        return
    }
    ModalBottomSheet(onDismissRequest = onDismiss, modifier = Modifier.testTag("policy-destination-picker")) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(start = 20.dp, end = 20.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(title, Modifier.weight(1f).semantics { heading() }, style = MaterialTheme.typography.titleLarge)
                IconButton(onDismiss, colors = actionIconColors()) { RouteIcon("close", tr(R.string.close), iconSize = 20.dp) }
            }
            @Composable fun ChoiceRow(label: String, summary: String, icon: String, iconColor: Color, chosen: Boolean, tag: String, onClick: () -> Unit) {
                SettingsTile(
                    title = label, summary = summary, icon = icon, iconColor = iconColor, enabled = !busy,
                    modifier = Modifier.clip(RoundedCornerShape(14.dp)).testTag(tag),
                    trailing = if (chosen) {{ RouteIcon("check", tr(R.string.selected), color = scheme.primary, iconSize = 20.dp) }} else {{ RouteIcon("forward", color = scheme.onSurfaceVariant, iconSize = 18.dp) }},
                    onClick = onClick,
                )
            }
            // Plan §2.6 strict order: Block, Direct, Default proxy first, then Server and Server group.
            ChoiceRow(tr(R.string.rule_group_block), tr(R.string.policy_dest_block_help), "block", Palette.danger.current, current == PolicyDestination.Block, "policy-dest-block") { onPick(PolicyDestination.Block) }
            ChoiceRow(tr(R.string.rule_group_direct), tr(R.string.policy_dest_direct_help), "forward", Palette.info.current, current == PolicyDestination.Direct, "policy-dest-direct") { onPick(PolicyDestination.Direct) }
            ChoiceRow(tr(R.string.policy_target_default_proxy), tr(R.string.policy_dest_proxy_help), "lock", Palette.good.current, current == PolicyDestination.Proxy, "policy-dest-proxy") { onPick(PolicyDestination.Proxy) }
            HorizontalDivider(Modifier.padding(vertical = 4.dp))
            ChoiceRow(
                tr(R.string.policy_target_server),
                (current as? PolicyDestination.Server)?.let { policyDestinationLabel(it, catalog) } ?: tr(R.string.policy_dest_server_help),
                "lock", Palette.good.current, current is PolicyDestination.Server, "policy-dest-server",
            ) { pickingServer = true }
            ChoiceRow(
                tr(R.string.policy_target_group),
                (current as? PolicyDestination.Group)?.let { policyDestinationLabel(it, catalog) } ?: tr(R.string.policy_dest_group_help),
                "routing", Palette.good.current, current is PolicyDestination.Group, "policy-dest-group",
            ) { pickingGroup = true }
        }
    }
}

/** Shared Server Groups list screen opened from Rules. */
@Composable fun PolicyGroupsListScreen(
    catalog: Catalog,
    state: AppState,
    busy: Boolean,
    activity: MainActivity,
    navigate: (String, String) -> Unit,
) {
    val health = remember(catalog) { PolicyRouting.summarizePolicyHealth(catalog) }
    val candidates = remember(catalog) { PolicyPickerHelper.serverCandidates(catalog, includeHidden = true).associateBy { it.ref } }
    SettingsColumn(Modifier.testTag("policy-groups-screen")) {
        if (state.usingPreviousConfig || health.hasIssues) {
            PolicyRepairBanner(state.usingPreviousConfig, health.affectedCount) { navigate("policyRepair", "") }
        }
        SettingsGroup(tr(R.string.policy_server_groups), tr(R.string.policy_server_groups_help)) {
            if (catalog.policyGroups.isEmpty()) {
                SettingsTile(tr(R.string.policy_no_groups_yet), tr(R.string.policy_no_groups_detail))
            } else {
                catalog.policyGroups.forEach { group ->
                    val gid = group.string("id")
                    val name = group.string("name")
                    val strategy = group.string("strategy", "select")
                    val members = group.objects("members")
                    val linked = PolicyGroupDraft.linkedProfiles(catalog, gid).size
                    val blockedReason = group.string("blockedReason").takeIf(String::isNotEmpty)
                    val selectedId = group.string("selectedMemberId").takeIf(String::isNotEmpty)
                    val activeMember = selectedId?.let { sel -> members.firstOrNull { it.string("id") == sel } }
                    val activeLabel = activeMember?.optJSONObject("server")?.let { s ->
                        candidates[s.string("subscriptionId") to s.string("nodeId")]?.displayLabel ?: tr(R.string.missing_server)
                    }
                    val blocked = members.isEmpty() || blockedReason != null || (strategy == "select" && selectedId == null)
                    val summaryParts = listOfNotNull(
                        policyStrategyName(strategy),
                        trPlural(R.plurals.server_count, members.size, members.size),
                        trPlural(R.plurals.policy_linked_profiles, linked, linked),
                        activeLabel?.let { "${tr(R.string.policy_active_server)}: $it" },
                    ).joinToString(" · ")
                    SettingsTile(
                        title = name,
                        summary = summaryParts,
                        icon = "routing",
                        enabled = !busy,
                        modifier = Modifier.testTag("policy-group-row:$gid"),
                        below = if (blocked) {{
                            Text(
                                "${tr(R.string.policy_no_available_servers)} · ${tr(R.string.policy_traffic_is_blocked)}",
                                style = MaterialTheme.typography.bodySmall,
                                color = Palette.danger.current,
                            )
                        }} else null,
                        trailing = { RouteIcon("forward", color = MaterialTheme.colorScheme.onSurfaceVariant, iconSize = 18.dp) },
                    ) { navigate("policyGroup", gid) }
                }
            }
            ActionTile(
                tr(R.string.policy_new_server_group),
                "add",
                enabled = !busy && catalog.policyGroups.size < PolicyRouting.MAX_POLICY_GROUPS,
                modifier = Modifier.testTag("policy-group-add"),
            ) { navigate("policyGroup", "") }
        }
    }
}

/** Shared server group creation and editing screen with rotation-safe draft, stable member IDs, and impact checks. */
@Composable fun PolicyGroupEditorScreen(
    catalog: Catalog,
    groupId: String,
    busy: Boolean,
    activity: MainActivity,
    navigate: (String, String) -> Unit,
    done: () -> Unit,
) {
    val existing = remember(catalog, groupId) { catalog.policyGroups.firstOrNull { it.string("id") == groupId } }
    if (groupId.isNotEmpty() && existing == null) { EmptyDetail(); return }
    val baselineEncoded by rememberDraft(activity, "policy-group-$groupId-base") {
        (if (existing != null) PolicyGroupDraft.open(existing, catalog.revision) else PolicyGroupDraft.create(baseRevision = catalog.revision)).encode()
    }
    var encoded by rememberDraft(activity, "policy-group-$groupId") { baselineEncoded }
    val draft = remember(encoded) { PolicyGroupDraft.decode(encoded) }
    fun update(next: PolicyGroupDraft) { encoded = next.encode() }
    fun revisionToSave() = PolicyEditingSupport.revisionToSave(draft.baseRevision, JSONObject(baselineEncoded), catalog.revision,
        JSONObject(existing?.let { PolicyGroupDraft.open(it, draft.baseRevision).encode() } ?: baselineEncoded))
    val dirty = remember(encoded, baselineEncoded) { encoded != baselineEncoded }
    val candidates = remember(catalog) { PolicyPickerHelper.serverCandidates(catalog, includeHidden = true).associateBy { it.ref } }
    val linked = remember(catalog, draft.id) { if (draft.isNew) emptyList() else PolicyGroupDraft.linkedProfiles(catalog, draft.id) }

    var error by rememberSaveable { mutableStateOf<String?>(null) }
    var pickingAdd by rememberSaveable { mutableStateOf(false) }
    var replacingMemberId by rememberSaveable { mutableStateOf<String?>(null) }
    var lastMemberWarning by rememberSaveable { mutableStateOf(false) }
    var deleteImpact by remember { mutableStateOf<PolicyEditingSupport.ImpactSummary?>(null) }
    var confirmDelete by rememberSaveable { mutableStateOf(false) }
    var leaving by rememberSaveable { mutableStateOf<String?>(null) }

    fun save(move: String? = null) {
        val current = PolicyGroupDraft.decode(encoded)
        when (val err = current.validationErrorCode()) {
            "name_empty" -> { error = tr(R.string.enter_a_name); return }
            "name_control" -> { error = tr(R.string.name_contains_invalid_characters); return }
            "name_too_long" -> { error = tr(R.string.policy_group_name_too_long); return }
            PolicyRouting.ERR_GROUP_EMPTY -> { error = tr(R.string.policy_error_group_empty); return }
            "duplicate_member" -> { error = tr(R.string.policy_duplicate_member_error); return }
            PolicyRouting.ERR_MEMBER_UNAVAILABLE -> { error = tr(R.string.policy_select_active_member); return }
            null -> Unit
            else -> { error = errorMessage(err); return }
        }
        error = null
        activity.saveReviewed("upsertPolicyGroup", PolicyEditingSupport.upsertGroupArgs(current.copy(baseRevision = revisionToSave())), move)
    }

    val latestSave by rememberUpdatedState(::save)
    DisposableEffect(activity.interaction) {
        activity.interaction.editorSave = { latestSave(null) }
        onDispose { activity.interaction.editorSave = null }
    }
    DisposableEffect(activity.interaction, dirty) {
        activity.interaction.leaveSave = if (dirty) { move -> leaving = move } else null
        onDispose { activity.interaction.leaveSave = null }
    }

    fun requestDeleteGroup() {
        activity.run("routingPolicyImpact", obj("mutation" to obj("kind" to "deleteGroup", "groupId" to draft.id))) { reply ->
            val summary = PolicyEditingSupport.parseImpactReport(reply)
            if (summary.requiresResolution || summary.affectedProfiles.isNotEmpty() || summary.blockingError == PolicyRouting.ERR_GROUP_IN_USE) {
                deleteImpact = summary
            } else {
                confirmDelete = true
            }
        }
    }

    val scheme = MaterialTheme.colorScheme
    Column(Modifier.fillMaxSize().testTag("policy-group-editor")) {
        SettingsColumn(Modifier.weight(1f), bottomPadding = 24.dp) {
            error?.let { Text(it, Modifier.padding(horizontal = 4.dp).testTag("policy-group-error"), color = scheme.error) }
            if (draft.blockedReason != null || (!draft.isNew && draft.members.isEmpty()) ||
                (draft.strategy == "select" && !draft.isNew && draft.selectedMemberId == null)
            ) {
                Column(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Palette.dangerBackground.current)
                        .padding(14.dp).testTag("policy-group-blocked-banner"),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(tr(R.string.policy_no_available_servers), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, color = Palette.danger.current)
                    Text(
                        listOfNotNull(
                            tr(R.string.policy_traffic_is_blocked),
                            draft.blockedReason?.let(::policyUnavailableReasonText),
                        ).joinToString(" · "),
                        style = MaterialTheme.typography.bodyMedium, color = Palette.danger.current,
                    )
                }
            }

            SettingsGroup(tr(R.string.policy_group_details)) {
                Box(Modifier.fillMaxWidth().background(scheme.surfaceContainerHigh).padding(horizontal = 16.dp, vertical = 12.dp)) {
                    OutlinedTextField(
                        draft.name,
                        { update(draft.rename(Repository.singleLineName(it))); error = null },
                        Modifier.fillMaxWidth().testTag("policy-group-name"),
                        label = { Text(tr(R.string.name)) },
                        singleLine = true,
                        isError = draft.nameErrorCode() != null && draft.name.isNotEmpty(),
                        supportingText = {
                            val bytes = draft.name.trim().toByteArray(Charsets.UTF_8).size
                            Text("$bytes / ${PolicyRouting.MAX_POLICY_GROUP_NAME_BYTES}")
                        },
                    )
                }
                Column(Modifier.fillMaxWidth().background(scheme.surfaceContainerHigh).padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(tr(R.string.policy_selection_strategy), style = MaterialTheme.typography.labelLarge, color = scheme.onSurfaceVariant)
                    Segments(
                        choices = listOf(
                            "select" to tr(R.string.policy_strategy_select),
                            "fallback" to tr(R.string.policy_strategy_fallback),
                            "url-test" to tr(R.string.policy_strategy_url_test),
                        ),
                        selected = draft.strategy,
                        enabled = !busy,
                        tag = "policy-group-strategy",
                        modifier = Modifier.fillMaxWidth(),
                    ) { update(draft.setStrategy(it)); error = null }
                    Subtle(when (draft.strategy) {
                        "fallback" -> tr(R.string.policy_strategy_fallback_help)
                        "url-test" -> tr(R.string.policy_strategy_url_test_help)
                        else -> tr(R.string.policy_strategy_select_help)
                    })
                }
                if (!draft.isNew) {
                    SettingsTile(
                        tr(R.string.policy_linked_profiles_title),
                        if (linked.isEmpty()) tr(R.string.policy_not_used_by_profiles)
                        else linked.joinToString(", ") { it.string("name") },
                        modifier = Modifier.testTag("policy-group-linked"),
                    )
                }
            }

            SettingsGroup(tr(R.string.servers), footer = if (draft.strategy == "select") tr(R.string.policy_tap_member_to_select) else "") {
                if (draft.members.isEmpty()) {
                    SettingsTile(tr(R.string.policy_no_members_yet), tr(R.string.policy_add_member_hint))
                }
                draft.members.forEachIndexed { index, member ->
                    val cand = candidates[member.ref]
                    val label = cand?.displayLabel ?: tr(R.string.missing_server)
                    val isSelected = draft.strategy == "select" && draft.selectedMemberId == member.id
                    val problem = when {
                        cand == null -> tr(R.string.policy_unavailable_missing)
                        !cand.eligible -> policyIneligibleReasonText(cand.ineligibleReason.orEmpty())
                        else -> null
                    }
                    SettingsTile(
                        title = "${index + 1}. $label",
                        summary = listOfNotNull(
                            cand?.subscriptionName?.takeIf(String::isNotEmpty),
                            tr(R.string.policy_active_server).takeIf { isSelected },
                            problem,
                        ).joinToString(" · "),
                        titleColor = if (problem != null) Palette.danger.current else scheme.onSurface,
                        enabled = !busy,
                        modifier = Modifier.testTag("policy-group-member:${member.id}").semantics {
                            if (isSelected) stateDescription = tr(R.string.policy_active_server)
                        },
                        leading = if (draft.strategy == "select") {{
                            RadioButton(isSelected, null, enabled = !busy && problem == null)
                        }} else null,
                        trailing = {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                if (problem != null) {
                                    TextButton({ replacingMemberId = member.id }, Modifier.testTag("policy-group-member-replace:${member.id}"), enabled = !busy) {
                                        Text(tr(R.string.policy_choose_replacement))
                                    }
                                }
                                if (draft.members.size > 1) {
                                    IconButton({ update(draft.moveMember(index, -1)) }, Modifier.testTag("policy-group-member-up:$index"), enabled = !busy && index > 0, colors = actionIconColors()) {
                                        RouteIcon("collapse", tr(R.string.move_group_up), iconSize = 18.dp)
                                    }
                                    IconButton({ update(draft.moveMember(index, 1)) }, Modifier.testTag("policy-group-member-down:$index"), enabled = !busy && index < draft.members.lastIndex, colors = actionIconColors()) {
                                        RouteIcon("expand", tr(R.string.move_group_down), iconSize = 18.dp)
                                    }
                                }
                                IconButton({
                                    if (draft.members.size == 1) lastMemberWarning = true
                                    else { update(draft.removeMember(member.id)); error = null }
                                }, Modifier.testTag("policy-group-member-remove:${member.id}"), enabled = !busy, colors = actionIconColors()) {
                                    RouteIcon("close", tr(R.string.remove_name, label), iconSize = 18.dp)
                                }
                            }
                        },
                        onClick = if (draft.strategy == "select" && problem == null) {{ update(draft.selectMember(member.id)) }} else null,
                    )
                }
                ActionTile(
                    tr(R.string.policy_add_server),
                    "add",
                    enabled = !busy && draft.members.size < PolicyRouting.MAX_POLICY_GROUP_MEMBERS,
                    modifier = Modifier.testTag("policy-group-add-member"),
                ) { pickingAdd = true }
            }

            if (!draft.isNew) {
                SettingsGroup {
                    ActionTile(
                        tr(R.string.policy_delete_server_group),
                        "trash",
                        enabled = !busy,
                        destructive = true,
                        modifier = Modifier.testTag("policy-group-delete"),
                    ) { requestDeleteGroup() }
                }
            }
        }
        if (dirty || draft.isNew) SaveBar(busy, done) { save(null) }
    }

    if (pickingAdd) {
        PolicyServerPickerSheet(
            catalog = catalog,
            title = tr(R.string.policy_add_server),
            excludeRefs = draft.members.mapTo(HashSet()) { it.ref },
            busy = busy,
            onDismiss = { pickingAdd = false },
            onPick = { sid, nid ->
                pickingAdd = false
                val updated = draft.addMember(sid, nid)
                if (updated == null) error = tr(R.string.policy_duplicate_member_error)
                else { update(updated); error = null }
            },
        )
    }

    replacingMemberId?.let { mid ->
        PolicyServerPickerSheet(
            catalog = catalog,
            title = tr(R.string.policy_choose_replacement),
            excludeRefs = draft.members.filterNot { it.id == mid }.mapTo(HashSet()) { it.ref },
            busy = busy,
            onDismiss = { replacingMemberId = null },
            onPick = { sid, nid ->
                replacingMemberId = null
                val updated = draft.replaceMember(mid, sid, nid)
                if (updated == null) error = tr(R.string.policy_duplicate_member_error)
                else { update(updated); error = null }
            },
        )
    }

    if (lastMemberWarning) {
        AlertDialog(
            onDismissRequest = { lastMemberWarning = false },
            title = { Text(tr(R.string.policy_last_member_title)) },
            text = {
                Text(
                    if (!draft.isNew && linked.isNotEmpty()) {
                        trPlural(R.plurals.policy_last_member_in_use, linked.size, linked.size)
                    } else tr(R.string.policy_last_member_message),
                )
            },
            confirmButton = {
                if (!draft.isNew && linked.isEmpty()) {
                    TextButton(
                        { lastMemberWarning = false; requestDeleteGroup() },
                        Modifier.testTag("policy-last-member-delete-group"),
                        colors = ButtonDefaults.textButtonColors(contentColor = scheme.error),
                    ) { Text(tr(R.string.policy_delete_server_group)) }
                } else {
                    TextButton({ lastMemberWarning = false }) { Text(tr(R.string.ok)) }
                }
            },
            dismissButton = { TextButton({ lastMemberWarning = false }) { Text(tr(R.string.cancel)) } },
        )
    }

    deleteImpact?.let { impact ->
        val routesById = catalog.routes.associateBy { it.string("id") }
        AlertDialog(
            onDismissRequest = { deleteImpact = null },
            title = { Text(tr(R.string.policy_group_in_use_title)) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(tr(R.string.policy_error_group_in_use))
                    impact.affectedProfiles.forEach { p ->
                        val pid = p.string("profileId")
                        val pname = routesById[pid]?.string("name") ?: pid
                        val count = p.objects("affectedRules").size
                        Text("• $pname (${trPlural(R.plurals.profile_rule_count, count, count)})", style = MaterialTheme.typography.bodyMedium)
                    }
                }
            },
            confirmButton = {
                val firstProfile = impact.affectedProfiles.firstOrNull()?.string("profileId")
                if (!firstProfile.isNullOrEmpty() && routesById.containsKey(firstProfile)) {
                    TextButton({ deleteImpact = null; navigate("route", firstProfile) }) { Text(tr(R.string.edit_routing_and_dns)) }
                } else {
                    TextButton({ deleteImpact = null }) { Text(tr(R.string.ok)) }
                }
            },
            dismissButton = { TextButton({ deleteImpact = null }) { Text(tr(R.string.close)) } },
        )
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text(tr(R.string.policy_delete_group_confirm_title)) },
            text = { Text(tr(R.string.policy_delete_group_confirm_body, draft.name)) },
            confirmButton = {
                TextButton(
                    {
                        confirmDelete = false
                        val args = obj("id" to draft.id, "expectedRevision" to revisionToSave())
                        activity.run("deletePolicyGroup", args) { done() }
                    },
                    Modifier.testTag("policy-group-delete-confirm"),
                    colors = ButtonDefaults.textButtonColors(contentColor = scheme.error),
                ) { Text(tr(R.string.delete)) }
            },
            dismissButton = { TextButton({ confirmDelete = false }) { Text(tr(R.string.cancel)) } },
        )
    }

    leaving?.let { move ->
        AlertDialog(
            onDismissRequest = { leaving = null },
            title = { Text(tr(R.string.discard_routing_changes)) },
            text = { Text(tr(R.string.discard_routing_changes_message, draft.name.ifBlank { tr(R.string.policy_target_group) })) },
            confirmButton = {
                TextButton(
                    { leaving = null; activity.interaction.leaveSave = null; activity.interaction.leave = move },
                    colors = ButtonDefaults.textButtonColors(contentColor = scheme.error),
                ) { Text(tr(R.string.discard)) }
            },
            dismissButton = { TextButton({ leaving = null }) { Text(tr(R.string.keep_editing)) } },
        )
    }
}

/** Repair screen handling pending identity confirmations, unavailable rule targets, and blocked/empty groups. */
@Composable fun PolicyRepairScreen(
    catalog: Catalog,
    state: AppState,
    busy: Boolean,
    activity: MainActivity,
    navigate: (String, String) -> Unit,
) {
    val items = remember(catalog) { PolicyEditingSupport.collectRepairItems(catalog) }
    var replacingIdentity by remember { mutableStateOf<Pair<PolicyRepairItem.PendingIdentity, Long>?>(null) }
    var replacingRule by remember { mutableStateOf<Pair<PolicyRepairItem.UnavailableRule, Long>?>(null) }

    SettingsColumn(Modifier.testTag("policy-repair-screen")) {
        if (state.usingPreviousConfig) {
            Column(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Palette.warningBackground.current).padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text(tr(R.string.policy_using_previous_configuration), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, color = Palette.warning.current)
                Text(tr(R.string.policy_previous_config_detail), style = MaterialTheme.typography.bodyMedium, color = Palette.warning.current)
            }
        }
        if (items.isEmpty()) {
            SettingsGroup {
                SettingsTile(tr(R.string.policy_all_repaired), tr(R.string.policy_all_repaired_detail), icon = "check", iconColor = Palette.good.current)
            }
            return@SettingsColumn
        }

        val identities = items.filterIsInstance<PolicyRepairItem.PendingIdentity>()
        if (identities.isNotEmpty()) {
            SettingsGroup(tr(R.string.policy_confirm_server_change)) {
                identities.forEachIndexed { idx, item ->
                    SettingsTile(
                        title = "${item.originalLabel} → ${item.candidateLabel}",
                        summary = listOfNotNull(item.locationLabel.takeIf(String::isNotEmpty), policyIdentityReasonText(item.reason)).joinToString(" · "),
                        icon = "shield",
                        iconColor = Palette.warning.current,
                        modifier = Modifier.testTag("policy-repair-identity:$idx"),
                        below = {
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                TextButton({
                                    val confirmation = PolicyEditingSupport.buildIdentityConfirmation(item, catalog.revision, obj("kind" to "acceptCandidate"))
                                    activity.run("confirmPolicyTarget", obj("confirmation" to confirmation, "expectedRevision" to catalog.revision))
                                }, Modifier.testTag("policy-repair-accept:$idx"), enabled = !busy) { Text(tr(R.string.policy_confirm_server_change)) }
                                TextButton({ replacingIdentity = item to catalog.revision }, Modifier.testTag("policy-repair-replace-id:$idx"), enabled = !busy) { Text(tr(R.string.policy_choose_replacement)) }
                                TextButton({
                                    val confirmation = PolicyEditingSupport.buildIdentityConfirmation(item, catalog.revision, obj("kind" to "block"))
                                    activity.run("confirmPolicyTarget", obj("confirmation" to confirmation, "expectedRevision" to catalog.revision))
                                }, enabled = !busy, colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text(tr(R.string.rule_group_block)) }
                            }
                        },
                    )
                }
            }
        }

        val unavailableRules = items.filterIsInstance<PolicyRepairItem.UnavailableRule>()
        if (unavailableRules.isNotEmpty()) {
            SettingsGroup(tr(R.string.policy_unavailable_rules)) {
                unavailableRules.forEachIndexed { idx, item ->
                    SettingsTile(
                        title = item.ruleLabel,
                        summary = "${item.profileName} · ${tr(R.string.policy_traffic_is_blocked)} · ${policyUnavailableReasonText(item.reason)}",
                        icon = "block",
                        iconColor = Palette.danger.current,
                        modifier = Modifier.testTag("policy-repair-rule:$idx"),
                        below = {
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                TextButton({ replacingRule = item to catalog.revision }, Modifier.testTag("policy-repair-rule-replace:$idx"), enabled = !busy) { Text(tr(R.string.policy_choose_replacement)) }
                                TextButton({
                                    val route = catalog.routes.firstOrNull { it.string("id") == item.profileId } ?: return@TextButton
                                    val nextPolicy = PolicyEditingSupport.repairUnavailableRulePolicy(route, item, PolicyDestination.Block)
                                    activity.run("updateRoutingPolicy", obj("id" to item.profileId, "policy" to nextPolicy, "expectedRevision" to catalog.revision))
                                }, enabled = !busy, colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text(tr(R.string.rule_group_block)) }
                            }
                        },
                    )
                }
            }
        }

        val blockedGroups = items.filterIsInstance<PolicyRepairItem.BlockedGroup>()
        if (blockedGroups.isNotEmpty()) {
            SettingsGroup(tr(R.string.policy_server_groups)) {
                blockedGroups.forEach { item ->
                    SettingsTile(
                        title = item.groupName,
                        summary = listOfNotNull(
                            policyStrategyName(item.strategy),
                            tr(R.string.policy_no_available_servers),
                            tr(R.string.policy_traffic_is_blocked),
                        ).joinToString(" · "),
                        icon = "routing",
                        iconColor = Palette.danger.current,
                        modifier = Modifier.testTag("policy-repair-group:${item.groupId}"),
                        trailing = { TextButton({ navigate("policyGroup", item.groupId) }, enabled = !busy) { Text(tr(R.string.policy_choose_replacement)) } },
                    )
                }
            }
        }
    }

    replacingIdentity?.let { (item, expectedRev) ->
        PolicyServerPickerSheet(
            catalog = catalog,
            title = tr(R.string.policy_choose_replacement),
            busy = busy,
            onDismiss = { replacingIdentity = null },
            onPick = { sid, nid ->
                replacingIdentity = null
                val confirmation = PolicyEditingSupport.buildIdentityConfirmation(
                    item, expectedRev, obj("kind" to "replaceWith", "server" to obj("subscriptionId" to sid, "nodeId" to nid)),
                )
                activity.run("confirmPolicyTarget", obj("confirmation" to confirmation, "expectedRevision" to expectedRev))
            },
        )
    }

    replacingRule?.let { (item, expectedRev) ->
        PolicyDestinationPickerSheet(
            catalog = catalog,
            title = tr(R.string.policy_choose_replacement),
            current = null,
            busy = busy,
            onDismiss = { replacingRule = null },
            onPick = { dest ->
                replacingRule = null
                val route = catalog.routes.firstOrNull { it.string("id") == item.profileId } ?: return@PolicyDestinationPickerSheet
                val nextPolicy = PolicyEditingSupport.repairUnavailableRulePolicy(route, item, dest)
                activity.run("updateRoutingPolicy", obj("id" to item.profileId, "policy" to nextPolicy, "expectedRevision" to expectedRev))
            },
            onManageGroups = { navigate("policyGroups", "") },
        )
    }
}

/** Pre-deletion cross-source impact confirmation dialog using Rust `routingPolicyImpact`. */
@Composable fun PolicyImpactDialog(
    catalog: Catalog,
    title: String,
    baseMessage: String,
    confirmLabel: String,
    destructive: Boolean,
    mutations: List<JSONObject>,
    excludedRefs: Set<Pair<String, String>>,
    busy: Boolean,
    activity: MainActivity,
    onDismiss: () -> Unit,
    onProceed: (resolution: String?, replacement: JSONObject?) -> Unit,
) {
    var report by remember { mutableStateOf<PolicyEditingSupport.ImpactSummary?>(null) }
    var loadFailed by remember { mutableStateOf(false) }
    var pickingReplacement by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(mutations.toString()) {
        if (!catalog.hasPolicyState) {
            report = PolicyEditingSupport.ImpactSummary(false, false, null, emptyList(), emptyList(), emptyList(), emptyList())
            return@LaunchedEffect
        }
        val res = withContext(Dispatchers.IO) {
            runCatching { activity.repository.execute("routingPolicyImpact", obj("mutations" to JSONArray(mutations))) }.getOrNull()
        }
        if (res != null) report = PolicyEditingSupport.parseImpactReport(res) else loadFailed = true
    }

    if (pickingReplacement) {
        PolicyServerPickerSheet(
            catalog = catalog,
            title = tr(R.string.policy_choose_replacement),
            excludeRefs = excludedRefs,
            busy = busy,
            onDismiss = { pickingReplacement = false },
            onPick = { sid, nid ->
                pickingReplacement = false
                onProceed("replace", obj("subscriptionId" to sid, "nodeId" to nid))
            },
        )
        return
    }

    val impact = report
    val routesById = remember(catalog) { catalog.routes.associateBy { it.string("id") } }
    val groupsById = remember(catalog) { catalog.policyGroups.associateBy { it.string("id") } }
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag("policy-impact-dialog"),
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(baseMessage)
                when {
                    loadFailed -> Text(tr(R.string.could_not_load_try_again), color = MaterialTheme.colorScheme.error)
                    impact == null -> LinearProgressIndicator(Modifier.fillMaxWidth())
                    impact.hasImpact -> {
                        if (impact.affectedProfiles.isNotEmpty()) {
                            Text(
                                trPlural(R.plurals.policy_impact_profiles, impact.affectedProfiles.size, impact.affectedProfiles.size, impact.totalAffectedRules),
                                fontWeight = FontWeight.SemiBold,
                                color = Palette.warning.current,
                            )
                            impact.affectedProfiles.take(6).forEach { p ->
                                val pname = routesById[p.string("profileId")]?.string("name") ?: p.string("profileId")
                                val rcount = p.objects("affectedRules").size
                                Text("• $pname" + if (rcount > 0) " (${trPlural(R.plurals.profile_rule_count, rcount, rcount)})" else "",
                                    style = MaterialTheme.typography.bodySmall)
                            }
                        }
                        if (impact.affectedGroups.isNotEmpty()) {
                            Text(
                                trPlural(R.plurals.policy_impact_groups, impact.affectedGroups.size, impact.affectedGroups.size),
                                fontWeight = FontWeight.SemiBold,
                                color = Palette.warning.current,
                            )
                            impact.affectedGroups.take(6).forEach { g ->
                                val gname = groupsById[g.string("groupId")]?.string("name") ?: g.string("groupId")
                                val note = if (g.optBoolean("wouldBlockGroup")) tr(R.string.policy_traffic_is_blocked) else tr(R.string.policy_group_continues_remaining)
                                Text("• $gname — $note", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                        if (impact.requiresResolution) {
                            Text(tr(R.string.policy_impact_choose_resolution), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        },
        confirmButton = {
            if (impact != null && !loadFailed) {
                if (impact.requiresResolution) {
                    Column(horizontalAlignment = Alignment.End) {
                        TextButton({ pickingReplacement = true }, Modifier.testTag("policy-impact-replace"), enabled = !busy) {
                            Text(tr(R.string.policy_choose_replacement))
                        }
                        TextButton(
                            { onProceed("block", null) },
                            Modifier.testTag("policy-impact-block"),
                            enabled = !busy,
                            colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                        ) { Text(tr(R.string.policy_block_affected_rules)) }
                    }
                } else {
                    TextButton(
                        { onProceed(null, null) },
                        Modifier.testTag("policy-impact-confirm"),
                        enabled = !busy,
                        colors = if (destructive) ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error) else ButtonDefaults.textButtonColors(),
                    ) { Text(confirmLabel) }
                }
            }
        },
        dismissButton = { TextButton(onDismiss) { Text(tr(R.string.cancel)) } },
    )
}

/** Safe public routing profile export flow backed exclusively by Rust `exportRoutingProfile` (Plan §3.3). */
@Composable fun SafeRoutingExportDialog(
    routeId: String,
    action: String, // "share", "save", "copy", "qr"
    busy: Boolean,
    activity: MainActivity,
    onDismiss: () -> Unit,
) {
    var preview by remember(routeId) { mutableStateOf<PolicyEditingSupport.SafeExportPreview?>(null) }
    var loadError by remember(routeId) { mutableStateOf<String?>(null) }
    var acceptedLoss by rememberSaveable(routeId) { mutableStateOf(false) }
    var allowSnapshot by rememberSaveable(routeId) { mutableStateOf(false) }
    var exporting by remember { mutableStateOf(false) }

    fun deliver(content: String, png: String) {
        when (action) {
            "save" -> activity.save(content, "elarni-routing.json")
            "copy" -> { activity.copy(content); activity.interaction.notice = tr(R.string.policy_export_copied) }
            "qr" -> {
                if (png.isNotEmpty()) activity.interaction.share = obj("text" to content, "png" to png, "kind" to "routing")
                else activity.shareText(content)
            }
            else -> activity.shareText(content)
        }
        onDismiss()
    }

    fun runExport(acceptLoss: Boolean, acceptSnapshot: Boolean) {
        exporting = true
        activity.run(
            "exportRoutingProfile",
            obj(
                "id" to routeId,
                "mode" to "export",
                "format" to "json",
                "acceptLoss" to acceptLoss,
                "allowManagedSnapshot" to acceptSnapshot,
                "includeQR" to (action == "qr"),
            ),
            failed = { exporting = false; loadError = errorMessage(it?.code ?: PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE) },
        ) { reply ->
            exporting = false
            val content = reply.optJSONObject("exported")?.string("content").orEmpty()
            if (reply.string("status") == "exported" && content.isNotEmpty()) {
                deliver(content, reply.string("png"))
            } else {
                preview = PolicyEditingSupport.parseExportPreview(reply)
            }
        }
    }

    LaunchedEffect(routeId, action) {
        val reply = withContext(Dispatchers.IO) {
            runCatching {
                activity.repository.execute("exportRoutingProfile", obj("id" to routeId, "mode" to "preview", "format" to "json"))
            }
        }
        reply.onFailure { err ->
            loadError = errorMessage((err as? AppFailure)?.code ?: PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE)
        }.onSuccess { json ->
            val parsed = PolicyEditingSupport.parseExportPreview(json)
            if (parsed.representable && !parsed.requiresLossConsent && !parsed.requiresManagedSnapshotConsent) {
                runExport(acceptLoss = false, acceptSnapshot = false)
            } else {
                preview = parsed
            }
        }
    }

    val p = preview
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag("policy-safe-export-dialog"),
        title = { Text(tr(R.string.policy_safe_export_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                when {
                    loadError != null -> Text(loadError!!, color = MaterialTheme.colorScheme.error)
                    p == null -> LinearProgressIndicator(Modifier.fillMaxWidth())
                    !p.representable -> {
                        Text(policyExportRefusalText(p.refusalReason), color = Palette.danger.current)
                    }
                    else -> {
                        if (p.requiresLossConsent) {
                            Text(tr(R.string.policy_safe_export_downgrade_intro))
                        }
                        if (p.totalDowngradedRules > 0) {
                            Text(
                                trPlural(R.plurals.policy_safe_export_downgraded_rules, p.totalDowngradedRules, p.totalDowngradedRules),
                                fontWeight = FontWeight.SemiBold,
                                color = Palette.warning.current,
                            )
                        }
                        if (p.strippedSystemDnsDomains > 0) {
                            Text(tr(R.string.policy_safe_export_system_dns_stripped), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if (p.requiresManagedSnapshotConsent) {
                            Row(
                                Modifier.fillMaxWidth().testTag("policy-safe-export-snapshot-row")
                                    .toggleable(allowSnapshot, role = Role.Checkbox) { allowSnapshot = it }.padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Checkbox(allowSnapshot, null)
                                Text(tr(R.string.policy_safe_export_allow_snapshot), style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                        if (p.requiresLossConsent) {
                            Row(
                                Modifier.fillMaxWidth().testTag("policy-safe-export-accept-row")
                                    .toggleable(acceptedLoss, role = Role.Checkbox) { acceptedLoss = it }.padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Checkbox(acceptedLoss, null)
                                Text(tr(R.string.policy_safe_export_accept_checkbox), style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            if (p != null && p.representable && loadError == null) {
                val ready = (!p.requiresLossConsent || acceptedLoss) && (!p.requiresManagedSnapshotConsent || allowSnapshot) && !busy && !exporting
                TextButton({ runExport(acceptLoss = p.requiresLossConsent && acceptedLoss, acceptSnapshot = p.requiresManagedSnapshotConsent && allowSnapshot) }, Modifier.testTag("policy-safe-export-confirm"), enabled = ready) {
                    Text(tr(R.string.policy_safe_export_continue))
                }
            }
        },
        dismissButton = { TextButton(onDismiss) { Text(if (p != null && !p.representable) tr(R.string.close) else tr(R.string.cancel)) } },
    )
}
