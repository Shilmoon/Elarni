package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class PolicyEditingTest {
    private val installId = "b".repeat(64)

    private fun xrayNode(
        id: String,
        name: String = "Server $id",
        host: String = "$id.example",
        port: Int = 443,
        chained: Boolean = false,
        ech: Boolean = false,
        splitHttp: Boolean = false,
        freedomFirst: Boolean = false,
        multiClientRouted: Boolean = false,
        groups: JSONArray? = null,
    ): JSONObject {
        val outbound = obj(
            "tag" to "proxy",
            "protocol" to if (freedomFirst) "freedom" else "vless",
            "settings" to obj("address" to host, "port" to port),
        )
        if (chained) outbound.put("streamSettings", obj("sockopt" to obj("dialerProxy" to "hop")))
        if (ech) outbound.put("streamSettings", obj("tlsSettings" to obj("echConfigList" to "abc", "echSockopt" to obj("dialerProxy" to "hop"))))
        if (splitHttp) outbound.put("streamSettings", obj("network" to "xhttp", "xhttpSettings" to obj("extra" to obj("downloadSettings" to obj("sockopt" to obj("dialerProxy" to "hop"))))))
        val outbounds = mutableListOf(outbound)
        val cfg = obj("outbounds" to JSONArray(outbounds))
        if (multiClientRouted) {
            outbounds += obj("tag" to "alt", "protocol" to "vmess", "settings" to obj("address" to "alt.example", "port" to 443))
            cfg.put("outbounds", JSONArray(outbounds))
            cfg.put("routing", obj("rules" to JSONArray(listOf(obj("type" to "field", "outboundTag" to "alt")))))
        }
        if (groups != null) cfg.put("elarniGroups", groups)
        return obj("id" to id, "name" to name, "format" to "xrayProfile", "config" to cfg, "configurationRevision" to "rev-$id")
    }

    private fun sampleCatalog(
        sources: List<JSONObject>,
        routes: List<JSONObject> = emptyList(),
        groups: List<JSONObject> = emptyList(),
        bindings: List<JSONObject> = emptyList(),
        version: Int = 2,
        revision: Long = 3L,
    ): Catalog = Catalog(obj(
        "version" to version,
        "revision" to revision,
        "installationID" to installId,
        "subscriptions" to JSONArray(sources),
        "profiles" to JSONArray(routes),
        "assignments" to JSONObject(),
        "settings" to JSONObject(),
        "policyGroups" to JSONArray(groups),
        "policyBindings" to JSONArray(bindings),
    )).apply { testReleaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS }

    private fun mockDomain(op: String, req: JSONObject): JSONObject = when (op) {
        "decodeRouting" -> obj("import" to obj("profile" to JSONObject(req.getString("content"))))
        "catalogIdentity" -> obj("identity" to Catalog.canonical(req))
        "mergeManagedRouting" -> obj("routeModel" to obj("rules" to JSONArray()))
        "routingPolicyBudget" -> obj("admitted" to true, "policyVersion" to 1)
        "routingPolicyImpact" -> {
            val mut = req.getJSONObject("mutation")
            val kind = mut.string("kind")
            val srv = mut.optJSONObject("server")
            obj(
                "policyVersion" to 1,
                "revision" to req.optLong("revision"),
                "hasImpact" to true,
                "requiresResolution" to true,
                "affectedProfiles" to JSONArray(listOf(obj(
                    "profileId" to "r1",
                    "isProviderOriginal" to false,
                    "affectedRules" to JSONArray(listOf(obj("ruleKind" to "custom", "ruleId" to "c-${srv?.string("nodeId") ?: kind}", "position" to 1))),
                ))),
                "affectedGroups" to JSONArray(listOf(obj(
                    "groupId" to "g1",
                    "affectedMemberIds" to JSONArray(listOf("m-${srv?.string("nodeId") ?: kind}")),
                    "selectedMemberAffected" to (srv?.string("nodeId") == "n1"),
                    "wouldBlockGroup" to (srv?.string("nodeId") == "n2"),
                ))),
                "affectedPerApp" to JSONArray(),
                "affectedAssignments" to JSONArray(),
            )
        }
        "exportRoutingProfile" -> {
            val mode = req.string("mode")
            val acceptLoss = req.optBoolean("acceptLoss")
            val loss = obj(
                "hasLoss" to true, "downgradedServerRules" to 1, "downgradedGroupRules" to 0,
                "downgradedUnavailableRules" to 0, "downgradedManagedRules" to 0, "snapshottedManagedSources" to 0,
                "strippedSystemDnsDomains" to 0, "strippedUnknownFields" to 0,
                "requiresLossConsent" to true, "requiresManagedSnapshotConsent" to false,
            )
            if (mode == "preview" || !acceptLoss) {
                obj("policyVersion" to 1, "mode" to mode, "status" to "needsConsent", "representable" to true, "loss" to loss)
            } else {
                val safeJson = obj("Name" to "Safe", "RouteOrder" to "block-proxy-direct", "BlockSites" to JSONArray(listOf("domain:example.com"))).toString()
                obj("policyVersion" to 1, "mode" to "export", "status" to "exported", "representable" to true, "loss" to loss,
                    "exported" to obj("format" to "json", "content" to safeJson, "byteLen" to safeJson.length))
            }
        }
        else -> throw AssertionError("Unexpected domain op: $op")
    }

    @Test fun serverPickerDisambiguatesDuplicatesAndDisablesIneligibleNodes() {
        val cycleGroups = JSONArray(listOf(
            obj("name" to "A", "type" to "select", "options" to JSONArray(listOf("B"))),
            obj("name" to "B", "type" to "select", "options" to JSONArray(listOf("A"))),
        ))
        val autoGroups = JSONArray(listOf(obj("name" to "Auto", "type" to "url-test", "options" to JSONArray(listOf("p1")))))
        val cat = sampleCatalog(sources = listOf(
            obj(
                "id" to "sub-1", "name" to "Alpha Sub", "url" to "https://a.example/sub", "status" to "ready",
                "nodes" to JSONArray(listOf(
                    xrayNode("n1", name = "Tokyo", host = "198.51.100.1", port = 443),
                    xrayNode("n2", name = "Tokyo", host = "198.51.100.2", port = 443),
                    xrayNode("n3", name = "Tokyo", host = "198.51.100.2", port = 443),
                    xrayNode("ch1", name = "Chained", chained = true),
                    xrayNode("ch2", name = "ECH Chain", ech = true),
                    xrayNode("ch3", name = "XHTTP Chain", splitHttp = true),
                    xrayNode("amb1", name = "Freedom", freedomFirst = true),
                    xrayNode("amb2", name = "MultiClient", multiClientRouted = true),
                    xrayNode("cyc", name = "Cyclic", groups = cycleGroups),
                    xrayNode("auto", name = "AutoGroup", groups = autoGroups),
                    obj("id" to "tg", "name" to "Telegram Proxy", "format" to "telegramProxy", "config" to JSONObject()),
                )),
                "hiddenNodes" to JSONArray(listOf(xrayNode("hid", name = "Hidden Node"))),
            ),
            obj(
                "id" to "sub-2", "name" to "Beta Sub", "status" to "ready",
                "nodes" to JSONArray(listOf(xrayNode("b1", name = "Tokyo", host = "203.0.113.5", port = 8443))),
            ),
        ))

        val candidates = PolicyPickerHelper.serverCandidates(cat, includeHidden = true)
        val byId = candidates.associateBy { it.subscriptionId to it.nodeId }

        assertTrue(byId.getValue("sub-1" to "n1").eligible)
        assertTrue(byId.getValue("sub-2" to "b1").eligible)
        assertEquals("Tokyo (Alpha Sub, VLESS 198.51.100.1:443)", byId.getValue("sub-1" to "n1").displayLabel)
        assertEquals("Tokyo (Alpha Sub, VLESS 198.51.100.2:443, #1)", byId.getValue("sub-1" to "n2").displayLabel)
        assertEquals("Tokyo (Alpha Sub, VLESS 198.51.100.2:443, #2)", byId.getValue("sub-1" to "n3").displayLabel)
        assertEquals("Tokyo (Beta Sub)", byId.getValue("sub-2" to "b1").displayLabel)

        assertEquals("chained", byId.getValue("sub-1" to "ch1").ineligibleReason)
        assertEquals("chained", byId.getValue("sub-1" to "ch2").ineligibleReason)
        assertEquals("chained", byId.getValue("sub-1" to "ch3").ineligibleReason)
        assertEquals("ambiguous", byId.getValue("sub-1" to "amb1").ineligibleReason)
        assertEquals("ambiguous", byId.getValue("sub-1" to "amb2").ineligibleReason)
        assertEquals("cycle", byId.getValue("sub-1" to "cyc").ineligibleReason)
        assertEquals("unsupported", byId.getValue("sub-1" to "auto").ineligibleReason)
        assertEquals("unsupported", byId.getValue("sub-1" to "tg").ineligibleReason)
        assertEquals("hidden", byId.getValue("sub-1" to "hid").ineligibleReason)
        listOf("ch1", "ch2", "ch3", "amb1", "amb2", "cyc", "auto", "tg", "hid").forEach { nid ->
            assertFalse("Expected $nid ineligible", byId.getValue("sub-1" to nid).eligible)
        }

        val betaOnly = PolicyPickerHelper.filterCandidates(candidates, "beta")
        assertEquals(listOf("b1"), betaOnly.map { it.nodeId })
        val epMatch = PolicyPickerHelper.filterCandidates(candidates, "198.51.100.1")
        assertEquals(listOf("n1"), epMatch.map { it.nodeId })
    }

    @Test fun policyGroupDraftCrudStrategiesStableIdsDuplicatesUtf8CapAndRotationRoundTrip() {
        var draft = PolicyGroupDraft.create(id = "grp-1")
        assertEquals("name_empty", draft.validationErrorCode())

        draft = draft.rename("Bad\nName")
        assertEquals("control", draft.nameErrorCode())

        // 64 Cyrillic 2-byte chars = 128 UTF-8 bytes (valid); 65 chars = 130 UTF-8 bytes (too_long).
        val maxCyrillic = "Я".repeat(64)
        assertEquals(128, maxCyrillic.toByteArray(Charsets.UTF_8).size)
        assertNull(draft.rename(maxCyrillic).nameErrorCode())
        assertEquals("too_long", draft.rename(maxCyrillic + "Я").nameErrorCode())

        draft = draft.rename("Streaming")
        assertEquals(PolicyRouting.ERR_GROUP_EMPTY, draft.validationErrorCode())

        draft = draft.addMember("sub-1", "n1", memberId = "m1")!!
        assertEquals("m1", draft.selectedMemberId)
        assertNull(draft.validationErrorCode())
        // Duplicate server ref is rejected.
        assertNull(draft.addMember("sub-1", "n1", memberId = "m-dup"))

        draft = draft.addMember("sub-2", "b1", memberId = "m2")!!
        assertEquals(listOf("m1", "m2"), draft.members.map { it.id })
        assertEquals("m1", draft.selectedMemberId)

        // Reordering preserves stable member IDs and selection.
        draft = draft.moveMember(1, -1)
        assertEquals(listOf("m2", "m1"), draft.members.map { it.id })
        assertEquals("m1", draft.selectedMemberId)

        // Strategy transition select -> fallback -> url-test -> select.
        val fallback = draft.setStrategy("fallback")
        assertEquals("fallback", fallback.strategy)
        assertNull(fallback.selectedMemberId)
        assertFalse(fallback.toJson().has("selectedMemberId"))
        assertNull(fallback.validationErrorCode())

        val urlTest = fallback.setStrategy("url-test")
        assertEquals("url-test", urlTest.strategy)
        assertNull(urlTest.selectedMemberId)
        assertFalse(urlTest.toJson().has("selectedMemberId"))

        val backToSelect = urlTest.setStrategy("select")
        assertEquals("m2", backToSelect.selectedMemberId)
        assertEquals("m2", backToSelect.toJson().string("selectedMemberId"))

        // Replace member keeps stable ID and position, and rejects duplicate target.
        assertNull(backToSelect.replaceMember("m2", "sub-1", "n1"))
        val replaced = backToSelect.replaceMember("m2", "sub-2", "b2")!!
        assertEquals(listOf("m2", "m1"), replaced.members.map { it.id })
        assertEquals("sub-2" to "b2", replaced.members.first().ref)

        // Removing selected member shifts selection to remaining member; removing last triggers empty error.
        val oneLeft = replaced.removeMember("m2")
        assertEquals("m1", oneLeft.selectedMemberId)
        val empty = oneLeft.removeMember("m1")
        assertEquals(PolicyRouting.ERR_GROUP_EMPTY, empty.validationErrorCode())

        // Rotation / state-restore round-trip preserves exact state.
        val restored = PolicyGroupDraft.decode(replaced.encode())
        assertEquals(replaced, restored)

        // Linked profiles counts both enabled and disabled profiles referencing the group.
        val rEnabled = obj("id" to "r1", "name" to "Enabled", "enabled" to true,
            "policy" to obj("version" to 1, "rules" to JSONArray(listOf(
                obj("kind" to "custom", "id" to "c1", "domains" to JSONArray(listOf("domain:a.test")), "target" to obj("kind" to "group", "groupId" to "grp-1")),
            ))))
        val rDisabled = obj("id" to "r2", "name" to "Disabled", "enabled" to false,
            "policy" to obj("version" to 1, "rules" to JSONArray(listOf(
                obj("kind" to "custom", "id" to "c2", "domains" to JSONArray(listOf("domain:b.test")), "target" to obj("kind" to "group", "groupId" to "grp-1")),
            ))))
        val rOther = obj("id" to "r3", "name" to "Other", "enabled" to true)
        val cat = sampleCatalog(sources = emptyList(), routes = listOf(rEnabled, rDisabled, rOther))
        assertEquals(listOf("r1", "r2"), PolicyGroupDraft.linkedProfiles(cat, "grp-1").map { it.string("id") })
    }

    @Test fun repairFlowsIdentityConfirmationImpactAndSafeExportParsing() {
        val route = obj(
            "id" to "r1", "name" to "Streaming", "enabled" to true,
            "profile" to obj("Name" to "Streaming", "ManagedSources" to JSONArray(listOf(obj("id" to "ms1", "url" to "https://lists.example/a.txt", "destination" to "block")))),
            "policy" to obj("version" to 1, "rules" to JSONArray(listOf(
                obj("kind" to "builtin", "action" to "block"),
                obj("kind" to "custom", "id" to "c1", "domains" to JSONArray(listOf("domain:stream.test")), "target" to obj("kind" to "unavailable", "reason" to "identityChanged")),
                obj("kind" to "managed", "sourceId" to "ms1", "target" to obj("kind" to "unavailable", "reason" to "missing")),
                obj("kind" to "builtin", "action" to "proxy"),
                obj("kind" to "builtin", "action" to "direct"),
            ))),
        )
        val blockedGroup = obj("id" to "g1", "name" to "Video", "strategy" to "select", "members" to JSONArray(), "blockedReason" to "missing")
        val pendingBinding = obj(
            "locator" to obj("kind" to "customRule", "profileId" to "r1", "ruleId" to "c1"),
            "evidence" to obj("server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1"), "label" to "Old Tokyo"),
            "pending" to obj(
                "candidateServer" to obj("subscriptionId" to "sub-1", "nodeId" to "n2"),
                "candidateLabel" to "New Tokyo",
                "candidateIdentityDigest" to "sha256-abc",
                "reason" to "weakMatchTransportAndName",
            ),
        )
        val cat = sampleCatalog(
            sources = listOf(obj("id" to "sub-1", "name" to "Sub 1", "nodes" to JSONArray(listOf(xrayNode("n2", name = "New Tokyo"))))),
            routes = listOf(route),
            groups = listOf(blockedGroup),
            bindings = listOf(pendingBinding),
            revision = 7L,
        )

        val items = PolicyEditingSupport.collectRepairItems(cat)
        assertEquals(1, items.filterIsInstance<PolicyRepairItem.PendingIdentity>().size)
        assertEquals(2, items.filterIsInstance<PolicyRepairItem.UnavailableRule>().size)
        assertEquals(1, items.filterIsInstance<PolicyRepairItem.BlockedGroup>().size)

        val pending = items.filterIsInstance<PolicyRepairItem.PendingIdentity>().single()
        val confirm = PolicyEditingSupport.buildIdentityConfirmation(pending, 7L, obj("kind" to "acceptCandidate"))
        assertEquals(7L, confirm.getLong("expectedRevision"))
        assertEquals("sha256-abc", confirm.string("candidateIdentityDigest"))
        assertEquals("acceptCandidate", confirm.getJSONObject("decision").string("kind"))

        val unavailCustom = items.filterIsInstance<PolicyRepairItem.UnavailableRule>().first { it.ruleKind == "custom" }
        assertThrows(AppFailure::class.java) {
            PolicyEditingSupport.repairUnavailableRulePolicy(route, unavailCustom, PolicyDestination.Unavailable("missing"))
        }
        val repaired = PolicyEditingSupport.repairUnavailableRulePolicy(route, unavailCustom, PolicyDestination.Server("sub-1", "n2"))
        val repairedTarget = repaired.objects("rules").first { it.string("id") == "c1" }.getJSONObject("target")
        assertEquals("server", repairedTarget.string("kind"))
        assertEquals("n2", repairedTarget.getJSONObject("server").string("nodeId"))

        // Safe export preview + non-representable refusal parsing (managed count is a subset; never double-counted).
        val lossPreview = PolicyEditingSupport.parseExportPreview(obj(
            "status" to "needsConsent", "representable" to true,
            "loss" to obj("hasLoss" to true, "downgradedServerRules" to 2, "downgradedGroupRules" to 1,
                "downgradedUnavailableRules" to 1, "downgradedManagedRules" to 2, "requiresLossConsent" to true, "requiresManagedSnapshotConsent" to true),
        ))
        assertTrue(lossPreview.representable && lossPreview.requiresLossConsent && lossPreview.requiresManagedSnapshotConsent)
        assertEquals(4, lossPreview.totalDowngradedRules)

        val singleManagedPreview = PolicyEditingSupport.parseExportPreview(obj(
            "status" to "needsConsent", "representable" to true,
            "loss" to obj("hasLoss" to true, "downgradedServerRules" to 1, "downgradedGroupRules" to 0,
                "downgradedUnavailableRules" to 0, "downgradedManagedRules" to 1, "requiresLossConsent" to true, "requiresManagedSnapshotConsent" to false),
        ))
        assertEquals(1, singleManagedPreview.totalDowngradedRules)

        // A list snapshot alone asks only for the snapshot, not for accepting a loss.
        val snapshotOnly = PolicyEditingSupport.parseExportPreview(obj(
            "status" to "needsConsent", "representable" to true,
            "loss" to obj("hasLoss" to true, "snapshottedManagedSources" to 1, "requiresLossConsent" to false, "requiresManagedSnapshotConsent" to true),
        ))
        assertTrue(snapshotOnly.requiresManagedSnapshotConsent && !snapshotOnly.requiresLossConsent)

        val refused = PolicyEditingSupport.parseExportPreview(obj(
            "status" to "refused", "representable" to false,
            "refusalCode" to PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE, "refusalReason" to "unsafeRuleOrdering",
        ))
        assertFalse(refused.representable)
        assertEquals(PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE, refused.refusalCode)
        assertEquals("unsafeRuleOrdering", refused.refusalReason)
    }

    @Test fun repositorySaveRoutingWithPolicyPreservesVerifiedManagedListsAndSafeExportQr() {
        val managed = obj("id" to "ms1", "url" to "https://lists.example/domains.txt", "destination" to "block", "matchMode" to "subdomains")
        val profile = obj("Name" to "Managed", "RouteOrder" to "block-proxy-direct", "ManagedSources" to JSONArray(listOf(managed)))
        val route = obj(
            "id" to "r1", "name" to "Managed", "enabled" to true, "edited" to false,
            "profile" to profile, "original" to profile.copy(),
            "lists" to obj("ms1" to JSONArray(listOf("domain:verified.example"))),
            "listRevisions" to obj("ms1" to obj("digest" to "sha256-keep-me", "count" to 1)),
            "assetRevision" to "asset-rev-1",
            "nextManagedRefreshAt" to 999999L,
            "routeModel" to obj("rules" to JSONArray()),
        )
        val cat = sampleCatalog(
            sources = listOf(obj("id" to "sub-1", "name" to "Sub 1", "nodes" to JSONArray(listOf(xrayNode("n1"), xrayNode("n2"))))),
            routes = listOf(route),
            version = 1,
            revision = 0L,
        )
        val policy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "managed", "sourceId" to "ms1", "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1"))),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))

        // Pure target-only edit preserves verified managed list contents, digest, assetRevision, and refresh timestamp.
        val savedId = Repository.saveRoutingWithPolicy(cat, "r1", profile.toString(), policy, domain = ::mockDomain)
        assertEquals("r1", savedId)
        val stored = cat.route("r1")
        assertEquals(listOf("domain:verified.example"), stored.getJSONObject("lists").strings("ms1"))
        assertEquals("sha256-keep-me", stored.getJSONObject("listRevisions").getJSONObject("ms1").string("digest"))
        assertEquals("asset-rev-1", stored.string("assetRevision"))
        assertEquals(999999L, stored.getLong("nextManagedRefreshAt"))
        assertEquals("n1", stored.getJSONObject("policy").objects("rules")[1].getJSONObject("target").getJSONObject("server").string("nodeId"))

        // Batch impact aggregates multiple mutations cleanly.
        val batch = Repository.routingPolicyImpactBatch(
            cat,
            listOf(
                obj("kind" to "deleteServer", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1")),
                obj("kind" to "deleteServer", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n2")),
            ),
            domain = ::mockDomain,
        )
        val summary = PolicyEditingSupport.parseImpactReport(batch)
        assertTrue(summary.hasImpact && summary.requiresResolution)
        assertEquals(2, summary.totalAffectedRules)
        assertTrue(summary.affectedGroups.single().optBoolean("wouldBlockGroup"))
        assertTrue(summary.affectedGroups.single().optBoolean("selectedMemberAffected"))

        // Safe export preview never generates QR; confirmed export generates QR from safe content only.
        var qrInputs = mutableListOf<String>()
        val preview = Repository.exportRoutingResult(cat, "r1", obj("mode" to "preview", "includeQR" to true), legacyTextOnly = false, domain = ::mockDomain) {
            qrInputs += it; "png-data"
        }
        assertEquals("needsConsent", preview.string("status"))
        assertTrue(qrInputs.isEmpty())

        val exported = Repository.exportRoutingResult(cat, "r1", obj("mode" to "export", "acceptLoss" to true, "includeQR" to true), legacyTextOnly = false, domain = ::mockDomain) {
            qrInputs += it; "png-data"
        }
        assertEquals("exported", exported.string("status"))
        assertEquals("png-data", exported.string("png"))
        assertEquals(1, qrInputs.size)
        assertFalse("Exported QR must not leak local server bindings", qrInputs.single().contains("sub-1"))

        assertThrows(AppFailure::class.java) {
            Repository.exportRoutingResult(cat, "r1", obj("acceptLoss" to false), legacyTextOnly = true, domain = ::mockDomain)
        }
    }

    @Test fun policyErrorCodesCapabilitiesAndEnglishRussianGlossaryParity() {
        val expectedErrorCodes = listOf(
            PolicyRouting.ERR_POLICY_INVALID, PolicyRouting.ERR_REFERENCE_MISSING, PolicyRouting.ERR_IDENTITY_CHANGED,
            PolicyRouting.ERR_TARGET_CHAINED, PolicyRouting.ERR_TARGET_AMBIGUOUS, PolicyRouting.ERR_GROUP_CYCLE,
            PolicyRouting.ERR_GROUP_EMPTY, PolicyRouting.ERR_GROUP_IN_USE, PolicyRouting.ERR_MEMBER_UNAVAILABLE,
            PolicyRouting.ERR_STRATEGY_UNSUPPORTED, PolicyRouting.ERR_BUDGET_EXCEEDED, PolicyRouting.ERR_ASSETS_MISSING,
            PolicyRouting.ERR_DNS_CONFLICT, PolicyRouting.ERR_RUNTIME_UNSUPPORTED, PolicyRouting.ERR_REVISION_CONFLICT,
            "revision_conflict", PolicyRouting.ERR_SESSION_CHANGED, PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE,
        )
        expectedErrorCodes.forEach { code ->
            assertNotNull("Missing errorMessageRes mapping for $code", errorMessageRes(code))
        }

        fun loadXml(rel: String): Pair<Map<String, String>, Set<String>> {
            val file = listOf(File(rel), File("android/app/$rel")).firstOrNull(File::isFile)
                ?: throw AssertionError("Could not locate $rel from ${File(".").absolutePath}")
            val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file)
            val strings = LinkedHashMap<String, String>()
            val stringNodes = doc.getElementsByTagName("string")
            for (i in 0 until stringNodes.length) {
                val el = stringNodes.item(i)
                val name = el.attributes.getNamedItem("name").nodeValue
                strings[name] = el.textContent.replace("\\'", "'").replace("\\\"", "\"")
            }
            val plurals = LinkedHashSet<String>()
            val pluralNodes = doc.getElementsByTagName("plurals")
            for (i in 0 until pluralNodes.length) {
                plurals += pluralNodes.item(i).attributes.getNamedItem("name").nodeValue
            }
            return strings to plurals
        }

        val (enStrings, enPlurals) = loadXml("src/main/res/values/strings.xml")
        val (ruStrings, ruPlurals) = loadXml("src/main/res/values-ru/strings.xml")
        assertEquals("EN and RU string keys must match exactly", enStrings.keys, ruStrings.keys)
        assertEquals("EN and RU plural keys must match exactly", enPlurals, ruPlurals)

        // Exact Plan §2.6 EN/RU glossary verification.
        val glossary = listOf(
            Triple("policy_target_default_proxy", "Default proxy", "Прокси по умолчанию"),
            Triple("policy_target_server", "Server", "Сервер"),
            Triple("policy_target_group", "Server group", "Группа серверов"),
            Triple("policy_strategy_select", "Manual selection", "Ручной выбор"),
            Triple("policy_strategy_fallback", "Ordered fallback", "Резерв по порядку"),
            Triple("policy_strategy_url_test", "Fastest available", "Быстрейший доступный"),
            Triple("policy_active_server", "Active server", "Активный сервер"),
            Triple("policy_no_available_servers", "No available servers", "Нет доступных серверов"),
            Triple("policy_traffic_is_blocked", "Traffic is blocked", "Трафик заблокирован"),
            Triple("policy_choose_replacement", "Choose a replacement", "Выбрать замену"),
            Triple("policy_using_previous_configuration", "Using previous configuration", "Используется предыдущая конфигурация"),
            Triple("policy_confirm_server_change", "Confirm server change", "Подтвердить замену сервера"),
        )
        glossary.forEach { (key, en, ru) ->
            assertEquals("EN glossary mismatch for $key", en, enStrings[key])
            assertEquals("RU glossary mismatch for $key", ru, ruStrings[key])
        }
    }

    @Test fun staleDraftRevisionRejectsConflictingRefreshAndPreservesIdentityConfirmation() {
        val groupAtRev5 = obj(
            "id" to "g1", "name" to "Stream", "strategy" to "select", "selectedMemberId" to "m1",
            "members" to JSONArray(listOf(obj("id" to "m1", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1")))),
        )
        // Open group & rule drafts at revision 5, survive rotation/recreation via encode/decode.
        val openedGroup = PolicyGroupDraft.decode(PolicyGroupDraft.open(groupAtRev5, baseRevision = 5L).rename("Renamed").encode())
        assertEquals(5L, openedGroup.baseRevision)

        val ruleProfile = obj("Name" to "Rules", "RouteOrder" to "block-proxy-direct",
            "RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "77.88.8.8")
        val rulePolicyAtRev5 = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "custom", "id" to "c1", "domains" to JSONArray(listOf("domain:bank.example")),
                "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1"))),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        val openedRule = RoutingDraft.decode(RoutingDraft.open(ruleProfile, rulePolicyAtRev5).set("Name", "Renamed").encode())
        val ruleDraftRev = 5L

        // Background refresh reconciles catalog to revision 6 with unavailable/identityChanged + pending confirmation.
        val refreshedCatalogRev = 6L
        val groupArgs = PolicyEditingSupport.upsertGroupArgs(openedGroup)
        assertEquals(5L, groupArgs.getLong("expectedRevision"))
        assertNotEquals(refreshedCatalogRev, groupArgs.getLong("expectedRevision"))

        val ruleArgs = PolicyEditingSupport.saveRoutingArgs(
            id = "r1",
            text = openedRule.compose(strict = true).toString(),
            policy = openedRule.composePolicy(strict = true),
            draftRevision = ruleDraftRev,
            openedV2 = true,
        )
        assertEquals(5L, ruleArgs.getLong("expectedRevision"))
        assertNotEquals(refreshedCatalogRev, ruleArgs.getLong("expectedRevision"))

        // Even an unrelated non-policy save on a v2 catalog binds expectedRevision to the draft's original revision.
        val v2NoPolicyArgs = PolicyEditingSupport.saveRoutingArgs("r1", ruleProfile.toString(), null, draftRevision = 5L, openedV2 = true)
        assertEquals(5L, v2NoPolicyArgs.getLong("expectedRevision"))
        // Pure v1 open & save leaves expectedRevision absent.
        val pureV1Args = PolicyEditingSupport.saveRoutingArgs("r1", ruleProfile.toString(), null, draftRevision = 0L, openedV2 = false)
        assertFalse(pureV1Args.has("expectedRevision"))
    }

    @Test fun batchRemovalDetectsCombinedGroupEmptyingInBothImpactPreviewAndApply() {
        val fallback2 = obj(
            "id" to "g-fb", "name" to "Fallback 2", "strategy" to "fallback",
            "members" to JSONArray(listOf(
                obj("id" to "m1", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1")),
                obj("id" to "m2", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n2")),
            )),
        )
        val urlTest2 = obj(
            "id" to "g-ut", "name" to "Fastest 2", "strategy" to "url-test",
            "members" to JSONArray(listOf(
                obj("id" to "u1", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1")),
                obj("id" to "u2", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n2")),
            )),
        )
        val fallback3 = obj(
            "id" to "g-keep", "name" to "Fallback 3", "strategy" to "fallback",
            "members" to JSONArray(listOf(
                obj("id" to "k1", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1")),
                obj("id" to "k2", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n2")),
                obj("id" to "k3", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n3")),
            )),
        )
        val profile = obj("Name" to "Groups", "RouteOrder" to "block-proxy-direct")
        val route = obj(
            "id" to "r1", "name" to "Groups", "enabled" to true, "edited" to true,
            "profile" to profile, "original" to profile.copy(), "lists" to JSONObject(), "routeModel" to obj("rules" to JSONArray()),
            "policy" to obj("version" to 1, "rules" to JSONArray(listOf(
                obj("kind" to "builtin", "action" to "block"),
                obj("kind" to "custom", "id" to "c-fb", "domains" to JSONArray(listOf("domain:a.example")), "target" to obj("kind" to "group", "groupId" to "g-fb")),
                obj("kind" to "custom", "id" to "c-ut", "domains" to JSONArray(listOf("domain:b.example")), "target" to obj("kind" to "group", "groupId" to "g-ut")),
                obj("kind" to "builtin", "action" to "proxy"),
                obj("kind" to "builtin", "action" to "direct"),
            ))),
        )
        val cat = sampleCatalog(
            sources = listOf(obj("id" to "sub-1", "name" to "Sub 1", "nodes" to JSONArray(listOf(xrayNode("n1"), xrayNode("n2"), xrayNode("n3"))))),
            routes = listOf(route),
            groups = listOf(fallback2, urlTest2, fallback3),
        )

        // Rust-faithful per-mutation mock: each single removal leaves remainingMemberCount=1, wouldBlockGroup=false, requiresResolution=false.
        fun rustSingleImpactDomain(op: String, req: JSONObject): JSONObject = when (op) {
            "routingPolicyImpact" -> {
                val target = req.getJSONObject("mutation").getJSONObject("server")
                val targetRef = target.string("subscriptionId") to target.string("nodeId")
                val affGroups = JSONArray()
                val affGroupIds = HashSet<String>()
                req.getJSONObject("catalog").objects("policyGroups").forEach { g ->
                    val hitIds = g.objects("members").filter {
                        val s = it.getJSONObject("server")
                        (s.string("subscriptionId") to s.string("nodeId")) == targetRef
                    }.map { it.string("id") }
                    if (hitIds.isNotEmpty()) {
                        val rem = g.objects("members").size - hitIds.size
                        affGroupIds += g.string("id")
                        affGroups.put(obj(
                            "groupId" to g.string("id"), "strategy" to g.string("strategy"),
                            "affectedMemberIds" to JSONArray(hitIds), "selectedMemberAffected" to false,
                            "remainingMemberCount" to rem, "wouldEmptyGroup" to (rem == 0),
                            "wouldBlockGroup" to (rem == 0), "consequence" to if (rem == 0) "becomesEmptyBlocked" else "continuesWithRemainingMembers",
                        ))
                    }
                }
                val affProfiles = JSONArray()
                req.getJSONObject("catalog").objects("profiles").forEach { p ->
                    val rules = JSONArray()
                    p.optJSONObject("policy")?.objects("rules")?.forEachIndexed { pos, r ->
                        val t = r.optJSONObject("target") ?: return@forEachIndexed
                        if (t.string("kind") == "group" && t.string("groupId") in affGroupIds) {
                            rules.put(obj(
                                "ruleKind" to r.string("kind"), "position" to pos, "ruleId" to r.string("id"),
                                "referenceKind" to "viaGroup", "groupId" to t.string("groupId"),
                                "requiresDecision" to false, "consequence" to "groupMembershipChanged",
                            ))
                        }
                    }
                    if (rules.length() > 0) {
                        affProfiles.put(obj("profileId" to p.string("id"), "enabled" to true, "isProviderOriginal" to false, "affectedRules" to rules))
                    }
                }
                obj(
                    "policyVersion" to 1, "revision" to req.getJSONObject("catalog").optLong("revision"),
                    "hasImpact" to (affGroups.length() > 0), "requiresResolution" to false,
                    "affectedProfiles" to affProfiles, "affectedGroups" to affGroups,
                    "affectedPerApp" to JSONArray(), "affectedAssignments" to JSONArray(),
                )
            }
            else -> mockDomain(op, req)
        }

        val mutations = listOf(
            obj("kind" to "deleteServer", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1")),
            obj("kind" to "deleteServer", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n2")),
        )
        val batch = Repository.routingPolicyImpactBatch(cat, mutations, domain = ::rustSingleImpactDomain)
        assertTrue("Batch removal emptying fallback/url-test groups MUST require resolution", batch.optBoolean("requiresResolution"))
        val byGroup = batch.objects("affectedGroups").associateBy { it.string("groupId") }
        assertEquals(0, byGroup.getValue("g-fb").getInt("remainingMemberCount"))
        assertTrue(byGroup.getValue("g-fb").getBoolean("wouldEmptyGroup"))
        assertTrue(byGroup.getValue("g-fb").getBoolean("wouldBlockGroup"))
        assertEquals("becomesEmptyBlocked", byGroup.getValue("g-fb").string("consequence"))
        assertEquals(0, byGroup.getValue("g-ut").getInt("remainingMemberCount"))
        assertTrue(byGroup.getValue("g-ut").getBoolean("wouldBlockGroup"))
        assertEquals(1, byGroup.getValue("g-keep").getInt("remainingMemberCount"))
        assertFalse(byGroup.getValue("g-keep").getBoolean("wouldEmptyGroup"))
        assertFalse(byGroup.getValue("g-keep").getBoolean("wouldBlockGroup"))
        val ruleConsequences = batch.objects("affectedProfiles").single().objects("affectedRules").associate { it.string("ruleId") to it }
        assertTrue(ruleConsequences.getValue("c-fb").getBoolean("requiresDecision"))
        assertEquals("groupBecomesBlocked", ruleConsequences.getValue("c-fb").string("consequence"))
        assertTrue(ruleConsequences.getValue("c-ut").getBoolean("requiresDecision"))

        // Applying batch removal without explicit resolution MUST fail instead of silently emptying and blocking.
        val err = assertThrows(AppFailure::class.java) {
            cat.copy().applyPolicyRemoval(
                mutations,
                removedServers = setOf("sub-1" to "n1", "sub-1" to "n2"),
                resolution = null,
                domain = ::rustSingleImpactDomain,
            )
        }
        assertEquals(PolicyRouting.ERR_REFERENCE_MISSING, err.code)

        // Applying with explicit replacement cleanly migrates both emptied groups to n3 without blocking them.
        val applied = cat.copy()
        applied.applyPolicyRemoval(
            mutations,
            removedServers = setOf("sub-1" to "n1", "sub-1" to "n2"),
            resolution = "replace",
            replacement = obj("subscriptionId" to "sub-1", "nodeId" to "n3"),
            domain = ::rustSingleImpactDomain,
        )
        val fbAfter = applied.policyGroup("g-fb")
        assertEquals(1, fbAfter.objects("members").size)
        assertEquals("n3", fbAfter.objects("members").single().getJSONObject("server").string("nodeId"))
        assertFalse(fbAfter.has("blockedReason"))
    }

    @Test fun individualRepairSucceedsWhenSiblingUnavailableRulesOrEmptyGroupsExist() {
        val managed = obj("id" to "ms1", "url" to "https://lists.example/a.txt", "destination" to "block", "matchMode" to "subdomains")
        val profile = obj("Name" to "Broken", "RouteOrder" to "block-proxy-direct", "ManagedSources" to JSONArray(listOf(managed)))
        val route = obj(
            "id" to "r1", "name" to "Broken", "enabled" to true, "edited" to true,
            "profile" to profile, "original" to profile.copy(), "lists" to JSONObject(), "routeModel" to obj("rules" to JSONArray()),
            "policy" to obj("version" to 1, "rules" to JSONArray(listOf(
                obj("kind" to "builtin", "action" to "block"),
                obj("kind" to "custom", "id" to "c1", "domains" to JSONArray(listOf("domain:one.example")), "target" to obj("kind" to "unavailable", "reason" to "missing")),
                obj("kind" to "custom", "id" to "c2", "domains" to JSONArray(listOf("domain:two.example")), "target" to obj("kind" to "unavailable", "reason" to "identityChanged")),
                obj("kind" to "managed", "sourceId" to "ms1", "target" to obj("kind" to "unavailable", "reason" to "excluded")),
                obj("kind" to "custom", "id" to "c-g1", "domains" to JSONArray(listOf("domain:g1.example")), "target" to obj("kind" to "group", "groupId" to "g1")),
                obj("kind" to "custom", "id" to "c-g2", "domains" to JSONArray(listOf("domain:g2.example")), "target" to obj("kind" to "group", "groupId" to "g2")),
                obj("kind" to "builtin", "action" to "proxy"),
                obj("kind" to "builtin", "action" to "direct"),
            ))),
        )
        val emptyG1 = obj("id" to "g1", "name" to "Empty 1", "strategy" to "select", "members" to JSONArray(), "blockedReason" to "missing")
        val emptyG2 = obj("id" to "g2", "name" to "Empty 2", "strategy" to "fallback", "members" to JSONArray(), "blockedReason" to "missing")
        val pendingC2 = obj(
            "locator" to obj("kind" to "customRule", "profileId" to "r1", "ruleId" to "c2"),
            "evidence" to obj("server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1"), "identityDigest" to "a".repeat(64), "stableIdentityDigest" to "b".repeat(64)),
            "pending" to obj("candidateServer" to obj("subscriptionId" to "sub-1", "nodeId" to "n2"), "candidateIdentityDigest" to "c".repeat(64), "reason" to "identityMismatch"),
        )
        val cat = sampleCatalog(
            sources = listOf(obj("id" to "sub-1", "name" to "Sub 1", "nodes" to JSONArray(listOf(xrayNode("n1"), xrayNode("n2"))))),
            routes = listOf(route),
            groups = listOf(emptyG1, emptyG2),
            bindings = listOf(pendingC2),
        )

        // 1. Repair rule c1 -> Block while sibling c2 & ms1 remain unavailable.
        val items = PolicyEditingSupport.collectRepairItems(cat)
        val c1Item = items.filterIsInstance<PolicyRepairItem.UnavailableRule>().single { it.ruleId == "c1" }
        val repairedC1Policy = PolicyEditingSupport.repairUnavailableRulePolicy(cat.route("r1"), c1Item, PolicyDestination.Block)
        cat.updateRoutingPolicy("r1", repairedC1Policy, domain = ::mockDomain)
        val rulesAfterC1 = cat.route("r1").getJSONObject("policy").objects("rules")
        assertEquals("block", rulesAfterC1.single { it.string("id") == "c1" }.getJSONObject("target").string("kind"))
        assertEquals("identityChanged", rulesAfterC1.single { it.string("id") == "c2" }.getJSONObject("target").string("reason"))
        assertEquals("excluded", rulesAfterC1.single { it.string("sourceId") == "ms1" }.getJSONObject("target").string("reason"))
        assertEquals(1, cat.policyBindings.count { it.getJSONObject("locator").string("ruleId") == "c2" && it.has("pending") })

        // 2. Constructing a NEW unavailable target or mutating a sibling's reason MUST still fail under USER_EDIT!
        val forgedNewUnavail = repairedC1Policy.copy().apply {
            getJSONArray("rules").put(obj("kind" to "custom", "id" to "c-new", "domains" to JSONArray(listOf("domain:new.example")),
                "target" to obj("kind" to "unavailable", "reason" to "missing")))
        }
        assertEquals(PolicyRouting.ERR_POLICY_INVALID, assertThrows(AppFailure::class.java) {
            cat.updateRoutingPolicy("r1", forgedNewUnavail, domain = ::mockDomain)
        }.code)
        val mutatedReason = repairedC1Policy.copy().apply {
            val rules = objects("rules").map { r ->
                if (r.string("id") == "c2") r.copy().put("target", obj("kind" to "unavailable", "reason" to "missing")) else r.copy()
            }
            put("rules", JSONArray(rules))
        }
        assertEquals(PolicyRouting.ERR_POLICY_INVALID, assertThrows(AppFailure::class.java) {
            cat.updateRoutingPolicy("r1", mutatedReason, domain = ::mockDomain)
        }.code)

        // 3. Repair empty group g1 individually while sibling g2 stays an untouched referenced empty repair group.
        val healthyG1 = obj(
            "id" to "g1", "name" to "Empty 1", "strategy" to "select", "selectedMemberId" to "m1",
            "members" to JSONArray(listOf(obj("id" to "m1", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1")))),
        )
        cat.upsertPolicyGroup(healthyG1, domain = ::mockDomain)
        assertEquals(1, cat.policyGroup("g1").objects("members").size)
        assertEquals(0, cat.policyGroup("g2").objects("members").size)
        assertEquals("missing", cat.policyGroup("g2").string("blockedReason"))

        // Attempting to save the edited group g1 still empty MUST fail strictly with ERR_GROUP_EMPTY.
        assertEquals(PolicyRouting.ERR_GROUP_EMPTY, assertThrows(AppFailure::class.java) {
            cat.upsertPolicyGroup(obj("id" to "g1", "name" to "Empty 1", "strategy" to "fallback", "members" to JSONArray()), domain = ::mockDomain)
        }.code)

        // Repair remaining group g2 and remaining unavailable rules one by one -> all succeed cleanly.
        val healthyG2 = obj(
            "id" to "g2", "name" to "Empty 2", "strategy" to "fallback",
            "members" to JSONArray(listOf(obj("id" to "m2", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n2")))),
        )
        cat.upsertPolicyGroup(healthyG2, domain = ::mockDomain)
        assertEquals(1, cat.policyGroup("g2").objects("members").size)
    }

    @Test fun serverPickerRejectsChainedStaticSelectSelectionsAndAllowsCleanSelectTargets() {
        fun selectProfileNode(
            id: String,
            selectedOutbound: JSONObject,
            extraOutbounds: List<JSONObject> = emptyList(),
            nested: Boolean = false,
        ): JSONObject {
            val outbounds = mutableListOf(
                obj("tag" to "Proxy", "protocol" to "blackhole", "settings" to JSONObject()),
                selectedOutbound,
            )
            if (nested) outbounds.add(1, obj("tag" to "SubGroup", "protocol" to "blackhole", "settings" to JSONObject()))
            outbounds.addAll(extraOutbounds)
            val selTag = selectedOutbound.string("tag")
            val groups = if (nested) JSONArray(listOf(
                obj("name" to "Proxy", "type" to "select", "options" to JSONArray(listOf("SubGroup")), "selected" to "SubGroup"),
                obj("name" to "SubGroup", "type" to "select", "options" to JSONArray(listOf(selTag)), "selected" to selTag),
            )) else JSONArray(listOf(
                obj("name" to "Proxy", "type" to "select", "options" to JSONArray(listOf(selTag)), "selected" to selTag),
            ))
            return obj("id" to id, "name" to "Select $id", "format" to "xrayProfile",
                "config" to obj("outbounds" to JSONArray(outbounds), "elarniGroups" to groups), "configurationRevision" to "rev-$id")
        }

        val dialerChained = selectProfileNode("sel-dp", obj(
            "tag" to "hop-node", "protocol" to "vless", "settings" to obj("address" to "198.51.100.1", "port" to 443),
            "streamSettings" to obj("sockopt" to obj("dialerProxy" to "relay")),
        ))
        val echChained = selectProfileNode("sel-ech", obj(
            "tag" to "ech-node", "protocol" to "vless", "settings" to obj("address" to "198.51.100.2", "port" to 443),
            "streamSettings" to obj("tlsSettings" to obj("echSockopt" to obj("dialerProxy" to "relay"))),
        ))
        val splitHttpPenetrateChained = selectProfileNode("sel-split", obj(
            "tag" to "split-node", "protocol" to "vless", "settings" to obj("address" to "198.51.100.3", "port" to 443),
            "streamSettings" to obj(
                "sockopt" to obj("penetrate" to true),
                "splithttpSettings" to obj("extra" to obj("downloadSettings" to obj("sockopt" to obj("dialerProxy" to "relay")))),
            ),
        ))
        val xhttpDownloadEchChained = selectProfileNode("sel-xhttp", obj(
            "tag" to "xhttp-node", "protocol" to "vless", "settings" to obj("address" to "198.51.100.4", "port" to 443),
            "streamSettings" to obj("xhttpSettings" to obj("downloadSettings" to obj("tlsSettings" to obj("echSockopt" to obj("dialerProxy" to "relay"))))),
        ))
        val proxySettingsChained = selectProfileNode("sel-proxy", obj(
            "tag" to "legacy-hop", "protocol" to "vless", "settings" to obj("address" to "198.51.100.5", "port" to 443),
            "proxySettings" to obj("tag" to "relay"),
        ), nested = true)
        val freedomSelected = selectProfileNode("sel-direct", obj("tag" to "direct-out", "protocol" to "freedom", "settings" to JSONObject()))
        val cleanSelected = selectProfileNode(
            "sel-clean",
            obj("tag" to "clean-node", "protocol" to "vless", "settings" to obj("address" to "198.51.100.6", "port" to 443)),
            extraOutbounds = listOf(obj("tag" to "unused-hop", "protocol" to "vless", "streamSettings" to obj("sockopt" to obj("dialerProxy" to "relay")))),
        )

        val cat = sampleCatalog(sources = listOf(obj(
            "id" to "sub-1", "name" to "Select Sub",
            "nodes" to JSONArray(listOf(dialerChained, echChained, splitHttpPenetrateChained, xhttpDownloadEchChained, proxySettingsChained, freedomSelected, cleanSelected)),
        )))
        val byId = PolicyPickerHelper.serverCandidates(cat).associateBy { it.nodeId }
        for (chainedId in listOf("sel-dp", "sel-ech", "sel-split", "sel-xhttp", "sel-proxy")) {
            assertFalse("$chainedId must be ineligible", byId.getValue(chainedId).eligible)
            assertEquals("chained", byId.getValue(chainedId).ineligibleReason)
            // Catalog group validation must also reject the chained static selection with ERR_TARGET_CHAINED!
            assertEquals(PolicyRouting.ERR_TARGET_CHAINED, assertThrows(AppFailure::class.java) {
                cat.copy().upsertPolicyGroup(obj(
                    "id" to "g-bad", "name" to "Bad", "strategy" to "fallback",
                    "members" to JSONArray(listOf(obj("id" to "m1", "server" to obj("subscriptionId" to "sub-1", "nodeId" to chainedId)))),
                ), domain = ::mockDomain)
            }.code)
        }
        assertFalse(byId.getValue("sel-direct").eligible)
        assertEquals("ambiguous", byId.getValue("sel-direct").ineligibleReason)
        assertTrue("Clean static select target must be eligible", byId.getValue("sel-clean").eligible)
        assertNull(byId.getValue("sel-clean").ineligibleReason)
    }

    @Test fun emptyOrBlockedRepairGroupsAreNotSelectableForNewBindings() {
        val healthySelect = obj("id" to "g1", "name" to "OK Select", "strategy" to "select", "selectedMemberId" to "m1",
            "members" to JSONArray(listOf(obj("id" to "m1", "server" to obj("subscriptionId" to "s1", "nodeId" to "n1")))))
        val healthyFallback = obj("id" to "g2", "name" to "OK Fallback", "strategy" to "fallback",
            "members" to JSONArray(listOf(obj("id" to "m1", "server" to obj("subscriptionId" to "s1", "nodeId" to "n1")))))
        val emptyGroup = obj("id" to "g3", "name" to "Empty", "strategy" to "fallback", "members" to JSONArray(), "blockedReason" to "missing")
        val blockedSelectWithMembers = obj("id" to "g4", "name" to "Blocked Select", "strategy" to "select", "blockedReason" to "missing",
            "members" to JSONArray(listOf(obj("id" to "m2", "server" to obj("subscriptionId" to "s1", "nodeId" to "n2")))))
        val unselectedSelect = obj("id" to "g5", "name" to "Unselected", "strategy" to "select",
            "members" to JSONArray(listOf(obj("id" to "m2", "server" to obj("subscriptionId" to "s1", "nodeId" to "n2")))))

        assertTrue(PolicyEditingSupport.isGroupSelectableForBinding(healthySelect))
        assertTrue(PolicyEditingSupport.isGroupSelectableForBinding(healthyFallback))
        assertFalse(PolicyEditingSupport.isGroupSelectableForBinding(emptyGroup))
        assertFalse(PolicyEditingSupport.isGroupSelectableForBinding(blockedSelectWithMembers))
        assertFalse(PolicyEditingSupport.isGroupSelectableForBinding(unselectedSelect))
    }

    @Test fun switchAutoSaveReturnsCommittedRevisionSoConsecutiveSaveSucceedsAndExternalRefreshConflicts() {
        val srv1 = obj("id" to "n1", "name" to "Node 1", "format" to "xrayProfile", "config" to obj("outbounds" to JSONArray(listOf(
            obj("tag" to "proxy", "protocol" to "vless", "settings" to obj("vnext" to JSONArray(listOf(obj("address" to "198.51.100.1", "port" to 443))))),
        ))))
        val policy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "custom", "id" to "r1", "domains" to JSONArray(listOf("domain:office.example")), "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1"))),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        val route = obj("id" to "rp-1", "name" to "Work", "source" to "local", "edited" to true, "enabled" to true,
            "profile" to obj("Name" to "Work", "GlobalProxy" to "true", "RouteOrder" to "block-proxy-direct"),
            "original" to obj("Name" to "Work", "GlobalProxy" to "true", "RouteOrder" to "block-proxy-direct"),
            "routeModel" to obj("rules" to JSONArray(), "fallbackAction" to "proxy", "domainStrategy" to "IPIfNonMatch"),
            "lists" to obj(), "policy" to policy)
        var stored = Catalog(obj(
            "version" to 2, "revision" to 5L, "selectedNodeId" to "n1",
            "subscriptions" to JSONArray(listOf(obj("id" to "sub-1", "name" to "Sub 1", "nodes" to JSONArray(listOf(srv1))))),
            "profiles" to JSONArray(listOf(route)), "assignments" to obj("sub-1" to "rp-1"), "policyGroups" to JSONArray(),
        )).apply { testReleaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS }
        fun applySave(args: JSONObject): JSONObject {
            val expected = if (args.has("expectedRevision") && !args.isNull("expectedRevision")) args.getLong("expectedRevision") else null
            if (expected != null && stored.revision != expected) throw AppFailure(PolicyRouting.ERR_REVISION_CONFLICT)
            val cand = stored.copy()
            Repository.saveRoutingWithPolicy(cand, args.getString("id"), args.getString("text"), args.optJSONObject("policy"), domain = ::mockDomain)
            if (cand.isV2) cand.data.put("revision", maxOf(stored.revision + 1L, cand.revision))
            stored = cand
            return Repository.applySaveResult(stored.revision, preserveLive = false)
        }

        // Step 1: Open v2 routing profile at revision 5.
        var draftRevision = stored.revision
        assertEquals(5L, draftRevision)

        // Step 2: Toggle GlobalProxy -> auto-save sends expectedRevision=5, commits revision 6, returns revision 6.
        val flippedText = obj("Name" to "Work", "GlobalProxy" to "false", "RouteOrder" to "block-proxy-direct").toString()
        val flipReply = applySave(obj("id" to "rp-1", "text" to flippedText, "expectedRevision" to draftRevision))
        assertTrue(flipReply.optBoolean("saved"))
        assertEquals(6L, flipReply.getLong("revision"))
        draftRevision = PolicyEditingSupport.advanceDraftRevision(draftRevision, flipReply)
        assertEquals(6L, draftRevision)

        // Step 3: Edit a rule and click Save -> sends expectedRevision=6 and succeeds (advancing to revision 7)!
        val editedPolicy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "custom", "id" to "r1", "domains" to JSONArray(listOf("domain:office2.example")), "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1"))),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        val saveArgs = PolicyEditingSupport.saveRoutingArgs("rp-1", flippedText, editedPolicy, draftRevision, openedV2 = true)
        assertEquals(6L, saveArgs.getLong("expectedRevision"))
        val saveReply = applySave(saveArgs)
        assertTrue(saveReply.optBoolean("saved"))
        assertEquals(7L, saveReply.getLong("revision"))
        draftRevision = PolicyEditingSupport.advanceDraftRevision(draftRevision, saveReply)
        assertEquals(7L, draftRevision)

        // Step 4: An intervening external refresh bumps stored catalog 7 -> 8 -> stale draft save (expectedRevision=7) conflicts!
        stored = stored.copy().apply { data.put("revision", 8L) }
        val staleArgs = PolicyEditingSupport.saveRoutingArgs("rp-1", flippedText, editedPolicy, draftRevision, openedV2 = true)
        assertEquals(PolicyRouting.ERR_REVISION_CONFLICT, assertThrows(AppFailure::class.java) { applySave(staleArgs) }.code)
    }
}
