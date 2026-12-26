import SwiftUI

/// The Routing tab: the checks a connection passes, in the order Elarni makes them, each with the way to change it.
/// iOS has no per-app routing, so the steps are 1 Network routes, 2 Rules, 3 Everything else. The desktop's
/// lib/routing_overview.dart is the reference; what the rules do comes from the Rust domain crate (RoutingExplain).
struct RoutingView: View {
  @Environment(IOSAppModel.self) private var model
  @State private var cache = RoutingExplainCache()
  @State private var query = ""
  @State private var check: CheckState?
  @State private var sheet: RoutingSheet?
  /// The rules editor pushed on this page.
  @State private var editing: RoutingEditorTarget?
  @State private var editingCustomDNS = false
  @State private var details: String?
  @State private var routes = false
  @State private var deleting = false
  @State private var resetting = false
  @State private var exportTarget: ExportTarget?
  @State private var repairSnapshot: PolicyEditingSnapshot?
  @State private var showHosts = false
  /// New profile's name is being asked.
  @State private var creating = false
  /// Set by Duplicate: the profile it adds is the one to look at.
  @State private var expectingNew = false
  /// While the saved kill switch is Strict or Standard, the Direct-traffic warning from Rust `directSources`.
  @State private var directWarning: (mode: IOSTunnelSettings.KillSwitch, text: String)?

  /// The `restServer` that answered that it sends the rest Direct.
  @State private var directRestServer: String?

  /// The answer for a checked text, kept while the next one is worked out.
  struct CheckState: Equatable { let text: String; let outcome: PolicyCheckOutcome? }
  struct CheckKey: Equatable {
    let text: String
    let overviewKey: RoutingExplainCache.PolicyKey?
    let overviewUnavailable: Bool
    let routes: RoutingNetworkRoutes
    let overview: PolicyOverviewData?
  }

  /// Determines how Check a site reacts to the current overview state; `.unsupportedVersion`
  /// fails closed to `.unavailable` instead of falling back to a `nil` (empty/Default Proxy) profile.
  enum CheckProfileDecision: Equatable {
    case wait
    case unavailable
    case check(profileID: String?)
  }

  static func resolveCheckProfile(activeProfileID: String?, overviewState: PolicyOverviewState?) -> CheckProfileDecision {
    guard let activeProfileID else { return .check(profileID: nil) }
    switch overviewState {
    case .loading: return .wait
    case .unsupportedVersion: return .unavailable
    case .invalid: return .check(profileID: nil)
    case .ready, .failed, nil: return .check(profileID: activeProfileID)
    }
  }

  // MARK: What the page shows

  /// The selected server's subscription; the rules are the ones it runs.
  private var subscription: ServerSubscription? { model.selected == nil ? nil : model.selectedSubscription }
  private var assignedID: String? { subscription.flatMap { model.assignments[$0.id] } }
  private var assigned: RoutingProfile? { model.routingProfiles.first { $0.id == assignedID } }
  /// The one picked to look at, else the one the subscription runs.
  private var shown: RoutingProfile? { model.routingProfiles.first { $0.id == model.routingViewedID } ?? assigned }
  private var viewing: Bool { subscription != nil && shown != nil && shown?.id != assignedID }
  private var active: RoutingProfile? { shown?.enabled == true ? shown : nil }
  private var noProfiles: Bool { model.routingProfiles.isEmpty }
  private var profileInactive: Bool { active == nil }
  private var serverCarriesUdp: Bool { model.selected?.protocolName.uppercased() != "HTTP" }
  /// Full Xray configurations with their own routing graph delegate Proxy outcomes to the server config.
  private var serverRouting: Bool { model.selected?.serverRouting == true }
  /// The selected server, when its own rules take what no rule here does.
  private var restServer: String? {
    guard let server = model.selected, case .proxy(let kind, _, _) = fallbackTarget, kind == "providerProfile" || server.serverRouting else { return nil }
    return "\(server.id) \(server.revision)"
  }
  private var overviewKey: RoutingExplainCache.PolicyKey? {
    active.map { model.policyOverviewCacheKey(profile: $0, isViewedOnly: viewing) }
  }
  private var overviewState: PolicyOverviewState? {
    guard let overviewKey else { return nil }
    return cache.policyOverview(overviewKey) ?? .loading
  }
  private var rules: PolicyOverviewData? { overviewState?.data }
  private var liveGroups: [PolicyLiveSnapshot.Group] {
    guard model.vpn.connected, !viewing else { return [] }
    return model.activeLivePolicyGroups(forProfileID: active?.id)
  }
  private var networkRoutes: RoutingNetworkRoutes { RoutingNetworkRoutes(model.settings) }
  private var trimmed: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }
  private var outcome: PolicyCheckOutcome? { trimmed.isEmpty ? nil : check?.outcome }
  private var stopStep: Int? { outcome?.step }
  private var fallbackTarget: PolicyExplainTarget {
    rules?.fallback ?? .proxy(defaultProxyKind: serverRouting ? "providerProfile" : "node",
                              label: model.selected?.name, sourceLabel: model.selectedSubscription?.name)
  }

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 12) {
        if model.routingProfiles.isEmpty { emptyState } else { profileSection }
        if model.usingPreviousConfig || model.runningSnapshotDiverged { previousConfigNote }
        if model.isLivePolicyUnknown && model.hasActiveLivePolicyContext { liveUnknownNote }
        if model.policyRepairSummary.hasRepairs { repairNote(model.policyRepairSummary) }
        if let directWarning {
          if directWarning.mode == .strict { strictNote(directWarning.text) }
          else { standardDirectNote(directWarning.text) }
        }
        if !liveGroups.isEmpty { liveGroupsSection }
        answer
        networkStep
        rulesStep
        otherStep
        dnsCard
        Text("iPhone routes by domain and IP. Rules for desktop apps do not apply here.")
          .font(.footnote).foregroundStyle(AppPalette.secondary).padding(.horizontal, 4)
          .opacity(stopStep == nil && noProfiles ? routingDimmed : 1)
      }
      .padding(.horizontal, 16).padding(.vertical, 8)
      .animation(.easeInOut(duration: 0.15), value: stopStep)
    }
    .background(AppPalette.inset)
    .navigationTitle("Routing")
    .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: Text("Check a site or an address"))
    .textInputAutocapitalization(.never).autocorrectionDisabled()
    .toolbar { toolbar }
    .navigationDestination(item: $details) { RoutingDetailView(profileID: $0) }
    .navigationDestination(isPresented: $routes) { ConnectionEditor(kind: .routes, initial: model.settings, inline: true) }
    .navigationDestination(item: $editing) { target in
      RoutingEditor(
        profile: target.profileID.flatMap { id in target.snapshot?.profile(id: id) ?? model.routingProfiles.first { $0.id == id } },
        initialSection: target.section,
        initialSnapshot: target.snapshot
      )
    }
    .sheet(item: $sheet) { sheet in
      switch sheet.kind {
      case .json(let profile, let snap): RoutingJSONEditor(profile: profile, initialSnapshot: snap)
      }
    }
    .sheet(item: $exportTarget) { target in
      RoutingExportSheet(profileID: target.profileID, profileName: target.name)
    }
    .sheet(isPresented: Binding(get: { repairSnapshot != nil }, set: { if !$0 { repairSnapshot = nil } })) {
      if let snap = repairSnapshot { PolicyRepairSheet(snapshot: snap) }
    }
    .sheet(isPresented: $editingCustomDNS) {
      NavigationStack { RoutingEditor(customDNS: RoutingDomainDecoder.customDNSFields(model.settings.customDNS)) }
    }
    .confirmationDialog("Delete this routing profile?", isPresented: $deleting, titleVisibility: .visible, presenting: shown) { profile in
      Button("Delete profile", role: .destructive) { model.launch { try await model.editRouting { _ = try $0.delete(id: profile.id) } } }
    }
    .confirmationDialog("Replace your edits with the provider’s version?", isPresented: $resetting, titleVisibility: .visible, presenting: shown) { profile in
      Button("Reset edits", role: .destructive) { model.launch { try await model.editRouting { _ = try $0.reset(id: profile.id) } } }
    } message: { profile in
      if let preview = model.resetPreview(profileID: profile.id), preview.hasPolicy,
         preview.removedCustomRules > 0 || preview.removedManagedBindings > 0 {
        Text("Resets to the provider’s version and removes \(preview.removedCustomRules) custom rules and \(preview.removedManagedBindings) downloaded list bindings.")
      } else {
        Text("Your edits to this profile will be replaced with the provider’s version.")
      }
    }
    .task(id: overviewKey) {
      if let overviewKey, let active {
        await cache.loadPolicy(overviewKey, profileJSON: active.json) {
          try model.policyOverviewPayload(profile: active, isViewedOnly: viewing)
        }
      }
    }
    // Asked again when the saved settings, selected server, routing, or live group selection changes.
    .task(id: model.directSourcesKey()) {
      guard model.settings.killSwitch == .strict || model.settings.killSwitch == .standard else {
        directWarning = nil; return
      }
      let sources = await model.directSources()
      if !Task.isCancelled { directWarning = model.settings.directWarning(sources) }
    }
    .task(id: restServer) {
      guard let restServer, let server = model.selected?.id else { return }
      if await model.serverRestDirect(server), !Task.isCancelled { directRestServer = restServer }
    }
    .task(id: model.routingProfiles.map(\.json)) { await cache.loadCounts(model.routingProfiles.map(\.json)) }
    .task(id: CheckKey(text: trimmed, overviewKey: overviewState == .invalid ? nil : overviewKey,
                       overviewUnavailable: overviewState == .unsupportedVersion,
                       routes: networkRoutes, overview: rules)) { await runCheck() }
    // A profile copied here is the one to look at; a new one and an import pick their own (IOSAppModel).
    .onChange(of: model.routingProfiles.map(\.id)) { old, new in
      let added = Set(new).subtracting(old)
      if expectingNew, added.count == 1 { model.routingViewedID = added.first; expectingNew = false }
    }
    .newRoutingProfileAlert(isPresented: $creating)
  }

  // MARK: The check

  private func runCheck() async {
    let text = trimmed
    guard !text.isEmpty else { check = nil; return }
    let profileDecision = Self.resolveCheckProfile(activeProfileID: active?.id, overviewState: overviewState)
    if case .unavailable = profileDecision {
      // Unsupported overview schema must fail closed to Unavailable and clear stale check results
      // instead of falling back to a nil profile (which would return a misleading Default Proxy answer).
      check = CheckState(text: text, outcome: nil)
      return
    }
    if RoutingCheckOutcome.isWord(text) {
      check = CheckState(text: text, outcome: rules.flatMap { PolicyCheckOutcome.namedRule(text, in: $0) }.map { .named($0) } ?? .nothingNamed(text))
      return
    }
    // A pause while typing, so each keystroke does not read the lists again.
    try? await Task.sleep(for: .milliseconds(150))
    guard !Task.isCancelled else { return }
    // While the overview loads the check waits: it answers for the profile on the page.
    let currentDecision = Self.resolveCheckProfile(activeProfileID: active?.id, overviewState: overviewState)
    let profileForCheck: RoutingProfile?
    switch currentDecision {
    case .wait: return
    case .unavailable:
      check = CheckState(text: text, outcome: nil)
      return
    case .check(let id):
      profileForCheck = id == nil ? nil : active
    }
    do {
      let data = try await model.checkPolicyRoute(profile: profileForCheck, isViewedOnly: viewing, target: text, routes: networkRoutes)
      check = CheckState(text: text, outcome: .site(data))
    } catch is CancellationError {
    } catch {
      check = CheckState(text: text, outcome: nil)
    }
  }

  /// How a matched rule reads in the answer: a downloaded list by its host, else as its chip shows it.
  private func ruleName(_ hit: PolicyRuleHit) -> String {
    if case .managed(_, let url, _) = hit.origin { return RoutingWords.managedList(url ?? hit.matcher) }
    for rule in rules?.rules ?? [] where rule.id == hit.ruleId {
      if let found = rule.matchers.first(where: { $0.field == hit.field && ($0.normalized == hit.normalizedMatcher || $0.text == hit.matcher) }) {
        return RoutingWords.name(found.legacyView)
      }
    }
    return hit.matcher
  }

  private func uncheckedName(_ entry: PolicyUncheckedEntry) -> String {
    if case .managed(_, let url, _) = entry.origin { return RoutingWords.managedList(url ?? entry.matcher) }
    for rule in rules?.rules ?? [] where rule.id == entry.ruleId {
      if let found = rule.matchers.first(where: { $0.text == entry.matcher || $0.normalized == entry.matcher }) {
        return RoutingWords.name(found.legacyView)
      }
    }
    return entry.matcher
  }

  /// One answer: where the path stops, with one tag, then what may change it.
  @ViewBuilder private var answer: some View {
    if !trimmed.isEmpty, let check {
      VStack(alignment: .leading, spacing: 4) {
        answerLine(check)
        ForEach(notes(check), id: \.self) { Text($0).font(.footnote).foregroundStyle(AppPalette.secondary).fixedSize(horizontal: false, vertical: true) }
      }
      .frame(maxWidth: .infinity, alignment: .leading)
      .padding(.horizontal, 12).padding(.vertical, 9)
      .background(AppPalette.surface, in: RoundedRectangle(cornerRadius: 12))
    }
  }

  @ViewBuilder private func answerLine(_ check: CheckState) -> some View {
    switch check.outcome {
    case .named(let hit)?:
      stops(2, target: hit.target, ruleName(hit) + ".", lead: String(localized: "Matching rule in step \(2):"))
    case .nothingNamed(let word)?:
      Text("No rule has “\(word)” in its name.").font(.subheadline).accessibilityIdentifier("routing.check.answer")
    case .site(let data)?:
      if data.target == nil {
        Text("Enter a site name or an address.").font(.subheadline).foregroundStyle(AppPalette.secondary).accessibilityIdentifier("routing.check.answer")
      } else if data.outsideVpn {
        stops(1, target: nil, String(localized: "this address does not go into the VPN."))
      } else if let hit = data.hit {
        let target = data.decision?.target ?? hit.target
        stops(2, target: target, String(localized: "by \(ruleName(hit))") + ".", uncertain: data.uncertain)
      } else {
        let target = data.decision?.target ?? fallbackTarget
        let providerHandled: Bool = if case .proxy(let kind, _, _) = target { kind == "providerProfile" || serverRouting } else { false }
        stops(3, target: target, providerHandled ? "" : String(localized: "no rule takes it."), uncertain: data.uncertain)
      }
    case nil:
      Text("Unavailable").font(.subheadline).foregroundStyle(AppPalette.secondary).accessibilityIdentifier("routing.check.answer")
    }
  }

  private func stops(_ step: Int, target: PolicyExplainTarget?, _ rest: String, uncertain: Bool = false, lead: String? = nil) -> some View {
    FlowLayout(spacing: 5, lineSpacing: 4) {
      if let lead { Text(lead) }
      else if uncertain { Text("May stop at step \(step):") }
      else { Text("Stops at step \(step):") }
      if let target { PolicyTargetTag(target: target, serverRouting: serverRouting) }
      if !rest.isEmpty { Text(rest) }
    }
    .font(.subheadline)
    .accessibilityElement(children: .combine)
    .accessibilityIdentifier("routing.check.answer")
  }

  /// What may change the answer: active/intended choice, blocked reason, overlaps, address checks, unread lists, and DNS evidence.
  private func notes(_ check: CheckState) -> [String] {
    switch check.outcome {
    case .named(let hit)?:
      if let overlap = rules?.overlap(ruleID: hit.ruleId, field: hit.field, normalized: hit.normalizedMatcher) {
        return [RoutingWords.overlapDescription(overlap)]
      }
      return []
    case .nothingNamed?: return [String(localized: "Type a site to see where it goes.")]
    case .site(let data)?:
      var lines: [String] = []
      if let decision = data.decision {
        if decision.blocked, decision.target.ruleAction != .block {
          lines.append(RoutingWords.blocked(decision.blockedReason))
        } else if let actual = decision.actualChoice, case .groupMember = actual {
          lines.append(String(localized: "Active server: \(RoutingWords.choiceLabel(actual))."))
        } else if let intended = decision.intendedChoice, case .groupMember = intended {
          lines.append(String(localized: "Selected server (preview): \(RoutingWords.choiceLabel(intended))."))
        } else if decision.actualChoice == nil, decision.possibleChoices.count > 1,
                  case .group = decision.target {
          let names = decision.possibleChoices.map(RoutingWords.choiceLabel)
          lines.append(String(localized: "Possible servers (preview): \(RoutingWords.join(names))."))
        }
      }
      if !data.alsoMatch.isEmpty {
        let alts = data.alsoMatch.prefix(2).map { alt -> String in
          let dest = RoutingWords.targetLabel(alt.target)
          switch alt.kind {
          case "identicalTextDifferentTarget": return String(localized: "Also matches \(dest) (same matcher)")
          case "duplicateSameTarget": return String(localized: "Also matches \(dest) (duplicate)")
          default: return String(localized: "Also matches \(dest)")
          }
        }
        lines.append(alts.joined(separator: "; ") + ".")
      }
      if data.note == "addressNext" { lines.append(String(localized: "No site rule takes it, so Xray checks its address against the network rules next. Enter the address to check that.")) }
      if data.note == "addressFirst" { lines.append(String(localized: "Network rules above are checked against its address first. Enter the address to check them.")) }
      if !data.unchecked.isEmpty {
        lines.append(String(localized: "Not checked, their contents are not read: \(data.unchecked.map(uncheckedName).joined(separator: ", "))"))
      } else {
        lines.append(contentsOf: RoutingWords.uncertaintyNotes(data.uncertaintyReasons))
      }
      if let dns = data.dns, dns.fixed != nil || (dnsFromProfile && (!dns.resolvers.isEmpty || dns.path == "blocked")) {
        lines.append(contentsOf: RoutingWords.policyCheckDNS(dns, rules?.dns, systemDNSUnavailable: model.settings.includeAllNetworks))
      }
      return lines
    default: return []
    }
  }

  // MARK: The profile

  @ViewBuilder private var emptyState: some View {
    VStack(spacing: 4) {
      AppEmptyState(title: "Your routing, your choice", systemImage: "arrow.triangle.branch", message: "Create rules for direct, proxy, and blocked traffic, or import a provider’s routing profile.")
      Button("New profile", systemImage: "square.and.pencil") { creating = true }
        .buttonStyle(.bordered).disabled(model.busy).padding(.bottom, 16)
    }
    .frame(maxWidth: .infinity)
    .background(AppPalette.surface, in: RoundedRectangle(cornerRadius: 12))
  }

  @ViewBuilder private var profileSection: some View {
    VStack(spacing: 0) {
      picker
      if let shown {
        Divider().padding(.leading, 12)
        Toggle(isOn: Binding(get: { shown.enabled }, set: { value in
          model.launch { try await model.editRouting { _ = try $0.setEnabled(id: shown.id, enabled: value) } }
        })) {
          Text(shown.enabled ? String(localized: "routing.profile.on", defaultValue: "On") : String(localized: "routing.profile.off", defaultValue: "Off"))
        }
        .disabled(model.busy)
        .padding(.horizontal, 12).padding(.vertical, 8)
        .accessibilityIdentifier("routing.enabled")
      }
    }
    .background(AppPalette.surface, in: RoundedRectangle(cornerRadius: 12))
    if let shown, let problem = problem(shown) { problemNote(shown, problem) }
    if viewing, let shown, let subscription { viewingStrip(shown, subscription) }
  }

  /// The profile picker: each subscription's profiles under its name, then the others, when there is more than one
  /// list; a check on the one shown, In use on the one the subscription runs.
  private var picker: some View {
    Menu {
      if let subscription {
        Toggle(isOn: Binding(get: { shown == nil }, set: { _ in unassign(subscription) })) {
          Text("No custom routing")
          if assignedID == nil { Text("In use") }
        }
        .toggleStyle(.automatic)
        .disabled(model.busy)
        .accessibilityIdentifier("routing.profile.none")
        Divider()
      }
      let groups = pickerGroups
      ForEach(groups.indices, id: \.self) { index in
        if groups.count > 1 {
          Section(groups[index].title) { pickerItems(groups[index].profiles) }
        } else {
          pickerItems(groups[index].profiles)
        }
      }
      Divider()
      Button("New profile", systemImage: "plus") { creating = true }.disabled(model.busy)
    } label: {
      HStack(spacing: 8) {
        if let shown {
          VStack(alignment: .leading, spacing: 2) {
            Text(shown.name).font(.headline).foregroundStyle(AppPalette.text).lineLimit(1)
            Text(line(shown)).font(.caption).foregroundStyle(AppPalette.secondary).lineLimit(1)
          }
          .opacity(shown.enabled ? 1 : 0.55)
          Spacer(minLength: 4)
          if let tag = tag(shown) { tag }
        } else {
          Text(subscription == nil ? String(localized: "Choose a profile to see its rules") : String(localized: "No custom routing"))
            .foregroundStyle(AppPalette.secondary).lineLimit(1)
          Spacer(minLength: 4)
        }
        Image(systemName: "chevron.up.chevron.down").font(.footnote.weight(.semibold)).foregroundStyle(AppPalette.secondary)
      }
      .padding(.horizontal, 12).padding(.vertical, 10)
      .contentShape(Rectangle())
    }
    .buttonStyle(.plain)
    .accessibilityIdentifier("routing.picker")
  }

  private var pickerGroups: [(title: String, profiles: [RoutingProfile])] {
    let known = Set(model.subscriptions.map(\.id))
    var groups: [(title: String, profiles: [RoutingProfile])] = model.subscriptions.compactMap { source in
      let owned = model.routingProfiles.filter { $0.owner == source.id }
      return owned.isEmpty ? nil : (source.name, owned)
    }
    let others = model.routingProfiles.filter { $0.owner.map { !known.contains($0) } ?? true }
    if !others.isEmpty { groups.append((String(localized: "Other profiles"), others)) }
    return groups
  }

  private func pickerItems(_ profiles: [RoutingProfile]) -> some View {
    ForEach(profiles) { profile in
      Toggle(isOn: Binding(get: { profile.id == shown?.id }, set: { _ in model.routingViewedID = profile.id })) {
        Text(profile.name)
        Text(([problem(profile) ?? line(profile)] + menuTag(profile)).joined(separator: " · "))
      }
      .toggleStyle(.automatic)
      .accessibilityIdentifier("routing.profile.\(profile.name)")
    }
  }

  /// The subscriptions each profile is assigned to.
  private var usedBy: [String: [String]] {
    var used: [String: [String]] = [:]
    for source in model.subscriptions { if let id = model.assignments[source.id] { used[id, default: []].append(source.name) } }
    return used
  }

  /// Where a profile is from, its rules and where it is used, as the desktop picker says it.
  private func line(_ profile: RoutingProfile) -> String {
    let assigned = subscription != nil && profile.id == assignedID
    let inUse = assigned && profile.enabled
    let used = (usedBy[profile.id] ?? []).filter { !inUse || $0 != subscription?.name }
    var parts = [profile.owner != nil ? String(localized: "routing.source.subscription", defaultValue: "Subscription")
                                      : String(localized: "routing.source.custom", defaultValue: "Custom")]
    if profile.edited { parts.append(String(localized: "routing.profile.edited", defaultValue: "Edited")) }
    if case let count?? = cache.counts[profile.json] { parts.append(count == 0 ? String(localized: "no rules") : String(localized: "\(count) rules")) }
    if !profile.enabled {
      if !assigned { parts.append(String(localized: "turned off")) }
    } else if !used.isEmpty {
      parts.append(String(localized: "for \(RoutingWords.join(used))"))
    } else if !inUse {
      parts.append(String(localized: "not used"))
    }
    return parts.joined(separator: " · ")
  }

  /// In use on the profile the subscription runs; Off when it is assigned but turned off.
  private func tag(_ profile: RoutingProfile) -> RoutingPill? {
    guard subscription != nil, profile.id == assignedID else { return nil }
    return profile.enabled
      ? RoutingPill(text: String(localized: "In use"), systemImage: "checkmark.circle.fill", colors: RoutingColors.tag(.proxy))
      : RoutingPill(text: String(localized: "routing.profile.off", defaultValue: "Off"), colors: RoutingColors.caution)
  }
  /// A menu row cannot hold a coloured tag: its words go in the second line.
  private func menuTag(_ profile: RoutingProfile) -> [String] {
    guard subscription != nil, profile.id == assignedID else { return [] }
    return [profile.enabled ? String(localized: "In use") : String(localized: "routing.profile.off", defaultValue: "Off")]
  }

  private func unassign(_ source: ServerSubscription) {
    guard model.assignments[source.id] != nil else {
      model.routingViewedID = nil
      return
    }
    model.launch {
      try await model.editRouting { _ = try $0.assign(subscriptionID: source.id, profileID: nil) }
      model.routingViewedID = nil
    }
  }

  /// Why a profile's lists may be out of date.
  private func problem(_ profile: RoutingProfile) -> String? {
    if profile.geofileError != nil { return String(localized: "Download needs attention") }
    if profile.managedError != nil { return String(localized: "Managed lists need attention") }
    return nil
  }

  private func problemNote(_ profile: RoutingProfile, _ problem: String) -> some View {
    VStack(alignment: .leading, spacing: 6) {
      Text(problem).font(.subheadline.weight(.semibold))
      HStack(spacing: 16) {
        if profile.geofileError != nil || profile.managedError != nil {
          Button("Refresh routing data") { model.launch { try await model.refreshRoutingData(profile) } }.disabled(model.busy)
        }
        Button("Profile details") { details = profile.id }
      }
      .font(.subheadline).buttonStyle(.borderless).tint(RoutingColors.failure.foreground)
    }
    .foregroundStyle(RoutingColors.failure.foreground)
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(.horizontal, 12).padding(.vertical, 9)
    .background(RoutingColors.failure.background, in: RoundedRectangle(cornerRadius: 12))
  }

  /// Active vs pending revision divergence banner when the tunnel safely keeps a previous configuration.
  private var previousConfigNote: some View {
    let status = model.policyRepairStatus
    return VStack(alignment: .leading, spacing: 6) {
      Label(String(localized: "Using previous configuration"), systemImage: "clock.arrow.circlepath")
        .font(.subheadline.weight(.semibold))
      Text(status.hasRepairs
           ? String(localized: "The tunnel keeps its previous configuration while \(status.affectedCount) policy items await review.")
           : String(localized: "The running tunnel uses an earlier configuration than your latest saved changes."))
        .font(.footnote).fixedSize(horizontal: false, vertical: true)
      if status.hasRepairs {
        Button {
          repairSnapshot = model.policyEditingSnapshot()
        } label: { Text("Repair routing").underline() }
        .font(.subheadline).buttonStyle(.borderless).foregroundStyle(RoutingColors.caution.foreground)
        .disabled(model.busy).accessibilityIdentifier("routing.previousConfig.repair")
      }
    }
    .foregroundStyle(RoutingColors.caution.foreground)
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(.horizontal, 12).padding(.vertical, 9)
    .background(RoutingColors.caution.background, in: RoundedRectangle(cornerRadius: 12))
    .accessibilityElement(children: .contain).accessibilityIdentifier("routing.previousConfigBanner")
  }

  /// Fail-closed unknown live snapshot banner: disables live manual selection and check buttons.
  private var liveUnknownNote: some View {
    VStack(alignment: .leading, spacing: 6) {
      Label(String(localized: "Live server group status unknown"), systemImage: "questionmark.circle.fill")
        .font(.subheadline.weight(.semibold))
      Text(model.livePolicy.error == "policy_runtime_unsupported"
           ? String(localized: "The running tunnel returned an unsupported status version. Live group controls are disabled.")
           : String(localized: "Live server group status could not be verified. Live selection and check controls are disabled."))
        .font(.footnote).fixedSize(horizontal: false, vertical: true)
      Button {
        model.launch { await model.reconcileForegroundState() }
      } label: { Text("Refresh status").underline() }
      .font(.subheadline).buttonStyle(.borderless).foregroundStyle(RoutingColors.caution.foreground)
      .disabled(model.busy).accessibilityIdentifier("routing.liveUnknown.refresh")
    }
    .foregroundStyle(RoutingColors.caution.foreground)
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(.horizontal, 12).padding(.vertical, 9)
    .background(RoutingColors.caution.background, in: RoundedRectangle(cornerRadius: 12))
    .accessibilityElement(children: .contain).accessibilityIdentifier("routing.liveUnknownBanner")
  }

  /// Standard kill switch lets Direct rules leave outside the VPN.
  private func standardDirectNote(_ text: String) -> some View {
    let colors = RoutingColors.tag(.direct)
    return VStack(alignment: .leading, spacing: 4) {
      Label(String(localized: "Standard kill switch"), systemImage: "info.circle.fill")
        .font(.subheadline.weight(.semibold))
      Text(text).font(.footnote).fixedSize(horizontal: false, vertical: true)
    }
    .foregroundStyle(colors.foreground)
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(.horizontal, 12).padding(.vertical, 9)
    .background(colors.background, in: RoundedRectangle(cornerRadius: 12))
    .accessibilityElement(children: .combine).accessibilityIdentifier("routing.standardDirectWarning")
  }

  /// Live policy group cards with manual switching (no reconnect) and on-demand automatic checks.
  private var liveGroupsSection: some View {
    let controlsEnabled = model.isPolicyGroupsEnabled && !model.isLivePolicyUnknown
    return VStack(alignment: .leading, spacing: 8) {
      Text("Active server groups").font(.footnote.weight(.semibold)).foregroundStyle(AppPalette.secondary)
        .padding(.horizontal, 4)
      ForEach(liveGroups) { group in
        LivePolicyGroupCard(
          group: group,
          controlsEnabled: controlsEnabled,
          busy: model.busy,
          onSelectMember: { memberID in
            model.launch { try await model.selectPolicyMemberFromUI(groupID: group.groupId, memberID: memberID) }
          },
          onCheckNow: {
            model.launch { try await model.checkPolicyGroupFromUI(groupID: group.groupId) }
          }
        )
      }
    }
    .accessibilityElement(children: .contain).accessibilityIdentifier("routing.liveGroups")
  }

  /// Static catalog repair banner for pending server identity changes, unavailable rules, or blocked/empty groups.
  private func repairNote(_ summary: RoutingStore.PolicyRepairSummary) -> some View {
    VStack(alignment: .leading, spacing: 6) {
      Label(
        String(localized: "Routing needs attention · \(summary.affectedCount) items"),
        systemImage: "exclamationmark.triangle.fill"
      )
      .font(.subheadline.weight(.semibold))
      Text("Traffic is blocked for affected targets until you confirm server changes or choose replacements.")
        .font(.footnote).fixedSize(horizontal: false, vertical: true)
      Button {
        repairSnapshot = model.policyEditingSnapshot()
      } label: { Text("Repair routing").underline() }
      .font(.subheadline).buttonStyle(.borderless).foregroundStyle(RoutingColors.caution.foreground)
      .disabled(model.busy).accessibilityIdentifier("routing.repair")
    }
    .foregroundStyle(RoutingColors.caution.foreground)
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(.horizontal, 12).padding(.vertical, 9)
    .background(RoutingColors.caution.background, in: RoundedRectangle(cornerRadius: 12))
    .accessibilityElement(children: .contain).accessibilityIdentifier("routing.repairBanner")
  }

  /// Strict drops what goes Direct; Standard keeps Direct working.
  private func strictNote(_ text: String) -> some View {
    VStack(alignment: .leading, spacing: 6) {
      Text(text).font(.subheadline).fixedSize(horizontal: false, vertical: true)
      Button {
        model.launch { try await model.saveSettings { $0.killSwitch = .standard } }
      } label: { Text("Switch to Standard").underline() }
      .font(.subheadline).buttonStyle(.borderless).foregroundStyle(RoutingColors.caution.foreground)
      .disabled(model.busy).accessibilityIdentifier("routing.switchToStandard")
    }
    .foregroundStyle(RoutingColors.caution.foreground)
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(.horizontal, 12).padding(.vertical, 9)
    .background(RoutingColors.caution.background, in: RoundedRectangle(cornerRadius: 12))
    .accessibilityElement(children: .contain).accessibilityIdentifier("routing.strictWarning")
  }

  /// While the page shows a profile the subscription does not run: which one runs, and a button that gives the
  /// subscription this one.
  private func viewingStrip(_ profile: RoutingProfile, _ source: ServerSubscription) -> some View {
    let text: String = if let assigned, assigned.enabled {
      String(localized: "You are looking at “\(profile.name)”. \(source.name) runs “\(assigned.name)” now.")
    } else if let assigned {
      String(localized: "You are looking at “\(profile.name)”. \(source.name) has “\(assigned.name)”, which is turned off.")
    } else {
      String(localized: "You are looking at “\(profile.name)”. \(source.name) has no routing profile now.")
    }
    let use = Button {
      model.launch {
        try await model.editRouting { store in
          // A turned-off profile would run for no one.
          if !profile.enabled { _ = try store.setEnabled(id: profile.id, enabled: true) }
          _ = try store.assign(subscriptionID: source.id, profileID: profile.id)
        }
      }
    } label: {
      Text(profile.enabled ? String(localized: "Use for \(source.name)") : String(localized: "Turn on and use for \(source.name)"))
        .font(.subheadline.weight(.semibold)).padding(.horizontal, 12).padding(.vertical, 7)
    }
    .buttonStyle(AppPrimaryButtonStyle()).disabled(model.busy).accessibilityIdentifier("routing.use")
    let back = Button("Back to current") { model.routingViewedID = nil }
      .buttonStyle(.borderless).underline().foregroundStyle(RoutingColors.caution.foreground).accessibilityIdentifier("routing.back")
    return VStack(alignment: .leading, spacing: 8) {
      Text(text).font(.subheadline).foregroundStyle(RoutingColors.caution.foreground)
      // Side by side when they fit, else one under the other.
      ViewThatFits(in: .horizontal) {
        HStack(spacing: 14) { use; back }
        VStack(alignment: .leading, spacing: 8) { use; back }
      }
      .font(.subheadline)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(.horizontal, 12).padding(.vertical, 10)
    .background(RoutingColors.caution.background, in: RoundedRectangle(cornerRadius: 12))
    .accessibilityElement(children: .contain).accessibilityIdentifier("routing.viewing")
  }

  // MARK: The steps

  private var networkStep: some View {
    RoutingStep(number: 1, title: String(localized: "Network routes"), stop: stopStep == 1,
                dim: (stopStep != nil && stopStep != 1) || (stopStep == nil && noProfiles),
                identifier: "routing.step.network", open: { routes = true }) {
      EmptyView()
    } content: {
      let routes = networkRoutes
      if routes.all && routes.excluded.isEmpty {
        Text("All addresses go into the VPN.").font(.footnote).foregroundStyle(AppPalette.secondary)
      } else {
        VStack(alignment: .leading, spacing: 2) {
          Text(verbatim: "\(String(localized: "Included routes")): \(routes.all ? String(localized: "All addresses") : RoutingWords.join(routes.included))")
          Text(verbatim: "\(String(localized: "Excluded routes")): \(routes.excluded.isEmpty ? String(localized: "None") : RoutingWords.join(routes.excluded))")
        }
        .font(.footnote).foregroundStyle(AppPalette.secondary)
      }
    }
  }

  private var rulesStep: some View {
    let subtitle = subscription == nil || viewing ? nil : String(localized: "For \(subscription!.name)")
    return RoutingStep(number: 2, title: String(localized: "Rules"), subtitle: subtitle, stop: stopStep == 2,
                       dim: (stopStep != nil && stopStep != 2) || (stopStep == nil && profileInactive),
                       identifier: "routing.step.rules", open: rulesOpen) {
      EmptyView()
    } content: {
      rulesContent
    }
  }

  private var rulesOpen: (() -> Void)? {
    // A profile that is off opens too: turning it on is not the only way to change it.
    guard let shown, !model.busy else { return nil }
    return { editing = RoutingEditorTarget(profileID: shown.id, section: "rules", snapshot: model.policyEditingSnapshot()) }
  }

  @ViewBuilder private var rulesContent: some View {
    if shown == nil && subscription == nil {
      subtle(String(localized: "Choose a server to see the rules it uses."))
    } else if let shown, !shown.enabled {
      subtle(String(localized: "\(shown.name) is turned off, so its rules don’t apply."))
    } else if shown == nil {
      subtle(String(localized: "No routing profile: all traffic goes to the server, unless the server’s own configuration has rules."))
    } else {
      switch overviewState {
      case .ready(let overview)?: lanes(overview)
      case .invalid?: subtle(String(localized: "This profile can’t be read, so its rules aren’t shown.")).accessibilityIdentifier("routing.invalid")
      case .unsupportedVersion?: subtle(String(localized: "This routing profile requires a newer version of Elarni.")).accessibilityIdentifier("routing.unsupportedVersion")
      case .failed?: subtle(String(localized: "Unavailable"))
      case .loading?, nil: ProgressView().frame(maxWidth: .infinity, alignment: .leading)
      }
    }
  }

  private func subtle(_ text: String) -> some View {
    Text(text).font(.footnote).foregroundStyle(AppPalette.secondary).fixedSize(horizontal: false, vertical: true)
  }

  @ViewBuilder private func lanes(_ overview: PolicyOverviewData) -> some View {
    let marked = stopStep == 2 ? outcome?.markedHit : nil
    let builtinActions = overview.rules.compactMap { $0.target.ruleAction }
    let tagWidth = RuleTag.width(builtinActions.isEmpty ? RuleAction.allCases : builtinActions)
    if overview.rules.isEmpty {
      subtle(String(localized: "No rules: every connection goes on to step \(3)."))
    }
    ForEach(Array(overview.rules.enumerated()), id: \.element.id) { index, rule in
      if index > 0 { Divider() }
      PolicyRuleLane(
        rule: rule,
        chips: RuleChips.policyChips(rule, overview: overview),
        tagWidth: tagWidth,
        markedHit: marked,
        dim: marked != nil && marked?.ruleId != rule.id,
        serverRouting: serverRouting
      )
    }
    // How a name meets the network lists matters only when there are any.
    if let note = overview.networkNote {
      Text(RoutingWords.networkNote(note)).font(.caption).foregroundStyle(AppPalette.secondary)
        .opacity(marked != nil ? routingDimmed : 1).accessibilityIdentifier("routing.networkNote")
    }
  }

  private var otherStep: some View {
    let unread = active != nil && rules == nil
    let direct = !unread && restServer != nil && restServer == directRestServer
    return RoutingStep(number: 3, title: String(localized: "Everything else"), stop: stopStep == 3,
                dim: (stopStep != nil && stopStep != 3) || (stopStep == nil && profileInactive),
                identifier: "routing.step.other") {
      if direct { RuleTag(action: .direct) } else if !unread { PolicyTargetTag(target: fallbackTarget, serverRouting: serverRouting) }
    } content: {
      if direct { subtle(String(localized: "By the server configuration’s rules")) }
    }
  }

  // MARK: DNS

  private var dnsFromProfile: Bool { !["default", "custom"].contains(model.settings.profileDNSMode) }

  private var dnsCard: some View {
    let open: (() -> Void)? = if let active, dnsFromProfile, !model.busy { { editing = RoutingEditorTarget(profileID: active.id, section: "dns", snapshot: model.policyEditingSnapshot()) } } else { nil }
    return VStack(alignment: .leading, spacing: 8) {
      Group {
        if let open {
          Button(action: open) {
            HStack { Text("DNS").font(.subheadline.weight(.semibold)); Spacer(); Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(AppPalette.secondary.opacity(0.6)) }
              .contentShape(Rectangle())
          }.buttonStyle(.plain).accessibilityIdentifier("routing.dns.open")
        } else {
          Text("DNS").font(.subheadline.weight(.semibold)).accessibilityAddTraits(.isHeader)
        }
      }
      dnsContent
      // Every state has a way on: the shown profile's DNS while a profile supplies it, even turned off, and Custom DNS,
      // which is the app's, apart from any profile.
      HStack(spacing: 8) {
        if let shown, dnsFromProfile {
          Button("Edit profile DNS") { editing = RoutingEditorTarget(profileID: shown.id, section: "dns", snapshot: model.policyEditingSnapshot()) }
            .accessibilityIdentifier("routing.dns.editProfile")
        }
        Button("Custom DNS") { editingCustomDNS = true }.accessibilityIdentifier("routing.dns.custom")
      }
      .buttonStyle(.bordered).controlSize(.small).font(.footnote).disabled(model.busy)
    }
    .padding(.horizontal, 12).padding(.vertical, 10)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(AppPalette.surface, in: RoundedRectangle(cornerRadius: 12))
    .padding(.leading, 36)
    .opacity(profileInactive ? routingDimmed : 1)
    .accessibilityElement(children: .contain).accessibilityIdentifier("routing.dns")
  }

  @ViewBuilder private var dnsContent: some View {
    if model.settings.profileDNSMode == "custom" {
      subtle(String(localized: "Custom DNS, chosen in Settings → DNS."))
      if let summary = model.settings.customDNSSummary {
        dnsRow(String(localized: "Lookups")) { Text(verbatim: summary).accessibilityIdentifier("routing.dns.customSummary") }
      }
    } else if !dnsFromProfile {
      subtle(String(localized: "1.1.1.1, chosen in Settings → DNS."))
    } else if let rules {
      dnsRows(rules)
    } else if overviewState == .loading {
      ProgressView().frame(maxWidth: .infinity, alignment: .leading)
    } else {
      subtle(String(localized: "From the server’s configuration, else 1.1.1.1."))
    }
  }

  private func dnsRow<Value: View>(_ label: String, @ViewBuilder value: () -> Value) -> some View {
    HStack(alignment: .firstTextBaseline, spacing: 8) {
      Text(label).font(.footnote).foregroundStyle(AppPalette.secondary).frame(width: 72, alignment: .leading)
      VStack(alignment: .leading, spacing: 3) { value() }.font(.footnote).frame(maxWidth: .infinity, alignment: .leading)
    }
  }

  @ViewBuilder private func dnsRows(_ overview: PolicyOverviewData) -> some View {
    let dns = overview.dns
    if let system = dns.system {
      dnsRow(String(localized: "System DNS")) {
        Text(RoutingWords.join(system.names)).lineLimit(2)
        Group {
          if dns.systemDisabledByStrict || model.settings.includeAllNetworks {
            Text("The Strict kill switch keeps lookups off your network: until you choose Standard or Off, these names go to the resolvers below. The list stays saved.")
          } else {
            Text("Only these domains · DNS goes directly to your network")
          }
        }.font(.caption).foregroundStyle(AppPalette.secondary)
      }
      .accessibilityElement(children: .combine).accessibilityIdentifier("routing.dns.system")
    } else if dns.systemDisabledByStrict {
      dnsRow(String(localized: "System DNS")) {
        Text("The Strict kill switch keeps lookups off your network: until you choose Standard or Off, these names go to the resolvers below. The list stays saved.")
          .font(.caption).foregroundStyle(AppPalette.secondary)
      }
      .accessibilityElement(children: .combine).accessibilityIdentifier("routing.dns.system")
    }
    if !dns.systemSuppressed.isEmpty {
      dnsRow(String(localized: "Protected DNS")) {
        Text("System DNS suppressed for protected domains: \(RoutingWords.join(dns.systemSuppressed.map(\.domain))).")
          .font(.caption).foregroundStyle(RoutingColors.caution.foreground)
          .fixedSize(horizontal: false, vertical: true)
      }
      .accessibilityIdentifier("routing.dns.suppressed")
    }
    dnsRow(String(localized: "Lookups")) {
      ForEach(Array(dns.resolvers.enumerated()), id: \.offset) { index, resolver in
        HStack(spacing: 6) {
          let kindText = resolver.type == "DoH" ? "DoH" : resolver.type == "Tcp" ? "TCP" : "UDP"
          Text(verbatim: resolver.type == "DoH" ? "\(resolver.host.isEmpty ? resolver.address : resolver.host) · \(kindText)" : "\(resolver.address) · \(kindText)")
            .lineLimit(1).truncationMode(.middle)
          if let route = resolver.route { PolicyTargetTag(target: route, compact: true) }
        }
        if let caption = RoutingWords.policyResolverCaption(dns.resolvers, index) {
          Text(caption).font(.caption).foregroundStyle(AppPalette.secondary).accessibilityIdentifier("routing.dns.caption.\(index)")
        }
      }
    }
    if overview.warnings.contains(where: { $0.code == "policy_dns_conflict" }) {
      Text("DNS conflict: TCP-only target requires a TCP or DoH resolver.")
        .font(.caption).foregroundStyle(AppPalette.danger)
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityIdentifier("routing.dns.conflict")
    }
    if !dns.hosts.isEmpty {
      dnsRow(String(localized: "Fixed addresses")) {
        Button { showHosts.toggle() } label: {
          HStack(spacing: 2) { Text("\(dns.hosts.count) sites"); Image(systemName: showHosts ? "chevron.up" : "chevron.down").font(.caption2) }
        }.buttonStyle(.plain).accessibilityIdentifier("routing.dns.hosts")
        if showHosts {
          ForEach(dns.hosts.prefix(8), id: \.name) { host in
            HStack { Text(host.name).lineLimit(1); Spacer(); Text(host.address).foregroundStyle(AppPalette.secondary) }
          }
          if dns.hosts.count > 8 { Text("\(dns.hosts.count - 8) more names").font(.caption).foregroundStyle(AppPalette.secondary) }
        }
      }
    }
    dnsRow(String(localized: "Fake DNS")) {
      Text(dns.fakeDns ? String(localized: "On") : String(localized: "Off"))
      Text("Apps get stand-in addresses, so the rules always see the site's name.").font(.caption).foregroundStyle(AppPalette.secondary)
    }
  }

  // MARK: Toolbar

  @ToolbarContentBuilder private var toolbar: some ToolbarContent {
    ToolbarItem(placement: .topBarTrailing) {
      Button("Refresh routing data", systemImage: "arrow.clockwise") {
        if let shown { model.launch { try await model.refreshRoutingData(shown) } }
      }
      .appToolbarIcon().disabled(shown == nil || model.busy).accessibilityIdentifier("routing.refresh")
    }
    ToolbarItem(placement: .topBarTrailing) {
      Menu {
        if let shown {
          Button("Edit routing and DNS", systemImage: "slider.horizontal.3") {
            editing = RoutingEditorTarget(profileID: shown.id, section: "rules", snapshot: model.policyEditingSnapshot())
          }
          Button("Edit JSON", systemImage: "curlybraces") {
            let snap = model.policyEditingSnapshot()
            let resolved = snap.profile(id: shown.id) ?? shown
            sheet = RoutingSheet(kind: .json(resolved, snap))
          }
          Button("Profile details", systemImage: "info.circle") { details = shown.id }
          Divider()
          Button("Share routing profile", systemImage: "square.and.arrow.up") {
            exportTarget = ExportTarget(profileID: shown.id, name: shown.name)
          }
          Button("Duplicate", systemImage: "doc.on.doc") {
            expectingNew = true
            model.launch { try await model.editRouting { _ = try $0.duplicate(id: shown.id) } }
          }
        }
        Button("New profile", systemImage: "plus") { creating = true }
        if let shown {
          if let subscription, shown.id == assignedID {
            Divider()
            Button(String(localized: "Stop using for \(subscription.name)"), systemImage: "xmark.circle") { unassign(subscription) }
              .accessibilityIdentifier("routing.unassign")
          }
          if shown.owner != nil {
            Divider()
            Button("Reset to subscription version", systemImage: "arrow.uturn.backward") { resetting = true }
          }
          Divider()
          Button("Delete", systemImage: "trash", role: .destructive) { deleting = true }
        }
      } label: {
        Label(shown.map { String(localized: "Actions for \($0.name)") } ?? String(localized: "Routing"), systemImage: "ellipsis.circle")
      }
      .appToolbarIcon().disabled(model.busy).accessibilityIdentifier("routing.actions")
    }
  }
}

/// New profile: asks only for its name. Create adds a profile of the editor's defaults under it, which the Routing tab
/// then shows; nothing is assigned, and the page it was asked on stays.
private struct NewRoutingProfileAlert: ViewModifier {
  @Environment(IOSAppModel.self) private var model
  @Binding var isPresented: Bool
  @State private var name = ""

  func body(content: Content) -> some View {
    content
      .onChange(of: isPresented) { _, shown in if shown { name = RoutingDraft(nil).string("Name") } }
      // The domain takes a name of at most 128 bytes.
      .onChange(of: name) { old, new in if new.trimmingCharacters(in: .whitespacesAndNewlines).utf8.count > 128 { name = old } }
      .alert("New profile", isPresented: $isPresented) {
        TextField("Profile name", text: $name)
        Button("Create") { let name = name; model.launch { try await model.createRoutingProfile(named: name) } }
          .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        Button("Cancel", role: .cancel) {}
      }
  }
}

extension View {
  func newRoutingProfileAlert(isPresented: Binding<Bool>) -> some View { modifier(NewRoutingProfileAlert(isPresented: isPresented)) }
}

/// The rules editor the Routing tab pushes: a profile, or a new one, opened on a tab from one snapshot.
struct RoutingEditorTarget: Identifiable, Hashable {
  let profileID: String?
  let section: String
  let snapshot: PolicyEditingSnapshot?
  let id = UUID()
  init(profileID: String?, section: String, snapshot: PolicyEditingSnapshot? = nil) {
    self.profileID = profileID
    self.section = section
    self.snapshot = snapshot
  }
  static func == (lhs: Self, rhs: Self) -> Bool { lhs.id == rhs.id }
  func hash(into hasher: inout Hasher) { hasher.combine(id) }
}

/// Safe portable export sheet target.
struct ExportTarget: Identifiable {
  let id = UUID()
  let profileID: String
  let name: String
}

/// A sheet the Routing tab opens.
struct RoutingSheet: Identifiable {
  enum Kind { case json(RoutingProfile, PolicyEditingSnapshot) }
  let id = UUID()
  let kind: Kind
}
