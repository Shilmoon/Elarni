import SwiftUI

/// The rules editor: a pushed page with the Rules, DNS and Advanced tabs of a routing profile. The desktop's
/// lib/routing_editor.dart and lib/routing_rules_editor.dart are the reference; what a rule means, where a site goes
/// and which rules overlap come from the Rust domain crate (RoutingExplain), asked about the profile as edited.
struct RoutingEditor: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  let profile: RoutingProfile?
  /// The title of the page under this one, for the Back button that asks about unsaved changes.
  var backTitle: String
  /// Shown as a sheet's root (Settings › DNS): Cancel instead of Back.
  var inSheet = false
  /// Settings › DNS's Custom DNS: the DNS tab alone, for every server, saved into the settings.
  private var custom = false
  /// True when opening a new profile or Custom DNS failed to load Rust defaults.
  private let presetsLoadFailed: Bool

  @State private var draft: RoutingDraft
  @State private var baseline: [String: Any]
  @State private var baselinePolicy: RoutingPolicyDocument?
  @State private var snapshot: PolicyEditingSnapshot?
  @State private var openedRevision: UInt64 = 0
  @State private var section: String
  @State private var leaving = false
  @State private var overview: RoutingOverviewData?
  @State private var invalid = false
  /// Each rule's name and list as the crate read it, keyed by stored field ("sites"/"ips") and rule text.
  @State private var labels: [RuleViewKey: RuleView] = [:]
  @State private var lists: RoutingListsData?
  @State private var query = ""
  @State private var check: RoutingCheckData?
  @State private var chip: RuleSelection?
  @State private var movingChipTarget: RuleSelection?
  @State private var adding: GroupSelection?
  @State private var asText: GroupSelection?
  @State private var customRuleSheet: CustomRuleEditorRoute?
  @State private var pickingTargetFor: TargetEditRoute?
  @State private var managingGroups = false
  @State private var conflictMessage: String?
  @State private var saveProblem: String?
  @State private var deletedRemotely = false
  @State private var showChanges = false
  @State private var showAll: Set<RuleAction> = []
  /// What each resolver's site field holds before it is added, by row.
  @State private var systemAdd = ""
  /// A System DNS name that is no name, kept in the field.
  @State private var systemInvalid: String?

  init(profile: RoutingProfile?, initialSection: String = "rules", backTitle: String = String(localized: "Routing"),
       inSheet: Bool = false, initialSnapshot: PolicyEditingSnapshot? = nil) {
    let resolvedProfile = initialSnapshot.flatMap { snap in profile.flatMap { snap.profile(id: $0.id) } } ?? profile
    let resolvedPolicy = initialSnapshot.flatMap { snap in resolvedProfile.flatMap { snap.policy(profileID: $0.id) } } ?? resolvedProfile?.policy
    self.profile = resolvedProfile
    self.backTitle = backTitle
    self.inSheet = inSheet
    presetsLoadFailed = resolvedProfile == nil && (try? RoutingPresets.load()) == nil
    let draft = RoutingDraft(resolvedProfile, policy: resolvedPolicy)
    _draft = State(initialValue: draft)
    _baseline = State(initialValue: draft.composed())
    _baselinePolicy = State(initialValue: draft.policy)
    _snapshot = State(initialValue: initialSnapshot)
    _openedRevision = State(initialValue: initialSnapshot?.revision ?? 0)
    _section = State(initialValue: initialSection)
  }

  /// Custom DNS's editor, as a sheet: its saved fields, or the app's default resolver to start from.
  init(customDNS fields: [String: Any]?) {
    profile = nil
    backTitle = String(localized: "Settings")
    inSheet = true
    custom = true
    presetsLoadFailed = fields == nil && (try? RoutingPresets.load()) == nil
    let draft = RoutingDraft(object: fields ?? RoutingDraft.newCustomDNS, customDNS: true)
    _draft = State(initialValue: draft)
    _baseline = State(initialValue: draft.composed())
    _baselinePolicy = State(initialValue: nil)
    _snapshot = State(initialValue: nil)
    _openedRevision = State(initialValue: 0)
    _section = State(initialValue: "dns")
  }

  struct RuleSelection: Identifiable { let action: RuleAction; let rule: String; var id: String { "\(action.rawValue):\(rule)" } }
  struct GroupSelection: Identifiable { let action: RuleAction; var id: String { action.rawValue } }
  struct CustomRuleEditorRoute: Identifiable {
    let id = UUID()
    let ruleID: String?
    let domains: [String]
    let ips: [String]
    let target: PolicyTarget
  }
  enum TargetEditRoute: Identifiable {
    case customRule(id: String, current: PolicyTarget)
    case managedSource(id: String, current: PolicyTarget)
    var id: String {
      switch self {
      case .customRule(let id, _): "custom:\(id)"
      case .managedSource(let id, _): "managed:\(id)"
      }
    }
    var current: PolicyTarget {
      switch self {
      case .customRule(_, let t), .managedSource(_, let t): t
      }
    }
  }
  private struct OverviewInput: Equatable { let json: String; let files: RoutingFiles; let udp: Bool }
  private struct CheckInput: Equatable { let text: String; let json: String; let invalid: Bool }

  private var files: RoutingFiles { profile?.explainFiles ?? RoutingFiles() }
  private var serverCarriesUdp: Bool { model.selected?.protocolName.uppercased() != "HTTP" }
  private var composed: [String: Any] { draft.composed() }
  private static func sameJSON(_ a: [String: Any], _ b: [String: Any]) -> Bool {
    guard let left = try? JSONSerialization.data(withJSONObject: a, options: [.sortedKeys]),
          let right = try? JSONSerialization.data(withJSONObject: b, options: [.sortedKeys]) else { return false }
    return left == right
  }
  private var activeSnapshot: PolicyEditingSnapshot { snapshot ?? model.policyEditingSnapshot() }
  private var dirty: Bool {
    let current = composed
    if !Self.sameJSON(baseline, current) || baselinePolicy != draft.policy { return true }
    if baselinePolicy != nil || draft.policy != nil {
      let snap = activeSnapshot
      return !RoutingChanges.describe(
        baseline, beforePolicy: baselinePolicy,
        current, afterPolicy: draft.policy,
        name: ruleName,
        targetName: { snap.targetLabel($0) }
      ).isEmpty
    }
    return !RoutingChanges.describe(baseline, current, name: ruleName).isEmpty
  }
  private var budgetSummary: PolicyBudgetSummary? {
    guard let policy = draft.policy else { return nil }
    return model.evaluateDraftPolicyBudget(
      profileID: profile?.id,
      profileObject: composed,
      policy: policy,
      groups: activeSnapshot.policyGroups
    )
  }
  private var title: String {
    if custom { return String(localized: "Custom DNS") }
    let name = draft.string("Name").trimmingCharacters(in: .whitespaces)
    return name.isEmpty ? (profile == nil ? String(localized: "New routing profile") : String(localized: "Edit routing")) : name
  }

  var body: some View {
    let current = composed
    let (changes, describeFailed): ([RoutingChange], Bool) = {
      if baselinePolicy != nil || draft.policy != nil {
        let snap = activeSnapshot
        return (
          RoutingChanges.describe(
            baseline, beforePolicy: baselinePolicy,
            current, afterPolicy: draft.policy,
            name: ruleName,
            targetName: { snap.targetLabel($0) }
          ),
          false
        )
      }
      let changesResult = RoutingChanges.describeResult(baseline, current, name: ruleName)
      let items = (try? changesResult.get()) ?? []
      if case .failure = changesResult { return (items, true) }
      return (items, false)
    }()
    let dirty = !changes.isEmpty || !Self.sameJSON(baseline, current) || baselinePolicy != draft.policy
    AppForm {
      if custom {
        // Its scope, before Save: every server, while it is chosen.
        Section {} footer: {
          Text("Used for every server and routing profile while Custom DNS is chosen in Settings → DNS. Saving chooses it; rules and profile assignments stay as they are.")
            .accessibilityIdentifier("routing.editor.customScope")
        }
      } else {
        Section {
          Picker("Section", selection: $section) {
            Text("Rules").tag("rules"); Text("DNS").tag("dns"); Text("Advanced").tag("advanced")
          }.pickerStyle(.segmented).accessibilityIdentifier("routing.editor.section")
        }
      }
      switch custom ? "dns" : section {
      case "dns": dnsTab
      case "advanced": advancedTab
      default: rulesTab
      }
    }
    .navigationTitle(title).navigationBarTitleDisplayMode(.inline)
    .onAppear {
      if presetsLoadFailed { model.launch { throw IOSAppError.invalidSettings } }
    }
    .navigationBarBackButtonHidden(inSheet || dirty)
    .interactiveDismissDisabled(inSheet && (dirty || model.busy))
    .toolbar {
      if inSheet || dirty {
        ToolbarItem(placement: .topBarLeading) {
          Button { if dirty { leaving = true } else { dismiss() } } label: {
            if inSheet { Text("Cancel") } else { Label(backTitle, systemImage: "chevron.backward").labelStyle(.titleAndIcon) }
          }.accessibilityIdentifier("routing.editor.back")
        }
      }
      ToolbarItem(placement: .confirmationAction) {
        HStack(spacing: 8) {
          if !custom && (draft.canUndo || draft.canRedo) {
            Button { draft.undo(); saveProblem = nil } label: { Image(systemName: "arrow.uturn.backward") }
              .disabled(!draft.canUndo || model.busy)
              .accessibilityLabel("Undo").accessibilityIdentifier("routing.editor.undo")
            Button { draft.redo(); saveProblem = nil } label: { Image(systemName: "arrow.uturn.forward") }
              .disabled(!draft.canRedo || model.busy)
              .accessibilityLabel("Redo").accessibilityIdentifier("routing.editor.redo")
          }
          Button("Save") { save() }.appConfirmButton()
            .disabled(model.busy || deletedRemotely || (budgetSummary?.isWithinBudget == false))
            .accessibilityIdentifier("routing.editor.save")
        }
      }
    }
    .safeAreaInset(edge: .bottom) {
      if !changes.isEmpty || (dirty && describeFailed) {
        Button { showChanges = true } label: {
          HStack {
            if describeFailed {
              Text("Couldn’t complete the operation").font(.subheadline.weight(.semibold))
            } else {
              Text("\(changes.count) changes").font(.subheadline.weight(.semibold))
            }
            Spacer()
            Text("Show").font(.subheadline)
            Image(systemName: "chevron.up").font(.footnote.weight(.semibold))
          }
          .padding(.horizontal, 16).padding(.vertical, 12)
          .foregroundStyle(AppPalette.onAccent)
          .background(describeFailed ? AppPalette.danger : appFill(model.preferences.accent), in: RoundedRectangle(cornerRadius: 14))
          .contentShape(RoundedRectangle(cornerRadius: 14))
        }
        .buttonStyle(.plain).padding(.horizontal, 16).padding(.bottom, 8)
        .accessibilityIdentifier("routing.changes")
      }
    }
    .confirmationDialog(String(localized: "Discard changes?"), isPresented: $leaving, titleVisibility: .visible) {
      Button("Discard", role: .destructive) { dismiss() }
      Button("Cancel", role: .cancel) {}
    } message: { Text("Changes to \(title) are not saved yet.") }
    .sheet(item: $chip) { selection in
      RoutingChipSheet(action: selection.action, rule: selection.rule,
                       view: RoutingWords.editorView(rule: selection.rule, sites: draft.sites(selection.action), labels: labels),
                       files: files,
                       overlap: overview?.overlap(selection.action, selection.rule), name: ruleName,
                       move: { draft.move(selection.rule, from: selection.action, to: $0) },
                       pickDestination: { movingChipTarget = selection },
                       remove: { draft.remove(selection.rule, from: selection.action) },
                       replace: { draft.replace(selection.rule, with: $0, in: selection.action) })
    }
    .sheet(item: $movingChipTarget) { selection in
      PolicyDestinationPickerSheet(
        title: String(localized: "Destination"),
        snapshot: activeSnapshot,
        current: RoutingDraft.builtInTarget(for: selection.action.rawValue),
        excludedGroupIDs: [],
        onSelect: { target in
          draft.moveChip(selection.rule, from: selection.action, to: target)
          saveProblem = nil
        },
        onManageGroups: { managingGroups = true }
      )
    }
    .sheet(item: $adding) { group in
      RoutingAddSheet(action: group.action, files: files, lists: lists, used: usedLists, sources: draft.sources.count,
                      add: { rule, network in draft.add(rule, to: group.action, network: network) },
                      addSource: { draft.addSource(url: $0, destination: group.action.rawValue) })
    }
    .sheet(item: $asText) { group in
      RoutingTextSheet(action: group.action, sites: draft.text(group.action, network: false), ips: draft.text(group.action, network: true)) { sites, ips in
        draft.setText(group.action, network: false, sites)
        draft.setText(group.action, network: true, ips)
      }
    }
    .sheet(item: $customRuleSheet) { route in
      RoutingCustomRuleSheet(
        isNew: route.ruleID == nil,
        domains: route.domains,
        ips: route.ips,
        target: route.target,
        snapshot: activeSnapshot,
        onManageGroups: { managingGroups = true }
      ) { domains, ips, target in
        saveProblem = nil
        if let ruleID = route.ruleID {
          if domains == route.domains && ips == route.ips {
            _ = draft.setCustomRuleTarget(id: ruleID, target: target)
          } else {
            _ = draft.updateCustomRule(id: ruleID, domains: domains, ips: ips, target: target)
          }
        } else {
          _ = draft.addCustomRule(domains: domains, ips: ips, target: target)
        }
      }
    }
    .sheet(item: $pickingTargetFor) { route in
      PolicyDestinationPickerSheet(
        title: String(localized: "Destination"),
        snapshot: activeSnapshot,
        current: route.current,
        excludedGroupIDs: [],
        onSelect: { target in
          saveProblem = nil
          switch route {
          case .customRule(let id, _):
            _ = draft.setCustomRuleTarget(id: id, target: target)
          case .managedSource(let id, _):
            _ = draft.setManagedTarget(sourceID: id, target: target)
          }
        },
        onManageGroups: { managingGroups = true }
      )
    }
    .sheet(isPresented: $managingGroups, onDismiss: { refreshGroupsSnapshotIfUnchanged() }) {
      PolicyGroupsListSheet(snapshot: model.policyEditingSnapshot())
    }
    .sheet(isPresented: $showChanges) {
      RoutingChangesSheet(
        changes: changes,
        describeFailed: describeFailed,
        undo: { change in
          draft.applyRevert(change)
        },
        discard: { draft.load(baseline, policy: baselinePolicy, resetHistory: true) },
        save: save
      )
    }
    .onAppear {
      if !custom && snapshot == nil {
        let captured = model.policyEditingSnapshot()
        snapshot = captured
        openedRevision = captured.revision
        if !dirty, let id = profile?.id, let freshProfile = captured.profile(id: id) {
          let freshDraft = RoutingDraft(freshProfile, policy: captured.policy(profileID: id))
          draft = freshDraft
          baseline = freshDraft.composed()
          baselinePolicy = freshDraft.policy
        }
      }
    }
    .task(id: OverviewInput(json: draft.json, files: files, udp: serverCarriesUdp)) { await loadOverview() }
    .task(id: files) { lists = await RoutingListsCache.shared.lists(files) }
    .task(id: CheckInput(text: query.trimmingCharacters(in: .whitespacesAndNewlines), json: draft.json, invalid: invalid)) { await runCheck() }
    .appErrors()
  }

  // MARK: Explanations

  private func loadOverview() async {
    let input = draft.json
    if overview != nil { try? await Task.sleep(for: .milliseconds(150)) }
    guard !Task.isCancelled else { return }
    do {
      let data = try await RoutingExplain.overview(profile: input, files: files, serverCarriesUdp: serverCarriesUdp)
      overview = data; invalid = false
      for group in data.groups { for rule in group.rules { labels[RuleViewKey(field: rule.field, text: rule.text)] = rule } }
      for resolver in data.dns.resolvers { for item in resolver.sites { labels[RuleViewKey(field: item.field, text: item.text)] = item } }
    } catch RoutingExplain.Failure.invalidRouting { invalid = true }
    catch {}
  }

  private func runCheck() async {
    let text = query.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !text.isEmpty, !invalid else { check = nil; return }
    try? await Task.sleep(for: .milliseconds(150))
    guard !Task.isCancelled else { return }
    check = try? await RoutingExplain.check(profile: draft.json, files: files, target: text, routes: nil)
  }

  /// How a rule reads in a chip or a change line: its name, with a list's size.
  private func ruleName(_ rule: String, network: Bool = false) -> String {
    let primary = network ? "ips" : "sites"
    let fallback = network ? "sites" : "ips"
    guard let view = labels[RuleViewKey(field: primary, text: rule)] ?? labels[RuleViewKey(field: fallback, text: rule)] else { return rule }
    return RoutingWords.name(view)
  }
  private func ruleName(_ rule: String) -> String { ruleName(rule, network: false) }

  /// The lists the profile has in a group already, by rule.
  private var usedLists: [String: RuleAction] {
    var used: [String: RuleAction] = [:]
    for action in RuleAction.allCases {
      let sites = draft.sites(action)
      for rule in draft.rules(action) where RoutingWords.editorView(rule: rule, sites: sites, labels: labels)?.list != nil {
        used[rule] = used[rule] ?? action
      }
    }
    return used
  }

  // MARK: Rules

  @ViewBuilder private var rulesTab: some View {
    if let conflictMessage {
      Section {
        VStack(alignment: .leading, spacing: 8) {
          Text(conflictMessage).font(.footnote).foregroundStyle(AppPalette.warning)
          Button("Reload") { reloadAtomically() }
            .buttonStyle(.bordered).accessibilityIdentifier("routing.editor.reload")
        }
      }
    }
    if let saveProblem {
      Section {
        Text(saveProblem).font(.footnote).foregroundStyle(AppPalette.danger)
          .accessibilityIdentifier("routing.editor.saveProblem")
      }
    }
    if let budget = budgetSummary, let problem = budget.localizedProblem {
      Section {
        Label(problem, systemImage: "exclamationmark.triangle.fill")
          .font(.footnote).foregroundStyle(AppPalette.danger)
          .accessibilityIdentifier("routing.editor.budgetWarning")
      }
    }
    Section {
      HStack(spacing: 8) {
        Image(systemName: "magnifyingglass").foregroundStyle(AppPalette.secondary)
        TextField("Check a site", text: $query).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
          .accessibilityIdentifier("routing.editor.check")
      }
      if !query.trimmingCharacters(in: .whitespaces).isEmpty {
        if invalid {
          Text("The rules as edited can’t be read, so the check can’t run.").font(.footnote).foregroundStyle(AppPalette.secondary)
        } else if let check { checkResult(check) }
      }
    } footer: { Text("Checked from the top; the first group that matches decides.") }
    if draft.policy != nil {
      let seq = draft.effectiveSequence
      ForEach(Array(seq.enumerated()), id: \.offset) { index, rule in
        switch rule {
        case .builtin(let rawAction):
          if let action = RuleAction(rawValue: rawAction) {
            group(action, sequenceIndex: index, sequenceCount: seq.count)
          }
        case .custom(let id, let domains, let ips, let target):
          customRuleSection(id: id, domains: domains, ips: ips, target: target, index: index, total: seq.count)
        case .managed(let sourceID, let target):
          managedRuleSection(sourceID: sourceID, target: target, index: index, total: seq.count)
        }
      }
    } else {
      ForEach(draft.order, id: \.self) { action in group(action) }
      managedSection
    }
    Section {
      AppActionRow("Add custom rule", systemImage: "plus.circle") {
        customRuleSheet = CustomRuleEditorRoute(ruleID: nil, domains: [], ips: [], target: .proxy)
      }
      .disabled(model.busy || draft.effectiveSequence.count >= RoutingDraft.maxPolicyRules)
      .accessibilityIdentifier("routing.editor.addCustomRule")
      if activeSnapshot.policyGroupsEnabled || !activeSnapshot.policyGroups.isEmpty || draft.policy != nil {
        AppActionRow(
          activeSnapshot.policyGroups.isEmpty
            ? String(localized: "Server groups")
            : String(localized: "Server groups (\(activeSnapshot.policyGroups.count))"),
          systemImage: "rectangle.stack"
        ) {
          managingGroups = true
        }
        .disabled(model.busy)
        .accessibilityIdentifier("routing.editor.serverGroups")
      }
    } footer: {
      Text("Send specific sites or lists to a single server (no group needed) or a shared server group.")
    }
    Section {
      Picker("Everything else", selection: Binding(get: { draft.proxyFallback }, set: { draft.proxyFallback = $0 })) {
        Text("Use proxy").tag(true); Text("Connect directly").tag(false)
      }.accessibilityIdentifier("routing.editor.fallback")
    }
  }

  @ViewBuilder private func checkResult(_ check: RoutingCheckData) -> some View {
    if check.target == nil {
      Text("Enter a site name or an address.").font(.footnote).foregroundStyle(AppPalette.secondary)
    } else {
      VStack(alignment: .leading, spacing: 4) {
        FlowLayout(spacing: 6, lineSpacing: 4) {
          if check.uncertain { Text("May be") }
          if let action = check.action { RuleTag(action: action) }
          Text(check.hit.map { String(format: String(localized: "by %@"), ruleName($0.rule)) }
            ?? String(localized: "No rule takes it, so it goes where everything else goes."))
        }
        Group {
          ForEach(check.alsoMatch, id: \.rule) { also in
            Text(String(localized: "\(ruleName(also.rule)) in \(RoutingWords.action(also.action)) also has it, but \(check.action.map(RoutingWords.action) ?? "") is checked first."))
          }
          if let note = check.note {
            Text(note == "addressNext" ? String(localized: "No site rule takes it, so Xray checks its address against the network rules next. Enter the address to check that.")
              : String(localized: "Network rules above are checked against its address first. Enter the address to check them."))
          }
          if !check.unchecked.isEmpty { Text("Not checked, their contents are not read: \(check.unchecked.map(ruleName).joined(separator: ", "))") }
          if let dns = check.dns {
            Text(RoutingWords.checkDNS(dns, overview?.dns, systemDNSUnavailable: model.settings.includeAllNetworks))
              .accessibilityIdentifier("routing.editor.check.dns")
          }
        }.font(.footnote).foregroundStyle(AppPalette.secondary)
      }
      .accessibilityElement(children: .combine).accessibilityIdentifier("routing.editor.check.result")
    }
  }

  private func chips(_ action: RuleAction) -> (named: [RuleChip], singles: [RuleChip]) {
    var named: [RuleChip] = [], singles: [RuleChip] = []
    let sites = draft.sites(action)
    for rule in draft.rules(action) {
      let view = RoutingWords.editorView(rule: rule, sites: sites, labels: labels)
      let isPlain = view?.plain == true
      let chip = RuleChip(rule: rule, name: view.map { RoutingWords.label($0) } ?? rule,
                          detail: isPlain ? String(localized: "contains") : RoutingWords.size(view?.list), overlap: overview?.overlap(action, rule))
      if view?.list == nil && chip.detail == nil { singles.append(chip) } else { named.append(chip) }
    }
    return (named, singles)
  }

  // Single sites past this many share one chip until it is opened.
  private static let shownSingles = 8

  private func group(_ action: RuleAction, sequenceIndex: Int? = nil, sequenceCount: Int = 3) -> some View {
    let (named, singles) = chips(action)
    let collapse = singles.count > Self.shownSingles && !showAll.contains(action)
    let order = draft.order
    let count = named.count + singles.count
    let canMoveUp = sequenceIndex.map { $0 > 0 } ?? (order.first != action)
    let canMoveDown = sequenceIndex.map { $0 < sequenceCount - 1 } ?? (order.last != action)
    return Section {
      // The header and its chips share one row, so the chips sit right under it.
      VStack(alignment: .leading, spacing: 10) {
        HStack(spacing: 8) {
          RuleTag(action: action)
          Text(count == 0 ? String(localized: "No rules") : String(localized: "\(count) rules")).font(.subheadline).foregroundStyle(AppPalette.secondary)
          Spacer()
          Menu {
            Button("Move up", systemImage: "arrow.up") {
              if let sequenceIndex { draft.shiftPolicyRule(at: sequenceIndex, by: -1) } else { draft.shift(action, by: -1) }
            }.disabled(!canMoveUp)
            Button("Move down", systemImage: "arrow.down") {
              if let sequenceIndex { draft.shiftPolicyRule(at: sequenceIndex, by: 1) } else { draft.shift(action, by: 1) }
            }.disabled(!canMoveDown)
            Button("Edit as text", systemImage: "text.alignleft") { asText = GroupSelection(action: action) }
            if action == .direct {
              Button {
                model.launch { try draft.addRussianSites() }
              } label: { Text("Russian sites direct"); Text(".ru, .рф, .su and these services' other domains") }
            }
          } label: {
            Image(systemName: "ellipsis.circle").imageScale(.large).frame(width: 36, height: 30).contentShape(Rectangle())
          }
          .buttonStyle(.borderless)
          .accessibilityLabel(Text("Actions for \(RoutingWords.action(action))"))
          .accessibilityIdentifier("routing.editor.group.\(action.rawValue).menu")
        }
        .accessibilityElement(children: .contain).accessibilityIdentifier("routing.editor.group.\(action.rawValue)")
        if count > 0 {
          FlowLayout(spacing: 6, lineSpacing: 6) {
            ForEach(named + (collapse ? Array(singles.prefix(Self.shownSingles)) : singles)) { chip in
              Button { self.chip = RuleSelection(action: action, rule: chip.rule) } label: { RuleChipView(chip: chip) }
                .buttonStyle(.plain)
                .accessibilityIdentifier("routing.editor.chip.\(action.rawValue).\(chip.rule)")
            }
            if collapse {
              Button { showAll.insert(action) } label: { MoreChip(count: singles.count - Self.shownSingles) }.buttonStyle(.plain)
            }
          }
          .padding(.bottom, 2)
        }
      }
      AppActionRow("Add", systemImage: "plus") { adding = GroupSelection(action: action) }
        .accessibilityIdentifier("routing.editor.add.\(action.rawValue)")
    }
  }

  private func customRuleSection(id: String, domains: [String], ips: [String], target: PolicyTarget, index: Int, total: Int) -> some View {
    let snap = activeSnapshot
    let allMatchers = domains + ips
    return Section {
      VStack(alignment: .leading, spacing: 8) {
        HStack(spacing: 8) {
          Button { pickingTargetFor = .customRule(id: id, current: target) } label: {
            PolicyTargetBadge(target: target, label: snap.targetLabel(target))
          }
          .buttonStyle(.plain)
          .accessibilityIdentifier("routing.editor.custom.\(id).target")
          Text(allMatchers.count == 1 ? String(localized: "1 matcher") : String(localized: "\(allMatchers.count) matchers"))
            .font(.subheadline).foregroundStyle(AppPalette.secondary)
          Spacer()
          Menu {
            Button("Move up", systemImage: "arrow.up") { draft.shiftPolicyRule(at: index, by: -1) }.disabled(index == 0)
            Button("Move down", systemImage: "arrow.down") { draft.shiftPolicyRule(at: index, by: 1) }.disabled(index >= total - 1)
            Button("Change destination", systemImage: "arrow.triangle.branch") { pickingTargetFor = .customRule(id: id, current: target) }
            Button("Edit rule", systemImage: "pencil") {
              customRuleSheet = CustomRuleEditorRoute(ruleID: id, domains: domains, ips: ips, target: target)
            }
            Divider()
            Button("Remove", systemImage: "trash", role: .destructive) { draft.removeCustomRule(id: id) }
          } label: {
            Image(systemName: "ellipsis.circle").imageScale(.large).frame(width: 36, height: 30).contentShape(Rectangle())
          }
          .buttonStyle(.borderless)
          .accessibilityLabel("Actions for custom rule")
          .accessibilityIdentifier("routing.editor.custom.\(id).menu")
        }
        if let subtitle = snap.targetSubtitle(target) {
          Text(subtitle).font(.caption).foregroundStyle(AppPalette.secondary)
        }
        FlowLayout(spacing: 6, lineSpacing: 6) {
          ForEach(allMatchers.prefix(8), id: \.self) { matcher in
            RuleChipView(chip: RuleChip(rule: matcher, name: ruleName(matcher), detail: nil, overlap: nil))
          }
          if allMatchers.count > 8 { MoreChip(count: allMatchers.count - 8) }
        }
      }
      .padding(.vertical, 2)
      .accessibilityElement(children: .contain)
      .accessibilityIdentifier("routing.editor.custom.\(id)")
    }
  }

  private func managedRuleSection(sourceID: String, target: PolicyTarget, index: Int, total: Int) -> some View {
    let snap = activeSnapshot
    let url = (draft.sources.first { $0["id"] as? String == sourceID }?["url"] as? String ?? "").trimmingCharacters(in: .whitespaces)
    let label = url.isEmpty ? String(localized: "downloaded list") : RoutingWords.managedList(url)
    return Section {
      HStack(spacing: 8) {
        Button { pickingTargetFor = .managedSource(id: sourceID, current: target) } label: {
          PolicyTargetBadge(target: target, label: snap.targetLabel(target))
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("routing.editor.managed.\(sourceID).target")
        VStack(alignment: .leading, spacing: 2) {
          Text(label).font(.subheadline).lineLimit(1).truncationMode(.middle)
          if let subtitle = snap.targetSubtitle(target) {
            Text(subtitle).font(.caption).foregroundStyle(AppPalette.secondary)
          }
        }
        Spacer(minLength: 4)
        Menu {
          Button("Move up", systemImage: "arrow.up") { draft.shiftPolicyRule(at: index, by: -1) }.disabled(index == 0)
          Button("Move down", systemImage: "arrow.down") { draft.shiftPolicyRule(at: index, by: 1) }.disabled(index >= total - 1)
          Button("Change destination", systemImage: "arrow.triangle.branch") { pickingTargetFor = .managedSource(id: sourceID, current: target) }
        } label: {
          Image(systemName: "ellipsis.circle").imageScale(.large).frame(width: 36, height: 30).contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .accessibilityLabel("Actions for \(label)")
        .accessibilityIdentifier("routing.editor.managed.\(sourceID).menu")
      }
      .accessibilityElement(children: .contain)
      .accessibilityIdentifier("routing.editor.managed.\(sourceID)")
    }
  }

  /// The downloaded lists whose sites go to a group, checked after every rule; tapping a list lets the user
  /// change its target (including to a server or group) or move it into the ordered rule sequence.
  @ViewBuilder private var managedSection: some View {
    let rows = draft.sources.enumerated().compactMap { index, source -> (Int, String, PolicyTarget, String)? in
      guard let sid = source["id"] as? String, !sid.isEmpty,
            let target = draft.managedTarget(for: sid) else { return nil }
      let url = (source["url"] as? String ?? "").trimmingCharacters(in: .whitespaces)
      return (index, sid, target, url)
    }
    if !rows.isEmpty {
      let snap = activeSnapshot
      let seqOffset = draft.order.count
      Section {
        ForEach(Array(rows.enumerated()), id: \.element.1) { offset, row in
          let (_, sid, target, url) = row
          let seqIndex = seqOffset + offset
          let label = url.isEmpty ? String(localized: "downloaded list") : RoutingWords.managedList(url)
          HStack(spacing: 8) {
            Button { pickingTargetFor = .managedSource(id: sid, current: target) } label: {
              PolicyTargetBadge(target: target, label: snap.targetLabel(target))
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("routing.editor.managed.\(sid).target")
            Text(label).font(.subheadline).lineLimit(1).truncationMode(.middle)
            Spacer(minLength: 4)
            Menu {
              Button("Move above rules", systemImage: "arrow.up") { draft.shiftPolicyRule(at: seqIndex, by: -1) }
              Button("Change destination", systemImage: "arrow.triangle.branch") { pickingTargetFor = .managedSource(id: sid, current: target) }
            } label: {
              Image(systemName: "ellipsis.circle").imageScale(.large).frame(width: 36, height: 30).contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("Actions for \(label)")
          }
        }
      } header: { Text("Downloaded lists — checked after the rules above, in this order").textCase(nil) }
    }
  }

  // MARK: DNS

  @ViewBuilder private var dnsTab: some View {
    let rows = draft.dnsRows
    let dnsLists = Dictionary(draft.sources.filter { $0["destination"] as? String == "dns" }.compactMap { source -> (String, String)? in
      (source["id"] as? String).map { ($0, (source["url"] as? String ?? "").trimmingCharacters(in: .whitespaces)) }
    }, uniquingKeysWith: { first, _ in first })
    Section {
      if let unsupported = draft.dnsUnsupportedProblem {
        Text(unsupported).font(.footnote).foregroundStyle(AppPalette.danger)
          .accessibilityIdentifier("routing.editor.dns.unsupported")
      }
      if let names = draft.system { systemDNS(names) }
      ForEach(Array(rows.enumerated()), id: \.offset) { index, row in resolver(index, row, rows: rows, dnsLists: dnsLists) }
      if !dnsLists.isEmpty && rows.allSatisfy(\.general) {
        Text("Downloaded DNS lists are used only by a resolver that answers some sites.").font(.footnote).foregroundStyle(AppPalette.secondary)
          .accessibilityIdentifier("routing.editor.dns.listsUnused")
      }
      Menu {
        Button("Resolver") { draft.addDNSRow() }.disabled(rows.count >= RoutingDraft.maxDNSRows).accessibilityIdentifier("routing.editor.dns.addResolver")
        Button { draft.system = [] } label: {
          Text("System DNS"); Text("Only these domains · DNS goes directly to your network")
        }.disabled(draft.system != nil).accessibilityIdentifier("routing.editor.dns.addSystem")
      } label: {
        // The whole row opens it, and it takes the tint of the other add rows (AppActionRow).
        Label("Add lookup", systemImage: "plus").frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
      }
        .appActionTint().disabled(model.busy || draft.isDNSUnsupported).accessibilityIdentifier("routing.editor.dns.addLookup")
    } header: {
      HStack(spacing: 6) { Text("Lookups"); Text("asked in this order").foregroundStyle(AppPalette.secondary) }.textCase(nil)
    } footer: { Text("On: it answers only these sites and its DNS lists, and no later resolver is asked for them. Off: it is asked for every other site, in turn.") }
    .textInputAutocapitalization(.never).autocorrectionDisabled()
    Section {
      ForEach($draft.hosts) { $entry in
        HStack(alignment: .center, spacing: 8) {
          VStack(alignment: .leading, spacing: 6) {
            InlineField(title: "Hostname", prompt: "example.com or *.internal.lan", text: $entry.host)
            InlineField(title: "Address", prompt: "IPv4 or IPv6", text: $entry.address)
          }
          Button { draft.hosts.removeAll { $0.id == entry.id } } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(AppPalette.secondary) }
            .buttonStyle(.borderless).frame(minWidth: 44, minHeight: 44).accessibilityLabel(Text("Remove host"))
        }
      }
      AppActionRow("Add DNS host", systemImage: "plus") { draft.hosts.append(DNSHostDraft(host: "", address: "")) }
    } header: {
      ViewThatFits(in: .horizontal) {
        HStack(spacing: 6) { Text("Fixed addresses"); Text("answered without a lookup").foregroundStyle(AppPalette.secondary) }
        VStack(alignment: .leading, spacing: 2) { Text("Fixed addresses"); Text("answered without a lookup").foregroundStyle(AppPalette.secondary) }
      }.textCase(nil)
    }
    .textInputAutocapitalization(.never).autocorrectionDisabled()
    Section {
      Toggle("Fake DNS", isOn: Binding(get: { draft.flag("FakeDNS") }, set: { draft["FakeDNS"] = $0 }))
        .accessibilityIdentifier("routing.editor.fakeDNS")
    } footer: {
      Text("Apps get stand-in addresses, so the rules always see the site's name.")
    }
  }

  private func badge<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
    content().font(.caption.weight(.bold)).frame(width: 22, height: 22).background(Circle().fill(AppPalette.field)).accessibilityHidden(true)
  }

  private func rowAction(_ systemImage: String, _ label: String, identifier: String, enabled: Bool, action: @escaping () -> Void) -> some View {
    Button(action: action) { Image(systemName: systemImage).font(.footnote.weight(.semibold)).frame(minWidth: 32, minHeight: 32) }
      .buttonStyle(.borderless).disabled(!enabled || model.busy).accessibilityLabel(Text(label)).accessibilityIdentifier(identifier)
  }

  /// A removable name: a site, a list or a System DNS name.
  private func removableChip(_ chip: RuleChip, remove: @escaping () -> Void) -> some View {
    HStack(spacing: 4) {
      RuleChipView(chip: chip)
      Button(action: remove) { Image(systemName: "xmark.circle.fill").foregroundStyle(AppPalette.secondary) }
        .buttonStyle(.borderless).accessibilityLabel(Text("Remove \(chip.rule)"))
    }
  }

  /// System DNS: the names the network's own resolver is asked for first, before the resolvers.
  private func systemDNS(_ names: [String]) -> some View {
    func add() {
      if let problem = draft.addSystemNames(systemAdd) {
        systemInvalid = problem
        return
      }
      systemAdd = ""; systemInvalid = nil
    }
    return VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 8) {
        badge { Image(systemName: "wifi") }
        Text("System DNS").font(.subheadline)
        Spacer(minLength: 4)
        rowAction("xmark", String(localized: "Remove System DNS"), identifier: "routing.editor.dns.system.remove", enabled: true) {
          draft.system = nil; systemAdd = ""; systemInvalid = nil
        }
      }
      // Include all networks keeps every lookup inside the tunnel.
      if model.settings.includeAllNetworks {
        Text("The Strict kill switch keeps lookups off your network: until you choose Standard or Off, these names go to the resolvers below. The list stays saved.")
          .font(.footnote).foregroundStyle(AppPalette.danger).accessibilityIdentifier("routing.editor.dns.system.strict")
      } else {
        Group {
          Text("Only these domains · DNS goes directly to your network")
          Text("If the network cannot answer, the next resolver may see this name.")
        }.font(.footnote).foregroundStyle(AppPalette.secondary)
      }
      if !names.isEmpty {
        FlowLayout(spacing: 6, lineSpacing: 6) {
          ForEach(names, id: \.self) { name in
            removableChip(RuleChip(rule: name, name: name, detail: nil, overlap: nil)) { draft.system = names.filter { $0 != name } }
              .accessibilityIdentifier("routing.editor.dns.system.\(name)")
          }
        }
      }
      HStack {
        TextField("Add a name, like *.internal.lan", text: $systemAdd).onSubmit(add)
          .onChange(of: systemAdd) { systemInvalid = nil }
          .accessibilityIdentifier("routing.editor.dns.system.add")
        Button("Add", action: add).buttonStyle(.borderless).disabled(systemAdd.trimmingCharacters(in: .whitespaces).isEmpty)
      }
      if let systemInvalid {
        Text(systemInvalid).font(.footnote).foregroundStyle(AppPalette.danger)
      }
    }
    .padding(.vertical, 4)
    .accessibilityElement(children: .contain).accessibilityIdentifier("routing.editor.dns.system")
  }

  private func resolver(_ index: Int, _ row: DNSRow, rows: [DNSRow], dnsLists: [String: String]) -> some View {
    let generals = rows.filter(\.general).count
    let lastGeneral = row.general && generals == 1
    let earlier = rows.prefix(index).filter(\.general).count
    let caption = switch (row.domains, earlier) {
    case (nil, 0): index == 0 ? String(localized: "Asked first") : String(localized: "Asked for every other site")
    case (nil, 1): String(localized: "Used when the first fails or takes over 2 s")
    case (nil, _): String(localized: "Used when the ones before fail or take over 2 s")
    case (let sites?, _) where sites.isEmpty && row.lists.isEmpty: String(localized: "Used for no site: its site list is empty")
    default: String(localized: "Asked for these sites only")
    }
    let route = overview?.dns.resolvers.indices.contains(index) == true ? overview?.dns.resolvers[index].route : nil
    let type = Binding(get: { draft.dns.rows.indices.contains(index) ? draft.dns.rows[index].type ?? "DoU" : "DoU" }, set: { draft.setDNSType(index, $0) })
    func field(_ key: WritableKeyPath<DNSRow, String>) -> Binding<String> {
      Binding(get: { draft.dnsField(index, key) }, set: { draft.setDNSField(index, key, $0) })
    }
    let reason = lastGeneral ? String(localized: "Keep one resolver for every other site: add another before removing this one or giving it only some sites.")
      : row.lists.isEmpty ? nil : String(localized: "Its downloaded DNS lists need another resolver first: move them, or remove them under Advanced.")
    let others = rows.indices.filter { $0 != index && !rows[$0].general }
    return VStack(alignment: .leading, spacing: 8) {
      // The caption and the lookups' route under it; the row's actions on the right, so a long caption keeps its width.
      HStack(alignment: .top, spacing: 8) {
        badge { Text("\(index + 1)") }
        VStack(alignment: .leading, spacing: 4) {
          Text(caption).font(.subheadline).fixedSize(horizontal: false, vertical: true)
            .accessibilityIdentifier("routing.editor.dns.caption.\(index)")
          if let route {
            HStack(spacing: 6) {
              Text("its lookups go").font(.caption).foregroundStyle(AppPalette.secondary)
              RuleTag(action: route, compact: true)
            }
          }
        }
        Spacer(minLength: 4)
        rowAction("chevron.up", String(localized: "Move up"), identifier: "routing.editor.dns.up.\(index)", enabled: index > 0) { draft.moveDNSRow(index, by: -1) }
        rowAction("chevron.down", String(localized: "Move down"), identifier: "routing.editor.dns.down.\(index)", enabled: index < rows.count - 1) { draft.moveDNSRow(index, by: 1) }
        rowAction("xmark", reason ?? String(localized: "Remove resolver"), identifier: "routing.editor.dns.remove.\(index)", enabled: reason == nil && rows.count > 1) {
          draft.removeDNSRow(index)
        }
      }
      Picker(String(localized: "Resolver \(index + 1)"), selection: type) {
        Text("DoH").tag("DoH"); Text("UDP").tag("DoU")
      }.pickerStyle(.segmented).accessibilityIdentifier("routing.editor.dns.type.\(index)")
      if type.wrappedValue == "DoH" {
        TextField("HTTPS URL", text: field(\.url)).keyboardType(.URL).accessibilityIdentifier("routing.editor.dns.url.\(index)")
        LabeledContent("Bootstrap IP") { TextField("Bootstrap IP", text: field(\.ip)).multilineTextAlignment(.trailing).accessibilityIdentifier("routing.editor.dns.ip.\(index)") }
      } else {
        LabeledContent("Resolver IP") {
          TextField("Resolver IP", text: field(\.ip)).keyboardType(.numbersAndPunctuation).multilineTextAlignment(.trailing).accessibilityIdentifier("routing.editor.dns.ip.\(index)")
        }
      }
      Toggle("Use it only for some sites", isOn: Binding(get: { !row.general }, set: { draft.setDNSScope(index, $0) }))
        .disabled(reason != nil || model.busy).accessibilityIdentifier("routing.editor.dns.explicit.\(index)")
      if let reason { Text(reason).font(.footnote).foregroundStyle(AppPalette.secondary) }
      if let sites = row.domains {
        if !sites.isEmpty || !row.lists.isEmpty {
          FlowLayout(spacing: 6, lineSpacing: 6) {
            ForEach(sites, id: \.self) { site in
              let siteView = labels[RuleViewKey(field: "sites", text: site)]
              removableChip(RuleChip(rule: site, name: siteView.map { RoutingWords.label($0) } ?? site, detail: RoutingWords.size(siteView?.list), overlap: nil)) {
                draft.setDNSSites(index, sites.filter { $0 != site })
              }
            }
            ForEach(row.lists, id: \.self) { id in
              let url = dnsLists[id] ?? ""
              let chip = RuleChipView(chip: RuleChip(rule: id, name: url.isEmpty ? String(localized: "downloaded list") : RoutingWords.managedList(url), detail: nil, overlap: nil))
              if others.isEmpty {
                chip.accessibilityHint(Text("Answered by this resolver: no other one has sites of its own"))
              } else {
                Menu {
                  ForEach(others, id: \.self) { other in
                    Button(String(localized: "Answered by resolver \(other + 1)")) { draft.moveDNSList(id, to: other) }
                  }
                } label: { chip }
                  .accessibilityHint(Text("Choose the resolver that answers this list")).accessibilityIdentifier("routing.editor.dns.list.\(index).\(id)")
              }
            }
          }
        }
        let added = field(\.pending)
        let add = {
          let items = added.wrappedValue.split(whereSeparator: \.isWhitespace).map(String.init)
          var seen = Set(sites)
          if !items.isEmpty { draft.setDNSSites(index, sites + items.filter { seen.insert($0).inserted }) }
          added.wrappedValue = ""
        }
        HStack {
          // Custom DNS has no profile whose geodata files a list reads.
          TextField(custom ? "Add a site…" : "Add a site or a list…", text: added).onSubmit(add)
            .textInputAutocapitalization(.never).autocorrectionDisabled().accessibilityIdentifier("routing.editor.dns.add.\(index)")
          Button("Add", action: add).buttonStyle(.borderless).disabled(added.wrappedValue.trimmingCharacters(in: .whitespaces).isEmpty)
        }
      }
    }
    .padding(.vertical, 4)
    .accessibilityElement(children: .contain).accessibilityIdentifier("routing.editor.dns.\(index)")
  }

  // MARK: Advanced

  private func binding(_ key: String) -> Binding<String> { Binding(get: { draft.string(key) }, set: { draft[key] = $0 }) }

  /// A list file's link, shown from the key or its alias; an edit writes the key alone.
  private func geofile(_ key: String, alias: String) -> Binding<String> {
    Binding(get: { draft.string(key).isEmpty ? draft.string(alias) : draft.string(key) }, set: { draft[key] = $0; draft[alias] = nil })
  }

  private func source(_ index: Int, _ key: String) -> Binding<String> {
    Binding(get: { draft.sources.indices.contains(index) ? draft.sources[index][key] as? String ?? "" : "" }, set: { text in
      guard draft.sources.indices.contains(index) else { return }
      draft.sources[index][key] = text
    })
  }

  @ViewBuilder private var advancedTab: some View {
    Section {
      LabeledContent("Profile name") { TextField("Profile name", text: binding("Name")).multilineTextAlignment(.trailing) }
    }
    Section {
      Picker("Network lists", selection: Binding<String>(get: {
        let value = draft.string("DomainStrategy")
        return ["AsIs", "IPOnDemand"].contains(value) ? value : "IPIfNonMatch"
      }, set: { draft["DomainStrategy"] = $0 as String })) {
        Text("Match only connections made to an address").tag("AsIs")
        VStack(alignment: .leading, spacing: 2) {
          Text("Also match a site's address when no rule matches its name")
          Text("Looks up the address of each such site").font(.caption).foregroundStyle(AppPalette.secondary)
        }.tag("IPIfNonMatch")
        Text("Match a site's address, looked up when a network list is checked").tag("IPOnDemand")
      }
      .pickerStyle(.inline).labelsHidden().accessibilityIdentifier("routing.editor.strategy")
    } header: { Text("Network lists").textCase(nil) } footer: {
      Text("Network rules need an address. This sets when a site’s name is looked up to get one.")
    }
    Section {
      LabeledContent("Sites") { TextField("List URL", text: geofile("Geositeurl", alias: "GeositeUrl")).keyboardType(.URL).multilineTextAlignment(.trailing) }
      LabeledContent("Networks") { TextField("List URL", text: geofile("Geoipurl", alias: "GeoipUrl")).keyboardType(.URL).multilineTextAlignment(.trailing) }
      Toggle("Reduce routing-data size", isOn: Binding(get: { draft.flag("UseChunkFiles") }, set: { draft["UseChunkFiles"] = $0 }))
    } header: { Text("List files").textCase(nil) } footer: {
      Text("Applied at the next routing data refresh. Full files are used if it fails.")
    }
    .textInputAutocapitalization(.never).autocorrectionDisabled()
    Section {
      if draft.sources.isEmpty { Text("None. A list from a URL adds its sites to a group.").foregroundStyle(AppPalette.secondary) }
      ForEach(draft.sources.indices, id: \.self) { index in
        VStack(alignment: .leading, spacing: 8) {
          HStack(spacing: 8) {
            TextField("List URL", text: source(index, "url")).keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
            if draft.sources.count > 1 {
              Button { draft.moveSource(from: index, to: index - 1) } label: { Image(systemName: "arrow.up") }
                .buttonStyle(.borderless).disabled(index == 0)
                .accessibilityLabel(Text("Move up"))
                .accessibilityIdentifier("routing.editor.source.\(index).up")
              Button { draft.moveSource(from: index, to: index + 1) } label: { Image(systemName: "arrow.down") }
                .buttonStyle(.borderless).disabled(index == draft.sources.count - 1)
                .accessibilityLabel(Text("Move down"))
                .accessibilityIdentifier("routing.editor.source.\(index).down")
            }
            Button { draft.removeSource(at: index) } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(AppPalette.secondary) }
              .buttonStyle(.borderless).accessibilityLabel(Text("Remove list"))
          }
          let isDNS = draft.sources[index]["destination"] as? String == "dns"
          let sourceID = draft.sources[index]["id"] as? String
          let effectiveTarget = sourceID.flatMap { draft.managedTarget(for: $0) }
          if !isDNS, let sourceID, let effectiveTarget {
            HStack {
              Text("Sites go to")
              Spacer()
              Button { pickingTargetFor = .managedSource(id: sourceID, current: effectiveTarget) } label: {
                PolicyTargetBadge(target: effectiveTarget, label: activeSnapshot.targetLabel(effectiveTarget))
              }
              .buttonStyle(.plain)
              .accessibilityIdentifier("routing.editor.source.\(index).destination")
            }
            Button("Use for Direct DNS instead") { draft.setSourceDestination(at: index, destination: "dns") }
              .font(.caption).buttonStyle(.borderless)
          } else {
            Picker("Sites go to", selection: Binding(
              get: { draft.sources.indices.contains(index) ? draft.sources[index]["destination"] as? String ?? "block" : "block" },
              set: { draft.setSourceDestination(at: index, destination: $0) }
            )) {
              ForEach(RuleAction.allCases, id: \.self) { Text(RoutingWords.action($0)).tag($0.rawValue) }
              Text("Direct DNS").tag("dns")
            }
          }
          Picker("Match", selection: source(index, "matchMode")) { Text("Exact domains").tag("exact"); Text("Include subdomains").tag("subdomains") }
            .pickerStyle(.segmented)
        }.padding(.vertical, 4)
      }
      AppActionRow("Add a list", systemImage: "plus") { draft.addSource(destination: "block") }.disabled(draft.sources.count >= RoutingDraft.maxSources)
    } header: { Text("Downloaded domain lists").textCase(nil) } footer: {
      Text("A public HTTPS list: one domain per line, a hosts file or domain rules. Use sources you trust.")
    }
    Section { Text("Other provider fields are preserved. Edit JSON is available for the complete profile.").font(.footnote).foregroundStyle(AppPalette.secondary) }
  }

  // MARK: Save

  /// Saves as the previous editor did; a profile the store refuses keeps the page open with the error.
  /// Revision conflicts surface cleanly with an explicit Reload option instead of silently overwriting.
  private func save() {
    if custom { return saveCustomDNS() }
    saveProblem = nil
    conflictMessage = nil
    if let budget = budgetSummary, let problem = budget.localizedProblem {
      saveProblem = problem
      return
    }
    let expectedRevision = snapshot?.revision ?? openedRevision
    model.launch {
      do {
        let text = try prettyJSON(draft.validated())
        let savedID = try await model.saveRoutingProfile(
          profileID: profile?.id,
          content: text,
          policy: draft.policy,
          expectedRevision: expectedRevision,
          discardRemovedPolicyRules: true
        )
        let fresh = model.policyEditingSnapshot()
        snapshot = fresh
        openedRevision = fresh.revision
        baseline = draft.composed()
        baselinePolicy = draft.policy
        draft.clearHistory()
        // The Routing tab shows a profile just made.
        if profile == nil { model.routingViewedID = savedID }
        // A page under a sheet does not go back: the change list closes first.
        if showChanges { showChanges = false; try? await Task.sleep(for: .milliseconds(450)) }
        dismiss()
      } catch RoutingStoreError.policy(let err) where err.code == "policy_revision_conflict" {
        conflictMessage = model.describe(RoutingStoreError.policy(err))
        if showChanges { showChanges = false }
      } catch RoutingStoreError.policy(let err) {
        saveProblem = model.describe(RoutingStoreError.policy(err))
        if showChanges { showChanges = false }
      }
    }
  }

  private func reloadAtomically() {
    let fresh = model.policyEditingSnapshot()
    snapshot = fresh
    openedRevision = fresh.revision
    conflictMessage = nil
    saveProblem = nil
    if let id = profile?.id {
      if let reloaded = fresh.profile(id: id) {
        let next = RoutingDraft(reloaded, policy: fresh.policy(profileID: id))
        draft = next
        baseline = next.composed()
        baselinePolicy = next.policy
        deletedRemotely = false
      } else {
        deletedRemotely = true
        saveProblem = String(localized: "This routing profile was deleted.")
      }
    }
  }

  /// Refreshes available server groups after closing Server groups, while keeping `openedRevision` consistent
  /// when the user has not yet edited the profile (or keeping their edits cleanly).
  private func refreshGroupsSnapshotIfUnchanged() {
    let fresh = model.policyEditingSnapshot()
    if !dirty {
      snapshot = fresh
      openedRevision = fresh.revision
      if let id = profile?.id {
        if let reloaded = fresh.profile(id: id) {
          let next = RoutingDraft(reloaded, policy: fresh.policy(profileID: id))
          draft = next
          baseline = next.composed()
          baselinePolicy = next.policy
          deletedRemotely = false
        } else {
          deletedRemotely = true
          saveProblem = String(localized: "This routing profile was deleted.")
        }
      }
    } else if let existing = snapshot {
      // Keep the draft's original `openedRevision` so any concurrent edit to this profile still surfaces
      // `policy_revision_conflict` cleanly on Save; refresh group list only when revision matches, else flag reload.
      if fresh.revision == existing.revision {
        snapshot = fresh
      } else {
        // Group creation/edit bumped catalog revision; update snapshot only if this profile's own stored bytes
        // and policy are unchanged since open so newly created groups can be chosen immediately without losing edits.
        let sameProfile: Bool = {
          guard let id = profile?.id else { return true }
          return existing.profile(id: id)?.json == fresh.profile(id: id)?.json
            && existing.policy(profileID: id) == fresh.policy(profileID: id)
        }()
        if sameProfile {
          snapshot = fresh
          openedRevision = fresh.revision
        } else {
          conflictMessage = model.describe(RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict")))
        }
      }
    }
  }
}

extension RoutingEditor {
  /// Custom DNS's Save: its DNS fields as the domain checks them, and the choice of them for every server, in one
  /// settings change. A refusal keeps the page open with the error and the working settings as they were.
  fileprivate func saveCustomDNS() {
    model.launch {
      let allowed = try RoutingPresets.load().customDNSFields
      guard !allowed.isEmpty else { throw IOSAppError.invalidSettings }
      let fields = try draft.validated().filter { allowed.contains($0.key) }
      guard let text = RoutingDomainDecoder.customDNSText(fields) else { throw IOSAppError.invalidSettings }
      var next = model.settings
      next.customDNS = text
      next.profileDNSMode = "custom"
      try await model.saveSettings(next)
      baseline = draft.composed()
      if showChanges { showChanges = false; try? await Task.sleep(for: .milliseconds(450)) }
      dismiss()
    }
  }
}

/// The lists of each set of files, read once while the app runs.
@MainActor final class RoutingListsCache {
  static let shared = RoutingListsCache()
  private var lists: [RoutingFiles: RoutingListsData] = [:]
  func lists(_ files: RoutingFiles) async -> RoutingListsData? {
    if let known = lists[files] { return known }
    guard let data = try? await RoutingExplain.lists(files: files) else { return nil }
    if lists.count > 8 { lists.removeAll() }
    lists[files] = data
    return data
  }
}
