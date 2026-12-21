import SwiftUI
import UniformTypeIdentifiers

// Shared policy editing models, server eligibility classification, destination picker, shared server-group
// editor, delete-impact confirmation sheet, identity/target repair sheet, and safe portable export sheet.
// Runtime live group status, live member switching, and live Check-a-site UI are intentionally omitted (PR 35B).

extension PolicyGroup: Identifiable {}

// MARK: - Eligibility & Editing Models

enum PolicyServerEligibility: Equatable {
  case eligible
  case chained
  case ambiguous
  case hidden
  case cycle
  case unsupported(reason: String?)
  case missing

  /// `answer`: what `SubscriptionStore.policyEligibility()` says of the server; nil when it knows no such server.
  init(_ answer: String?) {
    self = switch answer {
    case nil: .missing
    case "eligible": .eligible
    case "chained": .chained
    case "ambiguous": .ambiguous
    case "groupCycle": .cycle
    case "hidden": .hidden
    case "telegram": .unsupported(reason: "telegram")
    default: .unsupported(reason: nil)
    }
  }

  var isEligible: Bool { self == .eligible }

  var errorCode: String {
    switch self {
    case .eligible: ""
    case .chained: "policy_target_chained"
    case .ambiguous: "policy_target_ambiguous"
    case .hidden: "policy_member_unavailable"
    case .cycle: "policy_group_cycle"
    case .unsupported: "policy_member_unavailable"
    case .missing: "policy_reference_missing"
    }
  }

  var domainError: PolicyDomainError {
    let reason: String? = switch self {
    case .unsupported(let r): r
    case .hidden: "hiddenNode"
    default: nil
    }
    return PolicyDomainError(code: errorCode, reason: reason)
  }

  var localizedReason: String {
    switch self {
    case .eligible:
      ""
    case .chained:
      String(localized: "Chains through another server and cannot be used as a routing target.")
    case .ambiguous:
      String(localized: "Chooses among multiple servers and cannot be used as a single target.")
    case .hidden:
      String(localized: "Hidden server. Show it again before using it as a target.")
    case .cycle:
      String(localized: "Contains a group cycle and cannot be used as a routing target.")
    case .unsupported(let reason):
      switch reason {
      case "telegram":
        String(localized: "Telegram proxies cannot be used as routing targets.")
      default:
        String(localized: "Unsupported server configuration for per-rule routing.")
      }
    case .missing:
      String(localized: "This server is no longer available.")
    }
  }
}

struct PolicyServerChoice: Identifiable, Equatable {
  let ref: PolicyServerRef
  let name: String
  let subscriptionName: String
  let protocolName: String
  let transport: String
  let security: String
  let location: ServerLocation?
  let eligibility: PolicyServerEligibility
  let isDuplicateName: Bool

  var id: String { "\(ref.subscriptionId):\(ref.nodeId)" }
  var disambiguatedName: String { isDuplicateName ? "\(name) · \(subscriptionName)" : name }

  func matches(_ query: String) -> Bool {
    let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return true }
    return [name, subscriptionName, location?.name ?? "", protocolName, transport, security]
      .contains { $0.localizedCaseInsensitiveContains(trimmed) }
  }
}

struct PolicyBudgetSummary: Equatable {
  static let maxCatalogGroups = 16
  static let maxUniqueServers = TunnelPolicyBudget.ios.maxAdditionalPolicyServers
  static let maxReachableGroups = TunnelPolicyBudget.ios.maxReachableGroups
  static let maxMembersPerGroup = TunnelPolicyBudget.ios.maxMembersPerGroup
  static let maxRouteModelBytes = TunnelPolicyBudget.ios.maxEffectiveRouteModelBytes
  static let maxRules = RoutingDraft.maxPolicyRules

  let uniqueServers: Int
  let reachableGroups: Int
  let maxMembersInReachableGroup: Int
  let ruleCount: Int
  let estimatedRouteModelBytes: Int
  let exceededDimension: String?
  let actualValue: UInt64?
  let allowedValue: UInt64?

  var isWithinBudget: Bool { exceededDimension == nil }

  var localizedProblem: String? {
    guard let dimension = exceededDimension else { return nil }
    let actual = Int64(clamping: actualValue ?? 0)
    let allowed = Int64(clamping: allowedValue ?? 0)
    switch dimension {
    case "additionalUniquePolicyServers":
      return String(localized: "Too many policy servers for iPhone (\(actual) of \(allowed)). Remove a server or share a server group.")
    case "reachablePolicyGroups":
      return String(localized: "Too many server groups in this profile (\(actual) of \(allowed)).")
    case "membersPerReachableGroup":
      return String(localized: "A server group exceeds iPhone’s limit (\(actual) of \(allowed) servers per group).")
    case "effectiveRouteModelBytes":
      return String(localized: "This routing profile exceeds iPhone’s 2 MB policy route limit.")
    case "policyRules":
      return String(localized: "Too many rules in this profile (\(actual) of \(allowed)).")
    case "policyGroups":
      return String(localized: "You can save at most \(allowed) shared server groups.")
    default:
      return String(localized: "This routing configuration exceeds iPhone’s policy budget (\(actual) of \(allowed)).")
    }
  }
}

/// Pure editable draft for a shared `PolicyGroup`, enforcing iOS caps, strategy invariants, and last-member safety.
struct PolicyGroupDraft: Equatable {
  static let maxCatalogGroups = PolicyBudgetSummary.maxCatalogGroups
  static let maxMembersPerGroup = PolicyBudgetSummary.maxMembersPerGroup
  static let maxNameBytes = 128

  var id: String
  var name: String
  var strategy: PolicyGroupStrategy
  var members: [PolicyGroupMember]
  var selectedMemberId: String?
  var blockedReason: PolicyUnavailableReason?
  let isNew: Bool

  init(newID: String = "g-\(UUID().uuidString.lowercased())") {
    self.id = newID
    self.name = ""
    self.strategy = .select
    self.members = []
    self.selectedMemberId = nil
    self.blockedReason = nil
    self.isNew = true
  }

  init(group: PolicyGroup) {
    self.id = group.id
    self.name = group.name
    self.strategy = group.strategy
    self.members = group.members
    self.selectedMemberId = group.selectedMemberId
    self.blockedReason = group.blockedReason
    self.isNew = false
  }

  var trimmedName: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }
  var canAddMember: Bool { members.count < Self.maxMembersPerGroup }
  var canRemoveMember: Bool { members.count > 1 }

  mutating func setStrategy(_ next: PolicyGroupStrategy) {
    guard strategy != next else { return }
    strategy = next
    switch next {
    case .select:
      if selectedMemberId == nil || !members.contains(where: { $0.id == selectedMemberId }) {
        selectedMemberId = members.first?.id
      }
      if selectedMemberId != nil { blockedReason = nil }
    case .fallback, .urlTest:
      selectedMemberId = nil
      if !members.isEmpty { blockedReason = nil }
    }
  }

  mutating func addMember(_ ref: PolicyServerRef, eligibility: PolicyServerEligibility) throws {
    guard eligibility.isEligible else {
      throw RoutingStoreError.policy(eligibility.domainError)
    }
    guard members.count < Self.maxMembersPerGroup else {
      throw RoutingStoreError.policy(PolicyDomainError(
        code: "policy_budget_exceeded",
        reason: "policyBudgetExceeded",
        dimension: "membersPerReachableGroup",
        actual: UInt64(members.count + 1),
        allowed: UInt64(Self.maxMembersPerGroup)
      ))
    }
    guard !members.contains(where: { $0.server == ref }) else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid", reason: "duplicateMember"))
    }
    let member = PolicyGroupMember(id: "m-\(UUID().uuidString.lowercased())", server: ref)
    members.append(member)
    if strategy == .select, selectedMemberId == nil {
      selectedMemberId = member.id
    }
    blockedReason = nil
  }

  mutating func removeMember(id: String) throws {
    guard members.count > 1 else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_group_empty", reason: "lastMemberCannotBeRemoved"))
    }
    guard let idx = members.firstIndex(where: { $0.id == id }) else { return }
    members.remove(at: idx)
    if strategy == .select, selectedMemberId == id {
      selectedMemberId = members.first?.id
    }
  }

  mutating func moveMember(from: Int, to: Int) {
    guard members.indices.contains(from), members.indices.contains(to), from != to else { return }
    members.insert(members.remove(at: from), at: to)
  }

  mutating func selectMember(id: String) {
    guard strategy == .select, members.contains(where: { $0.id == id }) else { return }
    selectedMemberId = id
    blockedReason = nil
  }

  func validate(
    existingGroupCount: Int,
    eligibility: (PolicyServerRef) -> PolicyServerEligibility
  ) throws -> PolicyGroup {
    if isNew && existingGroupCount >= Self.maxCatalogGroups {
      throw RoutingStoreError.policy(PolicyDomainError(
        code: "policy_budget_exceeded",
        reason: "policyBudgetExceeded",
        dimension: "policyGroups",
        actual: UInt64(existingGroupCount + 1),
        allowed: UInt64(Self.maxCatalogGroups)
      ))
    }
    let cleanName = trimmedName
    guard !cleanName.isEmpty, cleanName.utf8.count <= Self.maxNameBytes,
          !cleanName.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid", reason: "invalidGroupName"))
    }
    guard !members.isEmpty else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_group_empty"))
    }
    guard members.count <= Self.maxMembersPerGroup else {
      throw RoutingStoreError.policy(PolicyDomainError(
        code: "policy_budget_exceeded",
        reason: "policyBudgetExceeded",
        dimension: "membersPerReachableGroup",
        actual: UInt64(members.count),
        allowed: UInt64(Self.maxMembersPerGroup)
      ))
    }
    var seenRefs: Set<PolicyServerRef> = []
    var seenIDs: Set<String> = []
    for member in members {
      guard seenIDs.insert(member.id).inserted, seenRefs.insert(member.server).inserted else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid", reason: "duplicateMember"))
      }
      let check = eligibility(member.server)
      guard check.isEligible else { throw RoutingStoreError.policy(check.domainError) }
    }
    let resolvedSelected: String?
    switch strategy {
    case .select:
      guard let sel = selectedMemberId, members.contains(where: { $0.id == sel }) else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_member_unavailable", reason: "missingSelection"))
      }
      resolvedSelected = sel
    case .fallback, .urlTest:
      resolvedSelected = nil
    }
    return PolicyGroup(
      id: id,
      name: cleanName,
      strategy: strategy,
      members: members,
      selectedMemberId: resolvedSelected,
      blockedReason: nil
    )
  }
}

enum PolicyDeleteResolution: Equatable {
  case block
  case replaceWithServer(PolicyServerRef)
  case replaceWithTarget(PolicyTarget)
}

struct PolicyImpactPreview: Equatable {
  struct AffectedRuleItem: Identifiable, Equatable {
    let id: String
    let profileID: String
    let profileName: String
    let profileEnabled: Bool
    let ruleKind: String
    let ruleID: String?
    let sourceID: String?
    let referenceKind: String
    let consequence: String
    let requiresDecision: Bool
  }

  struct AffectedGroupItem: Identifiable, Equatable {
    let id: String
    let groupName: String
    let strategy: PolicyGroupStrategy
    let affectedMemberCount: Int
    let remainingMemberCount: Int
    let selectedMemberAffected: Bool
    let wouldEmptyGroup: Bool
    let wouldBlockGroup: Bool
    let consequence: String
  }

  let revision: UInt64
  let hasImpact: Bool
  let requiresResolution: Bool
  let blockingError: String?
  let affectedRules: [AffectedRuleItem]
  let affectedGroups: [AffectedGroupItem]
  let affectedAssignmentCount: Int
}

struct PolicyPendingIdentityItem: Identifiable, Equatable {
  let id: String
  let expectedRevision: UInt64
  let locator: PolicyBindingLocator
  let previousLabel: String
  let candidateServer: PolicyServerRef
  let candidateIdentityDigest: String
  let candidateLabel: String
  let reason: String
  let detectedRevision: UInt64
}

struct PolicyUnavailableRuleItem: Identifiable, Equatable {
  let id: String
  let profileID: String
  let profileName: String
  let ruleKind: String
  let ruleID: String
  let summary: String
  let reason: PolicyUnavailableReason
}

/// Single-snapshot view of the catalog captured atomically at one `coordinatedRevision`.
/// Every policy editor, raw JSON editor, group editor, and repair sheet opens and reloads from ONE snapshot.
struct PolicyEditingSnapshot {
  let revision: UInt64
  let subscriptions: [ServerSubscription]
  let profiles: [RoutingProfile]
  let assignments: [String: String]
  let policyGroups: [PolicyGroup]
  let profilePolicies: [String: RoutingPolicyDocument]
  let pendingIdentityItems: [PolicyPendingIdentityItem]
  let unavailableRules: [PolicyUnavailableRuleItem]
  let repairSummary: RoutingStore.PolicyRepairSummary
  let serverChoices: [PolicyServerChoice]
  let policyGroupsEnabled: Bool

  func profile(id: String) -> RoutingProfile? { profiles.first { $0.id == id } }
  func policy(profileID: String) -> RoutingPolicyDocument? { profilePolicies[profileID] }
  func group(id: String) -> PolicyGroup? { policyGroups.first { $0.id == id } }
  func serverChoice(for ref: PolicyServerRef) -> PolicyServerChoice? { serverChoices.first { $0.ref == ref } }

  func linkedProfileCount(for groupID: String) -> Int {
    profilePolicies.values.filter { $0.referencedGroupIDs.contains(groupID) }.count
  }

  var blockedOrEmptyGroups: [PolicyGroup] {
    policyGroups.filter { $0.members.isEmpty || $0.blockedReason != nil || ($0.strategy == .select && $0.selectedMemberId == nil) }
  }

  func targetLabel(_ target: PolicyTarget) -> String {
    switch target {
    case .block: String(localized: "routing.group.block", defaultValue: "Block")
    case .direct: String(localized: "routing.group.direct", defaultValue: "Direct")
    case .proxy: String(localized: "Default proxy")
    case .server(let ref):
      serverChoice(for: ref)?.disambiguatedName
        ?? subscriptions.first(where: { $0.id == ref.subscriptionId })?.hiddenNodes.first(where: { $0.id == ref.nodeId })?.name
        ?? String(localized: "Unavailable server")
    case .group(let gid):
      group(id: gid)?.name ?? String(localized: "Unavailable group")
    case .unavailable:
      String(localized: "Unavailable")
    }
  }

  func targetSubtitle(_ target: PolicyTarget) -> String? {
    switch target {
    case .server(let ref):
      guard let choice = serverChoice(for: ref) else { return String(localized: "Server") }
      return "\(String(localized: "Server")) · \(choice.subscriptionName)"
    case .group(let gid):
      guard let g = group(id: gid) else { return String(localized: "Server group") }
      return "\(String(localized: "Server group")) · \(PolicyCopy.strategyTitle(g.strategy))"
    case .unavailable(let reason):
      return PolicyCopy.unavailableReason(reason)
    default:
      return nil
    }
  }
}

struct RoutingExportPreview: Equatable {
  let status: String
  let representable: Bool
  let hasLoss: Bool
  let downgradedServerRules: Int
  let downgradedGroupRules: Int
  let downgradedUnavailableRules: Int
  let downgradedManagedRules: Int
  let snapshottedManagedSources: Int
  let strippedUnknownFields: Int
  let strippedSystemDNSDomains: Int
  let requiresLossConsent: Bool
  let requiresManagedSnapshotConsent: Bool
  let refusalCode: String?
  let refusalReason: String?
  let exportedContent: String?
  let exportedFormat: String?
}

// MARK: - Localized Copy & Reusable Badges

enum PolicyCopy {
  static func strategyTitle(_ strategy: PolicyGroupStrategy) -> String {
    switch strategy {
    case .select: String(localized: "Manual selection")
    case .fallback: String(localized: "Ordered fallback")
    case .urlTest: String(localized: "Fastest available")
    }
  }

  static func strategyDescription(_ strategy: PolicyGroupStrategy) -> String {
    switch strategy {
    case .select: String(localized: "Uses the server you pick from the group. Traffic is blocked if that server is unavailable.")
    case .fallback: String(localized: "Tries servers in order and fails back when a higher-priority server recovers.")
    case .urlTest: String(localized: "Automatically picks the fastest working server in the group.")
    }
  }

  static func unavailableReason(_ reason: PolicyUnavailableReason) -> String {
    switch reason {
    case .missing: String(localized: "Server missing · Traffic is blocked")
    case .identityChanged: String(localized: "Server changed · Confirm server change")
    case .unsupportedChain: String(localized: "Chained server · Traffic is blocked")
    case .excluded: String(localized: "Excluded server · Traffic is blocked")
    }
  }

  static func exportRefusal(_ reason: String?) -> String {
    switch reason {
    case "unsafeRuleOrdering":
      String(localized: "This profile’s rule order cannot be safely converted to a portable Happ profile without changing which rule matches first.")
    case "managedSnapshotMissing":
      String(localized: "Refresh the profile’s downloaded lists before exporting so their contents can be safely verified.")
    case "sensitiveUrl":
      String(localized: "This profile comes from a restricted subscription or contains a protected URL and cannot be exported.")
    case "unsafeProfileName":
      String(localized: "This profile name cannot be safely exported. Rename the profile and try again.")
    case "unsupportedSelector":
      String(localized: "This profile uses a selector that cannot be represented safely in a portable export.")
    case "dnsOverlapUnsafe":
      String(localized: "This profile’s DNS rules would change behavior in portable format and cannot be safely exported.")
    case "sizeLimitExceeded":
      String(localized: "The portable export exceeds the maximum supported profile size.")
    case "roundTripMismatch":
      String(localized: "The portable projection did not match the original routing decisions and was blocked for safety.")
    default:
      String(localized: "This routing profile cannot be safely exported in portable format.")
    }
  }
}

/// Visual destination pill matching `design/palette.json` roles (no hardcoded color literals).
struct PolicyTargetBadge: View {
  let target: PolicyTarget
  let label: String
  var compact = false

  private var colors: (background: Color, foreground: Color) {
    switch target {
    case .block, .unavailable: (AppPalette.dangerBackground, AppPalette.danger)
    case .direct: (AppPalette.infoBackground, AppPalette.info)
    case .proxy, .server, .group: (AppPalette.goodBackground, AppPalette.good)
    }
  }

  private var icon: String {
    switch target {
    case .block: "nosign"
    case .direct: "arrow.right"
    case .proxy: "lock.fill"
    case .server: "server.rack"
    case .group: "rectangle.stack.fill"
    case .unavailable: "exclamationmark.triangle.fill"
    }
  }

  var body: some View {
    HStack(spacing: 4) {
      Image(systemName: icon).imageScale(.small)
      Text(label).lineLimit(1).truncationMode(.tail)
    }
    .font((compact ? Font.caption2 : Font.caption).weight(.semibold))
    .foregroundStyle(colors.foreground)
    .padding(.horizontal, 8).padding(.vertical, 3)
    .background(colors.background, in: Capsule())
    .accessibilityElement(children: .ignore)
    .accessibilityLabel(label)
  }
}

// MARK: - Destination Picker & Server Picker Sheets

struct PolicyDestinationPickerSheet: View {
  @Environment(\.dismiss) private var dismiss
  @Environment(\.dynamicTypeSize) private var dynamicTypeSize
  let title: String
  let snapshot: PolicyEditingSnapshot
  let current: PolicyTarget?
  let excludedGroupIDs: Set<String>
  let onSelect: (PolicyTarget) -> Void
  var onManageGroups: (() -> Void)? = nil

  @State private var search = ""

  private var filteredServers: [PolicyServerChoice] {
    snapshot.serverChoices.filter { $0.matches(search) }
  }

  private var filteredGroups: [PolicyGroup] {
    let trimmed = search.trimmingCharacters(in: .whitespacesAndNewlines)
    return snapshot.policyGroups.filter { group in
      !excludedGroupIDs.contains(group.id) &&
        (trimmed.isEmpty || group.name.localizedCaseInsensitiveContains(trimmed))
    }
  }

  var body: some View {
    NavigationStack {
      AppList {
        if search.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
          Section {
            builtInRow(.block, title: String(localized: "routing.group.block", defaultValue: "Block"), subtitle: String(localized: "Drop matching traffic"))
            builtInRow(.direct, title: String(localized: "routing.group.direct", defaultValue: "Direct"), subtitle: String(localized: "Connect outside the VPN"))
            builtInRow(.proxy, title: String(localized: "Default proxy"), subtitle: String(localized: "Use the selected server on Home"))
          } header: { Text("Standard destinations").textCase(nil) }
        }

        Section {
          if filteredGroups.isEmpty {
            Text(snapshot.policyGroupsEnabled
              ? String(localized: "No shared server groups yet. Create one to share a manual, fallback, or fastest-available pool across rules.")
              : String(localized: "Server groups are not enabled in this build. Choose a single server below without creating a group."))
              .font(.footnote).foregroundStyle(AppPalette.secondary)
          } else {
            ForEach(filteredGroups, id: \.id) { group in
              let unavailable = group.members.isEmpty
              Button {
                onSelect(.group(group.id))
                dismiss()
              } label: {
                HStack(spacing: 10) {
                  VStack(alignment: .leading, spacing: 3) {
                    Text(group.name).foregroundStyle(AppPalette.text).fixedSize(horizontal: false, vertical: true)
                    Text("\(PolicyCopy.strategyTitle(group.strategy)) · \(String(localized: "\(group.members.count) servers"))")
                      .font(.caption).foregroundStyle(AppPalette.secondary)
                    if unavailable {
                      Text("No available servers · Traffic is blocked").font(.caption).foregroundStyle(AppPalette.danger)
                    } else if group.blockedReason != nil || (group.strategy == .select && group.selectedMemberId == nil) {
                      Text("Needs repair · Traffic is blocked").font(.caption).foregroundStyle(AppPalette.warning)
                    }
                  }
                  Spacer(minLength: 8)
                  if current == .group(group.id) { SelectionMark(selected: true) }
                }.frame(minHeight: 44).contentShape(Rectangle())
              }
              .buttonStyle(.plain)
              .disabled(unavailable)
              .opacity(unavailable ? AppPalette.disabledOpacity : 1)
              .accessibilityIdentifier("policy.destination.group.\(group.id)")
            }
          }
          if let onManageGroups, snapshot.policyGroupsEnabled || !snapshot.policyGroups.isEmpty {
            AppActionRow("Manage server groups", systemImage: "rectangle.stack") {
              dismiss()
              onManageGroups()
            }
            .accessibilityIdentifier("policy.destination.manageGroups")
          }
        } header: { Text("Server group").textCase(nil) }

        Section {
          if filteredServers.isEmpty {
            Text(snapshot.serverChoices.isEmpty
              ? String(localized: "No servers in your catalog yet.")
              : String(localized: "No matching servers."))
              .font(.footnote).foregroundStyle(AppPalette.secondary)
          } else {
            ForEach(filteredServers) { choice in
              serverChoiceRow(choice, selected: current == .server(choice.ref)) {
                onSelect(.server(choice.ref))
                dismiss()
              }
            }
          }
        } header: { Text("Server").textCase(nil) } footer: {
          Text("A single fixed server needs no group. Chained, ambiguous, or unsupported servers cannot be picked.")
        }
      }
      .navigationTitle(title).navigationBarTitleDisplayMode(.inline)
      .searchable(text: $search, prompt: Text("Search servers or groups"))
      .toolbar {
        ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
      }
    }
    .accessibilityIdentifier("policy.destinationPicker")
  }

  private func builtInRow(_ target: PolicyTarget, title: String, subtitle: String) -> some View {
    Button {
      onSelect(target)
      dismiss()
    } label: {
      HStack(spacing: 10) {
        VStack(alignment: .leading, spacing: 3) {
          PolicyTargetBadge(target: target, label: title)
          Text(subtitle).font(.caption).foregroundStyle(AppPalette.secondary).fixedSize(horizontal: false, vertical: true)
        }
        Spacer(minLength: 8)
        if current == target { SelectionMark(selected: true) }
      }.frame(minHeight: 44).contentShape(Rectangle())
    }
    .buttonStyle(.plain)
    .accessibilityIdentifier("policy.destination.\(title.lowercased())")
  }

  private func serverChoiceRow(_ choice: PolicyServerChoice, selected: Bool, action: @escaping () -> Void) -> some View {
    Button(action: action) {
      Group {
        if dynamicTypeSize.isAccessibilitySize {
          VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) { LocationFlag(location: choice.location); serverLabels(choice) }
            if selected { SelectionMark(selected: true) }
          }
        } else {
          HStack(spacing: 10) {
            LocationFlag(location: choice.location)
            serverLabels(choice)
            Spacer(minLength: 8)
            if selected { SelectionMark(selected: true) }
          }
        }
      }
      .frame(minHeight: 44).contentShape(Rectangle())
    }
    .buttonStyle(.plain)
    .disabled(!choice.eligibility.isEligible)
    .opacity(choice.eligibility.isEligible ? 1 : AppPalette.disabledOpacity)
    .accessibilityElement(children: .combine)
    .accessibilityLabel("\(choice.name), \(choice.subscriptionName)\(choice.eligibility.isEligible ? "" : ", \(choice.eligibility.localizedReason)")")
    .accessibilityIdentifier("policy.server.\(choice.ref.subscriptionId).\(choice.ref.nodeId)")
  }

  private func serverLabels(_ choice: PolicyServerChoice) -> some View {
    VStack(alignment: .leading, spacing: 3) {
      Text(choice.name).foregroundStyle(AppPalette.text).fixedSize(horizontal: false, vertical: true)
      Text("\(choice.subscriptionName) · \(choice.protocolName.uppercased())")
        .font(.caption).foregroundStyle(AppPalette.secondary).fixedSize(horizontal: false, vertical: true)
      if !choice.eligibility.isEligible {
        Text(choice.eligibility.localizedReason)
          .font(.caption).foregroundStyle(AppPalette.warning).fixedSize(horizontal: false, vertical: true)
      }
    }
  }
}

struct PolicyServerPickerSheet: View {
  @Environment(\.dismiss) private var dismiss
  let title: String
  let choices: [PolicyServerChoice]
  let excludedRefs: Set<PolicyServerRef>
  let onSelect: (PolicyServerChoice) -> Void
  @State private var search = ""

  private var visible: [PolicyServerChoice] {
    choices.filter { !excludedRefs.contains($0.ref) && $0.matches(search) }
  }

  var body: some View {
    NavigationStack {
      AppList {
        if visible.isEmpty {
          AppEmptyState(title: "No servers available", systemImage: "server.rack", message: "Add or unhide an eligible server first.")
        } else {
          Section {
            ForEach(visible) { choice in
              Button {
                onSelect(choice)
                dismiss()
              } label: {
                HStack(spacing: 10) {
                  LocationFlag(location: choice.location)
                  VStack(alignment: .leading, spacing: 3) {
                    Text(choice.name).foregroundStyle(AppPalette.text).fixedSize(horizontal: false, vertical: true)
                    Text("\(choice.subscriptionName) · \(choice.protocolName.uppercased())")
                      .font(.caption).foregroundStyle(AppPalette.secondary).fixedSize(horizontal: false, vertical: true)
                    if !choice.eligibility.isEligible {
                      Text(choice.eligibility.localizedReason)
                        .font(.caption).foregroundStyle(AppPalette.warning).fixedSize(horizontal: false, vertical: true)
                    }
                  }
                  Spacer(minLength: 8)
                }.frame(minHeight: 44).contentShape(Rectangle())
              }
              .buttonStyle(.plain)
              .disabled(!choice.eligibility.isEligible)
              .opacity(choice.eligibility.isEligible ? 1 : AppPalette.disabledOpacity)
              .accessibilityElement(children: .combine)
              .accessibilityLabel("\(choice.name), \(choice.subscriptionName)\(choice.eligibility.isEligible ? "" : ", \(choice.eligibility.localizedReason)")")
              .accessibilityIdentifier("policy.serverPicker.\(choice.ref.subscriptionId).\(choice.ref.nodeId)")
            }
          } footer: {
            Text("Duplicate server names show their subscription to tell them apart.")
          }
        }
      }
      .navigationTitle(title).navigationBarTitleDisplayMode(.inline)
      .searchable(text: $search, prompt: Text("Search servers"))
      .toolbar {
        ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
      }
    }
    .accessibilityIdentifier("policy.serverPicker")
  }
}

// MARK: - Shared Server Groups List & Editor

struct PolicyGroupsListSheet: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  @State private var snapshot: PolicyEditingSnapshot
  @State private var editingDraft: GroupEditorRoute?
  @State private var deletingImpact: GroupDeletePrompt?
  @State private var conflictMessage: String?

  struct GroupEditorRoute: Identifiable {
    let id = UUID()
    let group: PolicyGroup?
    let snapshot: PolicyEditingSnapshot
  }

  struct GroupDeletePrompt: Identifiable {
    let id = UUID()
    let group: PolicyGroup
    let impact: PolicyImpactPreview
  }

  init(snapshot: PolicyEditingSnapshot) {
    _snapshot = State(initialValue: snapshot)
  }

  private var atGroupCap: Bool { snapshot.policyGroups.count >= PolicyGroupDraft.maxCatalogGroups }

  var body: some View {
    NavigationStack {
      AppList {
        if let conflictMessage {
          Section {
            VStack(alignment: .leading, spacing: 8) {
              Text(conflictMessage).font(.footnote).foregroundStyle(AppPalette.warning)
              Button("Reload") { reloadAtomically() }
                .buttonStyle(.bordered).accessibilityIdentifier("policy.groups.reload")
            }
          }
        }
        Section {
          if snapshot.policyGroups.isEmpty {
            AppEmptyState(
              title: "No server groups",
              systemImage: "rectangle.stack",
              message: "Create a shared server group to reuse a manual, fallback, or fastest-available pool across rules."
            )
          } else {
            ForEach(snapshot.policyGroups, id: \.id) { group in
              let linked = snapshot.linkedProfileCount(for: group.id)
              Button {
                editingDraft = GroupEditorRoute(group: group, snapshot: snapshot)
              } label: {
                VStack(alignment: .leading, spacing: 4) {
                  HStack {
                    Text(group.name).font(.headline).foregroundStyle(AppPalette.text).fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(AppPalette.secondary)
                  }
                  Text("\(PolicyCopy.strategyTitle(group.strategy)) · \(String(localized: "\(group.members.count) servers")) · \(linked == 0 ? String(localized: "Not used") : String(localized: "Used by \(linked) profiles"))")
                    .font(.caption).foregroundStyle(AppPalette.secondary).fixedSize(horizontal: false, vertical: true)
                  if group.members.isEmpty {
                    Text("No available servers · Traffic is blocked").font(.caption).foregroundStyle(AppPalette.danger)
                  } else if group.blockedReason != nil || (group.strategy == .select && group.selectedMemberId == nil) {
                    Text("Needs repair · Traffic is blocked").font(.caption).foregroundStyle(AppPalette.warning)
                  }
                }.padding(.vertical, 4).contentShape(Rectangle())
              }
              .buttonStyle(.plain)
              .accessibilityIdentifier("policy.groups.row.\(group.id)")
            }
          }
        } header: {
          Text("Shared server groups (\(snapshot.policyGroups.count) of \(PolicyGroupDraft.maxCatalogGroups))").textCase(nil)
        } footer: {
          if !snapshot.policyGroupsEnabled {
            Text("Server group creation is not enabled in this build.")
          } else if atGroupCap {
            Text("You reached the limit of \(PolicyGroupDraft.maxCatalogGroups) server groups. Delete an unused group before creating another.")
          } else {
            Text("Up to \(PolicyGroupDraft.maxMembersPerGroup) servers per group on iPhone.")
          }
        }

        if snapshot.policyGroupsEnabled {
          Section {
            AppActionRow("New server group", systemImage: "plus") {
              editingDraft = GroupEditorRoute(group: nil, snapshot: snapshot)
            }
            .disabled(model.busy || atGroupCap)
            .accessibilityIdentifier("policy.groups.new")
          }
        }
      }
      .navigationTitle("Server groups").navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .topBarLeading) {
          Button("Reload") { reloadAtomically() }.disabled(model.busy).accessibilityIdentifier("policy.groups.toolbarReload")
        }
        ToolbarItem(placement: .confirmationAction) {
          Button("Done") { dismiss() }.appConfirmButton()
        }
      }
      .sheet(item: $editingDraft, onDismiss: { reloadAtomically() }) { route in
        PolicyGroupEditorView(group: route.group, snapshot: route.snapshot)
      }
      .sheet(item: $deletingImpact, onDismiss: { reloadAtomically() }) { prompt in
        PolicyImpactSheet(
          title: String(localized: "Delete \(prompt.group.name)?"),
          subjectDescription: String(localized: "Deleting this server group affects the routing profiles below."),
          impact: prompt.impact,
          snapshot: snapshot,
          excludedServers: [],
          excludedGroupIDs: [prompt.group.id],
          allowGroupTargetReplacement: true
        ) { expectedRevision, resolution in
          try await model.deletePolicyGroupWithResolution(id: prompt.group.id, expectedRevision: expectedRevision, resolution: resolution)
        } reloadImpact: {
          let fresh = model.policyEditingSnapshot()
          let impact = try model.previewPolicyImpact(mutations: [.deleteGroup(prompt.group.id)])
          return (fresh, impact)
        }
      }
      .appErrors()
    }
    .accessibilityIdentifier("policy.groupsList")
  }

  private func reloadAtomically() {
    snapshot = model.policyEditingSnapshot()
    conflictMessage = nil
  }
}

/// Testable revision-pinned editing state for `PolicyGroupEditorView`.
/// Ensures cancelling group deletion never advances the editor's loaded `expectedRevision`,
/// and reloading after concurrent deletion marks the group deleted and refuses Save.
struct PolicyGroupEditorState {
  enum DeleteAction {
    case alreadyDeleted
    case confirmUnused(expectedRevision: UInt64)
    case confirmImpact(impact: PolicyImpactPreview, snapshot: PolicyEditingSnapshot)
  }

  var snapshot: PolicyEditingSnapshot
  var draft: PolicyGroupDraft
  var baseline: PolicyGroupDraft
  var deletedRemotely = false
  var conflictMessage: String?
  var problem: String?

  init(group: PolicyGroup?, snapshot: PolicyEditingSnapshot) {
    self.snapshot = snapshot
    let initial = group.map(PolicyGroupDraft.init(group:)) ?? PolicyGroupDraft()
    self.draft = initial
    self.baseline = initial
  }

  var dirty: Bool { !deletedRemotely && draft != baseline }
  var canSave: Bool { !deletedRemotely && snapshot.policyGroupsEnabled }
  var linkedCount: Int { draft.isNew ? 0 : snapshot.linkedProfileCount(for: draft.id) }

  /// Evaluates deletion impact WITHOUT advancing `self.snapshot` or its `expectedRevision`,
  /// so cancelling deletion never lets a subsequent Save overwrite concurrent edits.
  mutating func evaluateDelete(
    freshSnapshot: PolicyEditingSnapshot,
    impact: PolicyImpactPreview
  ) -> DeleteAction {
    if !draft.isNew && freshSnapshot.group(id: draft.id) == nil {
      snapshot = freshSnapshot
      deletedRemotely = true
      conflictMessage = nil
      problem = String(localized: "This server group was deleted.")
      return .alreadyDeleted
    }
    if impact.hasImpact {
      return .confirmImpact(impact: impact, snapshot: freshSnapshot)
    }
    // Pin unused deletion to the editor's loaded revision so concurrent edits still conflict cleanly.
    return .confirmUnused(expectedRevision: snapshot.revision)
  }

  /// Atomically reloads both snapshot revision and group state from `fresh`.
  /// If an existing group was deleted concurrently, marks `deletedRemotely` and disables Save so it cannot be recreated.
  mutating func reloadAtomically(from fresh: PolicyEditingSnapshot) {
    snapshot = fresh
    conflictMessage = nil
    problem = nil
    if !draft.isNew {
      if let reloaded = fresh.group(id: draft.id) {
        let next = PolicyGroupDraft(group: reloaded)
        draft = next
        baseline = next
        deletedRemotely = false
      } else {
        deletedRemotely = true
        draft = baseline
        problem = String(localized: "This server group was deleted.")
      }
    }
  }
}

struct PolicyGroupEditorView: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss

  struct DeleteImpactPrompt: Identifiable {
    let id = UUID()
    let impact: PolicyImpactPreview
    let snapshot: PolicyEditingSnapshot
  }

  @State private var editorState: PolicyGroupEditorState
  @State private var addingMember = false
  @State private var discarding = false
  @State private var confirmingUnusedDeleteRevision: UInt64?
  @State private var deletePrompt: DeleteImpactPrompt?

  init(group: PolicyGroup?, snapshot: PolicyEditingSnapshot) {
    _editorState = State(initialValue: PolicyGroupEditorState(group: group, snapshot: snapshot))
  }

  private var snapshot: PolicyEditingSnapshot { editorState.snapshot }
  private var draft: PolicyGroupDraft { editorState.draft }
  private var dirty: Bool { editorState.dirty }
  private var linkedCount: Int { editorState.linkedCount }

  var body: some View {
    NavigationStack {
      AppForm {
        if let conflictMessage = editorState.conflictMessage {
          Section {
            VStack(alignment: .leading, spacing: 8) {
              Text(conflictMessage).font(.footnote).foregroundStyle(AppPalette.warning)
              Button("Reload") { reloadAtomically() }
                .buttonStyle(.bordered).accessibilityIdentifier("policy.groupEditor.reload")
            }
          }
        }
        if let problem = editorState.problem {
          Section {
            Text(problem).font(.footnote).foregroundStyle(AppPalette.danger)
              .accessibilityIdentifier("policy.groupEditor.error")
          }
        }
        if !editorState.deletedRemotely, !draft.isNew,
           draft.members.isEmpty || draft.blockedReason != nil || (draft.strategy == .select && draft.selectedMemberId == nil) {
          Section {
            Label(
              draft.members.isEmpty
                ? String(localized: "No available servers. Traffic is blocked until you add a server.")
                : String(localized: "Select an available server below to unblock this group."),
              systemImage: "exclamationmark.triangle.fill"
            )
            .font(.footnote).foregroundStyle(AppPalette.warning)
          }
        }
        Section {
          InlineField(title: "Name", prompt: "Media", text: $editorState.draft.name)
            .disabled(editorState.deletedRemotely)
            .accessibilityIdentifier("policy.groupEditor.name")
          Picker("Strategy", selection: Binding(get: { draft.strategy }, set: { editorState.draft.setStrategy($0); editorState.problem = nil })) {
            Text("Manual selection").tag(PolicyGroupStrategy.select)
            Text("Ordered fallback").tag(PolicyGroupStrategy.fallback)
            Text("Fastest available").tag(PolicyGroupStrategy.urlTest)
          }
          .disabled(editorState.deletedRemotely)
          .accessibilityIdentifier("policy.groupEditor.strategy")
        } footer: {
          Text(PolicyCopy.strategyDescription(draft.strategy))
        }

        Section {
          if draft.members.isEmpty {
            Text("Add at least one eligible server.").foregroundStyle(AppPalette.secondary)
          }
          ForEach(Array(draft.members.enumerated()), id: \.element.id) { index, member in
            memberRow(index: index, member: member)
          }
          AppActionRow("Add server", systemImage: "plus") { addingMember = true }
            .disabled(editorState.deletedRemotely || !draft.canAddMember || model.busy)
            .accessibilityIdentifier("policy.groupEditor.addMember")
        } header: {
          Text("Servers (\(draft.members.count) of \(PolicyGroupDraft.maxMembersPerGroup))").textCase(nil)
        } footer: {
          if !draft.canAddMember {
            Text("Up to \(PolicyGroupDraft.maxMembersPerGroup) servers per group on iPhone.")
          } else if !draft.canRemoveMember && !draft.members.isEmpty {
            Text("Keep at least one server in the group, or delete the group instead.")
          }
        }

        if !draft.isNew && !editorState.deletedRemotely {
          Section {
            LabeledContent("Used by", value: linkedCount == 0 ? String(localized: "No profiles") : String(localized: "\(linkedCount) profiles"))
            AppActionRow("Delete server group", systemImage: "trash", role: .destructive) { beginDelete() }
              .disabled(model.busy)
              .accessibilityIdentifier("policy.groupEditor.delete")
          }
        }
      }
      .navigationTitle(draft.isNew ? String(localized: "New server group") : draft.trimmedName.isEmpty ? String(localized: "Server group") : draft.trimmedName)
      .navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .cancellationAction) {
          Button("Cancel") { if dirty { discarding = true } else { dismiss() } }
        }
        ToolbarItem(placement: .confirmationAction) {
          Button("Save") { save() }
            .appConfirmButton()
            .disabled(model.busy || !editorState.canSave)
            .accessibilityIdentifier("policy.groupEditor.save")
        }
      }
      .confirmationDialog(String(localized: "Discard changes?"), isPresented: $discarding, titleVisibility: .visible) {
        Button("Discard", role: .destructive) { dismiss() }
        Button("Cancel", role: .cancel) {}
      } message: {
        Text("Changes to this server group are not saved yet.")
      }
      .confirmationDialog(
        "Delete this server group?",
        isPresented: Binding(get: { confirmingUnusedDeleteRevision != nil }, set: { if !$0 { confirmingUnusedDeleteRevision = nil } }),
        titleVisibility: .visible
      ) {
        Button("Delete server group", role: .destructive) {
          let expected = confirmingUnusedDeleteRevision ?? snapshot.revision
          confirmingUnusedDeleteRevision = nil
          model.launch {
            do {
              try await model.deletePolicyGroupWithResolution(id: draft.id, expectedRevision: expected, resolution: nil)
              dismiss()
            } catch RoutingStoreError.policy(let err) where err.code == "policy_revision_conflict" {
              editorState.conflictMessage = model.describe(RoutingStoreError.policy(err))
            }
          }
        }
      }
      .sheet(isPresented: $addingMember) {
        PolicyServerPickerSheet(
          title: String(localized: "Add server"),
          choices: snapshot.serverChoices,
          excludedRefs: Set(draft.members.map(\.server))
        ) { choice in
          do {
            try editorState.draft.addMember(choice.ref, eligibility: choice.eligibility)
            editorState.problem = nil
          } catch {
            editorState.problem = model.describe(error)
          }
        }
      }
      .sheet(item: $deletePrompt) { prompt in
        PolicyImpactSheet(
          title: String(localized: "Delete \(draft.trimmedName)?"),
          subjectDescription: String(localized: "Choose how to update the routing rules that use this group before deleting it."),
          impact: prompt.impact,
          snapshot: prompt.snapshot,
          excludedServers: [],
          excludedGroupIDs: [draft.id],
          allowGroupTargetReplacement: true
        ) { expectedRevision, resolution in
          try await model.deletePolicyGroupWithResolution(id: draft.id, expectedRevision: expectedRevision, resolution: resolution)
          deletePrompt = nil
          dismiss()
        } reloadImpact: {
          let fresh = model.policyEditingSnapshot()
          let freshImpact = try model.previewPolicyImpact(mutations: [.deleteGroup(draft.id)])
          return (fresh, freshImpact)
        }
      }
      .interactiveDismissDisabled(dirty || model.busy)
      .appErrors()
    }
    .accessibilityIdentifier("policy.groupEditor")
  }

  private func memberRow(index: Int, member: PolicyGroupMember) -> some View {
    let choice = snapshot.serverChoice(for: member.server)
    let isSelected = draft.strategy == .select && draft.selectedMemberId == member.id
    return HStack(spacing: 8) {
      if draft.strategy == .select {
        Button { editorState.draft.selectMember(id: member.id) } label: {
          SelectionMark(selected: isSelected).frame(minWidth: 32, minHeight: 32)
        }
        .buttonStyle(.plain).disabled(editorState.deletedRemotely)
        .accessibilityLabel(isSelected ? String(localized: "Selected default") : String(localized: "Choose as default"))
        .accessibilityIdentifier("policy.groupEditor.select.\(member.id)")
      }
      VStack(alignment: .leading, spacing: 2) {
        Text(choice?.name ?? String(localized: "Unavailable server"))
          .foregroundStyle(AppPalette.text).fixedSize(horizontal: false, vertical: true)
        Text(choice?.subscriptionName ?? String(localized: "Unavailable"))
          .font(.caption).foregroundStyle(AppPalette.secondary)
        if let choice, !choice.eligibility.isEligible {
          Text(choice.eligibility.localizedReason).font(.caption).foregroundStyle(AppPalette.danger)
        }
      }
      Spacer(minLength: 4)
      if draft.members.count > 1 {
        Button { editorState.draft.moveMember(from: index, to: index - 1) } label: {
          Image(systemName: "arrow.up").frame(minWidth: 32, minHeight: 32)
        }
        .buttonStyle(.borderless).disabled(editorState.deletedRemotely || index == 0)
        .accessibilityLabel("Move up").accessibilityIdentifier("policy.groupEditor.member.\(index).up")
        Button { editorState.draft.moveMember(from: index, to: index + 1) } label: {
          Image(systemName: "arrow.down").frame(minWidth: 32, minHeight: 32)
        }
        .buttonStyle(.borderless).disabled(editorState.deletedRemotely || index == draft.members.count - 1)
        .accessibilityLabel("Move down").accessibilityIdentifier("policy.groupEditor.member.\(index).down")
      }
      Button {
        do { try editorState.draft.removeMember(id: member.id); editorState.problem = nil }
        catch { editorState.problem = model.describe(error) }
      } label: {
        Image(systemName: "xmark.circle.fill").foregroundStyle(AppPalette.secondary).frame(minWidth: 32, minHeight: 32)
      }
      .buttonStyle(.borderless).disabled(editorState.deletedRemotely || !draft.canRemoveMember)
      .accessibilityLabel("Remove server").accessibilityIdentifier("policy.groupEditor.member.\(index).remove")
    }
  }

  private func save() {
    guard editorState.canSave else { return }
    editorState.problem = nil
    editorState.conflictMessage = nil
    model.launch {
      do {
        try model.saveEditedPolicyGroup(draft, expectedRevision: snapshot.revision)
        dismiss()
      } catch RoutingStoreError.policy(let err) where err.code == "policy_revision_conflict" {
        editorState.conflictMessage = model.describe(RoutingStoreError.policy(err))
      } catch {
        editorState.problem = model.describe(error)
      }
    }
  }

  private func beginDelete() {
    do {
      let fresh = model.policyEditingSnapshot()
      let impact = try model.previewPolicyImpact(mutations: [.deleteGroup(draft.id)])
      switch editorState.evaluateDelete(freshSnapshot: fresh, impact: impact) {
      case .alreadyDeleted:
        break
      case .confirmUnused(let expectedRevision):
        confirmingUnusedDeleteRevision = expectedRevision
      case .confirmImpact(let impact, let impactSnapshot):
        deletePrompt = DeleteImpactPrompt(impact: impact, snapshot: impactSnapshot)
      }
    } catch {
      editorState.problem = model.describe(error)
    }
  }

  private func reloadAtomically() {
    editorState.reloadAtomically(from: model.policyEditingSnapshot())
  }
}

// MARK: - Delete Impact Confirmation Sheet

struct PolicyImpactSheet: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss

  let title: String
  let subjectDescription: String
  @State private var impact: PolicyImpactPreview
  @State private var snapshot: PolicyEditingSnapshot
  let excludedServers: Set<PolicyServerRef>
  let excludedGroupIDs: Set<String>
  let allowGroupTargetReplacement: Bool
  let onConfirm: @MainActor (UInt64, PolicyDeleteResolution) async throws -> Void
  let reloadImpact: @MainActor () throws -> (PolicyEditingSnapshot, PolicyImpactPreview)

  @State private var mode = "block"
  @State private var replacementTarget: PolicyTarget?
  @State private var pickingReplacement = false
  @State private var conflictMessage: String?
  @State private var errorText: String?

  init(
    title: String,
    subjectDescription: String,
    impact: PolicyImpactPreview,
    snapshot: PolicyEditingSnapshot,
    excludedServers: Set<PolicyServerRef>,
    excludedGroupIDs: Set<String>,
    allowGroupTargetReplacement: Bool,
    onConfirm: @escaping @MainActor (UInt64, PolicyDeleteResolution) async throws -> Void,
    reloadImpact: @escaping @MainActor () throws -> (PolicyEditingSnapshot, PolicyImpactPreview)
  ) {
    self.title = title
    self.subjectDescription = subjectDescription
    _impact = State(initialValue: impact)
    _snapshot = State(initialValue: snapshot)
    self.excludedServers = excludedServers
    self.excludedGroupIDs = excludedGroupIDs
    self.allowGroupTargetReplacement = allowGroupTargetReplacement
    self.onConfirm = onConfirm
    self.reloadImpact = reloadImpact
  }

  private var eligibleReplacementServers: [PolicyServerChoice] {
    snapshot.serverChoices.filter { $0.eligibility.isEligible && !excludedServers.contains($0.ref) }
  }

  private var chosenResolution: PolicyDeleteResolution? {
    if mode == "block" { return .block }
    guard let replacementTarget else { return nil }
    if allowGroupTargetReplacement { return .replaceWithTarget(replacementTarget) }
    if case .server(let ref) = replacementTarget { return .replaceWithServer(ref) }
    return nil
  }

  var body: some View {
    NavigationStack {
      AppList {
        if let conflictMessage {
          Section {
            VStack(alignment: .leading, spacing: 8) {
              Text(conflictMessage).font(.footnote).foregroundStyle(AppPalette.warning)
              Button("Reload") { reloadAtomically() }
                .buttonStyle(.bordered).accessibilityIdentifier("policy.impact.reload")
            }
          }
        }
        if let errorText {
          Section { Text(errorText).font(.footnote).foregroundStyle(AppPalette.danger) }
        }
        Section {
          Text(subjectDescription).font(.subheadline).foregroundStyle(AppPalette.secondary)
        }
        if !impact.affectedRules.isEmpty {
          Section("Affected rules (\(impact.affectedRules.count))") {
            ForEach(impact.affectedRules) { item in
              VStack(alignment: .leading, spacing: 3) {
                HStack {
                  Text(item.profileName).font(.headline)
                  if !item.profileEnabled {
                    Text("Off").font(.caption).foregroundStyle(AppPalette.secondary)
                  }
                }
                Text(item.ruleKind == "managed" ? String(localized: "Downloaded list rule") : String(localized: "Custom rule"))
                  .font(.caption).foregroundStyle(AppPalette.secondary)
              }
            }
          }
        }
        if !impact.affectedGroups.isEmpty {
          Section("Affected server groups (\(impact.affectedGroups.count))") {
            ForEach(impact.affectedGroups) { group in
              VStack(alignment: .leading, spacing: 3) {
                Text(group.groupName).font(.headline)
                Text(group.wouldEmptyGroup
                  ? String(localized: "No available servers will remain. Traffic is blocked until repaired.")
                  : group.wouldBlockGroup
                    ? String(localized: "Selected server will be removed. Traffic is blocked until repaired.")
                    : String(localized: "\(group.remainingMemberCount) servers will remain."))
                  .font(.caption).foregroundStyle(group.wouldBlockGroup || group.wouldEmptyGroup ? AppPalette.warning : AppPalette.secondary)
              }
            }
          }
        }
        if impact.affectedAssignmentCount > 0 {
          Section {
            LabeledContent("Affected routing assignments", value: impact.affectedAssignmentCount.formatted())
          }
        }
        Section("Resolution") {
          Picker("Action", selection: $mode) {
            Text("Block affected routes").tag("block")
            Text("Choose a replacement").tag("replace")
          }
          .pickerStyle(.inline).labelsHidden()
          .accessibilityIdentifier("policy.impact.resolution")
          if mode == "replace" {
            Button { pickingReplacement = true } label: {
              HStack {
                Text("Replacement")
                Spacer()
                Text(replacementTarget.map { snapshot.targetLabel($0) } ?? String(localized: "Choose…"))
                  .foregroundStyle(replacementTarget == nil ? appTint(model.preferences.accent) : AppPalette.secondary)
              }
            }
            .accessibilityIdentifier("policy.impact.pickReplacement")
          }
        }
      }
      .navigationTitle(title).navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
        ToolbarItem(placement: .confirmationAction) {
          Button("Confirm", role: .destructive) { confirm() }
            .foregroundStyle(AppPalette.danger)
            .disabled(model.busy || chosenResolution == nil)
            .accessibilityIdentifier("policy.impact.confirm")
        }
      }
      .sheet(isPresented: $pickingReplacement) {
        if allowGroupTargetReplacement {
          PolicyDestinationPickerSheet(
            title: String(localized: "Choose a replacement"),
            snapshot: snapshot,
            current: replacementTarget,
            excludedGroupIDs: excludedGroupIDs
          ) { replacementTarget = $0 }
        } else {
          PolicyServerPickerSheet(
            title: String(localized: "Choose a replacement"),
            choices: eligibleReplacementServers,
            excludedRefs: excludedServers
          ) { replacementTarget = .server($0.ref) }
        }
      }
      .appErrors()
    }
    .accessibilityIdentifier("policy.impactSheet")
  }

  private func confirm() {
    guard let resolution = chosenResolution else { return }
    errorText = nil
    conflictMessage = nil
    model.launch {
      do {
        try await onConfirm(impact.revision, resolution)
        dismiss()
      } catch RoutingStoreError.policy(let err) where err.code == "policy_revision_conflict" {
        conflictMessage = model.describe(RoutingStoreError.policy(err))
      } catch {
        errorText = model.describe(error)
      }
    }
  }

  private func reloadAtomically() {
    do {
      let (fresh, freshImpact) = try reloadImpact()
      snapshot = fresh
      impact = freshImpact
      conflictMessage = nil
      errorText = nil
    } catch {
      errorText = model.describe(error)
    }
  }
}

// MARK: - Identity Confirmation & Unavailable Target Repair Sheet

struct PolicyRepairSheet: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss

  @State private var snapshot: PolicyEditingSnapshot
  @State private var replacingPending: PolicyPendingIdentityItem?
  @State private var replacingRule: PolicyUnavailableRuleItem?
  @State private var editingGroup: PolicyGroup?
  @State private var conflictMessage: String?
  @State private var errorText: String?

  init(snapshot: PolicyEditingSnapshot) {
    _snapshot = State(initialValue: snapshot)
  }

  var body: some View {
    NavigationStack {
      AppList {
        if let conflictMessage {
          Section {
            VStack(alignment: .leading, spacing: 8) {
              Text(conflictMessage).font(.footnote).foregroundStyle(AppPalette.warning)
              Button("Reload") { reloadAtomically() }
                .buttonStyle(.bordered).accessibilityIdentifier("policy.repair.reload")
            }
          }
        }
        if let errorText {
          Section { Text(errorText).font(.footnote).foregroundStyle(AppPalette.danger) }
        }
        if !snapshot.repairSummary.hasRepairs {
          AppEmptyState(
            title: "All routing targets are ready",
            systemImage: "checkmark.circle",
            message: "No pending server changes or unavailable rules remain."
          )
        }
        if !snapshot.pendingIdentityItems.isEmpty {
          Section("Confirm server change") {
            ForEach(snapshot.pendingIdentityItems) { item in
              VStack(alignment: .leading, spacing: 8) {
                Text(locatorTitle(item.locator)).font(.headline).fixedSize(horizontal: false, vertical: true)
                Text(String(localized: "Previous: \(item.previousLabel) → Candidate: \(item.candidateLabel)"))
                  .font(.footnote).foregroundStyle(AppPalette.secondary).fixedSize(horizontal: false, vertical: true)
                Text("Traffic is blocked until you confirm this server change, choose a replacement, or switch the rule to Block.")
                  .font(.caption).foregroundStyle(AppPalette.warning).fixedSize(horizontal: false, vertical: true)
                FlowLayout(spacing: 8, lineSpacing: 8) {
                  Button("Confirm server change") { confirmIdentity(item, decision: .acceptCandidate) }
                    .buttonStyle(.borderedProminent).tint(appFill(model.preferences.accent))
                    .accessibilityIdentifier("policy.repair.confirm.\(item.id)")
                  Button("Choose a replacement") { replacingPending = item }
                    .buttonStyle(.bordered)
                    .accessibilityIdentifier("policy.repair.replace.\(item.id)")
                  Button("Block", role: .destructive) { confirmIdentity(item, decision: .block) }
                    .buttonStyle(.bordered)
                    .accessibilityIdentifier("policy.repair.block.\(item.id)")
                }
                .font(.caption)
                .disabled(model.busy)
              }.padding(.vertical, 4)
            }
          }
        }
        if !snapshot.unavailableRules.isEmpty {
          Section("Unavailable rules") {
            ForEach(snapshot.unavailableRules) { item in
              VStack(alignment: .leading, spacing: 8) {
                Text(item.profileName).font(.headline)
                Text("\(item.summary) · \(PolicyCopy.unavailableReason(item.reason))")
                  .font(.footnote).foregroundStyle(AppPalette.secondary).fixedSize(horizontal: false, vertical: true)
                FlowLayout(spacing: 8, lineSpacing: 8) {
                  Button("Choose a replacement") { replacingRule = item }
                    .buttonStyle(.bordered)
                    .accessibilityIdentifier("policy.repair.ruleReplace.\(item.id)")
                  Button("Block", role: .destructive) { repairRule(item, target: .block) }
                    .buttonStyle(.bordered)
                    .accessibilityIdentifier("policy.repair.ruleBlock.\(item.id)")
                }
                .font(.caption)
                .disabled(model.busy)
              }.padding(.vertical, 4)
            }
          }
        }
        if !snapshot.blockedOrEmptyGroups.isEmpty {
          Section("Server groups needing attention") {
            ForEach(snapshot.blockedOrEmptyGroups, id: \.id) { group in
              VStack(alignment: .leading, spacing: 6) {
                Text(group.name).font(.headline)
                Text(group.members.isEmpty
                  ? String(localized: "No available servers. Traffic is blocked.")
                  : String(localized: "Selected server unavailable. Traffic is blocked."))
                  .font(.footnote).foregroundStyle(AppPalette.warning)
                Button("Open server group") { editingGroup = group }
                  .buttonStyle(.bordered).font(.caption)
                  .accessibilityIdentifier("policy.repair.group.\(group.id)")
              }.padding(.vertical, 4)
            }
          }
        }
      }
      .navigationTitle("Repair routing").navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .topBarLeading) {
          Button("Reload") { reloadAtomically() }.disabled(model.busy).accessibilityIdentifier("policy.repair.toolbarReload")
        }
        ToolbarItem(placement: .confirmationAction) {
          Button("Done") { dismiss() }.appConfirmButton()
        }
      }
      .sheet(item: $replacingPending) { item in
        PolicyServerPickerSheet(
          title: String(localized: "Choose a replacement"),
          choices: snapshot.serverChoices,
          excludedRefs: []
        ) { choice in
          confirmIdentity(item, decision: .replaceWith(choice.ref))
        }
      }
      .sheet(item: $replacingRule) { item in
        PolicyDestinationPickerSheet(
          title: String(localized: "Choose a replacement"),
          snapshot: snapshot,
          current: nil,
          excludedGroupIDs: []
        ) { target in
          repairRule(item, target: target)
        }
      }
      .sheet(item: $editingGroup, onDismiss: { reloadAtomically() }) { group in
        PolicyGroupEditorView(group: group, snapshot: snapshot)
      }
      .appErrors()
    }
    .accessibilityIdentifier("policy.repairSheet")
  }

  private func locatorTitle(_ locator: PolicyBindingLocator) -> String {
    switch locator {
    case .customRule(let pid, _):
      let name = snapshot.profile(id: pid)?.name ?? String(localized: "Routing profile")
      return String(localized: "\(name) · Custom rule")
    case .managedRule(let pid, _):
      let name = snapshot.profile(id: pid)?.name ?? String(localized: "Routing profile")
      return String(localized: "\(name) · Downloaded list")
    case .groupMember(let gid, _):
      let name = snapshot.group(id: gid)?.name ?? String(localized: "Server group")
      return String(localized: "\(name) · Group server")
    }
  }

  private func confirmIdentity(_ item: PolicyPendingIdentityItem, decision: PolicyConfirmationDecision) {
    errorText = nil
    conflictMessage = nil
    model.launch {
      do {
        _ = try model.confirmRoutingTarget(PolicyIdentityConfirmation(
          locator: item.locator,
          expectedRevision: snapshot.revision,
          candidateServer: item.candidateServer,
          candidateIdentityDigest: item.candidateIdentityDigest,
          decision: decision
        ))
        reloadAtomically()
      } catch RoutingStoreError.policy(let err) where err.code == "policy_revision_conflict" {
        conflictMessage = model.describe(RoutingStoreError.policy(err))
      } catch {
        errorText = model.describe(error)
      }
    }
  }

  private func repairRule(_ item: PolicyUnavailableRuleItem, target: PolicyTarget) {
    errorText = nil
    conflictMessage = nil
    model.launch {
      do {
        try model.repairUnavailableRule(
          profileID: item.profileID,
          ruleKind: item.ruleKind,
          ruleID: item.ruleID,
          replacement: target,
          expectedRevision: snapshot.revision
        )
        reloadAtomically()
      } catch RoutingStoreError.policy(let err) where err.code == "policy_revision_conflict" {
        conflictMessage = model.describe(RoutingStoreError.policy(err))
      } catch {
        errorText = model.describe(error)
      }
    }
  }

  private func reloadAtomically() {
    snapshot = model.policyEditingSnapshot()
    conflictMessage = nil
    errorText = nil
  }
}

// MARK: - Safe Portable Export Sheet

struct RoutingExportSheet: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss

  let profileID: String
  let profileName: String

  @State private var preview: RoutingExportPreview?
  @State private var exportedText: String?
  @State private var acceptLoss = false
  @State private var allowManagedSnapshot = false
  @State private var qr: UIImage?
  @State private var qrLoaded = false
  @State private var copied = false
  @State private var exportingFile = false
  @State private var errorText: String?

  private var needsConsent: Bool {
    guard let preview else { return false }
    return preview.requiresLossConsent || preview.requiresManagedSnapshotConsent
  }

  private var consentSatisfied: Bool {
    guard let preview else { return false }
    return (!preview.requiresLossConsent || acceptLoss) && (!preview.requiresManagedSnapshotConsent || allowManagedSnapshot)
  }

  var body: some View {
    NavigationStack {
      AppList {
        if let errorText {
          Section {
            Text(errorText).font(.footnote).foregroundStyle(AppPalette.danger)
              .accessibilityIdentifier("routing.export.error")
          }
        } else if let preview {
          if !preview.representable {
            Section {
              Label("Cannot export safely", systemImage: "exclamationmark.triangle.fill")
                .font(.headline).foregroundStyle(AppPalette.danger)
              Text(PolicyCopy.exportRefusal(preview.refusalReason))
                .font(.subheadline).foregroundStyle(AppPalette.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityIdentifier("routing.export.notRepresentable")
          } else {
            if preview.hasLoss || needsConsent {
              Section("Portable export summary") {
                if preview.downgradedServerRules > 0 {
                  LabeledContent("Server rules projected to Block", value: preview.downgradedServerRules.formatted())
                }
                if preview.downgradedGroupRules > 0 {
                  LabeledContent("Server group rules projected to Block", value: preview.downgradedGroupRules.formatted())
                }
                if preview.downgradedUnavailableRules > 0 {
                  LabeledContent("Unavailable rules projected to Block", value: preview.downgradedUnavailableRules.formatted())
                }
                if preview.downgradedManagedRules > 0 {
                  LabeledContent("Downloaded list rules projected to Block", value: preview.downgradedManagedRules.formatted())
                }
                if preview.snapshottedManagedSources > 0 {
                  LabeledContent("Static domain list snapshots", value: preview.snapshottedManagedSources.formatted())
                }
                if preview.strippedSystemDNSDomains > 0 {
                  LabeledContent("System DNS names omitted", value: preview.strippedSystemDNSDomains.formatted())
                }
                if preview.strippedUnknownFields > 0 {
                  LabeledContent("Private fields omitted", value: preview.strippedUnknownFields.formatted())
                }
                if preview.requiresLossConsent {
                  Toggle("Export local server and group rules as Block", isOn: $acceptLoss)
                    .accessibilityIdentifier("routing.export.acceptLoss")
                }
                if preview.requiresManagedSnapshotConsent {
                  Toggle("Include static snapshots of downloaded lists", isOn: $allowManagedSnapshot)
                    .accessibilityIdentifier("routing.export.allowSnapshot")
                }
                if exportedText == nil {
                  AppActionRow("Prepare portable export", systemImage: "checkmark.shield") {
                    prepareExport()
                  }
                  .disabled(!consentSatisfied)
                  .accessibilityIdentifier("routing.export.prepare")
                }
              }
            }

            if let text = exportedText {
              Section {
                if let image = qr {
                  Image(uiImage: image).interpolation(.none).resizable().scaledToFit()
                    .padding(16).background(AppPalette.paper).clipShape(.rect(cornerRadius: 12))
                    .accessibilityLabel("QR code for \(profileName)")
                } else if qrLoaded {
                  Text("This profile is too large for a single QR code. Copy it or save it to Files.")
                    .foregroundStyle(AppPalette.secondary)
                }
              } footer: {
                Text("Portable export excludes local server IDs, server groups, and credentials. Your saved profile is unchanged.")
              }
              Section {
                AppActionRow(copied ? String(localized: "Copied") : String(localized: "Copy"), systemImage: "doc.on.doc") {
                  UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: text]], options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(120)])
                  copied = true
                }
                .accessibilityIdentifier("routing.export.copy")
                ShareLink(item: text) { Label("Share", systemImage: "square.and.arrow.up") }.appActionTint()
                if let qr {
                  let image = Image(uiImage: UIGraphicsImageRenderer(size: CGSize(width: qr.size.width + 64, height: qr.size.height + 64)).image { context in
                    UIColor(AppPalette.paper).setFill(); context.fill(context.format.bounds); qr.draw(at: CGPoint(x: 32, y: 32))
                  })
                  ShareLink(item: image, preview: SharePreview(profileName, image: image)) {
                    Label("Share QR code", systemImage: "qrcode")
                  }.appActionTint()
                }
                AppActionRow("Save to Files", systemImage: "folder") { exportingFile = true }
                  .accessibilityIdentifier("routing.export.file")
              }
            }
          }
        } else {
          Section { ProgressView().frame(maxWidth: .infinity) }
        }
      }
      .navigationTitle(profileName).navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() }.appConfirmButton() }
      }
      .onAppear { loadPreview() }
      .onChange(of: acceptLoss) { exportedText = nil; qr = nil; qrLoaded = false; copied = false }
      .onChange(of: allowManagedSnapshot) { exportedText = nil; qr = nil; qrLoaded = false; copied = false }
      .fileExporter(isPresented: $exportingFile, document: TextFile(exportedText ?? ""), contentType: .json, defaultFilename: "\(profileName)-routing") { result in
        if case .failure(let error) = result { model.show(error) }
      }
      .appErrors()
    }
    .accessibilityIdentifier("routing.exportSheet")
  }

  private func loadPreview() {
    errorText = nil
    do {
      let result = try model.previewRoutingExport(profileID: profileID)
      preview = result
      if result.representable && !result.requiresLossConsent && !result.requiresManagedSnapshotConsent {
        prepareExport()
      }
    } catch {
      errorText = model.describe(error)
    }
  }

  private func prepareExport() {
    errorText = nil
    do {
      let result = try model.performRoutingExport(
        profileID: profileID,
        format: "json",
        acceptLoss: acceptLoss,
        allowManagedSnapshot: allowManagedSnapshot
      )
      preview = result
      guard result.representable, result.status == "exported", let content = result.exportedContent else {
        exportedText = nil
        if result.status == "consentRequired" {
          errorText = PolicyCopy.exportRefusal(result.refusalReason)
        }
        return
      }
      exportedText = content
      qr = IOSImport.qr(content)
      qrLoaded = true
    } catch {
      errorText = model.describe(error)
    }
  }
}
