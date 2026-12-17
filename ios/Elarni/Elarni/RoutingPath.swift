import SwiftUI

// The pieces of the Routing tab's path: numbered step cards, group tags, rule chips. Desktop reference:
// lib/routing_overview.dart (_Step, RuleOutcome, _Lane, _Chip).

/// How far a part of the path fades while a check stops elsewhere.
let routingDimmed = 0.38

/// Rows of views that wrap to the next line when the width runs out.
struct FlowLayout: Layout {
  var spacing: CGFloat = 6
  var lineSpacing: CGFloat = 6
  func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
    let rows = arrange(width: proposal.width ?? .infinity, subviews: subviews)
    let width = rows.map { $0.width }.max() ?? 0
    let height = rows.reduce(0) { $0 + $1.height } + lineSpacing * CGFloat(max(rows.count - 1, 0))
    return CGSize(width: proposal.width.map { min($0, width) } ?? width, height: height)
  }
  func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
    var y = bounds.minY
    for row in arrange(width: bounds.width, subviews: subviews) {
      var x = bounds.minX
      for (index, size) in row.items {
        subviews[index].place(at: CGPoint(x: x, y: y + (row.height - size.height) / 2), proposal: ProposedViewSize(size))
        x += size.width + spacing
      }
      y += row.height + lineSpacing
    }
  }
  private struct Row { var items: [(Int, CGSize)] = []; var width: CGFloat = 0; var height: CGFloat = 0 }
  private func arrange(width: CGFloat, subviews: Subviews) -> [Row] {
    var rows: [Row] = [], row = Row()
    for index in subviews.indices {
      var size = subviews[index].sizeThatFits(.unspecified)
      if size.width > width { size = subviews[index].sizeThatFits(ProposedViewSize(width: width, height: nil)) }
      if !row.items.isEmpty && row.width + spacing + size.width > width { rows.append(row); row = Row() }
      row.width += (row.items.isEmpty ? 0 : spacing) + size.width
      row.height = max(row.height, size.height)
      row.items.append((index, size))
    }
    if !row.items.isEmpty { rows.append(row) }
    return rows
  }
}

enum RoutingColors {
  static func tag(_ action: RuleAction) -> (background: Color, foreground: Color) {
    switch action {
    case .block: (AppPalette.dangerBackground, AppPalette.danger)
    case .direct: (AppPalette.infoBackground, AppPalette.info)
    case .proxy: (AppPalette.goodBackground, AppPalette.good)
    }
  }
  /// A warning that is not an error.
  static let caution = (background: AppPalette.warningBackground, foreground: AppPalette.warning)
  static let failure = (background: AppPalette.dangerBackground, foreground: AppPalette.danger)
}

/// Where a group, or everything else, sends a connection: a word in its colours with an icon, so the colour is
/// never the only sign.
struct RuleTag: View {
  let action: RuleAction
  var compact = false
  static func icon(_ action: RuleAction) -> String {
    switch action { case .block: "nosign"; case .direct: "arrow.right"; case .proxy: "lock.fill" }
  }
  /// As wide as the widest tag, so the chips beside them line up.
  @MainActor static func width(_ actions: [RuleAction]) -> CGFloat {
    let font = UIFont.preferredFont(forTextStyle: .caption1)
    let bold = UIFont(descriptor: font.fontDescriptor.withSymbolicTraits(.traitBold) ?? font.fontDescriptor, size: font.pointSize)
    return actions.map { ceil((RoutingWords.action($0) as NSString).size(withAttributes: [.font: bold]).width) + font.pointSize + 22 }.max() ?? 0
  }
  var body: some View {
    let colors = RoutingColors.tag(action)
    HStack(spacing: 3) {
      if !compact { Image(systemName: Self.icon(action)).imageScale(.small) }
      Text(RoutingWords.action(action)).lineLimit(1)
    }
    .font((compact ? Font.caption2 : Font.caption).weight(.semibold))
    .foregroundStyle(colors.foreground)
    .padding(.horizontal, 8).padding(.vertical, 2)
    .background(colors.background, in: Capsule())
    .fixedSize()
    .accessibilityElement(children: .ignore).accessibilityLabel(RoutingWords.action(action))
  }
}

/// A small rounded word in given colours.
struct RoutingPill: View {
  let text: String
  var systemImage: String?
  let colors: (background: Color, foreground: Color)
  var body: some View {
    HStack(spacing: 3) {
      if let systemImage { Image(systemName: systemImage).imageScale(.small) }
      Text(text).lineLimit(1)
    }
    .font(.caption.weight(.semibold)).foregroundStyle(colors.foreground)
    .padding(.horizontal, 8).padding(.vertical, 2)
    .background(colors.background, in: Capsule()).fixedSize()
  }
}

/// A rule's chip: its name, a list's size in a quieter colour, and how much a group checked earlier takes of it.
struct RuleChipView: View {
  let chip: RuleChip
  var ring = false
  var dim = false
  @Environment(IOSAppModel.self) private var model
  static func badge(_ overlap: OverlapView?) -> String? {
    overlap.map { $0.never ? String(localized: "never applies") : "\($0.taken)" }
  }
  static func badge(_ chip: RuleChip) -> String? {
    if let legacy = badge(chip.overlap) { return legacy }
    guard let po = chip.policyOverlap else { return nil }
    switch po.kind {
    case "identicalTextDifferentTarget": return String(localized: "conflict")
    case "duplicateSameTarget": return String(localized: "duplicate")
    default: return po.never ? String(localized: "never applies") : "\(po.taken)"
    }
  }
  var body: some View {
    HStack(spacing: 4) {
      (Text(chip.name) + Text(chip.detail.map { " · \($0)" } ?? "").foregroundStyle(AppPalette.secondary))
        .lineLimit(1).truncationMode(.tail)
      if let badge = Self.badge(chip) {
        HStack(spacing: 2) { Image(systemName: "exclamationmark.triangle.fill").imageScale(.small); Text(badge) }
          .font(.caption2.weight(.bold)).foregroundStyle(RoutingColors.caution.foreground)
          .padding(.horizontal, 4).padding(.vertical, 1)
          .background(RoutingColors.caution.background, in: Capsule())
      }
    }
    .font(.caption)
    .padding(.horizontal, ring ? 6 : 7).padding(.vertical, ring ? 2 : 3)
    .background(AppPalette.surface, in: RoundedRectangle(cornerRadius: 7))
    .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(ring ? appTint(model.preferences.accent) : chip.hasOverlap ? RoutingColors.caution.foreground.opacity(0.45) : AppPalette.border, lineWidth: ring ? 2 : 1))
    .opacity(dim ? routingDimmed : 1)
    .accessibilityElement(children: .ignore)
    .accessibilityLabel(accessibilityText)
    .accessibilityIdentifier("routing.chip.\(chip.rule)\(ring ? ".ring" : dim ? ".dim" : "")")
  }
  private var accessibilityText: String {
    if let overlap = chip.overlap {
      return "\(chip.text), \(overlap.never ? String(localized: "never applies") : String(localized: "\(overlap.taken) go elsewhere first"))"
    }
    if let po = chip.policyOverlap {
      return "\(chip.text), \(RoutingWords.overlapDescription(po))"
    }
    return chip.text
  }
}

/// A group of the Rules step: its tag, then its rules in at most two rows of chips, then how many more.
struct RuleLane: View {
  let action: RuleAction
  let chips: [RuleChip]
  let tagWidth: CGFloat
  /// The rule a check stops at in this group.
  var ring: String?
  /// A check stops in another group.
  var dim = false
  @State private var width: CGFloat = 0
  var body: some View {
    HStack(alignment: .top, spacing: 8) {
      RuleTag(action: action).frame(width: tagWidth, alignment: .leading).padding(.top, 2)
      chipRows.frame(maxWidth: .infinity, alignment: .leading)
        .onGeometryChange(for: CGFloat.self, of: { $0.size.width }) { width = $0 }
    }
    .padding(.vertical, 7)
    .opacity(dim ? routingDimmed : 1)
    .accessibilityElement(children: .contain)
    .accessibilityIdentifier("routing.lane.\(action.rawValue)\(dim ? ".dim" : "")")
  }
  private var chipRows: some View {
    let pinned = Set(chips.indices.filter { chips[$0].rule == ring })
    let folded = RuleChips.fold(widths: chips.map { RuleChips.width($0.text, badge: RuleChipView.badge($0.overlap)) },
      moreWidth: { RuleChips.width(String(localized: "\($0) more")) }, width: width > 0 ? width : 200, spacing: 5, rows: 2, pinned: pinned)
    return FlowLayout(spacing: 5, lineSpacing: 5) {
      ForEach(folded.shown, id: \.self) { index in
        RuleChipView(chip: chips[index], ring: chips[index].rule == ring, dim: ring != nil && chips[index].rule != ring)
      }
      if folded.more > 0 { MoreChip(count: folded.more, dim: ring != nil) }
    }
  }
}

/// "N more": the chips that do not fit in two rows.
struct MoreChip: View {
  let count: Int
  var dim = false
  @Environment(IOSAppModel.self) private var model
  var body: some View {
    Text("\(count) more").font(.caption).foregroundStyle(appTint(model.preferences.accent))
      .padding(.horizontal, 7).padding(.vertical, 3)
      .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(AppPalette.border, style: StrokeStyle(lineWidth: 1, dash: [3, 2])))
      .opacity(dim ? routingDimmed : 1)
      .accessibilityIdentifier("routing.more")
  }
}

/// One check of the path: its number, and a card with what it does. Tapping the title opens its editor.
struct RoutingStep<Content: View, Trailing: View>: View {
  let number: Int
  let title: String
  var subtitle: String?
  /// A checked connection stops here, or passes it by.
  var stop = false
  var dim = false
  let identifier: String
  var open: (() -> Void)?
  @ViewBuilder var trailing: Trailing
  @ViewBuilder var content: Content
  @Environment(IOSAppModel.self) private var model
  var body: some View {
    HStack(alignment: .top, spacing: 10) {
      Text("\(number)").font(.footnote.weight(.bold)).monospacedDigit()
        .foregroundStyle(stop ? AppPalette.onAccent : AppPalette.text)
        .frame(width: 26, height: 26)
        .background(Circle().fill(stop ? appFill(model.preferences.accent) : AppPalette.field))
        .padding(.top, 10)
        .accessibilityHidden(true)
      VStack(alignment: .leading, spacing: 6) {
        header
        content
      }
      .padding(.horizontal, 12).padding(.vertical, 10)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background(AppPalette.surface, in: RoundedRectangle(cornerRadius: 12))
      .contentShape(RoundedRectangle(cornerRadius: 12))
      .onTapGesture { open?() }
    }
    .opacity(dim ? routingDimmed : 1)
    .animation(.easeInOut(duration: 0.15), value: dim)
    .accessibilityElement(children: .contain)
    .accessibilityIdentifier("\(identifier)\(stop ? ".stop" : dim ? ".dim" : "")")
  }
  @ViewBuilder private var header: some View {
    let row = HStack(alignment: .firstTextBaseline, spacing: 6) {
      Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(AppPalette.text)
      if let subtitle { Text(subtitle).font(.footnote).foregroundStyle(AppPalette.secondary).lineLimit(1) }
      Spacer(minLength: 4)
      trailing
      if open != nil { Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(AppPalette.secondary.opacity(0.6)) }
    }
    if let open {
      Button(action: open) { row.contentShape(Rectangle()) }.buttonStyle(.plain)
        .accessibilityAddTraits(stop ? .isSelected : [])
        .accessibilityIdentifier("\(identifier).open")
    } else {
      row.accessibilityElement(children: .combine).accessibilityAddTraits(stop ? [.isHeader, .isSelected] : .isHeader)
    }
  }
}

// MARK: - Policy v2 Target Tag, Rule Lane & Live Group Status Card

/// Renders any Rust-explained v2 destination (`block`, `direct`, `proxy`, fixed `server`, `group`, or `unavailable`)
/// using `design/palette.json` roles exclusively.
struct PolicyTargetTag: View {
  let target: PolicyExplainTarget
  var compact = false
  var serverRouting = false

  var body: some View {
    switch target {
    case .block:
      RuleTag(action: .block, compact: compact)
    case .direct:
      RuleTag(action: .direct, compact: compact)
    case .proxy(let kind, _, _):
      if kind == "providerProfile" || serverRouting {
        RoutingPill(text: String(localized: "By the server configuration’s rules"),
                    colors: (background: AppPalette.field, foreground: AppPalette.text))
      } else {
        RuleTag(action: .proxy, compact: compact)
      }
    case .server(_, _, let label, _, _, let blocked, _):
      let text = label ?? String(localized: "Server")
      let colors = blocked ? RoutingColors.failure : RoutingColors.tag(.proxy)
      pill(text: text, icon: blocked ? "exclamationmark.triangle.fill" : "server.rack", colors: colors)
    case .group(_, _, let name, _, let state, let blocked, _, _, let active, _, _, _):
      let base = name ?? String(localized: "Server group")
      let text = (!compact && (state == .ready || state == .degraded) && active?.label != nil) ? "\(base) · \(active!.label!)" : base
      let colors: (background: Color, foreground: Color) = switch state {
      case .blocked: RoutingColors.failure
      case .degraded, .checking: RoutingColors.caution
      case .ready: RoutingColors.tag(.proxy)
      case .inactive: blocked ? RoutingColors.failure : RoutingColors.tag(.proxy)
      }
      let icon = (blocked || state == .blocked || state == .degraded) ? "exclamationmark.triangle.fill" : "square.stack.3d.up.fill"
      pill(text: text, icon: icon, colors: colors)
    case .unavailable:
      pill(text: String(localized: "Unavailable"), icon: "exclamationmark.octagon.fill", colors: RoutingColors.failure)
    }
  }

  private func pill(text: String, icon: String, colors: (background: Color, foreground: Color)) -> some View {
    HStack(spacing: 3) {
      if !compact { Image(systemName: icon).imageScale(.small) }
      Text(text).lineLimit(1).truncationMode(.tail)
    }
    .font((compact ? Font.caption2 : Font.caption).weight(.semibold))
    .foregroundStyle(colors.foreground)
    .padding(.horizontal, 8).padding(.vertical, 2)
    .background(colors.background, in: Capsule())
    .accessibilityElement(children: .ignore).accessibilityLabel(RoutingWords.targetLabel(target))
  }
}

/// One effective ordered rule row in the Rules step (builtin, custom, or managed).
struct PolicyRuleLane: View {
  let rule: PolicyRuleOverview
  let chips: [RuleChip]
  let tagWidth: CGFloat
  var markedHit: PolicyRuleHit?
  var dim = false
  var serverRouting = false
  @State private var width: CGFloat = 0

  private var laneID: String {
    switch rule.origin {
    case .builtin(let action, _): "routing.lane.\(action.rawValue)\(dim ? ".dim" : "")"
    case .custom: "routing.lane.rule.\(rule.id)\(dim ? ".dim" : "")"
    case .managed(let sourceId, _, _): "routing.lane.managed.\(sourceId)\(dim ? ".dim" : "")"
    case .fallback: "routing.lane.fallback\(dim ? ".dim" : "")"
    }
  }

  private func isRinged(_ chip: RuleChip) -> Bool {
    guard let hit = markedHit, hit.ruleId == rule.id else { return false }
    if case .managed = rule.origin { return true }
    return hit.field == chip.field && (hit.normalizedMatcher == chip.normalized || hit.matcher == chip.rule)
  }

  private var hasHitHere: Bool { markedHit?.ruleId == rule.id }

  var body: some View {
    VStack(alignment: .leading, spacing: 4) {
      HStack(alignment: .top, spacing: 8) {
        if case .builtin(let action, _) = rule.origin {
          RuleTag(action: action).frame(width: tagWidth, alignment: .leading).padding(.top, 2)
        } else {
          PolicyTargetTag(target: rule.target, serverRouting: serverRouting)
            .frame(minWidth: tagWidth, alignment: .leading).padding(.top, 2)
        }
        chipRows.frame(maxWidth: .infinity, alignment: .leading)
          .onGeometryChange(for: CGFloat.self, of: { $0.size.width }) { width = $0 }
      }
      if rule.target.isBlocked, rule.target.ruleAction != .block {
        let groupName: String? = if case .group(_, _, let name, _, _, _, _, _, _, _, _, _) = rule.target { name } else { nil }
        Text(RoutingWords.blockedReason(rule.target.blockedReason, groupName: groupName))
          .font(.caption).foregroundStyle(AppPalette.danger)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
    .padding(.vertical, 7)
    .opacity(dim ? routingDimmed : 1)
    .accessibilityElement(children: .contain)
    .accessibilityIdentifier(laneID)
  }

  private var chipRows: some View {
    let pinned = Set(chips.indices.filter { isRinged(chips[$0]) })
    let folded = RuleChips.fold(
      widths: chips.map { RuleChips.width($0.text, badge: RuleChipView.badge($0)) },
      moreWidth: { RuleChips.width(String(localized: "\($0) more")) },
      width: width > 0 ? width : 200, spacing: 5, rows: 2, pinned: pinned
    )
    return FlowLayout(spacing: 5, lineSpacing: 5) {
      ForEach(folded.shown, id: \.self) { index in
        RuleChipView(chip: chips[index], ring: isRinged(chips[index]), dim: hasHitHere && !isRinged(chips[index]))
      }
      if folded.more > 0 { MoreChip(count: folded.more, dim: hasHitHere) }
    }
  }
}

/// Live runtime status & controls card for one active policy group on the Routing tab.
struct LivePolicyGroupCard: View {
  let group: IOSAppModel.LivePolicyGroupView
  let controlsEnabled: Bool
  let busy: Bool
  let onSelectMember: (String) -> Void
  let onCheckNow: () -> Void

  private var stateColors: (background: Color, foreground: Color) {
    switch group.state {
    case "ready": RoutingColors.tag(.proxy)
    case "degraded", "checking": RoutingColors.caution
    case "blocked": RoutingColors.failure
    default: (background: AppPalette.field, foreground: AppPalette.secondary)
    }
  }

  private var strategyLabel: String {
    switch group.strategy {
    case "fallback": String(localized: "Ordered fallback")
    case "url-test": String(localized: "Fastest available")
    default: String(localized: "Manual selection")
    }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      ViewThatFits(in: .horizontal) {
        HStack(spacing: 8) { titleBlock; Spacer(minLength: 4); stateAndCheck }
        VStack(alignment: .leading, spacing: 6) { titleBlock; stateAndCheck }
      }
      if group.isBlockedOrLost {
        Text(RoutingWords.blockedReason(group.reason ?? (group.strategy == "select" ? "member_unavailable" : "no_available_members"),
                                        groupName: group.name))
          .font(.caption).foregroundStyle(AppPalette.danger)
          .fixedSize(horizontal: false, vertical: true)
          .accessibilityIdentifier("routing.liveGroup.\(group.groupID).blocked")
      } else if group.state == "degraded", let reason = group.reason {
        Text(RoutingWords.degradedReason(reason))
          .font(.caption).foregroundStyle(AppPalette.warning)
          .fixedSize(horizontal: false, vertical: true)
          .accessibilityIdentifier("routing.liveGroup.\(group.groupID).degraded")
      }
      VStack(spacing: 6) {
        ForEach(group.members) { member in
          memberRow(member)
        }
      }
    }
    .padding(12)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(AppPalette.surface, in: RoundedRectangle(cornerRadius: 12))
    .accessibilityElement(children: .contain)
    .accessibilityIdentifier("routing.liveGroup.\(group.groupID)")
  }

  private var titleBlock: some View {
    VStack(alignment: .leading, spacing: 2) {
      Text(group.name).font(.subheadline.weight(.semibold)).foregroundStyle(AppPalette.text)
      Text(strategyLabel).font(.caption).foregroundStyle(AppPalette.secondary)
    }
  }

  private var stateAndCheck: some View {
    HStack(spacing: 8) {
      RoutingPill(text: RoutingWords.groupState(group.state), colors: stateColors)
        .accessibilityIdentifier("routing.liveGroup.\(group.groupID).state")
      if group.strategy == "fallback" || group.strategy == "url-test" {
        Button("Check now", action: onCheckNow)
          .font(.caption.weight(.semibold))
          .buttonStyle(.bordered).controlSize(.small)
          .disabled(!controlsEnabled || busy)
          .accessibilityHint(String(localized: "Checks server availability for this group"))
          .accessibilityIdentifier("routing.liveGroup.\(group.groupID).check")
      }
    }
  }

  @ViewBuilder private func memberRow(_ member: IOSAppModel.LivePolicyMemberView) -> some View {
    let isActive = member.state == "active" || member.slot == group.activeSlot
    let isUnavailable = member.state == "unavailable"
    let selectable = group.strategy == "select" && controlsEnabled && !busy && !isUnavailable
    let rowContent = HStack(spacing: 8) {
      if group.strategy == "select" {
        SelectionMark(selected: isActive)
      } else {
        Image(systemName: isActive ? "checkmark.circle.fill" : isUnavailable ? "exclamationmark.circle.fill" : "circle")
          .foregroundStyle(isActive ? AppPalette.good : isUnavailable ? AppPalette.danger : AppPalette.secondary)
      }
      VStack(alignment: .leading, spacing: 2) {
        Text(member.label).font(.footnote.weight(isActive ? .semibold : .regular))
          .foregroundStyle(isUnavailable ? AppPalette.secondary : AppPalette.text)
          .lineLimit(2)
        HStack(spacing: 6) {
          Text(RoutingWords.memberState(member.state))
            .foregroundStyle(isActive ? AppPalette.good : isUnavailable ? AppPalette.danger : AppPalette.secondary)
          if let age = member.sampleAgeMs {
            Text(RoutingWords.sampleAgeText(age)).foregroundStyle(AppPalette.secondary)
          }
          if let reason = member.reason {
            Text(RoutingWords.memberReason(reason)).foregroundStyle(AppPalette.warning).lineLimit(1)
          }
        }
        .font(.caption2)
      }
      Spacer(minLength: 4)
      if let latency = member.latencyMs {
        LatencyBadge(milliseconds: Int(clamping: latency))
      }
    }
    .padding(.horizontal, 8).padding(.vertical, 6)
    .background(AppPalette.inset, in: RoundedRectangle(cornerRadius: 8))

    if group.strategy == "select" {
      Button { onSelectMember(member.memberID) } label: { rowContent }
        .buttonStyle(.plain)
        .disabled(!selectable)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(member.label)
        .accessibilityValue([RoutingWords.memberState(member.state), member.latencyMs.map { "\($0) ms" }].compactMap { $0 }.joined(separator: ", "))
        .accessibilityHint(selectable ? String(localized: "Switches active server for \(group.name)") : "")
        .accessibilityAddTraits(isActive ? .isSelected : [])
        .accessibilityIdentifier("routing.liveGroup.\(group.groupID).member.\(member.memberID)")
    } else {
      rowContent
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("routing.liveGroup.\(group.groupID).member.\(member.memberID)")
    }
  }
}
