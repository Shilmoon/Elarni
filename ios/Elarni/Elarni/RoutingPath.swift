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
    case .block: (AppPalette.adaptive(0xfde2e1, 0x4a2322), AppPalette.adaptive(0xb42318, 0xfca5a5))
    case .direct: (AppPalette.adaptive(0xdbeafe, 0x1e2f4f), AppPalette.adaptive(0x1d4ed8, 0x93c5fd))
    case .proxy: (AppPalette.adaptive(0xd3f5e4, 0x173b29), AppPalette.adaptive(0x067647, 0x86efac))
    }
  }
  /// A warning that is not an error, as the desktop's cautionColors.
  static let caution = (background: AppPalette.adaptive(0xfff0c2, 0x4a3a12), foreground: AppPalette.adaptive(0x6b4e00, 0xffd88a))
  /// A failure, as the desktop's failureColors.
  static let failure = (background: AppPalette.adaptive(0xfee2e2, 0x492326), foreground: AppPalette.adaptive(0x991b1b, 0xfca5a5))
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
  var body: some View {
    HStack(spacing: 4) {
      (Text(chip.name) + Text(chip.detail.map { " · \($0)" } ?? "").foregroundStyle(AppPalette.secondary))
        .lineLimit(1).truncationMode(.tail)
      if let badge = Self.badge(chip.overlap) {
        HStack(spacing: 2) { Image(systemName: "exclamationmark.triangle.fill").imageScale(.small); Text(badge) }
          .font(.caption2.weight(.bold)).foregroundStyle(RoutingColors.caution.foreground)
          .padding(.horizontal, 4).padding(.vertical, 1)
          .background(RoutingColors.caution.background, in: Capsule())
      }
    }
    .font(.caption)
    .padding(.horizontal, ring ? 6 : 7).padding(.vertical, ring ? 2 : 3)
    .background(AppPalette.surface, in: RoundedRectangle(cornerRadius: 7))
    .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(ring ? appTint(model.preferences.accent) : chip.overlap != nil ? RoutingColors.caution.foreground.opacity(0.45) : AppPalette.border, lineWidth: ring ? 2 : 1))
    .opacity(dim ? routingDimmed : 1)
    .accessibilityElement(children: .ignore)
    .accessibilityLabel(accessibilityText)
    .accessibilityIdentifier("routing.chip.\(chip.rule)\(ring ? ".ring" : dim ? ".dim" : "")")
  }
  private var accessibilityText: String {
    guard let overlap = chip.overlap else { return chip.text }
    return "\(chip.text), \(overlap.never ? String(localized: "never applies") : String(localized: "\(overlap.taken) go elsewhere first"))"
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
