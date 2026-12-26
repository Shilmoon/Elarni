import SwiftUI

// The shared palette (design/palette.json, generated into Shared/Palette.swift) under the names the iPhone screens use.
typealias AppPalette = Palette
extension Palette {
  static func accentHex(_ name: String) -> Accent { accent(name) }
  static var surface: Color { groupedRow }
  static var inset: Color { groupedBackground }
  /// The Favorite swipe action under white text: warning in the light theme, its background in the dark one,
  /// where the warning text color is too light for white.
  static let favoriteFill = Color(uiColor: UIColor { traits in
    UIColor(traits.userInterfaceStyle == .dark ? warningBackground : warning).resolvedColor(with: traits)
  })
}

struct ElarniBrand: View {
  var body: some View {
    Image("ElarniIcon").resizable().scaledToFit()
    .frame(width: 44, height: 44)
    .clipShape(RoundedRectangle(cornerRadius: 8))
    .accessibilityLabel("Elarni").accessibilityIdentifier("brand")
  }
}

private struct AppLabeledContentStyle: LabeledContentStyle {
  func makeBody(configuration: Configuration) -> some View {
    LabeledContent {
      configuration.content.foregroundStyle(AppPalette.secondary)
    } label: {
      configuration.label
    }
    .labeledContentStyle(.automatic)
  }
}

private struct AppActionTint: ViewModifier {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.isEnabled) private var enabled
  var role: ButtonRole?
  private var color: Color {
    if !enabled { return AppPalette.text.opacity(AppPalette.disabledOpacity) }
    return role == .destructive ? AppPalette.danger : appTint(model.preferences.accent)
  }
  func body(content: Content) -> some View {
    content.foregroundStyle(color).tint(color)
  }
}

extension View {
  func appActionTint(role: ButtonRole? = nil) -> some View { modifier(AppActionTint(role: role)) }
}

struct AppActionRow: View {
  private let title: Text
  private let systemImage: String
  private let role: ButtonRole?
  private let action: () -> Void

  init(_ title: LocalizedStringKey, systemImage: String, role: ButtonRole? = nil, action: @escaping () -> Void) {
    self.title = Text(title); self.systemImage = systemImage; self.role = role; self.action = action
  }

  /// For a title made at run time. Disfavoured, as SwiftUI's own Text does it, so a literal takes the localized initializer.
  @_disfavoredOverload
  init<S: StringProtocol>(_ title: S, systemImage: String, role: ButtonRole? = nil, action: @escaping () -> Void) {
    self.title = Text(title); self.systemImage = systemImage; self.role = role; self.action = action
  }

  var body: some View {
    Button(role: role, action: action) {
      Label { title } icon: { Image(systemName: systemImage) }
    }
    .appActionTint(role: role)
  }
}

struct AppList<Content: View>: View {
  var sectionSpacing: CGFloat = 16
  @ViewBuilder var content: Content
  var body: some View {
    List {
      content
        .listRowBackground(AppPalette.surface)
        .listRowSeparatorTint(AppPalette.border)
        .labeledContentStyle(AppLabeledContentStyle())
    }
    .listStyle(.insetGrouped).listSectionSpacing(sectionSpacing)
    .scrollContentBackground(.hidden).background(AppPalette.inset)
    .foregroundStyle(AppPalette.text)
  }
}

struct AppForm<Content: View>: View {
  @ViewBuilder var content: Content
  var body: some View {
    Form {
      content
        .listRowBackground(AppPalette.surface)
        .listRowSeparatorTint(AppPalette.border)
        .labeledContentStyle(AppLabeledContentStyle())
    }
    .scrollContentBackground(.hidden).background(AppPalette.inset)
    .foregroundStyle(AppPalette.text)
  }
}

struct AppPrimaryButtonStyle: ButtonStyle {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.isEnabled) private var enabled
  func makeBody(configuration: Configuration) -> some View {
    configuration.label
      .foregroundStyle(enabled ? AppPalette.onAccent : AppPalette.text.opacity(AppPalette.disabledOpacity))
      .background(enabled ? appFill(model.preferences.accent) : AppPalette.field, in: RoundedRectangle(cornerRadius: 8))
      .opacity(configuration.isPressed ? 0.8 : 1)
      .contentShape(RoundedRectangle(cornerRadius: 8))
  }
}

struct ConnectionArtwork: View {
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  // Small enough that Home shows servers on its first screen.
  @ScaledMetric(relativeTo: .largeTitle) private var size = 61
  let connected: Bool
  let failed: Bool
  // Connected, but the server passes no traffic.
  var warning = false
  private var glyph: some View {
    Image(systemName: "antenna.radiowaves.left.and.right").font(.system(size: min(size, 82), weight: .regular))
  }
  var body: some View {
    glyph.foregroundStyle(failed ? AppPalette.danger : warning ? AppPalette.warning : AppPalette.secondary.opacity(0.7))
      .animation(reduceMotion ? nil : .linear(duration: 0.4), value: failed || warning)
      .overlay {
        if !failed {
          glyph.foregroundStyle(AppPalette.connected)
            .mask {
              GeometryReader { geometry in
                let diameter = hypot(geometry.size.width, geometry.size.height)
                Circle().frame(width: diameter, height: diameter)
                  .scaleEffect(connected ? 1 : 0)
                  .position(x: geometry.size.width / 2, y: geometry.size.height / 2)
                  .animation(reduceMotion ? nil : .linear(duration: 0.4), value: connected)
              }
            }
        }
      }
      .frame(height: min(size, 82) + 4)
      .accessibilityHidden(true)
  }
}

struct AppEmptyState: View {
  let title: LocalizedStringKey
  let systemImage: String
  let message: LocalizedStringKey
  var body: some View {
    VStack(spacing: 12) {
      Image(systemName: systemImage).font(.largeTitle.weight(.light)).foregroundStyle(AppPalette.secondary).accessibilityHidden(true)
      Text(title).font(.headline).foregroundStyle(AppPalette.text)
      Text(message).font(.subheadline).foregroundStyle(AppPalette.secondary)
    }
    .multilineTextAlignment(.center).frame(maxWidth: .infinity).padding(.vertical, 28)
  }
}

/// Elarni ships no servers, so an empty Home starts with where one comes from.
struct GettingStarted: View {
  let actions: ImportActions
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Text("Get connected in three steps").font(.headline).foregroundStyle(AppPalette.text).accessibilityAddTraits(.isHeader)
      step(1, "Get a subscription link or QR code from your provider. Elarni has no servers of its own.")
      step(2, "Add it here.")
      VStack(alignment: .leading, spacing: 8) {
        Button("Enter subscription URL", systemImage: "link", action: actions.url)
        Button("New server", systemImage: "plus", action: actions.server)
        Button("Paste from clipboard", systemImage: "doc.on.clipboard", action: actions.paste)
        Button("Scan QR code", systemImage: "qrcode.viewfinder", action: actions.scan)
        Button("Open file", systemImage: "doc", action: actions.file)
      }
      .lineLimit(1).buttonStyle(.bordered).padding(.leading, 36)
      step(3, "Press Connect. iOS asks once to allow the VPN configuration.")
    }
    .frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 12)
  }
  private func step(_ number: Int, _ text: LocalizedStringKey) -> some View {
    HStack(alignment: .firstTextBaseline, spacing: 12) {
      Text("\(number)").font(.footnote.weight(.semibold)).foregroundStyle(AppPalette.text)
        .frame(width: 24, height: 24).background(Circle().fill(AppPalette.field))
      Text(text).font(.subheadline).foregroundStyle(AppPalette.text).fixedSize(horizontal: false, vertical: true)
    }
    .accessibilityElement(children: .combine)
  }
}


struct LocationFlag: View {
  let location: ServerLocation?
  var body: some View {
    if let location {
      Text(location.flag).font(.title2).dynamicTypeSize(.large).frame(width: 32)
        .accessibilityLabel(location.name).accessibilityIdentifier("countryFlag.\(location.code)")
    } else {
      Image(systemName: "globe").foregroundStyle(AppPalette.secondary).frame(width: 32).accessibilityLabel("Other locations")
    }
  }
}

struct LatencyBadge: View {
  let milliseconds: Int
  var label: String? = nil
  private var colors: (Color, Color) {
    switch milliseconds {
    case ..<100: (AppPalette.good, AppPalette.goodBackground)
    case ..<300: (AppPalette.warning, AppPalette.warningBackground)
    default: (AppPalette.danger, AppPalette.dangerBackground)
    }
  }
  var body: some View {
    Text("\(milliseconds) ms").font(.caption2.weight(.semibold).monospacedDigit())
      .foregroundStyle(colors.0).padding(.horizontal, 5).padding(.vertical, 2)
      .background(colors.1, in: RoundedRectangle(cornerRadius: 6))
      .fixedSize().accessibilityLabel(label ?? String(localized: "\(milliseconds) milliseconds"))
  }
}

struct IPChoices: View {
  var inherit = false
  var body: some View {
    if inherit { Text("App default").tag("inherit") }
    Text("Automatic").tag("automatic"); Text("IPv4").tag("ipv4"); Text("IPv6").tag("ipv6")
  }
}
struct TrafficSection: View {
  @Environment(IOSAppModel.self) private var model
  var body: some View {
    Section("Traffic") {
      let counters = model.vpn.provider["counters"] as? [String: Any] ?? [:]
      ForEach([("uplinkBytes", String(localized: "Uploaded")), ("downlinkBytes", String(localized: "Downloaded")), ("heapAllocBytes", String(localized: "Go heap"))], id: \.0) { key, title in
        if let value = counters[key] as? Int64 { LabeledContent(title, value: ByteCountFormatter.string(fromByteCount: value, countStyle: .binary)) }
      }
      ForEach([("activeTcpSessions", String(localized: "TCP sessions")), ("activeUdpSessions", String(localized: "UDP sessions")), ("droppedUdpSessions", String(localized: "UDP sessions refused at the limit")), ("packetsIn", String(localized: "Packets received")), ("packetsOut", String(localized: "Packets sent"))], id: \.0) { key, title in
        if let value = counters[key] as? Int { LabeledContent(title, value: value.formatted()) }
      }
      if counters.isEmpty {
        Text(model.vpn.connected ? String(localized: "Waiting for provider metrics…") : String(localized: "Shown while the VPN is connected."))
          .foregroundStyle(AppPalette.secondary)
      }
    }
  }
}
struct IOSQuotaPresentation {
  let label: String
  let remainingFraction: Double?

  /// Display-only fallback: fills missing traffic or expiry counters from the live account page without persisting them.
  static func mergedMetadata(_ metadata: [String: Any], fallbackUsage: [String: Any]?) -> [String: Any] {
    guard let fallbackUsage else { return metadata }
    var merged = metadata
    for key in ["upload", "download", "total", "expire"] where merged[key] == nil || merged[key] is NSNull {
      if let value = fallbackUsage[key], !(value is NSNull) { merged[key] = value }
    }
    return merged
  }

  private static func counter(_ value: Any?) -> Int64? {
    (value as? NSNumber) as? Int64
  }

  static func expireSeconds(_ metadata: [String: Any]) -> Double? {
    (metadata["expire"] as? NSNumber)?.doubleValue
  }

  init(metadata: [String: Any]) {
    guard let total = Self.counter(metadata["total"]), total >= 0 else {
      label = String(localized: "Not provided"); remainingFraction = nil; return
    }
    if total == 0 { label = String(localized: "Unlimited"); remainingFraction = 1; return }
    guard let upload = Self.counter(metadata["upload"]), upload >= 0,
          let download = Self.counter(metadata["download"]), download >= 0 else {
      label = String(localized: "Not provided"); remainingFraction = nil; return
    }
    // Subtract capped counters separately: a provider's two counters can overflow their sum.
    let remaining = max(0, total - min(total, upload) - min(total, download))
    label = remaining == 0 ? String(localized: "Data exhausted") : String(localized: "\(ByteCountFormatter.string(fromByteCount: remaining, countStyle: .binary)) left")
    remainingFraction = Double(remaining) / Double(total)
  }
}

/// The lines a provider sent in its feed instead of servers, such as the traffic left: text only.
struct ProviderNoticeLines: View {
  let notices: [String]
  var body: some View {
    ForEach(Array(notices.enumerated()), id: \.offset) { _, notice in
      Text("Provider: \(notice)").font(.footnote).foregroundStyle(AppPalette.secondary)
        .accessibilityIdentifier("providerNotice")
    }
  }
}

struct QuotaView: View {
  let source: ServerSubscription
  var fallbackUsage: [String: Any]? = nil
  var body: some View {
    let metadata = IOSQuotaPresentation.mergedMetadata(source.metadata, fallbackUsage: fallbackUsage)
    let quota = IOSQuotaPresentation(metadata: metadata)
    let expire = IOSQuotaPresentation.expireSeconds(metadata)
    VStack(spacing: 12) {
      LabeledContent("Time") {
        if let expires = expire, expires.isFinite, expires >= 0 {
          if expires == 0 { Text("No expiry") }
          else if expires <= Date().timeIntervalSince1970 { Text("Expired") }
          else { Text(Date(timeIntervalSince1970: expires), style: .date) }
        } else { Text("Not provided") }
      }
      VStack(spacing: 8) {
        LabeledContent("Data", value: quota.label)
        if let fraction = quota.remainingFraction {
          ProgressView(value: fraction).accessibilityLabel("Data remaining")
        }
      }
    }.font(.subheadline).padding(.vertical, 4)
  }
}
private struct ErrorPresentation: ViewModifier {
  @Environment(IOSAppModel.self) private var model
  @State private var identity = UUID()
  func body(content: Content) -> some View {
    content.alert("Couldn’t complete the operation", isPresented: Binding(get: { model.errorMessage != nil && model.errorPresenters.last == identity }, set: { if !$0 && model.errorPresenters.last == identity { model.errorMessage = nil } })) {
      Button("OK", role: .cancel) { model.errorMessage = nil }
    } message: { Text(model.errorMessage ?? "") }
    .alert("Subscription approval", isPresented: Binding(get: { model.approval != nil && model.errorPresenters.last == identity }, set: { if !$0 && model.errorPresenters.last == identity { model.approval = nil } })) {
      if let warning = model.approval {
        Button("Continue") { model.approval = nil; model.launch { try await model.refresh(warning.subscriptionID, challenge: warning.challenge) } }
      }
      Button("Cancel", role: .cancel) { model.approval = nil }
    } message: { Text(approvalText(model.approval)) }
    .alert("Review download destination", isPresented: Binding(get: { model.routingApproval != nil && model.errorPresenters.last == identity }, set: { if !$0 && model.errorPresenters.last == identity { model.routingApproval = nil } })) {
      Button("Continue") { model.approveRoutingDownload() }
      Button("Cancel", role: .cancel) { model.routingApproval = nil }
    } message: {
      if let need = model.routingApproval?.need.need { Text(downloadText(need.riskCodes, need.origins).joined(separator: " ")) }
    }
    .onAppear { model.errorPresenters.removeAll { $0 == identity }; model.errorPresenters.append(identity) }
    .onDisappear { model.errorPresenters.removeAll { $0 == identity } }
  }
}
extension View { func appErrors() -> some View { modifier(ErrorPresentation()) } }
extension View {
  /// A toolbar icon in the label color, as the Import menu: a toolbar Button or Menu with an image takes the app tint.
  func appToolbarIcon() -> some View { tint(AppPalette.text) }
}
func appTint(_ name: String) -> Color {
  let hex = AppPalette.accentHex(name)
  return AppPalette.adaptive(hex.light, hex.darkTint)
}
func appFill(_ name: String) -> Color {
  let hex = AppPalette.accentHex(name)
  return AppPalette.adaptive(hex.light, hex.darkFill)
}
struct AppSwitchToggleStyle: ToggleStyle {
  let color: Color
  func makeBody(configuration: Configuration) -> some View {
    Toggle(configuration).toggleStyle(.switch).tint(color)
  }
}
private struct AppConfirmButton: ViewModifier {
  @Environment(IOSAppModel.self) private var model
  func body(content: Content) -> some View {
    content.buttonStyle(.borderedProminent).tint(appFill(model.preferences.accent))
  }
}
extension View {
  /// Asks before a page with unsaved changes closes.
  func discardDialog(_ isPresented: Binding<Bool>, message: Text, discard: @escaping () -> Void) -> some View {
    confirmationDialog(String(localized: "Discard changes?"), isPresented: isPresented, titleVisibility: .visible) {
      Button("Discard", role: .destructive, action: discard)
      Button("Cancel", role: .cancel) {}
    } message: { message }
  }
}
extension View { func appConfirmButton() -> some View { modifier(AppConfirmButton()) } }
struct SelectionMark: View {
  @Environment(IOSAppModel.self) private var model
  let selected: Bool
  var body: some View {
    Group {
      if selected {
        Image(systemName: "checkmark.circle.fill")
          .symbolRenderingMode(.palette)
          .foregroundStyle(AppPalette.onAccent, appFill(model.preferences.accent))
      } else {
        Image(systemName: "circle")
          .foregroundStyle(AppPalette.secondary.opacity(0.6))
      }
    }
    .transition(.identity)
    .transaction { $0.animation = nil }
  }
}
/// What an approval of a download is about: its risks, and each address it goes to.
func downloadText(_ risks: [SubscriptionRiskCode], _ destinations: [String]) -> [String] {
  risks.map { code in
    switch code { case .cleartextHTTP: String(localized: "This download uses an unencrypted HTTP connection."); case .loopbackTarget: String(localized: "It contacts this device."); case .privateTarget: String(localized: "It contacts a private network address.") }
  } + (destinations.isEmpty ? [] : [String(localized: "Destinations: \(destinations.joined(separator: ", ")).")])
}
func approvalText(_ warning: SubscriptionSafetyWarning?) -> String {
  guard let warning else { return "" }
  return (downloadText(warning.riskCodes, warning.destinations) +
    [String(localized: "Continue only if you trust this subscription provider. Approval applies to this destination chain.")]).joined(separator: " ")
}
enum SaveStatus { case saving, saved }
/// How long a flipped switch waits before it saves, so several flipped in a row make one save. UI tests do not wait it out.
let autoApplyDelay: Duration = ProcessInfo.processInfo.arguments.contains("--ui-testing") ? .milliseconds(100) : .seconds(1)
/// How long the page title keeps "Saved". A UI test needs longer than one accessibility snapshot to see it.
let savedNoteDuration: Duration = ProcessInfo.processInfo.arguments.contains("--ui-testing") ? .seconds(6) : .seconds(2)
/// Copies a field into `next` only when the draft changed it since `base`, so a value saved elsewhere since stays.
func carry<Root, Value: Equatable>(_ key: WritableKeyPath<Root, Value>, from draft: Root, since base: Root, to next: inout Root) {
  if draft[keyPath: key] != base[keyPath: key] { next[keyPath: key] = draft[keyPath: key] }
}
/// A page's title, with "Saving…", then "Saved" for a moment, under it.
struct PageTitle: View {
  @Environment(IOSAppModel.self) private var model
  let title: LocalizedStringKey
  var body: some View {
    VStack(spacing: 0) {
      Text(title).font(.headline)
      if let status = model.saveStatus {
        Text(status == .saving ? "Saving…" : "Saved").font(.caption2).foregroundStyle(AppPalette.secondary).accessibilityIdentifier("saveStatus")
      }
    }
  }
}
/// A settings page with a draft. Switches save themselves; what is typed or picked is saved by Save and by leaving the page
/// (Back, another tab, a page opened from it), and Cancel drops it. A draft the app would refuse hides Back until it is
/// corrected or cancelled, so leaving never loses it unseen.
private struct DraftPage: ViewModifier {
  @Environment(IOSAppModel.self) private var model
  let title: LocalizedStringKey
  let dirty: Bool
  let valid: Bool
  let canSave: Bool
  let cancel: () -> Void
  let save: (_ leaving: Bool) -> Void
  func body(content: Content) -> some View {
    content.navigationTitle(title).navigationBarTitleDisplayMode(.inline)
      .navigationBarBackButtonHidden(dirty && !valid)
      .toolbar {
        // Always present: a toolbar item added while the page is open does not reach the bar.
        ToolbarItem(placement: .principal) { PageTitle(title: title) }
        if dirty { ToolbarItem(placement: .topBarTrailing) { Button("Cancel", action: cancel).disabled(model.busy) } }
        ToolbarItem(placement: .confirmationAction) { Button("Save") { save(false) }.appConfirmButton().disabled(model.busy || !canSave) }
      }
      .onDisappear {
        if dirty && valid { save(true) }
        // A switch still waiting out its pause stays in the draft.
        else if model.saveStatus == .saving { model.saveStatus = nil }
      }
  }
}
extension View {
  func draftPage(_ title: LocalizedStringKey, dirty: Bool, valid: Bool, canSave: Bool = true, cancel: @escaping () -> Void, save: @escaping (_ leaving: Bool) -> Void) -> some View {
    modifier(DraftPage(title: title, dirty: dirty, valid: valid, canSave: canSave, cancel: cancel, save: save))
  }
}
/// The last row of a page whose draft cannot be saved as it stands.
struct InvalidDraftNote: View {
  var body: some View { Section { Text("A value on this page can’t be saved. Correct it, or tap Cancel to drop your changes.").font(.footnote).foregroundStyle(AppPalette.danger) } }
}
struct NumberField: View {
  let title: LocalizedStringKey
  @Binding var value: Int
  // A fixed width keeps the value on its label's line, even for a long label.
  var body: some View { LabeledContent(title) { TextField(title, value: $value, format: .number.grouping(.never)).keyboardType(.numberPad).multilineTextAlignment(.trailing).frame(width: 90) } }
}
/// A text field on its label's line. Not LabeledContent: that one moves a long value under the label, while here
/// the value stays on the line and scrolls inside the field. The label wraps before the field gets narrower than
/// its minimum, and at accessibility text sizes the field goes under the label. The label stays an accessibility
/// element, as LabeledContent's is: text on the screen that no element covers fails the accessibility audit.
struct InlineField: View {
  let title: LocalizedStringKey
  let prompt: LocalizedStringKey
  @Binding var text: String
  @Environment(\.dynamicTypeSize) private var typeSize
  var body: some View {
    let stacked = typeSize.isAccessibilitySize
    let layout = stacked ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4)) : AnyLayout(HStackLayout(spacing: 12))
    layout {
      Text(title).layoutPriority(1)
      TextField(title, text: $text, prompt: Text(prompt)).multilineTextAlignment(stacked ? .leading : .trailing)
        .frame(minWidth: 100).foregroundStyle(AppPalette.secondary).accessibilityLabel(Text(title))
    }
  }
}
/// A text field whose label stays above it once it has a value.
struct StackedField: View {
  let title: LocalizedStringKey
  let prompt: LocalizedStringKey
  @Binding var text: String
  var axis: Axis = .horizontal
  var body: some View {
    VStack(alignment: .leading, spacing: 4) {
      Text(title).font(.subheadline).foregroundStyle(AppPalette.secondary).accessibilityHidden(true)
      TextField(title, text: $text, prompt: Text(prompt), axis: axis)
    }
  }
}
struct LinesEditor: View {
  let title: LocalizedStringKey
  @Binding var text: String
  var body: some View {
    VStack(alignment: .leading, spacing: 8) { Text(title).font(.subheadline); TextEditor(text: $text).font(.body.monospaced()).frame(minHeight: 100).textInputAutocapitalization(.never).autocorrectionDisabled().accessibilityLabel(title) }
  }
}
