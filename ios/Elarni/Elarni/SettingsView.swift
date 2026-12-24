import SwiftUI

struct SettingsView: View {
  enum Category: String {
    case general = "General", appearance = "Appearance", connection = "Connection", dns = "DNS"
    case apps = "Apps & routes", advanced = "Advanced", tests = "Server tests"
    case backup = "Backup and repair", system = "System info", routes = "Route table"
  }
  var body: some View {
    AppForm {
      categorySection("Preferences", categories: [.general, .appearance])
      categorySection("Network", categories: [.connection, .dns, .apps, .advanced, .tests])
      categorySection("Support", categories: [.backup, .system, .routes])
    }.navigationTitle("Settings").navigationBarTitleDisplayMode(.inline)
  }
  private func categorySection(_ title: LocalizedStringKey, categories: [Category]) -> some View {
    Section(title) {
      ForEach(categories, id: \.self) { category in
        NavigationLink(LocalizedStringKey(category.rawValue)) { SettingsCategoryPage(category: category) }
          .accessibilityIdentifier("settingsCategory.\(category.rawValue)")
      }
    }
  }
}

/// One page of Settings, which Home opens too.
struct SettingsCategoryPage: View {
  let category: SettingsView.Category
  @Environment(IOSAppModel.self) private var model
  var body: some View {
    switch category {
    case .general: PreferencesEditor(kind: .general, initial: model.preferences, inline: true)
    case .appearance: PreferencesEditor(kind: .appearance, initial: model.preferences, inline: true)
    case .connection: ConnectionEditor(kind: .connection, initial: model.settings, inline: true)
    case .dns: ConnectionEditor(kind: .dns, initial: model.settings, inline: true)
    case .apps: ConnectionEditor(kind: .routes, initial: model.settings, inline: true)
    case .advanced: ConnectionEditor(kind: .advanced, initial: model.settings, inline: true)
    case .tests: PreferencesEditor(kind: .tests, initial: model.preferences, inline: true)
    case .backup: BackupView()
    case .system: SystemInformationView()
    case .routes: RouteTableView()
    }
  }
}

/// Home's notice about settings that a version left out: its title, and the settings page it opens, or nil for Settings.
struct ResetSettingsNotice: Equatable {
  let title: String
  let page: SettingsView.Category?

  init?(_ reset: ResetSettings) {
    guard let names = reset.names else { return nil }
    let settings = names.compactMap(Self.setting)
    let list = settings.map(\.title).joined(separator: ", ")
    title = switch settings.count {
    case 0: String(localized: "Settings reset")
    case 1: String(localized: "Setting reset: \(list)")
    default: String(localized: "Settings reset: \(list)")
    }
    page = settings.count == 1 ? settings[0].page : nil
  }

  /// A setting's title on its page, by the name `ResetSettings` keeps.
  private static func setting(_ name: String) -> (title: String, page: SettingsView.Category)? {
    switch name {
    case "onDemandEnabled": (String(localized: "On Demand"), .general)
    case "connectOnUntrustedWiFi": (String(localized: "Connect on untrusted Wi-Fi"), .general)
    case "trustedWiFiNetworks": (String(localized: "Trusted Wi-Fi networks"), .general)
    case "disconnectOnSleep": (String(localized: "Disconnect on sleep"), .general)
    case "profilePreferredIP": (String(localized: "Default IP type"), .connection)
    case "preferredIP": (String(localized: "Share-link servers"), .connection)
    case "socksPort": (String(localized: "SOCKS port"), .connection)
    case "httpInboundEnabled": (String(localized: "HTTP inbound"), .connection)
    case "httpPort": (String(localized: "HTTP port"), .connection)
    case "inboundCredentialRef": (String(localized: "Proxy login"), .connection)
    case "inboundAuthEnabled": (String(localized: "Require SOCKS5 and HTTP authentication"), .connection)
    case "allowLAN": (String(localized: "Allow LAN connections (IPv4)"), .connection)
    case "customDNS": (String(localized: "Custom DNS"), .dns)
    case "resolveServer": (String(localized: "Resolve server before connecting"), .dns)
    case "includeAllNetworks": (String(localized: "Kill switch"), .apps)
    case "enforceRoutes": (String(localized: "Enforce tunnel routes"), .apps)
    case "hideVPNIcon": (String(localized: "Hide VPN icon"), .apps)
    case "includedRoutes": (String(localized: "Included routes"), .apps)
    case "excludedRoutes": (String(localized: "Excluded routes"), .apps)
    case "fragmentationEnabled": (String(localized: "Fragmentation"), .advanced)
    case "muxEnabled": (String(localized: "Default VLESS mux"), .advanced)
    case "tlsFingerprint": (String(localized: "TLS fingerprint"), .advanced)
    case "idleTimeoutSeconds": (String(localized: "Idle timeout"), .advanced)
    case "tcpMaxConnections": (String(localized: "TCP max connections"), .advanced)
    case "udpMaxConnections": (String(localized: "UDP max connections"), .advanced)
    case "sniffingEnabled": (String(localized: "Sniffing"), .advanced)
    case "monitoringEnabled": (String(localized: "Show monitoring on main screen"), .advanced)
    case "recordDiagnostics": (String(localized: "Record connection diagnostics"), .advanced)
    default: nil
    }
  }
}

struct LicensesView: View {
  var body: some View {
    AppList {
      ForEach([("LICENSE", String(localized: "GNU General Public License")), ("NOTICE", String(localized: "Elarni notices")), ("THIRD_PARTY_NOTICES", String(localized: "Third-party notices"))], id: \.0) { file, title in
        NavigationLink(title) {
          ScrollView {
            Text(contents(file)).font(.footnote.monospaced()).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding()
          }.background(AppPalette.inset).navigationTitle(title).navigationBarTitleDisplayMode(.inline)
        }
      }
    }.navigationTitle("Licenses and notices").navigationBarTitleDisplayMode(.inline)
  }
  private func contents(_ name: String) -> String {
    guard let url = Bundle.main.url(forResource: name, withExtension: "txt"),
          let text = try? String(contentsOf: url, encoding: .utf8) else { return String(localized: "The notice could not be loaded.") }
    return text
  }
}

/// A settings page's saves in the command queue: what each of them leaves the page as, in their order. What is
/// changed on the page is compared with the last of these, not with what is saved by then: a save carries what was
/// changed since the one ahead of it, so a level picked back during its own save is a change.
struct QueuedSaves<Draft> {
  var pages: [Draft]
  /// Set when the save ahead of the one at the head was skipped: what that one was built over. The one at the head
  /// is built over it too, so it carries the skipped changes.
  var skipped: Draft?
  /// The page once all of them are through.
  var page: Draft { pages[pages.count - 1] }
  /// A save joins the queue; it leaves the page as `page`.
  static func add(_ page: Draft, to queued: Binding<QueuedSaves?>) {
    var next = queued.wrappedValue ?? QueuedSaves(pages: [])
    next.pages.append(page)
    queued.wrappedValue = next
  }
  /// The save at the head has ended; `rest` puts right what the ones behind it leave the page as. `skipped`: it
  /// saved nothing, and was built over this.
  static func end(_ queued: Binding<QueuedSaves?>, rest: (Draft) -> Draft = { $0 }, skipped: Draft? = nil) {
    let pages = (queued.wrappedValue?.pages.dropFirst() ?? []).map(rest)
    queued.wrappedValue = pages.isEmpty ? nil : QueuedSaves(pages: pages, skipped: skipped)
  }
  /// The save at the head was refused and leaves the queue. Returns `draft` with its switches put back as `base`
  /// has them, except those a save behind it carries again and those flipped since. `undo(page, sent, base)` puts
  /// the switches of `page` that are as in `sent` back to `base`.
  static func refuse(_ queued: Binding<QueuedSaves?>, base: Draft, draft: Draft, undo: (Draft, Draft, Draft) -> Draft) -> Draft {
    guard let pages = queued.wrappedValue?.pages, var old = pages.first else { return draft }
    var new = undo(old, old, base), rest: [Draft] = []
    // A save behind it carries what differs from the save ahead of it: that stays, over the page without the refused one.
    for page in pages.dropFirst() { new = undo(page, old, new); old = page; rest.append(new) }
    queued.wrappedValue = rest.isEmpty ? nil : QueuedSaves(pages: rest)
    return undo(draft, old, new)
  }
}

struct PreferencesEditor: View {
  enum Kind: String { case general = "General", appearance = "Appearance", tests = "Server tests" }
  let kind: Kind
  let inline: Bool
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  @State private var value: IOSPreferences
  // What the draft started from: a save sends only what was changed here, so a server order chosen on Home since stays.
  @State private var base: IOSPreferences
  @State private var queued: QueuedSaves<IOSPreferences>?
  init(kind: Kind, initial: IOSPreferences, inline: Bool = false) { self.kind = kind; self.inline = inline; _value = State(initialValue: initial); _base = State(initialValue: initial) }
  private var dirty: Bool { Self.dirty(model, kind: kind, value: value, base: base, queued: queued) }
  /// Whether the page has changes that are neither saved nor on their way.
  static func dirty(_ model: IOSAppModel, kind: Kind, value: IOSPreferences, base: IOSPreferences, queued: QueuedSaves<IOSPreferences>?) -> Bool {
    guard let page = queued?.page else { return merge(kind: kind, saved: model.preferences, draft: value, base: base) != model.preferences }
    return merge(kind: kind, saved: page, draft: value, base: page) != page
  }
  /// The page once `next` is saved: what was changed on it since the save was asked for, or is not saved, stays; the
  /// rest shows what is saved.
  static func rebased(_ page: IOSPreferences, kind: Kind, next: IOSPreferences, sent: IOSPreferences, base: IOSPreferences) -> IOSPreferences {
    merge(kind: kind, saved: merge(kind: kind, saved: next, draft: page, base: sent, saving: false), draft: page, base: base, saving: false)
  }
  /// The page with a refused Favorites first put back as `base` has it, unless it was flipped again since.
  static func revertSwitch(_ page: IOSPreferences, sent: IOSPreferences, base: IOSPreferences) -> IOSPreferences {
    var page = page
    if page.favoritesFirst == sent.favoritesFirst { page.favoritesFirst = base.favoritesFirst }
    return page
  }
  private var valid: Bool { (try? model.validatePreferences(updatedPreferences)) != nil }
  private func save(leaving: Bool) {
    Self.save(model, kind: kind, value: $value, base: $base, queued: $queued, leaving: leaving) { if !inline && !leaving { dismiss() } }
  }
  /// Saves the page: what was changed here over the preferences saved when this save's turn in the command queue
  /// comes, so a pin or a list order saved while it waited stays. A refused save of a page being left puts its
  /// switch back: nobody sees it refused, and the switch would save itself again on return.
  static func save(_ model: IOSAppModel, kind: Kind, value: Binding<IOSPreferences>, base: Binding<IOSPreferences>,
                   queued: Binding<QueuedSaves<IOSPreferences>?>, leaving: Bool, done: @escaping @MainActor () -> Void = {}) {
    let sent = value.wrappedValue, from = queued.wrappedValue?.page ?? base.wrappedValue
    QueuedSaves.add(merge(kind: kind, saved: from, draft: sent, base: from), to: queued)
    model.launchShown({
      let next = merge(kind: kind, saved: model.preferences, draft: sent, base: from)
      try model.savePreferences(next)
      saved(next, kind: kind, sent: sent, value: value, base: base, queued: queued)
      done()
    }, failed: {
      let reverted = QueuedSaves.refuse(queued, base: base.wrappedValue, draft: value.wrappedValue, undo: revertSwitch)
      if leaving { value.wrappedValue = reverted }
    })
  }
  /// `next` is saved: the draft, the base and the saves behind this one show it, apart from what `rebased` keeps.
  static func saved(_ next: IOSPreferences, kind: Kind, sent: IOSPreferences, value: Binding<IOSPreferences>, base: Binding<IOSPreferences>,
                    queued: Binding<QueuedSaves<IOSPreferences>?>) {
    let was = base.wrappedValue, rebase = { rebased($0, kind: kind, next: next, sent: sent, base: was) }
    value.wrappedValue = rebase(value.wrappedValue); base.wrappedValue = next
    QueuedSaves.end(queued, rest: rebase)
  }
  /// The Favorites-first switch, once it has been left alone for the pause.
  static func saveSwitch(_ model: IOSAppModel, kind: Kind, value: Binding<IOSPreferences>, base: Binding<IOSPreferences>,
                         queued: Binding<QueuedSaves<IOSPreferences>?>) {
    let sent = value.wrappedValue
    var page = queued.wrappedValue?.page ?? base.wrappedValue
    guard kind == .general, sent.favoritesFirst != page.favoritesFirst else { return }
    page.favoritesFirst = sent.favoritesFirst
    QueuedSaves.add(page, to: queued)
    model.launchShown({
      var next = model.preferences; next.favoritesFirst = sent.favoritesFirst
      try model.savePreferences(next)
      saved(next, kind: kind, sent: sent, value: value, base: base, queued: queued)
    }, failed: {
      value.wrappedValue = QueuedSaves.refuse(queued, base: base.wrappedValue, draft: value.wrappedValue, undo: revertSwitch)
    })
  }
  var body: some View {
    AppForm {
      if kind == .general {
        Section("Connection") {
          NavigationLink { RecoveryEditor(initial: model.preferences.automation) } label: {
            LabeledContent("Connection recovery", value: model.preferences.automation.enabled ? String(localized: "On") : String(localized: "Off"))
          }
          Toggle(isOn: setting(\.onDemandEnabled)) {
            VStack(alignment: .leading, spacing: 2) {
              Text("On Demand")
              Text("iOS reconnects the VPN by itself. Stop the VPN in Elarni, not in iOS Settings.")
                .font(.footnote).foregroundStyle(AppPalette.secondary)
            }
          }
          Toggle(isOn: Binding(get: { model.settings.connectOnUntrustedWiFi == true }, set: { enabled in
            model.launchShown { try await model.saveSettings { $0.connectOnUntrustedWiFi = enabled } }
          })) {
            VStack(alignment: .leading, spacing: 2) {
              Text("Connect on untrusted Wi-Fi")
              Text("When you join a network not on your list, even before you tap Connect.")
                .font(.footnote).foregroundStyle(AppPalette.secondary)
            }
          }.accessibilityIdentifier("connectOnUntrustedWiFi")
          if model.settings.connectOnUntrustedWiFi == true {
            NavigationLink { TrustedWiFiEditor() } label: {
              LabeledContent("Trusted Wi-Fi networks", value: (model.settings.trustedWiFiNetworks ?? []).isEmpty ? String(localized: "None") : "\(model.settings.trustedWiFiNetworks!.count)")
            }.accessibilityIdentifier("trustedWiFiNetworks")
          }
          Toggle("Disconnect on sleep", isOn: setting(\.disconnectOnSleep))
        }
        Section {
          Picker("Auto-update", selection: $value.autoUpdateHours) {
            ForEach([1, 2, 4, 6, 12, 24, 48, 168], id: \.self) { Text($0 == 168 ? String(localized: "Weekly") : String(localized: "Every \($0) hours")).tag($0) }
          }
          Toggle("Subscription expiry reminders", isOn: Binding(get: { model.preferences.expiryReminders }, set: { enabled in
            model.launchShown { try await model.setReminders(enabled); value.expiryReminders = model.preferences.expiryReminders; base.expiryReminders = value.expiryReminders }
          }))
          Picker("Server order", selection: $value.serverOrder) { Text("Provider order").tag("provider"); Text("Alphabetical").tag("name"); Text("Lowest latency").tag("latency") }
          Toggle("Favorites first", isOn: Binding(get: { value.favoritesFirst ?? true }, set: { value.favoritesFirst = $0 }))
        } header: { Text("Subscriptions") } footer: { Text("Refreshes run while the app is open. iOS may pause the app in the background.") }
        Section { NavigationLink("Shortcuts") { ShortcutsView() } }
      } else if kind == .appearance {
        Section {
          Picker("Theme", selection: $value.theme) { Text("Follow system").tag("system"); Text("Light").tag("light"); Text("Dark").tag("dark") }.pickerStyle(.menu).accessibilityIdentifier("themePicker")
          Picker("Accent color", selection: $value.accent) { Text("Evergreen").tag("evergreen"); Text("Blue").tag("blue"); Text("Teal").tag("teal"); Text("Purple").tag("purple"); Text("Orange").tag("orange") }.pickerStyle(.menu).accessibilityIdentifier("accentPicker")
        } footer: { Text("Text follows your iPhone’s text size. Motion follows Reduce Motion in Accessibility settings.") }
      } else {
        Section {
          Picker("Test type", selection: $value.probeMode) {
            Text("Proxy").tag("proxy"); Text("Direct TCP").tag("tcp"); Text("Direct ICMP").tag("icmp")
          }
          Picker("Timeout", selection: $value.probeTimeout) {
            ForEach(Array(Set([5, 7, 9, 12, 15, value.probeTimeout])).sorted(), id: \.self) { Text("\($0) s").tag($0) }
          }.accessibilityIdentifier("probeTimeout")
        } footer: { Text("While connected, only the selected server is tested. Disconnect to test others.") }
        if value.probeMode == "proxy" {
          Section("HTTP request") {
            Picker("HTTP method", selection: $value.probeMethod) { Text("Proxy GET").tag("GET"); Text("Proxy HEAD").tag("HEAD") }
              .onChange(of: value.probeMethod) { _, method in if method == "HEAD" { value.probeExpectedBody = "" } }
            Picker("Test mode", selection: $value.probeVariant) { Text("Default").tag("default"); Text("Double").tag("double"); Text("Keep-alive").tag("keepalive") }
            InlineField(title: "Test URL", prompt: "https://", text: $value.probeURL).keyboardType(.URL)
            NumberField(title: "Expected status", value: $value.probeExpectedStatus)
            InlineField(title: "Expected response body", prompt: value.probeMethod == "HEAD" ? "Not used" : "Any", text: $value.probeExpectedBody)
              .disabled(value.probeMethod == "HEAD")
              .opacity(value.probeMethod == "HEAD" ? 0.45 : 1)
          }.textInputAutocapitalization(.never).autocorrectionDisabled()
        }
        Section { AppActionRow("Open server list", systemImage: "list.bullet") { model.selectedTab = 0 } }
      }
      if dirty && !valid { InvalidDraftNote() }
    }.draftPage(LocalizedStringKey(kind.rawValue), dirty: dirty, valid: valid, cancel: { value = model.preferences; base = value; dismiss() }, save: save)
    // Back on this page with nothing pending or on its way: show what is saved now.
    .onAppear { if queued == nil, !dirty { value = model.preferences; base = value } }
    // The switch saves itself once it has been left alone for the pause.
    .task(id: value.favoritesFirst) {
      guard kind == .general, value.favoritesFirst != (queued?.page ?? base).favoritesFirst else { return }
      model.saveStatus = .saving
      try? await Task.sleep(for: autoApplyDelay)
      guard !Task.isCancelled else { return }
      Self.saveSwitch(model, kind: kind, value: $value, base: $base, queued: $queued)
    }
  }
  private var updatedPreferences: IOSPreferences {
    Self.merge(kind: kind, saved: model.preferences, draft: value, base: base)
  }

  /// Whether the HTTP request fields of a proxy server test can be saved together.
  static func validProxyProbe(_ preferences: IOSPreferences) -> Bool {
    ["GET", "HEAD"].contains(preferences.probeMethod) &&
      (preferences.probeMethod != "HEAD" || preferences.probeExpectedBody.isEmpty) &&
      (try? AutomationConfiguration.Target(
        id: "manual",
        url: preferences.probeURL,
        expectedStatus: preferences.probeExpectedStatus,
        expectedBody: preferences.probeExpectedBody
      ).validate()) != nil
  }

  /// The saved preferences with the fields edited on this page carried over.
  /// When Server tests switches away from Proxy, invalid hidden HTTP fields keep their saved valid values
  /// so leaving the page is never locked. `saving: false` carries a draft as typed, with those fields too.
  static func merge(
    kind: Kind,
    saved: IOSPreferences,
    draft value: IOSPreferences,
    base: IOSPreferences,
    saving: Bool = true
  ) -> IOSPreferences {
    var next = saved
    func take<Value: Equatable>(_ key: WritableKeyPath<IOSPreferences, Value>) { carry(key, from: value, since: base, to: &next) }
    switch kind {
    case .general:
      take(\.autoUpdateHours); take(\.serverOrder); take(\.favoritesFirst)
    case .appearance:
      take(\.theme); take(\.accent)
    case .tests:
      take(\.probeMode); take(\.probeTimeout)
      var withHTTP = next
      carry(\.probeURL, from: value, since: base, to: &withHTTP)
      carry(\.probeMethod, from: value, since: base, to: &withHTTP)
      carry(\.probeVariant, from: value, since: base, to: &withHTTP)
      carry(\.probeExpectedStatus, from: value, since: base, to: &withHTTP)
      carry(\.probeExpectedBody, from: value, since: base, to: &withHTTP)
      if !saving || next.probeMode == "proxy" || validProxyProbe(withHTTP) {
        next = withHTTP
      }
    }
    return next
  }
  private func setting(_ key: WritableKeyPath<IOSTunnelSettings, Bool>) -> Binding<Bool> {
    Binding(get: { model.settings[keyPath: key] }, set: { enabled in
      model.launchShown { try await model.saveSettings { $0[keyPath: key] = enabled } }
    })
  }
}

struct ConnectionEditor: View {
  enum Kind: String { case connection = "Connection", dns = "DNS", routes = "Apps & routes", advanced = "Advanced" }
  let kind: Kind
  let inline: Bool
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  @State private var value: IOSTunnelSettings
  // What the draft started from: a save sends only what was changed here, so a setting saved on another page since stays.
  @State private var base: IOSTunnelSettings
  @State private var queued: QueuedSaves<IOSTunnelSettings>?
  @State private var editingDNS: RoutingProfile?
  @State private var creatingDNS = false
  @State private var editingCustomDNS = false
  @State private var advancedRoutesOpen = false
  /// Under a Strict draft, the warning that what goes Direct is dropped.
  @State private var strictWarning: String?
  init(kind: Kind, initial: IOSTunnelSettings, inline: Bool = false) { self.kind = kind; self.inline = inline; _value = State(initialValue: initial); _base = State(initialValue: initial) }
  enum SwitchSavePlan: Equatable {
    case switchesOnly(IOSTunnelSettings)
    case fullDraft(IOSTunnelSettings)
    case waitForEdit
  }
  static func switches(for kind: Kind) -> [WritableKeyPath<IOSTunnelSettings, Bool>] {
    switch kind {
    case .connection: [\.httpInboundEnabled, \.inboundAuthEnabled, \.allowLAN]
    case .dns: [\.resolveServer]
    case .routes: [\.enforceRoutes]
    case .advanced: [\.fragmentationEnabled, \.muxEnabled, \.sniffingEnabled, \.monitoringEnabled]
    }
  }
  private var switches: [WritableKeyPath<IOSTunnelSettings, Bool>] { Self.switches(for: kind) }
  /// The kill switch's level is picked, not flipped, but saves itself as the switches do.
  private var flipped: [AnyHashable] {
    switches.map { AnyHashable(value[keyPath: $0]) } + [value.recordDiagnostics, value.hideVPNIcon, value.killSwitch]
  }
  /// The saved settings with the switches flipped here and, with `typed`, what was typed or picked here.
  /// Hidden fields of a turned-off feature keep their saved valid values when the hidden draft is invalid,
  /// so turning a feature off never locks leaving the page.
  static func merge(
    kind: Kind,
    saved: IOSTunnelSettings,
    draft value: IOSTunnelSettings,
    base: IOSTunnelSettings,
    typed: Bool,
    // Off for a draft carried as typed: what a save leaves out or turns off (a port not in use, enforcement over
    // routes that cannot be enforced) stays as the page has it.
    saving: Bool = true
  ) -> IOSTunnelSettings {
    var next = saved
    func take<Value: Equatable>(_ key: WritableKeyPath<IOSTunnelSettings, Value>) { carry(key, from: value, since: base, to: &next) }
    // The kill switch's level is one choice: picking one writes both of its fields; picking the saved one again changes nothing.
    switches(for: kind).forEach(take); take(\.recordDiagnostics); take(\.hideVPNIcon); take(\.killSwitch)
    guard typed else { return next }
    switch kind {
    case .connection:
      take(\.profilePreferredIP); take(\.preferredIP); take(\.socksPort)
      if !saving || next.httpInboundEnabled || (1...65535).contains(value.httpPort) { take(\.httpPort) }
    case .dns: take(\.profileDNSMode)
    case .routes:
      take(\.includedRoutes); take(\.excludedRoutes)
      if saving, next.includeAllNetworks || next.includedRoutes.contains(where: { $0.hasSuffix("/0") }) {
        next.enforceRoutes = false
      }
    case .advanced:
      if !saving || next.fragmentationEnabled || IOSTunnelSettings.validFragmentField("fragmentPackets", value.fragmentPackets) { take(\.fragmentPackets) }
      if !saving || next.fragmentationEnabled || IOSTunnelSettings.validFragmentField("fragmentLength", value.fragmentLength) { take(\.fragmentLength) }
      if !saving || next.fragmentationEnabled || IOSTunnelSettings.validFragmentField("fragmentInterval", value.fragmentInterval) { take(\.fragmentInterval) }
      take(\.tlsFingerprint)
      take(\.idleTimeoutSeconds); take(\.tcpMaxConnections); take(\.udpMaxConnections)
    }
    return next
  }
  /// Decides what the switch auto-save should commit, or `nil` when no switch changed relative to `saved`.
  static func switchSavePlan(
    kind: Kind,
    saved: IOSTunnelSettings,
    draft value: IOSTunnelSettings,
    base: IOSTunnelSettings
  ) -> SwitchSavePlan? {
    let onlySwitches = merge(kind: kind, saved: saved, draft: value, base: base, typed: false)
    guard onlySwitches != saved else { return nil }
    if (try? onlySwitches.validate()) != nil { return .switchesOnly(onlySwitches) }
    let full = merge(kind: kind, saved: saved, draft: value, base: base, typed: true)
    let keepsFlips = switches(for: kind).allSatisfy { full[keyPath: $0] == onlySwitches[keyPath: $0] }
      && full.killSwitch == onlySwitches.killSwitch
    if keepsFlips, (try? full.validate()) != nil { return .fullDraft(full) }
    return .waitForEdit
  }
  /// The draft with what a refused switch save sent put back as `base` has it, unless it was changed again since.
  static func revertSwitches(_ value: IOSTunnelSettings, sent: IOSTunnelSettings, base: IOSTunnelSettings, kind: Kind) -> IOSTunnelSettings {
    var value = value
    for key in switches(for: kind) where value[keyPath: key] == sent[keyPath: key] { value[keyPath: key] = base[keyPath: key] }
    if value.recordDiagnostics == sent.recordDiagnostics { value.recordDiagnostics = base.recordDiagnostics }
    if value.hideVPNIcon == sent.hideVPNIcon { value.hideVPNIcon = base.hideVPNIcon }
    if value.killSwitch == sent.killSwitch {
      value.includeAllNetworks = base.includeAllNetworks; value.protectOnFailure = base.protectOnFailure
    }
    return value
  }
  private func merged(typed: Bool) -> IOSTunnelSettings {
    Self.merge(kind: kind, saved: model.settings, draft: value, base: base, typed: typed)
  }
  private var dirty: Bool { Self.dirty(model, kind: kind, value: value, base: base, queued: queued) }
  /// Whether the page has changes that are neither saved nor on their way.
  static func dirty(_ model: IOSAppModel, kind: Kind, value: IOSTunnelSettings, base: IOSTunnelSettings, queued: QueuedSaves<IOSTunnelSettings>?) -> Bool {
    guard let page = queued?.page else { return merge(kind: kind, saved: model.settings, draft: value, base: base, typed: true) != model.settings }
    return merge(kind: kind, saved: page, draft: value, base: page, typed: true) != page
  }
  /// The page once `next` is saved: what was changed on it since the save was asked for, or is not saved (a save
  /// ahead was refused), stays; the rest shows what is saved.
  static func rebased(_ page: IOSTunnelSettings, kind: Kind, next: IOSTunnelSettings, sent: IOSTunnelSettings, base: IOSTunnelSettings) -> IOSTunnelSettings {
    merge(kind: kind, saved: merge(kind: kind, saved: next, draft: page, base: sent, typed: true, saving: false), draft: page, base: base, typed: true, saving: false)
  }
  /// What the switch auto-save would commit. With saves of the page in the queue, what they leave it as stands for
  /// what is saved.
  static func switchPlan(_ model: IOSAppModel, kind: Kind, draft: IOSTunnelSettings, base: IOSTunnelSettings, queued: QueuedSaves<IOSTunnelSettings>?) -> SwitchSavePlan? {
    switchSavePlan(kind: kind, saved: queued?.page ?? model.settings, draft: draft, base: queued?.page ?? base)
  }
  /// What a save sends at its turn: `sent`, as changed since `from`, over what is saved by now. Behind a skipped save
  /// it carries the skipped changes too; when they cannot be saved with it, `left` keeps them for the save behind it.
  static func turn(_ model: IOSAppModel, kind: Kind, sent: IOSTunnelSettings, from: IOSTunnelSettings, typed: Bool,
                   queued: QueuedSaves<IOSTunnelSettings>?) -> (next: IOSTunnelSettings, left: IOSTunnelSettings?) {
    if let skipped = queued?.skipped {
      let all = merge(kind: kind, saved: model.settings, draft: sent, base: skipped, typed: typed)
      if (try? all.validate()) != nil { return (all, nil) }
    }
    return (merge(kind: kind, saved: model.settings, draft: sent, base: from, typed: typed), queued?.skipped)
  }
  /// What the saves behind are compared with once a save that went without the skipped changes is through: the
  /// skipped one's base with what this save changed, so a field it saved and that is picked back is a change.
  static func moved(_ skipped: IOSTunnelSettings?, kind: Kind, sent: IOSTunnelSettings, from: IOSTunnelSettings, typed: Bool) -> IOSTunnelSettings? {
    skipped.map { merge(kind: kind, saved: $0, draft: sent, base: from, typed: typed) }
  }
  private var valid: Bool { (try? merged(typed: true).validate()) != nil }
  private func save(leaving: Bool) {
    Self.save(model, kind: kind, value: $value, base: $base, queued: $queued, leaving: leaving) { if !inline && !leaving { dismiss() } }
  }
  /// Saves the page: what was changed here over the settings saved when this save's turn in the command queue comes,
  /// so a save that ran ahead of it keeps its fields. A refused save of a page being left puts its switches back as
  /// a refused auto-save does: nobody sees it refused, and the switches would save themselves again on return.
  static func save(_ model: IOSAppModel, kind: Kind, value: Binding<IOSTunnelSettings>, base: Binding<IOSTunnelSettings>,
                   queued: Binding<QueuedSaves<IOSTunnelSettings>?>, leaving: Bool, done: @escaping @MainActor () -> Void = {}) {
    let sent = value.wrappedValue, from = queued.wrappedValue?.page ?? base.wrappedValue
    QueuedSaves.add(merge(kind: kind, saved: from, draft: sent, base: from, typed: true), to: queued)
    model.launchShown({
      let (next, left) = turn(model, kind: kind, sent: sent, from: from, typed: true, queued: queued.wrappedValue)
      try await model.saveSettings(next)
      saved(next, kind: kind, sent: sent, value: value, base: base, queued: queued,
            skipped: moved(left, kind: kind, sent: sent, from: from, typed: true))
      done()
    }, failed: {
      let reverted = QueuedSaves.refuse(queued, base: base.wrappedValue, draft: value.wrappedValue) { revertSwitches($0, sent: $1, base: $2, kind: kind) }
      if leaving { value.wrappedValue = reverted }
    })
  }
  /// `next` is saved: the draft, the base and the saves behind this one show it, apart from what `rebased` keeps.
  static func saved(_ next: IOSTunnelSettings, kind: Kind, sent: IOSTunnelSettings, value: Binding<IOSTunnelSettings>, base: Binding<IOSTunnelSettings>,
                    queued: Binding<QueuedSaves<IOSTunnelSettings>?>, skipped: IOSTunnelSettings? = nil) {
    let was = base.wrappedValue, rebase = { rebased($0, kind: kind, next: next, sent: sent, base: was) }
    value.wrappedValue = rebase(value.wrappedValue); base.wrappedValue = next
    QueuedSaves.end(queued, rest: rebase, skipped: skipped)
  }
  /// Back on the page with nothing pending or on its way: it shows what is saved now. Not with a save of the page in
  /// the queue: the settings hold what is being saved by then, and a refused save puts the draft back from the base.
  static func refresh(_ model: IOSAppModel, kind: Kind, value: Binding<IOSTunnelSettings>, base: Binding<IOSTunnelSettings>,
                      queued: QueuedSaves<IOSTunnelSettings>?) {
    guard queued == nil, !dirty(model, kind: kind, value: value.wrappedValue, base: base.wrappedValue, queued: nil) else { return }
    value.wrappedValue = model.settings; base.wrappedValue = model.settings
  }
  /// The flipped switches once they have been left alone for the pause. If the switches alone conflict with an
  /// unedited companion field (e.g. HTTP port matching SOCKS port, or default /0 routes), save the full valid draft
  /// when the user already fixed it, or wait for the user to finish editing instead of snapping the switch back off.
  /// The save sends what it joined the command queue with, over the settings saved when its turn comes.
  static func saveSwitches(_ model: IOSAppModel, kind: Kind, value: Binding<IOSTunnelSettings>, base: Binding<IOSTunnelSettings>,
                           queued: Binding<QueuedSaves<IOSTunnelSettings>?>) {
    let sent = value.wrappedValue, from = queued.wrappedValue?.page ?? base.wrappedValue
    guard let plan = switchPlan(model, kind: kind, draft: sent, base: base.wrappedValue, queued: queued.wrappedValue),
          plan != .waitForEdit else {
      if queued.wrappedValue == nil, model.saveStatus == .saving { model.saveStatus = nil }
      return
    }
    // Whether the switches go with the typed fields they need is settled now: the saves behind this one are
    // compared with what it leaves the page as.
    var full = false
    if case .fullDraft = plan { full = true }
    QueuedSaves.add(merge(kind: kind, saved: from, draft: sent, base: from, typed: full), to: queued)
    model.launchShown({
      let (next, left) = turn(model, kind: kind, sent: sent, from: from, typed: full, queued: queued.wrappedValue)
      // Not savable the way this save joined the queue (a save ahead of it was refused, or saved what it conflicts
      // with): its changes stay in the draft, and the next save of the page carries them.
      guard (try? next.validate()) != nil else { QueuedSaves.end(queued, skipped: left ?? from); return }
      try await model.saveSettings(next)
      saved(next, kind: kind, sent: sent, value: value, base: base, queued: queued,
            skipped: moved(left, kind: kind, sent: sent, from: from, typed: full))
    }, failed: {
      value.wrappedValue = QueuedSaves.refuse(queued, base: base.wrappedValue, draft: value.wrappedValue) { revertSwitches($0, sent: $1, base: $2, kind: kind) }
    })
  }
  private var enforceRoutesBlocked: Bool {
    value.includeAllNetworks || value.includedRoutes.contains(where: { $0.hasSuffix("/0") })
  }
  // Its own builder keeps the body within what the type checker solves in time.
  @ViewBuilder private var routeSections: some View {
    Section {
      Picker("Kill switch", selection: $value.killSwitch) {
        Text(String(localized: "killSwitch.off", defaultValue: "Off")).tag(IOSTunnelSettings.KillSwitch.off)
        Text("Standard").tag(IOSTunnelSettings.KillSwitch.standard)
        Text("Strict").tag(IOSTunnelSettings.KillSwitch.strict)
      }
      .pickerStyle(.menu).accessibilityIdentifier("killSwitch")
      .onChange(of: value.killSwitch) { _, level in if level == .strict { value.enforceRoutes = false } }
    } header: { Text("Protection") } footer: {
      VStack(alignment: .leading, spacing: 6) {
        switch value.killSwitch {
        case .off: Text("If the VPN fails, traffic goes outside the tunnel.")
        case .standard:
          Text("If the VPN fails, traffic the tunnel’s routes cover is blocked. Direct rules work.")
          Text("Not covered: traffic outside the tunnel’s routes, a reconnect you start yourself, and the time before the tunnel starts or after a failed start.")
        case .strict: Text("The system sends every connection into the tunnel; Direct does not work. iOS exempts some traffic.")
        }
      }
    }
    if value.killSwitch == .strict, let strictWarning {
      Section {
        Label { Text(strictWarning) } icon: { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(AppPalette.warning) }
          .accessibilityIdentifier("strictDirectWarning")
        AppActionRow("Switch to Standard", systemImage: "shield.lefthalf.filled") { value.killSwitch = .standard }
          .accessibilityIdentifier("switchToStandard")
      }
    }
    Section {
      DisclosureGroup("Advanced network routes", isExpanded: $advancedRoutesOpen) {
        Toggle("Enforce tunnel routes", isOn: Binding(get: { enforceRoutesBlocked ? false : value.enforceRoutes }, set: { value.enforceRoutes = $0 }))
          .disabled(enforceRoutesBlocked)
        Toggle("Hide VPN icon", isOn: Binding(get: { value.hideVPNIcon == true }, set: { value.hideVPNIcon = $0 ? true : nil }))
          .accessibilityIdentifier("hideVPNIcon")
        LinesEditor(title: "Included routes", text: Binding(get: { value.includedRoutes.joined(separator: "\n") }, set: { value.includedRoutes = lines($0) }))
        LinesEditor(title: "Excluded routes", text: Binding(get: { value.excludedRoutes.joined(separator: "\n") }, set: { value.excludedRoutes = lines($0) }))
      }
    } footer: {
      if advancedRoutesOpen {
        VStack(alignment: .leading, spacing: 6) {
          Text("Enforce routes is for specific networks and cannot be combined with the Strict kill switch or a default /0 route.")
          Text("Changes excluded network routes, not only the icon. Not verified to hide it.")
        }
      }
    }
  }
  var body: some View {
    AppForm {
      if kind == .connection {
        Section {
          Picker("Default IP type", selection: $value.profilePreferredIP) { Text("Use profile").tag("inherit"); IPChoices() }
            .onChange(of: value.profilePreferredIP) { _, preference in if preference != "inherit" { value.preferredIP = preference } }
          // As on Android: servers from share links have no profile value to use.
          if value.profilePreferredIP == "inherit" { Picker("Share-link servers", selection: $value.preferredIP) { IPChoices() } }
        } header: { Text("Server addressing") } footer: { Text("To change one server, open it from Home and use IP type.") }
        Section {
          NumberField(title: "SOCKS port", value: $value.socksPort)
          Toggle("HTTP inbound", isOn: $value.httpInboundEnabled)
          if value.httpInboundEnabled { NumberField(title: "HTTP port", value: $value.httpPort) }
          NavigationLink("Proxy login") { CredentialsView() }
          Toggle("Require SOCKS5 and HTTP authentication", isOn: $value.inboundAuthEnabled).disabled(value.inboundCredentialRef == nil)
            .onChange(of: value.inboundAuthEnabled) { _, enabled in if !enabled { value.allowLAN = false } }
          Toggle("Allow LAN connections (IPv4)", isOn: $value.allowLAN).disabled(!value.inboundAuthEnabled)
        } header: { Text("Local proxy") } footer: { Text("LAN access requires authentication. SOCKS and HTTP need different ports.") }
      } else if kind == .dns {
        Section {
          Picker("DNS settings", selection: $value.profileDNSMode) {
            Text("Provider profile").tag("inherit"); Text("Routing profile").tag("routing"); Text("1.1.1.1").tag("default")
            Text("Custom DNS").tag("custom")
          }
          // Custom DNS not set up yet opens its editor, whose Save chooses it.
          .onChange(of: value.profileDNSMode) { old, new in
            if new == "custom", model.settings.customDNS == nil { value.profileDNSMode = old; editingCustomDNS = true }
          }
          Toggle("Resolve server before connecting", isOn: $value.resolveServer)
        } footer: { Text("Default DNS is 1.1.1.1. Other DNS and domain rules are set in a routing profile.") }
        // Opens even with no server or profile, and keeps its resolvers while another choice is in force.
        Section {
          AppActionRow(model.settings.customDNS == nil ? "Set up Custom DNS" : "Edit Custom DNS", systemImage: "server.rack") { editingCustomDNS = true }
            .disabled(model.busy).accessibilityIdentifier("settings.customDNS")
        } footer: {
          Text(model.settings.customDNSSummary ?? String(localized: "Your own DNS servers for every server and routing profile, used while Custom DNS is chosen above. It needs no routing profile."))
        }
        if value.profileDNSMode == "routing" {
          Section("Routing profiles") {
            ForEach(model.routingProfiles.filter(\.enabled)) { profile in AppActionRow("Edit DNS: \(profile.name)", systemImage: "slider.horizontal.3") { editingDNS = profile } }
            if !model.routingProfiles.contains(where: \.enabled) {
              Text("No enabled routing profiles. Enable a profile in Routing.").foregroundStyle(AppPalette.secondary)
              // A new profile opens on its DNS, which it has before it is used.
              AppActionRow("New profile", systemImage: "plus") { creatingDNS = true }
            }
          }
        }
      } else if kind == .routes {
        routeSections
      } else {
        Section {
          Toggle("Fragmentation", isOn: $value.fragmentationEnabled)
          if value.fragmentationEnabled {
            InlineField(title: "Packets", prompt: "tlshello or range", text: $value.fragmentPackets)
            InlineField(title: "Length range", prompt: "100-200", text: $value.fragmentLength)
            InlineField(title: "Interval range (ms)", prompt: "0-1", text: $value.fragmentInterval)
          }
          Toggle("Default VLESS mux", isOn: $value.muxEnabled)
          Picker("TLS fingerprint", selection: Binding(get: { value.tlsFingerprint ?? "server" }, set: { value.tlsFingerprint = $0 == "server" ? nil : $0 })) {
            Text("From the server").tag("server")
            Text(verbatim: "Chrome").tag("chrome"); Text(verbatim: "Firefox").tag("firefox"); Text(verbatim: "Safari").tag("safari")
            Text("Random browser").tag("random"); Text("Randomized").tag("randomized")
          }
        } header: { Text("Transport") } footer: {
          Text("Which browser the connection looks like. Choose another if a network blocks it.")
        }.textInputAutocapitalization(.never).autocorrectionDisabled()
        Section {
          Picker("Idle timeout", selection: $value.idleTimeoutSeconds) {
            ForEach(Array(Set([30, 60, 120, 300, 600, 1800, 3600, value.idleTimeoutSeconds])).sorted(), id: \.self) { Text("\($0) s").tag($0) }
          }
          Picker("TCP max connections", selection: $value.tcpMaxConnections) {
            ForEach(Array(Set([64, 128, 256, 512, 1024, 2048, 4096, value.tcpMaxConnections])).sorted(), id: \.self) { Text("\($0)").tag($0) }
          }
          Picker("UDP max connections", selection: $value.udpMaxConnections) {
            ForEach(Array(Set([32, 64, 128, 256, 512, 1024, 2048, 4096, value.udpMaxConnections])).sorted(), id: \.self) { Text("\($0)").tag($0) }
          }
          Toggle("Sniffing", isOn: $value.sniffingEnabled)
        } header: { Text("Resources") } footer: { Text("Idle timeout: 30–3,600 seconds. Connection limits: 1–4,096.") }
        Section("Monitoring") { Toggle("Show monitoring on main screen", isOn: $value.monitoringEnabled) }
#if ELARNI_RECORDING
        Section {
          Toggle("Record connection diagnostics", isOn: Binding(get: { value.recordDiagnostics == true }, set: { value.recordDiagnostics = $0 ? true : nil }))
        } header: { Text("Diagnostics") } footer: { Text("Records timing, traffic volume and errors, never sites or content. Export in Troubleshooting.") }
#endif
      }
      Section { Text("Saving these settings reconnects an active VPN.").font(.footnote).foregroundStyle(AppPalette.secondary) }
      if dirty && !valid { InvalidDraftNote() }
    }.draftPage(LocalizedStringKey(kind.rawValue), dirty: dirty, valid: valid, cancel: { value = model.settings; base = value; dismiss() }, save: save)
    .onAppear { Self.refresh(model, kind: kind, value: $value, base: $base, queued: queued) }
    .task(id: flipped) {
      guard let plan = Self.switchPlan(model, kind: kind, draft: value, base: base, queued: queued),
            plan != .waitForEdit else {
        if queued == nil, model.saveStatus == .saving { model.saveStatus = nil }
        return
      }
      model.saveStatus = .saving
      try? await Task.sleep(for: autoApplyDelay)
      guard !Task.isCancelled else { return }
      Self.saveSwitches(model, kind: kind, value: $value, base: $base, queued: $queued)
    }
    // Asked again when the draft, the selected server or the routing changes.
    .task(id: kind == .routes ? model.directSourcesKey(value) : nil) {
      guard kind == .routes, value.killSwitch == .strict else { strictWarning = nil; return }
      let sources = await model.directSources(settings: value)
      if !Task.isCancelled { strictWarning = value.strictDirectWarning(sources) }
    }
    .onChange(of: model.settings.inboundCredentialRef) { _, ref in
      value.inboundCredentialRef = ref; value.inboundAuthEnabled = model.settings.inboundAuthEnabled
      base.inboundCredentialRef = ref; base.inboundAuthEnabled = value.inboundAuthEnabled
    }
    .sheet(item: $editingDNS) { profile in NavigationStack { RoutingEditor(profile: profile, initialSection: "dns", inSheet: true) } }
    .sheet(isPresented: $creatingDNS) { NavigationStack { RoutingEditor(profile: nil, initialSection: "dns", inSheet: true) } }
    // Custom DNS's Save chooses it: the picker shows what is saved, unless it was changed here.
    .sheet(isPresented: $editingCustomDNS, onDismiss: {
      if model.settings.profileDNSMode != base.profileDNSMode {
        value.profileDNSMode = model.settings.profileDNSMode; base.profileDNSMode = model.settings.profileDNSMode
      }
    }) { NavigationStack { RoutingEditor(customDNS: RoutingDomainDecoder.customDNSFields(model.settings.customDNS)) } }
  }
}

struct CredentialsView: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  @State private var username = ""
  @State private var password = ""
  var body: some View {
    AppForm {
      Section { TextField("Username", text: $username).textContentType(.username); SecureField("Password", text: $password).textContentType(.newPassword) }
        .textInputAutocapitalization(.never).autocorrectionDisabled()
      Section { Text("No colon in the username. Saving turns authentication on and reconnects an active VPN.").font(.footnote).foregroundStyle(AppPalette.secondary) }
      if dirty && !valid { InvalidDraftNote() }
    }.draftPage("Proxy login", dirty: dirty, valid: valid, canSave: !username.isEmpty && !password.isEmpty, cancel: { username = ""; password = ""; dismiss() }) { leaving in
      let user = username, secret = password
      model.launch { try await model.updateCredentials(username: user, password: secret); username = ""; password = ""; if !leaving { dismiss() } }
    }
  }
  private var dirty: Bool { !username.isEmpty || !password.isEmpty }
  // The two values only make sense together.
  private var valid: Bool {
    (1...255).contains(username.utf8.count) && (1...255).contains(password.utf8.count) && !username.contains(":") &&
      !(username + password).unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
  }
}

/// The trusted Wi-Fi names: the joined network is trusted with one tap, another is typed. Each change is saved at once.
struct TrustedWiFiEditor: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.scenePhase) private var phase
  @State private var joined: String?
  @State private var adding = false
  @State private var name = ""
  private var trusted: [String] { model.settings.trustedWiFiNetworks ?? [] }
  var body: some View {
    AppForm {
      if let joined {
        Section("Connected now") {
          HStack(spacing: 12) {
            Label {
              VStack(alignment: .leading, spacing: 2) {
                Text(joined)
                Text(trusted.contains(joined) ? "Trusted. The VPN stays as it is here." : "Not trusted. The VPN connects here.")
                  .font(.footnote).foregroundStyle(AppPalette.secondary)
              }
            } icon: { Image(systemName: "wifi") }
            Spacer()
            if !trusted.contains(joined) {
              Button { save(trusted + [joined]) } label: { Text("Trust").foregroundStyle(AppPalette.onAccent) }
                .buttonStyle(.borderedProminent).tint(appFill(model.preferences.accent)).disabled(model.busy)
            }
          }
        }
      }
      Section {
        if trusted.isEmpty { Text("None. Every Wi-Fi network connects.").foregroundStyle(AppPalette.secondary) }
        ForEach(trusted, id: \.self) { name in
          HStack {
            Label(name, systemImage: "wifi")
            Spacer()
            Button { save(trusted.filter { $0 != name }) } label: { Image(systemName: "xmark") }
              .buttonStyle(.borderless).disabled(model.busy).accessibilityLabel("Remove \(name)")
          }
        }
        Button { name = ""; adding = true } label: {
          Label {
            VStack(alignment: .leading, spacing: 2) {
              Text("Add by name")
              Text("For a network that is not connected now").font(.footnote).foregroundStyle(AppPalette.secondary)
            }
          } icon: { Image(systemName: "plus") }
        }.appActionTint().disabled(model.busy).accessibilityLabel("Add by name")
      } header: { Text("Trusted") } footer: { Text("Joining a trusted network leaves the VPN as it is.") }
    }
    .navigationTitle("Trusted Wi-Fi").navigationBarTitleDisplayMode(.inline)
    .toolbar { ToolbarItem(placement: .principal) { PageTitle(title: "Trusted Wi-Fi") } }
    .alert("Add by name", isPresented: $adding) {
      TextField("Network name", text: $name).textInputAutocapitalization(.never).autocorrectionDisabled()
      Button("Add") {
        let typed = name.trimmingCharacters(in: .whitespaces)
        if !typed.isEmpty && !trusted.contains(typed) { save(trusted + [typed]) }
      }
      Button("Cancel", role: .cancel) {}
    }
    // Asked again on return: the network may have changed while Settings was in front.
    .task(id: phase) { if phase == .active { joined = await model.joinedWiFi() } }
  }

  private func save(_ names: [String]) {
    var next = model.settings; next.trustedWiFiNetworks = names
    guard (try? next.validate()) != nil else {
      model.errorMessage = String(localized: "Use up to 64 names of at most 32 bytes each, without tabs."); return
    }
    model.launchShown { try await model.saveSettings { $0.trustedWiFiNetworks = names } }
  }
}

extension AutomationConfiguration {
  static let defaultPrimaryTarget = Target(id: "primary", url: "https://www.gstatic.com/generate_204", expectedStatus: 204, expectedBody: "")
  static let defaultSecondaryTarget = Target(id: "secondary", url: "https://cp.cloudflare.com/generate_204", expectedStatus: 204, expectedBody: "")

  struct EditorPlan: Equatable {
    let targetsAreAutomatic: Bool
    let backups: [String]
    let nodeIDs: [String]
    let policy: Policy
    let targets: [Target]
    let secondHost: String?
    let secondAutomatic: Bool
  }

  static func targetHost(_ raw: String) -> String? {
    guard let host = URL(string: raw)?.host?.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")), !host.isEmpty else { return nil }
    return host
  }

  private static func encodeTarget(_ target: Target) -> [String: Any] {
    [
      "id": target.id,
      "url": target.url,
      "expectedStatus": target.expectedStatus,
      "expectedBody": target.expectedBody,
    ]
  }

  private static func decodeTarget(_ raw: [String: Any]) -> Target? {
    guard let id = raw["id"] as? String,
          let url = raw["url"] as? String,
          let expectedStatus = raw["expectedStatus"] as? Int,
          let expectedBody = raw["expectedBody"] as? String else { return nil }
    return Target(id: id, url: url, expectedStatus: expectedStatus, expectedBody: expectedBody)
  }

  static func planEditor(
    saved: AutomationConfiguration,
    enabled: Bool,
    planEdited: Bool,
    fastest: Bool,
    ownAddress: Bool,
    draftNodes: [String],
    selectedID: String?,
    availableIDs: [String],
    typedTarget: Target?,
    savedTargets: [Target],
    hooks: DomainBridge.Hooks = .live
  ) -> EditorPlan? {
    let payload: [String: Any] = [
      "op": "planEditor",
      "defaultPrimaryId": "primary",
      "defaultSecondaryId": "secondary",
      "saved": [
        "enabled": saved.enabled,
        "policy": saved.policy.rawValue,
        "nodeIds": saved.nodeIDs,
        "targets": saved.targets.map(encodeTarget),
      ],
      "enabled": enabled,
      "planEdited": planEdited,
      "fastest": fastest,
      "ownAddress": ownAddress,
      "draftNodes": draftNodes,
      "selectedId": selectedID as Any? ?? NSNull(),
      "availableIds": availableIDs,
      "typedTarget": typedTarget.map(encodeTarget) as Any? ?? NSNull(),
      "savedTargets": savedTargets.map(encodeTarget),
      "keepUnavailableSavedNodes": true,
    ]
    guard let reply = try? RecoveryDecisionBridge.call(payload, hooks: hooks),
          let targetsAreAutomatic = reply["targetsAreAutomatic"] as? Bool,
          let backups = reply["backups"] as? [String],
          let nodeIDs = reply["nodeIds"] as? [String],
          let policyRaw = reply["policy"] as? String,
          let policy = Policy(rawValue: policyRaw),
          let rawTargets = reply["targets"] as? [[String: Any]],
          let secondAutomatic = reply["secondAutomatic"] as? Bool else { return nil }
    let targets = rawTargets.compactMap(decodeTarget)
    guard targets.count == rawTargets.count else { return nil }
    return EditorPlan(
      targetsAreAutomatic: targetsAreAutomatic,
      backups: backups,
      nodeIDs: nodeIDs,
      policy: policy,
      targets: targets,
      secondHost: reply["secondHost"] as? String,
      secondAutomatic: secondAutomatic
    )
  }

  static func usesAutomaticTargets(_ saved: [Target], hooks: DomainBridge.Hooks = .live) -> Bool {
    planEditor(
      saved: AutomationConfiguration(),
      enabled: false,
      planEdited: false,
      fastest: false,
      ownAddress: false,
      draftNodes: [],
      selectedID: nil,
      availableIDs: [],
      typedTarget: nil,
      savedTargets: saved,
      hooks: hooks
    )?.targetsAreAutomatic ?? true
  }

  static func keptSecondaryTarget(typed: Target, saved: [Target], hooks: DomainBridge.Hooks = .live) -> Target? {
    guard let plan = planEditor(
      saved: AutomationConfiguration(),
      enabled: true,
      planEdited: true,
      fastest: false,
      ownAddress: true,
      draftNodes: [],
      selectedID: "_selected",
      availableIDs: ["_selected"],
      typedTarget: typed,
      savedTargets: saved,
      hooks: hooks
    ), !plan.secondAutomatic, plan.targets.count == 2 else { return nil }
    return plan.targets[1]
  }

  static func resolvedTargets(ownAddress: Bool, typed: Target, saved: [Target], hasBackups: Bool, hooks: DomainBridge.Hooks = .live) -> [Target] {
    planEditor(
      saved: AutomationConfiguration(),
      enabled: true,
      planEdited: true,
      fastest: false,
      ownAddress: ownAddress,
      draftNodes: hasBackups ? ["_backup"] : [],
      selectedID: "_selected",
      availableIDs: ["_selected", "_backup"],
      typedTarget: typed,
      savedTargets: saved,
      hooks: hooks
    )?.targets ?? [defaultPrimaryTarget]
  }

  static func draftServers(from saved: AutomationConfiguration) -> [String] {
    guard saved.policy != .fixed else { return [] }
    var seen = Set<String>()
    return saved.nodeIDs.filter { seen.insert($0).inserted }
  }

  static func activeBackups(from draftServers: [String], selectedID: String?, availableNodeIDs: Set<String>, hooks: DomainBridge.Hooks = .live) -> [String] {
    planEditor(
      saved: AutomationConfiguration(),
      enabled: true,
      planEdited: true,
      fastest: false,
      ownAddress: false,
      draftNodes: draftServers,
      selectedID: selectedID,
      availableIDs: Array(availableNodeIDs),
      typedTarget: nil,
      savedTargets: [],
      hooks: hooks
    )?.backups ?? []
  }

  static func derived(
    saved: AutomationConfiguration,
    enabled: Bool,
    draftEdited: Bool,
    draftServers: [String],
    selectedID: String?,
    selectedSubscriptionID: String = "",
    availableNodeIDs: Set<String>,
    russianEntryNodeIDs: Set<String> = [],
    fastest: Bool,
    ownAddress: Bool,
    typedTarget: Target,
    initialTargets: [Target],
    hooks: DomainBridge.Hooks = .live
  ) -> AutomationConfiguration {
    var config = saved
    config.enabled = enabled
    config.subscriptionID = selectedSubscriptionID
    if let plan = planEditor(
      saved: saved,
      enabled: enabled,
      planEdited: draftEdited,
      fastest: fastest,
      ownAddress: ownAddress,
      draftNodes: draftServers,
      selectedID: selectedID,
      availableIDs: Array(availableNodeIDs),
      typedTarget: typedTarget,
      savedTargets: initialTargets,
      hooks: hooks
    ) {
      config.nodeIDs = plan.nodeIDs
      config.policy = plan.policy
      config.russianEntryNodeIDs = config.nodeIDs.filter { russianEntryNodeIDs.contains($0) }
      if !enabled && draftEdited {
        var candidate = config
        candidate.targets = plan.targets
        config.targets = (try? candidate.validate()) != nil ? plan.targets : saved.targets
      } else {
        config.targets = plan.targets
      }
    } else {
      config.russianEntryNodeIDs = config.nodeIDs.filter { russianEntryNodeIDs.contains($0) }
    }
    return config
  }
}

struct RecoveryEditor: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  @State private var value: AutomationConfiguration
  @State private var backups: [String]
  @State private var fastest: Bool
  @State private var ownAddress: Bool
  @State private var url1: String
  @State private var status1: Int
  @State private var body1: String
  private let initialTargets: [AutomationConfiguration.Target]
  struct PlanEdits: Equatable {
    var backups: [String]
    var fastest: Bool
    var ownAddress: Bool
    var url1: String
    var status1: Int
    var body1: String
  }
  struct Edits: Equatable {
    var enabled: Bool
    var plan: PlanEdits
  }
  private var edits: Edits {
    Edits(
      enabled: value.enabled,
      plan: PlanEdits(backups: backups, fastest: fastest, ownAddress: ownAddress, url1: url1, status1: status1, body1: body1)
    )
  }
  // What the page opened with, moved along by each save: leaving saves only when the page differs from it.
  @State private var opened: Edits?
  @State private var queued: QueuedSaves<Edits>?
  private var dirty: Bool { opened != nil && edits != Self.ahead(opened, queued) }
  /// What the page is compared with: what its last save in the command queue leaves it as, or what it opened with.
  static func ahead(_ opened: Edits?, _ queued: QueuedSaves<Edits>?) -> Edits? { queued?.page ?? opened }
  private var draftEdited: Bool { opened.map { edits.plan != $0.plan } ?? false }
  private var valid: Bool { (try? model.validatePreferences(updated)) != nil }
  private var typedTarget: AutomationConfiguration.Target {
    .init(id: "primary", url: url1, expectedStatus: status1, expectedBody: body1)
  }
  private var availableNodeIDs: Set<String> {
    Set(model.nodes.filter { $0.format != "telegram" }.map(\.id))
  }
  private var activeBackups: [String] {
    AutomationConfiguration.activeBackups(from: backups, selectedID: model.selected?.id, availableNodeIDs: availableNodeIDs)
  }
  private var resolvedTargets: [AutomationConfiguration.Target] {
    AutomationConfiguration.resolvedTargets(ownAddress: ownAddress, typed: typedTarget, saved: initialTargets, hasBackups: !activeBackups.isEmpty)
  }
  private var updated: IOSPreferences {
    var next = model.preferences
    let russianEntryNodeIDs = Set(model.nodes.filter { ServerLocation.russianEntry(for: $0) }.map(\.id))
    next.automation = AutomationConfiguration.derived(
      saved: value,
      enabled: value.enabled,
      draftEdited: draftEdited,
      draftServers: backups,
      selectedID: model.selected?.id,
      selectedSubscriptionID: model.selected?.subscriptionID ?? "",
      availableNodeIDs: availableNodeIDs,
      russianEntryNodeIDs: russianEntryNodeIDs,
      fastest: fastest,
      ownAddress: ownAddress,
      typedTarget: typedTarget,
      initialTargets: initialTargets
    )
    return next
  }
  /// `stay` is the switch saving itself with the page as it stands: the page stays open, and a refused switch goes back.
  private func save(leaving: Bool, stay: Bool = false) {
    Self.save(model, automation: updated.automation, sent: edits, value: $value, opened: $opened, queued: $queued, putBack: stay || leaving) {
      if !leaving && !stay { dismiss() }
    }
  }
  /// Saves the page, `sent`, as `automation`. `putBack`: a refused switch goes back. Nobody sees the save of a page
  /// being left refused, and the switch would save itself again on return.
  static func save(_ model: IOSAppModel, automation: AutomationConfiguration, sent: Edits, value: Binding<AutomationConfiguration>,
                   opened: Binding<Edits?>, queued: Binding<QueuedSaves<Edits>?>, putBack: Bool, done: @escaping @MainActor () -> Void = {}) {
    QueuedSaves.add(sent, to: queued)
    model.launchShown({
      // Over the preferences saved when this save's turn comes: a pin or a list order saved while it waited stays.
      var next = model.preferences; next.automation = automation
      try model.savePreferences(next)
      // A switch flipped since the save was asked for stays as flipped: the page has it to save.
      let enabled = value.wrappedValue.enabled
      value.wrappedValue = automation
      if enabled != sent.enabled { value.wrappedValue.enabled = enabled }
      opened.wrappedValue = sent
      QueuedSaves.end(queued)
      done()
    }, failed: {
      QueuedSaves.end(queued)
      // A save of the page behind this one carries the whole page again: the switch goes back after the last one.
      if putBack, queued.wrappedValue == nil, let was = opened.wrappedValue {
        value.wrappedValue.enabled = refusedSwitch(value.wrappedValue.enabled, sent: sent.enabled, opened: was.enabled)
      }
    })
  }
  /// The switch after a refused save: as the page opened with it, unless it was flipped again since.
  static func refusedSwitch(_ enabled: Bool, sent: Bool, opened: Bool) -> Bool { enabled == sent ? opened : enabled }
  init(initial: AutomationConfiguration) {
    _value = State(initialValue: initial)
    initialTargets = initial.targets
    _backups = State(initialValue: AutomationConfiguration.draftServers(from: initial))
    _fastest = State(initialValue: initial.policy == .lowestLatency)
    _ownAddress = State(initialValue: !AutomationConfiguration.usesAutomaticTargets(initial.targets))
    _url1 = State(initialValue: initial.targets.first?.url ?? AutomationConfiguration.defaultPrimaryTarget.url)
    _status1 = State(initialValue: initial.targets.first?.expectedStatus ?? 204)
    _body1 = State(initialValue: initial.targets.first?.expectedBody ?? "")
  }
  private var recoveryFooter: Text {
    Text("Recovery runs while the app is open, with at most 6 attempts over 2 minutes. Backups require the Strict kill switch and both default routes with no bypass. With routing rules the app does not check traffic itself; the tunnel still moves to a backup server that has the same rules. Keep selected server can reconnect with custom routes without claiming verified traffic. On Demand in General settings controls iOS background reconnects.")
  }
  var body: some View {
    AppForm {
      Section {
        Toggle("Restore the connection automatically", isOn: $value.enabled)
          .disabled(!value.enabled && model.selected == nil)
          .accessibilityIdentifier("recoveryEnabled")
      } footer: {
        if !value.enabled && model.selected == nil {
          VStack(alignment: .leading, spacing: 8) {
            Text("Select a server on Home before turning on connection recovery.")
            recoveryFooter
          }
        } else if value.enabled {
          Text("Stop always cancels it.")
        } else {
          VStack(alignment: .leading, spacing: 8) {
            Text("Stop always cancels it.")
            recoveryFooter
          }
        }
      }
      if value.enabled {
        // Only servers recovery can try: one a refresh removed stays out of the plan, as it stays out of the save.
        let rows = activeBackups
        let hasBackups = !rows.isEmpty
        let listed = Set((model.selected.map { [$0.id] } ?? []) + backups)
        let hasUnlisted = model.nodes.contains { !listed.contains($0.id) && $0.format != "telegram" }
        Section {
          stepRow(1, title: "Reconnect to \(model.selected?.name ?? String(localized: "Unavailable server"))", caption: "Your selected server")
          ForEach(rows, id: \.self) { id in
            let node = model.nodes.first { $0.id == id }
            let name = node?.name ?? String(localized: "Unavailable server")
            let subscription = model.subscriptions.first(where: { $0.id == node?.subscriptionID })?.name
            stepRow((rows.firstIndex(of: id) ?? 0) + 2, title: "Then try \(name)", subtitle: subscription)
          }
          .onMove { fromOffsets, toOffset in
            var reordered = rows
            reordered.move(fromOffsets: fromOffsets, toOffset: toOffset)
            var next = reordered.makeIterator()
            let rowSet = Set(rows)
            backups = backups.map { rowSet.contains($0) ? (next.next() ?? $0) : $0 }
          }
          .onDelete { offsets in
            let removed = Set(offsets.map { rows[$0] })
            backups.removeAll { removed.contains($0) }
          }
          Menu {
            ForEach(model.subscriptions) { group in
              let candidates = group.nodes.filter { !listed.contains($0.id) && $0.format != "telegram" }
              if !candidates.isEmpty {
                Section(group.name) {
                  ForEach(candidates) { node in Button(node.name) { backups.append(node.id) } }
                }
              }
            }
          } label: {
            Text("Add a backup server").frame(maxWidth: .infinity, alignment: .leading)
          }
          .accessibilityIdentifier("recoveryAddBackup")
          .disabled(!hasUnlisted)
          if hasBackups {
            Text("If none works, Elarni stops and tells you").foregroundStyle(AppPalette.secondary)
          }
        } header: {
          HStack {
            Text("If the connection drops")
            Spacer()
            if hasBackups { EditButton().textCase(nil) }
          }
        } footer: {
          if hasBackups {
            Text("Servers may come from any subscription. Choosing another server by hand makes it the primary and keeps these backups. When a server on UDP or a port other than 443 stops answering, TCP 443 backups go first. If only Russian-entry servers get through, they go first.")
          }
        }
        if hasBackups {
          Section {
            Toggle("Use the fastest backup instead of this order", isOn: $fastest).accessibilityIdentifier("recoveryFastest")
          } footer: {
            if fastest {
              Text("Connect compares up to 10 allowed servers for at most one minute, using the median of three proxy tests. It keeps a healthy connection and uses allowed backups after a confirmed outage. Disconnect before comparing again.")
            }
          }
        }
        Section {
          Picker("How the connection is checked", selection: $ownAddress) {
            Text("Automatic").tag(false)
            Text("My own address").tag(true)
          }.pickerStyle(.segmented).accessibilityIdentifier("recoveryCheckMode")
          if !ownAddress {
            if !hasBackups {
              Text("A small request to Google through the connection.").font(.footnote).foregroundStyle(AppPalette.secondary)
            } else {
              Text("Small requests to Google and Cloudflare through the connection. A server is replaced only when both stop answering.").font(.footnote).foregroundStyle(AppPalette.secondary)
            }
          } else {
            target(url: $url1, status: $status1, body: $body1)
            if resolvedTargets.count == 2, let host = AutomationConfiguration.targetHost(resolvedTargets[1].url) {
              if AutomationConfiguration.keptSecondaryTarget(typed: typedTarget, saved: initialTargets) != nil {
                Text("Second check: \(host)").font(.footnote).foregroundStyle(AppPalette.secondary)
              } else {
                Text("Second check, added automatically: \(host)").font(.footnote).foregroundStyle(AppPalette.secondary)
              }
            }
          }
        } header: { Text("How the connection is checked") } footer: { recoveryFooter }
      }
      if dirty && !valid { InvalidDraftNote() }
    }
    .draftPage("Connection recovery", dirty: dirty, valid: valid, cancel: { opened = edits; dismiss() }) { leaving in save(leaving: leaving) }
    .onAppear { if opened == nil { opened = edits } }
    .task(id: value.enabled) {
      // Recovery turned on before its servers are chosen cannot be saved yet: the switch then waits with the rest of the page.
      guard let ahead = Self.ahead(opened, queued), value.enabled != ahead.enabled, valid else { return }
      model.saveStatus = .saving
      try? await Task.sleep(for: autoApplyDelay)
      guard !Task.isCancelled else { return }
      if valid { save(leaving: false, stay: true) } else { model.saveStatus = nil }
    }
  }
  private func stepRow(_ number: Int, title: LocalizedStringKey, caption: LocalizedStringKey? = nil, subtitle: String? = nil) -> some View {
    HStack(spacing: 12) {
      Text("\(number)").font(.caption.weight(.bold)).frame(width: 22, height: 22)
        .background(Circle().fill(AppPalette.field)).accessibilityHidden(true)
      VStack(alignment: .leading, spacing: 2) {
        Text(title)
        if let caption { Text(caption).font(.caption).foregroundStyle(AppPalette.secondary) }
        else if let subtitle { Text(subtitle).font(.caption).foregroundStyle(AppPalette.secondary) }
      }
    }
  }
  private func target(url: Binding<String>, status: Binding<Int>, body: Binding<String>) -> some View {
    Group {
      StackedField(title: "Test URL", prompt: "https://", text: url).keyboardType(.URL)
      NumberField(title: "Expected status", value: status)
      StackedField(title: "Expected response body", prompt: "Optional", text: body, axis: .vertical)
    }.textInputAutocapitalization(.never).autocorrectionDisabled()
  }
}
