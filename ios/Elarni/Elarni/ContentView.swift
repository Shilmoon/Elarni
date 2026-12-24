import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.scenePhase) private var scenePhase
  @State private var camera = false
  @State private var scannedText: String?
  @State private var file = false
  @State private var enteringURL = false
  @State private var creatingServer = false
  @State private var readingClipboard = false
  @Environment(\.verticalSizeClass) private var verticalSizeClass
  var body: some View {
    // In place of the app rather than over it: a question a link asks meanwhile could not be presented under a cover.
    Group {
      if model.privacyNoticeAccepted { presentedContent } else { PrivacyNoticeView() }
    }.appErrors()
  }
  // An iPhone on its side is short: the tabs move to a rail at the leading edge, as on Android,
  // and leave the height to the content.
  private var rail: Bool { verticalSizeClass == .compact }
  @ViewBuilder private var tabs: some View {
    @Bindable var model = model
    HStack(spacing: 0) {
      if rail { TabRail(selection: $model.selectedTab) }
      tabView
    }
  }
  private var tabView: some View {
    @Bindable var model = model
    return TabView(selection: $model.selectedTab) {
      NavigationStack { HomeView(importActions: importActions).modifier(toolbar(home: true)) }.toolbarVisibility(rail ? .hidden : .automatic, for: .tabBar).tabItem { Label("Home", systemImage: "house") }.tag(0)
      NavigationStack { SubscriptionsView(enterURL: { enteringURL = true }, newServer: { creatingServer = true }).modifier(toolbar()) }.toolbarVisibility(rail ? .hidden : .automatic, for: .tabBar).tabItem { Label("Subscriptions", systemImage: "tray.full") }.tag(2)
      NavigationStack { RoutingView().modifier(toolbar()) }.toolbarVisibility(rail ? .hidden : .automatic, for: .tabBar).tabItem { Label("Routing", systemImage: "arrow.triangle.branch") }.tag(3)
      NavigationStack { SettingsView() }.toolbarVisibility(rail ? .hidden : .automatic, for: .tabBar).tabItem { Label("Settings", systemImage: "gearshape") }.tag(4)
    }
  }
  private var importActions: ImportActions {
    ImportActions(url: { enteringURL = true }, server: { creatingServer = true }, paste: importClipboard, scan: { camera = true }, file: { file = true })
  }
  private func toolbar(home: Bool = false) -> TabToolbar {
    TabToolbar(actions: importActions, readingClipboard: readingClipboard, home: home)
  }
  private var presentedContent: some View {
    tabs
    .modifier(AppAppearance())
    .task { await model.start(); model.setForeground(scenePhase == .active) }
    .background { StrictDirectWatch() }
    .onChange(of: scenePhase) { _, phase in model.setForeground(phase == .active) }
    .confirmationDialog("Import this link?", isPresented: Binding(get: { model.incomingText != nil }, set: { if !$0 { model.incomingText = nil } }), titleVisibility: .visible, presenting: model.incomingText) { value in
      Button("Import") { importText(value) }
      Button("Cancel", role: .cancel) {}
    } message: { _ in Text("A link or file wants to add profiles to Elarni.") }
    .confirmationDialog("Connect Elarni?", isPresented: Binding(get: { model.linkConnectRequested }, set: { model.linkConnectRequested = $0 }), titleVisibility: .visible) {
      Button("Connect") { model.linkConnectRequested = false; Task { await model.connect() } }
      Button("Cancel", role: .cancel) { model.linkConnectRequested = false }
    } message: { Text("A link asks Elarni to connect.") }
    .confirmationDialog("Disconnect Elarni?", isPresented: Binding(get: { model.linkStopRequested }, set: { model.linkStopRequested = $0 }), titleVisibility: .visible) {
      Button("Disconnect", role: .destructive) { model.linkStopRequested = false; Task { await model.disconnect() } }
      Button("Cancel", role: .cancel) { model.linkStopRequested = false }
    } message: { Text("A link asks Elarni to disconnect.") }
    .sheet(isPresented: $camera, onDismiss: {
      if let scannedText { self.scannedText = nil; importText(scannedText) }
    }) { QRScannerView { scannedText = $0; camera = false } }
    .sheet(isPresented: $enteringURL) { SubscriptionURLSheet() }
    .sheet(isPresented: $creatingServer) { NewServerSheet() }
    .fileImporter(isPresented: $file, allowedContentTypes: [.text, .json, .data]) { result in
      do { importText(try IOSImport.readText(result.get())) } catch { model.show(error) }
    }
  }
  private func importText(_ text: String) { model.launch { try await model.importInput(text) } }
  private func importClipboard() {
    guard !readingClipboard else { return }
    readingClipboard = true
    Task {
      defer { readingClipboard = false }
      // UIPasteboard is Sendable in UIKit. Its synchronous read can wait for
      // system paste permission; leave the main actor free during that wait.
      let text = await Task.detached(priority: .userInitiated) { UIPasteboard.general.string }.value
      guard let text, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
        model.errorMessage = String(localized: "The clipboard is empty. Copy a link or configuration first.")
        return
      }
      importText(text)
    }
  }
}

/// The user's accent and theme. A view of its own, as TabToolbar: a command can change the settings beside them, as a
/// refresh does that removes one of recovery's servers.
private struct AppAppearance: ViewModifier {
  @Environment(IOSAppModel.self) private var model
  func body(content: Content) -> some View {
    content
      .tint(appTint(model.preferences.accent))
      .accentColor(appTint(model.preferences.accent))
      .toggleStyle(AppSwitchToggleStyle(color: appFill(model.preferences.accent)))
      .foregroundStyle(AppPalette.text)
      .toolbarBackground(AppPalette.inset, for: .navigationBar, .tabBar)
      .preferredColorScheme(model.preferences.theme == "system" ? nil : model.preferences.theme == "dark" ? .dark : .light)
  }
}

/// The tabs' Import menu, and Home's refresh and brand. A view of its own, as StrictDirectWatch: every command turns
/// `busy` on and off and reads the subscriptions again, also the app's own refresh in the background.
private struct TabToolbar: ViewModifier {
  @Environment(IOSAppModel.self) private var model
  let actions: ImportActions
  let readingClipboard: Bool
  var home = false
  func body(content: Content) -> some View {
    content.toolbar {
      if home { refreshAll }
      importMenu
      if home { brand }
    }
  }
  @ToolbarContentBuilder private var importMenu: some ToolbarContent {
    ToolbarItem(placement: .topBarTrailing) {
      Menu {
        Button("Enter subscription URL", systemImage: "link", action: actions.url)
        Button("New server", systemImage: "plus", action: actions.server)
        Button("Paste from clipboard", systemImage: "doc.on.clipboard", action: actions.paste)
        Button("Open file", systemImage: "doc", action: actions.file)
        Button("Scan QR code", systemImage: "qrcode.viewfinder", action: actions.scan)
      } label: { HStack(spacing: 5) { Image(systemName: "square.and.arrow.down"); Text("Import") }.font(.subheadline.weight(.medium)) }
      .accessibilityIdentifier("import").disabled(!model.loaded || model.busy || readingClipboard)
    }
  }
  // Every subscription with a link, from Home, beside Import; a pull does the same.
  @ToolbarContentBuilder private var refreshAll: some ToolbarContent {
    if model.subscriptions.contains(where: { !$0.local }) {
      ToolbarItem(placement: .topBarTrailing) {
        Button("Refresh all subscriptions", systemImage: "arrow.clockwise") { Task { await model.refreshAll() } }
          .labelStyle(.iconOnly).appToolbarIcon().accessibilityIdentifier("refreshAllSubscriptions")
          .disabled(!model.loaded || model.busy || model.refreshingAll)
      }
    }
  }
  @ToolbarContentBuilder private var brand: some ToolbarContent {
    if #available(iOS 26.0, *) {
      ToolbarItem(placement: .topBarLeading) { ElarniBrand() }
        .sharedBackgroundVisibility(.hidden)
    } else {
      ToolbarItem(placement: .topBarLeading) { ElarniBrand() }
    }
  }
}

/// After the update: Strict with something going Direct (IOSAppModel.noteStrictDirect), asked again when the answer may
/// change. Its own view, because the answer follows the running tunnel, read every two seconds: a ContentView redrawn
/// while a dialog opens over a sheet makes the sheet anew, which closed the server configuration with the edit in it.
private struct StrictDirectWatch: View {
  @Environment(IOSAppModel.self) private var model
  var body: some View { Color.clear.task(id: model.directSourcesKey()) { await model.noteStrictDirect() } }
}

/// Enter subscription URL: one link the user types or pastes into the field, added only by Add. A refused link stays
/// with the reason under it. The sheet never reads or writes the clipboard, and the link goes when it closes.
private struct SubscriptionURLSheet: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  @State private var link = ""
  @State private var problem: String?
  // One add at a time; the sheet stays until the link is stored or refused.
  @State private var pending = false
  @FocusState private var focused: Bool
  private var trimmed: String { link.trimmingCharacters(in: .whitespacesAndNewlines) }
  var body: some View {
    NavigationStack {
      Form {
        Section {
          TextField("Subscription URL", text: $link, prompt: Text(verbatim: "https://"))
            .keyboardType(.URL).textContentType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
            .submitLabel(.done).onSubmit(add).focused($focused).disabled(pending)
            .accessibilityIdentifier("subscriptionURL.field")
        } footer: {
          if let problem { Text(problem).foregroundStyle(AppPalette.danger).accessibilityIdentifier("subscriptionURL.error") }
          else { Text("Enter the subscription link your provider gave you.") }
        }
      }
      .onChange(of: link) { problem = nil }
      .navigationTitle("Enter subscription URL").navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() }.disabled(pending) }
        ToolbarItem(placement: .confirmationAction) {
          Button("Add", action: add).disabled(pending || trimmed.isEmpty).accessibilityIdentifier("subscriptionURL.add")
        }
      }
    }
    .interactiveDismissDisabled(pending)
    .onAppear { focused = true }
  }
  private func add() {
    let text = trimmed
    guard !pending, !text.isEmpty else { return }
    pending = true
    Task {
      _ = await model.perform {
        let id: String
        do { id = try model.addSubscription(text) } catch { problem = model.describe(error); return }
        // Stored: the first download runs as an import's, and its failure shows as one does.
        link = ""
        dismiss()
        try await model.downloadImported(id)
        model.reload()
      }
      pending = false
    }
  }
}

/// The tabs of an iPhone on its side, at the leading edge.
private struct TabRail: View {
  @Environment(IOSAppModel.self) private var model
  @Binding var selection: Int
  private let tabs: [(tag: Int, title: String, image: String)] = [
    (0, String(localized: "Home"), "house"), (2, String(localized: "Subscriptions"), "tray.full"),
    (3, String(localized: "Routing"), "arrow.triangle.branch"), (4, String(localized: "Settings"), "gearshape")]
  var body: some View {
    ScrollView {
      VStack(spacing: 4) {
        ForEach(tabs, id: \.tag) { tab in
          Button { selection = tab.tag } label: {
            VStack(spacing: 3) {
              Image(systemName: tab.image).font(.system(size: 19)).symbolVariant(selection == tab.tag ? .fill : .none)
              Text(tab.title).font(.caption2).lineLimit(1).minimumScaleFactor(0.7)
            }.frame(width: 76).frame(minHeight: 48).contentShape(Rectangle())
          }.buttonStyle(.plain)
            .foregroundStyle(selection == tab.tag ? appTint(model.preferences.accent) : AppPalette.secondary)
            .accessibilityAddTraits(selection == tab.tag ? .isSelected : [])
            .accessibilityIdentifier("rail.\(tab.tag)")
        }
      }.padding(.vertical, 8)
    }.scrollBounceBehavior(.basedOnSize)
      .background(AppPalette.inset.ignoresSafeArea())
      .accessibilityElement(children: .contain).accessibilityLabel("Tabs")
  }
}

/// New server: a server typed field by field, or under Advanced as one link or Xray configuration. The core makes its
/// link and the import a pasted link takes adds it; nothing is downloaded. A refusal keeps the draft with the reason,
/// and typed secrets go when the sheet closes.
struct NewServerSheet: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  static let ciphers = ["2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
                        "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305"]
  static let protocolOptions: [(id: String, label: String)] = [
    ("vless", "VLESS"), ("vmess", "VMess"), ("trojan", "Trojan"), ("shadowsocks", "Shadowsocks"),
    ("socks", "SOCKS5"), ("http", "HTTP"), ("https", "HTTPS"),
  ]
  static var protocols: [String] { protocolOptions.map(\.id) }
  static let transportOptions: [(id: String, label: String)] = [("tcp", "TCP"), ("ws", "WebSocket"), ("grpc", "gRPC")]
  static var transports: [String] { transportOptions.map(\.id) }
  static func flows(for proto: String) -> [String] { proto == "vless" ? ["", "xtls-rprx-vision"] : [] }
  static func securities(for proto: String) -> [String] {
    switch proto {
    case "vless": ["none", "tls", "reality"]
    case "vmess": ["none", "tls"]
    case "trojan": ["tls"]
    default: []
    }
  }
  @State private var advanced = false
  @State private var config = ""
  @State private var name = ""
  @State private var proto = "vless"
  @State private var host = ""
  @State private var port = ""
  @State private var username = ""
  @State private var password = ""
  @State private var uuid = ""
  @State private var method = ciphers[0]
  @State private var flow = ""
  @State private var transport = "tcp"
  @State private var path = ""
  @State private var hostHeader = ""
  @State private var serviceName = ""
  @State private var security = "tls"
  @State private var sni = ""
  @State private var fingerprint = ""
  @State private var publicKey = ""
  @State private var shortID = ""
  @State private var problem: String?
  @State private var pending = false

  private var securities: [String] { Self.securities(for: proto) }
  private var credentials: Bool { ["socks", "http", "https"].contains(proto) }

  var body: some View {
    NavigationStack {
      Form {
        Section {
          Picker("Mode", selection: $advanced) {
            Text("Fields").tag(false)
            Text("Advanced").tag(true)
          }.pickerStyle(.segmented).accessibilityIdentifier("newServer.mode")
        } footer: { Text("Type the details of a server you run or your provider gave you. Nothing is downloaded.") }
        // At the top, in view after Add: the form's last rows are off screen.
        if let problem {
          Section { Text(problem).foregroundStyle(AppPalette.danger).accessibilityIdentifier("newServer.error") }
        }
        if advanced {
          Section {
            TextEditor(text: $config).frame(minHeight: 140).font(.body.monospaced())
              .textInputAutocapitalization(.never).autocorrectionDisabled().accessibilityIdentifier("newServer.config")
          } header: { Text("Server link or Xray configuration") }
        } else {
          Section {
            field("Name", $name, id: "name")
            Picker("Protocol", selection: $proto) {
              ForEach(Self.protocolOptions, id: \.id) { Text(verbatim: $0.label).tag($0.id) }
            }.accessibilityIdentifier("newServer.protocol")
            field("Address", $host, id: "host").keyboardType(.URL)
            field("Port", $port, id: "port").keyboardType(.numberPad)
          }
          Section {
            if credentials {
              field("User name", $username, id: "username")
              secret("Password", $password, id: "password")
            }
            if proto == "shadowsocks" {
              Picker("Cipher", selection: $method) { ForEach(Self.ciphers, id: \.self) { Text(verbatim: $0).tag($0) } }
            }
            if ["trojan", "shadowsocks"].contains(proto) { secret("Password", $password, id: "password") }
            if ["vless", "vmess"].contains(proto) { secret("UUID", $uuid, id: "id") }
            if proto == "vless" {
              Picker("Flow", selection: $flow) {
                ForEach(Self.flows(for: proto), id: \.self) { value in
                  if value.isEmpty { Text("None").tag(value) } else { Text(verbatim: value).tag(value) }
                }
              }
            }
          }
          if !securities.isEmpty {
            Section {
              Picker("Transport", selection: $transport) {
                ForEach(Self.transportOptions, id: \.id) { Text(verbatim: $0.label).tag($0.id) }
              }
              if transport == "ws" {
                field("Path", $path, id: "path")
                field("Host header", $hostHeader, id: "hostHeader")
              }
              if transport == "grpc" { field("Service name", $serviceName, id: "serviceName") }
              Picker("Security", selection: $security) {
                ForEach(securities, id: \.self) { value in
                  switch value {
                  case "tls": Text(verbatim: "TLS").tag(value)
                  case "reality": Text(verbatim: "REALITY").tag(value)
                  default: Text("None").tag(value)
                  }
                }
              }
              if security != "none" {
                field("Server name (SNI)", $sni, id: "sni")
                field("Fingerprint", $fingerprint, id: "fingerprint")
              }
              if security == "reality" {
                secret("Public key", $publicKey, id: "publicKey")
                field("Short ID", $shortID, id: "shortId")
              }
            }
          }
        }
      }
      .onChange(of: proto) { if !securities.contains(security) { security = securities.first ?? "none" } }
      .navigationTitle("New server").navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .cancellationAction) { Button("Cancel") { clear(); dismiss() }.disabled(pending) }
        ToolbarItem(placement: .confirmationAction) {
          Button("Add", action: add).disabled(pending).accessibilityIdentifier("newServer.add")
        }
      }
    }
    .interactiveDismissDisabled(pending)
    .onDisappear(perform: clear)
  }

  private func field(_ label: LocalizedStringKey, _ text: Binding<String>, id: String) -> some View {
    TextField(label, text: text).textInputAutocapitalization(.never).autocorrectionDisabled()
      .disabled(pending).onChange(of: text.wrappedValue) { problem = nil }.accessibilityIdentifier("newServer.\(id)")
  }
  private func secret(_ label: LocalizedStringKey, _ text: Binding<String>, id: String) -> some View {
    SecureField(label, text: text).textInputAutocapitalization(.never).autocorrectionDisabled()
      .disabled(pending).onChange(of: text.wrappedValue) { problem = nil }.accessibilityIdentifier("newServer.\(id)")
  }

  /// The form as the core reads it: only the fields of the chosen protocol.
  static func composeFields(
    proto: String, name: String = "", host: String = "", port: String = "",
    username: String = "", password: String = "", uuid: String = "", method: String = "",
    flow: String = "", transport: String = "", path: String = "", hostHeader: String = "",
    serviceName: String = "", security: String = "", sni: String = "",
    fingerprint: String = "", publicKey: String = "", shortID: String = ""
  ) -> [String: Any] {
    let trim = { (value: String) in value.trimmingCharacters(in: .whitespacesAndNewlines) }
    // An unreadable port is 0, which the core names as the field to fix.
    var fields: [String: Any] = ["protocol": proto, "name": trim(name), "host": trim(host), "port": Int(trim(port)) ?? 0]
    if ["socks", "http", "https"].contains(proto) { fields["username"] = username; fields["password"] = password }
    if ["trojan", "shadowsocks"].contains(proto) { fields["password"] = password }
    if proto == "shadowsocks" { fields["method"] = method }
    if ["vless", "vmess"].contains(proto) { fields["id"] = trim(uuid) }
    if proto == "vless", !flow.isEmpty { fields["flow"] = flow }
    if !securities(for: proto).isEmpty {
      fields["transport"] = transport
      if transport == "ws" { fields["path"] = trim(path); fields["hostHeader"] = trim(hostHeader) }
      if transport == "grpc" { fields["serviceName"] = trim(serviceName) }
      fields["security"] = security
      if security != "none" { fields["sni"] = trim(sni); fields["fingerprint"] = trim(fingerprint) }
      if security == "reality" { fields["publicKey"] = trim(publicKey); fields["shortId"] = trim(shortID) }
    }
    return fields
  }

  private var fields: [String: Any] {
    Self.composeFields(
      proto: proto, name: name, host: host, port: port, username: username, password: password,
      uuid: uuid, method: method, flow: flow, transport: transport, path: path,
      hostHeader: hostHeader, serviceName: serviceName, security: security, sni: sni,
      fingerprint: fingerprint, publicKey: publicKey, shortID: shortID
    )
  }

  /// What the core named for the user to fix.
  static func describe(field: String, fields: [String: Any]) -> String {
    let labels: [String: String.LocalizationValue] = ["name": "Name", "host": "Address", "port": "Port", "username": "User name",
      "password": "Password", "id": "UUID", "method": "Cipher", "flow": "Flow", "transport": "Transport", "path": "Path",
      "serviceName": "Service name", "security": "Security", "sni": "Server name (SNI)", "publicKey": "Public key",
      "shortId": "Short ID", "protocol": "Protocol"]
    switch field {
    case "config": return String(localized: "Enter one server link or one Xray configuration with one server. A subscription link goes in Enter subscription URL.")
    case "port": return String(localized: "Use a port from 1 to 65535")
    case let field where labels[field] != nil:
      let value = fields[field] as? String ?? ""
      let reason = value.isEmpty ? String(localized: "Required") : String(localized: "Check this value")
      return String(localized: labels[field]!) + ": " + reason
    default: return String(localized: "These settings do not make a server Elarni can use.")
    }
  }

  private func describe(field: String) -> String { Self.describe(field: field, fields: fields) }

  private func add() {
    guard !pending else { return }
    pending = true
    problem = nil
    let request = advanced ? (fields: nil as [String: Any]?, text: config as String?) : (fields: fields, text: nil)
    Task {
      // As every import, under the command owner; a refusal shows here rather than as an alert.
      _ = await model.perform(reportError: false) {
        do {
          let composed = try model.composeServer(fields: request.fields, text: request.text)
          guard let text = composed.text else { problem = describe(field: composed.field ?? "server"); return }
          try await model.importInput(text)
          clear()
          dismiss()
        } catch {
          problem = model.describe(error)
        }
      }
      pending = false
    }
  }

  private func clear() { password = ""; uuid = ""; publicKey = ""; config = "" }
}

/// Import's sources, which an empty Home offers as its second step.
struct ImportActions {
  var url: () -> Void = {}
  var server: () -> Void = {}
  var paste: () -> Void = {}
  var scan: () -> Void = {}
  var file: () -> Void = {}
}

struct HomeView: View {
  var importActions = ImportActions()
  @Environment(IOSAppModel.self) private var model
  @Environment(\.openURL) private var openURL
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  @Environment(\.dynamicTypeSize) private var dynamicTypeSize
  @State private var filter = "all"
  @State private var details: ServerNode?
  @State private var share: SharedText?
  @State private var list = ServerListCache()
  @State private var confirmingReset = false
  @State private var repairSnapshot: PolicyEditingSnapshot?
  @State private var settingsPage: SettingsView.Category?
  @Environment(\.verticalSizeClass) private var verticalSizeClass
  // Compact, so servers show on the first screen; Troubleshooting and recovery live in Settings.
  var body: some View {
    ScrollViewReader { scroll in
      Group {
        // An iPhone on its side shows the connection beside the servers, as Android does.
        if verticalSizeClass == .compact {
          GeometryReader { geometry in
            HStack(spacing: 0) {
              AppList(sectionSpacing: 8) { connectionSections(scroll: scroll) }.frame(width: min(360, geometry.size.width * 0.38))
              AppList(sectionSpacing: 8) { listSections }
            }
          }
        } else {
          AppList(sectionSpacing: 8) { connectionSections(scroll: scroll); listSections }
        }
      }.navigationTitle("").navigationBarTitleDisplayMode(.inline)
        .refreshable { await model.refreshAll() }
        .navigationDestination(item: $settingsPage) { SettingsCategoryPage(category: $0) }
        .sheet(item: $details) { node in NavigationStack { ServerDetailView(nodeID: node.id) } }
        .sheet(item: $share) { ShareView(item: $0) }
        .sheet(isPresented: Binding(get: { repairSnapshot != nil }, set: { if !$0 { repairSnapshot = nil } })) {
          if let snap = repairSnapshot { PolicyRepairSheet(snapshot: snap) }
        }
        .resetStorageDialog(isPresented: $confirmingReset, model: model)
    }
  }
  @ViewBuilder private func connectionSections(scroll: ScrollViewProxy) -> some View {
        connectionSection(scroll: scroll)
        if !model.loaded, let failure = model.storageFailure {
          Section {
            VStack(alignment: .leading, spacing: 6) {
              Label(failure.resettable ? String(localized: "Saved data can no longer be read") : String(localized: "Saved data is unavailable"),
                    systemImage: "exclamationmark.triangle.fill")
                .font(.headline).foregroundStyle(AppPalette.warning)
              Text(failure.resettable
                ? String(localized: "Reset Elarni to keep the unreadable file under a new name and start empty, or open Settings › Backup and repair.")
                : String(localized: "Elarni could not read its saved data on this device. Reopen the app or check available storage, then try again."))
                .font(.footnote).foregroundStyle(AppPalette.secondary)
            }.padding(.vertical, 2)
            if model.storageResettable {
              AppActionRow("Reset Elarni", systemImage: "arrow.counterclockwise", role: .destructive) { confirmingReset = true }
                .disabled(model.busy).accessibilityIdentifier("resetStorageBanner")
            }
          }
        }
        if let notice = model.notice { Section { Text(notice); AppActionRow("Dismiss", systemImage: "xmark.circle") { model.notice = nil } } }
        if model.policyRepairSummary.hasRepairs {
          Section {
            Label {
              VStack(alignment: .leading, spacing: 3) {
                Text("Routing needs attention · \(model.policyRepairSummary.affectedCount) items").font(.headline)
                Text("Traffic is blocked for affected rules or server groups until repaired.")
                  .font(.footnote).foregroundStyle(AppPalette.secondary)
              }
            } icon: {
              Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(AppPalette.warning)
            }
            .accessibilityIdentifier("home.policyRepairWarning")
            AppActionRow("Repair routing", systemImage: "wrench.and.screwdriver") {
              repairSnapshot = model.policyEditingSnapshot()
            }
            .disabled(model.busy).accessibilityIdentifier("home.repairRouting")
          }
        }
        if let warning = model.strictDirectNotice {
          Section {
            Label { Text(warning) } icon: { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(AppPalette.warning) }
              .accessibilityIdentifier("home.strictDirectWarning")
            AppActionRow("Switch to Standard", systemImage: "shield.lefthalf.filled") {
              model.launch { try await model.saveSettings { $0.killSwitch = .standard }; model.answerStrictDirect() }
            }
            .disabled(model.busy).accessibilityIdentifier("home.switchToStandard")
            AppActionRow("Dismiss", systemImage: "xmark.circle") { model.answerStrictDirect() }
          }
        }
        ForEach(model.subscriptions) { source in
          if let moved = source.moved, !moved.hidden {
            Section {
              Label {
                VStack(alignment: .leading, spacing: 3) {
                  Text("Subscription address changed").font(.headline)
                  Text(verbatim: "\(source.name): \(moved.from) → \(moved.to)")
                    .font(.footnote).foregroundStyle(AppPalette.secondary)
                }
              } icon: {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(AppPalette.warning)
              }
              .accessibilityIdentifier("home.subscriptionMoved")
              AppActionRow("Dismiss", systemImage: "xmark.circle") { model.launch { try model.hideMove(source) } }
                .accessibilityIdentifier("home.subscriptionMoved.dismiss")
            }
          }
        }
        if let reset = ResetSettingsNotice(model.resetSettings) {
          Section {
            Label { Text(reset.title).font(.headline) } icon: { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(AppPalette.warning) }
              .accessibilityIdentifier("home.resetSettings")
            AppActionRow("Open settings", systemImage: "gearshape") {
              if let page = reset.page { settingsPage = page } else { model.selectedTab = 4 }
            }
            .accessibilityIdentifier("home.openResetSettings")
            AppActionRow("Dismiss", systemImage: "xmark.circle") { model.launch { try model.hideResetSettings() } }
              .disabled(model.busy).accessibilityIdentifier("home.hideResetSettings")
          }
        }
        if let server = model.trojanMux {
          Section {
            Label {
              Text(server.hidden ? String(localized: "Mux may be the cause. Only the provider can turn it off.") : String(localized: "Mux may be the cause"))
                .font(.headline)
            } icon: { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(AppPalette.warning) }
              .accessibilityIdentifier("home.trojanMux")
            if !server.hidden {
              AppActionRow("Turn Mux off", systemImage: "wrench.and.screwdriver") {
                model.launch { try await model.turnTrojanMuxOff(server) }
              }
              .disabled(model.busy).accessibilityIdentifier("home.turnMuxOff")
            }
          }
        }
        if model.settings.monitoringEnabled && model.vpn.connected { TrafficSection() }
#if ELARNI_RECORDING
        if model.settings.recordDiagnostics == true {
          Section { AppActionRow("Mark a problem now", systemImage: "flag") { model.launch { try await model.markRecording() } } }
        }
#endif
  }
  @ViewBuilder private var listSections: some View {
        serverSections
        if let source = model.selectedSubscription {
          Section("Subscription") {
            NavigationLink { SubscriptionDetailView(sourceID: source.id) } label: {
              Label(source.name, systemImage: "tray.full").font(.headline)
            }
            QuotaView(source: source)
          }
          if let message = source.metadata["announcement"] as? String { Section("Provider notice") { Text(message) } }
        }
  }
  private func connectionSection(scroll: ScrollViewProxy) -> some View {
    let warned = model.vpn.serverUnused || model.vpn.noTraffic || model.vpn.stalled
    return Section {
        VStack(spacing: 8) {
          // An XDNS session no check has confirmed makes no claim that traffic passes: the glyph stays as while checking.
          ConnectionArtwork(connected: model.vpn.providerReady && !warned && !model.dnsTunnelUnverified,
                            failed: model.vpn.failed, warning: warned)
          VStack(spacing: 6) {
            Text(model.vpn.stateLabel).font(.headline).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
              .foregroundStyle(warned ? AppPalette.warning : Color.primary)
            if model.vpn.serverUnused {
              Text("Sites see your real address")
                .font(.footnote).foregroundStyle(AppPalette.secondary).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
            } else if model.vpn.noTraffic, let since = model.vpn.noTrafficSince {
              Text("The server passed no traffic at \(since.formatted(date: .omitted, time: .shortened)). Checking again each minute.")
                .font(.footnote).foregroundStyle(AppPalette.secondary).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
            }
            if model.vpn.stalled, !model.vpn.serverUnused {
              Text("Connected, but this server’s network cuts transfers off. Pages will not load; choose another server.")
                .font(.footnote).foregroundStyle(AppPalette.secondary).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
            }
            if model.dnsTunnelUnverified, !model.vpn.serverUnused {
              Text("Elarni has not confirmed that traffic passes through this server.")
                .font(.footnote).foregroundStyle(AppPalette.secondary).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
            }
            if let selected = model.runningNode {
              Button { withAnimation(reduceMotion ? nil : .default) { scroll.scrollTo("servers", anchor: .top) } } label: {
                Text(selected.name).font(.title2.bold()).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true).foregroundStyle(AppPalette.text)
                  .frame(minHeight: 44)
              }.buttonStyle(.plain).accessibilityIdentifier("selectedServer").accessibilityHint("Scroll to servers")
            } else {
              Text("No server selected").font(.title3.weight(.semibold)).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true).foregroundStyle(AppPalette.secondary)
            }
            if let date = model.vpn.connectedAt, model.vpn.connected { Text(date, style: .timer).font(.callout.monospacedDigit()).foregroundStyle(AppPalette.secondary) }
          }
          Button {
            Task { if model.vpn.active || model.busy { await model.disconnect() } else { await model.connect() } }
          } label: {
            Text(model.vpn.active ? (model.vpn.connected ? String(localized: "Disconnect") : String(localized: "Stop")) : model.busy ? String(localized: "Stop") : String(localized: "Connect"))
              .font(.headline).frame(maxWidth: .infinity, minHeight: 44)
          }.buttonStyle(AppPrimaryButtonStyle()).frame(maxWidth: 300)
            .disabled(!model.loaded || (!model.vpn.active && !model.busy && model.selected == nil)).accessibilityIdentifier("connect")
          if model.vpn.connected, let speed = model.traffic.speed {
            let down = Self.perSecond(speed.down), up = Self.perSecond(speed.up)
            Text("↓ \(down)/s   ↑ \(up)/s").font(.callout.monospacedDigit()).foregroundStyle(AppPalette.secondary)
              .accessibilityLabel(Text("Download \(down)/s, upload \(up)/s")).accessibilityIdentifier("trafficSpeed")
          }
          if model.busy { ProgressView().accessibilityLabel("Operation in progress") }
          // As on Android: stops tests and downloads, never the connection.
          if model.busy && model.vpn.connected { Button("Cancel") { model.cancelOperations() }.buttonStyle(.plain).foregroundStyle(appTint(model.preferences.accent)).frame(minHeight: 44) }
        }.frame(maxWidth: .infinity)
          .listRowBackground(Color.clear)
    }
  }
  // The traffic formatter, from KB up so that an idle tunnel reads "0 KB" rather than "Zero KB".
  private static let speedFormatter: ByteCountFormatter = {
    let formatter = ByteCountFormatter()
    formatter.countStyle = .binary
    formatter.allowedUnits = [.useKB, .useMB, .useGB, .useTB]
    formatter.allowsNonnumericFormatting = false
    return formatter
  }()
  private static func perSecond(_ bytes: Double) -> String { speedFormatter.string(fromByteCount: Int64(min(bytes, 1e15).rounded())) }
  // Body passes are many; the grouping runs only when what it shows changes.
  private var serverList: ServerListCache {
    let order = model.preferences.serverOrder
    list.update(.init(catalog: model.catalogRevision, filter: filter, order: order,
                      favoritesFirst: model.preferences.favoritesFirst ?? true, pinned: model.preferences.pinned,
                      latencies: order == "latency" ? model.probes.compactMapValues(\.milliseconds) : [:]),
                subscriptions: model.subscriptions, probes: model.probes)
    return list
  }
  @ViewBuilder private var serverSections: some View {
      Section {
        VStack(alignment: .leading, spacing: 8) {
          // The filters take the place of a "Servers" title, which VoiceOver still reads.
          HStack(spacing: 8) {
            if dynamicTypeSize.isAccessibilitySize {
              serverFilter.pickerStyle(.menu).disabled(model.nodes.isEmpty).opacity(model.nodes.isEmpty ? 0.45 : 1)
              Spacer()
            } else {
              serverFilter.pickerStyle(.segmented).disabled(model.nodes.isEmpty).opacity(model.nodes.isEmpty ? 0.45 : 1)
            }
            Button { model.testServers(shown) } label: {
              Image(systemName: "waveform.path.ecg").frame(width: 44, height: 44)
            }.buttonStyle(.plain).accessibilityLabel("Test visible servers").disabled(model.busy || shown.isEmpty)
          }.accessibilityElement(children: .contain).accessibilityLabel("Servers")
          if !model.testingIDs.isEmpty { Button("Cancel tests", role: .cancel) { model.cancelTests() }.buttonStyle(.plain).foregroundStyle(appTint(model.preferences.accent)).frame(minHeight: 44) }
          if let last = lastSuccessful, last.id != model.selectedID {
            Button("Use last successful server") { model.launch { try await model.select(last) } }
              .buttonStyle(.plain).foregroundStyle(appTint(model.preferences.accent)).frame(minHeight: 44)
              .accessibilityHint(last.name).disabled(model.busy)
          }
          // Right under the filters, so the floating tab bar can't cover the hint.
          if model.nodes.isEmpty {
            GettingStarted(actions: importActions).disabled(!model.loaded || model.busy)
          } else if visibleCount == 0 {
            AppEmptyState(title: "No favorites", systemImage: "star", message: "Touch and hold a server to add it to Favorites.")
          }
        }.id("servers").listRowSeparator(.hidden)
      }
      switch filter {
      case "favorites":
        // One list without groups: a favorite is found by its name, not by where it came from.
        if visibleCount > 0 { Section { ForEach(serverList.visible) { serverRow($0, provider: true) } } }
      case "country":
        ForEach(serverList.countries) { country in Section { countryGroup(country, provider: true) } }
      default:
        ForEach(serverList.sources) { source in
          Section {
            DisclosureGroup(isExpanded: open(source.id)) {
              noticeRows(source)
              ForEach(source.countries) { countryGroup($0, provider: false) }
            } label: {
              let label = VStack(alignment: .leading, spacing: 2) {
                ViewThatFits(in: .horizontal) {
                  HStack(spacing: 8) { sourceTitle(source); sourceCount(source, inline: true) }
                  VStack(alignment: .leading, spacing: 4) { sourceTitle(source); sourceCount(source, inline: false) }
                }
              }.frame(maxWidth: .infinity, minHeight: 44, alignment: .leading).contentShape(Rectangle())
              if let subscription = model.subscriptions.first(where: { $0.id == source.id }) { label.subscriptionMenu(subscription) } else { label }
            }
            // The provider's message lines sit under the header but outside it, as on Android: a tap on one neither
            // folds the group nor opens the subscription menu. They are an open group's first rows, or follow a closed one.
            if closed.contains(source.id) { noticeRows(source) }
          }
        }
      }
      Section {
        HStack {
          Text(filter == "favorites" ? String(localized: "Favorites") : filter == "country" ? String(localized: "By country") : String(localized: "All servers"))
          Spacer()
          Text("\(visibleCount) servers")
        }.font(.footnote).foregroundStyle(AppPalette.secondary).listRowSeparator(.hidden)
      }
  }
  private var serverFilter: some View {
    Picker("Show", selection: $filter) { Text("All").tag("all"); Text("Favorites").tag("favorites"); Text("By country").tag("country") }
      .accessibilityIdentifier("serverFilter")
  }
  // Every group starts open; the closed ones are remembered, so a start shows the list as it was left.
  private var closed: [String] { model.preferences.closedGroups ?? [] }
  private func open(_ group: String) -> Binding<Bool> {
    Binding(get: { !closed.contains(group) }, set: { value in
      guard value == closed.contains(group) else { return }
      var next = model.preferences
      next.closedGroups = ServerListCache.toggled(group, closed: closed, subscriptions: model.subscriptions.map(\.id))
      do { try model.savePreferences(next) } catch { model.show(error) }
    })
  }
  /// The servers on screen: those of the open groups.
  private var shown: [ServerNode] {
    switch filter {
    case "favorites": serverList.visible
    case "country": serverList.countries.filter { !closed.contains($0.id) }.flatMap(\.nodes)
    default: serverList.sources.filter { !closed.contains($0.id) }.flatMap { $0.countries.filter { !closed.contains($0.id) }.flatMap(\.nodes) }
    }
  }
  @ViewBuilder private func noticeRows(_ source: ServerListCache.Source) -> some View {
    if !source.notices.isEmpty {
      VStack(alignment: .leading, spacing: 2) { ProviderNoticeLines(notices: source.notices) }
        .frame(maxWidth: .infinity, alignment: .leading).listRowSeparator(.hidden)
    }
  }
  private func sourceTitle(_ source: ServerListCache.Source) -> some View {
    Text(source.name).font(.headline).foregroundStyle(AppPalette.text).accessibilityIdentifier("source.\(source.name)")
  }
  static func serverCountText(_ count: Int, inline: Bool) -> String {
    let label = String(localized: "\(count) servers")
    return inline ? "· \(label)" : label
  }
  private func sourceCount(_ source: ServerListCache.Source, inline: Bool) -> some View {
    Text(Self.serverCountText(source.countries.reduce(0) { $0 + $1.nodes.count }, inline: inline)).font(.subheadline).foregroundStyle(AppPalette.secondary)
  }
  // Under a subscription a row leaves its name out; across subscriptions it tells them apart.
  private func countryGroup(_ group: ServerListCache.Country, provider: Bool) -> some View {
    DisclosureGroup(isExpanded: open(group.id)) {
      ForEach(group.nodes) { serverRow($0, provider: provider) }
    } label: {
      HStack(spacing: 12) {
        LocationFlag(location: group.location)
        ViewThatFits(in: .horizontal) {
          HStack(spacing: 8) { countryTitle(group); countryCount(group, inline: true); countryPing(group) }
          VStack(alignment: .leading, spacing: 4) { countryTitle(group); HStack(spacing: 8) { countryCount(group, inline: false); countryPing(group) } }
        }
      }.frame(minHeight: 44)
    }
      .listRowBackground(AppPalette.surface.overlay(appTint(model.preferences.accent).opacity(group.nodes.contains { $0.id == model.selectedID } ? 0.08 : 0)))
  }
  private func serverRow(_ node: ServerNode, provider: Bool) -> some View {
    HStack(spacing: 4) {
      Button {
        if node.format == "telegram" { do { openURL(try model.telegramURL(node)) } catch { model.show(error) } }
        else { model.launch { try await model.select(node) } }
      } label: {
        ServerRow(node: node, selected: model.selectedID == node.id,
                  provider: provider ? model.subscriptions.first { $0.id == node.subscriptionID }?.name : nil, compact: true)
      }
      .buttonStyle(.plain)
      .accessibilityIdentifier("server.\(node.name)").disabled(model.busy)
      .contextMenu {
        Button("Details", systemImage: "info.circle") { details = node }
        Button(node.favorite ? String(localized: "Remove favorite") : String(localized: "Favorite"), systemImage: "star") { model.launch { try model.setFavorite(node) } }
        Button("Test server", systemImage: "waveform.path.ecg") { model.testServers([node]) }
        if node.format != "telegram" { Button("Check exit", systemImage: "globe") { model.checkExit(node) } }
        Button("Share", systemImage: "square.and.arrow.up") { shareNode(node) }
      }
      // The same details as a long press or a swipe, for those who never try one.
      Button { details = node } label: { Label("Details", systemImage: "info.circle").labelStyle(.iconOnly) }
        .buttonStyle(.borderless).frame(minWidth: 44, minHeight: 44)
        .accessibilityLabel("\(node.name) details").accessibilityIdentifier("details.\(node.name)")
    }
    .listRowBackground(AppPalette.surface.overlay(appTint(model.preferences.accent).opacity(model.selectedID == node.id ? 0.12 : 0)))
    .swipeActions(edge: .trailing, allowsFullSwipe: false) { Button("Details", systemImage: "info.circle") { details = node }.tint(appFill(model.preferences.accent)) }
    .swipeActions(edge: .leading) { Button(node.favorite ? String(localized: "Remove favorite") : String(localized: "Favorite"), systemImage: "star") { model.launch { try model.setFavorite(node) } }.tint(AppPalette.favoriteFill) }
  }
  private func countryTitle(_ group: ServerListCache.Country) -> some View {
    Text(group.location?.name ?? String(localized: "Other locations")).font(.headline).foregroundStyle(AppPalette.text)
      .accessibilityIdentifier("country.\(group.code)")
  }
  private func countryCount(_ group: ServerListCache.Country, inline: Bool) -> some View {
    Text(Self.serverCountText(group.nodes.count, inline: inline)).font(.subheadline).foregroundStyle(AppPalette.secondary)
  }
  @ViewBuilder private func countryPing(_ group: ServerListCache.Country) -> some View {
    if let best = group.nodes.compactMap({ model.probes[$0.id]?.currentMilliseconds(for: $0) }).min() {
      LatencyBadge(milliseconds: best, label: String(localized: "Lowest latency: \(best) milliseconds"))
        .accessibilityIdentifier("country-ping.\(group.code)")
    }
  }
  private var lastSuccessful: ServerNode? {
    model.nodes.filter { $0.successCurrent && $0.format != "telegram" }.max { ($0.lastSuccess ?? .distantPast) < ($1.lastSuccess ?? .distantPast) }
      .flatMap { $0.lastSuccess == nil ? nil : $0 }
  }
  private var visibleCount: Int { serverList.visible.count }
  private func shareNode(_ node: ServerNode) {
    do { share = SharedText(title: node.name, text: try model.share(id: node.id, subscription: false)) } catch { model.show(error) }
  }
}

struct ServerRow: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dynamicTypeSize) private var dynamicTypeSize
  let node: ServerNode
  var selected = false
  var provider: String?
  // Home packs more servers on screen; a subscription's server list keeps the roomier rows.
  var compact = false
  var body: some View {
    Group {
      if dynamicTypeSize.isAccessibilitySize {
        VStack(alignment: .leading, spacing: 8) {
          HStack(spacing: 12) { LocationFlag(location: ServerLocation.of(node)); serverName }
          serverMetadata
          exitLine
          HStack { serverStatus; Spacer(minLength: 0) }
        }.frame(maxWidth: .infinity, alignment: .leading)
      } else {
        HStack(spacing: 12) {
          LocationFlag(location: ServerLocation.of(node))
          VStack(alignment: .leading, spacing: compact ? 2 : 4) { serverName; serverMetadata; exitLine }
          Spacer(minLength: 8)
          serverStatus
        }
      }
    }.padding(.vertical, compact ? 0 : 5).frame(minHeight: 44).contentShape(.rect)
  }
  private var serverName: some View {
    Text(ServerLocation.displayName(for: node)).foregroundStyle(AppPalette.text).multilineTextAlignment(.leading).fixedSize(horizontal: false, vertical: true)
  }
  // The provider shares the protocol line, so each server takes two lines.
  private var serverMetadata: some View {
    HStack(spacing: 6) {
      Text(node.protocolName.uppercased()).font(.caption2.weight(.semibold)).fixedSize(horizontal: true, vertical: false)
        .padding(.horizontal, 6).padding(.vertical, 3).background(AppPalette.field, in: RoundedRectangle(cornerRadius: 4))
      Text((node.transportParts + [provider ?? ""].filter { !$0.isEmpty }).joined(separator: " · "))
        .font(.caption).foregroundStyle(AppPalette.secondary)
        .lineLimit(dynamicTypeSize.isAccessibilitySize ? nil : 1).fixedSize(horizontal: false, vertical: dynamicTypeSize.isAccessibilitySize)
    }
  }
  @ViewBuilder private var exitLine: some View {
    if let exit = model.exits[node.id], exit.revision == node.revision {
      Text("Exit: \(exit.countryName) · \(exit.ip)").font(.caption).foregroundStyle(AppPalette.secondary)
      if let mismatch = exit.mismatch(for: node) {
        Text("\(ServerLocation.displayName(for: node))'s name says \(mismatch.named.name), but its exit is in \(mismatch.exit.name).")
          .font(.caption).foregroundStyle(AppPalette.warning).fixedSize(horizontal: false, vertical: true)
      }
    } else if model.exitFailures.contains(node.id) {
      Text("Exit check failed").font(.caption).foregroundStyle(AppPalette.secondary)
    }
  }
  @ViewBuilder private var serverStatus: some View {
    if model.testingIDs.contains(node.id) { ProgressView().accessibilityLabel("Testing") }
    else if let result = model.probes[node.id], result.current(for: node) {
      if let milliseconds = result.currentMilliseconds(for: node) {
        LatencyBadge(milliseconds: milliseconds).accessibilityIdentifier("server-ping.\(node.id)")
      } else { Text(result.statusLabel).font(.caption).foregroundStyle(AppPalette.secondary) }
    }
    if node.favorite { Image(systemName: "star.fill").font(.caption).foregroundStyle(AppPalette.secondary).accessibilityLabel("Favorite") }
    if selected { SelectionMark(selected: true).accessibilityLabel("Selected") }
  }
}

struct ServerDetailView: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  @Environment(\.openURL) private var openURL
  let nodeID: String
  @State private var share: SharedText?
  @State private var config: LoadedConfig?
  @State private var renaming = false
  @State private var deleting = false
  @State private var deleteRevision: UInt64 = 0
  @State private var deleteImpact: (snapshot: PolicyEditingSnapshot, impact: PolicyImpactPreview, node: ServerNode)?
  @State private var name = ""
  static func securityLabel(_ security: String) -> String {
    switch security.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
    case "", "none": String(localized: "None")
    case "tls": "TLS"
    case "reality": "REALITY"
    default: security
    }
  }
  private var local: Bool { model.subscriptions.first { $0.nodes.contains { $0.id == nodeID } }?.local ?? true }
  var body: some View {
    AppList {
      if let node = model.nodes.first(where: { $0.id == nodeID }) {
        Section { LabeledContent("Protocol", value: node.protocolName); LabeledContent("Transport", value: node.transportLabel); LabeledContent("Security", value: Self.securityLabel(node.security)) }
        Section {
          if node.format != "telegram" {
            Picker("IP type", selection: Binding(get: { node.ipPreference }, set: { value in model.launch { try await model.setIP(node, value: value) } })) { IPChoices(inherit: true) }
          }
          Toggle("Favorite", isOn: Binding(get: { node.favorite }, set: { _ in model.launch { try model.setFavorite(node) } }))
          if let date = node.lastSuccess { LabeledContent(node.successCurrent ? String(localized: "Last successful test") : String(localized: "Success with older settings")) { Text(date, style: .relative) } }
        }
        if let result = model.probes[node.id] {
          Section("Last test") {
            LabeledContent(result.scope, value: result.milliseconds.map { String(localized: "\($0) ms") } ?? result.statusLabel)
            if let failure = result.failure { Text(failure).foregroundStyle(AppPalette.secondary) }
            LabeledContent(result.current(for: node) ? String(localized: "Tested") : String(localized: "Outdated")) { Text(result.date, style: .relative) }
          }
        }
        if let exit = model.exits[node.id], exit.revision == node.revision {
          Section("Exit") {
            LabeledContent("Reaches the internet in", value: "\(exit.countryName) · \(exit.ip)")
            if let mismatch = exit.mismatch(for: node) {
              Text("\(ServerLocation.displayName(for: node))'s name says \(mismatch.named.name), but its exit is in \(mismatch.exit.name).").foregroundStyle(AppPalette.warning)
            }
          }
        }
        ForEach(node.groups.indices, id: \.self) { index in
          let group = node.groups[index]
          let name = group["name"] as? String ?? String(localized: "Group")
          Picker(name, selection: Binding(get: { group["selected"] as? String ?? "" }, set: { value in model.launch { try await model.selectGroup(node, group: name, value: value) } })) {
            ForEach(group["options"] as? [String] ?? [], id: \.self) { Text($0).tag($0) }
          }
        }
        Section {
          if node.format == "telegram" {
            AppActionRow("Open in Telegram", systemImage: "paperplane") {
              do { openURL(try model.telegramURL(node)) } catch { model.show(error) }
            }
          } else {
            AppActionRow("Use server", systemImage: "checkmark.circle") { model.launch { try await model.select(node); dismiss() } }
            AppActionRow("Test server", systemImage: "waveform.path.ecg") { model.testServers([node]) }
            AppActionRow("Check exit", systemImage: "globe") { model.checkExit(node) }
          }
          AppActionRow("Share", systemImage: "square.and.arrow.up") { do { share = SharedText(title: node.name, text: try model.share(id: node.id, subscription: false)) } catch { model.show(error) } }
          // Refused where sharing is: a provider that hides its servers, or one not refreshed since it could say so.
          if node.format == "xrayProfile" {
            AppActionRow("Configuration", systemImage: "curlybraces") { do { config = LoadedConfig(text: try model.nodeConfig(node)) } catch { model.show(error) } }
              .accessibilityIdentifier("server-config")
          }
          AppActionRow("Rename", systemImage: "pencil") { name = node.name; renaming = true }
          // The selected server and a subscription's last one stay, as the store requires.
          if model.selectedID != node.id, (model.subscriptions.first { $0.id == node.subscriptionID }?.nodes.count ?? 0) > 1 {
            AppActionRow(local ? String(localized: "Delete server") : String(localized: "Hide server"), systemImage: local ? "trash" : "eye.slash", role: .destructive) {
              beginDeleteServer(node)
            }
          }
        }.disabled(model.busy)
      } else {
        AppEmptyState(title: "Server unavailable", systemImage: "server.rack", message: "This server is no longer in your list.")
      }
    }
    .alert("Rename server", isPresented: $renaming) {
      TextField("Name", text: $name)
      Button("Save") { if let node = model.nodes.first(where: { $0.id == nodeID }) { model.launch { try model.renameNode(node, name: name) } } }
      Button("Cancel", role: .cancel) {}
    } message: { Text("Leave the name empty to use the provider’s name.") }
    // A provider's server is hidden, so that its refresh keeps it out.
    .confirmationDialog(local ? String(localized: "Delete this server?") : String(localized: "Hide this server?"), isPresented: $deleting, titleVisibility: .visible) {
      Button(local ? String(localized: "Delete server") : String(localized: "Hide server"), role: .destructive) {
        if let node = model.nodes.first(where: { $0.id == nodeID }) {
          let expected = deleteRevision
          model.launch {
            try await model.deleteServerWithResolution(node, expectedRevision: expected, resolution: nil)
            dismiss()
          }
        }
      }
    } message: {
      let name = model.nodes.first { $0.id == nodeID }?.name ?? String(localized: "This server")
      Text(local ? String(localized: "Delete \(name)?") : String(localized: "\(name) stays hidden after refreshes. Show it again from Hidden servers."))
    }
    .sheet(isPresented: Binding(get: { deleteImpact != nil }, set: { if !$0 { deleteImpact = nil } })) {
      if let pending = deleteImpact {
        let ref = PolicyServerRef(subscriptionId: pending.node.subscriptionID, nodeId: pending.node.id)
        PolicyImpactSheet(
          title: local ? String(localized: "Delete \(pending.node.name)?") : String(localized: "Hide \(pending.node.name)?"),
          subjectDescription: String(localized: "This server is used by the routing rules or server groups below."),
          impact: pending.impact,
          snapshot: pending.snapshot,
          excludedServers: [ref],
          excludedGroupIDs: [],
          allowGroupTargetReplacement: false
        ) { expectedRevision, resolution in
          try await model.deleteServerWithResolution(pending.node, expectedRevision: expectedRevision, resolution: resolution)
          deleteImpact = nil
          dismiss()
        } reloadImpact: {
          let fresh = model.policyEditingSnapshot()
          let mutation: PolicyCatalogMutation = local ? .deleteServer(ref) : .hideServer(ref)
          return (fresh, try model.previewPolicyImpact(mutations: [mutation]))
        }
      }
    }
    .navigationTitle(model.nodes.first(where: { $0.id == nodeID })?.name ?? String(localized: "Server")).navigationBarTitleDisplayMode(.inline)
    .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() }.appConfirmButton() } }
    .sheet(item: $share) { ShareView(item: $0) }
    .sheet(item: $config) { ServerConfigView(nodeID: nodeID, original: $0.text) }.appErrors()
  }

  private func beginDeleteServer(_ node: ServerNode) {
    let snap = model.policyEditingSnapshot()
    let ref = PolicyServerRef(subscriptionId: node.subscriptionID, nodeId: node.id)
    let mutation: PolicyCatalogMutation = local ? .deleteServer(ref) : .hideServer(ref)
    do {
      let impact = try model.previewPolicyImpact(mutations: [mutation])
      if impact.hasImpact {
        deleteImpact = (snap, impact, node)
      } else {
        deleteRevision = impact.revision
        deleting = true
      }
    } catch {
      model.show(error)
    }
  }
}

private struct LoadedConfig: Identifiable { let id = UUID(); let text: String }

/// A server's stored Xray JSON, as on desktop and Android. Save checks that it is still one Xray server.
struct ServerConfigView: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  let nodeID: String
  let original: String
  @State private var text: String
  @State private var discarding = false
  init(nodeID: String, original: String) { self.nodeID = nodeID; self.original = original; _text = State(initialValue: original) }
  private var node: ServerNode? { model.nodes.first { $0.id == nodeID } }
  private var dirty: Bool { text != original }
  // A local group has no refresh to replace the edit.
  private var footer: String {
    let rule = String(localized: "The configuration must be one Xray server.")
    guard let source = model.subscriptions.first(where: { $0.id == node?.subscriptionID }), !source.local else { return rule }
    return rule + " " + String(localized: "\(source.name)’s next refresh replaces your edits.")
  }
  var body: some View {
    NavigationStack {
      VStack(alignment: .leading, spacing: 8) {
        // The ASCII keyboard also turns off smart quotes and dashes, which would break the JSON.
        TextEditor(text: $text).font(.body.monospaced()).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.asciiCapable)
          .accessibilityLabel("Configuration").accessibilityIdentifier("server-config-editor")
          .scrollContentBackground(.hidden).padding(8).background(AppPalette.surface, in: RoundedRectangle(cornerRadius: 12))
        Text(footer).font(.footnote).foregroundStyle(AppPalette.secondary).fixedSize(horizontal: false, vertical: true)
      }.padding().background(AppPalette.inset)
        .navigationTitle("Configuration").navigationBarTitleDisplayMode(.inline)
        .toolbar {
          ToolbarItem(placement: .cancellationAction) { Button("Cancel") { if dirty { discarding = true } else { dismiss() } } }
          ToolbarItem(placement: .confirmationAction) {
            Button("Save") { if let node { model.launch { try await model.replaceNodeConfig(node, text: text); dismiss() } } }
              .appConfirmButton().disabled(!dirty || model.busy || node == nil).accessibilityIdentifier("server-config-save")
          }
        }
        .confirmationDialog(String(localized: "Discard changes?"), isPresented: $discarding, titleVisibility: .visible) {
          Button("Discard", role: .destructive) { dismiss() }
          Button("Cancel", role: .cancel) {}
        } message: {
          Text("Changes to \(node?.name ?? String(localized: "Configuration")) are not saved yet.")
        }
        .interactiveDismissDisabled(dirty || model.busy).appErrors()
    }
  }
}
