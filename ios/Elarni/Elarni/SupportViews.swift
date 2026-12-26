import SwiftUI
import UniformTypeIdentifiers

struct BackupView: View {
  @Environment(IOSAppModel.self) private var model
  @State private var password = ""
  @State private var confirmation = ""
  @State private var restoreText: String?
  @State private var importing = false
  @State private var exporting = false
  @State private var confirmingRestore = false
  @State private var repairing = false
  @State private var resetting = false
  @State private var document = TextFile("")
  /// The subscriptions the backup being saved left out, said once it is saved.
  @State private var leftOut: String?
  var body: some View {
    AppForm {
      Section {
        SecureField("Backup password", text: $password).textContentType(.newPassword)
        SecureField("Confirm password for export", text: $confirmation).textContentType(.newPassword)
      } footer: { Text("Use a password of 12–1,024 UTF-8 bytes. Keep it safe: a lost password cannot be recovered.") }
      Section {
        AppActionRow("Create encrypted backup", systemImage: "square.and.arrow.up") {
          model.launch {
            guard password == confirmation else { throw IOSAppError.invalidSettings }
            let backup = try await model.exportBackup(password: password)
            document = TextFile(backup.text); leftOut = backup.leftOut; exporting = true
            password = ""; confirmation = ""
          }
        }.disabled(model.busy || password.utf8.count < 12 || password.utf8.count > 1024 || password != confirmation)
        AppActionRow("Restore backup", systemImage: "square.and.arrow.down") { importing = true }.disabled(model.busy || model.vpn.active)
        if restoreText != nil {
          HStack {
            Label("Backup selected", systemImage: "doc.badge.checkmark")
            Spacer()
            Button("Clear") { restoreText = nil }.buttonStyle(.borderless)
          }
          if password.isEmpty {
            Text("Enter the backup password above to restore.").font(.footnote).foregroundStyle(AppPalette.secondary)
          }
          AppActionRow("Replace with backup", systemImage: "arrow.triangle.2.circlepath", role: .destructive) { confirmingRestore = true }.disabled(model.busy || model.vpn.active || password.isEmpty)
        }
      } footer: { Text("Subscriptions, servers and routing in one file. Restore replaces them: disconnect first.") }
      Section {
        AppActionRow("Repair VPN configuration", systemImage: "wrench.and.screwdriver", role: .destructive) { repairing = true }.disabled(model.busy || model.vpn.active)
      } header: { Text("Connection repair") } footer: { Text("Removes only Elarni’s VPN configuration in iOS; your servers stay. Connect again afterward.") }
      if model.storageResettable {
        Section {
          AppActionRow("Reset Elarni", systemImage: "arrow.counterclockwise", role: .destructive) { resetting = true }.disabled(model.busy)
            .accessibilityIdentifier("resetStorage")
        } header: { Text("Storage repair") } footer: { Text("Keeps the unreadable file under a new name and starts empty. Restore a backup or add your subscriptions again.") }
      }
    }.navigationTitle("Backup and repair").navigationBarTitleDisplayMode(.inline)
    .confirmationDialog("Remove Elarni’s saved VPN configuration?", isPresented: $repairing, titleVisibility: .visible) {
      Button("Repair configuration", role: .destructive) { model.launch { try await model.repair() } }
    }
    .resetStorageDialog(isPresented: $resetting, model: model)
    .fileImporter(isPresented: $importing, allowedContentTypes: [.data, .plainText, .json]) { result in
      do { restoreText = try IOSImport.readText(result.get(), limit: 12 * 1024 * 1024) } catch { model.show(error) }
    }
    .fileExporter(isPresented: $exporting, document: document, contentType: .json, defaultFilename: "Elarni-backup") { result in
      switch result {
      case .success: if let leftOut { model.notice = leftOut }
      case .failure(let error): model.show(error)
      }
      document = TextFile(""); leftOut = nil
    }
    .confirmationDialog("Replace your current subscriptions and routing?", isPresented: $confirmingRestore, titleVisibility: .visible) {
      Button("Replace with backup", role: .destructive) { model.launch {
        guard let restoreText else { throw IOSAppError.invalidFile }
        try await model.restoreBackup(text: restoreText, password: password)
        self.restoreText = nil; password = ""; confirmation = ""
        model.notice = String(localized: "Backup restored. Check your server selection and routing before connecting.")
      } }
    }
  }
}

extension View {
  func resetStorageDialog(isPresented: Binding<Bool>, model: IOSAppModel) -> some View {
    confirmationDialog("Reset Elarni?", isPresented: isPresented, titleVisibility: .visible) {
      Button("Reset Elarni", role: .destructive) { Task { await model.resetStorage() } }
      Button("Cancel", role: .cancel) {}
    } message: {
      Text("Elarni’s saved data on this device can no longer be read. Reset keeps the unreadable file and starts empty: subscriptions, servers and settings must be restored from a backup or added again. Providers that count devices may see this device as a new device.")
    }
  }
}

struct TroubleshootingView: View {
  @Environment(IOSAppModel.self) private var model
  @State private var repairing = false
  @State private var diagnostics: SharedText?
  @State private var recording = RecordingFile()
  @State private var savingRecording = false
  var body: some View {
    AppList {
      Section("Connection") {
        LabeledContent("iOS status", value: model.vpn.stateLabel)
        if let state = model.vpn.provider["state"] as? String { LabeledContent("Provider state", value: state) }
        if let backend = model.vpn.provider["backend"] as? String { LabeledContent("Backend", value: backend) }
        if let shared = model.vpn.provider["sharedKeychainResolved"] as? Bool { LabeledContent("Shared credentials", value: shared ? String(localized: "Accessible") : String(localized: "Unavailable")) }
        if let date = model.lastCheck {
          LabeledContent("Last check") {
            TimelineView(.periodic(from: .now, by: 30)) { _ in
              Text(date, format: .relative(presentation: .numeric))
            }
          }
        }
        LabeledContent("Connection recovery", value: model.recoveryStatus)
        if model.preferences.automation.enabled && model.whitelistMode {
          Text("Whitelist mode: Russian-entry servers first").foregroundStyle(AppPalette.secondary)
        }
      }
      Section {
        AppActionRow("Refresh status", systemImage: "arrow.clockwise") {
          model.launch {
            try await model.vpn.load()
            try await model.vpn.refreshProvider()
            await model.reconcileForegroundState()
          }
        }.disabled(model.busy)
        AppActionRow("Test selected server", systemImage: "waveform.path.ecg") { if let node = model.selected { model.testServers([node]) } }.disabled(model.selected == nil || model.busy)
        if !model.testingIDs.isEmpty { AppActionRow("Cancel tests", systemImage: "xmark.circle") { model.cancelTests() } }
        AppActionRow(model.vpn.active ? String(localized: "Disconnect") : String(localized: "Retry connection"), systemImage: model.vpn.active ? "stop.circle" : "arrow.triangle.2.circlepath") { Task { if model.vpn.active { await model.disconnect() } else { await model.connect() } } }
          .disabled(!model.vpn.active && model.selected == nil)
        AppActionRow("Export diagnostics", systemImage: "square.and.arrow.up") { do { diagnostics = SharedText(title: String(localized: "Diagnostics"), text: try model.diagnostics()) } catch { model.show(error) } }
        NavigationLink("Recent connections") { RecentConnectionsView() }
          .accessibilityIdentifier("support.recentConnections")
        NavigationLink("Logs") { LogsView() }
      }
      if !model.recentIssues.isEmpty {
        Section("Recent issues") {
          ForEach(model.recentIssues.reversed()) { issue in
            VStack(alignment: .leading, spacing: 4) {
              Text(issue.message)
              Text(issue.date, format: .relative(presentation: .named)).font(.caption).foregroundStyle(AppPalette.secondary)
            }
          }
        }
      }
      TrafficSection()
#if ELARNI_RECORDING
      Section {
        AppActionRow("Mark a problem now", systemImage: "flag") { model.launch { try await model.markRecording() } }
          .disabled(model.settings.recordDiagnostics != true)
        AppActionRow("Save recording as ZIP", systemImage: "square.and.arrow.up") {
          model.launch { recording = RecordingFile(url: try await model.exportRecording()); savingRecording = true }
        }
      } header: { Text("Connection recording") } footer: { Text("Turn on Record connection diagnostics in Advanced, repeat the problem, mark it and save.") }
#endif
      Section {
        AppActionRow("Repair VPN configuration", systemImage: "wrench.and.screwdriver", role: .destructive) { repairing = true }.disabled(model.vpn.active || model.busy)
      } footer: { Text("Removes only Elarni’s VPN configuration in iOS; your servers stay. Connect again afterward.") }
      Section("If a connection fails") {
        Text("Check that the subscription is current, then try another server.")
        Text("Allow the VPN configuration when iOS asks. The camera only scans QR codes.")
        Text("Even after a passed check, routing may send some traffic directly.")
      }
    }.navigationTitle("Troubleshooting").navigationBarTitleDisplayMode(.inline)
    .sheet(item: $diagnostics) { ShareView(item: $0) }
    .fileExporter(isPresented: $savingRecording, document: recording, contentTypes: [.zip], defaultFilename: "Elarni-recording") { result in
      if case .failure(let error) = result { model.show(error) }
      removeRecording()
    } onCancellation: { removeRecording() }
    .confirmationDialog("Remove Elarni’s saved VPN configuration?", isPresented: $repairing, titleVisibility: .visible) {
      Button("Repair configuration", role: .destructive) { model.launch { try await model.repair() } }
    }
  }

  private func removeRecording() {
    if let url = recording.url { try? FileManager.default.removeItem(at: url) }
    recording = RecordingFile()
  }
}

/// The core log the extension keeps, already redacted, at the level chosen here.
struct LogsView: View {
  @Environment(IOSAppModel.self) private var model
  @State private var level = "warning"
  @State private var loaded = false
  @State private var lines: [LogLine] = []
  @State private var after: Int64 = 0
  static func pollKey(level: String, connected: Bool) -> String { "\(level)|\(connected)" }
  static func shouldPoll(level: String) -> Bool { level != "none" }
  private static let names = ["none": String(localized: "Off"), "error": String(localized: "Error"), "warning": String(localized: "Warning"), "info": String(localized: "Info"), "debug": String(localized: "Debug")]

  var body: some View {
    AppList {
      Section {
        Picker("Level", selection: $level) {
          ForEach(IOSAppModel.logLevels, id: \.self) { Text(Self.names[$0] ?? $0).tag($0) }
        }
        .onChange(of: level) { _, value in
          guard loaded, value != model.logLevel else { return }
          do { try model.setLogLevel(value) } catch { model.show(error) }
        }
      } footer: { Text("Keys, addresses, host names and user names are hidden before a line is kept.") }
      Section {
        if level == "none" {
          Text("Logging is off. Choose a level to record the core log.").foregroundStyle(AppPalette.secondary)
        } else if lines.isEmpty {
          Text("No log lines yet. The core records them while it runs.").foregroundStyle(AppPalette.secondary)
        }
        ForEach(lines.reversed()) { line in
          VStack(alignment: .leading, spacing: 2) {
            Text("\(line.time.formatted(date: .omitted, time: .standard)) \(line.level.uppercased())")
              .font(.caption).foregroundStyle(AppPalette.secondary)
            Text(line.text).font(.caption.monospaced()).textSelection(.enabled)
          }
        }
      } header: { if !lines.isEmpty { Text("Newest first") } }
    }
    .navigationTitle("Logs").navigationBarTitleDisplayMode(.inline)
    .toolbar {
      ToolbarItem(placement: .primaryAction) {
        ShareLink(item: shared) { Label("Share", systemImage: "square.and.arrow.up") }.appToolbarIcon().disabled(lines.isEmpty)
      }
    }
    .task(id: Self.pollKey(level: level, connected: model.vpn.connected)) {
      if !loaded {
        let saved = model.logLevel
        loaded = true
        if level != saved {
          level = saved
          return
        }
      }
      await refresh()
      guard Self.shouldPoll(level: level) else { return }
      while !Task.isCancelled {
        try? await Task.sleep(for: .seconds(1))
        guard !Task.isCancelled else { break }
        await refresh()
      }
    }
  }

  private var shared: String {
    (["Elarni log, level \(level)"] + lines.map { "\($0.time.ISO8601Format()) \($0.level.uppercased()) \($0.text)" })
      .joined(separator: "\n")
  }

  private func refresh() async {
    guard var result = await model.readLogs(after: after) else { return }
    // A restarted extension numbers its lines from one again.
    // shortcut: a new extension that logs past this view's last line between two polls goes unnoticed; add an instance ID to the reply if that matters.
    if ((result["last"] as? NSNumber)?.int64Value ?? 0) < after {
      lines = []
      after = 0
      guard let fresh = await model.readLogs(after: 0) else { return }
      result = fresh
    }
    lines = Array((lines + (result["entries"] as? [[String: Any]] ?? []).compactMap(LogLine.init)).suffix(1000))
    after = lines.last?.id ?? after
  }
}

struct LogLine: Identifiable {
  let id: Int64
  let time: Date
  let level: String
  let text: String

  init?(_ raw: [String: Any]) {
    guard let seq = (raw["seq"] as? NSNumber)?.int64Value, let time = (raw["time"] as? NSNumber)?.doubleValue,
          let level = raw["level"] as? String, let text = raw["text"] as? String else { return nil }
    id = seq
    self.time = Date(timeIntervalSince1970: time / 1000)
    self.level = level
    self.text = IOSAppModel.sanitizeLogText(text)
  }
}

/// One routed connection row enriched strictly from its dispatch-time `policyRevision`.
struct RecentConnectionRow: Identifiable, Equatable {
  let id: UInt64
  let seq: UInt64
  let time: Date?
  let network: String
  let host: String
  let port: Int
  let kind: String
  let policyRevision: UInt64?
  let policyTargetLabel: String?
  let policyRuleLabel: String?
  let policyLabelUnavailable: Bool

  init?(_ raw: [String: Any]) {
    guard let seq = PolicyLiveSnapshot.strictUInt64(raw["seq"]) else { return nil }
    let key = PolicyLiveSnapshot.strictUInt64(raw["key"]) ?? seq
    self.id = key
    self.seq = seq
    if let ms = (raw["time"] as? NSNumber)?.doubleValue, ms > 0 {
      self.time = Date(timeIntervalSince1970: ms / 1000)
    } else {
      self.time = nil
    }
    self.network = (raw["network"] as? String ?? "").uppercased()
    self.host = raw["host"] as? String ?? ""
    self.port = (raw["port"] as? NSNumber)?.intValue ?? 0
    self.kind = raw["kind"] as? String ?? ""
    self.policyRevision = PolicyLiveSnapshot.strictUInt64(raw["policyRevision"])
    self.policyLabelUnavailable = raw["policyLabelUnavailable"] as? Bool == true
    // Strictly honor dispatch-time unavailability; never reconstruct from a newer catalog.
    if self.policyLabelUnavailable {
      self.policyTargetLabel = nil
      self.policyRuleLabel = nil
    } else {
      self.policyTargetLabel = raw["policyTargetLabel"] as? String
      self.policyRuleLabel = raw["policyRuleLabel"] as? String
    }
  }

  var destinationText: String {
    if host.isEmpty { return port > 0 ? ":\(port)" : String(localized: "Connection") }
    return port > 0 ? "\(host):\(port)" : host
  }

  var exitLabel: String {
    if policyLabelUnavailable { return String(localized: "Unavailable") }
    if let label = policyTargetLabel, !label.isEmpty { return label }
    switch kind {
    case "block": return RoutingWords.action(.block)
    case "direct": return RoutingWords.action(.direct)
    case "proxy": return RoutingWords.action(.proxy)
    case "dns": return "DNS"
    default: return String(localized: "Unavailable")
    }
  }

  var exitColors: (background: Color, foreground: Color) {
    if policyLabelUnavailable { return RoutingColors.caution }
    if let label = policyTargetLabel, !label.isEmpty { return RoutingColors.tag(.proxy) }
    switch kind {
    case "block": return RoutingColors.tag(.block)
    case "direct": return RoutingColors.tag(.direct)
    case "proxy": return RoutingColors.tag(.proxy)
    default: return (background: AppPalette.field, foreground: AppPalette.secondary)
    }
  }
}

/// On-device view of recent routed connection exits; never included in Share sheets or exported diagnostics.
struct RecentConnectionsView: View {
  @Environment(IOSAppModel.self) private var model
  @State private var epoch: Int64 = 0
  @State private var after: UInt64 = 0
  @State private var rows: [RecentConnectionRow] = []

  var body: some View {
    AppList {
      if !model.vpn.connected {
        Section {
          Text("Shown while the VPN is connected.").foregroundStyle(AppPalette.secondary)
        }
      } else if rows.isEmpty {
        Section {
          Text("No recent connections yet.").foregroundStyle(AppPalette.secondary)
        }
      } else {
        Section {
          ForEach(rows.reversed()) { row in
            VStack(alignment: .leading, spacing: 4) {
              HStack(spacing: 8) {
                Text(row.destinationText).font(.footnote.monospaced()).lineLimit(1).truncationMode(.middle)
                Spacer(minLength: 4)
                RoutingPill(text: row.exitLabel, colors: row.exitColors)
              }
              HStack(spacing: 6) {
                if !row.network.isEmpty { Text(row.network) }
                if let rule = row.policyRuleLabel, !rule.isEmpty { Text(rule) }
                if let time = row.time { Text(time.formatted(date: .omitted, time: .standard)) }
              }
              .font(.caption2).foregroundStyle(AppPalette.secondary)
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("support.connection.\(row.id)")
          }
        } header: { Text("Newest first") } footer: {
          Text("Historical exits keep the server and group names from when each connection started and are never exported.")
        }
      }
    }
    .navigationTitle("Recent connections").navigationBarTitleDisplayMode(.inline)
    .task(id: model.vpn.connected) {
      guard model.vpn.connected else { epoch = 0; after = 0; rows = []; return }
      while !Task.isCancelled && model.vpn.connected {
        await refresh()
        try? await Task.sleep(for: .seconds(1))
      }
    }
  }

  private func refresh() async {
    guard let reply = try? await model.readConnections(epoch: epoch, after: after) else { return }
    let nextEpoch = (reply["epoch"] as? NSNumber)?.int64Value ?? 0
    if nextEpoch != epoch {
      epoch = nextEpoch
      after = 0
      rows = []
    }
    let nextSeq = PolicyLiveSnapshot.strictUInt64(reply["seq"]) ?? after
    let incoming = (reply["connections"] as? [[String: Any]] ?? []).compactMap(RecentConnectionRow.init)
    if !incoming.isEmpty {
      var byID = Dictionary(uniqueKeysWithValues: rows.map { ($0.id, $0) })
      for row in incoming { byID[row.id] = row }
      rows = Array(byID.values.sorted { $0.seq < $1.seq }.suffix(500))
    }
    after = max(after, nextSeq)
  }
}

struct SystemInformationView: View {
  struct NetworkInfoRow: Identifiable, Equatable {
    let id: String
    let label: String
    let value: String
  }

  static func networkInfoLabel(_ key: String) -> String {
    switch key {
    case "Status": String(localized: "Status")
    case "Interfaces": String(localized: "Interfaces")
    case "Gateways": String(localized: "Gateways")
    case "IPv4": "IPv4"
    case "IPv6": "IPv6"
    case "Constrained": String(localized: "Constrained")
    case "Expensive": String(localized: "Expensive")
    default: String(localized: String.LocalizationValue(key))
    }
  }

  static func sortedNetworkInfo(_ info: [String: String], label: (String) -> String = networkInfoLabel) -> [NetworkInfoRow] {
    info.map { NetworkInfoRow(id: $0.key, label: label($0.key), value: $0.value) }
      .sorted {
        let compared = $0.label.localizedStandardCompare($1.label)
        return compared == .orderedSame ? $0.id < $1.id : compared == .orderedAscending
      }
  }

  @Environment(IOSAppModel.self) private var model
  @State private var diagnostics: SharedText?
  var body: some View {
    AppList {
      Section("Device") {
        LabeledContent("Operating system", value: ProcessInfo.processInfo.operatingSystemVersionString)
        LabeledContent("Model", value: UIDevice.current.model)
        LabeledContent("App architecture", value: "arm64")
        LabeledContent("CPU count", value: ProcessInfo.processInfo.processorCount.formatted())
        LabeledContent("Active CPUs", value: ProcessInfo.processInfo.activeProcessorCount.formatted())
        LabeledContent("Physical memory", value: ByteCountFormatter.string(fromByteCount: Int64(ProcessInfo.processInfo.physicalMemory), countStyle: .binary))
        LabeledContent("Low Power Mode", value: ProcessInfo.processInfo.isLowPowerModeEnabled ? String(localized: "On") : String(localized: "Off"))
#if targetEnvironment(simulator)
        Text("Running in Simulator. VPN traffic and device permissions require a signed iPhone build.").foregroundStyle(AppPalette.secondary)
#endif
      }
      Section("Current network path") {
        ForEach(Self.sortedNetworkInfo(model.networkInfo)) { row in LabeledContent(row.label, value: row.value) }
      }
      Section {
        NavigationLink("Troubleshooting") { TroubleshootingView() }
        NavigationLink("Logs") { LogsView() }
        AppActionRow("Export diagnostics", systemImage: "square.and.arrow.up") { do { diagnostics = SharedText(title: String(localized: "Diagnostics"), text: try model.diagnostics()) } catch { model.show(error) } }
      }
      Section {
        NavigationLink("Licenses and notices") { LicensesView() }
        LabeledContent("Version", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "")
        LabeledContent("Xray core", value: NativeAPI.xrayVersion)
      }
    }.navigationTitle("System info").navigationBarTitleDisplayMode(.inline)
      .sheet(item: $diagnostics) { ShareView(item: $0) }
  }
}

struct RouteTableView: View {
  @Environment(IOSAppModel.self) private var model
  var body: some View {
    AppList {
      Section("Configured included routes") {
        if model.settings.includedRoutes.isEmpty { Text("None").foregroundStyle(AppPalette.secondary) }
        ForEach(model.settings.includedRoutes, id: \.self) { route($0) }
      }
      Section("Configured excluded routes") {
        if model.settings.excludedRoutes.isEmpty { Text("None").foregroundStyle(AppPalette.secondary) }
        ForEach(model.settings.excludedRoutes, id: \.self) { route($0) }
      }
      Section { Text("iOS has no supported system routing-table API. These are Elarni’s configured networks.").font(.footnote).foregroundStyle(AppPalette.secondary) }
    }.navigationTitle("Route table").navigationBarTitleDisplayMode(.inline)
  }

  // VoiceOver skips the slash of "0.0.0.0/0", so it hears the prefix length in words.
  private func route(_ cidr: String) -> some View {
    let parts = cidr.split(separator: "/", maxSplits: 1).map(String.init)
    return Text(cidr).font(.body.monospaced())
      .accessibilityLabel(parts.count == 2 ? String(localized: "\(parts[0]), prefix length \(parts[1])") : cidr)
  }
}

struct ShortcutsView: View {
  static func actionTitle(_ action: String) -> String {
    switch action {
    case "connect": String(localized: "Connect")
    case "disconnect": String(localized: "Disconnect")
    case "toggle": String(localized: "Toggle")
    case "status": String(localized: "Status")
    default: action.capitalized
    }
  }
  @State private var copied: String?
  var body: some View {
    AppList {
      Section {
        Text("In Shortcuts, add a URL action with one of these links, then Open URLs.")
        ForEach(["connect", "disconnect", "toggle", "status"], id: \.self) { action in
          Button {
            UIPasteboard.general.string = "elarni://\(action)"; copied = action
          } label: {
            LabeledContent {
              Text(copied == action ? String(localized: "Copied") : "elarni://\(action)").font(.caption.monospaced())
            } label: { Label(Self.actionTitle(action), systemImage: "doc.on.doc") }
          }.appActionTint()
        }
      } footer: { Text("Disconnect also turns off On Demand reconnects. Imported subscriptions still ask for approval.") }
    }.navigationTitle("Shortcuts").navigationBarTitleDisplayMode(.inline)
  }
}

/// Shown once before first use (App Review 5.4): what Elarni sends, and to whom.
struct PrivacyNoticeView: View {
  @Environment(IOSAppModel.self) private var model
  static let policyURL = URL(string: "https://elarni.app/privacy/")!
  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 20) {
        Image(systemName: "hand.raised").font(.system(size: 40)).foregroundStyle(appTint(model.preferences.accent))
          .accessibilityHidden(true)
        Text("Your data").font(.largeTitle.bold()).accessibilityIdentifier("privacy.title")
        point("person.crop.circle.badge.xmark", "Elarni has no account, analytics or ads. The developer receives no data from the app.")
        point("server.rack", "Your traffic goes through the servers you add, or directly where your routing says so. Server operators can see what passes through them, as with any VPN or proxy.")
        point("tray.full", "Updating a subscription or opening its details sends its provider the app version, the device’s system and a device ID made for that provider alone. Providers use it to limit devices.")
        point("speedometer", "Connection checks open test pages at Google (gstatic.com) and Cloudflare, through your server unless your routing sends them directly.")
        point("iphone", "Servers, subscriptions and settings stay on this device.")
        Link("Privacy policy", destination: Self.policyURL).font(.body.weight(.medium))
          .foregroundStyle(appTint(model.preferences.accent)).accessibilityIdentifier("privacy.policy")
      }
      .padding(24).frame(maxWidth: 560, alignment: .leading).frame(maxWidth: .infinity)
    }
    .safeAreaInset(edge: .bottom) {
      Button { model.acceptPrivacyNotice() } label: {
        Text("Continue").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 14)
      }
      .buttonStyle(AppPrimaryButtonStyle()).frame(maxWidth: 560).padding(.horizontal, 24).padding(.vertical, 12)
      .accessibilityIdentifier("privacy.continue")
      // The page's own color, so the text scrolls out of sight under the button.
      .frame(maxWidth: .infinity).background(AppPalette.inset.ignoresSafeArea())
    }
    .background(AppPalette.inset.ignoresSafeArea())
    .foregroundStyle(AppPalette.text)
    .tint(appTint(model.preferences.accent))
  }
  private func point(_ systemImage: String, _ text: LocalizedStringKey) -> some View {
    HStack(alignment: .top, spacing: 14) {
      Image(systemName: systemImage).font(.title3).foregroundStyle(AppPalette.secondary).frame(width: 28).accessibilityHidden(true)
      Text(text).fixedSize(horizontal: false, vertical: true)
    }
  }
}
