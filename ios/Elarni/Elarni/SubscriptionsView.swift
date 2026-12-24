import SwiftUI

struct SubscriptionsView: View {
  @Environment(IOSAppModel.self) private var model
  var enterURL: () -> Void = {}
  var newServer: () -> Void = {}
  var body: some View {
    AppList {
      if model.subscriptions.isEmpty {
        AppEmptyState(title: "No subscriptions", systemImage: "rectangle.stack", message: "Import a provider link or local server configuration.")
        Button("Enter subscription URL", systemImage: "link", action: enterURL).buttonStyle(.bordered)
          .frame(maxWidth: .infinity).disabled(!model.loaded || model.busy)
        Button("New server", systemImage: "plus", action: newServer).buttonStyle(.bordered)
          .frame(maxWidth: .infinity).disabled(!model.loaded || model.busy)
      }
      ForEach(ordered) { source in
        NavigationLink { SubscriptionDetailView(sourceID: source.id) } label: {
          HStack(alignment: .top, spacing: 12) {
            Image(systemName: source.local ? "folder" : "checkmark.shield").font(.title3).foregroundStyle(AppPalette.secondary).frame(width: 24).padding(.top, 2)
            VStack(alignment: .leading, spacing: 8) {
              HStack { Text(source.name).font(.headline); if model.preferences.pinned.contains(source.id) { Image(systemName: "pin.fill").font(.caption).foregroundStyle(AppPalette.secondary) } }
              let count = String(localized: "\(source.nodes.count) servers")
              // A working provider shows only its server count; one that needs attention says why.
              Group {
                if source.local { Text("\(count) · Local group") }
                else if source.attention.needed { Text("\(count) · \(Text(source.statusText).fontWeight(.medium).foregroundStyle(source.attention.severe ? AppPalette.danger : AppPalette.warning))") }
                else { Text(count) }
              }.font(.subheadline).foregroundStyle(AppPalette.secondary)
              ProviderNoticeLines(notices: source.notices)
              if !source.local { QuotaView(source: source) }
            }
          }.padding(.vertical, 6)
        }.subscriptionMenu(source)
      }
    }.navigationTitle("Subscriptions")
    .refreshable { await model.refreshAll() }
  }
  private var ordered: [ServerSubscription] {
    model.subscriptions.sorted { model.preferences.pinned.contains($0.id) && !model.preferences.pinned.contains($1.id) }
  }
}

struct SubscriptionDetailView: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  @Environment(\.openURL) private var openURL
  @Environment(\.scenePhase) private var scenePhase
  let sourceID: String
  var onDeviceIDLoaded: ((String?, @escaping () -> Void) -> Void)? = nil
  @State private var renaming = false
  @State private var name = ""
  @State private var deleting = false
  @State private var deleteSubRevision: UInt64 = 0
  @State private var deleteSubImpact: (snapshot: PolicyEditingSnapshot, impact: PolicyImpactPreview, source: ServerSubscription)?
  @State private var share: SharedText?
  @State private var pickingShare = false
  @State private var search = ""
  @State private var showingHidden = false
  @State private var deviceID: String?
  @State private var deviceIDFailed = false
  @State private var deviceIDRetry = 0
  /// The provider's account page, asked when the details open and after each refresh, never stored (D-4).
  @State private var accountInfo: [String: Any]?
  @State private var resettingDevice = false
  @State private var selecting = false
  @State private var chosen = Set<String>()
  @State private var removingChosen = false
  @State private var removeChosenRevision: UInt64 = 0
  @State private var removeChosenImpact: (snapshot: PolicyEditingSnapshot, impact: PolicyImpactPreview, nodes: [ServerNode])?
  static func actionTitle(_ action: String) -> String {
    switch action {
    case "support": String(localized: "Support")
    case "account": String(localized: "Account")
    default: action.capitalized
    }
  }
  static func deviceIDTaskKey(sourceID: String, source: ServerSubscription?, version: Int = 0, retryCount: Int = 0) -> String {
    let presence = source.map { $0.local ? "local" : "remote" } ?? "missing"
    let format = source?.format ?? ""
    let host = (source?.raw["fetchOptions"] as? [String: Any])?["httpHost"] as? String ?? ""
    let lastRefresh = source?.lastRefresh?.timeIntervalSince1970.description ?? ""
    let revision = source?.raw["publishedRevision"] as? String ?? ""
    let salt = source?.raw["deviceSalt"] as? String ?? ""
    return [sourceID, presence, format, host, lastRefresh, revision, salt, "\(version)", "\(retryCount)"].joined(separator: "|")
  }
  private func copyDeviceID() {
    if let deviceID { UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: deviceID]], options: [.localOnly: true]) }
  }
  private var source: ServerSubscription? { model.subscriptions.first { $0.id == sourceID } }
  private var chosenCount: Int { source?.nodes.filter { chosen.contains($0.id) }.count ?? 0 }
  private func servers(_ count: Int) -> String { String(localized: "\(count) servers") }
  private func hasNotices(_ source: ServerSubscription) -> Bool {
    ["announcement", "directiveNotice", "dnsNotice", "bannerText"].contains { (source.metadata[$0] as? String)?.isEmpty == false } ||
      (source.metadata["skippedServers"] as? Int ?? 0) > 0
  }
  // Which interval schedules this subscription, as on desktop and Android.
  private func refreshes(_ source: ServerSubscription) -> (value: String, caption: String) {
    if let hours = (source.raw["fetchOptions"] as? [String: String])?["refreshHours"].flatMap(Int.init) { return (String(localized: "Every \(hours) h"), String(localized: "Your override")) }
    if let hours = source.metadata["updateIntervalHours"] as? Int, hours > 0 { return (String(localized: "Every \(hours) h"), String(localized: "Set by your provider")) }
    return (String(localized: "Every \(model.preferences.autoUpdateHours) h"), String(localized: "App setting"))
  }
  var body: some View {
    AppList {
      if let source {
        Section {
          LabeledContent("Servers", value: source.nodes.count.formatted())
          LabeledContent("Status", value: source.statusText)
          if let last = source.lastRefresh {
            LabeledContent("Updated") {
              TimelineView(.periodic(from: .now, by: 30)) { _ in
                Text(last, format: .relative(presentation: .numeric))
              }
            }
          }
          if let due = source.raw["nextRefreshAt"] as? Double { LabeledContent("Next refresh") { Text(Date(timeIntervalSince1970: due), style: .relative) } }
          if !source.local {
            let interval = refreshes(source)
            NavigationLink { SubscriptionFetchView(source: source) } label: {
              LabeledContent("Refreshes") {
                VStack(alignment: .trailing) { Text(interval.value); Text(interval.caption).font(.caption) }
              }
            }
          }
          if let error = source.refreshErrorText { Text(error).foregroundStyle(AppPalette.secondary) }
          if !source.local { QuotaView(source: source, fallbackUsage: accountInfo?["usage"] as? [String: Any]) }
        }
        // A file or pasted import has no provider, but its import can leave the same notices.
        if !source.local || hasNotices(source) { Section {
          ForEach([("announcement", String(localized: "Provider notice")), ("directiveNotice", String(localized: "Configuration notice")), ("dnsNotice", "DNS"), ("bannerText", String(localized: "Message"))], id: \.0) { key, title in
            if let text = source.metadata[key] as? String, !text.isEmpty { VStack(alignment: .leading, spacing: 4) { Text(title).font(.caption).foregroundStyle(AppPalette.secondary); Text(text) } }
          }
          if let moved = source.moved {
            let when = moved.at.formatted(.dateTime.day().month(.abbreviated).hour().minute())
            VStack(alignment: .leading, spacing: 4) { Text("Subscription address changed").font(.caption).foregroundStyle(AppPalette.secondary); Text("\(when): \(moved.from) → \(moved.to). Set by the provider.") }
          }
          if let skipped = source.metadata["skippedServers"] as? Int, skipped > 0 {
            let kinds = source.metadata["skippedKinds"] as? String ?? ""
            VStack(alignment: .leading, spacing: 4) { Text(String(localized: "Servers not added")).font(.caption).foregroundStyle(AppPalette.secondary); Text(String(localized: "\(skipped) (\(kinds)). Elarni does not support these servers; the rest were added.")) }
          }
          ForEach([("enabled", String(localized: "Account enabled")), ("online", String(localized: "Online"))], id: \.0) { key, title in
            if let value = accountInfo?[key] as? Bool { LabeledContent(title, value: value ? String(localized: "Yes") : String(localized: "No")) }
          }
          if !source.local {
            LabeledContent("Device ID") {
              VStack(alignment: .trailing) {
                Text(deviceID.map { "\($0.prefix(8))…\($0.suffix(4))" } ?? (deviceIDFailed ? String(localized: "Unavailable") : String(localized: "Loading"))).monospaced()
                if source.metadata["deviceRegistered"] as? Bool == true { Text("Registered · set by your provider").font(.caption) }
              }
            }
            HStack {
              Button("Copy", systemImage: "doc.on.doc", action: copyDeviceID).disabled(deviceID == nil)
              Spacer()
              Button("Reset device ID", role: .destructive) { resettingDevice = true }.foregroundStyle(AppPalette.danger).disabled(model.busy)
            }.buttonStyle(.borderless)
          }
          if source.metadata["routingEnabled"] as? Bool == false { LabeledContent("Provider routing", value: String(localized: "Disabled")) }
          if source.metadata["hideSettings"] as? Bool == true { Text("Your provider asks you to keep its settings. You can still change them.").font(.footnote).foregroundStyle(AppPalette.secondary) }
          ForEach(source.actions.filter { ["support", "account", "banner"].contains($0) }, id: \.self) { action in
            AppActionRow(action == "banner" ? source.metadata["bannerButtonText"] as? String ?? String(localized: "Open provider page") : Self.actionTitle(action), systemImage: "arrow.up.right") {
              do { openURL(try model.providerURL(source, action: action)) } catch { model.show(error) }
            }
          }
        } header: { Text(source.local ? "Import" : "Provider") } footer: {
          if !source.local { Text("Each provider gets its own device ID, made from a random key on this device.") }
        } }
        Section {
          RoutingAssignment(sourceID: source.id, local: source.local)
        } header: { Text("Routing") } footer: {
          if model.routingProfiles.first(where: { $0.id == model.assignments[source.id] })?.owner == source.id { Text("Set by your provider") }
        }
        Section {
          if !source.local {
            AppActionRow("Refresh", systemImage: "arrow.clockwise") {
              model.launch {
                defer { if deviceIDFailed { deviceIDRetry += 1 } }
                try await model.refresh(source.id)
              }
            }
            let formats = [("source", String(localized: "Original")), ("raw", String(localized: "Share links")), ("json", "Xray JSON"), ("clash", "Clash")]
              .filter { $0.0 == "source" || $0.0 == source.format || source.actions.contains($0.0) }
            Picker("Download format", selection: Binding(get: { source.format }, set: { value in model.launch { try await model.refresh(source.id, format: value) } })) {
              // As on Android: only formats the provider offers, and the one in use.
              ForEach(formats, id: \.0) { Text($0.1).tag($0.0) }
            }.disabled(formats.count <= 1)
            NavigationLink("Download options") { SubscriptionFetchView(source: source) }
          }
          Toggle("Pin", isOn: Binding(get: { model.preferences.pinned.contains(source.id) }, set: { value in
            var next = model.preferences; next.pinned.removeAll { $0 == source.id }; if value { next.pinned.append(source.id) }
            do { try model.savePreferences(next) } catch { model.show(error) }
          }))
          AppActionRow("Rename", systemImage: "pencil") { name = source.name; renaming = true }
          AppActionRow("Share", systemImage: "square.and.arrow.up") {
            // A local group has no subscription link; its servers are shared as links instead.
            if source.local { pickingShare = true; return }
            do { share = SharedText(title: source.name, text: try model.share(id: source.id, subscription: true)) } catch { model.show(error) }
          }
          AppActionRow(source.local ? String(localized: "Delete group") : String(localized: "Delete subscription"), systemImage: "trash", role: .destructive) {
            beginDeleteSubscription(source)
          }
        }.disabled(model.busy)
        Section {
          let visible = source.nodes.filter { $0.matches(search, provider: source.name) }
          if selecting {
            HStack {
              Text("\(chosenCount) selected").foregroundStyle(AppPalette.secondary)
              Spacer()
              Button("Cancel") { selecting = false; chosen = [] }.buttonStyle(.borderless).frame(minHeight: 44)
            }
            // A current test that failed to reach the server. The selected server stays, as the store requires.
            AppActionRow("Select unreachable", systemImage: "exclamationmark.circle") {
              let now = Date()
              chosen.formUnion(visible.filter { $0.id != model.selectedID && model.probes[$0.id]?.unreachable(for: $0, now: now) == true }.map(\.id))
            }
            AppActionRow(source.local ? String(localized: "Delete \(servers(chosenCount))") : String(localized: "Hide \(servers(chosenCount))"), systemImage: source.local ? "trash" : "eye.slash", role: .destructive) {
              beginRemoveChosen(source)
            }
              .disabled(model.busy || chosenCount == 0 || chosenCount >= source.nodes.count)
          } else if model.testingIDs.isEmpty {
            AppActionRow("Test servers", systemImage: "waveform.path.ecg") { model.testServers(visible) }.disabled(model.busy || model.vpn.active || visible.isEmpty)
            if source.nodes.count > 1 { AppActionRow("Select servers", systemImage: "checkmark.circle") { selecting = true; chosen = [] }.disabled(model.busy) }
          } else { AppActionRow("Cancel tests", systemImage: "xmark.circle", role: .cancel) { model.cancelTests() } }
          if visible.isEmpty {
            Text(source.nodes.isEmpty ? "No servers in this subscription." : "No matching servers.")
              .foregroundStyle(AppPalette.secondary)
          }
          ForEach(visible) { node in
            if selecting {
              Button {
                if chosen.remove(node.id) == nil { chosen.insert(node.id) }
              } label: {
                HStack(spacing: 12) {
                  SelectionMark(selected: chosen.contains(node.id)).font(.title3)
                  ServerRow(node: node, selected: model.selectedID == node.id)
                }
              }.buttonStyle(.plain).disabled(model.selectedID == node.id)
              .accessibilityAddTraits(chosen.contains(node.id) ? .isSelected : [])
              .accessibilityIdentifier("selectServer.\(node.name)")
            } else {
              NavigationLink { ServerDetailView(nodeID: node.id) } label: { ServerRow(node: node, selected: model.selectedID == node.id) }
            }
          }
          if !source.hiddenNodes.isEmpty {
            LabeledContent("Hidden servers · \(source.hiddenNodes.count)") { Button("Show again") { showingHidden = true }.appActionTint().disabled(model.busy) }
          }
        } header: { Text("Servers") } footer: { if model.vpn.active { Text("Disconnect to test these servers.") } }
      } else {
        AppEmptyState(title: "Subscription unavailable", systemImage: "rectangle.stack", message: "This subscription is no longer in your list.")
      }
    }
    .navigationTitle(source?.name ?? String(localized: "Subscription")).navigationBarTitleDisplayMode(.inline)
    // The ID belongs to the origin the downloads go to, and a refresh or another format can move it.
    .task(id: Self.deviceIDTaskKey(sourceID: sourceID, source: source, version: model.deviceIDVersions[sourceID, default: 0], retryCount: deviceIDRetry)) {
      deviceID = nil; deviceIDFailed = false
      if source?.local == false {
        do { deviceID = try model.deviceID(subscriptionID: sourceID) } catch { deviceIDFailed = true }
      }
      onDeviceIDLoaded?(deviceID, copyDeviceID)
    }
    .onChange(of: scenePhase) { _, phase in
      if phase == .active && deviceIDFailed { deviceIDRetry += 1 }
    }
    // Nothing shows while it loads or when the provider has no account page.
    .task(id: "\(sourceID)|\(source?.lastRefresh?.timeIntervalSince1970 ?? 0)") {
      accountInfo = nil
      if source?.local == false {
        accountInfo = await model.accountInfo(subscriptionID: sourceID)
        if deviceIDFailed { deviceIDRetry += 1 }
      }
    }
    .alert("Reset device ID for \(source?.name ?? "this subscription")?", isPresented: $resettingDevice) {
      Button("Reset", role: .destructive) {
        model.launch {
          try model.resetDeviceID(subscriptionID: sourceID)
          do { deviceID = try model.deviceID(subscriptionID: sourceID); deviceIDFailed = false }
          catch { deviceID = nil; deviceIDFailed = true; throw error }
        }
      }
      Button("Cancel", role: .cancel) {}
    } message: {
      let name = source?.name ?? String(localized: "The provider")
      Text("\(name) will see this device as new. If it limits devices, the new ID needs a free slot, and the old one may hold a slot until \(name) removes it. Your other subscriptions keep their IDs.")
    }
    .searchable(text: $search, prompt: "Search servers")
    .alert(source?.local == true ? String(localized: "Rename group") : String(localized: "Rename subscription"), isPresented: $renaming) {
      TextField("Name", text: $name)
      Button("Save") { if let source { model.launch { try model.rename(source, name: name) } } }
      Button("Cancel", role: .cancel) {}
    }
    .confirmationDialog(source?.local == true ? String(localized: "Delete \(servers(chosenCount))?") : String(localized: "Hide \(servers(chosenCount))?"), isPresented: $removingChosen, titleVisibility: .visible) {
      Button(source?.local == true ? String(localized: "Delete") : String(localized: "Hide"), role: .destructive) {
        guard let source else { return }
        let values = source.nodes.filter { chosen.contains($0.id) }
        let expected = removeChosenRevision
        model.launch { try await model.deleteNodesWithResolution(values, expectedRevision: expected, resolution: nil); selecting = false; chosen = [] }
      }
    } message: {
      Text(source?.local == true ? String(localized: "They are removed from \(source?.name ?? String(localized: "this group")).") : String(localized: "They stay hidden after refreshes. Show them again from Hidden servers."))
    }
    .confirmationDialog("Hidden servers", isPresented: $showingHidden, titleVisibility: .visible) {
      ForEach(source?.hiddenNodes ?? []) { hidden in Button(hidden.name) { model.launch { try model.showNode(id: hidden.id) } } }
    } message: { Text("Choose a server to show again.") }
    .confirmationDialog(source?.local == true ? String(localized: "Delete this group and its servers?") : String(localized: "Delete this subscription and its servers?"), isPresented: $deleting, titleVisibility: .visible) {
      Button(source?.local == true ? String(localized: "Delete group") : String(localized: "Delete subscription"), role: .destructive) {
        if let source {
          let expected = deleteSubRevision
          model.launch { try await model.deleteSubscriptionWithResolution(source, expectedRevision: expected, resolution: nil); dismiss() }
        }
      }
    } message: { Text(source?.local == true ? String(localized: "If it contains the selected server, the VPN will disconnect.") : String(localized: "If it contains the selected server, the VPN will disconnect. Provider routing owned by this subscription is removed too.")) }
    .sheet(isPresented: Binding(get: { deleteSubImpact != nil }, set: { if !$0 { deleteSubImpact = nil } })) {
      if let pending = deleteSubImpact {
        let excluded = Set(pending.source.nodes.map { PolicyServerRef(subscriptionId: pending.source.id, nodeId: $0.id) })
        PolicyImpactSheet(
          title: String(localized: "Delete \(pending.source.name)?"),
          subjectDescription: String(localized: "Servers in this subscription are used by the routing rules or server groups below."),
          impact: pending.impact,
          snapshot: pending.snapshot,
          excludedServers: excluded,
          excludedGroupIDs: [],
          allowGroupTargetReplacement: false
        ) { expectedRevision, resolution in
          try await model.deleteSubscriptionWithResolution(pending.source, expectedRevision: expectedRevision, resolution: resolution)
          deleteSubImpact = nil
          dismiss()
        } reloadImpact: {
          let fresh = model.policyEditingSnapshot()
          return (fresh, try model.previewPolicyImpact(mutations: [.removeSubscription(pending.source.id)]))
        }
      }
    }
    .sheet(isPresented: Binding(get: { removeChosenImpact != nil }, set: { if !$0 { removeChosenImpact = nil } })) {
      if let pending = removeChosenImpact {
        let excluded = Set(pending.nodes.map { PolicyServerRef(subscriptionId: $0.subscriptionID, nodeId: $0.id) })
        let isLocal = source?.local == true
        PolicyImpactSheet(
          title: isLocal ? String(localized: "Delete \(servers(pending.nodes.count))?") : String(localized: "Hide \(servers(pending.nodes.count))?"),
          subjectDescription: String(localized: "One or more selected servers are used by the routing rules or server groups below."),
          impact: pending.impact,
          snapshot: pending.snapshot,
          excludedServers: excluded,
          excludedGroupIDs: [],
          allowGroupTargetReplacement: false
        ) { expectedRevision, resolution in
          try await model.deleteNodesWithResolution(pending.nodes, expectedRevision: expectedRevision, resolution: resolution)
          removeChosenImpact = nil
          selecting = false
          chosen = []
        } reloadImpact: {
          let fresh = model.policyEditingSnapshot()
          let mutations: [PolicyCatalogMutation] = pending.nodes.map { node in
            let ref = PolicyServerRef(subscriptionId: node.subscriptionID, nodeId: node.id)
            return isLocal ? .deleteServer(ref) : .hideServer(ref)
          }
          return (fresh, try model.previewPolicyImpact(mutations: mutations))
        }
      }
    }
    .sheet(item: $share) { ShareView(item: $0) }
    .sheet(isPresented: $pickingShare) { if let source { ShareServersView(source: source) } }
  }

  private func beginDeleteSubscription(_ source: ServerSubscription) {
    let snap = model.policyEditingSnapshot()
    do {
      let impact = try model.previewPolicyImpact(mutations: [.removeSubscription(source.id)])
      if impact.hasImpact {
        deleteSubImpact = (snap, impact, source)
      } else {
        deleteSubRevision = impact.revision
        deleting = true
      }
    } catch {
      model.show(error)
    }
  }

  private func beginRemoveChosen(_ source: ServerSubscription) {
    let values = source.nodes.filter { chosen.contains($0.id) }
    guard !values.isEmpty else { return }
    let snap = model.policyEditingSnapshot()
    let mutations: [PolicyCatalogMutation] = values.map { node in
      let ref = PolicyServerRef(subscriptionId: node.subscriptionID, nodeId: node.id)
      return source.local ? .deleteServer(ref) : .hideServer(ref)
    }
    do {
      let impact = try model.previewPolicyImpact(mutations: mutations)
      if impact.hasImpact {
        removeChosenImpact = (snap, impact, values)
      } else {
        removeChosenRevision = impact.revision
        removingChosen = true
      }
    } catch {
      model.show(error)
    }
  }
}

/// Touch and hold on a subscription, on Subscriptions and on Home: the actions of its page.
private struct SubscriptionMenu: ViewModifier {
  @Environment(IOSAppModel.self) private var model
  let source: ServerSubscription
  @State private var renaming = false
  @State private var name = ""
  @State private var deleting = false
  @State private var deleteRevision: UInt64 = 0
  @State private var deleteImpact: (snapshot: PolicyEditingSnapshot, impact: PolicyImpactPreview)?
  @State private var share: SharedText?
  @State private var pickingShare = false
  func body(content: Content) -> some View {
    let pinned = model.preferences.pinned.contains(source.id)
    content
      .contextMenu {
        Group {
          if !source.local { Button("Refresh", systemImage: "arrow.clockwise") { model.launch { try await model.refresh(source.id) } } }
          Button(pinned ? String(localized: "Unpin") : String(localized: "Pin"), systemImage: pinned ? "pin.slash" : "pin") {
            var next = model.preferences; next.pinned.removeAll { $0 == source.id }; if !pinned { next.pinned.append(source.id) }
            do { try model.savePreferences(next) } catch { model.show(error) }
          }
          Button("Rename", systemImage: "pencil") { name = source.name; renaming = true }
          Button("Share", systemImage: "square.and.arrow.up") {
            // A local group has no subscription link; its servers are shared as links instead.
            if source.local { pickingShare = true; return }
            do { share = SharedText(title: source.name, text: try model.share(id: source.id, subscription: true)) } catch { model.show(error) }
          }
          Button(source.local ? String(localized: "Delete group") : String(localized: "Delete subscription"), systemImage: "trash", role: .destructive) {
            let snap = model.policyEditingSnapshot()
            do {
              let impact = try model.previewPolicyImpact(mutations: [.removeSubscription(source.id)])
              if impact.hasImpact { deleteImpact = (snap, impact) }
              else { deleteRevision = impact.revision; deleting = true }
            } catch { model.show(error) }
          }.foregroundStyle(AppPalette.danger)
        }.disabled(model.busy)
      }
      .alert(source.local ? String(localized: "Rename group") : String(localized: "Rename subscription"), isPresented: $renaming) {
        TextField("Name", text: $name)
        Button("Save") { model.launch { try model.rename(source, name: name) } }
        Button("Cancel", role: .cancel) {}
      }
      .confirmationDialog(source.local ? String(localized: "Delete this group and its servers?") : String(localized: "Delete this subscription and its servers?"), isPresented: $deleting, titleVisibility: .visible) {
        Button(source.local ? String(localized: "Delete group") : String(localized: "Delete subscription"), role: .destructive) {
          let expected = deleteRevision
          model.launch { try await model.deleteSubscriptionWithResolution(source, expectedRevision: expected, resolution: nil) }
        }
      } message: { Text(source.local ? String(localized: "If it contains the selected server, the VPN will disconnect.") : String(localized: "If it contains the selected server, the VPN will disconnect. Provider routing owned by this subscription is removed too.")) }
      .sheet(isPresented: Binding(get: { deleteImpact != nil }, set: { if !$0 { deleteImpact = nil } })) {
        if let pending = deleteImpact {
          let excluded = Set(source.nodes.map { PolicyServerRef(subscriptionId: source.id, nodeId: $0.id) })
          PolicyImpactSheet(
            title: String(localized: "Delete \(source.name)?"),
            subjectDescription: String(localized: "Servers in this subscription are used by the routing rules or server groups below."),
            impact: pending.impact,
            snapshot: pending.snapshot,
            excludedServers: excluded,
            excludedGroupIDs: [],
            allowGroupTargetReplacement: false
          ) { expectedRevision, resolution in
            try await model.deleteSubscriptionWithResolution(source, expectedRevision: expectedRevision, resolution: resolution)
            deleteImpact = nil
          } reloadImpact: {
            let fresh = model.policyEditingSnapshot()
            return (fresh, try model.previewPolicyImpact(mutations: [.removeSubscription(source.id)]))
          }
        }
      }
      .sheet(item: $share) { ShareView(item: $0) }
      .sheet(isPresented: $pickingShare) { ShareServersView(source: source) }
  }
}

extension View {
  func subscriptionMenu(_ source: ServerSubscription) -> some View { modifier(SubscriptionMenu(source: source)) }
}

/// Picks servers of a local group to share as links.
struct ShareServersView: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  let source: ServerSubscription
  @State private var chosen = Set<String>()
  @State private var linkable = Set<String>()
  @State private var share: SharedText?
  var body: some View {
    NavigationStack {
      AppList {
        Section {
          let shareable = source.nodes.filter { linkable.contains($0.id) }
          if shareable.isEmpty {
            Text("No shareable servers in this group.").foregroundStyle(AppPalette.secondary)
          }
          ForEach(shareable) { node in
            Button {
              if chosen.remove(node.id) == nil { chosen.insert(node.id) }
            } label: {
              HStack(spacing: 12) {
                SelectionMark(selected: chosen.contains(node.id)).font(.title3)
                Text(node.name).foregroundStyle(AppPalette.text)
                Spacer()
                Text(node.protocolName.uppercased()).font(.caption).foregroundStyle(AppPalette.secondary)
              }.frame(minHeight: 44).contentShape(.rect)
            }.buttonStyle(.plain)
            .accessibilityAddTraits(chosen.contains(node.id) ? .isSelected : [])
            .accessibilityIdentifier("shareServer.\(node.name)")
          }
        } footer: {
          Text(String(localized: "Local groups have no subscription link. Choose the servers to share as links.")
            + (linkable.count < source.nodes.count ? String(localized: " Profiles with several outbounds are shared from their own page.") : ""))
        }
      }
      .navigationTitle("Share servers").navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
        ToolbarItem(placement: .confirmationAction) {
          Button(chosen.count == 1 ? String(localized: "Share 1 link") : String(localized: "Share \(chosen.count) links")) {
            do { share = SharedText(title: source.name, text: try model.shareLinks(source, nodeIDs: Array(chosen))) } catch { model.show(error) }
          }.appConfirmButton().disabled(chosen.isEmpty)
        }
      }
      .onAppear { linkable = model.linkableNodeIDs(source) }
      .sheet(item: $share) { ShareView(item: $0) }
      .appErrors()
    }
  }
}

struct SubscriptionFetchDraft: Equatable {
  var ownRefresh = false
  var hosts = "", refresh = "", agent = "", address = "", httpHost = "", length = "", interval = ""

  init(ownRefresh: Bool = false, hosts: String = "", refresh: String = "", agent: String = "", address: String = "", httpHost: String = "", length: String = "", interval: String = "") {
    self.ownRefresh = ownRefresh; self.hosts = hosts; self.refresh = refresh
    self.agent = agent; self.address = address; self.httpHost = httpHost; self.length = length; self.interval = interval
  }

  init(source: ServerSubscription) {
    let options = source.raw["fetchOptions"] as? [String: String] ?? [:]
    let refresh = options["refreshHours"] ?? ""
    self.init(
      ownRefresh: !refresh.isEmpty,
      hosts: (source.raw["fallbackHosts"] as? [String] ?? []).joined(separator: "\n"),
      refresh: refresh, agent: options["userAgent"] ?? "", address: options["connectAddress"] ?? "",
      httpHost: options["httpHost"] ?? "", length: options["fragmentLength"] ?? "", interval: options["fragmentInterval"] ?? ""
    )
  }

  var valid: Bool {
    !ownRefresh || refresh.range(of: "^([1-9]|[1-9][0-9]|1[0-5][0-9]|16[0-8])$", options: .regularExpression) != nil
  }

  var advancedCount: Int { [agent, address, httpHost, length, interval].filter { !$0.isEmpty }.count }

  var options: [String: Any] {
    var result: [String: Any] = ["fallbackHosts": lines(hosts)]
    if ownRefresh, !refresh.isEmpty { result["refreshHours"] = refresh }
    for (key, value) in [("userAgent", agent), ("connectAddress", address), ("httpHost", httpHost), ("fragmentLength", length), ("fragmentInterval", interval)] where !value.isEmpty {
      result[key] = value
    }
    return result
  }
}

struct SubscriptionFetchView: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  let source: ServerSubscription
  @State private var draft: SubscriptionFetchDraft
  @State private var advancedOpen: Bool
  // What the page opened with, moved along by each save: leaving saves only when the page differs from it.
  @State private var opened: SubscriptionFetchDraft?
  private var dirty: Bool { opened != nil && draft != opened }
  init(source: ServerSubscription) {
    self.source = source
    let initial = SubscriptionFetchDraft(source: source)
    _draft = State(initialValue: initial)
    _advancedOpen = State(initialValue: initial.advancedCount > 0)
  }
  var body: some View {
    let providerHours = (source.metadata["updateIntervalHours"] as? Int).flatMap { $0 > 0 ? $0 : nil }
    AppForm {
      Section("Refreshes") {
        choiceRow(providerHours != nil ? "Provider's schedule" : "App's schedule",
                  subtitle: String(localized: "Every \(providerHours ?? model.preferences.autoUpdateHours) h"),
                  selected: !draft.ownRefresh) { draft.ownRefresh = false }
        choiceRow("My own", selected: draft.ownRefresh) { draft.ownRefresh = true }
        if draft.ownRefresh {
          LabeledContent("Hours") {
            TextField("Hours", text: $draft.refresh, prompt: Text(verbatim: "1–168")).keyboardType(.numberPad).multilineTextAlignment(.trailing)
          }
        }
      }
      Section {
        ZStack(alignment: .topLeading) {
          TextEditor(text: $draft.hosts).font(.body.monospaced()).frame(minHeight: 100)
            .textInputAutocapitalization(.never).autocorrectionDisabled().accessibilityLabel("Fallback hosts")
          if draft.hosts.isEmpty {
            Text("One host per line").font(.body).foregroundStyle(AppPalette.secondary.opacity(0.6))
              .padding(.top, 8).padding(.leading, 5).allowsHitTesting(false).accessibilityHidden(true)
          }
        }
      } header: { Text("Fallback hosts") } footer: {
        Text("Tried when the main address fails. Your subscription token is sent to them.")
      }
      Section {
        DisclosureGroup(isExpanded: $advancedOpen) {
          fieldRow("User agent", prompt: "App default", text: $draft.agent)
          fieldRow("Connect address", prompt: "Same as the link", text: $draft.address)
          fieldRow("HTTP Host", prompt: "Same as the link", text: $draft.httpHost)
          fieldRow("Fragment length", prompt: "Off", text: $draft.length)
          fieldRow("Fragment interval", prompt: "Off", text: $draft.interval)
        } label: {
          HStack {
            VStack(alignment: .leading, spacing: 2) {
              Text("Advanced")
              Text("If downloads are blocked or filtered").font(.footnote).foregroundStyle(AppPalette.secondary)
            }
            Spacer()
            Text(draft.advancedCount == 0 ? String(localized: "None set") : String(localized: "\(draft.advancedCount) set"))
              .foregroundStyle(AppPalette.secondary)
          }
        }.accessibilityIdentifier("source-advanced")
        .textInputAutocapitalization(.never).autocorrectionDisabled()
      }
    }.onAppear { if opened == nil { opened = draft } }
    .draftPage("Download options", dirty: dirty, valid: draft.valid, canSave: draft.valid, cancel: { opened = draft; dismiss() }) { leaving in
      let sent = draft
      model.launch {
        try model.updateFetch(source.id, options: sent.options); opened = sent
        if sent.advancedCount > 0 { advancedOpen = true }
        if !leaving { dismiss() }
      }
    }
  }
  private func choiceRow(_ title: LocalizedStringKey, subtitle: String? = nil, selected: Bool, action: @escaping () -> Void) -> some View {
    Button(action: action) {
      HStack {
        VStack(alignment: .leading, spacing: 2) {
          Text(title).foregroundStyle(AppPalette.text)
          if let subtitle { Text(subtitle).font(.footnote).foregroundStyle(AppPalette.secondary) }
        }
        Spacer()
        if selected { Image(systemName: "checkmark").fontWeight(.semibold).foregroundStyle(appTint(model.preferences.accent)).accessibilityHidden(true) }
      }.contentShape(.rect)
    }.buttonStyle(.plain)
    .accessibilityAddTraits(selected ? .isSelected : [])
  }
  private func fieldRow(_ title: LocalizedStringKey, prompt: LocalizedStringKey, text: Binding<String>) -> some View {
    LabeledContent(title) { TextField(title, text: text, prompt: Text(prompt)).multilineTextAlignment(.trailing) }
  }
}

struct RoutingAssignment: View {
  @Environment(IOSAppModel.self) private var model
  let sourceID: String
  var local = false
  @State private var creating = false
  var body: some View {
    Picker("Routing profile", selection: Binding(get: { model.assignments[sourceID] ?? "" }, set: { value in
      model.launch { try await model.editRouting { _ = try $0.assign(subscriptionID: sourceID, profileID: value.isEmpty ? nil : value) } }
    })) {
      Text(local ? String(localized: "App default") : String(localized: "Provider defaults")).tag("")
      ForEach(model.routingProfiles) { Text($0.name).tag($0.id) }
    }.disabled(model.busy || model.routingProfiles.isEmpty)
      .newRoutingProfileAlert(isPresented: $creating)
    // Nothing to choose yet: New profile makes the first one, which the picker then offers.
    if model.routingProfiles.isEmpty {
      Button("New profile", systemImage: "plus") { creating = true }.disabled(model.busy)
        .accessibilityIdentifier("subscription.newRoutingProfile")
    }
  }
}

func lines(_ text: String) -> [String] {
  var seen = Set<String>()
  return text.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty && seen.insert($0).inserted }
}
