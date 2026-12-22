import SwiftUI

// RoutingView, the Routing tab, is in RoutingPage.swift.

struct RoutingDetailView: View {
  private static var destinations: [String: String] {
    ["block": String(localized: "Block"), "direct": String(localized: "Direct"), "proxy": String(localized: "Proxy"), "dns": String(localized: "Direct DNS")]
  }
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  let profileID: String
  @State private var editingSnapshot: PolicyEditingSnapshot?
  @State private var rawSnapshot: PolicyEditingSnapshot?
  @State private var deleting = false
  @State private var resetting = false
  @State private var exporting = false
  private var profile: RoutingProfile? { model.routingProfiles.first { $0.id == profileID } }
  private var resetMessage: String {
    guard let preview = model.resetPreview(profileID: profileID), preview.hasPolicy,
          preview.removedCustomRules > 0 || preview.removedManagedBindings > 0 else {
      return String(localized: "Your edits to this profile will be replaced with the provider’s version.")
    }
    return String(localized: "Resets to the provider’s version and removes \(preview.removedCustomRules) custom rules and \(preview.removedManagedBindings) downloaded list bindings.")
  }
  var body: some View {
    AppList {
      if let profile {
        Section {
          Toggle("Enabled", isOn: Binding(get: { profile.enabled }, set: { value in model.launch { try await model.editRouting { _ = try $0.setEnabled(id: profile.id, enabled: value) } } }))
          if let owner = profile.owner { LabeledContent("Provider", value: model.subscriptions.first { $0.id == owner }?.name ?? String(localized: "Unavailable")) }
          AppActionRow("Edit routing and DNS", systemImage: "slider.horizontal.3") { editingSnapshot = model.policyEditingSnapshot() }
          AppActionRow("Edit JSON", systemImage: "curlybraces") { rawSnapshot = model.policyEditingSnapshot() }
          AppActionRow("Share routing profile", systemImage: "square.and.arrow.up") { exporting = true }
          AppActionRow("Duplicate", systemImage: "doc.on.doc") { model.launch { try await model.editRouting { _ = try $0.duplicate(id: profile.id) } } }
        }.disabled(model.busy)
        Section("Routing data") {
          LabeledContent("Status", value: profile.geofileStatusText)
          LabeledContent("Size reduction", value: profile.reductionText)
          if let skipped = profile.raw["skippedGeodata"] as? [String], !skipped.isEmpty {
            Text("Direct, Block and domestic DNS rules skip codes the geofiles lack: \(skipped.joined(separator: ", ")).").font(.caption)
          }
          if let error = profile.raw["geofileError"] as? String { Text(error).foregroundStyle(AppPalette.secondary) }
          ForEach(profile.geofiles.indices, id: \.self) { index in
            let file = profile.geofiles[index]
            VStack(alignment: .leading, spacing: 6) {
              Text(file["name"] as? String ?? String(localized: "File")).font(.headline)
              Text(RoutingProfile.geofileSourceText(file["source"] as? String)).font(.caption).foregroundStyle(AppPalette.secondary)
              if let bytes = RoutingProfile.bytes(file) { Text(ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)).font(.caption.monospacedDigit()) }
              Text(RoutingProfile.geofileUpdatedText(file["updatedAt"] as? String)).font(.caption).foregroundStyle(AppPalette.secondary)
              AppActionRow("Refresh \(file["name"] as? String ?? "file")", systemImage: "arrow.clockwise") { model.launch { try await model.refreshAssets(profile, file: file["name"] as? String) } }.disabled(model.busy)
            }.padding(.vertical, 4)
          }
          AppActionRow("Refresh routing data", systemImage: "arrow.clockwise") { model.launch { try await model.refreshAssets(profile) } }.disabled(model.busy)
        }.opacity(profile.enabled ? 1 : 0.55)
        // Reading the lists parses the profile's JSON, so the body reads them once.
        let managedSources = profile.managedSources
        if !managedSources.isEmpty {
          Section {
            ForEach(managedSources.indices, id: \.self) { index in
              let source = managedSources[index]
              VStack(alignment: .leading, spacing: 8) {
                Text(URL(string: source["url"] as? String ?? "")?.host ?? String(localized: "Domain list")).font(.headline)
                Text("\(Self.destinations[source["destination"] as? String ?? ""] ?? "") · \(source["matchMode"] as? String == "exact" ? String(localized: "Exact domains") : String(localized: "Including subdomains"))").font(.caption).foregroundStyle(AppPalette.secondary)
                let status = profile.managedStatus(source["id"] as? String)
                if let fetched = status["lastSuccessfulFetch"] as? Double {
                  LabeledContent("Updated") { Text(Date(timeIntervalSince1970: fetched), style: .relative) }.font(.caption)
                } else { Text("Not downloaded yet").font(.caption).foregroundStyle(AppPalette.secondary) }
                if status["error"] is String { Text("The last download failed. The previous list is kept.").font(.caption).foregroundStyle(AppPalette.secondary) }
                AppActionRow("Refresh list", systemImage: "arrow.clockwise") {
                  model.launch {
                    guard let id = source["id"] as? String else { throw IOSAppError.invalidSettings }
                    try await model.refreshManaged(profileID: profile.id, sourceID: id)
                    model.notice = String(localized: "Domain list refreshed.")
                  }
                }.disabled(model.busy)
              }.padding(.vertical, 4)
            }
            AppActionRow("Refresh all lists", systemImage: "arrow.clockwise") {
              model.launch {
                for source in managedSources {
                  guard let id = source["id"] as? String else { throw IOSAppError.invalidSettings }
                  try await model.refreshManaged(profileID: profile.id, sourceID: id)
                }
                model.notice = String(localized: "Domain lists refreshed.")
              }
            }.disabled(model.busy)
          } header: { Text("Managed domain lists") } footer: { Text("Refreshed daily while the app is open. Edit them under Advanced in Edit routing and DNS.") }
            .opacity(profile.enabled ? 1 : 0.55)
        }
        Section {
          if profile.owner != nil { AppActionRow("Reset to subscription version", systemImage: "arrow.uturn.backward") { resetting = true } }
          AppActionRow("Delete routing profile", systemImage: "trash", role: .destructive) { deleting = true }
        }.disabled(model.busy)
      } else {
        AppEmptyState(title: "Routing profile unavailable", systemImage: "arrow.triangle.branch", message: "This routing profile is no longer in your list.")
      }
    }.navigationTitle(profile?.name ?? String(localized: "Routing")).navigationBarTitleDisplayMode(.inline)
    .navigationDestination(isPresented: Binding(get: { editingSnapshot != nil }, set: { if !$0 { editingSnapshot = nil } })) {
      if let snap = editingSnapshot, let profile = snap.profile(id: profileID) {
        RoutingEditor(profile: profile, backTitle: profile.name, initialSnapshot: snap)
      }
    }
    .sheet(isPresented: Binding(get: { rawSnapshot != nil }, set: { if !$0 { rawSnapshot = nil } })) {
      if let snap = rawSnapshot, let profile = snap.profile(id: profileID) {
        RoutingJSONEditor(profile: profile, initialSnapshot: snap)
      }
    }
    .sheet(isPresented: $exporting) {
      if let profile { RoutingExportSheet(profileID: profile.id, profileName: profile.name) }
    }
    .confirmationDialog("Delete this routing profile?", isPresented: $deleting, titleVisibility: .visible) {
      Button("Delete profile", role: .destructive) { model.launch { try await model.editRouting { _ = try $0.delete(id: profileID) }; dismiss() } }
    }
    .confirmationDialog("Replace your edits with the provider’s version?", isPresented: $resetting, titleVisibility: .visible) {
      Button("Reset edits", role: .destructive) { model.launch { try await model.editRouting { _ = try $0.reset(id: profileID) } } }
    } message: { Text(resetMessage) }
  }
}

struct RoutingJSONEditor: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  let profileID: String
  @State private var snapshot: PolicyEditingSnapshot?
  @State private var openedRevision: UInt64
  @State private var profileName: String
  @State private var originalText: String
  @State private var text: String
  @State private var hasLocalPolicy: Bool
  @State private var discarding = false
  @State private var confirmingDiscardBoundLists = false
  @State private var conflictMessage: String?
  @State private var deletedRemotely = false

  init(profile: RoutingProfile, initialSnapshot: PolicyEditingSnapshot? = nil) {
    let resolved = initialSnapshot?.profile(id: profile.id) ?? profile
    self.profileID = resolved.id
    _snapshot = State(initialValue: initialSnapshot)
    _openedRevision = State(initialValue: initialSnapshot?.revision ?? 0)
    _profileName = State(initialValue: resolved.name)
    _originalText = State(initialValue: resolved.json)
    _text = State(initialValue: resolved.json)
    _hasLocalPolicy = State(initialValue: initialSnapshot?.policy(profileID: resolved.id) != nil || resolved.policy != nil)
  }

  private var dirty: Bool { text != originalText }

  var body: some View {
    NavigationStack {
      VStack(alignment: .leading, spacing: 8) {
        if let conflictMessage {
          HStack(spacing: 8) {
            Text(conflictMessage).font(.footnote).foregroundStyle(AppPalette.warning).fixedSize(horizontal: false, vertical: true)
            Spacer()
            Button("Reload") { reloadAtomically() }.buttonStyle(.bordered).accessibilityIdentifier("routing.json.reload")
          }
          .padding(10).background(AppPalette.warningBackground, in: RoundedRectangle(cornerRadius: 10))
        }
        if deletedRemotely {
          Text("This routing profile was deleted.").font(.footnote).foregroundStyle(AppPalette.danger)
            .accessibilityIdentifier("routing.json.deleted")
        }
        // The ASCII keyboard also turns off smart quotes and dashes, which would break the JSON.
        TextEditor(text: $text).font(.body.monospaced()).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.asciiCapable).accessibilityLabel("Routing JSON")
          .disabled(deletedRemotely)
          .scrollContentBackground(.hidden).padding(8).background(AppPalette.surface, in: RoundedRectangle(cornerRadius: 12))
        if hasLocalPolicy {
          Text("Raw JSON edits the portable part only. Local server and group rules remain attached unless a bound downloaded list is removed.")
            .font(.footnote).foregroundStyle(AppPalette.secondary).fixedSize(horizontal: false, vertical: true)
        }
      }
      .padding().background(AppPalette.inset)
      .navigationTitle("Routing JSON").navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .cancellationAction) { Button("Cancel") { if dirty { discarding = true } else { dismiss() } } }
        ToolbarItem(placement: .confirmationAction) {
          Button("Save") { save(discardRemovedPolicyRules: false) }
            .appConfirmButton().disabled(!dirty || deletedRemotely || model.busy)
        }
      }
      .onAppear {
        if snapshot == nil {
          let fresh = model.policyEditingSnapshot()
          snapshot = fresh
          openedRevision = fresh.revision
          if !dirty, let reloaded = fresh.profile(id: profileID) {
            profileName = reloaded.name
            originalText = reloaded.json
            text = reloaded.json
            hasLocalPolicy = fresh.policy(profileID: profileID) != nil
          }
        }
      }
      .confirmationDialog(String(localized: "Discard changes?"), isPresented: $discarding, titleVisibility: .visible) {
        Button("Discard", role: .destructive) { dismiss() }
        Button("Cancel", role: .cancel) {}
      } message: {
        Text("Changes to \(profileName) are not saved yet.")
      }
      .confirmationDialog("Remove bound downloaded list rules?", isPresented: $confirmingDiscardBoundLists, titleVisibility: .visible) {
        Button("Remove and save", role: .destructive) { save(discardRemovedPolicyRules: true) }
        Button("Cancel", role: .cancel) {}
      } message: {
        Text("Removing a downloaded list from JSON will also discard its local server or group rule binding.")
      }
      .interactiveDismissDisabled(dirty || model.busy).appErrors()
    }
  }

  private func save(discardRemovedPolicyRules: Bool) {
    conflictMessage = nil
    let fresh = model.policyEditingSnapshot()
    if snapshot?.same(in: fresh, profile: profileID) == true { snapshot = fresh }
    let expected = snapshot?.revision ?? openedRevision
    model.launch {
      do {
        try await model.saveRoutingProfileJSON(
          profileID: profileID,
          content: text,
          expectedRevision: expected,
          discardRemovedPolicyRules: discardRemovedPolicyRules
        )
        dismiss()
      } catch RoutingStoreError.policy(let err) where err.code == "policy_revision_conflict" {
        conflictMessage = model.describe(RoutingStoreError.policy(err))
      } catch RoutingStoreError.policy(let err) where err.code == "policy_reference_missing" && err.reason == "managedSourceRemoved" && !discardRemovedPolicyRules {
        confirmingDiscardBoundLists = true
      }
    }
  }

  private func reloadAtomically() {
    let fresh = model.policyEditingSnapshot()
    snapshot = fresh
    openedRevision = fresh.revision
    conflictMessage = nil
    if let reloaded = fresh.profile(id: profileID) {
      profileName = reloaded.name
      originalText = reloaded.json
      text = reloaded.json
      hasLocalPolicy = fresh.policy(profileID: profileID) != nil
      deletedRemotely = false
    } else {
      deletedRemotely = true
    }
  }
}
