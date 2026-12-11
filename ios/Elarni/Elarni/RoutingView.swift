import SwiftUI

// RoutingView, the Routing tab, is in RoutingPage.swift.

struct RoutingDetailView: View {
  private static var destinations: [String: String] {
    ["block": String(localized: "Block"), "direct": String(localized: "Direct"), "proxy": String(localized: "Proxy"), "dns": String(localized: "Direct DNS")]
  }
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  let profileID: String
  @State private var editing = false
  @State private var raw = false
  @State private var deleting = false
  @State private var resetting = false
  @State private var share: SharedText?
  private var profile: RoutingProfile? { model.routingProfiles.first { $0.id == profileID } }
  var body: some View {
    AppList {
      if let profile {
        Section {
          Toggle("Enabled", isOn: Binding(get: { profile.enabled }, set: { value in model.launch { try await model.editRouting { _ = try $0.setEnabled(id: profile.id, enabled: value) } } }))
          if let owner = profile.owner { LabeledContent("Provider", value: model.subscriptions.first { $0.id == owner }?.name ?? String(localized: "Unavailable")) }
          AppActionRow("Edit routing and DNS", systemImage: "slider.horizontal.3") { editing = true }
          AppActionRow("Edit JSON", systemImage: "curlybraces") { raw = true }
          AppActionRow("Share routing profile", systemImage: "square.and.arrow.up") { share = SharedText(title: profile.name, text: profile.json) }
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
    .navigationDestination(isPresented: $editing) { if let profile { RoutingEditor(profile: profile, backTitle: profile.name) } }
    .sheet(isPresented: $raw) { if let profile { RoutingJSONEditor(profile: profile) } }
    .sheet(item: $share) { ShareView(item: $0) }
    .confirmationDialog("Delete this routing profile?", isPresented: $deleting, titleVisibility: .visible) {
      Button("Delete profile", role: .destructive) { model.launch { try await model.editRouting { _ = try $0.delete(id: profileID) }; dismiss() } }
    }
    .confirmationDialog("Replace your edits with the provider’s version?", isPresented: $resetting, titleVisibility: .visible) {
      Button("Reset edits", role: .destructive) { model.launch { try await model.editRouting { _ = try $0.reset(id: profileID) } } }
    }
  }
}

struct RoutingJSONEditor: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  let profile: RoutingProfile
  @State private var text: String
  @State private var discarding = false
  init(profile: RoutingProfile) { self.profile = profile; _text = State(initialValue: profile.json) }
  private var dirty: Bool { text != profile.json }
  var body: some View {
    NavigationStack {
      // The ASCII keyboard also turns off smart quotes and dashes, which would break the JSON.
      TextEditor(text: $text).font(.body.monospaced()).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.asciiCapable).accessibilityLabel("Routing JSON")
        .scrollContentBackground(.hidden).padding(8).background(AppPalette.surface, in: RoundedRectangle(cornerRadius: 12)).padding().background(AppPalette.inset)
        .navigationTitle("Routing JSON").navigationBarTitleDisplayMode(.inline)
        .toolbar {
          ToolbarItem(placement: .cancellationAction) { Button("Cancel") { if dirty { discarding = true } else { dismiss() } } }
          ToolbarItem(placement: .confirmationAction) {
            Button("Save") { model.launch { try await model.editRouting { _ = try $0.update(id: profile.id, content: text) }; dismiss() } }
              .appConfirmButton().disabled(!dirty || model.busy)
          }
        }
        .confirmationDialog(String(localized: "Discard changes?"), isPresented: $discarding, titleVisibility: .visible) {
          Button("Discard", role: .destructive) { dismiss() }
          Button("Cancel", role: .cancel) {}
        } message: {
          Text("Changes to \(profile.name) are not saved yet.")
        }
        .interactiveDismissDisabled(dirty || model.busy).appErrors()
    }
  }
}
