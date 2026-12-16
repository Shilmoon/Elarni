import SwiftUI

// The rules editor's sheets: a chip's details, adding a rule or a list, a group as text, and the changes Save makes.
// Desktop reference: lib/routing_rules_editor.dart (_details, _overlapBox, _addRow, _ListPicker, ChangesPanel).

/// What a chip's rule is, and where it can go.
struct RoutingChipSheet: View {
  @Environment(\.dismiss) private var dismiss
  let action: RuleAction
  let rule: String
  let view: RuleView?
  let files: RoutingFiles
  let overlap: OverlapView?
  /// How a rule reads, with a list's size.
  let name: (String) -> String
  let move: (RuleAction) -> Void
  let remove: () -> Void
  let replace: (String) -> Void
  @State private var examples: String?
  @State private var words: String?
  // The sheet opens at its content's height; it can still be pulled up to full height.
  @State private var contentHeight: CGFloat = 0
  @State private var detent: PresentationDetent = .medium
  private static let barHeight: CGFloat = 64

  private var fitted: PresentationDetent { contentHeight > 0 ? .height(contentHeight + Self.barHeight) : .medium }

  private var isPlain: Bool { view?.plain == true }

  var body: some View {
    NavigationStack {
      ScrollView {
        VStack(alignment: .leading, spacing: 12) {
          HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(view.map { RoutingWords.label($0) } ?? rule).font(.headline)
            if let size = RoutingWords.size(view?.list) { Text(size).font(.subheadline).foregroundStyle(AppPalette.secondary) }
          }
          if let examples { Text(examples).font(.subheadline.monospaced()).foregroundStyle(AppPalette.secondary).textSelection(.enabled) }
          if let words { Text(words).font(.subheadline).textSelection(.enabled).accessibilityIdentifier("routing.chipSheet.words") }
          if isPlain {
            let suggestion = "domain:\(rule)"
            Button(String(localized: "Use \(suggestion)")) { replace(suggestion); dismiss() }
          }
          if let overlap { RoutingOverlapBox(overlap: overlap, name: name) }
          Picker("Rules", selection: Binding(get: { action }, set: { target in move(target); dismiss() })) {
            ForEach(RuleAction.allCases, id: \.self) { Text(RoutingWords.action($0)).tag($0) }
          }
          .pickerStyle(.segmented).accessibilityIdentifier("routing.chipSheet.group")
          Button(role: .destructive) { remove(); dismiss() } label: { Text(String(localized: "routing.remove", defaultValue: "Remove")) }
            .foregroundStyle(AppPalette.danger)
            .accessibilityIdentifier("routing.chipSheet.remove")
        }
        .padding(20)
        .frame(maxWidth: .infinity, alignment: .leading)
        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { height in
          let wasFitted = detent != .large
          contentHeight = height
          if wasFitted { detent = fitted }
        }
      }
      .toolbar { ToolbarItem(placement: .topBarTrailing) { Button { dismiss() } label: { Image(systemName: "xmark") }.appToolbarIcon().accessibilityLabel(Text("Close")) } }
    }
    .presentationDetents([fitted, .large], selection: $detent)
    .presentationBackground(AppPalette.inset)
    .accessibilityIdentifier("routing.chipSheet")
    .task(id: view?.plain) {
      // A read list shows its first entries; what is outside a list is said in words.
      // The overview can arrive after the sheet opens: this runs again once it says whether the rule is plain.
      if view?.list != nil, let entries = try? await RoutingExplain.entries(rule: rule, files: files, limit: 4),
         entries.unread != true, entries.missing != true, let first = entries.examples, !first.isEmpty {
        examples = entries.inverted == true ? nil : (first + ((entries.count ?? 0) > first.count ? ["…"] : [])).joined(separator: " · ")
      }
      let described = view?.plain == true ? nil : (try? await RoutingExplain.describe(rule: rule, files: files))
      if Task.isCancelled { return }
      if let meaning = RoutingWords.chipMeaning(rule: rule, view: view, described: described) { words = RoutingWords.meaning(meaning) }
    }
  }
}

/// What groups checked earlier take of a rule, with where each goes.
struct RoutingOverlapBox: View {
  let overlap: OverlapView
  let name: (String) -> String
  var body: some View {
    VStack(alignment: .leading, spacing: 4) {
      Text(RoutingWords.overlapHeading(overlap)).font(.footnote.weight(.semibold))
      ForEach(overlap.examples, id: \.item) { example in
        FlowLayout(spacing: 5, lineSpacing: 2) {
          Text("\(example.item) →")
          RuleTag(action: example.action, compact: true)
          Text(String(format: String(localized: "by %@"), name(example.rule)))
        }.font(.footnote)
      }
      if overlap.taken > overlap.examples.count {
        Text(String(localized: "and \(overlap.taken - overlap.examples.count) more"))
          .font(.footnote).foregroundStyle(AppPalette.secondary)
      }
    }
    .foregroundStyle(RoutingColors.caution.foreground)
    .padding(10).frame(maxWidth: .infinity, alignment: .leading)
    .background(RoutingColors.caution.background.opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
    .accessibilityElement(children: .combine).accessibilityIdentifier("routing.chipSheet.overlap")
  }
}

/// Adds a typed rule, a link to a downloaded list, or one of the profile's lists to a group.
struct RoutingAddSheet: View {
  @Environment(\.dismiss) private var dismiss
  let action: RuleAction
  let files: RoutingFiles
  let lists: RoutingListsData?
  /// The lists in a group already, by rule.
  let used: [String: RuleAction]
  let sources: Int
  let add: (String, Bool) -> Void
  let addSource: (String) -> Bool
  @State private var text = ""
  @State private var meaning: RuleMeaning?
  @State private var error: String?

  private var typed: String { text.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? "" }
  private static func isLink(_ text: String) -> Bool { let lower = text.lowercased(); return lower.hasPrefix("http://") || lower.hasPrefix("https://") }

  var body: some View {
    NavigationStack {
      AppForm {
        Section {
          TextField("Add a site, an address or a list…", text: $text, axis: .vertical)
            .lineLimit(1...4).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
            .onSubmit { Task { await addTyped() } }
            .accessibilityIdentifier("routing.add.field")
          if let error { Text(error).font(.footnote).foregroundStyle(AppPalette.danger) }
          else if !typed.isEmpty, let meaning {
            VStack(alignment: .leading, spacing: 6) {
              Text(RoutingWords.meaning(meaning)).font(.subheadline).accessibilityIdentifier("routing.add.explain")
              if meaning.form == "plain", let suggestion = meaning.suggestion {
                Text(String(localized: "For the site and its subdomains only, use domain:\(typed)."))
                  .font(.footnote).foregroundStyle(AppPalette.secondary)
                Button(String(localized: "Use \(suggestion)")) { text = suggestion }
                  .buttonStyle(.borderless).accessibilityIdentifier("routing.add.suggestion")
              }
            }
          }
        }
        listSections
      }
      .navigationTitle(RoutingWords.action(action)).navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
        ToolbarItem(placement: .confirmationAction) {
          Button("Add") { Task { await addTyped() } }.appConfirmButton().disabled(typed.isEmpty).accessibilityIdentifier("routing.add.confirm")
        }
      }
    }
    .presentationDetents([.large])
    .task(id: typed) {
      error = nil
      guard !typed.isEmpty else { meaning = nil; return }
      try? await Task.sleep(for: .milliseconds(150))
      guard !Task.isCancelled else { return }
      if let found = try? await RoutingExplain.describe(rule: typed, files: files) { meaning = found }
    }
  }

  /// Adds each typed rule; none when one is wrong. A link adds a downloaded list.
  private func addTyped() async {
    let items = text.split(whereSeparator: \.isWhitespace).map(String.init)
    guard !items.isEmpty else { return }
    var meanings: [(String, RuleMeaning)] = []
    for item in items {
      guard let found = try? await RoutingExplain.describe(rule: item, files: files) else { return }
      if !Self.isLink(item) && found.invalidAddress {
        error = String(localized: "\(item) is not an address, a network or a geoip: list.")
        return
      }
      meanings.append((item, found))
    }
    for (item, found) in meanings {
      if Self.isLink(item) {
        guard addSource(item) else { error = String(localized: "No more downloaded lists fit in this profile."); return }
      } else {
        add(item, found.isNetwork)
      }
    }
    dismiss()
  }

  @ViewBuilder private var listSections: some View {
    let query = text.trimmingCharacters(in: .whitespaces).lowercased()
    if lists?.sites == nil && lists?.networks == nil {
      Section { Text("The profile’s list files are not downloaded yet. Type a list as geosite:name or geoip:name.").font(.footnote).foregroundStyle(AppPalette.secondary) }
    }
    ForEach([(RuleListKind.sites, lists?.sites), (.networks, lists?.networks)], id: \.0) { kind, items in
      let shown = (items ?? []).filter { item in
        query.isEmpty || item.rule.contains(query) || RoutingWords.label(item.label).lowercased().contains(query)
      }.sorted { RoutingWords.label($0.label).lowercased() < RoutingWords.label($1.label).lowercased() }
      if !shown.isEmpty {
        Section {
          ForEach(shown) { item in listRow(item, kind: kind) }
        } header: { Text(kind == .sites ? "Sites" : "Networks").textCase(nil) }
      }
    }
  }

  private func listRow(_ item: RuleListItem, kind: RuleListKind) -> some View {
    let name = RoutingWords.label(item.label)
    let group = used[item.rule]
    return Button { add(item.rule, kind == .networks); dismiss() } label: {
      HStack {
        VStack(alignment: .leading, spacing: 2) {
          Text(name).foregroundStyle(AppPalette.text)
          if name.lowercased() != item.code { Text(item.rule).font(.caption).foregroundStyle(AppPalette.secondary) }
        }
        Spacer()
        VStack(alignment: .trailing, spacing: 2) {
          Text(RoutingWords.size(kind, item.count)).font(.caption)
          if let group { Text(String(localized: "in \(RoutingWords.action(group))")).font(.caption) }
        }.foregroundStyle(AppPalette.secondary)
      }
    }
    .disabled(group != nil)
    .accessibilityIdentifier("routing.add.list.\(item.rule)")
  }
}

/// A group's site and network rules as text, one per line.
struct RoutingTextSheet: View {
  @Environment(\.dismiss) private var dismiss
  let action: RuleAction
  let initialSites: String
  let initialIps: String
  @State var sites: String
  @State var ips: String
  @State private var discarding = false
  let done: (String, String) -> Void
  init(action: RuleAction, sites: String, ips: String, done: @escaping (String, String) -> Void) {
    self.action = action; initialSites = sites; initialIps = ips
    _sites = State(initialValue: sites); _ips = State(initialValue: ips); self.done = done
  }
  private var dirty: Bool { sites != initialSites || ips != initialIps }
  var body: some View {
    NavigationStack {
      AppForm {
        Section { TextEditor(text: $sites).font(.body.monospaced()).frame(minHeight: 120).accessibilityLabel(Text("Domains")).accessibilityIdentifier("routing.text.sites") }
          header: { Text("Domains") } footer: { Text("One domain, full:, domain:, regexp:, or geosite: target per line.") }
        Section { TextEditor(text: $ips).font(.body.monospaced()).frame(minHeight: 120).accessibilityLabel(Text("IP addresses and networks")).accessibilityIdentifier("routing.text.ips") }
          header: { Text("IP addresses and networks") } footer: { Text("One IPv4/IPv6 address, CIDR, or geoip: target per line.") }
      }
      .textInputAutocapitalization(.never).autocorrectionDisabled()
      .navigationTitle(RoutingWords.action(action)).navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .cancellationAction) { Button("Cancel") { if dirty { discarding = true } else { dismiss() } } }
        ToolbarItem(placement: .confirmationAction) { Button("Done") { done(sites, ips); dismiss() }.appConfirmButton().accessibilityIdentifier("routing.text.done") }
      }
      .confirmationDialog(String(localized: "Discard changes?"), isPresented: $discarding, titleVisibility: .visible) {
        Button("Discard", role: .destructive) { dismiss() }
        Button("Cancel", role: .cancel) {}
      } message: {
        Text("Changes to \(RoutingWords.action(action)) are not saved yet.")
      }
      .interactiveDismissDisabled(dirty)
    }
  }
}

/// What Save will change, each with a button that undoes it.
struct RoutingChangesSheet: View {
  @Environment(\.dismiss) private var dismiss
  @Environment(IOSAppModel.self) private var model
  let changes: [RoutingChange]
  var describeFailed: Bool = false
  let undo: (RoutingChange) -> Void
  let discard: () -> Void
  let save: () -> Void
  var body: some View {
    NavigationStack {
      AppList {
        if describeFailed {
          Text("Couldn’t complete the operation")
            .foregroundStyle(AppPalette.danger)
            .accessibilityIdentifier("routing.changes.error")
        }
        ForEach(changes) { change in
          HStack(spacing: 10) {
            Text("\(change.sign) \(change.text)")
              .foregroundStyle(change.sign == "+" ? appTint(model.preferences.accent) : change.sign == "−" ? AppPalette.danger : AppPalette.text)
              .frame(maxWidth: .infinity, alignment: .leading)
            Button { undo(change) } label: { Image(systemName: "arrow.uturn.backward") }
              .buttonStyle(.borderless).accessibilityLabel(Text("Undo")).accessibilityIdentifier("routing.change.\(change.id).undo")
          }
          .accessibilityElement(children: .contain).accessibilityIdentifier("routing.change.\(change.id)")
        }
      }
      .navigationTitle(describeFailed ? Text("Couldn’t complete the operation") : Text("\(changes.count) changes")).navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .cancellationAction) { Button("Discard", role: .destructive) { discard(); dismiss() }.foregroundStyle(AppPalette.danger).accessibilityIdentifier("routing.changes.discard") }
        ToolbarItem(placement: .confirmationAction) { Button("Save") { save() }.appConfirmButton().disabled(model.busy).accessibilityIdentifier("routing.changes.save") }
      }
      // The last change undone leaves nothing to show.
      .onChange(of: changes.isEmpty && !describeFailed) { _, empty in if empty { dismiss() } }
    }
    .presentationDetents([.medium, .large])
    .presentationBackground(AppPalette.inset)
    .appErrors()
  }
}
