import SwiftUI

/// The rules editor: a pushed page with the Rules, DNS and Advanced tabs of a routing profile. The desktop's
/// lib/routing_editor.dart and lib/routing_rules_editor.dart are the reference; what a rule means, where a site goes
/// and which rules overlap come from the Rust domain crate (RoutingExplain), asked about the profile as edited.
struct RoutingEditor: View {
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  let profile: RoutingProfile?
  /// The title of the page under this one, for the Back button that asks about unsaved changes.
  var backTitle: String
  /// Shown as a sheet's root (Settings › DNS): Cancel instead of Back.
  var inSheet = false
  /// Settings › DNS's Custom DNS: the DNS tab alone, for every server, saved into the settings.
  private var custom = false

  @State private var draft: RoutingDraft
  @State private var baseline: [String: Any]
  @State private var section: String
  @State private var leaving = false
  @State private var overview: RoutingOverviewData?
  @State private var invalid = false
  /// Each rule's name and list as the crate read it, keyed by stored field ("sites"/"ips") and rule text.
  @State private var labels: [RuleViewKey: RuleView] = [:]
  @State private var lists: RoutingListsData?
  @State private var query = ""
  @State private var check: RoutingCheckData?
  @State private var chip: RuleSelection?
  @State private var adding: GroupSelection?
  @State private var asText: GroupSelection?
  @State private var showChanges = false
  @State private var showAll: Set<RuleAction> = []
  @State private var dnsAdd = ""

  init(profile: RoutingProfile?, initialSection: String = "rules", backTitle: String = String(localized: "Routing"), inSheet: Bool = false) {
    self.profile = profile
    self.backTitle = backTitle
    self.inSheet = inSheet
    let draft = RoutingDraft(profile)
    _draft = State(initialValue: draft)
    _baseline = State(initialValue: draft.composed())
    _section = State(initialValue: initialSection)
  }

  /// Custom DNS's editor, as a sheet: its saved fields, or the app's default resolver to start from.
  init(customDNS fields: [String: Any]?) {
    profile = nil
    backTitle = String(localized: "Settings")
    inSheet = true
    custom = true
    let draft = RoutingDraft(object: fields ?? RoutingDraft.newCustomDNS)
    _draft = State(initialValue: draft)
    _baseline = State(initialValue: draft.composed())
    _section = State(initialValue: "dns")
  }

  struct RuleSelection: Identifiable { let action: RuleAction; let rule: String; var id: String { "\(action.rawValue):\(rule)" } }
  struct GroupSelection: Identifiable { let action: RuleAction; var id: String { action.rawValue } }
  private struct OverviewInput: Equatable { let json: String; let files: RoutingFiles; let udp: Bool }
  private struct CheckInput: Equatable { let text: String; let json: String; let invalid: Bool }

  private var files: RoutingFiles { profile?.explainFiles ?? RoutingFiles() }
  private var serverCarriesUdp: Bool { model.selected?.protocolName.uppercased() != "HTTP" }
  private var composed: [String: Any] { draft.composed() }
  private var changes: [RoutingChange] { RoutingChanges.describe(baseline, composed, name: ruleName) }
  private var dirty: Bool { !changes.isEmpty || !RoutingChanges.same(baseline, composed) }
  private var title: String {
    if custom { return String(localized: "Custom DNS") }
    let name = draft.string("Name").trimmingCharacters(in: .whitespaces)
    return name.isEmpty ? (profile == nil ? String(localized: "New routing profile") : String(localized: "Edit routing")) : name
  }

  var body: some View {
    let changes = changes
    AppForm {
      if custom {
        // Its scope, before Save: every server, while it is chosen.
        Section {} footer: {
          Text("Used for every server and routing profile while Custom DNS is chosen in Settings → DNS. Saving chooses it; rules and profile assignments stay as they are.")
            .accessibilityIdentifier("routing.editor.customScope")
        }
      } else {
        Section {
          Picker("Section", selection: $section) {
            Text("Rules").tag("rules"); Text("DNS").tag("dns"); Text("Advanced").tag("advanced")
          }.pickerStyle(.segmented).accessibilityIdentifier("routing.editor.section")
        }
      }
      switch custom ? "dns" : section {
      case "dns": dnsTab
      case "advanced": advancedTab
      default: rulesTab
      }
    }
    .navigationTitle(title).navigationBarTitleDisplayMode(.inline)
    .navigationBarBackButtonHidden(inSheet || dirty)
    .interactiveDismissDisabled(inSheet && (dirty || model.busy))
    .toolbar {
      if inSheet || dirty {
        ToolbarItem(placement: .topBarLeading) {
          Button { if dirty { leaving = true } else { dismiss() } } label: {
            if inSheet { Text("Cancel") } else { Label(backTitle, systemImage: "chevron.backward").labelStyle(.titleAndIcon) }
          }.accessibilityIdentifier("routing.editor.back")
        }
      }
      ToolbarItem(placement: .confirmationAction) { Button("Save") { save() }.appConfirmButton().disabled(model.busy).accessibilityIdentifier("routing.editor.save") }
    }
    .safeAreaInset(edge: .bottom) {
      if !changes.isEmpty {
        Button { showChanges = true } label: {
          HStack {
            Text("\(changes.count) changes").font(.subheadline.weight(.semibold))
            Spacer()
            Text("Show").font(.subheadline)
            Image(systemName: "chevron.up").font(.footnote.weight(.semibold))
          }
          .padding(.horizontal, 16).padding(.vertical, 12)
          .foregroundStyle(AppPalette.onAccent)
          .background(appFill(model.preferences.accent), in: RoundedRectangle(cornerRadius: 14))
          .contentShape(RoundedRectangle(cornerRadius: 14))
        }
        .buttonStyle(.plain).padding(.horizontal, 16).padding(.bottom, 8)
        .accessibilityIdentifier("routing.changes")
      }
    }
    .confirmationDialog(String(localized: "Discard changes?"), isPresented: $leaving, titleVisibility: .visible) {
      Button("Discard", role: .destructive) { dismiss() }
      Button("Cancel", role: .cancel) {}
    } message: { Text("Changes to \(title) are not saved yet.") }
    .sheet(item: $chip) { selection in
      RoutingChipSheet(action: selection.action, rule: selection.rule,
                       view: RoutingWords.editorView(rule: selection.rule, sites: draft.sites(selection.action), labels: labels),
                       files: files,
                       overlap: overview?.overlap(selection.action, selection.rule), name: ruleName,
                       move: { draft.move(selection.rule, from: selection.action, to: $0) },
                       remove: { draft.remove(selection.rule, from: selection.action) },
                       replace: { draft.replace(selection.rule, with: $0, in: selection.action) })
    }
    .sheet(item: $adding) { group in
      RoutingAddSheet(action: group.action, files: files, lists: lists, used: usedLists, sources: draft.sources.count,
                      add: { rule, network in draft.add(rule, to: group.action, network: network) },
                      addSource: { draft.addSource(url: $0, destination: group.action.rawValue) })
    }
    .sheet(item: $asText) { group in
      RoutingTextSheet(action: group.action, sites: draft.text(group.action, network: false), ips: draft.text(group.action, network: true)) { sites, ips in
        draft.setText(group.action, network: false, sites)
        draft.setText(group.action, network: true, ips)
      }
    }
    .sheet(isPresented: $showChanges) {
      RoutingChangesSheet(changes: changes, undo: { draft.load($0.revert()) }, discard: { draft.load(baseline) }, save: save)
    }
    .task(id: OverviewInput(json: draft.json, files: files, udp: serverCarriesUdp)) { await loadOverview() }
    .task(id: files) { lists = await RoutingListsCache.shared.lists(files) }
    .task(id: CheckInput(text: query.trimmingCharacters(in: .whitespacesAndNewlines), json: draft.json, invalid: invalid)) { await runCheck() }
    .appErrors()
  }

  // MARK: Explanations

  private func loadOverview() async {
    let input = draft.json
    if overview != nil { try? await Task.sleep(for: .milliseconds(150)) }
    guard !Task.isCancelled else { return }
    do {
      let data = try await RoutingExplain.overview(profile: input, files: files, serverCarriesUdp: serverCarriesUdp)
      overview = data; invalid = false
      for group in data.groups { for rule in group.rules { labels[RuleViewKey(field: rule.field, text: rule.text)] = rule } }
      for item in data.dns.second?.sites ?? [] { labels[RuleViewKey(field: item.field, text: item.text)] = item }
    } catch RoutingExplain.Failure.invalidRouting { invalid = true }
    catch {}
  }

  private func runCheck() async {
    let text = query.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !text.isEmpty, !invalid else { check = nil; return }
    try? await Task.sleep(for: .milliseconds(150))
    guard !Task.isCancelled else { return }
    check = try? await RoutingExplain.check(profile: draft.json, files: files, target: text, routes: nil)
  }

  /// How a rule reads in a chip or a change line: its name, with a list's size.
  private func ruleName(_ rule: String) -> String {
    guard let view = labels[RuleViewKey(field: "sites", text: rule)] ?? labels[RuleViewKey(field: "ips", text: rule)] else { return rule }
    return RoutingWords.name(view)
  }

  /// The lists the profile has in a group already, by rule.
  private var usedLists: [String: RuleAction] {
    var used: [String: RuleAction] = [:]
    for action in RuleAction.allCases {
      let sites = draft.sites(action)
      for rule in draft.rules(action) where RoutingWords.editorView(rule: rule, sites: sites, labels: labels)?.list != nil {
        used[rule] = used[rule] ?? action
      }
    }
    return used
  }

  // MARK: Rules

  @ViewBuilder private var rulesTab: some View {
    Section {
      HStack(spacing: 8) {
        Image(systemName: "magnifyingglass").foregroundStyle(AppPalette.secondary)
        TextField("Check a site", text: $query).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
          .accessibilityIdentifier("routing.editor.check")
      }
      if !query.trimmingCharacters(in: .whitespaces).isEmpty {
        if invalid {
          Text("The rules as edited can’t be read, so the check can’t run.").font(.footnote).foregroundStyle(AppPalette.secondary)
        } else if let check { checkResult(check) }
      }
    } footer: { Text("Checked from the top; the first group that matches decides.") }
    ForEach(draft.order, id: \.self) { action in group(action) }
    managedSection
    Section {
      Picker("Everything else", selection: Binding(get: { draft.proxyFallback }, set: { draft.proxyFallback = $0 })) {
        Text("Use proxy").tag(true); Text("Connect directly").tag(false)
      }.accessibilityIdentifier("routing.editor.fallback")
    }
  }

  @ViewBuilder private func checkResult(_ check: RoutingCheckData) -> some View {
    if check.target == nil {
      Text("Enter a site name or an address.").font(.footnote).foregroundStyle(AppPalette.secondary)
    } else {
      VStack(alignment: .leading, spacing: 4) {
        FlowLayout(spacing: 6, lineSpacing: 4) {
          if check.uncertain { Text("May be") }
          if let action = check.action { RuleTag(action: action) }
          Text(check.hit.map { String(format: String(localized: "by %@"), ruleName($0.rule)) }
            ?? String(localized: "No rule takes it, so it goes where everything else goes."))
        }
        Group {
          ForEach(check.alsoMatch, id: \.rule) { also in
            Text(String(localized: "\(ruleName(also.rule)) in \(RoutingWords.action(also.action)) also has it, but \(check.action.map(RoutingWords.action) ?? "") is checked first."))
          }
          if let note = check.note {
            Text(note == "addressNext" ? String(localized: "No site rule takes it, so Xray checks its address against the network rules next. Enter the address to check that.")
              : String(localized: "Network rules above are checked against its address first. Enter the address to check them."))
          }
          if !check.unchecked.isEmpty { Text("Not checked, their contents are not read: \(check.unchecked.map(ruleName).joined(separator: ", "))") }
        }.font(.footnote).foregroundStyle(AppPalette.secondary)
      }
      .accessibilityElement(children: .combine).accessibilityIdentifier("routing.editor.check.result")
    }
  }

  private func chips(_ action: RuleAction) -> (named: [RuleChip], singles: [RuleChip]) {
    var named: [RuleChip] = [], singles: [RuleChip] = []
    let sites = draft.sites(action)
    for rule in draft.rules(action) {
      let view = RoutingWords.editorView(rule: rule, sites: sites, labels: labels)
      let isPlain = view?.plain == true
      let chip = RuleChip(rule: rule, name: view.map { RoutingWords.label($0) } ?? rule,
                          detail: isPlain ? String(localized: "contains") : RoutingWords.size(view?.list), overlap: overview?.overlap(action, rule))
      if view?.list == nil && chip.detail == nil { singles.append(chip) } else { named.append(chip) }
    }
    return (named, singles)
  }

  // Single sites past this many share one chip until it is opened.
  private static let shownSingles = 8

  private func group(_ action: RuleAction) -> some View {
    let (named, singles) = chips(action)
    let collapse = singles.count > Self.shownSingles && !showAll.contains(action)
    let order = draft.order
    let count = named.count + singles.count
    return Section {
      // The header and its chips share one row, so the chips sit right under it.
      VStack(alignment: .leading, spacing: 10) {
        HStack(spacing: 8) {
          RuleTag(action: action)
          Text(count == 0 ? String(localized: "No rules") : String(localized: "\(count) rules")).font(.subheadline).foregroundStyle(AppPalette.secondary)
          Spacer()
          Menu {
            Button("Move up", systemImage: "arrow.up") { draft.shift(action, by: -1) }.disabled(order.first == action)
            Button("Move down", systemImage: "arrow.down") { draft.shift(action, by: 1) }.disabled(order.last == action)
            Button("Edit as text", systemImage: "text.alignleft") { asText = GroupSelection(action: action) }
            if action == .direct {
              Button { draft.addRussianSites() } label: { Text("Russian sites direct"); Text(".ru, .рф, .su and these services' other domains") }
            }
          } label: {
            Image(systemName: "ellipsis.circle").imageScale(.large).frame(width: 36, height: 30).contentShape(Rectangle())
          }
          .buttonStyle(.borderless)
          .accessibilityLabel(Text("Actions for \(RoutingWords.action(action))"))
          .accessibilityIdentifier("routing.editor.group.\(action.rawValue).menu")
        }
        .accessibilityElement(children: .contain).accessibilityIdentifier("routing.editor.group.\(action.rawValue)")
        if count > 0 {
          FlowLayout(spacing: 6, lineSpacing: 6) {
            ForEach(named + (collapse ? Array(singles.prefix(Self.shownSingles)) : singles)) { chip in
              Button { self.chip = RuleSelection(action: action, rule: chip.rule) } label: { RuleChipView(chip: chip) }
                .buttonStyle(.plain)
                .accessibilityIdentifier("routing.editor.chip.\(action.rawValue).\(chip.rule)")
            }
            if collapse {
              Button { showAll.insert(action) } label: { MoreChip(count: singles.count - Self.shownSingles) }.buttonStyle(.plain)
            }
          }
          .padding(.bottom, 2)
        }
      }
      AppActionRow("Add", systemImage: "plus") { adding = GroupSelection(action: action) }
        .accessibilityIdentifier("routing.editor.add.\(action.rawValue)")
    }
  }

  /// The downloaded lists whose sites go to a group, checked after every rule; edited on the Advanced tab.
  @ViewBuilder private var managedSection: some View {
    let rows = draft.sources.enumerated().compactMap { index, source -> (Int, RuleAction, String)? in
      guard let action = (source["destination"] as? String).flatMap(RuleAction.init(rawValue:)) else { return nil }
      let url = (source["url"] as? String ?? "").trimmingCharacters(in: .whitespaces)
      return (index, action, url)
    }
    if !rows.isEmpty {
      Section {
        ForEach(rows, id: \.0) { _, action, url in
          HStack(spacing: 8) {
            RuleTag(action: action)
            Text(url.isEmpty ? String(localized: "downloaded list") : RoutingWords.managedList(url)).lineLimit(1).truncationMode(.middle)
          }.font(.subheadline)
        }
      } header: { Text("Downloaded lists — checked after the rules above, in this order").textCase(nil) }
    }
  }

  // MARK: DNS

  private func resolverRoute(_ role: String) -> RuleAction? { overview?.dns.resolvers.first { $0.role == role }?.route }

  @ViewBuilder private var dnsTab: some View {
    Section {
      resolver(1, role: "Remote", caption: String(localized: "Asked first"))
      resolver(2, role: "Domestic", caption: secondCaption)
      Toggle("Use it only for some sites", isOn: $draft.explicitDNS).accessibilityIdentifier("routing.editor.dns.explicit")
      if draft.explicitDNS { directSites }
    } header: {
      HStack(spacing: 6) { Text("Lookups"); Text("asked in this order").foregroundStyle(AppPalette.secondary) }.textCase(nil)
    } footer: { Text("On: answers only these sites. Off: asked when the first server fails or is slow.") }
    .textInputAutocapitalization(.never).autocorrectionDisabled()
    Section {
      ForEach($draft.hosts) { $entry in
        HStack(alignment: .center, spacing: 8) {
          VStack(alignment: .leading, spacing: 6) {
            InlineField(title: "Hostname", prompt: "example.com", text: $entry.host)
            InlineField(title: "Address", prompt: "IPv4 or IPv6", text: $entry.address)
          }
          Button { draft.hosts.removeAll { $0.id == entry.id } } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(AppPalette.secondary) }
            .buttonStyle(.borderless).frame(minWidth: 44, minHeight: 44).accessibilityLabel(Text("Remove host"))
        }
      }
      AppActionRow("Add DNS host", systemImage: "plus") { draft.hosts.append(DNSHostDraft(host: "", address: "")) }
    } header: {
      ViewThatFits(in: .horizontal) {
        HStack(spacing: 6) { Text("Fixed addresses"); Text("answered without a lookup").foregroundStyle(AppPalette.secondary) }
        VStack(alignment: .leading, spacing: 2) { Text("Fixed addresses"); Text("answered without a lookup").foregroundStyle(AppPalette.secondary) }
      }.textCase(nil)
    }
    .textInputAutocapitalization(.never).autocorrectionDisabled()
    Section {
      Toggle("Fake DNS", isOn: Binding(get: { draft.flag("FakeDNS") }, set: { draft["FakeDNS"] = $0 }))
        .accessibilityIdentifier("routing.editor.fakeDNS")
    } footer: {
      Text("Apps get stand-in addresses, so the rules always see the site's name.")
    }
  }

  /// What the second resolver answers, as the desktop says it.
  private var secondCaption: String {
    let hosts = draft.sources.filter { $0["destination"] as? String == "dns" }.compactMap { source -> String? in
      let url = (source["url"] as? String ?? "").trimmingCharacters(in: .whitespaces)
      return url.isEmpty ? nil : RoutingWords.managedList(url)
    }
    if !draft.explicitDNS {
      return hosts.isEmpty ? String(localized: "Used when the first fails or takes over 2 s")
        : String(format: String(localized: "routing.dns.for %@", defaultValue: "For %@"), hosts.joined(separator: ", "))
    }
    return draft.lines("DomesticDNSDomains").isEmpty && hosts.isEmpty ? String(localized: "Used for no site: its site list is empty")
      : String(localized: "Asked for these sites only")
  }

  private func resolver(_ number: Int, role: String, caption: String) -> some View {
    let type = Binding(get: { draft.string("\(role)DNSType", default: "DoU") }, set: { draft["\(role)DNSType"] = $0 })
    let doh = type.wrappedValue == "DoH"
    return VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 8) {
        Text("\(number)").font(.caption.weight(.bold)).frame(width: 22, height: 22).background(Circle().fill(AppPalette.field)).accessibilityHidden(true)
        Text(caption).font(.subheadline)
        Spacer(minLength: 4)
        if let route = resolverRoute(role == "Remote" ? "remote" : "domestic") {
          Text("its lookups go").font(.caption).foregroundStyle(AppPalette.secondary)
          RuleTag(action: route, compact: true)
        }
      }
      Picker(role == "Remote" ? String(localized: "Remote DNS") : String(localized: "Direct DNS"), selection: type) {
        Text("DoH").tag("DoH"); Text("UDP").tag("DoU")
      }.pickerStyle(.segmented).accessibilityIdentifier("routing.editor.dns.\(role).type")
      if doh {
        TextField("HTTPS URL", text: binding("\(role)DNSDomain")).keyboardType(.URL)
        LabeledContent("Bootstrap IP") { TextField("Bootstrap IP", text: binding("\(role)DNSIP")).multilineTextAlignment(.trailing) }
      } else {
        LabeledContent("Resolver IP") { TextField("Resolver IP", text: binding("\(role)DNSIP")).keyboardType(.numbersAndPunctuation).multilineTextAlignment(.trailing) }
      }
    }
    .padding(.vertical, 4)
    .accessibilityElement(children: .contain).accessibilityIdentifier("routing.editor.dns.\(role)")
  }

  private var directSites: some View {
    let sites = draft.lines("DomesticDNSDomains")
    func add(_ text: String) {
      let added = text.split(whereSeparator: \.isWhitespace).map(String.init)
      draft.write("DomesticDNSDomains", sites + added)
      dnsAdd = ""
    }
    return VStack(alignment: .leading, spacing: 8) {
      if !sites.isEmpty {
        FlowLayout(spacing: 6, lineSpacing: 6) {
          ForEach(sites, id: \.self) { site in
            let siteView = labels[RuleViewKey(field: "sites", text: site)]
            HStack(spacing: 4) {
              RuleChipView(chip: RuleChip(rule: site, name: siteView.map { RoutingWords.label($0) } ?? site, detail: RoutingWords.size(siteView?.list), overlap: nil))
              Button { draft.write("DomesticDNSDomains", sites.filter { $0 != site }) } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(AppPalette.secondary) }
                .buttonStyle(.borderless).accessibilityLabel(Text("Remove \(site)"))
            }
          }
        }
      }
      HStack {
        // Custom DNS has no profile whose geodata files a list reads.
        TextField(custom ? "Add a site…" : "Add a site or a list…", text: $dnsAdd).onSubmit { add(dnsAdd) }
          .textInputAutocapitalization(.never).autocorrectionDisabled().accessibilityIdentifier("routing.editor.dns.add")
        Button("Add") { add(dnsAdd) }.buttonStyle(.borderless).disabled(dnsAdd.trimmingCharacters(in: .whitespaces).isEmpty)
      }
    }
  }

  // MARK: Advanced

  private func binding(_ key: String) -> Binding<String> { Binding(get: { draft.string(key) }, set: { draft[key] = $0 }) }

  /// A list file's link, shown from the key or its alias; an edit writes the key alone.
  private func geofile(_ key: String, alias: String) -> Binding<String> {
    Binding(get: { draft.string(key).isEmpty ? draft.string(alias) : draft.string(key) }, set: { draft[key] = $0; draft[alias] = nil })
  }

  private func source(_ index: Int, _ key: String) -> Binding<String> {
    Binding(get: { draft.sources.indices.contains(index) ? draft.sources[index][key] as? String ?? "" : "" }, set: { text in
      guard draft.sources.indices.contains(index) else { return }
      draft.sources[index][key] = text
    })
  }

  @ViewBuilder private var advancedTab: some View {
    Section {
      LabeledContent("Profile name") { TextField("Profile name", text: binding("Name")).multilineTextAlignment(.trailing) }
    }
    Section {
      Picker("Network lists", selection: Binding<String>(get: {
        let value = draft.string("DomainStrategy")
        return ["AsIs", "IPOnDemand"].contains(value) ? value : "IPIfNonMatch"
      }, set: { draft["DomainStrategy"] = $0 as String })) {
        Text("Match only connections made to an address").tag("AsIs")
        VStack(alignment: .leading, spacing: 2) {
          Text("Also match a site's address when no rule matches its name")
          Text("Looks up the address of each such site").font(.caption).foregroundStyle(AppPalette.secondary)
        }.tag("IPIfNonMatch")
        Text("Match a site's address, looked up when a network list is checked").tag("IPOnDemand")
      }
      .pickerStyle(.inline).labelsHidden().accessibilityIdentifier("routing.editor.strategy")
    } header: { Text("Network lists").textCase(nil) } footer: {
      Text("Network rules need an address. This sets when a site’s name is looked up to get one.")
    }
    Section {
      LabeledContent("Sites") { TextField("List URL", text: geofile("Geositeurl", alias: "GeositeUrl")).keyboardType(.URL).multilineTextAlignment(.trailing) }
      LabeledContent("Networks") { TextField("List URL", text: geofile("Geoipurl", alias: "GeoipUrl")).keyboardType(.URL).multilineTextAlignment(.trailing) }
      Toggle("Reduce routing-data size", isOn: Binding(get: { draft.flag("UseChunkFiles") }, set: { draft["UseChunkFiles"] = $0 }))
    } header: { Text("List files").textCase(nil) } footer: {
      Text("Applied at the next routing data refresh. Full files are used if it fails.")
    }
    .textInputAutocapitalization(.never).autocorrectionDisabled()
    Section {
      if draft.sources.isEmpty { Text("None. A list from a URL adds its sites to a group.").foregroundStyle(AppPalette.secondary) }
      ForEach(draft.sources.indices, id: \.self) { index in
        VStack(alignment: .leading, spacing: 8) {
          HStack(spacing: 8) {
            TextField("List URL", text: source(index, "url")).keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
            if draft.sources.count > 1 {
              Button { draft.moveSource(from: index, to: index - 1) } label: { Image(systemName: "arrow.up") }
                .buttonStyle(.borderless).disabled(index == 0)
                .accessibilityLabel(Text("Move up"))
                .accessibilityIdentifier("routing.editor.source.\(index).up")
              Button { draft.moveSource(from: index, to: index + 1) } label: { Image(systemName: "arrow.down") }
                .buttonStyle(.borderless).disabled(index == draft.sources.count - 1)
                .accessibilityLabel(Text("Move down"))
                .accessibilityIdentifier("routing.editor.source.\(index).down")
            }
            Button { draft.sources.remove(at: index) } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(AppPalette.secondary) }
              .buttonStyle(.borderless).accessibilityLabel(Text("Remove list"))
          }
          Picker("Sites go to", selection: source(index, "destination")) {
            ForEach(RuleAction.allCases, id: \.self) { Text(RoutingWords.action($0)).tag($0.rawValue) }
            Text("Direct DNS").tag("dns")
          }
          Picker("Match", selection: source(index, "matchMode")) { Text("Exact domains").tag("exact"); Text("Include subdomains").tag("subdomains") }
            .pickerStyle(.segmented)
        }.padding(.vertical, 4)
      }
      AppActionRow("Add a list", systemImage: "plus") { draft.addSource(destination: "block") }.disabled(draft.sources.count >= RoutingDraft.maxSources)
    } header: { Text("Downloaded domain lists").textCase(nil) } footer: {
      Text("A public HTTPS list: one domain per line, a hosts file or domain rules. Use sources you trust.")
    }
    Section { Text("Other provider fields are preserved. Edit JSON is available for the complete profile.").font(.footnote).foregroundStyle(AppPalette.secondary) }
  }

  // MARK: Save

  /// Saves as the previous editor did; a profile the store refuses keeps the page open with the error.
  private func save() {
    if custom { return saveCustomDNS() }
    model.launch {
      let text = try prettyJSON(draft.validated())
      let known = Set(model.routingProfiles.map(\.id))
      try await model.editRouting { store in
        if let profile { _ = try store.update(id: profile.id, content: text) }
        else { _ = try store.importContent(text, selectedSubscriptionID: model.selected?.subscriptionID, asNew: true) }
      }
      baseline = draft.composed()
      // The Routing tab shows a profile just made.
      if profile == nil {
        model.reload()
        if let id = model.routingProfiles.map(\.id).first(where: { !known.contains($0) }) { model.routingViewedID = id }
      }
      // A page under a sheet does not go back: the change list closes first.
      if showChanges { showChanges = false; try? await Task.sleep(for: .milliseconds(450)) }
      dismiss()
    }
  }
}

extension RoutingEditor {
  /// Custom DNS's Save: its DNS fields as the domain checks them, and the choice of them for every server, in one
  /// settings change. A refusal keeps the page open with the error and the working settings as they were.
  fileprivate func saveCustomDNS() {
    model.launch {
      let fields = try draft.validated().filter { RoutingDraft.customDNSFields.contains($0.key) }
      guard let text = RoutingDomainDecoder.customDNSText(fields) else { throw IOSAppError.invalidSettings }
      var next = model.settings
      next.customDNS = text
      next.profileDNSMode = "custom"
      try await model.saveSettings(next)
      baseline = draft.composed()
      if showChanges { showChanges = false; try? await Task.sleep(for: .milliseconds(450)) }
      dismiss()
    }
  }
}

/// The lists of each set of files, read once while the app runs.
@MainActor final class RoutingListsCache {
  static let shared = RoutingListsCache()
  private var lists: [RoutingFiles: RoutingListsData] = [:]
  func lists(_ files: RoutingFiles) async -> RoutingListsData? {
    if let known = lists[files] { return known }
    guard let data = try? await RoutingExplain.lists(files: files) else { return nil }
    if lists.count > 8 { lists.removeAll() }
    lists[files] = data
    return data
  }
}
