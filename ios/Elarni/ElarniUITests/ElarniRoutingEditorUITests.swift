import XCTest

// The routing editors: rules, DNS and JSON.
final class ElarniRoutingEditorUITests: XCTestCase {
  @MainActor
  func testRoutingStructuredAndJSONEditorsPreserveRules() throws {
    let app = launchApp()
    app.tabBars.buttons["Routing"].tap()
    app.buttons["New profile"].tap()
    // New profile asks only for a name; nothing is created without one.
    let alert = app.alerts["New profile"]
    let name = alert.textFields["Profile name"]
    XCTAssertTrue(name.waitForExistence(timeout: 5))
    XCTAssertEqual(name.value as? String, "My routing")
    name.coordinate(withNormalizedOffset: CGVector(dx: 0.98, dy: 0.5)).tap()
    name.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: "My routing".count))
    XCTAssertFalse(alert.buttons["Create"].isEnabled)
    name.typeText("Acceptance rules")
    alert.buttons["Create"].tap()
    // The Routing page stays and shows the new profile; its rules are not opened.
    let picker = app.buttons["routing.picker"]
    XCTAssertTrue(picker.waitForExistence(timeout: 10))
    XCTAssertFalse(app.buttons["Advanced"].exists)
    XCTAssertTrue(picker.label.contains("Acceptance rules"), picker.label)
    routingAction(app, "Edit JSON")
    let json = app.textViews["Routing JSON"]
    XCTAssertTrue(json.waitForExistence(timeout: 5))
    let source = "{\"Name\":\"Acceptance rules\",\"GlobalProxy\":true,\"RemoteDNSType\":\"DoU\",\"RemoteDNSIP\":\"1.1.1.1\",\"DomesticDNSType\":\"DoU\",\"DomesticDNSIP\":\"1.1.1.1\",\"BlockSites\":[\"example.invalid\"],\"DnsHosts\":{\"fixture.test\":\"192.0.2.10\"}}"
    replace(json, text: source)
    app.buttons["Save"].tap()
    XCTAssertTrue(app.descendants(matching: .any)["routing.chip.example.invalid"].waitForExistence(timeout: 10), "the path does not show the saved rule")
    routingAction(app, "Edit routing and DNS")
    // The page's DNS card is under the sheet: the editor's segment.
    app.segmentedControls.buttons["DNS"].tap()
    let host = app.textFields["Hostname"]
    for _ in 0..<6 where !host.isHittable { app.swipeUp() }
    XCTAssertTrue(host.isHittable)
    XCTAssertEqual(host.value as? String, "fixture.test")
    XCTAssertEqual(app.textFields["Address"].value as? String, "192.0.2.10")
    app.buttons["Save"].tap()
    routingAction(app, "Edit JSON")
    XCTAssertTrue(json.waitForExistence(timeout: 5))
    let saved = try XCTUnwrap((json.value as? String)?.data(using: .utf8))
    let object = try XCTUnwrap(JSONSerialization.jsonObject(with: saved) as? [String: Any])
    XCTAssertEqual(object["BlockSites"] as? [String], ["example.invalid"])
    XCTAssertEqual(object["DnsHosts"] as? [String: String], ["fixture.test": "192.0.2.10"])
    app.buttons["Cancel"].tap()
    app.terminate(); app.launch()
    app.tabBars.buttons["Routing"].tap()
    // No server runs it, so after a restart the picker offers it.
    XCTAssertTrue(picker.waitForExistence(timeout: 10))
    picker.tap()
    let profile = app.buttons.matching(NSPredicate(format: "label CONTAINS %@", "Acceptance rules")).firstMatch
    XCTAssertTrue(profile.waitForExistence(timeout: 10))
    profile.tap()
    XCTAssertTrue(app.descendants(matching: .any)["routing.chip.example.invalid"].waitForExistence(timeout: 10))
    let attachment = XCTAttachment(screenshot: app.screenshot()); attachment.name = "Routing profiles"; attachment.lifetime = .keepAlways; add(attachment)
  }

  // The rules editor, pushed from the Rules card: "+ Add" explains a typed rule and adds it to its group, the change
  // bar counts it and undoes it line by line, a chip's sheet moves its rule to another group, Back with changes
  // asks first, and Save puts the rules on the path.
  @MainActor
  func testRoutingEditorAddsUndoesMovesAndSaves() throws {
    try routingEditor(language: nil, words: EditorWords(explain: "example.org and its subdomains.", oneChange: "1 change", twoChanges: "2 changes",
      proxy: "Proxy", direct: "Direct", discard: "Discard", answer: "May stop at step 2:", dns: "DNS", advanced: "Advanced", rules: "Rules"))
  }

  @MainActor
  func testRoutingEditorInRussian() throws {
    try routingEditor(language: "ru", words: EditorWords(explain: "example.org и его поддомены.", oneChange: "1 изменение", twoChanges: "2 изменения",
      proxy: "Прокси", direct: "Напрямую", discard: "Не сохранять", answer: "Может остановиться на шаге 2:", dns: "DNS", advanced: "Дополнительно", rules: "Правила"))
  }

  private struct EditorWords { let explain, oneChange, twoChanges, proxy, direct, discard, answer, dns, advanced, rules: String }

  @MainActor
  private func routingEditor(language: String?, words: EditorWords) throws {
    let app = launchApp(language.map { ["-AppleLanguages", "(\($0))", "-AppleLocale", "\($0)_RU"] } ?? [])
    let suffix = language ?? "en"
    func shot(_ name: String) {
      let image = XCTAttachment(screenshot: app.screenshot()); image.name = "routing-editor-\(name)-\(suffix)"; image.lifetime = .keepAlways; add(image)
    }
    func element(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id] }
    func reach(_ item: XCUIElement) {
      XCTAssertTrue(item.waitForExistence(timeout: 10), item.description)
      for _ in 0..<6 where !item.isHittable { app.swipeUp() }
      XCTAssertTrue(item.isHittable, item.description)
    }
    let importLabel = language == "ru" ? "Вставить из буфера обмена" : "Paste from clipboard"
    importClipboard(app, text: "socks://127.0.0.1:1080#Fixture", importLabel: importLabel)
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    importClipboard(app, text: Self.pathProfile, importLabel: importLabel)
    XCTAssertTrue(app.buttons["routing.use"].waitForExistence(timeout: 15))
    tapWhenEnabled(app.buttons["routing.use"])
    XCTAssertTrue(element("routing.chip.domain:ru").waitForExistence(timeout: 10))

    // The Rules card opens the editor on its Rules tab.
    element("routing.step.rules.open").tap()
    // It shows every rule, also those the page folds into "N more" on a narrow iPhone.
    for rule in ["domain:ru", "geosite:category-ru", "full:intranet.example"] {
      let chip = app.buttons["routing.editor.chip.direct.\(rule)"]
      XCTAssertTrue(chip.waitForExistence(timeout: 5), "\(rule) is not in the editor")
    }
    let addDirect = app.buttons["routing.editor.add.direct"]
    func addToDirect() {
      reach(addDirect)
      // A row that does something has its title translated.
      if language == "ru" { XCTAssertEqual(addDirect.label, "Добавить") }
      addDirect.tap()
      let field = element("routing.add.field")
      XCTAssertTrue(field.waitForExistence(timeout: 5))
      field.tap()
      field.typeText("domain:example.org")
      let explain = element("routing.add.explain")
      XCTAssertTrue(explain.waitForExistence(timeout: 5), "the typed rule is not explained")
      XCTAssertEqual(explain.label, words.explain)
    }
    addToDirect()
    shot("add")
    app.buttons["routing.add.confirm"].tap()
    let added = app.buttons["routing.editor.chip.direct.domain:example.org"]
    XCTAssertTrue(added.waitForExistence(timeout: 5), "the rule is not in Direct")
    let bar = app.buttons["routing.changes"]
    XCTAssertTrue(bar.waitForExistence(timeout: 5))
    XCTAssertTrue(bar.label.contains(words.oneChange), bar.label)

    // The change list undoes the line; with nothing left the bar goes.
    bar.tap()
    let undo = app.buttons["routing.change.0.undo"]
    XCTAssertTrue(undo.waitForExistence(timeout: 5))
    undo.tap()
    XCTAssertTrue(bar.waitForNonExistence(timeout: 5), "the change was not undone")
    XCTAssertFalse(added.exists)

    addToDirect()
    app.buttons["routing.add.confirm"].tap()
    XCTAssertTrue(added.waitForExistence(timeout: 5))
    app.swipeDown(); app.swipeDown()
    shot("rules")
    bar.tap()
    XCTAssertTrue(app.buttons["routing.change.0.undo"].waitForExistence(timeout: 5))
    shot("changes")
    app.swipeDown(velocity: .fast)
    XCTAssertTrue(bar.waitForExistence(timeout: 5))

    // A chip's sheet moves its rule to another group.
    let tracker = app.buttons["routing.editor.chip.block.keyword:tracker"]
    reach(tracker)
    tracker.tap()
    let group = app.segmentedControls["routing.chipSheet.group"]
    XCTAssertTrue(group.waitForExistence(timeout: 5))
    XCTAssertTrue(element("routing.chipSheet.words").waitForExistence(timeout: 5), "the sheet does not say what the rule matches")
    shot("chip")
    group.buttons[words.proxy].tap()
    XCTAssertTrue(app.buttons["routing.editor.chip.proxy.keyword:tracker"].waitForExistence(timeout: 5), "the rule did not move to Proxy")
    XCTAssertFalse(app.buttons["routing.editor.chip.block.keyword:tracker"].exists)
    XCTAssertTrue(bar.label.contains(words.twoChanges), bar.label)

    // The other tabs.
    app.swipeDown(); app.swipeDown()
    app.segmentedControls["routing.editor.section"].buttons[words.dns].tap()
    XCTAssertTrue(element("routing.editor.dns.0").waitForExistence(timeout: 5))
    XCTAssertTrue(element("routing.editor.dns.1").exists)
    shot("dns")
    // Add lookup › System DNS: the network's own DNS first, only for the names typed into it.
    let addLookup = element("routing.editor.dns.addLookup")
    app.swipeUp()
    reach(addLookup)
    shot("dns-add")
    let addSystem = app.buttons["routing.editor.dns.addSystem"]
    // A tap while the list still scrolls only stops it: tap again until the menu is open.
    for _ in 0..<3 where !addSystem.exists {
      addLookup.tap()
      _ = addSystem.waitForExistence(timeout: 3)
    }
    XCTAssertTrue(addSystem.exists, "Add lookup did not open its menu")
    addSystem.tap()
    let systemName = app.textFields["routing.editor.dns.system.add"]
    XCTAssertTrue(systemName.waitForExistence(timeout: 5))
    // The new row is at the top of the list: bring it out from under the bar.
    for _ in 0..<4 where systemName.frame.minY < 200 { app.swipeDown() }
    reach(systemName)
    systemName.tap()
    systemName.typeText("*.internal.lan\n")
    XCTAssertTrue(element("routing.editor.dns.system.*.internal.lan").waitForExistence(timeout: 5))
    shot("dns-system")
    for _ in 0..<4 { app.swipeDown() }
    app.segmentedControls["routing.editor.section"].buttons[words.advanced].tap()
    XCTAssertTrue(element("routing.editor.strategy").waitForExistence(timeout: 5))
    shot("advanced")
    // Undo takes back one visit to a field and leaves the edits before it.
    let name = app.textFields["routing.editor.name"], undoStep = app.buttons["routing.editor.undo"]
    let before = bar.label
    for _ in 0..<2 {
      name.tap()
      name.typeText("zz")
      app.textFields["routing.editor.geosite"].tap()
    }
    let typed = try XCTUnwrap(name.value as? String)
    XCTAssertEqual(typed.filter { $0 == "z" }.count, 4, typed)
    undoStep.tap()
    XCTAssertEqual((name.value as? String)?.filter { $0 == "z" }.count, 2)
    undoStep.tap()
    XCTAssertEqual(name.value as? String, "Path rules")
    XCTAssertEqual(bar.label, before)
    for _ in 0..<4 where !app.segmentedControls["routing.editor.section"].isHittable { app.swipeDown() }
    app.segmentedControls["routing.editor.section"].buttons[words.rules].tap()

    // Back with unsaved changes asks first; keeping them stays on the page.
    app.buttons["routing.editor.back"].tap()
    let discard = app.buttons[words.discard]
    XCTAssertTrue(discard.waitForExistence(timeout: 5), "Back left without asking")
    let keep = app.buttons.matching(NSPredicate(format: "label IN %@", ["Cancel", "Отмена"])).firstMatch
    // As a popover the dialog has no Cancel: a tap outside it keeps editing.
    if keep.exists { keep.tap() } else { app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.75)).tap() }
    XCTAssertTrue(discard.waitForNonExistence(timeout: 5))
    XCTAssertTrue(bar.exists, "keeping the changes lost them")

    // Save: the path sends the site to Direct by the new rule.
    app.buttons["routing.editor.save"].tap()
    let search = app.searchFields.firstMatch
    XCTAssertTrue(search.waitForExistence(timeout: 10), "Save did not go back to the path")
    search.tap()
    search.typeText("www.example.org")
    let answer = element("routing.check.answer")
    waitForAnswer(answer, words.answer, words.direct)
    XCTAssertTrue(element("routing.chip.domain:example.org.ring").waitForExistence(timeout: 5), "the saved rule is not on the path")
  }

  @MainActor
  private func routingAction(_ app: XCUIApplication, _ action: String) {
    let menu = app.buttons["routing.actions"]
    XCTAssertTrue(menu.waitForExistence(timeout: 10))
    tapWhenEnabled(menu)
    XCTAssertTrue(app.buttons[action].waitForExistence(timeout: 5), action)
    app.buttons[action].tap()
  }
}
