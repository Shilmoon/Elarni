import XCTest

// The Routing tab: the path a connection takes, its warnings and its DNS.
final class ElarniRoutingUITests: XCTestCase {
  // The Routing tab is the path a connection takes: the steps in order, each group's chips in order; a checked
  // site gives one answer, marks its rule and dims the rest; clearing the check restores the path.
  @MainActor
  func testRoutingPathShowsStepsAndChecksASite() throws {
    try routingPath(language: nil, words: RoutingWords(answer: "May stop at step 2:", rule: "All .ru sites", duplicate: "Duplicate", turnedOff: "is turned off"))
  }

  @MainActor
  func testRoutingPathInRussian() throws {
    try routingPath(language: "ru", words: RoutingWords(answer: "Может остановиться на шаге 2:", rule: "Все сайты .ru", duplicate: "Дублировать", turnedOff: "выключен"))
  }

  private struct RoutingWords { let answer, rule, duplicate, turnedOff: String }

  @MainActor
  private func routingPath(language: String?, words: RoutingWords) throws {
    let app = launchApp(language.map { ["-AppleLanguages", "(\($0))", "-AppleLocale", "\($0)_RU"] } ?? [])
    let suffix = language ?? "en"
    func shot(_ name: String) {
      let image = XCTAttachment(screenshot: app.screenshot()); image.name = "routing-\(name)-\(suffix)"; image.lifetime = .keepAlways; add(image)
    }
    func element(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id] }
    importClipboard(app, text: "socks://127.0.0.1:1080#Fixture", importLabel: language == "ru" ? "Вставить из буфера обмена" : "Paste from clipboard")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    // The tab opens on an imported profile; the subscription runs none until it is used for it.
    importClipboard(app, text: Self.pathProfile, importLabel: language == "ru" ? "Вставить из буфера обмена" : "Paste from clipboard")
    let picker = app.buttons["routing.picker"]
    XCTAssertTrue(picker.waitForExistence(timeout: 15))
    XCTAssertTrue(picker.label.contains("Path rules"), picker.label)
    let viewing = element("routing.viewing")
    XCTAssertTrue(viewing.waitForExistence(timeout: 5), "the strip does not say the subscription runs another profile")
    tapWhenEnabled(app.buttons["routing.use"])
    XCTAssertTrue(viewing.waitForNonExistence(timeout: 10))
    // The bar's icons draw in Import's color, not the accent.
    let refresh = app.buttons["routing.refresh"]
    expectation(for: NSPredicate(format: "isEnabled == true"), evaluatedWith: refresh)
    waitForExpectations(timeout: 10)
    let screen = app.screenshot().image
    let ink = [app.buttons["import"], refresh, app.buttons["routing.actions"]].map { darkestPixel(in: $0.frame, of: screen) }
    for color in ink.dropFirst() {
      XCTAssertLessThan(zip(color, ink[0]).map { abs($0 - $1) }.max() ?? 0, 6, "toolbar ink differs: \(ink)")
    }
    let network = element("routing.step.network"), rules = element("routing.step.rules"), other = element("routing.step.other")
    XCTAssertTrue(element("routing.chip.domain:ru").waitForExistence(timeout: 10), "the rules show no chips")
    // Steps in order, then DNS.
    XCTAssertLessThan(network.frame.minY, rules.frame.minY)
    XCTAssertLessThan(rules.frame.minY, other.frame.minY)
    XCTAssertLessThan(other.frame.minY, element("routing.dns").frame.minY)
    // Groups in the order they run, and chips in their order: named lists and labels before single sites.
    let block = element("routing.lane.block"), direct = element("routing.lane.direct"), proxy = element("routing.lane.proxy")
    XCTAssertLessThan(block.frame.minY, direct.frame.minY)
    XCTAssertLessThan(direct.frame.minY, proxy.frame.minY)
    let tld = element("routing.chip.domain:ru"), list = element("routing.chip.geosite:category-ru"), site = element("routing.chip.full:intranet.example")
    XCTAssertTrue(tld.label.contains(words.rule), tld.label)
    // Longer words and a narrow iPhone fill two rows sooner: the last chips fold into "N more", the single
    // site first. The editor shows them all.
    let shown = [list, site].filter(\.exists), listShown = list.exists
    if shown.count < 2 {
      let more = direct.descendants(matching: .any)["routing.more"]
      XCTAssertTrue(more.exists && more.label.contains("\(2 - shown.count)"), "chips are missing without \"N more\"")
    }
    if listShown {
      XCTAssertTrue(tld.frame.minY < list.frame.minY || tld.frame.minX < list.frame.minX, "chips out of order")
    }
    if site.exists {
      XCTAssertTrue(listShown && (list.frame.minY < site.frame.minY || list.frame.minX < site.frame.minX), "a single site comes before a list")
    }
    XCTAssertTrue(direct.frame.contains(CGPoint(x: tld.frame.midX, y: tld.frame.midY)), "domain:ru is not in Direct")
    shot("path")

    // A site: one answer, its rule ringed, the other steps, groups and chips dimmed.
    let search = app.searchFields.firstMatch
    XCTAssertTrue(search.waitForExistence(timeout: 5))
    search.tap()
    search.typeText("www.example.ru")
    let answer = element("routing.check.answer")
    waitForAnswer(answer, words.answer, words.rule)
    XCTAssertEqual(app.descendants(matching: .any).matching(identifier: "routing.check.answer").count, 1, "more than one answer")
    for id in ["routing.step.rules.stop", "routing.step.network.dim", "routing.step.other.dim", "routing.lane.block.dim",
               "routing.lane.proxy.dim", "routing.lane.direct", "routing.chip.domain:ru.ring"] + (listShown ? ["routing.chip.geosite:category-ru.dim"] : []) {
      XCTAssertTrue(element(id).waitForExistence(timeout: 5), id)
    }
    // Hide the keyboard for the picture; the check stays.
    search.typeText("\n")
    XCTAssertTrue(answer.exists)
    shot("check")
    // Clearing the check restores the path.
    // The field's own clear button.
    search.buttons.firstMatch.tap()
    XCTAssertEqual(search.value as? String ?? "", search.placeholderValue ?? "")
    XCTAssertTrue(answer.waitForNonExistence(timeout: 5))
    for id in ["routing.step.rules", "routing.step.network", "routing.lane.block", "routing.chip.domain:ru"] + (listShown ? ["routing.chip.geosite:category-ru"] : []) {
      XCTAssertTrue(element(id).waitForExistence(timeout: 5), id)
    }
    XCTAssertFalse(element("routing.step.rules.stop").exists)
    XCTAssertEqual(list.exists, listShown, "a check changed which chips fold")
    // Leave the search, so the toolbar is back.
    let close = app.buttons.matching(NSPredicate(format: "label IN %@", ["Close", "Cancel", "Закрыть", "Отменить", "Отмена"])).firstMatch
    XCTAssertTrue(close.waitForExistence(timeout: 5))
    close.tap()

    // The picker lists the profile, and the menu its actions.
    picker.tap()
    let item = app.collectionViews.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "Path rules")).firstMatch
    XCTAssertTrue(item.waitForExistence(timeout: 5), "the picker does not list the profile")
    shot("picker")
    item.tap()
    app.buttons["routing.actions"].tap()
    let duplicate = app.buttons[words.duplicate]
    XCTAssertTrue(duplicate.waitForExistence(timeout: 5))
    shot("menu")
    // The copy is shown, but the subscription still runs the original: the page says so.
    duplicate.tap()
    XCTAssertTrue(viewing.waitForExistence(timeout: 10))
    XCTAssertTrue(picker.label.contains("Path rules Copy"), picker.label)
    XCTAssertTrue(app.buttons["routing.use"].exists && app.buttons["routing.back"].exists)
    shot("viewing")
    // Turned off, its rules apply nowhere and the path shows none.
    let enabled = app.switches["routing.enabled"]
    XCTAssertTrue(enabled.waitForExistence(timeout: 5))
    // A toggle's label takes a tap at its centre; the switch is at the trailing edge.
    enabled.coordinate(withNormalizedOffset: CGVector(dx: 0.95, dy: 0.5)).tap()
    let off = app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", words.turnedOff)).firstMatch
    XCTAssertTrue(off.waitForExistence(timeout: 10))
    XCTAssertFalse(element("routing.chip.domain:ru").exists)
    shot("off")
    app.buttons["routing.back"].tap()
    XCTAssertTrue(viewing.waitForNonExistence(timeout: 5))
    XCTAssertTrue(element("routing.chip.domain:ru").waitForExistence(timeout: 10))
  }

  // Settings › DNS opens Custom DNS with nothing imported: its Save stores the resolvers and chooses them, and the
  // Routing tab's DNS card says which DNS is in force.
  @MainActor
  func testCustomDNSWorksWithoutAServerOrProfile() throws {
    let app = launchApp()
    app.tabBars.buttons["Settings"].tap()
    settingsCategory(app, "DNS")
    let open = app.buttons["settings.customDNS"]
    XCTAssertTrue(open.waitForExistence(timeout: 5))
    reveal(open, in: app)
    open.tap()
    XCTAssertTrue(app.navigationBars["Custom DNS"].waitForExistence(timeout: 5))
    // Its scope is said before Save, and it has no rules or other tabs.
    XCTAssertTrue(app.descendants(matching: .any)["routing.editor.customScope"].exists)
    XCTAssertFalse(app.segmentedControls["routing.editor.section"].exists)
    let remote = app.textFields["routing.editor.dns.ip.0"]
    XCTAssertTrue(remote.waitForExistence(timeout: 5))
    remote.coordinate(withNormalizedOffset: CGVector(dx: 0.95, dy: 0.5)).tap()
    let saved = remote.value as? String ?? ""
    remote.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: saved.count) + "9.9.9.9")
    app.buttons["routing.editor.save"].tap()
    XCTAssertTrue(app.navigationBars["Custom DNS"].waitForNonExistence(timeout: 10))
    XCTAssertTrue(app.staticTexts["9.9.9.9 · UDP, 1.1.1.1 · UDP"].waitForExistence(timeout: 5))
    app.tabBars.buttons["Routing"].tap()
    XCTAssertTrue(app.staticTexts["Custom DNS, chosen in Settings → DNS."].waitForExistence(timeout: 5))
    XCTAssertTrue(app.descendants(matching: .any)["routing.dns.customSummary"].exists)
    XCTAssertTrue(app.buttons["routing.dns.custom"].exists)
    XCTAssertFalse(app.buttons["routing.dns.editProfile"].exists)
  }

  // Strict with a rule that goes Direct: Settings, the Routing page and Home warn. Switch to Standard on Home saves the
  // level, and the warnings go.
  @MainActor
  func testStrictWithADirectRuleWarnsAndOffersStandard() throws {
    let app = launchApp()
    func element(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id] }
    importClipboard(app, text: "socks://127.0.0.1:1080#Fixture")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    importClipboard(app, text: #"{"Name":"Direct rules","DirectSites":["domain:example.com"],"RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#)
    XCTAssertTrue(app.buttons["routing.use"].waitForExistence(timeout: 15))
    tapWhenEnabled(app.buttons["routing.use"])
    XCTAssertTrue(element("routing.viewing").waitForNonExistence(timeout: 10))
    XCTAssertFalse(element("routing.strictWarning").exists)
    app.tabBars.buttons["Settings"].tap()
    settingsCategory(app, "Apps & routes")
    let killSwitch = app.buttons["killSwitch"]
    XCTAssertTrue(killSwitch.waitForExistence(timeout: 5))
    killSwitch.tap()
    menuChoice(app, "Strict", forward: true)
    XCTAssertTrue(element("strictDirectWarning").waitForExistence(timeout: 10))
    XCTAssertTrue(app.navigationBars["Apps & routes"].staticTexts["saveStatus"].waitForExistence(timeout: 10))
    app.tabBars.buttons["Routing"].tap()
    XCTAssertTrue(element("routing.strictWarning").waitForExistence(timeout: 10))
    app.tabBars.buttons["Home"].tap()
    let home = element("home.strictDirectWarning")
    XCTAssertTrue(home.waitForExistence(timeout: 10))
    let image = XCTAttachment(screenshot: app.screenshot()); image.name = "Home - Strict with Direct"; image.lifetime = .keepAlways; add(image)
    tapWhenEnabled(app.buttons["home.switchToStandard"])
    XCTAssertTrue(home.waitForNonExistence(timeout: 10))
    app.tabBars.buttons["Routing"].tap()
    XCTAssertTrue(element("routing.strictWarning").waitForNonExistence(timeout: 10))
    XCTAssertTrue(element("routing.standardDirectWarning").waitForExistence(timeout: 10))
    app.tabBars.buttons["Settings"].tap()
    XCTAssertTrue(killSwitch.waitForExistence(timeout: 5))
    XCTAssertTrue(killSwitch.label.contains("Standard"), killSwitch.label)
  }

  // A list on a local server downloads only when the user approves its address, and then without asking again.
  @MainActor
  func testARefreshAsksToApproveALocalListOnce() throws {
    let feed = try FeedFixture(body: "example.org\n")
    defer { feed.stop() }
    let app = launchApp()
    importClipboard(app, text: "socks://127.0.0.1:1080#Fixture")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    let address = "http://127.0.0.1:\(feed.port)"
    importClipboard(app, text: #"{"Name":"Local list","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","ManagedSources":[{"id":"list","url":"\#(address)/list.txt","destination":"direct","matchMode":"exact"}]}"#)
    let refresh = app.buttons["routing.refresh"], question = app.alerts["Review download destination"]
    XCTAssertTrue(refresh.waitForExistence(timeout: 15))
    tapWhenEnabled(refresh)
    XCTAssertTrue(question.waitForExistence(timeout: 10))
    let text = "This download uses an unencrypted HTTP connection. It contacts this device. Destinations: \(address)."
    XCTAssertTrue(question.staticTexts[text].exists, question.debugDescription)
    let image = XCTAttachment(screenshot: app.screenshot()); image.name = "routing-approval"; image.lifetime = .keepAlways; add(image)
    question.buttons["Cancel"].tap()
    XCTAssertTrue(question.waitForNonExistence(timeout: 5))
    XCTAssertEqual(feed.requests, 0)
    tapWhenEnabled(refresh)
    XCTAssertTrue(question.waitForExistence(timeout: 10))
    question.buttons["Continue"].tap()
    XCTAssertTrue(question.waitForNonExistence(timeout: 5))
    tapWhenEnabled(refresh)
    waitUntilEnabled(refresh)
    XCTAssertFalse(app.alerts.firstMatch.exists)
    XCTAssertEqual(feed.requests, 2)
  }

  // Each address of a redirect asks once, and the second approval keeps the first.
  @MainActor
  func testARefreshAsksOnceForEachAddressOfARedirect() throws {
    let feed = try FeedFixture(body: "example.org\n")
    defer { feed.stop() }
    let address = "http://127.0.0.1:\(feed.port)"
    let first = try FeedFixture(body: "", redirect: "\(address)/list.txt")
    defer { first.stop() }
    let app = launchApp()
    importClipboard(app, text: "socks://127.0.0.1:1080#Fixture")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    let origin = "http://127.0.0.1:\(first.port)"
    importClipboard(app, text: #"{"Name":"Redirected list","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","ManagedSources":[{"id":"list","url":"\#(origin)/list.txt","destination":"direct","matchMode":"exact"}]}"#)
    let refresh = app.buttons["routing.refresh"], question = app.alerts["Review download destination"]
    XCTAssertTrue(refresh.waitForExistence(timeout: 15))
    tapWhenEnabled(refresh)
    for destinations in [origin, "\(origin), \(address)"] {
      let names = NSPredicate(format: "label ENDSWITH %@", " Destinations: \(destinations).")
      XCTAssertTrue(question.staticTexts.matching(names).firstMatch.waitForExistence(timeout: 10), question.debugDescription)
      question.buttons["Continue"].tap()
    }
    XCTAssertTrue(question.waitForNonExistence(timeout: 5))
    waitUntilEnabled(refresh)
    XCTAssertEqual(feed.requests, 1)
    tapWhenEnabled(refresh)
    waitUntilEnabled(refresh)
    XCTAssertFalse(app.alerts.firstMatch.exists)
    XCTAssertEqual(feed.requests, 2)
  }
}
