import XCTest
import UIKit

// The first run and every way to add a server, and the pages of a subscription, a group and a server.
final class ElarniImportUITests: XCTestCase {
  @MainActor
  func testMalformedImportKeepsAppUsable() throws {
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    importClipboard(app, text: "not a configuration")
    XCTAssertTrue(app.alerts.firstMatch.waitForExistence(timeout: 10))
    app.alerts.buttons["OK"].tap()
    XCTAssertFalse(app.textViews["importText"].exists)
    importClipboard(app, text: "  \n ")
    XCTAssertTrue(app.alerts.firstMatch.waitForExistence(timeout: 5))
    XCTAssertTrue(app.alerts.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "clipboard is empty")).firstMatch.exists)
    app.alerts.buttons["OK"].tap()
    importClipboard(app, text: "socks://127.0.0.1:1080#Recovered")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 10))
    XCTAssertEqual(app.buttons["selectedServer"].label, "Recovered")
  }

  // App Review 5.4: the data notice covers the app before any use, and Continue dismisses it for good.
  @MainActor
  func testPrivacyNoticeShowsOnceBeforeUse() throws {
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString, "--privacy-notice"]
    app.launch()
    XCTAssertTrue(app.staticTexts["privacy.title"].waitForExistence(timeout: 10))
    XCTAssertTrue(app.descendants(matching: .any)["privacy.policy"].exists)
    XCTAssertFalse(app.buttons["import"].isHittable)
    app.buttons["privacy.continue"].tap()
    XCTAssertTrue(app.buttons["import"].waitForExistence(timeout: 5))
    XCTAssertTrue(app.buttons["import"].isHittable)
    app.terminate()
    app.launch()
    XCTAssertTrue(app.buttons["import"].waitForExistence(timeout: 10))
    XCTAssertFalse(app.staticTexts["privacy.title"].exists)
  }

  // A subscription link can be what opens Elarni for the first time: its import question waits for Continue.
  @MainActor
  func testLinkOpenedUnderThePrivacyNoticeAsksAfterContinue() throws {
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString, "--privacy-notice"]
    app.launch()
    XCTAssertTrue(app.staticTexts["privacy.title"].waitForExistence(timeout: 10))
    app.open(URL(string: "incy://import/https://127.0.0.1:9/sub")!)
    XCTAssertTrue(app.buttons["privacy.continue"].waitForExistence(timeout: 10))
    sleep(2)
    XCTAssertFalse(app.alerts.firstMatch.exists)
    app.buttons["privacy.continue"].tap()
    XCTAssertTrue(app.alerts["Add this subscription?"].waitForExistence(timeout: 10))
  }

  // A link is asked about by what it adds and from where, with both answers in sight; Cancel adds nothing, Add adds it once.
  @MainActor
  func testALinkIsAskedAboutBeforeItAddsAnything() throws {
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    XCTAssertTrue(app.buttons["import"].waitForExistence(timeout: 10))
    let link = URL(string: "incy://import/socks://127.0.0.1:1080#Asked")!
    let alert = app.alerts["Add this server?"]
    app.open(link)
    XCTAssertTrue(alert.waitForExistence(timeout: 10))
    XCTAssertTrue(alert.staticTexts["127.0.0.1\nSOCKS · Asked"].exists, alert.debugDescription)
    XCTAssertTrue(alert.buttons["Cancel"].isHittable)
    alert.buttons["Cancel"].tap()
    XCTAssertTrue(alert.waitForNonExistence(timeout: 5))
    XCTAssertFalse(app.buttons["selectedServer"].waitForExistence(timeout: 2))
    app.open(link)
    XCTAssertTrue(alert.waitForExistence(timeout: 10))
    alert.buttons["Add"].tap()
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 10))
    XCTAssertEqual(app.buttons["selectedServer"].label, "Asked")
    XCTAssertFalse(app.alerts.firstMatch.exists)
  }

  // Home's toolbar refreshes every subscription with a link, beside Import; the user's own servers have none to refresh.
  @MainActor
  func testHomeToolbarRefreshesEverySubscription() throws {
    let feed = try FeedFixture(body: "socks://127.0.0.1:1080#Feed%20First\n")
    defer { feed.stop() }
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    importClipboard(app, text: "socks://127.0.0.1:1081#Own%20server")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 10))
    let refresh = app.buttons["refreshAllSubscriptions"]
    XCTAssertFalse(refresh.exists, "a list of the user's own servers offers a refresh")
    importClipboard(app, text: "http://127.0.0.1:\(feed.port)/feed")
    let approval = app.alerts["Subscription approval"]
    while approval.waitForExistence(timeout: 5) {
      approval.buttons["Continue"].tap()
      XCTAssertTrue(approval.waitForNonExistence(timeout: 5))
    }
    XCTAssertTrue(app.buttons["server.Feed First"].waitForExistence(timeout: 10))
    XCTAssertTrue(refresh.waitForExistence(timeout: 5))
    XCTAssertEqual(refresh.label, "Refresh all subscriptions")
    XCTAssertLessThan(refresh.frame.maxX, app.buttons["import"].frame.minX)
    // The import's own work ends before the button takes a tap.
    wait(for: [expectation(for: NSPredicate(format: "isEnabled == true"), evaluatedWith: refresh)], timeout: 10)
    let shot = XCTAttachment(screenshot: app.screenshot()); shot.name = "home-refresh-all"; shot.lifetime = .keepAlways; add(shot)
    let downloads = feed.requests
    feed.body = "socks://127.0.0.1:1080#Feed%20First\nsocks://127.0.0.1:1082#Feed%20Second\n"
    refresh.tap()
    // The list is lazy and the new server is last, below the screen.
    let second = app.buttons["server.Feed Second"]
    let deadline = Date().addingTimeInterval(15)
    while !second.exists && Date() < deadline { app.swipeUp() }
    XCTAssertTrue(second.exists, "the button did not refresh the subscription (downloads \(feed.requests - downloads))")
    XCTAssertEqual(feed.requests, downloads + 1)
    XCTAssertFalse(approval.exists, "an approved subscription asked again")
  }

  // A pasted or file import that left servers out says so on its own page, as a subscription does.
  @MainActor
  func testALocalImportNamesTheServersItLeftOut() throws {
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    importClipboard(app, text: "socks://127.0.0.1:1080#Kept\nunknown://broken")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    app.tabBars.buttons["Subscriptions"].tap()
    // The same menu on Subscriptions; Rename asks for the name.
    app.staticTexts["Local profiles"].firstMatch.press(forDuration: 1)
    XCTAssertTrue(app.buttons["Rename"].waitForExistence(timeout: 5), "Subscriptions has no touch-and-hold menu")
    app.buttons["Rename"].tap()
    XCTAssertTrue(app.alerts["Rename group"].waitForExistence(timeout: 5))
    app.alerts.buttons["Cancel"].tap()
    // Deleting it asks about a group, and names no provider routing: a pasted group has none.
    app.staticTexts["Local profiles"].firstMatch.press(forDuration: 1)
    XCTAssertTrue(app.buttons["Delete group"].waitForExistence(timeout: 5))
    app.buttons["Delete group"].tap()
    let asking = app.staticTexts["Delete this group and its servers?"]
    XCTAssertTrue(asking.waitForExistence(timeout: 5))
    XCTAssertTrue(app.staticTexts["If it contains the selected server, the VPN will disconnect."].exists)
    // As a popover the dialog has no Cancel: a tap outside it keeps the group.
    if app.buttons["Cancel"].exists { app.buttons["Cancel"].tap() } else { app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.75)).tap() }
    XCTAssertTrue(asking.waitForNonExistence(timeout: 5))
    app.staticTexts["Local profiles"].firstMatch.tap()
    let notice = app.staticTexts["Servers not added"]
    XCTAssertTrue(notice.waitForExistence(timeout: 5), "a local import hides the servers it left out")
    XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", "1 (unknown)")).firstMatch.exists)
    XCTAssertFalse(app.staticTexts["Device ID"].exists, "a local import shows a provider device ID")
  }

  // Elarni ships no servers, so an empty Home says where one comes from and adds it from there.
  @MainActor
  func testEmptyHomeWalksThroughTheFirstServer() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    let steps = app.staticTexts["Get connected in three steps"]
    XCTAssertTrue(steps.waitForExistence(timeout: 10))
    for text in ["Elarni has no servers of its own", "iOS asks once to allow the VPN configuration"] {
      XCTAssertTrue(app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", text)).firstMatch.exists, text)
    }
    XCTAssertTrue(app.buttons["Open file"].exists)
    XCTAssertTrue(app.buttons["Scan QR code"].exists)
    let monitor = addUIInterruptionMonitor(withDescription: "Clipboard permission") { alert in
      let allow = alert.buttons["Allow Paste"]
      guard allow.exists else { return false }
      allow.tap(); return true
    }
    defer { removeUIInterruptionMonitor(monitor) }
    UIPasteboard.general.string = "socks://127.0.0.1:1080#Onboarding"
    let paste = app.buttons["Paste from clipboard"]
    XCTAssertTrue(paste.exists)
    XCTAssertLessThan(paste.frame.height, 60)
    paste.tap()
    let allow = XCUIApplication(bundleIdentifier: "com.apple.springboard").buttons["Allow Paste"]
    if allow.waitForExistence(timeout: 2) { allow.tap() }
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    XCTAssertEqual(app.buttons["selectedServer"].label, "Onboarding")
    XCTAssertFalse(steps.exists)
  }

  // Enter subscription URL takes only a subscription's link: a refused one stays in the field with the reason, Cancel
  // adds nothing, and a subscription whose first download fails stays in Subscriptions to retry.
  @MainActor
  func testEnterSubscriptionURLKeepsTheDraftAndAddsOnlyASubscription() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    let enter = app.buttons.matching(NSPredicate(format: "label == 'Enter subscription URL'")).firstMatch
    XCTAssertTrue(enter.waitForExistence(timeout: 10))
    enter.tap()
    let field = app.textFields["subscriptionURL.field"], add = app.buttons["subscriptionURL.add"]
    XCTAssertTrue(field.waitForExistence(timeout: 5))
    XCTAssertFalse(add.isEnabled)
    field.tap()
    field.typeText("http://127.0.0.1:8080")
    add.tap()
    let error = app.staticTexts["subscriptionURL.error"]
    XCTAssertTrue(error.waitForExistence(timeout: 5))
    XCTAssertTrue(error.label.contains("not a subscription link"), error.label)
    XCTAssertEqual(field.value as? String, "http://127.0.0.1:8080")
    app.buttons["Cancel"].tap()
    XCTAssertTrue(field.waitForNonExistence(timeout: 5))
    XCTAssertTrue(app.staticTexts["Get connected in three steps"].exists)

    // From the Import menu.
    app.buttons["import"].tap()
    let item = app.buttons.matching(NSPredicate(format: "identifier == 'link' AND label == 'Enter subscription URL'")).firstMatch
    XCTAssertTrue(item.waitForExistence(timeout: 5))
    item.tap()
    XCTAssertTrue(field.waitForExistence(timeout: 5))
    XCTAssertFalse(add.isEnabled, "the last draft came back")
    field.tap()
    field.typeText("https://typed-link.invalid/feed")
    add.tap()
    XCTAssertTrue(field.waitForNonExistence(timeout: 10))
    let alert = app.alerts["Couldn’t complete the operation"]
    XCTAssertTrue(alert.waitForExistence(timeout: 15))
    alert.buttons["OK"].tap()
    app.tabBars.buttons["Subscriptions"].tap()
    // iPhone names a subscription that never downloaded by its place in the list.
    let kept = app.buttons.matching(NSPredicate(format: "label CONTAINS '0 servers' AND label CONTAINS 'Last update failed'"))
    XCTAssertTrue(kept.firstMatch.waitForExistence(timeout: 5))
    XCTAssertEqual(kept.count, 1)
  }

  // New server adds the one server typed into its form, with nothing downloaded: a field the core refuses stays named
  // with the draft, and Add stores the server as a pasted link would.
  @MainActor
  func testNewServerAddsOneTypedServer() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    let start = app.buttons.matching(NSPredicate(format: "label == 'New server'")).firstMatch
    XCTAssertTrue(start.waitForExistence(timeout: 10))
    start.tap()
    let add = app.buttons["newServer.add"], host = app.textFields["newServer.host"]
    XCTAssertTrue(add.waitForExistence(timeout: 5))
    add.tap()
    let error = app.staticTexts["newServer.error"]
    XCTAssertTrue(error.waitForExistence(timeout: 5))
    XCTAssertTrue(error.label.contains("Address") && error.label.contains("Required"), error.label)
    // The UUID is a secret: it is typed into a masked field.
    XCTAssertTrue(app.secureTextFields["newServer.id"].exists)
    app.textFields["newServer.name"].tap()
    app.textFields["newServer.name"].typeText("Typed server")
    host.tap()
    host.typeText("127.0.0.1")
    XCTAssertFalse(error.exists, "editing clears the reason")
    app.textFields["newServer.port"].tap()
    app.textFields["newServer.port"].typeText("8443")
    app.secureTextFields["newServer.id"].tap()
    app.secureTextFields["newServer.id"].typeText("00000000-0000-4000-8000-000000000001")
    add.tap()
    XCTAssertTrue(add.waitForNonExistence(timeout: 10))
    // It is the selected server on Home, in the local group a pasted link joins.
    XCTAssertTrue(app.staticTexts["Typed server"].firstMatch.waitForExistence(timeout: 10))
    app.tabBars.buttons["Subscriptions"].tap()
    let local = app.buttons.matching(NSPredicate(format: "label CONTAINS 'Local profiles' AND label CONTAINS '1 server'"))
    XCTAssertTrue(local.firstMatch.waitForExistence(timeout: 5))
  }

  // With no routing profile yet, a subscription's routing choice offers New profile, which asks only for a name; its
  // Create adds one profile that the choice then lists, without assigning it.
  @MainActor
  func testEmptyRoutingChoiceOffersNewProfile() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    XCTAssertTrue(app.buttons["import"].waitForExistence(timeout: 10))
    importClipboard(app, text: "socks://127.0.0.1:1080#Fixture")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    app.tabBars.buttons["Subscriptions"].tap()
    let group = app.buttons.matching(NSPredicate(format: "label CONTAINS %@", "Local profiles")).firstMatch
    XCTAssertTrue(group.waitForExistence(timeout: 5))
    group.tap()
    let create = app.buttons["subscription.newRoutingProfile"]
    reveal(create, in: app)
    create.tap()
    let confirm = app.alerts["New profile"].buttons["Create"]
    XCTAssertTrue(confirm.waitForExistence(timeout: 5))
    confirm.tap()
    XCTAssertTrue(create.waitForNonExistence(timeout: 10), "the new profile did not replace New profile")
    // The choice now offers it and still says the subscription uses none.
    let choice = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Routing profile'")).firstMatch
    waitUntilEnabled(choice)
    XCTAssertTrue(choice.label.contains("App default"), choice.label)
  }

  @MainActor
  func testImportedGroupCanBeManagedWithoutRoutingProfiles() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    importClipboard(app, text: "socks://127.0.0.1:1080#Audit%20fixture")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    app.tabBars.buttons["Subscriptions"].tap()
    let group = app.buttons.matching(NSPredicate(format: "label CONTAINS %@", "Local profiles")).firstMatch
    XCTAssertTrue(group.waitForExistence(timeout: 5))
    group.tap()
    let rename = app.buttons["Rename"]
    reveal(rename, in: app)
    XCTAssertTrue(rename.isEnabled)
    rename.tap()
    let nameField = app.alerts.textFields["Name"]
    XCTAssertTrue(nameField.waitForExistence(timeout: 5))
    replace(nameField, text: "Renamed group")
    app.alerts.buttons["Save"].tap()
    XCTAssertTrue(app.navigationBars["Renamed group"].waitForExistence(timeout: 5))
  }

  // A server's page opens its stored Xray JSON. Typed quotes and dashes stay plain, so the JSON stays valid,
  // and Save waits for a change.
  @MainActor
  func testServerConfigurationOpensItsJSON() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    importClipboard(app, text: "socks://127.0.0.1:1080#Config%20fixture")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    app.buttons["selectedServer"].tap()
    let details = app.buttons["details.Config fixture"]
    XCTAssertTrue(details.waitForExistence(timeout: 5))
    reveal(details, in: app)
    details.tap()
    XCTAssertTrue(app.navigationBars["Config fixture"].waitForExistence(timeout: 5))
    let open = app.buttons["server-config"]
    reveal(open, in: app)
    open.tap()
    let editor = app.textViews["server-config-editor"]
    XCTAssertTrue(editor.waitForExistence(timeout: 5))
    let text = try XCTUnwrap(editor.value as? String)
    let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    XCTAssertEqual((object["outbounds"] as? [[String: Any]])?.first?["protocol"] as? String, "socks")
    XCTAssertTrue(text.contains("127.0.0.1"))
    let save = app.buttons["server-config-save"]
    XCTAssertFalse(save.isEnabled)
    let image = XCTAttachment(screenshot: app.screenshot()); image.name = "Server configuration"; image.lifetime = .keepAlways; add(image)
    editor.tap()
    editor.typeText("\"a--b\"")
    XCTAssertTrue((editor.value as? String)?.contains("\"a--b\"") == true, "smart punctuation changed the typed JSON")
    XCTAssertTrue(save.isEnabled)
    app.navigationBars["Configuration"].buttons["Cancel"].tap()
    let discard = app.buttons["Discard"]
    XCTAssertTrue(discard.waitForExistence(timeout: 5))
    discard.tap()
    XCTAssertTrue(editor.waitForNonExistence(timeout: 5))
    XCTAssertTrue(app.navigationBars["Config fixture"].exists)
  }
}
