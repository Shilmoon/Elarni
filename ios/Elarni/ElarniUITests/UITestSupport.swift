import XCTest
import UIKit
import Network

// Helpers the UI test classes share.
extension XCTestCase {
  /// A routing profile with site rules, in the order the groups run (Block, Direct, Proxy). Lists are not read.
  static let pathProfile = "{\"Name\":\"Path rules\",\"RouteOrder\":\"block-direct-proxy\",\"GlobalProxy\":true,\"RemoteDNSType\":\"DoU\",\"RemoteDNSIP\":\"1.1.1.1\",\"DomesticDNSType\":\"DoU\",\"DomesticDNSIP\":\"1.1.1.1\",\"BlockSites\":[\"geosite:category-ads-all\",\"keyword:tracker\"],\"DirectSites\":[\"domain:ru\",\"geosite:category-ru\",\"full:intranet.example\"],\"ProxySites\":[\"geosite:youtube\",\"geosite:telegram\",\"domain:example.com\"]}"

  /// The app on data of its own; a relaunch of the returned app keeps it. The test stops at its first failure.
  @MainActor
  func launchApp(_ arguments: [String] = []) -> XCUIApplication {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString] + arguments
    app.launch()
    return app
  }

  /// For a control that is off while the app works: what a command changed is on the screen before the command ends.
  @MainActor
  func waitUntilEnabled(_ control: XCUIElement) {
    wait(for: [expectation(for: NSPredicate(format: "isEnabled == true"), evaluatedWith: control)], timeout: 10)
  }

  /// A tap on a control that is still off does nothing.
  @MainActor
  func tapWhenEnabled(_ control: XCUIElement) {
    waitUntilEnabled(control)
    control.tap()
  }

  @MainActor
  func settingsCategory(_ app: XCUIApplication, _ category: String) {
    if !app.navigationBars["Settings"].exists {
      let back = app.navigationBars.buttons["Settings"]
      XCTAssertTrue(back.waitForExistence(timeout: 5), "Missing Settings back button before \(category)")
      back.tap()
    }
    XCTAssertTrue(app.navigationBars["Settings"].waitForExistence(timeout: 5), "Settings bar missing before \(category)")
    let row = app.buttons["settingsCategory.\(category)"]
    if !row.isHittable {
      let list = app.collectionViews.firstMatch
      let firstCategory = app.buttons["settingsCategory.General"]
      let lastCategory = app.buttons["settingsCategory.Route table"]
      for _ in 0..<4 where !row.isHittable && !lastCategory.isHittable { list.swipeUp() }
      for _ in 0..<12 where !row.isHittable && !firstCategory.isHittable { list.swipeDown() }
      reveal(row, in: app)
    }
    row.tap()
    XCTAssertTrue(app.navigationBars[category].waitForExistence(timeout: 10), "Settings category \(category) did not open")
    XCTAssertTrue(app.navigationBars[category].buttons["Settings"].exists, "Settings back button missing in \(category)")
    XCTAssertTrue(app.tabBars.buttons["Settings"].isSelected, "Settings tab not selected in \(category)")
  }

  func serverFilter(_ app: XCUIApplication, _ filter: String) {
    let segment = app.segmentedControls.buttons[filter]
    if segment.exists { segment.tap() }
    else { app.buttons["serverFilter"].tap(); app.buttons[filter].tap() }
  }

  @MainActor
  func reveal(_ element: XCUIElement, in app: XCUIApplication) {
    let list = app.collectionViews.firstMatch
    for _ in 0..<12 where !element.isHittable {
      list.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.8))
        .press(forDuration: 0.05, thenDragTo: list.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.35)), withVelocity: .slow, thenHoldForDuration: 0.2)
    }
    XCTAssertTrue(element.isHittable, "Element did not become hittable: \(element.description)")
  }

  @MainActor
  func importClipboard(_ app: XCUIApplication, text: String, importLabel: String = "Paste from clipboard") {
    let monitor = addUIInterruptionMonitor(withDescription: "Clipboard permission") { alert in
      let allow = alert.buttons["Allow Paste"]
      guard allow.exists else { return false }
      allow.tap(); return true
    }
    defer { removeUIInterruptionMonitor(monitor) }
    UIPasteboard.general.string = text
    tapWhenEnabled(app.buttons["import"])
    // Empty Home also shows "Paste from clipboard" in GettingStarted; match the menu item so the query is unique.
    let item = app.buttons.matching(NSPredicate(format: "identifier == 'doc.on.clipboard' AND label == %@", importLabel)).firstMatch
    XCTAssertTrue(item.waitForExistence(timeout: 5))
    item.tap()
    let allow = XCUIApplication(bundleIdentifier: "com.apple.springboard").buttons["Allow Paste"]
    if allow.waitForExistence(timeout: 2) { allow.tap() }
  }

  @MainActor
  func assertBrandHeader(_ app: XCUIApplication) {
    let brand = app.images["brand"]
    XCTAssertTrue(brand.waitForExistence(timeout: 5))
    XCTAssertEqual(brand.label, "Elarni")
    let importButton = app.buttons["import"]
    XCTAssertTrue(importButton.exists)
    XCTAssertEqual(brand.frame.midY, importButton.frame.midY, accuracy: 1)
    // Import's visible system capsule is 44 points tall; its accessibility
    // frame excludes the outer padding. Match the artwork to the capsule.
    XCTAssertEqual(brand.frame.height, 44, accuracy: 1)
    XCTAssertLessThan(brand.frame.maxX, importButton.frame.minX)
    XCTAssertFalse(app.staticTexts["Elarni"].exists)
  }

  @MainActor
  func replace(_ field: XCUIElement, text: String) {
    field.tap()
    // Clear existing text deterministically instead of relying solely on triple-tap
    // timing, which can fall back to word selection under slow CI simulators.
    if field.elementType == .textField {
      for _ in 0..<3 {
        let current = (field.value as? String) ?? ""
        if current.isEmpty || current == field.placeholderValue { break }
        field.coordinate(withNormalizedOffset: CGVector(dx: 0.98, dy: 0.5)).tap()
        field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: current.count))
      }
    } else {
      field.tap(withNumberOfTaps: 3, numberOfTouches: 1)
      field.typeText(XCUIKeyboardKey.delete.rawValue)
      for _ in 0..<3 {
        let remaining = (field.value as? String) ?? ""
        if remaining.isEmpty || remaining == field.placeholderValue { break }
        field.coordinate(withNormalizedOffset: CGVector(dx: 0.98, dy: 0.95)).tap()
        field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: remaining.count))
      }
    }
    field.typeText(text)
    XCTAssertEqual(field.value as? String, text)
  }

  @MainActor
  func menuChoice(_ app: XCUIApplication, _ choice: String, forward: Bool) {
    // Native menus virtualize their rows at accessibility text sizes. Use a
    // swipe instead of the press-and-hold gesture used for the server list.
    for _ in 0..<12 where !app.buttons[choice].exists {
      let menu = app.collectionViews.element(boundBy: app.collectionViews.count - 1)
      if forward { menu.swipeUp() } else { menu.swipeDown() }
    }
    if !app.buttons[choice].exists {
      let hierarchy = XCTAttachment(string: app.debugDescription); hierarchy.name = "Menu lookup - \(choice)"; hierarchy.lifetime = .keepAlways; add(hierarchy)
      let screenshot = XCTAttachment(screenshot: app.screenshot()); screenshot.name = "Menu lookup - \(choice)"; screenshot.lifetime = .keepAlways; add(screenshot)
    }
    XCTAssertTrue(app.buttons[choice].exists, "Menu choice \(choice) did not appear")
    app.buttons[choice].tap()
  }

  /// The page answers while a name is typed, so the first answer can be to half of it: wait for the one to all of it.
  @MainActor
  func waitForAnswer(_ answer: XCUIElement, _ step: String, _ reason: String) {
    let whole = expectation(for: NSPredicate(format: "exists == true AND label CONTAINS %@ AND label CONTAINS %@", step, reason), evaluatedWith: answer)
    XCTAssertEqual(XCTWaiter().wait(for: [whole], timeout: 10), .completed, answer.exists ? answer.label : "no answer")
  }
}

/// The darkest pixel inside `frame` (points) of a screenshot as 0-255 RGB: an icon's or label's ink on a light bar.
func darkestPixel(in frame: CGRect, of image: UIImage) -> [Int] {
  guard let source = image.cgImage else { return [255, 255, 255] }
  let scale = CGFloat(source.width) / image.size.width
  let rect = CGRect(x: frame.minX * scale, y: frame.minY * scale, width: frame.width * scale, height: frame.height * scale).integral
  guard let crop = source.cropping(to: rect),
        let context = CGContext(data: nil, width: crop.width, height: crop.height, bitsPerComponent: 8, bytesPerRow: crop.width * 4,
                                space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)
  else { return [255, 255, 255] }
  context.draw(crop, in: CGRect(x: 0, y: 0, width: crop.width, height: crop.height))
  guard let data = context.data?.assumingMemoryBound(to: UInt8.self) else { return [255, 255, 255] }
  var best = [255, 255, 255]
  for index in stride(from: 0, to: crop.width * crop.height * 4, by: 4) {
    let pixel = [Int(data[index]), Int(data[index + 1]), Int(data[index + 2])]
    if pixel.reduce(0, +) < best.reduce(0, +) { best = pixel }
  }
  return best
}

/// A subscription feed on loopback for the app under test; its body can change between downloads.
final class FeedFixture: @unchecked Sendable {
  private let listener: NWListener
  private let queue = DispatchQueue(label: "ui-feed-fixture")
  private let lock = NSLock()
  private var current: String
  private var served = 0
  private let location: String?
  var body: String {
    get { lock.withLock { current } }
    set { lock.withLock { current = newValue } }
  }
  var requests: Int { lock.withLock { served } }
  var port: UInt16 { listener.port?.rawValue ?? 0 }

  /// `redirect`: every answer sends the client there.
  init(body: String, redirect: String? = nil) throws {
    current = body
    location = redirect
    let parameters = NWParameters.tcp
    parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    listener = try NWListener(using: parameters)
    listener.newConnectionHandler = { [self] peer in
      peer.start(queue: queue)
      peer.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [self] data, _, _, _ in
        guard data != nil else { peer.cancel(); return }
        let payload = lock.withLock { served += 1; return Data(current.utf8) }
        let status = location.map { "302 Found\r\nLocation: \($0)" } ?? "200 OK"
        let head = "HTTP/1.1 \(status)\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: \(payload.count)\r\n\r\n"
        peer.send(content: Data(head.utf8) + payload, completion: .contentProcessed { _ in peer.cancel() })
      }
    }
    let ready = DispatchSemaphore(value: 0)
    listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
    listener.start(queue: queue)
    guard ready.wait(timeout: .now() + 5) == .success else {
      listener.cancel()
      throw NSError(domain: "FeedFixture", code: 1, userInfo: [NSLocalizedDescriptionKey: "the feed did not start listening"])
    }
  }

  func stop() { listener.cancel() }
}
