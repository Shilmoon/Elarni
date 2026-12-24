import Foundation

/// What a link or a file adds and from which address, as elarni-domain's importQuestion decided it for every platform.
/// The Mac app and the iPhone app only show it, each in its system's alert.
struct ImportQuestion: Equatable {
  let title: String
  /// The addresses, each on a line of its own, and a warning about one that mixes alphabets. Empty for a routing profile
  /// without a name and for turning one off.
  let message: String
  let action: String

  /// The question in the domain's `reply`; nil for anything else, so that no import is asked about in words that do not
  /// fit it.
  init?(_ reply: [String: Any]) {
    let addresses = reply["addresses"] as? [[String: Any]] ?? []
    var lines: [String] = []
    for address in addresses {
      guard let text = address["text"] as? String else { return nil }
      lines.append(text)
      if let network = address["network"] as? String { lines.append(network) }
    }
    switch reply["kind"] as? String {
    case "subscription" where addresses.count == 1:
      title = String(localized: "Add this subscription?")
      action = String(localized: "Add")
    case "servers":
      guard let count = reply["count"] as? Int, let more = reply["more"] as? Int, !addresses.isEmpty else { return nil }
      title = count == 1 ? String(localized: "Add this server?") : String(localized: "Add \(count) servers?")
      if let detail = reply["detail"] as? String { lines.append(detail) }
      if more > 0 { lines.append(String(localized: "and \(more) more")) }
      if let beside = reply["routing"] as? [String: Any] {
        lines.append([String(localized: "Routing profile"), beside["name"] as? String].compactMap { $0 }.joined(separator: " · "))
      }
      action = String(localized: "Add")
    case "routing":
      title = String(localized: "Import this routing profile?")
      if let name = reply["name"] as? String { lines.append(name) }
      action = String(localized: "Import")
    case "routingOff":
      title = String(localized: "Turn off the routing profile?")
      action = String(localized: "Turn Off")
    default: return nil
    }
    let lookalike = addresses.lazy.compactMap { $0["looksLike"] as? String }.first.map {
      String(localized: "Looks like “\($0)” but is a different address.")
    }
    message = [lines.joined(separator: "\n"), lookalike].compactMap { $0 }.joined(separator: "\n\n")
  }
}
