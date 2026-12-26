import Foundation
import Security

enum SubscriptionRiskCode: String, Codable, CaseIterable {
  case cleartextHTTP = "cleartext_http"
  case loopbackTarget = "loopback_target"
  case privateTarget = "private_target"
}

struct SubscriptionApprovalRequirement: Error {
  let riskCodes: [SubscriptionRiskCode]
  /// Approval fingerprints, which name nothing to the user.
  let candidateChain: [String]
  /// The origin of each fetch the core met, for the review.
  var destinations: [String] = []
  /// Which of a routing profile's geofiles needs it.
  var file: String?

  /// `destinations` as the review shows them: scheme, host and port, never a path or credentials.
  var origins: [String] {
    destinations.map { text in
      // The core names the address it connects to after an arrow when that is not the URL's host.
      let arrow = text.range(of: " → ")
      let origin = arrow.map { String(text[..<$0.lowerBound]) } ?? text
      let connect = arrow.map { " → " + String(text[$0.upperBound...]) } ?? ""
      guard let url = URLComponents(string: origin), let scheme = url.scheme, let host = url.host else { return "Invalid destination" }
      // Foundation keeps an IPv6 literal's brackets in `host`.
      return "\(scheme)://\(host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host)" + (url.port.map { ":\($0)" } ?? "") + connect
    }
  }
}

struct SubscriptionSafetyWarning {
  let subscriptionID: String
  let riskCodes: [SubscriptionRiskCode]
  let challenge: String
  /// Scheme, host and port of each fetch in the chain; paths can carry the token.
  var destinations: [String] = []

  var channelMap: [String: Any] {
    [
      "subscriptionId": subscriptionID,
      "riskCodes": riskCodes.map(\.rawValue),
      "destinations": destinations,
      "challenge": challenge,
    ]
  }
}

enum SubscriptionSafetyError: Error {
  case invalidChallenge
}

@MainActor
final class SubscriptionApprovalChallengeVault {
  private struct Entry {
    let subscriptionID: String
    let candidateChain: [String]
    /// Whether the user's import asked for the fetch this challenge interrupted (D-6).
    let explicitImport: Bool
    let expiry: Date
  }

  private let lifetime: TimeInterval
  private let now: () -> Date
  private let randomBytes: (Int) throws -> Data
  private let eligibility: ([String: Any]) throws -> [String: Any]
  private var entries: [String: Entry] = [:]

  init(
    lifetime: TimeInterval = 5 * 60,
    now: @escaping () -> Date = Date.init,
    randomBytes: @escaping (Int) throws -> Data = SubscriptionApprovalChallengeVault.secureRandom,
    eligibility: @escaping ([String: Any]) throws -> [String: Any] = {
      try RoutingDomainDecoder.request("approvalEligibility", payload: $0)
    }
  ) {
    self.lifetime = lifetime
    self.now = now
    self.randomBytes = randomBytes
    self.eligibility = eligibility
  }

  func issue(
    subscriptionID: String,
    requirement: SubscriptionApprovalRequirement,
    explicitImport: Bool = false
  ) throws -> SubscriptionSafetyWarning {
    entries = entries.filter { $0.value.subscriptionID != subscriptionID && $0.value.expiry > now() }
    let token = try randomBytes(32)
      .base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
    entries[token] = Entry(
      subscriptionID: subscriptionID,
      candidateChain: requirement.candidateChain,
      explicitImport: explicitImport,
      expiry: now().addingTimeInterval(lifetime)
    )
    return SubscriptionSafetyWarning(
      subscriptionID: subscriptionID,
      riskCodes: requirement.riskCodes,
      challenge: token,
      destinations: requirement.origins
    )
  }

  /// The approved chain and whether the interrupted fetch was the user's import, which its approval carries on.
  func consume(_ token: String, subscriptionID: String) throws -> (chain: [String], explicitImport: Bool) {
    let entry = entries[token]
    var payload: [String: Any] = [
      "hasEntry": entry != nil,
      "tokenMatches": true,
      "subjectMatches": entry?.subscriptionID == subscriptionID,
      "formatMatches": true,
      "revisionMatches": true,
      "now": now().timeIntervalSince1970,
      "strictExpiry": true,
      "clearOnMismatch": false,
    ]
    if let entry {
      payload["expiresAt"] = entry.expiry.timeIntervalSince1970
    }
    guard let verdict = try? eligibility(payload),
          let allowed = verdict["allowed"] as? Bool,
          let consume = verdict["consume"] as? Bool else {
      throw SubscriptionSafetyError.invalidChallenge
    }
    if consume {
      entries.removeValue(forKey: token)
    }
    guard allowed, let entry else {
      throw SubscriptionSafetyError.invalidChallenge
    }
    return (entry.candidateChain, entry.explicitImport)
  }

  func revoke(_ token: String) {
    entries.removeValue(forKey: token)
  }

  func invalidate(subscriptionID: String) {
    entries = entries.filter { $0.value.subscriptionID != subscriptionID }
  }

  nonisolated private static func secureRandom(count: Int) throws -> Data {
    var data = Data(count: count)
    let status = data.withUnsafeMutableBytes { bytes in
      SecRandomCopyBytes(kSecRandomDefault, count, bytes.baseAddress!)
    }
    guard status == errSecSuccess else { throw SubscriptionSafetyError.invalidChallenge }
    return data
  }
}
