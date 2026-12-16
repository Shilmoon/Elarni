import XCTest
@testable import Elarni

/// Replays native/elarni-domain/tests/fixtures/dns_editor.json LIVE against Rust-backed DNSDomain and RoutingDraft.
@MainActor
final class DNSEditorContractTests: XCTestCase {
  private func loadFixture() throws -> [String: Any] {
    let root = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent().deletingLastPathComponent()
      .deletingLastPathComponent().deletingLastPathComponent()
    let url = root.appendingPathComponent("native/elarni-domain/tests/fixtures/dns_editor.json")
    return try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
  }

  private func canonicalJSON(_ value: Any) throws -> String {
    let data = try JSONSerialization.data(withJSONObject: [value], options: [.sortedKeys])
    return String(decoding: data, as: UTF8.self)
  }

  private func draftJSON(_ rows: [DNSRow], _ system: [String]?, _ absent: Bool) -> [String: Any] {
    [
      "rows": rows.map { row -> [String: Any] in
        [
          "type": row.type ?? NSNull(),
          "url": row.url,
          "ip": row.ip,
          "domains": row.domains ?? NSNull(),
          "lists": row.lists,
        ]
      },
      "system": system ?? NSNull(),
      "domesticDomainsAbsent": absent,
    ]
  }

  private func applyHelperEdit(_ rows: inout [DNSRow], _ edit: [String: Any]) throws {
    let op = try XCTUnwrap(edit["op"] as? String)
    switch op {
    case "removeRow":
      rows.remove(at: try XCTUnwrap(edit["index"] as? Int))
    case "moveRow":
      let index = try XCTUnwrap(edit["index"] as? Int)
      let step = try XCTUnwrap(edit["step"] as? Int)
      rows.insert(rows.remove(at: index), at: index + step)
    default:
      XCTFail("Unsupported helper op: \(op)")
    }
  }

  private func applyEditorEdit(
    _ profile: RoutingProfile,
    _ draft: inout RoutingDraft,
    _ checkpoint: inout [String: Any]?,
    _ edit: [String: Any]
  ) throws {
    let op = try XCTUnwrap(edit["op"] as? String)
    switch op {
    case "addRow":
      XCTAssertTrue(draft.addDNSRow())
      let idx = draft.dns.rows.count - 1
      if let type = edit["type"] as? String { draft.setDNSType(idx, type) }
      if let url = edit["url"] as? String { draft.setDNSField(idx, \.url, url) }
      if let ip = edit["ip"] as? String { draft.setDNSField(idx, \.ip, ip) }
      if let domains = edit["domains"] as? [String] {
        draft.setDNSScope(idx, true)
        draft.setDNSSites(idx, domains)
      }
    case "removeRow":
      draft.removeDNSRow(try XCTUnwrap(edit["index"] as? Int))
    case "moveRow":
      draft.moveDNSRow(try XCTUnwrap(edit["index"] as? Int), by: try XCTUnwrap(edit["step"] as? Int))
    case "setRow":
      let idx = try XCTUnwrap(edit["index"] as? Int)
      if let type = edit["type"] as? String { draft.setDNSType(idx, type) }
      if let url = edit["url"] as? String { draft.setDNSField(idx, \.url, url) }
      if let ip = edit["ip"] as? String { draft.setDNSField(idx, \.ip, ip) }
    case "setScope":
      draft.setDNSScope(try XCTUnwrap(edit["index"] as? Int), try XCTUnwrap(edit["scoped"] as? Bool))
    case "setSites":
      draft.setDNSSites(try XCTUnwrap(edit["index"] as? Int), try XCTUnwrap(edit["domains"] as? [String]))
    case "moveList":
      draft.moveDNSList(try XCTUnwrap(edit["id"] as? String), to: try XCTUnwrap(edit["to"] as? Int))
    case "setSystem":
      draft.system = edit["names"] as? [String]
    case "setSources":
      draft.sources = edit["sources"] as? [[String: Any]] ?? []
    case "addDnsSource":
      draft.sources.append([
        "id": try XCTUnwrap(edit["id"] as? String),
        "url": try XCTUnwrap(edit["url"] as? String),
        "destination": "dns",
        "matchMode": "subdomains",
      ])
    case "setHosts":
      let pairs = try XCTUnwrap(edit["hosts"] as? [[String]])
      draft.hosts = pairs.map { DNSHostDraft(host: $0[0], address: $0[1]) }
    case "checkpoint":
      checkpoint = draft.composed()
    case "undoRemovedSource":
      let before = checkpoint ?? RoutingDraft(profile).composed()
      let host = try XCTUnwrap(edit["host"] as? String)
      let changes = RoutingChanges.describe(before, draft.composed(), name: { $0 })
      let match = try XCTUnwrap(changes.first { $0.sign == "−" && $0.text.contains(host) })
      draft.load(match.revert())
    case "reload":
      draft.load(draft.composed())
    default:
      XCTFail("Unsupported editor op: \(op)")
    }
  }

  func testCustomDNSFieldsMatchSharedFixture() throws {
    let fixture = try loadFixture()
    let expected = Set(try XCTUnwrap(fixture["customDnsFields"] as? [String]))
    XCTAssertEqual(RoutingDraft.customDNSFields, expected)
  }

  func testNameChecksMatchSharedFixture() throws {
    let fixture = try loadFixture()
    let checks = try XCTUnwrap(fixture["nameChecks"] as? [[String: Any]])
    XCTAssertFalse(checks.isEmpty)
    let oneResolver = [DNSRow(id: "r0", type: "DoU", ip: "1.1.1.1")]
    for entry in checks {
      let input = try XCTUnwrap(entry["input"] as? String)
      let expectedRust = entry["rust"] as? String
      let response = try DNSDomain.compose(original: [:], rows: oneResolver, system: [input])
      if let expectedRust {
        XCTAssertTrue(response.ok, "nameCheck '\(input)' rejected unexpectedly: \(response.issues)")
        let dedup = try DNSDomain.compose(
          original: [:],
          rows: oneResolver,
          system: [input, expectedRust],
          deduplicateSystem: true
        )
        XCTAssertTrue(dedup.ok, "nameCheck dedup '\(input)' vs '\(expectedRust)' failed: \(dedup.issues)")
        XCTAssertEqual(dedup.normalizedSystem, [input.trimmingCharacters(in: .whitespacesAndNewlines)],
                       "nameCheck '\(input)' did not canonicalize to '\(expectedRust)'")
      } else {
        XCTAssertFalse(response.ok, "nameCheck '\(input)' accepted unexpectedly")
        XCTAssertTrue(response.issues.contains(where: { $0.code == "invalidSystemName" }),
                      "nameCheck '\(input)' expected invalidSystemName, got \(response.issues)")
      }
    }
  }

  func testEditorCasesReplayAgainstDNSDomainAndRoutingDraft() throws {
    let fixture = try loadFixture()
    let cases = try XCTUnwrap(fixture["cases"] as? [[String: Any]])
    XCTAssertFalse(cases.isEmpty)
    let dnsTabIssues: Set<String> = ["noGeneral", "emptySystem", "invalidSystemName", "duplicateSystemName", "unsupportedVersion"]
    for entry in cases {
      let name = try XCTUnwrap(entry["name"] as? String)
      let mode = try XCTUnwrap(entry["mode"] as? String)
      let initial = try XCTUnwrap(entry["initial"] as? [String: Any])
      let initialBefore = try canonicalJSON(initial)
      let edits = try XCTUnwrap(entry["edits"] as? [[String: Any]])
      let divergence = (entry["divergences"] as? [String: Any])?["swift"] as? [String: Any]
      if let divergence {
        let reason = (divergence["reason"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        XCTAssertFalse(reason.isEmpty, "\(name): empty divergence reason")
      }
      let expectedDraft = (divergence?["expectedDraft"] ?? entry["expectedDraft"]) as? [String: Any]
      let expectedOutcome = try XCTUnwrap((divergence?["outcome"] ?? entry["outcome"]) as? [String: Any])
      let ok = try XCTUnwrap(expectedOutcome["ok"] as? Bool)

      if mode == "helper" {
        let draftResp = try DNSDomain.draft(profile: initial)
        var rows = draftResp.rows
        for edit in edits { try applyHelperEdit(&rows, edit) }
        let composed = try DNSDomain.compose(
          original: initial,
          rows: rows,
          system: draftResp.system,
          domesticDomainsAbsent: draftResp.domesticDomainsAbsent,
          implicitOwnerID: draftResp.implicitOwnerID,
          unsupported: draftResp.unsupported
        )
        if let expectedDraft {
          XCTAssertEqual(try canonicalJSON(draftJSON(composed.placedRows, draftResp.system, draftResp.domesticDomainsAbsent)),
                         try canonicalJSON(expectedDraft), "\(name) (draft)")
        }
        if ok {
          XCTAssertTrue(composed.ok, "\(name): helper expected ok=true, got \(composed.issues)")
          var working = initial
          DNSDomain.applyPatch(&working, set: composed.set, remove: composed.remove)
          XCTAssertEqual(try canonicalJSON(working), try canonicalJSON(try XCTUnwrap(expectedOutcome["saved"])), "\(name) (saved)")
        } else {
          let issue = try XCTUnwrap(expectedOutcome["issue"] as? String)
          let expectedCode = issue == "unsupportedVersion" ? "unsupportedDnsLookups" : issue
          XCTAssertFalse(composed.ok, "\(name): expected helper rejection for \(issue)")
          XCTAssertTrue(composed.set.isEmpty, "\(name): rejected helper compose must return empty set")
          XCTAssertTrue(composed.remove.isEmpty, "\(name): rejected helper compose must return empty remove")
          XCTAssertTrue(composed.issues.contains(where: { $0.code == expectedCode }),
                        "\(name): expected \(expectedCode), got \(composed.issues)")
          XCTAssertEqual(try canonicalJSON(initial), initialBefore, "\(name): original mutated on rejected helper compose")
        }
        continue
      }

      let rawJSON = String(decoding: try JSONSerialization.data(withJSONObject: initial, options: [.sortedKeys]), as: UTF8.self)
      let profile = RoutingProfile(raw: ["json": rawJSON])
      var draft = RoutingDraft(profile)
      var checkpoint: [String: Any]?
      for edit in edits { try applyEditorEdit(profile, &draft, &checkpoint, edit) }
      if let expectedDraft {
        XCTAssertEqual(try canonicalJSON(draftJSON(draft.dnsRows, draft.system, draft.dns.domesticDomainsAbsent)),
                       try canonicalJSON(expectedDraft), "\(name) (draft)")
      }
      if ok {
        XCTAssertNil(draft.dnsProblem, "\(name): unexpected dnsProblem")
        let saved = try draft.validated()
        XCTAssertEqual(try canonicalJSON(saved), try canonicalJSON(try XCTUnwrap(expectedOutcome["saved"])), "\(name) (saved)")
        if entry["projectCustomDns"] as? Bool == true {
          var customDraft = RoutingDraft(profile, customDNS: true)
          var customCheckpoint: [String: Any]?
          for edit in edits { try applyEditorEdit(profile, &customDraft, &customCheckpoint, edit) }
          let projected = try customDraft.validated()
          XCTAssertEqual(try canonicalJSON(projected), try canonicalJSON(try XCTUnwrap(entry["expectedCustomDns"])), "\(name) (customDns)")
        }
      } else {
        let issue = try XCTUnwrap(expectedOutcome["issue"] as? String)
        if dnsTabIssues.contains(issue) {
          XCTAssertNotNil(draft.dnsProblem, "\(name): expected dnsProblem for \(issue)")
        }
        XCTAssertThrowsError(try draft.validated(), "\(name): expected rejection for \(issue)") { error in
          if dnsTabIssues.contains(issue) {
            XCTAssertEqual(error as? IOSAppError, .invalidDNS(draft.dnsProblem ?? ""), name)
          } else {
            XCTAssertEqual(error as? IOSAppError, .invalidSettings, name)
          }
        }
        XCTAssertEqual(try canonicalJSON(initial), initialBefore, "\(name): original mutated on rejected Save")
      }
    }
  }
}
