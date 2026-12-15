import 'dart:convert';
import 'dart:io';

import 'package:elarni/routing_dns_lookups.dart';
import 'package:elarni/routing_editor.dart' show customDnsFields;
import 'package:elarni/routing_rules_editor.dart' show describeChanges, validIpTarget;
import 'package:flutter_test/flutter_test.dart';

Map<String, dynamic> _clone(Map<String, dynamic> v) =>
    Map<String, dynamic>.from(jsonDecode(jsonEncode(v)) as Map);

List<String> _strings(Object? v) => v is List ? [for (final s in v) '$s'] : <String>[];

Map<String, Object?> _draftJson(List<DnsLookupRow> rows, List<String>? system, bool absent) => {
  'rows': [
    for (final r in rows) {'type': r.type, 'url': r.url, 'ip': r.ip, 'domains': r.domains, 'lists': r.lists},
  ],
  'system': system,
  'domesticDomainsAbsent': absent,
};

/// Mirrors `lib/routing_editor.dart`'s `_load`, `_keepPlaced`, `_compose`,
/// `_dnsProblem`, undo (`describeChanges`), and Custom DNS projection.
final class _EditorHarness {
  _EditorHarness(Map<String, dynamic> initial) {
    _load(_clone(initial));
    _baseline = compose();
  }

  static const _ruleLists = ['DirectSites', 'DirectIp', 'ProxySites', 'ProxyIp', 'BlockSites', 'BlockIp'];
  static const _aliases = ['RemoteDNSIp', 'RemoteDns', 'DomesticDNSIp', 'DomesticDns', 'FakeDns'];
  static final _ipChars = RegExp(r'^[0-9A-Fa-f:.]+$');

  late Map<String, dynamic> _profile, _baseline;
  Map<String, dynamic>? _checkpoint;
  final List<DnsLookupRow> _rows = [];
  final List<List<String>> _stash = [];
  List<String>? _system;
  bool _domesticDomainsAbsent = false;
  List<Map<String, dynamic>> _sources = [];
  List<(String, String)> _hosts = [];

  void _load(Map<String, dynamic> profile) {
    _profile = _clone(profile);
    _sources = [
      if (_profile['ManagedSources'] case final List items)
        for (final item in items)
          if (item is Map) Map<String, dynamic>.from(item),
    ];
    _hosts = [
      if (_profile['DnsHosts'] case final Map hosts)
        for (final e in hosts.entries) ('${e.key}', '${e.value}'),
    ];
    _profile['FakeDNS'] ??= _profile['FakeDns'] ?? 'false';
    _profile['UseChunkFiles'] ??= 'true';
    final dns = readDnsLookups(_profile);
    _rows
      ..clear()
      ..addAll(dns.rows.map((r) => DnsLookupRow(
        type: r.type, url: r.url, ip: r.ip, domains: r.domains?.toSet().toList(), lists: [...r.lists],
      )));
    _stash
      ..clear()
      ..addAll(List.generate(_rows.length, (_) => <String>[]));
    _system = dns.system == null ? null : [...dns.system!];
    _domesticDomainsAbsent = dns.domesticDomainsAbsent;
  }

  List<String> _dnsIds() => [
    for (final s in _sources)
      if (s['destination'] == 'dns' && s['id'] is String) s['id'] as String,
  ];

  List<DnsLookupRow> _trimmedRows() => [
    for (final r in _rows)
      DnsLookupRow(
        type: r.type,
        url: r.url.trim(),
        ip: r.ip.trim(),
        domains: r.domains == null ? null : [for (final s in r.domains!) if (s.trim().isNotEmpty) s.trim()].toSet().toList(),
        lists: [...r.lists],
      ),
  ];

  List<DnsLookupRow> placed() => placeDnsLookups(
    DnsLookupsDraft(rows: _trimmedRows(), domesticDomainsAbsent: _domesticDomainsAbsent),
    _dnsIds(),
  );

  void _keepPlaced() {
    final current = placed();
    for (var i = 0; i < _rows.length; i++) {
      _rows[i].domains = current[i].domains;
      _rows[i].lists = current[i].lists;
    }
  }

  void apply(Map<String, dynamic> edit) {
    switch (edit['op'] as String) {
      case 'addRow':
        _keepPlaced();
        _rows.add(DnsLookupRow(
          type: edit['type'] as String? ?? 'DoU', url: edit['url'] as String? ?? '', ip: edit['ip'] as String? ?? '',
        ));
        _stash.add([]);
        if (edit['domains'] != null) {
          final i = _rows.length - 1;
          apply({'op': 'setScope', 'index': i, 'scoped': true});
          apply({'op': 'setSites', 'index': i, 'domains': edit['domains']});
        }
      case 'removeRow':
        final i = edit['index'] as int;
        _keepPlaced();
        _rows.removeAt(i);
        _stash.removeAt(i);
      case 'moveRow':
        final i = edit['index'] as int, step = edit['step'] as int;
        _keepPlaced();
        _rows.insert(i + step, _rows.removeAt(i));
        _stash.insert(i + step, _stash.removeAt(i));
      case 'setRow':
        final r = _rows[edit['index'] as int];
        if (edit.containsKey('type')) r.type = edit['type'] as String?;
        if (edit.containsKey('url')) r.url = edit['url'] as String;
        if (edit.containsKey('ip')) r.ip = edit['ip'] as String;
      case 'setScope':
        final i = edit['index'] as int, scoped = edit['scoped'] as bool;
        _keepPlaced();
        _domesticDomainsAbsent = false;
        if (scoped) {
          _rows[i].domains = [..._stash[i]];
        } else {
          _stash[i] = [...?_rows[i].domains];
          _rows[i].domains = null;
          _rows[i].lists = [];
        }
      case 'setSites':
        final i = edit['index'] as int, domains = _strings(edit['domains']).toSet().toList();
        _keepPlaced();
        _rows[i].domains = domains;
        _stash[i] = [...domains];
      case 'moveList':
        final id = edit['id'] as String, to = edit['to'] as int;
        _keepPlaced();
        for (final r in _rows) {
          r.lists = [...r.lists]..remove(id);
        }
        _rows[to].lists = [..._rows[to].lists, id];
      case 'setSystem':
        _system = edit['names'] == null ? null : _strings(edit['names']);
      case 'setSources':
        _sources = [for (final item in edit['sources'] as List) Map<String, dynamic>.from(item as Map)];
      case 'addDnsSource':
        _sources.add({'id': edit['id'] as String, 'url': edit['url'] as String, 'destination': 'dns', 'matchMode': 'subdomains'});
      case 'setHosts':
        _hosts = [for (final p in edit['hosts'] as List) ((p as List)[0] as String, p[1] as String)];
      case 'checkpoint':
        _checkpoint = compose();
      case 'undoRemovedSource':
        final host = edit['host'] as String;
        final changes = describeChanges(_checkpoint ?? _baseline, compose());
        _load(changes.firstWhere((c) => c.sign == '−' && c.text.contains(host)).revert());
      case 'reload':
        _load(compose());
      default:
        throw StateError('Unsupported editor op: ${edit['op']}');
    }
  }

  Map<String, dynamic> compose() {
    final profile = _clone(_profile);
    for (final k in _ruleLists) {
      profile[k] = _strings(profile[k]).map((s) => s.trim()).where((s) => s.isNotEmpty).toSet().toList();
    }
    if (profile.containsKey('Name')) {
      final name = '${profile['Name'] ?? ''}'.trim();
      profile['Name'] = name.isEmpty ? null : name;
    }
    for (final a in _aliases) {
      profile.remove(a);
    }
    void edited(String k, Object v, {required bool empty}) {
      if ((!empty || profile.containsKey(k)) && jsonEncode(v) != jsonEncode(profile[k])) profile[k] = v;
    }

    final sources = [for (final s in _sources) {...s, 'url': '${s['url'] ?? ''}'.trim()}];
    edited('ManagedSources', sources, empty: sources.isEmpty);
    final hosts = {for (final (h, a) in _hosts) h.trim(): a.trim()};
    edited('DnsHosts', hosts, empty: hosts.isEmpty);
    writeDnsLookups(
      profile,
      DnsLookupsDraft(rows: _trimmedRows(), system: _system?.toList(), domesticDomainsAbsent: _domesticDomainsAbsent),
    );
    return profile;
  }

  String? dnsProblem() {
    for (final r in _rows) {
      final ip = r.ip.trim(), type = r.type;
      final validIp = ip.isEmpty ? type == 'DoH' : _ipChars.hasMatch(ip) && validIpTarget(ip);
      if (!validIp || !const ['DoH', 'DoU'].contains(type)) {
        return type == 'DoU' && ip.isEmpty ? 'blankDouIp' : 'invalidResolver';
      }
      if (type == 'DoH') {
        final raw = r.url.trim(), url = Uri.tryParse(raw);
        if (raw.isEmpty) return 'blankDohUrl';
        if (url == null || url.scheme != 'https' || url.host.isEmpty || url.userInfo.isNotEmpty || url.hasFragment) {
          return 'invalidResolver';
        }
      }
    }
    if (!_rows.any((r) => r.domains == null)) return 'noGeneral';
    if (_system case final names?) {
      if (names.isEmpty) return 'emptySystem';
      if (names.length > maxSystemDnsNames) return 'tooManySystemNames';
      final seen = <String>{};
      for (final n in names) {
        final key = dnsNameKey(n);
        if (key == null) return 'invalidSystemName';
        if (!seen.add(key)) return 'duplicateSystemName';
      }
    }
    final seen = <String>{};
    for (final (rawHost, rawAddr) in _hosts) {
      final host = rawHost.trim(), addr = rawAddr.trim();
      final imported = (_baseline['DnsHosts'] as Map?)?.containsKey(host) ?? false;
      final key = dnsNameKey(host) ?? (imported ? host.toLowerCase() : null);
      if (host.isEmpty || key == null) return 'invalidHost';
      if (!seen.add(key)) return 'duplicateHost';
      if (addr.isEmpty) return 'emptyHostAddress';
      if (!_ipChars.hasMatch(addr) || !validIpTarget(addr)) return 'invalidHostAddress';
    }
    return null;
  }

  Map<String, Object?> draftJson() => _draftJson(placed(), _system, _domesticDomainsAbsent);
}

void _applyHelperEdit(Map<String, dynamic> profile, DnsLookupsDraft draft, Map<String, dynamic> edit) {
  switch (edit['op'] as String) {
    case 'addRow':
      draft.rows.add(DnsLookupRow(
        type: edit['type'] as String? ?? 'DoU',
        url: edit['url'] as String? ?? '',
        ip: edit['ip'] as String? ?? '',
        domains: edit['domains'] == null ? null : _strings(edit['domains']),
      ));
    case 'removeRow':
      draft.rows.removeAt(edit['index'] as int);
    case 'moveRow':
      final i = edit['index'] as int, step = edit['step'] as int;
      draft.rows.insert(i + step, draft.rows.removeAt(i));
    case 'setRow':
      final r = draft.rows[edit['index'] as int];
      if (edit.containsKey('type')) r.type = edit['type'] as String?;
      if (edit.containsKey('url')) r.url = edit['url'] as String;
      if (edit.containsKey('ip')) r.ip = edit['ip'] as String;
    case 'setSystem':
      draft.system = edit['names'] == null ? null : _strings(edit['names']);
    case 'setSources':
      profile['ManagedSources'] = edit['sources'];
    default:
      throw StateError('Unsupported helper op: ${edit['op']}');
  }
}

void main() {
  final fixture = jsonDecode(File('native/elarni-domain/tests/fixtures/dns_editor.json').readAsStringSync())
      as Map<String, dynamic>;

  test('customDnsFields matches shared fixture', () => expect(customDnsFields, fixture['customDnsFields']));

  group('dnsNameKey matches shared fixture', () {
    for (final raw in fixture['nameChecks'] as List) {
      final entry = raw as Map<String, dynamic>;
      final input = entry['input'] as String;
      test('nameCheck ${jsonEncode(input)}', () => expect(dnsNameKey(input), entry['key']));
    }
  });

  group('DNS editor contract replay (Dart)', () {
    for (final raw in fixture['cases'] as List) {
      final entry = raw as Map<String, dynamic>;
      final name = entry['name'] as String, mode = entry['mode'] as String;
      final initial = Map<String, dynamic>.from(entry['initial'] as Map);
      final edits = [for (final op in entry['edits'] as List) Map<String, dynamic>.from(op as Map)];
      final div = (entry['divergences'] as Map?)?['dart'] as Map<String, dynamic>?;
      final expectedDraft = (div?['expectedDraft'] ?? entry['expectedDraft']) as Map<String, dynamic>?;
      final expectedOutcome = Map<String, dynamic>.from((div?['outcome'] ?? entry['outcome']) as Map);

      test(name, () {
        if (div != null) expect((div['reason'] as String).trim(), isNotEmpty);
        final originalBefore = jsonEncode(initial);
        if (mode == 'helper') {
          final working = _clone(initial);
          final draft = readDnsLookups(working);
          for (final e in edits) {
            _applyHelperEdit(working, draft, e);
          }
          if (expectedDraft != null) {
            expect(_draftJson(placeDnsLookups(draft, dnsListIds(working)), draft.system, draft.domesticDomainsAbsent), expectedDraft);
          }
          if (expectedOutcome['ok'] == true) {
            writeDnsLookups(working, draft);
            expect(working, expectedOutcome['saved']);
          } else {
            final beforeWrite = jsonEncode(working);
            final expectedMsg = expectedOutcome['issue'] == 'unsupportedVersion' ? 'Unsupported DNS lookups' : 'Missing DNS list owner';
            expect(() => writeDnsLookups(working, draft), throwsA(isA<FormatException>().having((e) => e.message, 'message', expectedMsg)));
            expect(jsonEncode(working), beforeWrite);
            expect(jsonEncode(initial), originalBefore);
          }
          return;
        }

        final harness = _EditorHarness(initial);
        for (final e in edits) {
          harness.apply(e);
        }
        if (expectedDraft != null) expect(harness.draftJson(), expectedDraft);
        final problem = harness.dnsProblem();
        if (expectedOutcome['ok'] == true) {
          expect(problem, isNull);
          final saved = harness.compose();
          expect(saved, expectedOutcome['saved']);
          if (entry['projectCustomDns'] == true) {
            expect({for (final k in customDnsFields) if (saved[k] case final v?) k: v}, entry['expectedCustomDns']);
          }
        } else {
          expect(problem, expectedOutcome['issue']);
          expect(jsonEncode(initial), originalBefore);
        }
      });
    }
  });
}
