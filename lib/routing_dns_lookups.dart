import 'dart:io' show InternetAddress;

/// The most resolvers a profile lists (MAX_DNS_LOOKUPS in
/// native/elarni-domain/src/routing.rs).
const maxDnsLookups = 4;

/// The most names the network's own resolver is asked for first
/// (MAX_SYSTEM_DNS_NAMES).
const maxSystemDnsNames = 1024;

/// One resolver of the DNS tab, in the order the core asks them.
final class DnsLookupRow {
  DnsLookupRow({
    required this.type,
    this.url = '',
    this.ip = '',
    this.domains,
    List<String>? lists,
  }) : lists = lists ?? [];

  /// "DoH", "DoU", or null when the profile names neither.
  String? type;

  /// A DoH URL; kept as typed while the row is DoU.
  String url;

  /// A DoU address, or a DoH bootstrap address (empty for none).
  String ip;

  /// Null: asked for every name no resolver has as its own. A list (also
  /// empty): asked only for these sites and its [lists]' sites.
  List<String>? domains;

  /// The downloaded DNS lists (ManagedSources ids) whose sites it answers.
  List<String> lists;

  bool get general => domains == null;

  DnsLookupRow copy() => DnsLookupRow(
    type: type,
    url: url,
    ip: ip,
    domains: domains == null ? null : [...domains!],
    lists: [...lists],
  );

  Map<String, Object?> toJson() => {
    'Type': type,
    if (type == 'DoH' && url.isNotEmpty) 'Url': url,
    if (ip.isNotEmpty) 'IP': ip,
    'Domains': ?domains,
    if (lists.isNotEmpty) 'Lists': lists,
  };
}

/// The resolvers of a profile and the names its network is asked for first.
final class DnsLookupsDraft {
  DnsLookupsDraft({
    required this.rows,
    this.system,
    this.domesticDomainsAbsent = false,
    this.implicitOwner,
    this.unsupported = false,
    this.assigned = const {},
  });

  final List<DnsLookupRow> rows;

  /// System DNS names (exact, or "*." and a suffix); null when it is off.
  List<String>? system;

  /// The profile named a Remote and a Domestic resolver without
  /// DomesticDNSDomains: while they are the only two, both answer every name
  /// and DNS lists exist, the second answers only the lists' sites
  /// ([placeDnsLookups]).
  final bool domesticDomainsAbsent;
  final DnsLookupRow? implicitOwner;
  final bool unsupported;
  final Set<String> assigned;
}

/// The ids of [profile]'s downloaded lists whose sites a resolver answers.
List<String> dnsListIds(Map<String, dynamic> profile) => [
  if (profile['ManagedSources'] case final List sources)
    for (final source in sources)
      if (source case {'id': final String id, 'destination': 'dns'}) id,
];

String _text(Object? value) =>
    value is String ? value : value?.toString() ?? '';

/// [profile]'s resolvers as stored: its DnsLookups, else its Remote and
/// Domestic pair, a pair without DomesticDNSDomains as two resolvers for
/// every name ([placeDnsLookups] gives the second the DNS lists).
DnsLookupsDraft readDnsLookups(Map<String, dynamic> profile) {
  final lists = dnsListIds(profile);
  if (profile['DnsLookups']
      case {'Version': 1, 'Resolvers': final List resolvers} &&
          final Map lookups
      when resolvers.isNotEmpty && resolvers.every((row) => row is Map)) {
    final rows = [
      for (final row in resolvers.whereType<Map>())
        DnsLookupRow(
          type: row['Type'] is String ? row['Type'] as String : null,
          url: _text(row['Url']),
          ip: _text(row['IP']),
          domains: row['Domains'] is List
              ? [for (final site in row['Domains'] as List) '$site']
              : null,
          lists: [
            if (row['Lists'] case final List named)
              for (final id in named) '$id',
          ],
        ),
    ];
    _settleLists(rows, lists);
    return DnsLookupsDraft(
      rows: rows,
      assigned: {for (final row in rows) ...row.lists},
      system: lookups['SystemDomains'] is List
          ? [for (final name in lookups['SystemDomains'] as List) '$name']
          : null,
    );
  }
  String ip(String role) => switch (_text(profile['${role}DNSIP'])) {
    '' => _text(profile['${role}DNSIp'] ?? profile['${role}Dns']),
    final ip => ip,
  };
  final explicit = profile['DomesticDNSDomains'];
  final rows = [
    DnsLookupRow(
      type: profile['RemoteDNSType'] as String?,
      url: _text(profile['RemoteDNSDomain']),
      ip: ip('Remote'),
    ),
    DnsLookupRow(
      type: profile['DomesticDNSType'] as String?,
      url: _text(profile['DomesticDNSDomain']),
      ip: ip('Domestic'),
      domains: explicit is List ? [for (final site in explicit) '$site'] : null,
    ),
  ];
  _settleLists(rows, lists);
  return DnsLookupsDraft(
    rows: rows,
    domesticDomainsAbsent: explicit is! List,
    assigned: {for (final row in rows) ...row.lists},
    implicitOwner: explicit is! List && lists.isNotEmpty ? rows[1] : null,
    unsupported: profile['DnsLookups'] != null,
  );
}

/// [draft]'s resolvers as the decoder reads them (`to_route_model`), copied,
/// with [ids]' DNS lists placed: a Remote and Domestic pair without
/// DomesticDNSDomains, both for every name, gives the second the lists'
/// sites alone.
List<DnsLookupRow> placeDnsLookups(DnsLookupsDraft draft, List<String> ids) {
  final rows = [for (final row in draft.rows) row.copy()];
  if (draft.implicitOwner case final owner? when ids.isNotEmpty) {
    final index = draft.rows.indexOf(owner);
    if (index >= 0) {
      rows[index].domains ??= [];
      rows[index].lists = [...ids];
    } else if (!ids.every(
      (id) => rows.any((row) => !row.general && row.lists.contains(id)),
    )) {
      throw const FormatException('Missing DNS list owner');
    }
  } else if (draft.domesticDomainsAbsent &&
      rows.length == 2 &&
      rows.every((row) => row.general) &&
      ids.isNotEmpty) {
    rows[1].domains = [];
  }
  _settleLists(rows, ids);
  return rows;
}

/// Each of [ids] once, on the row that names it, else on the first row with
/// sites of its own, as the compiler places it; a list no longer there, or
/// on a row without sites, is dropped.
void _settleLists(List<DnsLookupRow> rows, List<String> ids) {
  final placed = <String>{};
  for (final row in rows) {
    row.lists = [
      for (final id in row.lists)
        if (!row.general && ids.contains(id) && placed.add(id)) id,
    ];
  }
  final owner = rows.where((row) => !row.general).firstOrNull;
  if (owner == null) return;
  for (final id in ids) {
    if (placed.add(id)) owner.lists.add(id);
  }
}

/// Writes [draft] into [profile] (whose ManagedSources are as Save writes
/// them): as Remote and Domestic while they say all of it, so a profile the
/// user did not change this way saves as it came; else as DnsLookups, with a
/// Remote and Domestic pair older readers can use.
void writeDnsLookups(Map<String, dynamic> profile, DnsLookupsDraft draft) {
  if (draft.unsupported) throw const FormatException('Unsupported DNS lookups');
  final ids = dnsListIds(profile);
  for (final id in draft.assigned.where(ids.contains)) {
    if (!draft.rows.any((row) => !row.general && row.lists.contains(id))) {
      throw const FormatException('Missing DNS list owner');
    }
  }
  final rows = placeDnsLookups(draft, ids);
  final system = draft.system;
  final legacy =
      system == null &&
      rows.length == 2 &&
      rows[0].general &&
      (rows[1].general ? ids.isEmpty : rows[1].lists.length == ids.length);
  void role(String name, DnsLookupRow row) {
    profile.remove('${name}DNSIp');
    profile.remove('${name}Dns');
    if (row.type case final type?) {
      profile['${name}DNSType'] = type;
    } else {
      profile.remove('${name}DNSType');
    }
    profile['${name}DNSDomain'] = row.url;
    profile['${name}DNSIP'] = row.ip;
  }

  if (legacy) {
    profile.remove('DnsLookups');
    role('Remote', rows[0]);
    role('Domestic', rows[1]);
    final second = rows[1];
    if (second.general ||
        (second.domains!.isEmpty &&
            ids.isNotEmpty &&
            draft.domesticDomainsAbsent)) {
      profile.remove('DomesticDNSDomains');
    } else {
      profile['DomesticDNSDomains'] = [...second.domains!];
    }
    return;
  }
  profile['DnsLookups'] = {
    'Version': 1,
    'Resolvers': [for (final row in rows) row.toJson()],
    if (system != null) 'SystemDomains': [...system],
  };
  // An older reader asks the first general resolver for everything, and the
  // second for no site of its own.
  final general = rows.where((row) => row.general).firstOrNull ?? rows.first;
  role('Remote', general);
  final owner = rows.where((row) => row.lists.isNotEmpty).firstOrNull;
  role('Domestic', owner ?? (rows.length > 1 ? rows[1] : rows.first));
  profile['DomesticDNSDomains'] = <String>[];
}

/// [text] as a DNS name an editor accepts for System DNS or a fixed address:
/// a name, or "*." and a suffix (any depth below it, not the suffix itself);
/// lower case, without a trailing dot. Null when it is not one
/// (parse_dns_name in native/elarni-domain/src/dns_names.rs, which also reads
/// international names).
String? dnsNameKey(String text) {
  var name = text.trim();
  if (name.endsWith('.')) name = name.substring(0, name.length - 1);
  final wildcard = name.startsWith('*.');
  if (wildcard) name = name.substring(2);
  if (name.isEmpty ||
      name.contains('*') ||
      name.contains(':') ||
      name.contains('/') ||
      name.length > 253 ||
      InternetAddress.tryParse(name) != null) {
    return null;
  }
  final ascii = name.toLowerCase();
  if (name.runes.any((rune) => rune <= 0x20 || rune == 0x7f)) return null;
  // An international name: the native parser checks it on Save.
  if (name.runes.any((rune) => rune > 0x7f)) {
    return ascii.split('.').any((label) => label.isEmpty)
        ? null
        : '${wildcard ? '*.' : ''}$ascii';
  }
  final labels = ascii.split('.');
  if (labels.any(
        (label) =>
            label.isEmpty ||
            label.length > 63 ||
            label.startsWith('-') ||
            label.endsWith('-') ||
            !RegExp(r'^[a-z0-9_-]+$').hasMatch(label),
      ) ||
      labels.every((label) => RegExp(r'^[0-9]+$').hasMatch(label))) {
    return null;
  }
  return '${wildcard ? '*.' : ''}$ascii';
}
