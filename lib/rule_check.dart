import 'dart:io';
import 'dart:typed_data';

import 'geodata.dart';
import 'idna_nfc.dart';
import 'routing_overview.dart'
    show ProfileResolver, RuleAction, RuleGroup, RoutingRules;

/// A rule that matches what is checked, and the group it is in.
typedef RuleHit = ({RuleAction action, String rule});

/// A list rule's entries ("geosite:youtube", "geoip:ru"), null when they are
/// not read.
typedef _Lookup = GeoEntries? Function(ListKind kind, String code);

/// What the check cannot tell from the name alone.
enum CheckNote {
  /// No site rule takes the name: Xray resolves it and checks its address
  /// against the network rules next.
  addressNext,

  /// A network rule before the match is checked against the resolved
  /// address first, and may take the name.
  addressFirst,
}

/// Where a connection to the checked site or address goes.
final class RuleCheck {
  const RuleCheck({
    required this.action,
    this.hit,
    this.alsoMatch = const [],
    this.unchecked = const [],
    this.note,
    this.uncertain = false,
  });

  final RuleAction action;

  /// The rule that takes it; null when no rule does and it goes where
  /// everything else goes.
  final RuleHit? hit;

  /// The first rule of each later group that also matches it.
  final List<RuleHit> alsoMatch;

  /// Rules before the decision whose contents the check cannot see: lists
  /// not read yet, downloaded domain lists, ext: files.
  final List<String> unchecked;
  final CheckNote? note;

  /// Whether an earlier unevaluated rule, downloaded list or resolved-address
  /// check could change [action].
  final bool uncertain;
}

final _scheme = RegExp(r'^[a-z][a-z0-9+.-]*://', caseSensitive: false);
final _pathStart = RegExp('[/?#]');
final _port = RegExp(r'^:\d{1,5}$');

/// The site name or address [input] is, as a connection names it: without a
/// scheme, user, path, port or final dot; a name in lower case with each
/// label of other scripts in punycode, as TLS and DNS carry it. Null when it
/// is neither.
({String? name, InternetAddress? address})? checkTarget(String input) {
  var text = input.trim();
  final scheme = _scheme.firstMatch(text);
  if (scheme != null) text = text.substring(scheme.end);
  final end = text.indexOf(_pathStart);
  if (end >= 0) text = text.substring(0, end);
  // A link may name a user before its host.
  if (scheme != null) text = text.substring(text.lastIndexOf('@') + 1);
  if (text.startsWith('[')) {
    // [IPv6] or [IPv6]:port.
    final close = text.indexOf(']');
    if (close < 0) return null;
    final port = text.substring(close + 1);
    if (port.isNotEmpty && !_port.hasMatch(port)) return null;
    final address = InternetAddress.tryParse(text.substring(1, close));
    return address == null ? null : (name: null, address: address);
  }
  var host = text;
  final colon = text.indexOf(':');
  // One colon parts a host from its port; a bare IPv6 address has more.
  if (colon >= 0 && colon == text.lastIndexOf(':')) {
    if (!_port.hasMatch(text.substring(colon))) return null;
    host = text.substring(0, colon);
  }
  final hadDot = host.endsWith('.');
  if (hadDot) host = host.substring(0, host.length - 1);
  if (host.isEmpty) return null;
  if (InternetAddress.tryParse(host) case final address?) {
    return (name: null, address: address);
  }
  var name = _wireName(host);
  if (name != null && !hadDot && name.endsWith('.')) {
    name = name.substring(0, name.length - 1);
  }
  return name == null || name.isEmpty ? null : (name: name, address: null);
}

final _ascii = RegExp(r'^[\x00-\x7f]*$');
// What a host name cannot hold (the URL standard's forbidden domain code
// points, which the compiler's url::Host::parse refuses).
final _forbidden = RegExp(r'[\x00-\x20#%/:<>?@\[\\\]^|\x7f]');

/// [name] normalized with Unicode NFC and UTS #46 non-transitional mapping,
/// with each non-ASCII label in punycode ("xn--"), matching the compiler's
/// punycode_site (url::Host::parse). Null when it cannot be a host name.
String? _wireName(String name) {
  final normalized = normalizeIdna(name);
  if (normalized == null) return null;
  if (normalized.isEmpty || _forbidden.hasMatch(normalized)) return null;
  if (_ascii.hasMatch(normalized)) return normalized;
  final labels = <String>[];
  for (final label in normalized.split('.')) {
    if (_ascii.hasMatch(label)) {
      labels.add(label);
    } else if (_punycode(label) case final encoded?) {
      labels.add('xn--$encoded');
    } else {
      return null;
    }
  }
  return labels.join('.');
}

/// [label] in punycode (RFC 3492), without the xn-- prefix; null when it
/// does not fit.
String? _punycode(String label) {
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
  int adapt(int delta, int points, bool first) {
    delta = first ? delta ~/ damp : delta ~/ 2;
    delta += delta ~/ points;
    var k = 0;
    while (delta > ((base - tMin) * tMax) ~/ 2) {
      delta ~/= base - tMin;
      k += base;
    }
    return k + (base - tMin + 1) * delta ~/ (delta + skew);
  }

  int digit(int value) => value < 26 ? 0x61 + value : 0x16 + value;
  final points = label.runes.toList();
  final out = <int>[
    for (final point in points)
      if (point < 0x80) point,
  ];
  final basic = out.length;
  if (basic > 0) out.add(0x2d);
  var n = 0x80, delta = 0, bias = 72, handled = basic;
  while (handled < points.length) {
    var next = 0x7fffffff;
    for (final point in points) {
      if (point >= n && point < next) next = point;
    }
    delta += (next - n) * (handled + 1);
    if (delta > 0x7fffffff) return null;
    n = next;
    for (final point in points) {
      if (point < n) delta++;
      if (point != n) continue;
      var q = delta;
      for (var k = base; ; k += base) {
        final t = k <= bias
            ? tMin
            : k >= bias + tMax
            ? tMax
            : k - bias;
        if (q < t) break;
        out.add(digit(t + (q - t) % (base - t)));
        q = (q - t) ~/ (base - t);
      }
      out.add(digit(q));
      bias = adapt(delta, handled + 1, handled == basic);
      delta = 0;
      handled++;
    }
    delta++;
    n++;
  }
  return String.fromCharCodes(out);
}

/// Site [rule] as the core reads it once the compiler wrote it: prefixes are
/// matched strictly in lower case (as Xray's parseCustomDomainRule does);
/// domain:, full:, keyword: and plain rules convert non-ASCII labels via
/// IDNA/punycode and compare values in lower case.
({String kind, String value}) _siteRule(String rule) {
  final text = rule.trim();
  final colon = text.indexOf(':');
  // Xray's parseCustomDomainRule recognizes prefixes strictly in lower case:
  // "FULL:host.example" is a plain substring rule, not a full: rule.
  final kind = colon < 0 ? '' : text.substring(0, colon);
  final value = colon < 0 ? text : text.substring(colon + 1);
  String wire(String name) => _ascii.hasMatch(name)
      ? name.toLowerCase()
      : _wireName(name) ?? name.toLowerCase();
  switch (kind) {
    case 'domain' || 'full' || 'keyword':
      // Happ suffix lists write domain:.рф.
      final dot = value.startsWith('.') ? '.' : '';
      final name = wire(value.substring(dot.length));
      return (kind: kind, value: kind == 'domain' ? name : '$dot$name');
    case '':
      return (kind: '', value: wire(value));
    case 'regexp' ||
        'dotless' ||
        'geosite' ||
        'ext' ||
        'ext-site' ||
        'ext-domain':
      return (kind: kind, value: value);
    default:
      // An unknown or non-lowercase prefix is part of a plain rule.
      return (kind: '', value: text.toLowerCase());
  }
}

/// A geosite rule's lowercase code and attributes ("google@cn").
(String, List<String>) _geosite(String value) {
  final [code, ...attributes] = value.toLowerCase().split('@');
  return (code, attributes);
}

RegExp? _regExp(String pattern) {
  try {
    return RegExp(pattern);
  } on FormatException {
    return null;
  }
}

/// The pattern the core makes of dotless:[value]; null when it refuses it.
RegExp? _dotless(String value) => value.isEmpty
    ? RegExp(r'^[^.]*$')
    : value.contains('.')
    ? null
    : _regExp('^[^.]*$value[^.]*\$');

/// Where a connection to [input] goes under [rules], checked as Xray's router
/// checks it: groups in order, each group's site rules before its network
/// rules; a name matches only site rules and an address only network rules,
/// while [RoutingRules.domainStrategy] says when a name's address is looked
/// at, which the check cannot know. [entries] gives a list rule's entries
/// ("geosite:youtube", "geoip:ru"), null when they are not read; a code the
/// read file lacks has empty entries. Null when [input] is no site or address.
RuleCheck? checkRoute(
  String input,
  RoutingRules rules,
  GeoEntries? Function(ListKind kind, String code) entries,
) {
  final target = checkTarget(input);
  if (target == null) return null;
  RuleHit? hit;
  final also = <RuleHit>[];
  final unchecked = <String>[];
  final uncheckedActions = <RuleAction>{};
  final ipActions = <RuleAction>{};
  final earlierIpActions = <RuleAction>{};
  var networkRulesBefore = false, networkRules = false;
  for (final RuleGroup group in rules.groups) {
    var groupMatched = false;
    final groupUnchecked = <String>[];
    void found(String rule) {
      if (hit == null) {
        hit = (action: group.action, rule: rule);
      } else if (!groupMatched && group.action != hit!.action) {
        also.add((action: group.action, rule: rule));
      }
      groupMatched = true;
    }

    if (target.name case final name?) {
      for (final rule in group.sites) {
        switch (_siteMatches(rule, name, entries)) {
          case true:
            found(rule);
          case null when hit == null:
            groupUnchecked.add(rule);
          default:
        }
      }
    } else if (group.ips.isNotEmpty) {
      final rule = _IpRule(group.ips, entries);
      final (:matches, :by) = rule.match(
        unmappedAddress(target.address!.rawAddress),
      );
      if (hit == null && matches == null) {
        for (final entry in rule.entries) {
          if (!entry.known) groupUnchecked.add(entry.text);
        }
      }
      if (by != null) found(rule.entries[by].text);
    }
    // Unread rules in a group that already matched cannot change its outcome.
    if (!groupMatched && groupUnchecked.isNotEmpty) {
      unchecked.addAll(groupUnchecked);
      uncheckedActions.add(group.action);
    }
    if (group.ips.isNotEmpty) {
      networkRules = true;
      ipActions.add(group.action);
      if (hit == null) {
        networkRulesBefore = true;
        earlierIpActions.add(group.action);
      }
    }
  }
  // The core checks downloaded lists after every rule above, and only it
  // knows their sites.
  if (target.name != null && hit == null) {
    for (final list in rules.managed) {
      unchecked.add(list.url);
      uncheckedActions.add(list.action);
    }
  }
  final strategy = rules.domainStrategy;
  final action =
      hit?.action ??
      (rules.proxyFallback ? RuleAction.proxy : RuleAction.direct);
  final note = target.name == null || strategy == 'AsIs'
      ? null
      : hit == null && networkRules
      ? CheckNote.addressNext
      : hit != null && strategy == 'IPOnDemand' && networkRulesBefore
      ? CheckNote.addressFirst
      : null;
  final uncertain =
      uncheckedActions.any((candidate) => candidate != action) ||
      (note == CheckNote.addressFirst &&
          earlierIpActions.any((candidate) => candidate != action)) ||
      (note == CheckNote.addressNext &&
          ipActions.any((candidate) => candidate != action));
  return RuleCheck(
    action: action,
    hit: hit,
    alsoMatch: also,
    unchecked: unchecked,
    note: note,
    uncertain: uncertain,
  );
}

/// Whether site [rule] matches [name] (as [checkTarget] writes it), as Xray
/// parses a routing domain rule; null when the check cannot see its contents.
bool? _siteMatches(String rule, String name, _Lookup entries) {
  final (:kind, :value) = _siteRule(rule);
  switch (kind) {
    case 'geosite':
      final (code, attributes) = _geosite(value);
      return entries(
        ListKind.sites,
        code,
      )?.matchesName(name, attributes: attributes);
    case 'ext' || 'ext-site' || 'ext-domain':
      return null;
    case 'regexp':
      return _regExp(value)?.hasMatch(name);
    case 'dotless':
      return _dotless(value)?.hasMatch(name);
    case 'domain':
      return name == value || name.endsWith('.$value');
    case 'full':
      return name == value;
    default:
      // keyword:, and a rule without a prefix: any name that contains it.
      return name.contains(value);
  }
}

/// One entry of a group's network rules, as the core parses it
/// (ParseIPRules): a ! before the rule or the list's code inverts it.
final class _IpEntry {
  _IpEntry(
    this.text, {
    required this.inverted,
    required this.isList,
    this.list,
    this.network,
  });

  final String text;
  final bool inverted;

  /// Whether it is a list (geoip:, ext:); else a network.
  final bool isList;

  /// A read list's networks; null for a list the check cannot see.
  final GeoEntries? list;

  /// A network's; null for a list, or a network the core refuses.
  final NetworkEntry? network;

  bool get known => list != null || network != null;

  /// Whether its networks hold [raw].
  bool holds(Uint8List raw) => switch ((network, list)) {
    ((:final address, :final prefix)?, _) => inNetwork(raw, address, prefix),
    (_, final list?) => list.matchesAddress(
      InternetAddress.fromRawAddress(raw),
    ),
    _ => false,
  };

  /// Its networks of the family of [length] bytes, as sorted ranges.
  List<(Uint8List, Uint8List)> ranges(int length) => switch ((network, list)) {
    ((:final address, :final prefix)?, _) when address.length == length => [
      networkRange(address, prefix),
    ],
    (_, final list?) => list.ranges(length),
    _ => const [],
  };
}

/// Whether network [rule] takes what is outside it, as the core reads a !
/// before the rule and one before a geoip list's code ("geoip:!cn"); each
/// further ! turns it back.
bool isInvertedRule(String rule) {
  var text = rule.trim();
  var inverted = false;
  while (text.startsWith('!')) {
    inverted = !inverted;
    text = text.substring(1);
  }
  final colon = text.indexOf(':');
  if (colon < 0 ||
      !const {
        'geoip',
        'ext',
        'ext-ip',
      }.contains(text.substring(0, colon).toLowerCase())) {
    return inverted;
  }
  // ext:<file>:<code>
  var code = text.substring(colon + 1);
  if (text.substring(0, colon).toLowerCase() != 'geoip') {
    code = code.substring(code.indexOf(':') + 1);
  }
  for (; code.startsWith('!'); code = code.substring(1)) {
    inverted = !inverted;
  }
  return inverted;
}

_IpEntry _ipEntry(String rule, _Lookup entries) {
  var text = rule.trim();
  var inverted = false;
  while (text.startsWith('!')) {
    inverted = !inverted;
    text = text.substring(1);
  }
  final lower = text.toLowerCase();
  final list = lower.startsWith('geoip:')
      ? 6
      : lower.startsWith('ext:') || lower.startsWith('ext-ip:')
      // ext:<file>:<code>
      ? lower.indexOf(':', lower.indexOf(':') + 1) + 1
      : null;
  if (list == null) {
    return _IpEntry(
      rule,
      inverted: inverted,
      isList: false,
      network: _cidr(text),
    );
  }
  var code = list == 0 ? '' : lower.substring(list);
  while (code.startsWith('!')) {
    inverted = !inverted;
    code = code.substring(1);
  }
  return _IpEntry(
    rule,
    inverted: inverted,
    isList: true,
    list: lower.startsWith('geoip:') && code.isNotEmpty
        ? entries(ListKind.networks, code)
        : null,
  );
}

final _digits = RegExp(r'^\d+$');

/// The network [text] names, as the core's parseCIDR reads it: an address
/// alone is itself, an IPv4-mapped IPv6 address is IPv4, and a prefix past
/// the address's bits is refused (null).
NetworkEntry? _cidr(String text) {
  final slash = text.indexOf('/');
  var host = slash < 0 ? text : text.substring(0, slash);
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.substring(1, host.length - 1);
  }
  final address = InternetAddress.tryParse(host.trim());
  if (address == null) return null;
  final raw = Uint8List.fromList(unmappedAddress(address.rawAddress));
  final bits = slash < 0 ? '' : text.substring(slash + 1);
  if (bits.isEmpty) return (address: raw, prefix: raw.length * 8);
  final prefix = _digits.hasMatch(bits) ? int.tryParse(bits) : null;
  if (prefix == null || prefix > raw.length * 8) return null;
  return (address: raw, prefix: prefix);
}

/// A group's network rules as the core builds them into one matcher
/// (buildOptimizedIPMatcher): its networks, its inverted networks, its lists
/// and its inverted lists are four sets, and the rule takes an address one
/// of them takes. An inverted set takes an address outside every one of its
/// networks, of a family it holds networks of (HeuristicIPMatcher).
final class _IpRule {
  _IpRule(Iterable<String> rules, _Lookup entries)
    : entries = [for (final rule in rules) _ipEntry(rule, entries)];

  final List<_IpEntry> entries;

  /// The entries of a set, with their places.
  Iterable<(int, _IpEntry)> set({required bool list, required bool inverted}) =>
      entries.indexed.where(
        (item) => item.$2.isList == list && item.$2.inverted == inverted,
      );

  /// Whether a set takes [raw]; null when an entry the check cannot see
  /// decides.
  static bool? _takes(
    Iterable<(int, _IpEntry)> set,
    Uint8List raw, {
    required bool inverted,
  }) {
    if (set.isEmpty) return false;
    final held = set.any((item) => item.$2.holds(raw));
    final known = set.every((item) => item.$2.known);
    if (!inverted) return held ? true : (known ? false : null);
    if (held) return false;
    if (!known) return null;
    return set.any((item) => item.$2.ranges(raw.length).isNotEmpty);
  }

  /// Whether the rule takes the address [raw] (null when the check cannot
  /// tell), and the place of its first entry that takes it.
  ({bool? matches, int? by}) match(Uint8List raw) {
    final takes = {
      for (final list in [false, true])
        for (final inverted in [false, true])
          (list, inverted): _takes(
            set(list: list, inverted: inverted),
            raw,
            inverted: inverted,
          ),
    };
    if (takes.values.contains(true)) {
      for (final (index, entry) in entries.indexed) {
        if (entry.inverted
            ? takes[(entry.isList, true)] == true
            : entry.holds(raw)) {
          return (matches: true, by: index);
        }
      }
    }
    return (matches: takes.values.contains(null) ? null : false, by: null);
  }
}

/// What groups checked earlier take of a rule in a later group.
final class Overlap {
  const Overlap({
    required this.sites,
    required this.taken,
    required this.whole,
    required this.checked,
    required this.complete,
    required this.examples,
  });

  /// Whether the rule holds sites; else networks.
  final bool sites;

  /// How many sites or networks of the rule go to an earlier group first:
  /// each of its sites or networks an earlier group takes whole, and inside
  /// one it takes only part of, each name or network an earlier rule takes.
  final int taken;

  /// How many of the rule's sites or networks an earlier group takes whole:
  /// a site with every name under it, a network with every address.
  final int whole;

  /// How many of them could be checked.
  final int checked;

  /// Whether every one could: a list's name patterns cannot be listed.
  final bool complete;

  /// The first few taken, each with the rule that takes it.
  final List<({String item, RuleHit hit})> examples;

  /// Whether the rule takes nothing at all.
  bool get never => complete && checked > 0 && whole == checked;
}

// geosite:code@attribute, geoip:code, geoip:!code, !geoip:code (lowercase prefix, as Xray parses it).
final _listRule = RegExp(r'^!*(geosite|geoip):!*([^@]+)');

/// The rules of [rules] whose sites or networks a group checked before their
/// own takes, as Xray's router would: a site name against earlier site rules,
/// a network against earlier network rules. A site or network counts whole
/// only when earlier rules take all of it: a site when a domain rule it is
/// under or a keyword it holds takes every name under it, a network when
/// earlier networks hold every address of it; else only the names and
/// networks an earlier rule names inside it count. Lists of name patterns,
/// inverted networks and downloaded lists cannot be listed, so they are left
/// out rather than guessed. Null while a list rule's entries are not read.
Map<RuleHit, Overlap>? findOverlaps(
  RoutingRules rules,
  GeoEntries? Function(ListKind kind, String code) entries,
) {
  final result = <RuleHit, Overlap>{};
  final groups = rules.groups;
  // Every list is asked for before giving up, so they are read together.
  var unread = false;
  for (final group in groups) {
    for (final rule in [...group.sites, ...group.ips]) {
      final list = _listRule.firstMatch(rule.trim());
      if (list != null &&
          entries(
                list[1]!.toLowerCase() == 'geosite'
                    ? ListKind.sites
                    : ListKind.networks,
                list[2]!.toLowerCase(),
              ) ==
              null) {
        unread = true;
      }
    }
  }
  if (unread) return null;
  final sites = _SiteCover(), networks = _NetworkCover();
  var order = 0;
  for (final (index, group) in groups.indexed) {
    final ipRule = _IpRule(group.ips, entries);
    if (index > 0) {
      for (final rule in group.sites) {
        final key = (action: group.action, rule: rule);
        if (_siteOverlap(rule, sites, entries) case final overlap?) {
          result[key] = overlap;
        }
      }
      for (final entry in ipRule.entries) {
        if (_networkOverlap(entry, networks) case final overlap?) {
          result[(action: group.action, rule: entry.text)] = overlap;
        }
      }
    }
    for (final rule in group.sites) {
      sites.add(rule, (
        order: order++,
        hit: (action: group.action, rule: rule),
      ), entries);
    }
    networks.add(ipRule, [
      for (final entry in ipRule.entries)
        (order: order++, hit: (action: group.action, rule: entry.text)),
    ]);
  }
  return result;
}

/// A rule of an earlier group, ranked by where the router checks it.
typedef _Ranked = ({int order, RuleHit hit});

_Ranked? _first(_Ranked? a, _Ranked? b) =>
    a == null || b != null && b.order < a.order ? b : a;

/// What the site rules of earlier groups take, indexed to look a name up
/// without going through each rule.
final class _SiteCover {
  final _full = <String, _Ranked>{}, _domains = <String, _Ranked>{};

  // The names of full: and domain: rules by each name they are under.
  final _under = <String, Set<String>>{};
  final _substrings = <(String, _Ranked)>[];
  final _patterns = <(RegExp, _Ranked)>[];
  final _lists = <(GeoEntries, List<String>, _Ranked)>[];

  void add(String rule, _Ranked ranked, _Lookup entries) {
    final (:kind, :value) = _siteRule(rule);
    switch (kind) {
      case 'domain' || 'full':
        (kind == 'full' ? _full : _domains).putIfAbsent(value, () => ranked);
        for (
          var dot = value.indexOf('.');
          dot >= 0;
          dot = value.indexOf('.', dot + 1)
        ) {
          (_under[value.substring(dot + 1)] ??= {}).add(value);
        }
      case 'keyword' || '':
        _substrings.add((value, ranked));
      case 'regexp' || 'dotless':
        final pattern = kind == 'regexp' ? _regExp(value) : _dotless(value);
        if (pattern != null) _patterns.add((pattern, ranked));
      case 'geosite':
        final (code, attributes) = _geosite(value);
        if (entries(ListKind.sites, code) case final list?) {
          _lists.add((list, attributes, ranked));
        }
      default:
      // ext: files cannot be seen.
    }
  }

  /// The first rule that takes [name] (as [checkTarget] writes it).
  _Ranked? hitFor(String name) {
    var best = _full[name];
    for (var suffix = name; ;) {
      best = _first(best, _domains[suffix]);
      final dot = suffix.indexOf('.');
      if (dot < 0) break;
      suffix = suffix.substring(dot + 1);
    }
    bool before(_Ranked ranked) => best == null || ranked.order < best.order;
    for (final (substring, ranked) in _substrings) {
      if (before(ranked) && name.contains(substring)) best = ranked;
    }
    for (final (pattern, ranked) in _patterns) {
      if (before(ranked) && pattern.hasMatch(name)) best = ranked;
    }
    for (final (list, attributes, ranked) in _lists) {
      if (before(ranked) && list.matchesName(name, attributes: attributes)) {
        best = ranked;
      }
    }
    return best;
  }

  /// Whether earlier rules take [domain] and every name under it: a domain
  /// rule it is under, or a keyword it holds, which each of them holds too.
  bool coversAll(String domain) {
    for (var suffix = domain; ;) {
      if (_domains.containsKey(suffix)) return true;
      final dot = suffix.indexOf('.');
      if (dot < 0) break;
      suffix = suffix.substring(dot + 1);
    }
    return _substrings.any((item) => domain.contains(item.$1)) ||
        _lists.any(
          (item) => item.$1.matchesAllUnder(domain, attributes: item.$2),
        );
  }

  /// The names earlier full: and domain: rules hold under [domain].
  Set<String> under(String domain) => _under[domain] ?? const {};
}

/// What earlier groups take of later site [rule], if anything.
Overlap? _siteOverlap(String rule, _SiteCover cover, _Lookup entries) {
  final items = _siteItems(rule, entries);
  if (items == null) return null;
  var taken = 0, whole = 0;
  final examples = <({String item, RuleHit hit})>[];
  void take(String name, _Ranked? Function() by) {
    taken++;
    if (examples.length < 3) examples.add((item: name, hit: by()!.hit));
  }

  for (final (:name, :subdomains) in items.names) {
    final own = cover.hitFor(name);
    if (own != null && (!subdomains || cover.coversAll(name))) {
      whole++;
      take(name, () => own);
      continue;
    }
    if (!subdomains) continue;
    // Only some of the names under it go elsewhere: those earlier rules
    // name.
    if (own != null) take(name, () => own);
    for (final under in cover.under(name)) {
      take(under, () => cover.hitFor(under));
    }
  }
  if (taken == 0) return null;
  return Overlap(
    sites: true,
    taken: taken,
    whole: whole,
    checked: items.names.length,
    complete: items.complete,
    examples: examples,
  );
}

/// The names site [rule] matches, as far as they can be listed: each with
/// whether its subdomains match too. Null when none can.
({List<({String name, bool subdomains})> names, bool complete})? _siteItems(
  String rule,
  _Lookup entries,
) {
  final (:kind, :value) = _siteRule(rule);
  switch (kind) {
    case 'geosite':
      final (code, attributes) = _geosite(value);
      final list = entries(ListKind.sites, code);
      if (list == null) return null;
      var complete = true;
      final names = <({String name, bool subdomains})>[];
      for (final entry in list.sites) {
        if (!attributes.every(entry.attributes.contains)) continue;
        switch (entry.match) {
          case SiteMatch.domain:
            names.add((name: entry.value, subdomains: true));
          case SiteMatch.full:
            names.add((name: entry.value, subdomains: false));
          case SiteMatch.substring || SiteMatch.regex:
            complete = false;
        }
      }
      return (names: names, complete: complete);
    case 'domain':
      return (names: [(name: value, subdomains: true)], complete: true);
    case 'full':
      return (names: [(name: value, subdomains: false)], complete: true);
    case '':
      // A rule without a prefix: the name it holds, and the names under it.
      return (names: [(name: value, subdomains: true)], complete: false);
    default:
      return null;
  }
}

/// A run of addresses and the earlier rule that takes them first.
typedef _Segment = ({Uint8List first, Uint8List last, _Ranked by});

/// What the network rules of earlier groups take, by family (4 or 16 bytes):
/// runs of addresses, sorted and apart, each with the first rule that takes
/// it; and the same runs joined where they touch.
final class _NetworkCover {
  final _pieces = {4: <_Segment>[], 16: <_Segment>[]};
  Map<int, List<_Segment>>? _segments;
  Map<int, List<(Uint8List, Uint8List)>>? _joined;

  /// Adds what [rule] takes, its entries ranked by [ranks].
  void add(_IpRule rule, List<_Ranked> ranks) {
    void piece(Uint8List first, Uint8List last, _Ranked by) =>
        _pieces[first.length]!.add((first: first, last: last, by: by));
    for (final (index, entry) in rule.entries.indexed) {
      if (entry.inverted) continue;
      for (final length in [4, 16]) {
        for (final (first, last) in entry.ranges(length)) {
          piece(first, last, ranks[index]);
        }
      }
    }
    // An inverted set takes what is outside its networks, in each family it
    // holds networks of; one the check cannot see proves nothing.
    for (final list in [false, true]) {
      final set = rule.set(list: list, inverted: true).toList();
      if (set.isEmpty || !set.every((item) => item.$2.known)) continue;
      final by = ranks[set.first.$1];
      for (final length in [4, 16]) {
        final held = mergeRanges([
          for (final (_, entry) in set) ...entry.ranges(length),
        ]);
        if (held.isEmpty) continue;
        Uint8List? start = Uint8List(length);
        for (final (first, last) in held) {
          if (compareAddresses(first, start!) > 0) {
            piece(start, previousAddress(first)!, by);
          }
          start = nextAddress(last);
          if (start == null) break;
        }
        if (start != null) {
          piece(start, Uint8List(length)..fillRange(0, length, 0xff), by);
        }
      }
    }
    _segments = null;
    _joined = null;
  }

  List<_Segment> _segmentsOf(int length) {
    final segments = _segments ??= {
      for (final MapEntry(:key, :value) in _pieces.entries) key: _paint(value),
    };
    return segments[length] ?? const [];
  }

  List<(Uint8List, Uint8List)> _joinedOf(int length) {
    final joined = _joined ??= {
      for (final length in [4, 16])
        length: mergeRanges([
          for (final segment in _segmentsOf(length))
            (segment.first, segment.last),
        ]),
    };
    return joined[length] ?? const [];
  }

  /// Whether earlier rules take every address from [first] to [last]; and
  /// the places of the runs that take some of them.
  ({bool whole, int from, int to}) find(Uint8List first, Uint8List last) {
    final length = first.length;
    final joined = _joinedOf(length);
    final segments = _segmentsOf(length);
    // The last joined run that starts at or before first.
    var low = 0, high = joined.length - 1, at = -1;
    while (low <= high) {
      final middle = (low + high) >> 1;
      if (compareAddresses(joined[middle].$1, first) <= 0) {
        at = middle;
        low = middle + 1;
      } else {
        high = middle - 1;
      }
    }
    final whole = at >= 0 && compareAddresses(last, joined[at].$2) <= 0;
    // The first run that ends at or after first.
    low = 0;
    high = segments.length;
    while (low < high) {
      final middle = (low + high) >> 1;
      if (compareAddresses(segments[middle].last, first) < 0) {
        low = middle + 1;
      } else {
        high = middle;
      }
    }
    final from = low;
    // The first run that starts after last.
    high = segments.length;
    while (low < high) {
      final middle = (low + high) >> 1;
      if (compareAddresses(segments[middle].first, last) <= 0) {
        low = middle + 1;
      } else {
        high = middle;
      }
    }
    return (whole: whole, from: from, to: low);
  }

  _Segment segment(int length, int index) => _segmentsOf(length)[index];
}

/// [pieces] as runs that do not overlap, each address with the piece of the
/// lowest order that holds it, and runs of one piece that touch joined.
List<_Segment> _paint(List<_Segment> pieces) {
  final sorted = [...pieces]
    ..sort((a, b) => compareAddresses(a.first, b.first));
  final open = _Heap();
  final runs = <_Segment>[];
  var next = 0;
  Uint8List? at;
  while (true) {
    while (!open.isEmpty && compareAddresses(open.top.last, at!) < 0) {
      open.pop();
    }
    if (open.isEmpty) {
      if (next == sorted.length) break;
      at = sorted[next].first;
    }
    while (next < sorted.length &&
        compareAddresses(sorted[next].first, at!) <= 0) {
      open.push(sorted[next++]);
    }
    while (!open.isEmpty && compareAddresses(open.top.last, at!) < 0) {
      open.pop();
    }
    if (open.isEmpty) continue;
    final top = open.top;
    var end = top.last;
    if (next < sorted.length &&
        compareAddresses(sorted[next].first, end) <= 0) {
      end = previousAddress(sorted[next].first)!;
    }
    final last = runs.isEmpty ? null : runs.last;
    if (last != null &&
        last.by.order == top.by.order &&
        compareAddresses(nextAddress(last.last) ?? last.last, at!) == 0) {
      runs.last = (first: last.first, last: end, by: top.by);
    } else {
      runs.add((first: at!, last: end, by: top.by));
    }
    final after = nextAddress(end);
    if (after == null) break;
    at = after;
  }
  return runs;
}

/// Pieces by order, the lowest on top.
final class _Heap {
  final _items = <_Segment>[];

  bool get isEmpty => _items.isEmpty;
  _Segment get top => _items.first;

  void push(_Segment item) {
    var index = _items.length;
    _items.add(item);
    while (index > 0) {
      final parent = (index - 1) >> 1;
      if (_items[parent].by.order <= item.by.order) break;
      _items[index] = _items[parent];
      index = parent;
    }
    _items[index] = item;
  }

  void pop() {
    final last = _items.removeLast();
    if (_items.isEmpty) return;
    var index = 0;
    while (true) {
      var child = 2 * index + 1;
      if (child >= _items.length) break;
      if (child + 1 < _items.length &&
          _items[child + 1].by.order < _items[child].by.order) {
        child++;
      }
      if (_items[child].by.order >= last.by.order) break;
      _items[index] = _items[child];
      index = child;
    }
    _items[index] = last;
  }
}

/// What earlier groups take of later network [entry]'s networks, if
/// anything. An inverted entry, an ext: file or a network the core refuses
/// cannot be listed.
Overlap? _networkOverlap(_IpEntry entry, _NetworkCover cover) {
  if (entry.inverted || !entry.known) return null;
  final networks = entry.network != null
      ? [entry.network!]
      : entry.list!.networks;
  var taken = 0, whole = 0;
  final examples = <({String item, RuleHit hit})>[];
  for (final network in networks) {
    final (first, last) = networkRange(network.address, network.prefix);
    final found = cover.find(first, last);
    if (found.from >= found.to) continue;
    final length = first.length;
    if (found.whole) {
      whole++;
      taken++;
      if (examples.length < 3) {
        examples.add((
          item: formatNetwork(network),
          hit: cover.segment(length, found.from).by.hit,
        ));
      }
      continue;
    }
    // Only some of its addresses go elsewhere: each run that takes them.
    taken += found.to - found.from;
    for (var index = found.from; index < found.to; index++) {
      if (examples.length >= 3) break;
      final run = cover.segment(length, index);
      examples.add((
        item: _rangeText(
          compareAddresses(run.first, first) > 0 ? run.first : first,
          compareAddresses(run.last, last) < 0 ? run.last : last,
        ),
        hit: run.by.hit,
      ));
    }
  }
  if (taken == 0) return null;
  return Overlap(
    sites: false,
    taken: taken,
    whole: whole,
    checked: networks.length,
    complete: true,
    examples: examples,
  );
}

/// Addresses [first] to [last] as a network when they are one
/// ("192.0.2.0/25"), else as their bounds ("192.0.2.1–192.0.2.9").
String _rangeText(Uint8List first, Uint8List last) {
  for (var prefix = first.length * 8; prefix >= 0; prefix--) {
    final (low, high) = networkRange(first, prefix);
    if (compareAddresses(low, first) != 0) break;
    if (compareAddresses(high, last) == 0) {
      return formatNetwork((address: first, prefix: prefix));
    }
  }
  return '${InternetAddress.fromRawAddress(first).address}–'
      '${InternetAddress.fromRawAddress(last).address}';
}

/// Where the lookups of the resolver at [index] of [rules] go, as the core
/// routes them (native/elarni-domain/src/compiler.rs): a first resolver asked
/// over UDP, and one named by its host, always take the server; one at an
/// address follows the rules, as Xray dials it at that address and no site
/// rule takes an address. Null while that cannot be told.
RuleAction? resolverRoute(
  RoutingRules rules,
  int index,
  ProfileResolver resolver, {
  required bool serverCarriesUdp,
  required GeoEntries? Function(ListKind kind, String code) entries,
}) {
  final udp = resolver.type == 'DoU';
  final host = udp
      ? resolver.address
      : Uri.tryParse(resolver.address)?.host ?? '';
  final address = InternetAddress.tryParse(host);
  // An HTTP server carries no UDP: those lookups follow the rules too.
  if (udp && index == 0 && serverCarriesUdp) return RuleAction.proxy;
  if (!udp && address == null && host.isNotEmpty) return RuleAction.proxy;
  if (address == null) return null;
  final check = checkRoute(address.address, rules, entries);
  return check == null || check.unchecked.isNotEmpty ? null : check.action;
}
