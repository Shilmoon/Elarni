import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show visibleForTesting;

/// What a list in a geofile holds.
enum ListKind { sites, networks }

/// A list of a geofile: its code as the file writes it, how many entries it
/// has, a few of them to show, and where it is in the file.
typedef GeoListInfo = ({
  String code,
  int count,
  List<String> examples,
  int offset,
  int length,
});

/// The site entries of a list that have the same attributes: how many, and
/// the shortest names among them by length and then file position.
typedef GeoAttributeGroup = ({
  Set<String> attributes,
  int count,
  List<({int length, int position, String name})> examples,
});

/// The lists of one geofile, by lowercase code in file order, and for each
/// site list with attributes its entries grouped by them.
final class GeoIndex {
  const GeoIndex(
    this.path,
    this.kind,
    this.lists, [
    this.attributes = const {},
  ]);

  /// The lists and attribute groups of the geofile [bytes] at [path].
  factory GeoIndex.read(String path, ListKind kind, Uint8List bytes) {
    final attributes = <String, List<GeoAttributeGroup>>{};
    final lists = _indexFile(bytes, kind, attributes);
    return GeoIndex(path, kind, lists, attributes);
  }

  final String path;
  final ListKind kind;
  final Map<String, GeoListInfo> lists;
  final Map<String, List<GeoAttributeGroup>> attributes;

  /// The info of list [code] as a rule that wants every one of [wanted]
  /// attributes sees it ("geosite:google@cn"): only the entries with them
  /// count and show, as the core loads only those.
  GeoListInfo? listOf(String code, [List<String> wanted = const []]) {
    final info = lists[code.toLowerCase()];
    if (info == null || wanted.isEmpty) return info;
    var count = 0;
    final examples = <({int length, int position, String name})>[];
    for (final group
        in attributes[code.toLowerCase()] ?? const <GeoAttributeGroup>[]) {
      if (!wanted.every(group.attributes.contains)) continue;
      count += group.count;
      examples.addAll(group.examples);
    }
    examples.sort(
      (a, b) =>
          a.length != b.length ? a.length - b.length : a.position - b.position,
    );
    return (
      code: info.code,
      count: count,
      examples: [for (final example in examples.take(4)) example.name],
      offset: info.offset,
      length: info.length,
    );
  }
}

/// How a site entry matches a name, as Xray's geodata Domain.Type.
enum SiteMatch { substring, regex, domain, full }

/// A site entry; [value] is in lower case unless it is a pattern.
typedef SiteEntry = ({SiteMatch match, String value, List<String> attributes});
typedef NetworkEntry = ({Uint8List address, int prefix});

/// The entries of one list, to check a name or an address against.
final class GeoEntries {
  GeoEntries.sites(this.sites) : networks = const [];
  GeoEntries.networks(this.networks) : sites = const [];

  final List<SiteEntry> sites;
  final List<NetworkEntry> networks;

  final _patterns = <String, RegExp?>{};

  /// Whether [name] matches an entry that has every one of [attributes], as
  /// Xray's matchers do: names compare in lower case, and an entry whose
  /// pattern does not compile is ignored.
  bool matchesName(String name, {List<String> attributes = const []}) {
    final lower = name.toLowerCase();
    final index = _index(attributes);
    if (index.full.contains(lower)) return true;
    if (index.domainOf(lower)) return true;
    return index.patterns.any((entry) => _matches(entry, lower));
  }

  /// Whether every name that is [domain] or under it matches an entry that
  /// has every one of [attributes]: a domain entry it is under, or a
  /// substring entry it holds. A pattern proves nothing.
  bool matchesAllUnder(String domain, {List<String> attributes = const []}) {
    final lower = domain.toLowerCase();
    final index = _index(attributes);
    if (index.domainOf(lower)) return true;
    return index.patterns.any(
      (entry) =>
          entry.match == SiteMatch.substring && lower.contains(entry.value),
    );
  }

  _NameIndex _index(List<String> attributes) =>
      _names[attributes.join('@')] ??= _NameIndex([
        for (final entry in sites)
          if (attributes.every(entry.attributes.contains)) entry,
      ]);

  final _names = <String, _NameIndex>{};

  bool _matches(SiteEntry entry, String lower) {
    final value = entry.value;
    return switch (entry.match) {
      SiteMatch.substring => lower.contains(value),
      SiteMatch.domain => lower == value || lower.endsWith('.$value'),
      SiteMatch.full => lower == value,
      SiteMatch.regex =>
        (_patterns.putIfAbsent(value, () {
              try {
                return RegExp(value);
              } on FormatException {
                return null;
              }
            }))?.hasMatch(lower) ??
            false,
    };
  }

  /// Whether [address] is in one of the networks. As the core's matcher
  /// reads it, an IPv4-mapped IPv6 address is the IPv4 address it holds.
  bool matchesAddress(InternetAddress address) {
    final raw = unmappedAddress(address.rawAddress);
    final found = _rangeAt(ranges(raw.length), raw);
    return found != null;
  }

  /// The networks of one family, by address [length] (4 or 16), as sorted
  /// ranges of addresses, first to last, that do not overlap.
  List<(Uint8List, Uint8List)> ranges(int length) =>
      (_ranges ??= _NetworkRanges(networks)).of(length);

  _NetworkRanges? _ranges;
}

/// The range of sorted, disjoint [ranges] that holds [raw], if any.
(Uint8List, Uint8List)? _rangeAt(
  List<(Uint8List, Uint8List)> ranges,
  Uint8List raw,
) {
  // The last range that starts at or before the address.
  var low = 0, high = ranges.length - 1, found = -1;
  while (low <= high) {
    final middle = (low + high) >> 1;
    if (compareAddresses(ranges[middle].$1, raw) <= 0) {
      found = middle;
      low = middle + 1;
    } else {
      high = middle - 1;
    }
  }
  return found >= 0 && compareAddresses(raw, ranges[found].$2) <= 0
      ? ranges[found]
      : null;
}

/// A list's site entries by how they match, to look a name up without
/// going through each entry.
final class _NameIndex {
  _NameIndex(List<SiteEntry> sites) {
    for (final entry in sites) {
      switch (entry.match) {
        case SiteMatch.full:
          full.add(entry.value);
        case SiteMatch.domain:
          domains.add(entry.value);
        case SiteMatch.substring || SiteMatch.regex:
          patterns.add(entry);
      }
    }
  }

  final full = <String>{}, domains = <String>{};
  final patterns = <SiteEntry>[];

  /// Whether [lower] or a name it is under is a domain entry: a.b.c, b.c, c.
  bool domainOf(String lower) {
    for (var suffix = lower; ;) {
      if (domains.contains(suffix)) return true;
      final dot = suffix.indexOf('.');
      if (dot < 0) return false;
      suffix = suffix.substring(dot + 1);
    }
  }
}

/// A list's networks as sorted ranges of addresses, first to last, that do
/// not overlap: IPv4 and IPv6 apart, as an address matches only its own.
final class _NetworkRanges {
  _NetworkRanges(List<NetworkEntry> networks) {
    for (final length in [4, 16]) {
      (length == 4 ? _v4 : _v6).addAll(
        mergeRanges([
          for (final network in networks)
            if (network.address.length == length)
              networkRange(network.address, network.prefix),
        ]),
      );
    }
  }

  final _v4 = <(Uint8List, Uint8List)>[], _v6 = <(Uint8List, Uint8List)>[];

  List<(Uint8List, Uint8List)> of(int length) => switch (length) {
    4 => _v4,
    16 => _v6,
    _ => const [],
  };
}

/// [ranges] of one family sorted, with ranges that overlap or touch joined.
List<(Uint8List, Uint8List)> mergeRanges(List<(Uint8List, Uint8List)> ranges) {
  ranges.sort((a, b) => compareAddresses(a.$1, b.$1));
  final merged = <(Uint8List, Uint8List)>[];
  for (final range in ranges) {
    final last = merged.isEmpty ? null : merged.last;
    final after = last == null ? null : nextAddress(last.$2);
    if (last != null &&
        (after == null || compareAddresses(range.$1, after) <= 0)) {
      if (compareAddresses(range.$2, last.$2) > 0) {
        merged.last = (last.$1, range.$2);
      }
    } else {
      merged.add(range);
    }
  }
  return merged;
}

/// The first and the last address of the network [address]/[prefix].
(Uint8List, Uint8List) networkRange(Uint8List address, int prefix) {
  final bits = max(0, min(prefix, address.length * 8));
  final first = Uint8List(address.length), last = Uint8List(address.length);
  for (var i = 0; i < address.length; i++) {
    final kept = (bits - i * 8).clamp(0, 8);
    final mask = 0xff << (8 - kept) & 0xff;
    first[i] = address[i] & mask;
    last[i] = first[i] | (~mask & 0xff);
  }
  return (first, last);
}

/// Orders addresses of one family.
int compareAddresses(Uint8List a, Uint8List b) {
  for (var i = 0; i < a.length && i < b.length; i++) {
    if (a[i] != b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

/// The address after [address]; null after the last one.
Uint8List? nextAddress(Uint8List address) {
  final next = Uint8List.fromList(address);
  for (var i = next.length - 1; i >= 0; i--) {
    if (next[i] < 0xff) {
      next[i]++;
      return next;
    }
    next[i] = 0;
  }
  return null;
}

/// The address before [address]; null before the first one.
Uint8List? previousAddress(Uint8List address) {
  final previous = Uint8List.fromList(address);
  for (var i = previous.length - 1; i >= 0; i--) {
    if (previous[i] > 0) {
      previous[i]--;
      return previous;
    }
    previous[i] = 0xff;
  }
  return null;
}

/// [raw] with an IPv4-mapped IPv6 address (::ffff:a.b.c.d) as its IPv4
/// address, as Xray reads addresses (net.IPAddress, netipx.FromStdIP).
Uint8List unmappedAddress(Uint8List raw) {
  if (raw.length != 16 || raw[10] != 0xff || raw[11] != 0xff) return raw;
  for (var i = 0; i < 10; i++) {
    if (raw[i] != 0) return raw;
  }
  return Uint8List.sublistView(raw, 12);
}

/// Whether [address] has the first [prefix] bits of [network].
bool inNetwork(Uint8List address, Uint8List network, int prefix) {
  if (address.length != network.length) return false;
  final bits = max(0, min(prefix, address.length * 8));
  for (var i = 0; i < bits ~/ 8; i++) {
    if (address[i] != network[i]) return false;
  }
  final rest = bits % 8;
  if (rest == 0) return true;
  final mask = 0xff << (8 - rest) & 0xff;
  return address[bits ~/ 8] & mask == network[bits ~/ 8] & mask;
}

/// Reads the lists of a geofile, and the entries of a list to check.
abstract interface class GeodataSource {
  /// The lists in the file at [path], or null when it cannot be read.
  Future<GeoIndex?> index(String path, ListKind kind);

  /// The entries of [code] in [index]'s file, or null when it has no such
  /// list or the file cannot be read.
  Future<GeoEntries?> entries(GeoIndex index, String code);
}

/// A geofile read into the cache: its index, and the entries of its lists
/// read so far.
final class _CachedFile {
  _CachedFile(this.index);

  final Future<GeoIndex?> index;
  final entries = <String, Future<GeoEntries?>>{};
}

/// The geofiles on disk, each read once per path: a revision's files never
/// change, a new revision has a new path. Only the files used last stay
/// read, so a revision no profile has any more is let go.
final class GeodataFiles implements GeodataSource {
  const GeodataFiles();

  // By path, the one used last at the end.
  static final _files = LinkedHashMap<String, _CachedFile>();

  // How many files stay read: a profile's two, and another's.
  static const _keep = 4;

  // A downloaded original may be far larger than the core loads; past this
  // the interface leaves it unread.
  static const _maxBytes = 512 << 20;

  /// The paths of the files that stay read, the one used last at the end.
  @visibleForTesting
  static List<String> get cachedFiles => _files.keys.toList();

  /// Forgets every file read.
  @visibleForTesting
  static void clearCache() => _files.clear();

  static _CachedFile? _use(String path) {
    final file = _files.remove(path);
    if (file != null) _files[path] = file;
    return file;
  }

  @override
  Future<GeoIndex?> index(String path, ListKind kind) {
    if (_use(path) case final file?) return file.index;
    // Profiles share one folder of revisions, so a revision cannot tell it
    // replaced another; the one used longest ago goes.
    while (_files.length >= _keep) {
      _files.remove(_files.keys.first);
    }
    final file = _CachedFile(_readIndex(path, kind));
    _files[path] = file;
    // A file that could not be read is tried again next time.
    file.index.then((value) {
      if (value == null && identical(_files[path], file)) _files.remove(path);
    });
    return file.index;
  }

  @override
  Future<GeoEntries?> entries(GeoIndex index, String code) {
    final list = index.lists[code.toLowerCase()];
    if (list == null) return Future.value();
    // A file no longer kept is read again for whoever still shows it, and
    // not kept.
    final file = _use(index.path);
    if (file == null) return _readEntries(index.path, index.kind, list);
    final cached = file.entries[list.code];
    if (cached != null) return cached;
    final read = file.entries[list.code] = _readEntries(
      index.path,
      index.kind,
      list,
    );
    read.then((value) {
      if (value == null && identical(file.entries[list.code], read)) {
        file.entries.remove(list.code);
      }
    });
    return read;
  }

  // Each runs apart from the cache, so its isolate gets only what it reads.
  static Future<GeoIndex?> _readIndex(String path, ListKind kind) =>
      Isolate.run(() {
        final file = File(path);
        if (file.lengthSync() > _maxBytes) return null;
        return GeoIndex.read(path, kind, file.readAsBytesSync());
      }).then<GeoIndex?>((value) => value, onError: (Object _) => null);

  static Future<GeoEntries?> _readEntries(
    String path,
    ListKind kind,
    GeoListInfo list,
  ) => Isolate.run(() {
    final file = File(path).openSync();
    try {
      file.setPositionSync(list.offset);
      return decodeGeoList(file.readSync(list.length), kind);
    } finally {
      file.closeSync();
    }
  }).then<GeoEntries?>((value) => value, onError: (Object _) => null);
}

/// Reads protobuf wire format, as far as geofiles use it.
final class _Reader {
  _Reader(this.bytes, this.position, this.end);

  final Uint8List bytes;
  int position;
  final int end;

  bool get done => position >= end;

  int varint() {
    var value = 0, shift = 0;
    while (true) {
      if (position >= end || shift > 63) {
        throw const FormatException('truncated varint');
      }
      final byte = bytes[position++];
      if (shift == 63 && byte > 0x01) {
        throw const FormatException('varint overflow');
      }
      value |= (byte & 0x7f) << shift;
      if (byte < 0x80) return value;
      shift += 7;
    }
  }

  /// A length-delimited field's bounds; [position] moves past it.
  (int, int) delimited() {
    final length = varint();
    final start = position;
    if (length < 0 || length > end - start) {
      throw const FormatException('truncated field');
    }
    position = start + length;
    return (start, start + length);
  }

  void skip(int wire) {
    switch (wire) {
      case 0:
        varint();
      case 1:
        if (end - position < 8) throw const FormatException('truncated field');
        position += 8;
      case 2:
        delimited();
      case 5:
        if (end - position < 4) throw const FormatException('truncated field');
        position += 4;
      default:
        throw FormatException('wire type $wire');
    }
  }

  String text(int start, int end) => utf8.decode(
    Uint8List.sublistView(bytes, start, end),
    allowMalformed: true,
  );
}

/// The lists in a GeoSiteList or GeoIPList [bytes]: code, size, and a few
/// entries to show (the shortest site names; the first networks).
Map<String, GeoListInfo> indexGeodata(Uint8List bytes, ListKind kind) =>
    _indexFile(bytes, kind, null);

Map<String, GeoListInfo> _indexFile(
  Uint8List bytes,
  ListKind kind,
  Map<String, List<GeoAttributeGroup>>? attributes,
) {
  final lists = <String, GeoListInfo>{};
  final reader = _Reader(bytes, 0, bytes.length);
  while (!reader.done) {
    final tag = reader.varint();
    if (tag >> 3 != 1 || tag & 7 != 2) {
      reader.skip(tag & 7);
      continue;
    }
    final (start, end) = reader.delimited();
    final groups = <String, _AttributeGroup>{};
    final list = _indexList(bytes, start, end, kind, groups);
    // Xray reads the first list of a code.
    final code = list.code.toLowerCase();
    if (lists.containsKey(code)) continue;
    lists[code] = list;
    if (attributes != null && groups.isNotEmpty) {
      attributes[code] = [
        for (final group in groups.values)
          (
            attributes: group.attributes,
            count: group.count,
            examples: [
              for (final (length, position, from, to) in group.shortest)
                (
                  length: length,
                  position: position,
                  name: reader.text(from, to),
                ),
            ],
          ),
      ];
    }
  }
  return lists;
}

/// The site entries of a list with the same attributes, while it is read.
final class _AttributeGroup {
  _AttributeGroup(this.attributes);

  final Set<String> attributes;
  var count = 0;

  /// The shortest names: (length, position, start, end).
  final shortest = <(int, int, int, int)>[];
}

/// Keeps the four shortest of [names], as (length, position, start, end),
/// in file order on a tie.
void _keepShortest(
  List<(int, int, int, int)> names,
  (int, int, int, int) name,
) {
  final at = names.indexWhere((item) => item.$1 > name.$1);
  if (at < 0 && names.length >= 4) return;
  names.insert(at < 0 ? names.length : at, name);
  if (names.length > 4) names.removeLast();
}

GeoListInfo _indexList(
  Uint8List bytes,
  int start,
  int end,
  ListKind kind,
  Map<String, _AttributeGroup> groups,
) {
  final reader = _Reader(bytes, start, end);
  var code = '';
  var count = 0;
  final shortest = <(int, int, int, int)>[];
  final networks = <String>[];
  while (!reader.done) {
    final tag = reader.varint();
    if (tag & 7 != 2) {
      reader.skip(tag & 7);
      continue;
    }
    final (fieldStart, fieldEnd) = reader.delimited();
    if (tag >> 3 == 1) {
      code = reader.text(fieldStart, fieldEnd);
    } else if (tag >> 3 == 2) {
      final position = count++;
      if (kind == ListKind.sites) {
        final (:name, :attributes) = _siteFields(bytes, fieldStart, fieldEnd);
        final shown = name == null
            ? null
            : (name.$2 - name.$1, position, name.$1, name.$2);
        if (shown != null) _keepShortest(shortest, shown);
        if (attributes.isNotEmpty) {
          final key = (attributes.toList()..sort()).join('\n');
          final group = groups[key] ??= _AttributeGroup(attributes);
          group.count++;
          if (shown != null) _keepShortest(group.shortest, shown);
        }
      } else if (networks.length < 3) {
        final network = _network(bytes, fieldStart, fieldEnd);
        if (network != null) networks.add(formatNetwork(network));
      }
    }
  }
  return (
    code: code,
    count: count,
    examples: kind == ListKind.sites
        ? [for (final (_, _, from, to) in shortest) reader.text(from, to)]
        : networks,
    offset: start,
    length: end - start,
  );
}

/// A Domain entry's attribute keys, and the bounds of its value when it
/// names a site to show (domain or full, with a dot).
({(int, int)? name, Set<String> attributes}) _siteFields(
  Uint8List bytes,
  int start,
  int end,
) {
  final reader = _Reader(bytes, start, end);
  var type = 0;
  (int, int)? value;
  final attributes = <String>{};
  while (!reader.done) {
    final tag = reader.varint();
    if (tag == 1 << 3) {
      type = reader.varint();
    } else if (tag == 2 << 3 | 2) {
      value = reader.delimited();
    } else if (tag == 3 << 3 | 2) {
      final (from, to) = reader.delimited();
      if (_attributeKey(bytes, from, to) case final key?) attributes.add(key);
    } else {
      reader.skip(tag & 7);
    }
  }
  // A name to show has a dot: a bare "psk" or "lan" says little.
  final shown =
      (type == SiteMatch.domain.index || type == SiteMatch.full.index) &&
          value != null &&
          bytes.sublist(value.$1, value.$2).contains(0x2e)
      ? value
      : null;
  return (name: shown, attributes: attributes);
}

/// The key of an encoded Domain.Attribute, as the file writes it: the core
/// compares it as is with a rule's lowercased attributes.
String? _attributeKey(Uint8List bytes, int start, int end) {
  final reader = _Reader(bytes, start, end);
  String? key;
  while (!reader.done) {
    final tag = reader.varint();
    if (tag == 1 << 3 | 2) {
      final (from, to) = reader.delimited();
      key = reader.text(from, to);
    } else {
      reader.skip(tag & 7);
    }
  }
  return key;
}

/// A CIDR entry as the core loads it (IPSetFactory.createFrom): an omitted
/// prefix is 0, as proto3 leaves zero out; an address that is not 4 or 16
/// bytes, or a prefix past its bits, is dropped.
NetworkEntry? _network(Uint8List bytes, int start, int end) {
  final reader = _Reader(bytes, start, end);
  Uint8List? address;
  var prefix = 0;
  while (!reader.done) {
    final tag = reader.varint();
    if (tag == 1 << 3 | 2) {
      final (from, to) = reader.delimited();
      address = Uint8List.fromList(bytes.sublist(from, to));
    } else if (tag == 2 << 3) {
      // A uint32 field keeps the low 32 bits of the varint.
      prefix = reader.varint() & 0xffffffff;
    } else {
      reader.skip(tag & 7);
    }
  }
  if (address == null || address.length != 4 && address.length != 16) {
    return null;
  }
  if (prefix > address.length * 8) return null;
  return (address: address, prefix: prefix);
}

/// A network as its first address and prefix ("192.0.2.0/24").
String formatNetwork(NetworkEntry network) =>
    '${InternetAddress.fromRawAddress(networkRange(network.address, network.prefix).$1).address}/${network.prefix}';

/// The entries of one GeoSite or GeoIP message [bytes]. A GeoIP's own
/// reverse_match is not read: the core's loadIP keeps only its networks.
GeoEntries decodeGeoList(Uint8List bytes, ListKind kind) {
  final reader = _Reader(bytes, 0, bytes.length);
  final sites = <SiteEntry>[];
  final networks = <NetworkEntry>[];
  while (!reader.done) {
    final tag = reader.varint();
    if (tag != 2 << 3 | 2) {
      reader.skip(tag & 7);
      continue;
    }
    final (start, end) = reader.delimited();
    if (kind == ListKind.networks) {
      if (_network(bytes, start, end) case final network?) {
        networks.add(network);
      }
      continue;
    }
    final entry = _Reader(bytes, start, end);
    var type = 0;
    var value = '';
    final attributes = <String>[];
    while (!entry.done) {
      final field = entry.varint();
      if (field == 1 << 3) {
        type = entry.varint();
      } else if (field == 2 << 3 | 2) {
        final (from, to) = entry.delimited();
        value = entry.text(from, to);
      } else if (field == 3 << 3 | 2) {
        final (from, to) = entry.delimited();
        if (_attributeKey(bytes, from, to) case final key?) {
          attributes.add(key);
        }
      } else {
        entry.skip(field & 7);
      }
    }
    if (type >= 0 && type < SiteMatch.values.length) {
      final match = SiteMatch.values[type];
      sites.add((
        match: match,
        // Xray compares names in lower case; a pattern stays as written.
        value: match == SiteMatch.regex ? value : value.toLowerCase(),
        attributes: attributes,
      ));
    }
  }
  return kind == ListKind.sites
      ? GeoEntries.sites(sites)
      : GeoEntries.networks(networks);
}

/// The original geofile of [name] ("geosite" or "geoip") a profile's state
/// reports, if any.
String? originalGeofile(List<Map<String, Object?>> geofiles, String name) {
  for (final file in geofiles) {
    if (file['name'] != name) continue;
    if (file['original'] case final String path when path.isNotEmpty) {
      return path;
    }
  }
  return null;
}
