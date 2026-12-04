import 'dart:collection';

import 'package:flutter/widgets.dart';

import 'geodata.dart';

/// The lists of a profile's site and network files, as far as they are read.
final class ProfileLists {
  const ProfileLists({this.sites, this.networks});

  final GeoIndex? sites, networks;

  GeoIndex? of(ListKind kind) => kind == ListKind.sites ? sites : networks;

  /// The list [rule] names ("geosite:youtube@ads", "geoip:ru", "geoip:!ru"):
  /// its kind, its lowercase code, and its info when the file is read and has
  /// it. A site list's attributes keep only the entries that have them, so
  /// its size and examples are of those.
  ({ListKind kind, String code, GeoListInfo? info})? list(String rule) {
    final match = _listRule.firstMatch(rule.trim());
    if (match == null) return null;
    final kind = match[1]!.toLowerCase() == 'geosite'
        ? ListKind.sites
        : ListKind.networks;
    final code = match[2]!.toLowerCase();
    final attributes = kind == ListKind.sites
        ? _attributes(match[3])
        : const <String>[];
    return (kind: kind, code: code, info: of(kind)?.listOf(code, attributes));
  }

  /// Each read list's size by its rule ("geosite:youtube"); a site list with
  /// attributes ("geosite:google@cn") has the size of the entries with them.
  Map<String, int> get counts => _ListCounts(this);
}

// geosite:code@attribute, geoip:code; a ! inverts a network list, before
// the code or the whole rule.
final _listRule = RegExp(
  r'^!*(geosite|geoip):!*([^@]+)((?:@[^@]*)*)$',
  caseSensitive: false,
);

/// A rule's "@cn@ads" as the core reads it: lowercase, without the first @.
List<String> _attributes(String? text) => text == null || text.isEmpty
    ? const []
    : text.substring(1).toLowerCase().split('@');

/// The sizes of [lists]' lists, looked up by rule.
final class _ListCounts extends MapBase<String, int> {
  _ListCounts(this.lists);

  final ProfileLists lists;

  @override
  int? operator [](Object? key) =>
      key is String ? lists.list(key)?.info?.count : null;

  @override
  bool containsKey(Object? key) => this[key] != null;

  @override
  Iterable<String> get keys => [
    for (final code in lists.sites?.lists.keys ?? const <String>[])
      'geosite:$code',
    for (final code in lists.networks?.lists.keys ?? const <String>[])
      'geoip:$code',
  ];

  @override
  void operator []=(String key, int value) => throw UnsupportedError('read');

  @override
  void clear() => throw UnsupportedError('read');

  @override
  int? remove(Object? key) => throw UnsupportedError('read');
}

/// Lists' entries, read when a check first asks for them; [onRead] runs when
/// one arrives, so the check can run again.
final class ListEntries {
  ListEntries(this.source, this.onRead);

  final GeodataSource source;
  final VoidCallback onRead;

  // A list's entries by its file and code; null once read and unreadable.
  final _entries = <String, GeoEntries?>{};
  final _reading = <String>{};
  var _closed = false;

  /// Whether a list asked for is still being read.
  bool get reading => _reading.isNotEmpty;

  /// Stops [onRead]: its widget is gone.
  void close() => _closed = true;

  /// The entries of list [code] in [lists]' file of [kind]; null while they
  /// are read, or when the file is not read or cannot be.
  GeoEntries? lookup(ProfileLists lists, ListKind kind, String code) {
    final index = lists.of(kind);
    if (index == null) return null;
    if (!index.lists.containsKey(code)) {
      // Read, and without the list: the core gives it no entries.
      return kind == ListKind.sites
          ? GeoEntries.sites(const [])
          : GeoEntries.networks(const []);
    }
    final key = '${index.path}\n$code';
    if (_entries.containsKey(key)) return _entries[key];
    if (_reading.add(key)) {
      source.entries(index, code).then((entries) {
        _reading.remove(key);
        _entries[key] = entries;
        if (!_closed) onRead();
      });
    }
    return null;
  }
}

/// Reads the originals a profile's state names ([geofiles]) and builds with
/// what is read so far.
class ProfileListsLoader extends StatefulWidget {
  const ProfileListsLoader({
    super.key,
    required this.geofiles,
    required this.builder,
    this.source = const GeodataFiles(),
  });

  final List<Map<String, Object?>> geofiles;
  final GeodataSource source;
  final Widget Function(BuildContext context, ProfileLists lists) builder;

  @override
  State<ProfileListsLoader> createState() => _ProfileListsLoaderState();
}

class _ProfileListsLoaderState extends State<ProfileListsLoader> {
  var _lists = const ProfileLists();
  String? _sites, _networks;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void didUpdateWidget(ProfileListsLoader old) {
    super.didUpdateWidget(old);
    _load();
  }

  void _load() {
    final sites = originalGeofile(widget.geofiles, 'geosite');
    final networks = originalGeofile(widget.geofiles, 'geoip');
    if (sites == _sites && networks == _networks) return;
    _sites = sites;
    _networks = networks;
    _lists = const ProfileLists();
    final source = widget.source;
    Future<GeoIndex?> read(String? path, ListKind kind) =>
        path == null ? Future.value() : source.index(path, kind);
    Future.wait([
      read(sites, ListKind.sites),
      read(networks, ListKind.networks),
    ]).then((indexes) {
      // A newer file replaced these while they were read.
      if (!mounted || sites != _sites || networks != _networks) return;
      setState(
        () => _lists = ProfileLists(sites: indexes[0], networks: indexes[1]),
      );
    });
  }

  @override
  Widget build(BuildContext context) => widget.builder(context, _lists);
}
