import 'dart:math';
import 'dart:io';
import 'dart:typed_data';

import 'package:elarni/geodata.dart';
import 'package:elarni/profile_lists.dart';
import 'package:flutter_test/flutter_test.dart';

// Protobuf wire format, as geofiles write it.
List<int> _varint(int value) {
  final out = <int>[];
  while (value >= 0x80) {
    out.add(value & 0x7f | 0x80);
    value >>= 7;
  }
  return out..add(value);
}

List<int> _bytes(int field, List<int> value) => [
  ..._varint(field << 3 | 2),
  ..._varint(value.length),
  ...value,
];
List<int> _text(int field, String value) => _bytes(field, value.codeUnits);
List<int> _number(int field, int value) => [
  ..._varint(field << 3),
  ..._varint(value),
];

List<int> _domain(
  SiteMatch type,
  String value, [
  List<String> attrs = const [],
]) => [
  ..._number(1, type.index),
  ..._text(2, value),
  for (final attr in attrs) ..._bytes(3, [..._text(1, attr), ..._number(2, 1)]),
];

List<int> _site(String code, List<List<int>> domains) => _bytes(1, [
  ..._text(1, code),
  for (final domain in domains) ..._bytes(2, domain),
]);

List<int> _cidr(String address, int prefix) => [
  ..._bytes(1, InternetAddress(address).rawAddress),
  ..._number(2, prefix),
];

List<int> _ip(String code, List<List<int>> cidrs, {bool reverse = false}) =>
    _bytes(1, [
      ..._text(1, code),
      for (final cidr in cidrs) ..._bytes(2, cidr),
      if (reverse) ..._number(3, 1),
    ]);

Uint8List _file(List<List<int>> entries) =>
    Uint8List.fromList([for (final entry in entries) ...entry]);

GeoEntries _entries(Uint8List file, ListKind kind, String code) {
  final list = indexGeodata(file, kind)[code]!;
  return decodeGeoList(
    Uint8List.sublistView(file, list.offset, list.offset + list.length),
    kind,
  );
}

void main() {
  final sites = _file([
    _site('YOUTUBE', [
      _domain(SiteMatch.domain, 'youtube.com'),
      _domain(SiteMatch.full, 'yt.be'),
      _domain(SiteMatch.regex, r'^yt[0-9]+\.example$'),
      _domain(SiteMatch.substring, 'ab'),
      _domain(SiteMatch.domain, 'googlevideo.com'),
      _domain(SiteMatch.domain, 'youtu.be'),
      _domain(SiteMatch.domain, 'ytimg.com'),
    ]),
    // An unknown top-level field is skipped.
    _number(7, 3),
    _site('Google', [
      _domain(SiteMatch.domain, 'google.cn', ['cn']),
      _domain(SiteMatch.domain, 'gstatic.cn', ['cn', 'ads']),
      _domain(SiteMatch.full, 'Mail.Google.COM'),
      _domain(SiteMatch.regex, '(?i)broken['),
    ]),
    // Xray reads the first list of a code.
    _site('youtube', [_domain(SiteMatch.full, 'later.example')]),
  ]);

  test('the index names each list once, with its size and short names', () {
    final lists = indexGeodata(sites, ListKind.sites);
    expect(lists.keys, ['youtube', 'google']);
    expect(lists['youtube']!.code, 'YOUTUBE');
    expect(lists['youtube']!.count, 7);
    // Domain and full names only, shortest first, file order on a tie.
    expect(lists['youtube']!.examples, [
      'yt.be',
      'youtu.be',
      'ytimg.com',
      'youtube.com',
    ]);
    expect(lists['google']!.count, 4);
  });

  test('site entries match as Xray matches them', () {
    final youtube = _entries(sites, ListKind.sites, 'youtube');
    expect(youtube.matchesName('youtube.com'), isTrue);
    expect(youtube.matchesName('WWW.YouTube.com'), isTrue);
    expect(youtube.matchesName('notyoutube.com'), isFalse);
    expect(youtube.matchesName('yt.be'), isTrue);
    expect(youtube.matchesName('a.yt.be'), isFalse);
    expect(youtube.matchesName('yt42.example'), isTrue);
    expect(youtube.matchesName('lab.example'), isTrue, reason: 'substring');
    expect(youtube.matchesName('later.example'), isFalse);

    final google = _entries(sites, ListKind.sites, 'google');
    expect(google.matchesName('mail.google.com'), isTrue);
    // A pattern that does not compile matches nothing.
    expect(google.matchesName('broken['), isFalse);
    // @cn keeps the entries with that attribute; @cn@ads needs both.
    expect(google.matchesName('www.google.cn', attributes: ['cn']), isTrue);
    expect(google.matchesName('mail.google.com', attributes: ['cn']), isFalse);
    expect(google.matchesName('google.cn', attributes: ['cn', 'ads']), isFalse);
    expect(google.matchesName('gstatic.cn', attributes: ['cn', 'ads']), isTrue);
  });

  final networks = _file([
    _ip('RU', [
      _cidr('203.0.113.0', 24),
      _cidr('198.51.96.0', 20),
      _cidr('2001:db8::', 32),
      _cidr('192.0.2.7', 32),
    ]),
    _ip('NOT-LOCAL', [_cidr('10.0.0.0', 8)], reverse: true),
  ]);

  test('network lists show their first networks and match addresses', () {
    final lists = indexGeodata(networks, ListKind.networks);
    expect(lists['ru']!.count, 4);
    expect(lists['ru']!.examples, [
      '203.0.113.0/24',
      '198.51.96.0/20',
      '2001:db8::/32',
    ]);
    final ru = _entries(networks, ListKind.networks, 'ru');
    bool has(String address) => ru.matchesAddress(InternetAddress(address));
    expect(has('203.0.113.200'), isTrue);
    expect(has('203.0.114.1'), isFalse);
    expect(has('198.51.111.255'), isTrue, reason: 'inside /20');
    expect(has('198.51.112.0'), isFalse, reason: 'past /20');
    expect(has('2001:db8:ffff::1'), isTrue);
    expect(has('2001:db9::1'), isFalse);
    expect(has('192.0.2.7'), isTrue);
    expect(has('192.0.2.8'), isFalse);
    // The core reads an IPv4-mapped address as the IPv4 address it holds
    // (netipx.FromStdIP unmaps it).
    expect(has('::ffff:203.0.113.1'), isTrue);
    expect(has('::ffff:203.0.114.1'), isFalse);

    // The core's loadIP keeps only a list's networks: its own reverse_match
    // is not read, and a list inverts only by its rule (geoip:!code).
    final reverse = _entries(networks, ListKind.networks, 'not-local');
    expect(reverse.matchesAddress(InternetAddress('10.1.2.3')), isTrue);
    expect(reverse.matchesAddress(InternetAddress('8.8.8.8')), isFalse);
  });

  test('network prefixes read as the core reads them', () {
    final file = _file([
      _ip('ALL', [
        // proto3 leaves a zero prefix out: the network is every address.
        _bytes(1, InternetAddress('198.51.100.7').rawAddress),
      ]),
      _ip('BAD', [
        _cidr('203.0.113.0', 33),
        _cidr('2001:db8::', 129),
        _cidr('192.0.2.0', 24),
      ]),
    ]);
    final all = _entries(file, ListKind.networks, 'all');
    expect(all.matchesAddress(InternetAddress('8.8.8.8')), isTrue);
    expect(all.matchesAddress(InternetAddress('2001:db8::1')), isFalse);
    expect(indexGeodata(file, ListKind.networks)['all']!.examples, [
      '0.0.0.0/0',
    ]);
    // A prefix longer than the address is dropped, not shortened.
    final bad = _entries(file, ListKind.networks, 'bad');
    expect(bad.matchesAddress(InternetAddress('203.0.113.1')), isFalse);
    expect(bad.matchesAddress(InternetAddress('2001:db8::1')), isFalse);
    expect(bad.matchesAddress(InternetAddress('192.0.2.1')), isTrue);
    expect(indexGeodata(file, ListKind.networks)['bad']!.examples, [
      '192.0.2.0/24',
    ]);
  });

  test(
    'a list rule with attributes counts and shows only its entries',
    () async {
      final directory = await Directory.systemTemp.createTemp('geodata');
      addTearDown(() => directory.delete(recursive: true));
      final path = '${directory.path}/attributes/geosite.dat';
      await File(path).create(recursive: true);
      await File(path).writeAsBytes(sites);
      final index = await const GeodataFiles().index(path, ListKind.sites);
      final lists = ProfileLists(sites: index);
      expect(lists.list('geosite:google@cn')!.info!.count, 2);
      expect(lists.list('geosite:google@cn')!.info!.examples, [
        'google.cn',
        'gstatic.cn',
      ]);
      expect(lists.list('geosite:google@cn@ads')!.info!.count, 1);
      expect(lists.list('geosite:google@CN@ads')!.info!.examples, [
        'gstatic.cn',
      ]);
      expect(lists.list('geosite:google')!.info!.count, 4);
      expect(lists.counts['geosite:google@cn'], 2);
      expect(lists.counts['geosite:google@cn@ads'], 1);
      expect(lists.counts['geosite:google@none'], 0);
      expect(lists.counts['geosite:google'], 4);
    },
  );

  test('a damaged file is refused', () {
    final cut = Uint8List.sublistView(sites, 0, sites.length - 3);
    expect(() => indexGeodata(cut, ListKind.sites), throwsFormatException);
  });

  test(
    'files on disk are read once, and an unreadable one is retried',
    () async {
      final directory = await Directory.systemTemp.createTemp('geodata');
      addTearDown(() => directory.delete(recursive: true));
      final path = '${directory.path}/geosite.dat';
      const source = GeodataFiles();
      expect(await source.index(path, ListKind.sites), isNull);
      await File(path).writeAsBytes(sites);
      final index = await source.index(path, ListKind.sites);
      expect(index!.lists['google']!.count, 4);
      expect(
        identical(await source.index(path, ListKind.sites), index),
        isTrue,
      );
      final entries = await source.entries(index, 'GOOGLE');
      expect(entries!.matchesName('mail.google.com'), isTrue);
      expect(await source.entries(index, 'missing'), isNull);
    },
  );

  test('few files stay read, the one used longest ago goes', () async {
    final directory = await Directory.systemTemp.createTemp('geodata');
    addTearDown(() => directory.delete(recursive: true));
    GeodataFiles.clearCache();
    addTearDown(GeodataFiles.clearCache);
    Future<String> write(String revision, String name) async {
      final file = File('${directory.path}/$revision/$name');
      await file.create(recursive: true);
      await file.writeAsBytes(sites);
      return file.path;
    }

    const source = GeodataFiles();
    final first = await write('r1', 'geosite.original.dat');
    final old = (await source.index(first, ListKind.sites))!;
    final networks = await write('r1', 'geoip.original.dat');
    await source.index(networks, ListKind.networks);
    expect(GeodataFiles.cachedFiles, [first, networks]);

    // Another profile's revision in the same folder does not push it out.
    final second = await write('r2', 'geosite.original.dat');
    final current = (await source.index(second, ListKind.sites))!;
    expect(GeodataFiles.cachedFiles, [first, networks, second]);
    expect(await source.entries(old, 'google'), isNotNull);
    expect(GeodataFiles.cachedFiles, [networks, second, first]);
    expect(
      identical(
        await source.entries(current, 'google'),
        await source.entries(current, 'google'),
      ),
      isTrue,
    );
    expect(GeodataFiles.cachedFiles, [networks, first, second]);

    // Past four files, the one used longest ago goes.
    final others = [
      for (final name in ['a', 'b', 'c'])
        await write('r3', '$name.original.dat'),
    ];
    for (final path in others) {
      await source.index(path, ListKind.sites);
    }
    expect(GeodataFiles.cachedFiles, [second, ...others]);
    // Whoever still shows a file let go reads it again; it is not kept.
    expect(await source.entries(old, 'google'), isNotNull);
    expect(GeodataFiles.cachedFiles, [second, ...others]);
    await source.index(second, ListKind.sites);
    expect(GeodataFiles.cachedFiles, [...others, second]);
  });

  test('a profile names its originals by file', () {
    final files = [
      {'name': 'geoip', 'original': '/a/geoip.original.dat'},
      {'name': 'geosite', 'original': null},
    ];
    expect(originalGeofile(files, 'geoip'), '/a/geoip.original.dat');
    expect(originalGeofile(files, 'geosite'), isNull);
  });

  test('looking a name or an address up agrees with each entry', () {
    final random = Random(7);
    String label() => String.fromCharCodes([
      for (var i = 0; i < 1 + random.nextInt(2); i++) 97 + random.nextInt(4),
    ]);
    String name() =>
        [for (var i = 0; i < 1 + random.nextInt(3); i++) label()].join('.');
    final sites = [
      for (var i = 0; i < 60; i++)
        (
          match: SiteMatch.values[random.nextInt(SiteMatch.values.length)],
          value: switch (random.nextInt(3)) {
            0 => r'^a.*b$',
            _ => name(),
          },
          attributes: const <String>[],
        ),
    ];
    final entries = GeoEntries.sites(sites);
    bool each(String lower) => sites.any(
      (entry) => switch (entry.match) {
        SiteMatch.substring => lower.contains(entry.value),
        SiteMatch.domain =>
          lower == entry.value || lower.endsWith('.${entry.value}'),
        SiteMatch.full => lower == entry.value,
        SiteMatch.regex => RegExp(entry.value).hasMatch(lower),
      },
    );
    for (var i = 0; i < 2000; i++) {
      final probe = name();
      expect(entries.matchesName(probe), each(probe), reason: probe);
    }
    final networks = [
      for (var i = 0; i < 40; i++)
        (
          address: Uint8List.fromList([
            10,
            random.nextInt(4),
            random.nextInt(256),
            0,
          ]),
          prefix: 14 + random.nextInt(14),
        ),
    ];
    final list = GeoEntries.networks(networks);
    for (var i = 0; i < 2000; i++) {
      final raw = Uint8List.fromList([
        10,
        random.nextInt(5),
        random.nextInt(256),
        random.nextInt(256),
      ]);
      final inside = networks.any(
        (network) => inNetwork(raw, network.address, network.prefix),
      );
      expect(
        list.matchesAddress(InternetAddress.fromRawAddress(raw)),
        inside,
        reason: '$raw',
      );
    }
  });

  test('rejects 64-bit varint overflow, invalid terminal byte, and negative SiteMatch', () {
    // Length-delimited field with length = 0x7fffffffffffffff (would wrap start + length negative).
    final maxSignedLength = Uint8List.fromList([
      (2 << 3) | 2, // field 2, wire type 2 (delimited)
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
    ]);
    expect(
      () => decodeGeoList(maxSignedLength, ListKind.sites),
      throwsA(isA<FormatException>()),
    );

    // 10th varint byte > 0x01 overflows 64 bits.
    final badTerminal = Uint8List.fromList([
      (2 << 3) | 2,
      0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02,
    ]);
    expect(
      () => decodeGeoList(badTerminal, ListKind.sites),
      throwsA(isA<FormatException>()),
    );

    // Negative SiteMatch enum (-1 encoded as 10-byte two's-complement varint)
    // must be skipped rather than throwing RangeError.
    final domainEntry = <int>[
      (1 << 3) | 0, // field 1 (type), varint
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, // -1
      (2 << 3) | 2, // field 2 (value), length-delimited
      7, ...'a.local'.codeUnits,
    ];
    final negativeEnum = Uint8List.fromList([
      (2 << 3) | 2,
      domainEntry.length,
      ...domainEntry,
    ]);
    final decoded = decodeGeoList(negativeEnum, ListKind.sites);
    expect(decoded.matchesName('a.local'), isFalse);
  });
}
