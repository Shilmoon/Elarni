import 'dart:convert';

import 'package:elarni/routing_dns_lookups.dart';
import 'package:flutter_test/flutter_test.dart';

Map<String, dynamic> legacy([Map<String, dynamic> more = const {}]) => {
  'RemoteDNSType': 'DoH',
  'RemoteDNSDomain': 'https://resolver.example/dns-query',
  'RemoteDNSIP': '192.0.2.53',
  'DomesticDNSType': 'DoU',
  'DomesticDNSDomain': '',
  'DomesticDNSIP': '198.51.100.53',
  ...more,
};

Map<String, Object?> dnsList(String id) => {
  'id': id,
  'url': 'https://lists.example/$id.txt',
  'destination': 'dns',
  'matchMode': 'subdomains',
};

/// [profile] after the editor reads it, [edit]s the rows and saves.
Map<String, dynamic> roundTrip(
  Map<String, dynamic> profile, [
  void Function(DnsLookupsDraft draft)? edit,
]) {
  final copy = jsonDecode(jsonEncode(profile)) as Map<String, dynamic>;
  final draft = readDnsLookups(copy);
  edit?.call(draft);
  writeDnsLookups(copy, draft);
  return copy;
}

void main() {
  test('a copied implicit list owner must stay scoped', () {
    final profile = legacy({
      'ManagedSources': [dnsList('a')],
    });
    final draft = readDnsLookups(profile);
    final placed = placeDnsLookups(draft, ['a']);
    draft.rows
      ..clear()
      ..addAll(placed);
    draft.rows.last.domains = null;
    expect(() => writeDnsLookups(profile, draft), throwsFormatException);
  });

  test(
    'saved system names are a snapshot and clearing a bootstrap removes aliases',
    () {
      final names = ['nas.lan'];
      final profile = legacy({'RemoteDns': '127.0.0.1'});
      final saved = roundTrip(profile, (draft) {
        draft.system = names;
        draft.rows.first.ip = '';
      });
      names.add('other.lan');
      expect((saved['DnsLookups'] as Map)['SystemDomains'], ['nas.lan']);
      expect(saved.containsKey('RemoteDns'), isFalse);
    },
  );
  test('the original domestic row keeps implicit lists after a move', () {
    final saved = roundTrip(
      legacy({
        'ManagedSources': [dnsList('a')],
      }),
      (draft) {
        draft.rows.insert(0, draft.rows.removeLast());
      },
    );
    expect(readDnsLookups(saved).rows.first.lists, ['a']);
    expect(saved['DomesticDNSIP'], '198.51.100.53');
  });
  test('unknown resolver versions cannot be overwritten', () {
    final profile = legacy({
      'DnsLookups': {'Version': 2, 'Resolvers': []},
    });
    expect(() => roundTrip(profile), throwsFormatException);
  });

  group('a legacy profile', () {
    test('without DomesticDNSDomains saves as it came', () {
      final profile = legacy();
      final draft = readDnsLookups(profile);
      expect(draft.rows.map((row) => row.general), [true, true]);
      expect(roundTrip(profile), profile);
    });

    for (final domains in [
      <String>[],
      ['domain:example.cn'],
    ]) {
      test('with DomesticDNSDomains $domains saves as it came', () {
        final profile = legacy({'DomesticDNSDomains': domains});
        expect(readDnsLookups(profile).rows[1].domains, domains);
        expect(roundTrip(profile), profile);
      });
    }

    test('with DNS lists and no DomesticDNSDomains keeps them implicit', () {
      final profile = legacy({
        'ManagedSources': [dnsList('a'), dnsList('b')],
      });
      final draft = readDnsLookups(profile);
      expect(draft.rows[1].general, isTrue, reason: 'stored as it came');
      final second = placeDnsLookups(draft, ['a', 'b'])[1];
      expect(second.domains, isEmpty);
      expect(second.lists, ['a', 'b']);
      expect(roundTrip(profile), profile);
      // Without the lists, it answers every name again.
      expect(placeDnsLookups(draft, [])[1].general, isTrue);
    });

    test('with DNS lists and an explicit empty list stays explicit', () {
      final profile = legacy({
        'DomesticDNSDomains': <String>[],
        'ManagedSources': [dnsList('a')],
      });
      expect(readDnsLookups(profile).domesticDomainsAbsent, isFalse);
      expect(readDnsLookups(profile).rows[1].lists, ['a']);
      expect(roundTrip(profile), profile);
    });

    test('an implicit second resolver keeps its lists beside a third', () {
      final saved = roundTrip(
        legacy({
          'ManagedSources': [dnsList('a')],
        }),
        (draft) {
          final placed = placeDnsLookups(draft, ['a']);
          draft.rows
            ..clear()
            ..addAll(placed)
            ..add(DnsLookupRow(type: 'DoU', ip: '203.0.113.53'));
        },
      );
      expect(((saved['DnsLookups'] as Map)['Resolvers'] as List)[1], {
        'Type': 'DoU',
        'IP': '198.51.100.53',
        'Domains': <String>[],
        'Lists': ['a'],
      });
    });

    test('with DNS lists and sites keeps both', () {
      final profile = legacy({
        'DomesticDNSDomains': ['full:example.cn'],
        'ManagedSources': [dnsList('a')],
      });
      expect(readDnsLookups(profile).rows[1].lists, ['a']);
      expect(roundTrip(profile), profile);
    });

    test('reads the aliases of the resolver addresses', () {
      final profile = legacy()
        ..remove('RemoteDNSIP')
        ..remove('DomesticDNSIP')
        ..addAll({'RemoteDNSIp': '192.0.2.9', 'DomesticDns': '192.0.2.8'});
      final rows = readDnsLookups(profile).rows;
      expect(rows[0].ip, '192.0.2.9');
      expect(rows[1].ip, '192.0.2.8');
    });

    test('a third resolver writes DnsLookups and a pair for older readers', () {
      final saved = roundTrip(
        legacy({
          'DomesticDNSDomains': ['domain:example.cn'],
        }),
        (draft) => draft.rows.add(
          DnsLookupRow(
            type: 'DoU',
            ip: '203.0.113.53',
            domains: ['full:corp.example'],
          ),
        ),
      );
      expect(saved['DnsLookups'], {
        'Version': 1,
        'Resolvers': [
          {
            'Type': 'DoH',
            'Url': 'https://resolver.example/dns-query',
            'IP': '192.0.2.53',
          },
          {
            'Type': 'DoU',
            'IP': '198.51.100.53',
            'Domains': ['domain:example.cn'],
          },
          {
            'Type': 'DoU',
            'IP': '203.0.113.53',
            'Domains': ['full:corp.example'],
          },
        ],
      });
      expect(saved['RemoteDNSDomain'], 'https://resolver.example/dns-query');
      expect(saved['DomesticDNSIP'], '198.51.100.53');
      expect(saved['DomesticDNSDomains'], isEmpty);
    });

    test('System DNS writes DnsLookups even for two resolvers', () {
      final saved = roundTrip(
        legacy(),
        (draft) => draft.system = ['*.internal.lan', 'nas.home.arpa'],
      );
      expect((saved['DnsLookups'] as Map)['SystemDomains'], [
        '*.internal.lan',
        'nas.home.arpa',
      ]);
      expect((saved['DnsLookups'] as Map)['Resolvers'], hasLength(2));
    });
  });

  group('a profile with DnsLookups', () {
    Map<String, dynamic> listed(
      List<Map<String, Object?>> rows, [
      Map<String, dynamic> more = const {},
    ]) => legacy({
      'DomesticDNSDomains': <String>[],
      'DnsLookups': {'Version': 1, 'Resolvers': rows},
      ...more,
    });

    test('goes back to Remote and Domestic once they say all of it', () {
      final saved = roundTrip(
        listed(
          [
            {'Type': 'DoU', 'IP': '192.0.2.1'},
            {'Type': 'DoU', 'IP': '192.0.2.2'},
          ],
          {
            'DnsLookups': {
              'Version': 1,
              'Resolvers': [
                {'Type': 'DoU', 'IP': '192.0.2.1'},
                {'Type': 'DoU', 'IP': '192.0.2.2'},
              ],
              'SystemDomains': ['corp.example'],
            },
          },
        ),
        (draft) => draft.system = null,
      );
      expect(saved.containsKey('DnsLookups'), isFalse);
      expect(saved.containsKey('DomesticDNSDomains'), isFalse);
      expect(
        [saved['RemoteDNSIP'], saved['DomesticDNSIP']],
        ['192.0.2.1', '192.0.2.2'],
      );
    });

    test('a single general resolver stays a list', () {
      final saved = roundTrip(
        listed([
          {'Type': 'DoU', 'IP': '192.0.2.1'},
        ]),
      );
      expect((saved['DnsLookups'] as Map)['Resolvers'], hasLength(1));
      expect(saved['RemoteDNSIP'], '192.0.2.1');
      expect(saved['DomesticDNSIP'], '192.0.2.1');
    });

    test('a scoped resolver first leaves Remote to the general one', () {
      final saved = roundTrip(
        listed([
          {
            'Type': 'DoU',
            'IP': '192.0.2.7',
            'Domains': ['full:corp.example'],
          },
          {'Type': 'DoU', 'IP': '192.0.2.1'},
        ]),
      );
      expect(saved['RemoteDNSIP'], '192.0.2.1');
      expect(saved['DomesticDNSIP'], '192.0.2.1');
      expect((saved['DnsLookups'] as Map)['Resolvers'][0]['Domains'], [
        'full:corp.example',
      ]);
    });

    test('a list nobody names goes to the first scoped resolver, by name', () {
      final profile = listed(
        [
          {'Type': 'DoU', 'IP': '192.0.2.1'},
          {
            'Type': 'DoU',
            'IP': '192.0.2.2',
            'Domains': <String>[],
            'Lists': ['b'],
          },
          {'Type': 'DoU', 'IP': '192.0.2.3', 'Domains': <String>[]},
        ],
        {
          'ManagedSources': [dnsList('a'), dnsList('b')],
        },
      );
      final rows = readDnsLookups(profile).rows;
      expect(rows[1].lists, ['b', 'a']);
      expect(rows[2].lists, isEmpty);
    });

    test('a moved resolver keeps its lists', () {
      final saved = roundTrip(
        listed(
          [
            {'Type': 'DoU', 'IP': '192.0.2.1'},
            {'Type': 'DoU', 'IP': '192.0.2.2', 'Domains': <String>[]},
            {
              'Type': 'DoU',
              'IP': '192.0.2.3',
              'Domains': <String>[],
              'Lists': ['a'],
            },
          ],
          {
            'ManagedSources': [dnsList('a')],
          },
        ),
        (draft) => draft.rows.insert(1, draft.rows.removeAt(2)),
      );
      final resolvers = (saved['DnsLookups'] as Map)['Resolvers'] as List;
      expect(resolvers[1], {
        'Type': 'DoU',
        'IP': '192.0.2.3',
        'Domains': <String>[],
        'Lists': ['a'],
      });
      expect((resolvers[2] as Map).containsKey('Lists'), isFalse);
    });

    test('drops lists that are gone, named twice or on a general resolver', () {
      final rows = readDnsLookups(
        listed(
          [
            {
              'Type': 'DoU',
              'IP': '192.0.2.1',
              'Lists': ['a'],
            },
            {
              'Type': 'DoU',
              'IP': '192.0.2.2',
              'Domains': <String>[],
              'Lists': ['gone', 'a', 'a'],
            },
            {
              'Type': 'DoU',
              'IP': '192.0.2.3',
              'Domains': <String>[],
              'Lists': ['a'],
            },
          ],
          {
            'ManagedSources': [dnsList('a')],
          },
        ),
      ).rows;
      expect(rows.map((row) => row.lists), [
        <String>[],
        ['a'],
        <String>[],
      ]);
    });

    test('an unknown version reads as Remote and Domestic', () {
      final profile = legacy({
        'DnsLookups': {
          'Version': 2,
          'Resolvers': [
            {'Type': 'DoU', 'IP': '192.0.2.1'},
          ],
        },
      });
      expect(readDnsLookups(profile).rows.map((row) => row.ip), [
        '192.0.2.53',
        '198.51.100.53',
      ]);
    });

    test('keeps a DoU URL out of the list', () {
      final saved = roundTrip(
        listed([
          {'Type': 'DoU', 'IP': '192.0.2.1'},
        ]),
        (draft) => draft.rows.first.url = 'https://typed.example/dns-query',
      );
      expect(((saved['DnsLookups'] as Map)['Resolvers'] as List).first, {
        'Type': 'DoU',
        'IP': '192.0.2.1',
      });
    });
  });

  group('dnsNameKey', () {
    for (final (text, key) in [
      ('Git.Internal.LAN.', 'git.internal.lan'),
      ('*.internal.lan', '*.internal.lan'),
      ('*.Dev.Internal.Lan.', '*.dev.internal.lan'),
      ('_srv.example', '_srv.example'),
      ('пример.рф', 'пример.рф'),
    ]) {
      test('accepts "$text"', () => expect(dnsNameKey(text), key));
    }
    for (final text in [
      '',
      '*',
      '*.',
      '**.lan',
      'a.*.lan',
      'internal.*',
      '*internal.lan',
      '192.0.2.1',
      '::1',
      '2001:db8::1',
      'a..lan',
      '-a.lan',
      'a-.lan',
      'a b.lan',
      'host:53',
      'a/b',
      '123.456',
      'bad!.lan',
      'tab\tname',
    ]) {
      test('refuses "$text"', () => expect(dnsNameKey(text), isNull));
    }
  });
}
