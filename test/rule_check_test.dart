import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:elarni/geodata.dart';
import 'package:elarni/routing_overview.dart';
import 'package:elarni/rule_check.dart';
import 'package:flutter_test/flutter_test.dart';

RoutingRules _rules(Map<String, Object?> profile) =>
    RoutingRules.tryParse(jsonEncode(profile))!;

final _youtube = GeoEntries.sites([
  (match: SiteMatch.domain, value: 'youtube.com', attributes: const []),
  (match: SiteMatch.domain, value: 'youtube.ru', attributes: const []),
]);
final _ru = GeoEntries.networks([
  (address: Uint8List.fromList([77, 88, 0, 0]), prefix: 18),
]);

GeoEntries? _lists(ListKind kind, String code) => switch ((kind, code)) {
  (ListKind.sites, 'youtube') => _youtube,
  (ListKind.networks, 'ru') => _ru,
  // Read, but the file has no such list.
  (ListKind.sites, 'missing') => GeoEntries.sites(const []),
  _ => null,
};

void main() {
  final profile = <String, Object?>{
    'RouteOrder': 'block-direct-proxy',
    'BlockSites': ['geosite:unread', 'keyword:tracker'],
    'DirectSites': ['domain:ru', 'lkfl2.nalog.ru', 'geosite:missing'],
    'DirectIp': ['geoip:ru', '192.0.2.0/24'],
    'ProxySites': ['geosite:youtube', 'full:example.com', r'regexp:^cdn\d+\.'],
    'ProxyIp': ['!198.51.100.0/24'],
  };

  test('the first group that matches decides; later ones are named', () {
    final check = checkRoute('youtube.ru', _rules(profile), _lists)!;
    expect(check.action, RuleAction.direct);
    expect(check.hit, (action: RuleAction.direct, rule: 'domain:ru'));
    expect(check.alsoMatch, [
      (action: RuleAction.proxy, rule: 'geosite:youtube'),
    ]);
    // Block's list is not read: it could still take the name.
    expect(check.unchecked, ['geosite:unread']);
    expect(check.note, isNull);
  });

  test('each kind of site rule matches as Xray reads it', () {
    RuleCheck run(String name) => checkRoute(name, _rules(profile), _lists)!;
    expect(run('www.youtube.com').hit?.rule, 'geosite:youtube');
    expect(run('example.com').hit?.rule, 'full:example.com');
    expect(run('www.example.com').hit, isNull);
    expect(run('cdn42.example.net').hit?.rule, r'regexp:^cdn\d+\.');
    expect(run('ads.tracker.example').hit?.rule, 'keyword:tracker');
    // A rule without a prefix matches any name that contains it.
    expect(run('lkfl2.nalog.ru.example.net').hit?.rule, 'lkfl2.nalog.ru');
    // A Happ suffix rule, domain:.ru, is the same as domain:ru.
    final happ = _rules({
      'DirectSites': ['domain:.ru'],
    });
    expect(checkRoute('mail.ru', happ, _lists)!.hit?.rule, 'domain:.ru');
    expect(checkRoute('ru.com', happ, _lists)!.hit, isNull);
  });

  test('an address matches only network rules', () {
    RuleCheck run(String address) =>
        checkRoute(address, _rules(profile), _lists)!;
    expect(run('77.88.8.8').hit, (action: RuleAction.direct, rule: 'geoip:ru'));
    expect(run('192.0.2.9').hit?.rule, '192.0.2.0/24');
    // !198.51.100.0/24 takes every address outside that network.
    expect(run('203.0.113.1').hit, (
      action: RuleAction.proxy,
      rule: '!198.51.100.0/24',
    ));
    expect(run('198.51.100.1').hit, isNull);
    expect(run('198.51.100.1').action, RuleAction.proxy);
    // Site lists are not read for an address.
    expect(run('77.88.8.8').unchecked, isEmpty);
  });

  test('what no rule takes goes where everything else goes', () {
    final direct = _rules({...profile, 'GlobalProxy': 'false'});
    final check = checkRoute('example.org', direct, _lists)!;
    expect(check.hit, isNull);
    expect(check.action, RuleAction.direct);
    // Network rules exist: the resolved address is checked next.
    expect(check.note, CheckNote.addressNext);
    expect(
      checkRoute(
        'example.org',
        _rules({...profile, 'DomainStrategy': 'AsIs'}),
        _lists,
      )!.note,
      isNull,
    );
  });

  test('on demand, a network rule before the match is checked first', () {
    final onDemand = _rules({
      'RouteOrder': 'direct-proxy-block',
      'DirectIp': ['geoip:ru'],
      'ProxySites': ['geosite:youtube'],
      'DomainStrategy': 'IPOnDemand',
    });
    expect(
      checkRoute('youtube.com', onDemand, _lists)!.note,
      CheckNote.addressFirst,
    );
  });

  test('downloaded domain lists come after every rule, unchecked', () {
    final managed = _rules({
      'RouteOrder': 'block-proxy-direct',
      'ManagedSources': [
        {
          'url': 'https://lists.example/block.txt',
          'destination': 'block',
          'matchMode': 'subdomains',
        },
      ],
      'ProxySites': ['geosite:youtube'],
    });
    // The core checks the Block list after the Proxy rule: the rule decides.
    final rule = checkRoute('youtube.com', managed, _lists)!;
    expect(rule.action, RuleAction.proxy);
    expect(rule.unchecked, isEmpty);
    expect(rule.uncertain, isFalse);
    // What no rule takes may be in the list, which only the core reads.
    final fallback = checkRoute('example.org', managed, _lists)!;
    expect(fallback.unchecked, ['https://lists.example/block.txt']);
    expect(fallback.uncertain, isTrue);
  });

  test('only earlier unread stages with another action make a check uncertain', () {
    // An unread rule in the same group that already matched cannot change it.
    final sameGroup = _rules({
      'RouteOrder': 'block-direct-proxy',
      'BlockSites': ['geosite:unread', 'domain:example.com'],
      'BlockIp': ['ext:custom.dat:foo', '192.0.2.0/24'],
    });
    final siteHit = checkRoute('example.com', sameGroup, _lists)!;
    expect(siteHit.action, RuleAction.block);
    expect(siteHit.hit, (action: RuleAction.block, rule: 'domain:example.com'));
    expect(siteHit.unchecked, isEmpty);
    expect(siteHit.uncertain, isFalse);
    final ipHit = checkRoute('192.0.2.1', sameGroup, _lists)!;
    expect(ipHit.action, RuleAction.block);
    expect(ipHit.hit, (action: RuleAction.block, rule: '192.0.2.0/24'));
    expect(ipHit.unchecked, isEmpty);
    expect(ipHit.uncertain, isFalse);

    // An unread earlier Block rule can change a later Direct match.
    final earlierDiff = _rules({
      'RouteOrder': 'block-direct-proxy',
      'BlockSites': ['geosite:unread'],
      'DirectSites': ['domain:ru'],
    });
    final uncertain = checkRoute('youtube.ru', earlierDiff, _lists)!;
    expect(uncertain.action, RuleAction.direct);
    expect(uncertain.unchecked, ['geosite:unread']);
    expect(uncertain.uncertain, isTrue);

    // An unread Proxy rule cannot change a Proxy fallback.
    final sameAsFallback = _rules({
      'RouteOrder': 'block-direct-proxy',
      'ProxySites': ['geosite:unread'],
      'GlobalProxy': 'true',
    });
    final definite = checkRoute('example.org', sameAsFallback, _lists)!;
    expect(definite.action, RuleAction.proxy);
    expect(definite.unchecked, ['geosite:unread']);
    expect(definite.uncertain, isFalse);

    // IPOnDemand with an earlier network rule makes a site match uncertain.
    final onDemand = _rules({
      'RouteOrder': 'direct-proxy-block',
      'DirectIp': ['geoip:ru'],
      'ProxySites': ['geosite:youtube'],
      'DomainStrategy': 'IPOnDemand',
    });
    expect(checkRoute('youtube.com', onDemand, _lists)!.uncertain, isTrue);

    // IPIfNonMatch fallback is uncertain when any network rule has another action.
    final ifNonMatchOther = _rules({
      'RouteOrder': 'block-direct-proxy',
      'BlockIp': ['192.0.2.0/24'],
      'GlobalProxy': 'true',
      'DomainStrategy': 'IPIfNonMatch',
    });
    final fallbackUncertain = checkRoute('example.org', ifNonMatchOther, _lists)!;
    expect(fallbackUncertain.note, CheckNote.addressNext);
    expect(fallbackUncertain.uncertain, isTrue);

    // IPIfNonMatch fallback with only same-action network rules cannot change the outcome.
    final ifNonMatchSame = _rules({
      'RouteOrder': 'block-direct-proxy',
      'ProxyIp': ['192.0.2.0/24'],
      'GlobalProxy': 'true',
      'DomainStrategy': 'IPIfNonMatch',
    });
    final fallbackDefinite = checkRoute('example.org', ifNonMatchSame, _lists)!;
    expect(fallbackDefinite.note, CheckNote.addressNext);
    expect(fallbackDefinite.uncertain, isFalse);
  });

  test('site-rule prefixes are case-sensitive as Xray parses them', () {
    final upper = _rules({
      'RouteOrder': 'block-direct-proxy',
      'BlockSites': ['FULL:host.example', 'DOMAIN:ru', 'GEOSITE:youtube'],
      'DirectSites': ['full:host.example'],
    });
    // Uppercase prefixes are treated as plain substring rules, not typed prefixes.
    expect(checkRoute('host.example', upper, _lists)!.hit, (
      action: RuleAction.direct,
      rule: 'full:host.example',
    ));
    expect(checkRoute('youtube.com', upper, _lists)!.hit, isNull);
    expect(checkRoute('mail.ru', upper, _lists)!.hit, isNull);
    expect(checkRoute('sub.full:host.example', upper, _lists)?.hit, isNull);
  });

  test('IDNA names and rules normalize Unicode (NFC / UTS #46) before matching', () {
    // Decomposed cafe\u0301 must match precomposed café.
    const decomposed = 'cafe\u0301.example';
    const precomposed = 'caf\u00e9.example';
    expect(checkTarget(decomposed)?.name, checkTarget(precomposed)?.name);
    expect(checkTarget('CAFE\u0301.example')?.name, checkTarget(precomposed)?.name);
    // Decomposed Cyrillic и + combining breve matches precomposed й.
    expect(checkTarget('и\u0306.example')?.name, checkTarget('й.example')?.name);
    // Fullwidth ASCII folds to lowercase ASCII.
    expect(checkTarget('ＡＢＣ.example')?.name, 'abc.example');
    // Halfwidth katakana maps to fullwidth katakana identically to Rust url::Host::parse.
    expect(checkTarget('ｶﾀｶﾅ.example')?.name, 'xn--lcka3d1b.example');
    expect(checkTarget('カタカナ.example')?.name, 'xn--lcka3d1b.example');
    // Ligatures and ignored characters (soft hyphen) follow UTS #46.
    expect(checkTarget('ﬁle.example')?.name, 'file.example');
    expect(checkTarget('ex\u00ADample.com')?.name, 'example.com');
    // Non-transitional IDNA2008 keeps ß distinct from ss.
    expect(checkTarget('straße.example')?.name, 'xn--strae-oqa.example');

    final nfcRules = _rules({
      'RouteOrder': 'block-direct-proxy',
      'BlockSites': ['full:$precomposed', 'full:カタカナ.example'],
      'DirectSites': ['domain:й.example'],
    });
    expect(checkRoute(decomposed, nfcRules, _lists)!.hit, (
      action: RuleAction.block,
      rule: 'full:$precomposed',
    ));
    expect(checkRoute('ｶﾀｶﾅ.example', nfcRules, _lists)!.hit, (
      action: RuleAction.block,
      rule: 'full:カタカナ.example',
    ));
    expect(checkRoute('sub.и\u0306.example', nfcRules, _lists)!.hit, (
      action: RuleAction.direct,
      rule: 'domain:й.example',
    ));
  });

  test('a pasted link or address is checked as a connection names it', () {
    expect(checkTarget('https://WWW.Example.com:8443/path?q'), (
      name: 'www.example.com',
      address: null,
    ));
    expect(checkTarget('example.com:443')?.name, 'example.com');
    expect(checkTarget('example.com.')?.name, 'example.com');
    expect(checkTarget('пример.рф.')?.name, 'xn--e1afmkfd.xn--p1ai');
    expect(checkTarget('пример.рф。')?.name, 'xn--e1afmkfd.xn--p1ai');
    expect(
      checkTarget('[2001:db8::1]')?.address,
      InternetAddress('2001:db8::1'),
    );
    expect(checkTarget('two words'), isNull);
    expect(checkTarget('  '), isNull);
  });

  test('site rules with trailing dots keep them as punycode_site compiles them', () {
    final trailingDot = _rules({
      'RouteOrder': 'block-direct-proxy',
      'DirectSites': [
        'domain:example.com.',
        'domain:пример.рф.',
        'full:пример.рф.',
        'domain:пример.рф。',
      ],
      'GlobalProxy': 'true',
    });
    // Compiled rules keep the trailing dot and therefore do not match wire hostnames.
    expect(checkRoute('example.com', trailingDot, _lists)!.hit, isNull);
    expect(checkRoute('example.com.', trailingDot, _lists)!.hit, isNull);
    expect(checkRoute('пример.рф', trailingDot, _lists)!.hit, isNull);
    expect(checkRoute('пример.рф.', trailingDot, _lists)!.hit, isNull);
    expect(checkRoute('www.пример.рф', trailingDot, _lists)!.hit, isNull);
  });

  test('an address with a port is still an address', () {
    expect(checkTarget('192.0.2.1:443')?.address, InternetAddress('192.0.2.1'));
    expect(
      checkTarget('[2001:db8::1]:443')?.address,
      InternetAddress('2001:db8::1'),
    );
    expect(
      checkTarget('https://[2001:db8::1]:8443/path')?.address,
      InternetAddress('2001:db8::1'),
    );
    expect(checkTarget('2001:db8::1')?.address, InternetAddress('2001:db8::1'));
    expect(
      checkTarget('http://192.0.2.1./x')?.address,
      InternetAddress('192.0.2.1'),
    );
    expect(checkTarget('tcp://Example.com:25')?.name, 'example.com');
    // Brackets hold an IPv6 address only; a port is digits.
    expect(checkTarget('[example.com]:443'), isNull);
    expect(checkTarget('example.com:http'), isNull);
    final blocked = _rules({
      'BlockIp': ['192.0.2.0/24'],
    });
    expect(checkRoute('192.0.2.1:443', blocked, _lists)!.hit, (
      action: RuleAction.block,
      rule: '192.0.2.0/24',
    ));
  });

  test('names and site rules compare in the wire form, as the core does', () {
    // RFC 3492 sample strings, as each label goes on the wire.
    expect(checkTarget('www.пример.РФ')?.name, 'www.xn--e1afmkfd.xn--p1ai');
    expect(checkTarget('Bücher.example')?.name, 'xn--bcher-kva.example');
    expect(checkTarget('münchen.de.')?.name, 'xn--mnchen-3ya.de');
    expect(
      checkTarget('他们为什么不说中文.example')?.name,
      'xn--ihqwcrb4cv8a8dqg056pqjye.example',
    );
    final idn = _rules({
      'RouteOrder': 'block-direct-proxy',
      'BlockSites': ['full:Пример.рф'],
      'DirectSites': ['domain:.рф', 'keyword:испытание'],
      'ProxySites': ['bücher'],
    });
    expect(checkRoute('xn--e1afmkfd.xn--p1ai', idn, _lists)!.hit, (
      action: RuleAction.block,
      rule: 'full:Пример.рф',
    ));
    expect(checkRoute('www.xn--p1ai', idn, _lists)!.hit, (
      action: RuleAction.direct,
      rule: 'domain:.рф',
    ));
    expect(
      checkRoute('испытание.com', idn, _lists)!.hit?.rule,
      'keyword:испытание',
    );
    expect(
      checkRoute('xn--bcher-kva.example', idn, _lists)!.hit?.rule,
      'bücher',
    );
  });

  test('a rule\'s inverted networks exclude their union, per family', () {
    final excluded = _rules({
      'RouteOrder': 'block-direct-proxy',
      'BlockIp': ['!10.0.0.0/8', '!192.168.0.0/16'],
      'GlobalProxy': 'false',
    });
    RuleHit? hit(String address) => checkRoute(address, excluded, _lists)!.hit;
    expect(hit('10.1.1.1'), isNull);
    expect(hit('192.168.1.1'), isNull);
    expect(hit('8.8.8.8'), (action: RuleAction.block, rule: '!10.0.0.0/8'));
    // The rule holds no IPv6 network: an IPv6 address is outside it.
    expect(hit('2001:db8::1'), isNull);
    // geoip:!ru and !geoip:ru are geoip:ru inverted, and two inverted lists
    // exclude both.
    final cn = GeoEntries.networks([
      (address: Uint8List.fromList([1, 0, 0, 0]), prefix: 8),
    ]);
    GeoEntries? lists(ListKind kind, String code) =>
        code == 'cn' ? cn : _lists(kind, code);
    for (final rule in ['geoip:!ru', '!geoip:ru']) {
      final outside = _rules({
        'ProxyIp': [rule],
        'GlobalProxy': 'false',
      });
      expect(checkRoute('8.8.8.8', outside, lists)!.hit?.rule, rule);
      expect(checkRoute('77.88.8.8', outside, lists)!.hit, isNull);
      expect(checkRoute('2001:db8::1', outside, lists)!.hit, isNull);
    }
    final both = _rules({
      'ProxyIp': ['geoip:!ru', 'geoip:!cn'],
      'GlobalProxy': 'false',
    });
    expect(checkRoute('1.1.1.1', both, lists)!.hit, isNull);
    expect(checkRoute('77.88.8.8', both, lists)!.hit, isNull);
    expect(checkRoute('8.8.8.8', both, lists)!.hit?.rule, 'geoip:!ru');
    // An IPv4-mapped address is matched as the IPv4 address it holds.
    expect(checkRoute('::ffff:192.168.1.1', excluded, _lists)!.hit, isNull);
  });

  group('overlaps', () {
    final lists = <String, GeoEntries>{
      'sites:video': GeoEntries.sites([
        (match: SiteMatch.domain, value: 'video.com', attributes: const []),
        (match: SiteMatch.domain, value: 'video.ru', attributes: const []),
        (match: SiteMatch.full, value: 'cdn.video.ru', attributes: const []),
        (match: SiteMatch.domain, value: 'mail.org', attributes: const []),
      ]),
      'sites:ruonly': GeoEntries.sites([
        (match: SiteMatch.domain, value: 'shop.ru', attributes: const []),
        (match: SiteMatch.regex, value: r'^x\d+\.ru$', attributes: const []),
      ]),
      'networks:ru': GeoEntries.networks([
        (address: Uint8List.fromList([77, 88, 0, 0]), prefix: 18),
      ]),
    };
    GeoEntries? read(ListKind kind, String code) => lists['${kind.name}:$code'];
    final overlapping = <String, Object?>{
      'RouteOrder': 'block-direct-proxy',
      'BlockSites': ['full:mail.org'],
      'DirectSites': ['domain:ru'],
      'DirectIp': ['geoip:ru'],
      'ProxySites': [
        'geosite:video',
        'full:news.ru',
        'domain:example.com',
        'geosite:ruonly',
      ],
      'ProxyIp': ['77.88.8.0/24', '77.0.0.0/8', '!77.88.0.0/18'],
    };

    test('a later rule whose sites an earlier group takes is found', () {
      final found = findOverlaps(_rules(overlapping), read)!;
      final video = found[(action: RuleAction.proxy, rule: 'geosite:video')]!;
      // video.ru and cdn.video.ru go Direct first; video.com does not. Block
      // takes mail.org by its own name, not the names under it: the name
      // counts, the site is not taken whole.
      expect(video.taken, 3);
      expect(video.whole, 2);
      expect(video.checked, 4);
      expect(video.never, isFalse);
      expect(video.examples.map((example) => example.item), [
        'video.ru',
        'cdn.video.ru',
        'mail.org',
      ]);
      expect(video.examples.last.hit, (
        action: RuleAction.block,
        rule: 'full:mail.org',
      ));
      expect(video.examples.first.hit, (
        action: RuleAction.direct,
        rule: 'domain:ru',
      ));
      expect(
        found.containsKey((
          action: RuleAction.proxy,
          rule: 'domain:example.com',
        )),
        isFalse,
      );
    });

    test('a rule an earlier group takes whole never applies', () {
      final found = findOverlaps(_rules(overlapping), read)!;
      expect(
        found[(action: RuleAction.proxy, rule: 'full:news.ru')]!.never,
        isTrue,
      );
      // Its pattern cannot be listed, so the list may still take a name.
      final ruOnly = found[(action: RuleAction.proxy, rule: 'geosite:ruonly')]!;
      expect((ruOnly.taken, ruOnly.complete, ruOnly.never), (1, false, false));
    });

    test('a network is taken only when an earlier one holds all of it', () {
      final found = findOverlaps(_rules(overlapping), read)!;
      final inside = found[(action: RuleAction.proxy, rule: '77.88.8.0/24')]!;
      expect(inside.never, isTrue);
      expect(inside.examples.single.item, '77.88.8.0/24');
      expect(inside.examples.single.hit, (
        action: RuleAction.direct,
        rule: 'geoip:ru',
      ));
      // 77.0.0.0/8 holds geoip:ru, not the other way round: only that part
      // goes elsewhere. An inverted rule cannot be listed.
      expect(
        found.keys.where((key) => key.action == RuleAction.proxy).length,
        5,
      );
      final wider = found[(action: RuleAction.proxy, rule: '77.0.0.0/8')]!;
      expect((wider.taken, wider.whole, wider.never), (1, 0, false));
      expect(wider.examples.single.item, '77.88.0.0/18');
      expect(wider.examples.single.hit, (
        action: RuleAction.direct,
        rule: 'geoip:ru',
      ));
      expect(
        found.containsKey((action: RuleAction.proxy, rule: '!77.88.0.0/18')),
        isFalse,
      );
    });

    test('never applies only when earlier rules cover all of it', () {
      final found = findOverlaps(
        _rules({
          'RouteOrder': 'block-direct-proxy',
          'BlockSites': ['full:example.com', 'full:www.example.com'],
          'BlockIp': ['192.0.2.0/32', '192.0.2.255/32', '198.51.100.0/25'],
          'DirectSites': ['keyword:tracker'],
          'DirectIp': ['198.51.100.128/25'],
          'ProxySites': ['domain:example.com', 'domain:ads.tracker.net'],
          'ProxyIp': ['192.0.2.0/24', '198.51.100.0/24'],
        }),
        read,
      )!;
      // api.example.com still goes Proxy.
      final site =
          found[(action: RuleAction.proxy, rule: 'domain:example.com')]!;
      expect(site.never, isFalse);
      expect(site.examples.map((example) => example.item), [
        'example.com',
        'www.example.com',
      ]);
      expect(site.taken, 2);
      // Every name under ads.tracker.net holds "tracker".
      expect(
        found[(action: RuleAction.proxy, rule: 'domain:ads.tracker.net')]!
            .never,
        isTrue,
      );
      // 192.0.2.1 to .254 still go Proxy.
      final network = found[(action: RuleAction.proxy, rule: '192.0.2.0/24')]!;
      expect(network.never, isFalse);
      expect(network.examples.map((example) => example.item), [
        '192.0.2.0/32',
        '192.0.2.255/32',
      ]);
      // Two halves in two groups cover the whole network.
      final halves =
          found[(action: RuleAction.proxy, rule: '198.51.100.0/24')]!;
      expect(halves.never, isTrue);
      expect(halves.examples.single.hit, (
        action: RuleAction.block,
        rule: '198.51.100.0/25',
      ));
    });

    test('inverted earlier networks take only what is outside them all', () {
      final found = findOverlaps(
        _rules({
          'RouteOrder': 'block-direct-proxy',
          'BlockIp': ['!10.0.0.0/8', '!192.168.0.0/16'],
          'DirectIp': ['10.1.0.0/16', '2001:db8::/32', '8.8.8.0/24'],
        }),
        read,
      )!;
      expect(
        found.containsKey((action: RuleAction.direct, rule: '10.1.0.0/16')),
        isFalse,
      );
      expect(
        found.containsKey((action: RuleAction.direct, rule: '2001:db8::/32')),
        isFalse,
      );
      final outside = found[(action: RuleAction.direct, rule: '8.8.8.0/24')]!;
      expect(outside.never, isTrue);
      expect(outside.examples.single.hit.rule, '!10.0.0.0/8');
    });

    test('the first group is never taken, and an unread list waits', () {
      final found = findOverlaps(_rules(overlapping), read)!;
      expect(found.keys.any((key) => key.action == RuleAction.block), isFalse);
      final unread = {
        ...overlapping,
        'BlockSites': ['geosite:unread'],
      };
      expect(findOverlaps(_rules(unread), read), isNull);
    });
  });
}
