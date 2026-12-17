import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/live_domain.dart';

void main() {
  // Windows and Linux save Custom DNS only as the domain's customDns checks
  // it, as the tunnel reads it: a refused draft changes nothing saved.
  test('the desktop proxy saves Custom DNS only as the domain accepts it', () async {
    var committed = DesktopCatalog.empty();
    var revision = 1;
    final checked = <Object?>[], plans = <CatalogMap>[];
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      catalogIO: (m, p) async => switch (m) {
        'loadCatalog' => {
          'revision': '$revision',
          'catalog': {'version': 1, 'committed': copyCatalog(committed)},
        },
        'saveCatalog' => () {
          committed = copyCatalog(catalogMap(catalogMap(p['catalog'])['committed']));
          return {'revision': '${++revision}'};
        }(),
        _ => {'revision': '$revision'},
      },
      platformIO: (_, _) async => {},
      domainSync: (op, p) {
        if (op == 'routePlan') plans.add(p);
        if (p['settings'] case {'customDNS': final Object custom}) checked.add(custom);
        return liveDomain(op, p);
      },
      domainIO: (_, _) async => {},
    );
    addTearDown(proxy.dispose);
    await proxy.request('state');
    const custom = {'RemoteDNSType': 'DoU', 'RemoteDNSIP': '9.9.9.9', 'DomesticDNSType': 'DoU', 'DomesticDNSIP': '9.9.9.9'};
    final saved = TunnelSettings.fromMap(await proxy.request('updateTunnelSettings',
        const TunnelSettings(profileDNSMode: 'custom', customDNS: custom).toMap()));
    expect(saved.profileDNSMode, 'custom');
    expect(saved.customDNS, custom);
    expect(checked, isNotEmpty);
    expect(checked, everyElement(custom));
    await expectLater(
      proxy.request('updateTunnelSettings', TunnelSettings(profileDNSMode: 'custom',
          customDNS: {...custom, 'RemoteDNSIP': 'dns.example'}).toMap()),
      throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_settings')),
    );
    final kept = TunnelSettings.fromMap(await proxy.request('tunnelSettings'));
    expect(kept.customDNS, custom);
    expect(kept.profileDNSMode, 'custom');
    // Another choice keeps the draft, and an unknown choice is refused.
    final other = TunnelSettings.fromMap(await proxy.request('updateTunnelSettings',
        kept.copyWith(profileDNSMode: 'default', useDNSFromJSON: false).toMap()));
    expect(other.customDNS, custom);
    await expectLater(
      proxy.request('updateTunnelSettings', kept.copyWith(profileDNSMode: 'mine').toMap()),
      throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_settings')),
    );
    // An update (such as headless control's settings) whose Custom DNS is not
    // fields is refused, not read as none.
    for (final malformed in <Object>['invalid', ['RemoteDNSIP'], 1]) {
      await expectLater(
        proxy.request('updateTunnelSettings', {...kept.toMap(), 'customDNS': malformed}),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_settings')),
        reason: '$malformed',
      );
    }
    final unchanged = TunnelSettings.fromMap(await proxy.request('tunnelSettings'));
    expect(unchanged.customDNS, custom);
    expect(unchanged.profileDNSMode, other.profileDNSMode);
    expect(plans, isNotEmpty);
    // Saving Custom DNS leaves the routes as they are.
    expect(plans, everyElement({
      'platform': Platform.isLinux ? 'linux' : 'windows',
      'includedRoutes': ['0.0.0.0/0', '::/0'], 'excludedRoutes': [],
      'includeAllNetworks': false, 'blockWithoutVpn': false, 'hideVpnIcon': false,
      'keepDiscovery': true, 'enforceRoutes': false,
    }));
  });

  test('settings without Custom DNS read as before and round-trip it', () {
    final legacy = TunnelSettings.fromMap({'useDNSFromJSON': false});
    expect(legacy.profileDNSMode, 'default');
    expect(legacy.customDNS, isNull);
    const custom = {'RemoteDNSType': 'DoU', 'RemoteDNSIP': '9.9.9.9', 'DnsHosts': {'nas.home': '192.0.2.10'}};
    final settings = TunnelSettings.fromMap(
      const TunnelSettings(profileDNSMode: 'custom', customDNS: custom).toMap(),
    );
    expect(settings.customDNS, custom);
    expect(settings.copyWith(profileDNSMode: 'inherit').customDNS, custom);
  });
}
