import 'dart:async';

import 'package:elarni/other_vpn.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const tailscale = (name: 'Tailscale', full: false);
  const office = (name: 'office', full: true);

  test('other VPNs that can work beside the connection give no notice', () {
    expect(otherVPNNotice(const [], killSwitch: false), isNull);
    expect(otherVPNNotice(const [], killSwitch: true), isNull);
    expect(otherVPNNotice(const [tailscale], killSwitch: false), isNull);
  });

  test('the kill switch blocks any other VPN, and the notice names it', () {
    expect(
      otherVPNNotice(const [tailscale], killSwitch: true),
      'other_vpn_blocked:Tailscale',
    );
    // The block is what the user meets first, whatever the other VPN routes.
    expect(
      otherVPNNotice(const [office, tailscale], killSwitch: true),
      'other_vpn_blocked:office',
    );
  });

  test('another VPN that takes all traffic is named', () {
    expect(
      otherVPNNotice(const [tailscale, office], killSwitch: false),
      'other_vpn_full_tunnel:office',
    );
  });

  test('the core is asked at once and then every interval', () async {
    var reads = 0;
    final watch = OtherVPNWatch(() async {
      reads++;
      return const [tailscale];
    }, every: 30);
    expect(await watch.check(100, killSwitch: false), isNull);
    expect(await watch.check(101, killSwitch: false), isNull);
    expect(await watch.check(129.9, killSwitch: false), isNull);
    expect(reads, 1);
    expect(await watch.check(130, killSwitch: false), isNull);
    expect(reads, 2);
  });

  test('a notice is given once while its cause lasts', () async {
    var vpns = const [office];
    final watch = OtherVPNWatch(() async => vpns, every: 30);
    expect(
      await watch.check(0, killSwitch: false),
      'other_vpn_full_tunnel:office',
    );
    expect(await watch.check(30, killSwitch: false), isNull);
    expect(await watch.check(60, killSwitch: false), isNull);
    // The kill switch was turned on: what is wrong is something else now.
    expect(await watch.check(90, killSwitch: true), 'other_vpn_blocked:office');
    expect(await watch.check(120, killSwitch: true), isNull);
    // The other VPN went away and came back.
    vpns = const [];
    expect(await watch.check(150, killSwitch: true), isNull);
    vpns = const [office];
    expect(
      await watch.check(180, killSwitch: true),
      'other_vpn_blocked:office',
    );
  });

  test(
    'a new connection asks at once and does not repeat the notice',
    () async {
      var reads = 0;
      final watch = OtherVPNWatch(() async {
        reads++;
        return const [office];
      }, every: 30);
      expect(
        await watch.check(0, killSwitch: false),
        'other_vpn_full_tunnel:office',
      );
      watch.rest();
      expect(await watch.check(5, killSwitch: false), isNull);
      expect(reads, 2);
    },
  );

  test('checks do not pile up behind a slow answer', () async {
    final answer = Completer<List<OtherVPN>>();
    var reads = 0;
    final watch = OtherVPNWatch(() {
      reads++;
      return answer.future;
    }, every: 30);
    final first = watch.check(0, killSwitch: false);
    expect(await watch.check(31, killSwitch: false), isNull);
    expect(await watch.check(62, killSwitch: false), isNull);
    expect(reads, 1);
    answer.complete(const [office]);
    expect(await first, 'other_vpn_full_tunnel:office');
  });

  test(
    'an answer that arrives after the connection ended is dropped',
    () async {
      final answer = Completer<List<OtherVPN>>();
      final watch = OtherVPNWatch(() => answer.future, every: 30);
      final check = watch.check(0, killSwitch: false);
      watch.rest();
      answer.complete(const [office]);
      expect(await check, isNull);
    },
  );

  test(
    'a core that cannot answer gives no notice and is asked again',
    () async {
      var fail = true;
      final watch = OtherVPNWatch(() async {
        if (fail) throw StateError('no core');
        return const [office];
      }, every: 30);
      expect(await watch.check(0, killSwitch: false), isNull);
      fail = false;
      expect(await watch.check(10, killSwitch: false), isNull);
      expect(
        await watch.check(30, killSwitch: false),
        'other_vpn_full_tunnel:office',
      );
    },
  );

  test(
    'the core\'s answer is read, and what is not a VPN entry is left out',
    () {
      expect(
        otherVPNsFrom({
          'vpns': [
            {'name': 'office', 'full': true},
            {'name': 'Tailscale', 'full': false},
            {'name': '', 'full': true},
            {'name': 'half'},
            {'name': 7, 'full': true},
            'wg0',
          ],
        }),
        const [office, tailscale],
      );
      expect(otherVPNsFrom(const {}), isEmpty);
      expect(otherVPNsFrom(const {'vpns': 'none'}), isEmpty);
    },
  );
}
