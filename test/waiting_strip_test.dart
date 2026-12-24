import 'dart:async';

import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_palette.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_tunnel_control.dart';

final _strip = find.byKey(const Key('waiting-strip'));
const _tick = Duration(milliseconds: 100);

Future<void> _mount(
  WidgetTester tester,
  FakeTunnelControl control, {
  Size size = const Size(1200, 800),
}) async {
  await tester.binding.setSurfaceSize(size);
  addTearDown(() => tester.binding.setSurfaceSize(null));
  await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
  await tester.pumpAndSettle();
}

/// Lets [time] pass, frame by frame: the strip's line never settles.
Future<void> _pass(WidgetTester tester, Duration time) async {
  for (var passed = Duration.zero; passed < time; passed += _tick) {
    await tester.pump(_tick);
  }
}

class _HeldFavorite extends FakeTunnelControl {
  final turn = Completer<void>();

  @override
  Future<SubscriptionSnapshot> setNodeFavorite(
    String nodeId,
    bool favorite,
  ) async {
    waitingListener!(true);
    await turn.future;
    waitingListener!(false);
    return snapshot;
  }
}

void main() {
  testWidgets('a change shows that it waits after a second, until its turn', (
    tester,
  ) async {
    final control = _HeldFavorite();
    await _mount(tester, control);
    await tester.tap(find.byTooltip('Add favorite').first);
    await _pass(tester, const Duration(milliseconds: 900));
    expect(_strip, findsNothing);
    await _pass(tester, const Duration(milliseconds: 200));
    expect(_strip, findsOneWidget);
    expect(
      find.descendant(of: _strip, matching: find.text('Waiting…')),
      findsOneWidget,
    );
    // It has no button of its own.
    expect(
      find.descendant(of: _strip, matching: find.byType(ButtonStyleButton)),
      findsNothing,
    );
    // However long the wait is.
    await _pass(tester, const Duration(seconds: 30));
    expect(_strip, findsOneWidget);
    control.turn.complete();
    await _pass(tester, _tick);
    expect(_strip, findsNothing);
  });

  testWidgets('a wait shorter than a second shows nothing', (tester) async {
    final control = FakeTunnelControl();
    await _mount(tester, control);
    for (var i = 0; i < 3; i++) {
      control.waitingListener!(true);
      await _pass(tester, const Duration(milliseconds: 700));
      control.waitingListener!(false);
      await _pass(tester, const Duration(milliseconds: 100));
      expect(_strip, findsNothing);
    }
    await _pass(tester, const Duration(seconds: 3));
    expect(_strip, findsNothing);
  });

  testWidgets('shown, it stays at least a second and does not blink', (
    tester,
  ) async {
    final control = FakeTunnelControl();
    await _mount(tester, control);
    control.waitingListener!(true);
    await _pass(tester, const Duration(milliseconds: 1100));
    expect(_strip, findsOneWidget);
    control.waitingListener!(false);
    await _pass(tester, const Duration(milliseconds: 700));
    expect(_strip, findsOneWidget);
    // Another change waits by the time the second is over.
    control.waitingListener!(true);
    await _pass(tester, const Duration(milliseconds: 700));
    expect(_strip, findsOneWidget);
    control.waitingListener!(false);
    await _pass(tester, _tick);
    expect(_strip, findsNothing);
  });

  testWidgets('running work shows no wait', (tester) async {
    final connected = Completer<String>();
    final control = FakeTunnelControl()..onConnect = () => connected.future;
    await _mount(tester, control);
    await tester.tap(find.byKey(const Key('connection-toggle')));
    await _pass(tester, const Duration(seconds: 5));
    expect(find.text('Connecting…'), findsWidgets);
    expect(_strip, findsNothing);
    connected.complete(control.phase = 'connected');
    await _pass(tester, const Duration(seconds: 1));
  });

  for (final (name, size) in [
    ('wide', const Size(1200, 800)),
    ('sidebar without labels', const Size(900, 700)),
    ('narrow', const Size(480, 800)),
  ]) {
    testWidgets('one strip at the bottom of every page ($name)', (
      tester,
    ) async {
      final control = FakeTunnelControl();
      await _mount(tester, control, size: size);
      control.waitingListener!(true);
      await _pass(tester, const Duration(milliseconds: 1100));
      for (final page in ['subscriptions', 'routing', 'settings', 'home']) {
        await tester.tap(find.byKey(Key('nav-$page')));
        await _pass(tester, const Duration(milliseconds: 500));
        expect(_strip, findsOneWidget, reason: page);
        final strip = tester.getRect(_strip);
        final home = tester.getRect(find.byKey(const Key('nav-home')));
        if (size.width < 700) {
          // Above the pages' own bar, as wide as the window.
          expect(strip.bottom, lessThanOrEqualTo(home.top), reason: page);
          expect(strip.width, size.width, reason: page);
        } else {
          expect(strip.bottom, size.height, reason: page);
          expect(strip.left, greaterThanOrEqualTo(home.right), reason: page);
          expect(strip.right, size.width, reason: page);
        }
      }
      control.waitingListener!(false);
      await _pass(tester, const Duration(seconds: 1));
    });
  }

  testWidgets('its colors and sizes are those of its neighbours', (
    tester,
  ) async {
    final control = FakeTunnelControl();
    await _mount(tester, control);
    control.waitingListener!(true);
    await _pass(tester, const Duration(milliseconds: 1100));
    final decoration =
        tester.widget<Container>(_strip).decoration! as BoxDecoration;
    expect(decoration.color, ElarniPalette.raised.of(Brightness.light));
    expect(
      (decoration.border! as Border).top.color,
      ElarniPalette.border.of(Brightness.light),
    );
    final text = tester.widget<Text>(find.text('Waiting…'));
    expect(text.style!.fontSize, 14);
    expect(text.style!.color, ElarniPalette.secondary.of(Brightness.light));
    final line = find.descendant(
      of: _strip,
      matching: find.byType(LinearProgressIndicator),
    );
    expect(tester.getSize(line).height, 3);
    control.waitingListener!(false);
    await _pass(tester, const Duration(seconds: 1));
  });

  for (final locale in [const Locale('en'), const Locale('ru')])
    testWidgets('large text fits a narrow window ($locale)', (tester) async {
      tester.platformDispatcher.localesTestValue = [locale];
      tester.platformDispatcher.textScaleFactorTestValue = 3;
      addTearDown(tester.platformDispatcher.clearAllTestValues);
      final control = FakeTunnelControl();
      await tester.binding.setSurfaceSize(const Size(360, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      // Only the strip's own layout is of interest here.
      tester.takeException();
      control.waitingListener!(true);
      await _pass(tester, const Duration(milliseconds: 1100));
      expect(tester.takeException(), isNull);
      final words = find.text(
        locale.languageCode == 'ru' ? 'Ждёт очереди…' : 'Waiting…',
      );
      expect(words, findsOneWidget);
      final line = tester.getRect(
        find.descendant(
          of: _strip,
          matching: find.byType(LinearProgressIndicator),
        ),
      );
      expect(line.width, greaterThanOrEqualTo(48));
      expect(line.right, lessThanOrEqualTo(360));
      control.waitingListener!(false);
      await _pass(tester, const Duration(seconds: 1));
    });

  testWidgets('a screen reader hears the same words, once', (tester) async {
    final semantics = tester.ensureSemantics();
    final control = FakeTunnelControl();
    await _mount(tester, control);
    control.waitingListener!(true);
    await _pass(tester, const Duration(milliseconds: 1100));
    expect(
      tester.getSemantics(find.text('Waiting…')),
      isSemantics(label: 'Waiting…', isLiveRegion: true),
    );
    expect(find.bySemanticsLabel(RegExp('Waiting')), findsOneWidget);
    control.waitingListener!(false);
    await _pass(tester, const Duration(seconds: 1));
    semantics.dispose();
  });

  testWidgets('macOS says over its channel that a change waits', (
    tester,
  ) async {
    const channel = MethodChannel('com.elarni/tunnel');
    final control = NativeTunnelControl(macOS: true);
    final waits = <bool>[];
    control
      ..setImportListener((_) {})
      ..setWaitingListener(waits.add);
    addTearDown(() => control.setImportListener(null));
    for (final waiting in [true, false]) {
      await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
        channel.name,
        channel.codec.encodeMethodCall(MethodCall('waitingChanged', waiting)),
        (_) {},
      );
    }
    expect(waits, [true, false]);
  });
}
