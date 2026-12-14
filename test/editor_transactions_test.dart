import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/routing_editor.dart' show RoutingEditor;
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/tunnel_channel.dart';
import 'interface_cleanup_test.dart' show routingFixture;
import 'elarni_app_test.dart'
    show
        openNetworkRoutes,
        openRoutingOverview,
        openPerAppRouting,
        openSettings,
        selectCategory,
        reveal;
import 'support/fake_tunnel_control.dart';
import 'support/field_finder.dart';

class RejectableEditors extends FakeTunnelControl {
  bool reject = true;
  int writes = 0;
  Completer<void>? pending;
  String? submitted;

  Future<void> write(String value) async {
    writes++;
    submitted = value;
    await pending?.future;
    if (reject) throw PlatformException(code: 'rejected');
  }

  @override
  Future<RoutingSnapshot> updateRoutingProfile(
    String id,
    String content,
  ) async {
    await write(content);
    return routingSnapshot;
  }

  @override
  Future<TunnelSettings> updateTunnelSettings(TunnelSettings value) async {
    await write(value.toMap().toString());
    return settings = value;
  }

  @override
  Future<SubscriptionSnapshot> renameSubscription(
    String id,
    String? name,
  ) async {
    await write(name ?? '');
    return snapshot;
  }

  @override
  Future<SubscriptionSnapshot> updateSubscriptionFetchOptions(
    String id,
    Map<String, Object?> options,
  ) async {
    await write(options.toString());
    return snapshot;
  }

  @override
  Future<TunnelSettings> updateInboundCredentials(
    String user,
    String pass,
  ) async {
    await write(user);
    return settings;
  }
}

void main() {
  for (final windows in [false, true]) {
    Future<void> mount(
      WidgetTester tester,
      FakeTunnelControl control, {
      QuitGate? quitGate,
    }) async {
      await tester.binding.setSurfaceSize(const Size(1280, 1100));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      const channel = MethodChannel('com.elarni/desktop');
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'routingApplications') {
          return [
            {'name': 'Example Browser', 'process': 'browser.exe'},
          ];
        }
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      await tester.pumpWidget(
        ElarniApp(tunnelControl: control, windows: windows, quitGate: quitGate),
      );
      await tester.pumpAndSettle();
    }

    Future<void> answer(WidgetTester tester, String choice) async {
      await tester.tap(find.byKey(Key('per-app-leave-$choice')));
      await tester.pumpAndSettle();
    }

    testWidgets(
      'leaving the per-app page with unsaved edits asks: Stay keeps them, a refused Save keeps the page, Save and Don\'t save leave ($windows)',
      (tester) async {
        final control = RejectableEditors();
        await mount(tester, control);
        final asked = find.text('Save changes?');
        await openPerAppRouting(tester);
        await tester.tap(find.text('Add apps'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Example Browser'));
        await tester.tap(find.text('Profile & executable tools'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Edit executable rules'));
        await tester.pumpAndSettle();
        final rules = fieldLabeled('Executable names or full paths');
        await tester.enterText(rules, 'browser.exe');
        // Another page asks first, naming the edits; Stay keeps all of them.
        await openSettings(tester);
        expect(asked, findsOneWidget);
        expect(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text('+ Example Browser'),
          ),
          findsOneWidget,
        );
        await answer(tester, 'stay');
        expect(control.writes, 0);
        expect(tester.widget<TextField>(rules).controller!.text, 'browser.exe');
        // A refused Save keeps the page with what was typed and the reason,
        // said once by the editor, nothing over the page.
        await openSettings(tester);
        await answer(tester, 'save');
        expect(control.writes, 1);
        expect(find.textContaining('draft is kept'), findsOneWidget);
        expect(tester.widget<TextField>(rules).controller!.text, 'browser.exe');
        expect(find.byTooltip('Dismiss message'), findsNothing);
        await tester.tap(find.byKey(const Key('nav-routing')));
        await tester.pumpAndSettle();
        await answer(tester, 'save');
        expect(control.writes, 2);
        expect(tester.widget<TextField>(rules).controller!.text, 'browser.exe');
        expect(find.textContaining('draft is kept'), findsOneWidget);
        expect(find.byTooltip('Dismiss message'), findsNothing);
        await tester.tap(find.text('Update draft'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Back to apps'));
        await tester.pumpAndSettle();
        expect(find.text('Example Browser'), findsOneWidget);
        // A setting saved elsewhere while this draft is open stays as saved.
        control.settings = control.settings.copyWith(
          resolveServer: true,
          excludedRoutes: ['192.168.0.0/16'],
        );
        control.importListener?.call(null);
        await tester.pumpAndSettle();
        control.reject = false;
        await tester.tap(find.byKey(const Key('nav-home')));
        await tester.pumpAndSettle();
        await answer(tester, 'save');
        expect(control.writes, 3);
        expect(find.text('Example Browser'), findsNothing);
        expect(control.settings.perAppProcesses, ['browser.exe']);
        expect(control.settings.resolveServer, isTrue);
        expect(control.settings.excludedRoutes, ['192.168.0.0/16']);
        // Nothing is left to save on the way out again: nothing is asked.
        await openPerAppRouting(tester);
        await openSettings(tester);
        expect(asked, findsNothing);
        expect(control.writes, 3);
        // Don't save drops the edits and leaves; the page shows the saved.
        await openPerAppRouting(tester);
        await tester.tap(find.byTooltip('Remove Example Browser'));
        await tester.pumpAndSettle();
        await openSettings(tester);
        await answer(tester, 'discard');
        expect(find.byKey(const Key('per-app-routing-mode')), findsNothing);
        expect(control.writes, 3);
        await openPerAppRouting(tester);
        expect(find.byTooltip('Remove Example Browser'), findsOneWidget);
        expect(find.byKey(const Key('per-app-save-bar')), findsNothing);
        expect(control.connectCalls + control.disconnectCalls, 0);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'leaving while a per-app save runs waits for it: saved leaves without asking, refused stays with the reason ($windows)',
      (tester) async {
        final control = RejectableEditors()..reject = false;
        final quitGate = QuitGate();
        await mount(tester, control, quitGate: quitGate);
        final asked = find.text('Save changes?');
        final page = find.byKey(const Key('per-app-routing-mode'));
        await openPerAppRouting(tester);
        await tester.tap(find.text('Add apps'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Example Browser'));
        await tester.pumpAndSettle();
        var running = control.pending = Completer<void>();
        await tester.tap(find.byKey(const Key('per-app-save')));
        await tester.pump();
        expect(control.writes, 1);
        // Another page waits for the save and asks nothing; saved, it leaves.
        await tester.tap(find.byKey(const Key('nav-settings')));
        await tester.pump();
        expect(asked, findsNothing);
        running.complete();
        await tester.pumpAndSettle();
        expect(asked, findsNothing);
        expect(page, findsNothing);
        expect(control.writes, 1);
        expect(control.settings.perAppProcesses, ['browser.exe']);
        // A quit waits the same way; refused, the page stays with the reason.
        await openPerAppRouting(tester);
        await tester.tap(find.byTooltip('Remove Example Browser'));
        await tester.pumpAndSettle();
        control.reject = true;
        running = control.pending = Completer<void>();
        await tester.tap(find.byKey(const Key('per-app-save')));
        await tester.pump();
        expect(control.writes, 2);
        final quit = quitGate.allows();
        await tester.pump();
        expect(asked, findsNothing);
        running.complete();
        await tester.pumpAndSettle();
        expect(await quit, isFalse);
        expect(asked, findsNothing);
        expect(page, findsOneWidget);
        expect(find.textContaining('draft is kept'), findsOneWidget);
        expect(control.writes, 2);
        expect(control.settings.perAppProcesses, ['browser.exe']);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'Import asks about the per-app edits first, and a refused Save keeps the page and imports nothing ($windows)',
      (tester) async {
        final control = RejectableEditors();
        await mount(tester, control);
        var clipboardReads = 0;
        final messenger = tester.binding.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(SystemChannels.platform, (
          call,
        ) async {
          if (call.method != 'Clipboard.getData') return null;
          clipboardReads++;
          return {'text': 'synthetic profile'};
        });
        addTearDown(
          () =>
              messenger.setMockMethodCallHandler(SystemChannels.platform, null),
        );
        int? writesAtImport;
        List<String>? savedAtImport;
        control.onImport = (_, _) async {
          writesAtImport = control.writes;
          savedAtImport = control.settings.perAppProcesses;
          return SubscriptionOperationResult(snapshot: control.snapshot);
        };
        Future<void> import(String source, String choice) async {
          await tester.tap(find.byKey(const Key('import-toggle')));
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(Key('import-$source')));
          await tester.pumpAndSettle();
          await answer(tester, choice);
        }

        await openPerAppRouting(tester);
        await tester.tap(find.text('Add apps'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Example Browser'));
        await tester.pumpAndSettle();
        // Stay, and a refused Save, stop each import before the clipboard is
        // read or a file is asked for; the page stays, with the reason, once.
        await import('clipboard', 'stay');
        expect(control.writes, 0);
        expect(clipboardReads, 0);
        await import('clipboard', 'save');
        expect(control.writes, 1);
        expect(clipboardReads, 0);
        expect(control.importedSources, isEmpty);
        await import('file', 'save');
        expect(control.writes, 2);
        expect(control.importedSources, isEmpty);
        expect(find.textContaining('draft is kept'), findsOneWidget);
        expect(find.byTooltip('Dismiss message'), findsNothing);
        expect(find.byKey(const Key('per-app-back')), findsOneWidget);
        expect(find.text('Example Browser'), findsOneWidget);
        // A draft that saves is saved before the import, which lands on Home.
        control.reject = false;
        await import('clipboard', 'save');
        expect(control.writes, 3);
        expect(clipboardReads, 1);
        expect(control.importedSources, ['text']);
        expect(control.importedProfiles, ['synthetic profile']);
        expect(writesAtImport, 3);
        expect(savedAtImport, ['browser.exe']);
        expect(find.byKey(const Key('per-app-back')), findsNothing);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'a quit stays when a route checkbox flipped within the pause is refused ($windows)',
      (tester) async {
        final control = RejectableEditors()
          ..settings = const TunnelSettings(
            xrayTunEnabled: true,
            includedRoutes: ['10.0.0.0/8'],
          );
        final quitGate = QuitGate();
        await mount(tester, control, quitGate: quitGate);
        await openNetworkRoutes(tester);
        final enforce = find.text('Enforce tunnel routes');
        await tester.ensureVisible(enforce);
        await tester.tap(enforce);
        await tester.pump();
        // The quit saves it first; refused, the app stays.
        final refused = quitGate.allows();
        await tester.pumpAndSettle();
        expect(await refused, isFalse);
        expect(control.writes, 1);
        expect(control.settings.enforceRoutes, isFalse);
        control.reject = false;
        await tester.tap(enforce);
        await tester.pump();
        final saved = quitGate.allows();
        await tester.pumpAndSettle();
        expect(await saved, isTrue);
        expect(control.writes, 2);
        expect(control.settings.enforceRoutes, isTrue);
      },
    );

    testWidgets(
      'a quit stays when an in-flight route checkbox save is refused ($windows)',
      (tester) async {
        final inFlight = Completer<void>();
        final control = RejectableEditors()
          ..pending = inFlight
          ..settings = const TunnelSettings(
            xrayTunEnabled: true,
            includedRoutes: ['10.0.0.0/8'],
          );
        final quitGate = QuitGate();
        await mount(tester, control, quitGate: quitGate);
        await openNetworkRoutes(tester);
        final enforce = find.text('Enforce tunnel routes');
        await tester.ensureVisible(enforce);
        await tester.tap(enforce);
        await tester.pump();
        // Let the debounce fire so the settings save is already in flight.
        await tester.pump(settingsAutoApplyDelay);
        expect(control.writes, 1);
        final refused = quitGate.allows();
        await tester.pump();
        // Rejecting the in-flight save must still refuse quit.
        inFlight.complete();
        await tester.pumpAndSettle();
        expect(await refused, isFalse);
        expect(control.settings.enforceRoutes, isFalse);
      },
    );

    testWidgets(
      'a quit owns a pending route checkbox while another write is in flight ($windows)',
      (tester) async {
        final firstWrite = Completer<void>();
        final control = RejectableEditors()
          ..reject = false
          ..settings = const TunnelSettings(
            xrayTunEnabled: true,
            includedRoutes: ['10.0.0.0/8'],
          );
        final quitGate = QuitGate();
        await mount(tester, control, quitGate: quitGate);
        await openNetworkRoutes(tester);
        // Start an excluded-routes save so `_busy` is held while a checkbox is flipped.
        await reveal(tester, find.text('Excluded routes'));
        await tester.tap(find.text('Excluded routes'));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.byType(TextField),
          ),
          '192.168.0.0/16',
        );
        control.pending = firstWrite;
        await tester.tap(find.widgetWithText(FilledButton, 'Save'));
        await tester.pump();
        expect(control.writes, 1);
        // Quit while the route-list save is still running; if refused, quit must cancel.
        control.reject = true;
        final refusedList = quitGate.allows();
        await tester.pump();
        firstWrite.complete();
        await tester.pumpAndSettle();
        expect(await refusedList, isFalse);
        expect(find.byType(AlertDialog), findsOneWidget);
        // Accepting the route-list save while quit waits lets quit proceed.
        final secondWrite = Completer<void>();
        control.reject = false;
        control.pending = secondWrite;
        await tester.tap(find.widgetWithText(FilledButton, 'Save'));
        await tester.pump();
        expect(control.writes, 2);
        final acceptedList = quitGate.allows();
        await tester.pump();
        secondWrite.complete();
        await tester.pumpAndSettle();
        expect(await acceptedList, isTrue);
        expect(control.settings.excludedRoutes, ['192.168.0.0/16']);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'pending route checkbox autosave resumes after a failed route-list save cancels quit ($windows)',
      (tester) async {
        final listWrite = Completer<void>();
        final control = RejectableEditors()
          ..reject = true
          ..settings = const TunnelSettings(
            xrayTunEnabled: true,
            includedRoutes: ['10.0.0.0/8'],
          );
        final quitGate = QuitGate();
        await mount(tester, control, quitGate: quitGate);
        await openNetworkRoutes(tester);
        // Flip Enforce (pending in _routeChecks, debounce timer armed).
        final enforce = find.text('Enforce tunnel routes');
        await reveal(tester, enforce);
        await tester.tap(enforce);
        await tester.pump();
        expect(control.writes, 0);
        // Open Excluded routes and start a save BEFORE Enforce's debounce fires.
        await reveal(tester, find.text('Excluded routes'));
        await tester.tap(find.text('Excluded routes'));
        await tester.pump();
        await tester.enterText(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.byType(TextField),
          ),
          '192.168.0.0/16',
        );
        control.pending = listWrite;
        await tester.tap(find.widgetWithText(FilledButton, 'Save'));
        await tester.pump();
        expect(control.writes, 1);
        // Quit while the route-list save is in flight: cancels debounce timer,
        // awaits list save, which rejects and cancels quit.
        final quitResult = quitGate.allows();
        await tester.pump();
        control.pending = null;
        listWrite.complete();
        await tester.pumpAndSettle();
        expect(await quitResult, isFalse);
        // Dismiss the failed dialog and allow writes: Enforce must still flush!
        await tester.tap(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text('Cancel'),
          ),
        );
        control.reject = false;
        await tester.pump();
        await tester.pump(settingsAutoApplyDelay);
        await tester.pumpAndSettle();
        expect(control.writes, 2);
        expect(control.settings.enforceRoutes, isTrue);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'a quit takes ownership of a pending route checkbox before the timer fires ($windows)',
      (tester) async {
        final busyWrite = Completer<void>();
        final control = RejectableEditors()
          ..reject = false
          ..settings = const TunnelSettings(
            xrayTunEnabled: true,
            includedRoutes: ['10.0.0.0/8'],
          );
        final quitGate = QuitGate();
        await mount(tester, control, quitGate: quitGate);
        await openNetworkRoutes(tester);
        // Flip Enforce, then open the Compatibility exclusions dialog BEFORE
        // the debounce fires so the dialog is open while the Enforce save runs.
        final enforce = find.text('Enforce tunnel routes');
        await reveal(tester, enforce);
        await tester.tap(enforce);
        await tester.pump();
        final compat = find.text('Compatibility route exclusions');
        await reveal(tester, compat);
        await tester.tap(compat);
        await tester.pump();
        control.pending = busyWrite;
        await tester.pump(settingsAutoApplyDelay);
        expect(control.writes, 1);
        // Confirm the dialog while the Enforce save is in flight.
        await tester.tap(
          find.widgetWithText(ElarniDangerButton, 'Continue'),
        );
        await tester.pump();
        // Start quit BEFORE the debounce timer fires; advance past the debounce
        // window while the first write is still held so the old timer would have
        // fired if quit hadn't cancelled it.
        final quitFuture = quitGate.allows();
        await tester.pump(settingsAutoApplyDelay + const Duration(milliseconds: 50));
        expect(control.writes, 1);
        // Complete the first save and hold the second save (hideVPNIcon) so we
        // can reject it deterministically: quit must run the second save and
        // cancel on refusal.
        final secondWrite = Completer<void>();
        control.pending = secondWrite;
        busyWrite.complete();
        await tester.pump();
        expect(control.writes, 2);
        control.reject = true;
        control.pending = null;
        secondWrite.complete();
        await tester.pumpAndSettle();
        expect(await quitFuture, isFalse);
        expect(control.settings.enforceRoutes, isTrue);
        expect(control.settings.hideVPNIcon, isFalse);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'a compatibility exclusion confirmed during an in-flight checkbox write is preserved and flushed ($windows)',
      (tester) async {
        final inFlight = Completer<void>();
        final control = RejectableEditors()
          ..reject = false
          ..settings = const TunnelSettings(
            xrayTunEnabled: true,
            includedRoutes: ['10.0.0.0/8'],
          );
        await mount(tester, control);
        await openNetworkRoutes(tester);
        final enforce = find.text('Enforce tunnel routes');
        await reveal(tester, enforce);
        await tester.tap(enforce);
        await tester.pump();
        // Open Compatibility route exclusions dialog before Enforce's debounce fires.
        final compat = find.text('Compatibility route exclusions');
        await reveal(tester, compat);
        await tester.tap(compat);
        await tester.pump();
        control.pending = inFlight;
        await tester.pump(settingsAutoApplyDelay);
        expect(control.writes, 1);
        // While Enforce is in flight, confirm Compatibility route exclusions.
        await tester.tap(
          find.widgetWithText(ElarniDangerButton, 'Continue'),
        );
        await tester.pump();
        // Finish the Enforce write; hideVPNIcon must NOT be cleared and must flush.
        control.pending = null;
        inFlight.complete();
        await tester.pump();
        await tester.pump(settingsAutoApplyDelay);
        await tester.pumpAndSettle();
        expect(control.writes, 2);
        expect(control.settings.enforceRoutes, isTrue);
        expect(control.settings.hideVPNIcon, isTrue);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'a quit asks about the per-app edits as leaving does: Stay and a refused Save cancel it ($windows)',
      (tester) async {
        final control = RejectableEditors();
        var presented = 0;
        final quitGate = QuitGate(onConfirming: () async => presented++);
        await mount(tester, control, quitGate: quitGate);
        // Answers the quit's question with [choice], or none is asked.
        Future<bool> quit([String? choice]) async {
          final allowed = quitGate.allows();
          await tester.pumpAndSettle();
          if (choice != null) {
            expect(quitGate.confirming, isTrue);
            await answer(tester, choice);
          }
          expect(find.text('Save changes?'), findsNothing);
          expect(quitGate.confirming, isFalse);
          return allowed;
        }

        // Nothing to save: the quit goes on.
        expect(await quit(), isTrue);
        await openPerAppRouting(tester);
        expect(await quit(), isTrue);
        expect(presented, 0);
        await tester.tap(find.text('Add apps'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Example Browser'));
        await tester.pumpAndSettle();
        // The window is shown for the question; Stay cancels the quit.
        expect(await quit('stay'), isFalse);
        expect(presented, 1);
        expect(control.writes, 0);
        // A refused Save cancels it; the page stays with the reason.
        expect(await quit('save'), isFalse);
        expect(control.writes, 1);
        expect(find.textContaining('draft is kept'), findsOneWidget);
        expect(find.byTooltip('Dismiss message'), findsNothing);
        expect(find.byKey(const Key('per-app-back')), findsOneWidget);
        expect(find.text('Example Browser'), findsOneWidget);
        control.reject = false;
        expect(await quit('save'), isTrue);
        expect(control.writes, 2);
        expect(control.settings.perAppProcesses, ['browser.exe']);
        // Saved: the next quit has nothing to ask about.
        expect(await quit(), isTrue);
        expect(control.writes, 2);
        // Saved from Add apps, the list is shown. Don't save drops the edits
        // and quits without a write.
        expect(find.byKey(const Key('per-app-back')), findsNothing);
        await tester.tap(find.byTooltip('Remove Example Browser'));
        await tester.pumpAndSettle();
        expect(await quit('discard'), isTrue);
        expect(control.writes, 2);
        expect(control.settings.perAppProcesses, ['browser.exe']);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'network routes save on their own tab, apart from the per-app draft ($windows)',
      (tester) async {
        final control = RejectableEditors()
          ..reject = false
          ..settings = const TunnelSettings(xrayTunEnabled: true);
        await mount(tester, control);
        await openNetworkRoutes(tester);
        bool checked(String title) => tester
            .widget<ElarniSwitchTile>(
              find.widgetWithText(ElarniSwitchTile, title),
            )
            .value;
        Finder inDialog(Finder finder) =>
            find.descendant(of: find.byType(AlertDialog), matching: finder);
        Future<void> editRoutes(String title, String text) async {
          await reveal(tester, find.text(title));
          await tester.tap(find.text(title));
          await tester.pumpAndSettle();
          await tester.enterText(inDialog(find.byType(TextField)), text);
          await tester.tap(find.widgetWithText(FilledButton, 'Save'));
          await tester.pumpAndSettle();
        }

        const needsRoutes = 'Enforce tunnel routes needs specific';
        // The default routes include 0.0.0.0/0 and ::/0, which every core
        // refuses to enforce: the checkbox stays off and says why.
        await reveal(tester, find.text('Enforce tunnel routes'));
        await tester.tap(find.text('Enforce tunnel routes'));
        await tester.pump(settingsAutoApplyDelay);
        await tester.pumpAndSettle();
        expect(checked('Enforce tunnel routes'), isFalse);
        expect(find.textContaining(needsRoutes), findsOneWidget);
        expect(control.writes, 0);
        // A route list saves with its dialog's Save.
        await editRoutes('Included routes', '10.0.0.0/8');
        expect(find.byType(AlertDialog), findsNothing);
        expect(control.writes, 1);
        expect(control.settings.includedRoutes, ['10.0.0.0/8']);
        expect(find.textContaining(needsRoutes), findsNothing);
        // A flipped checkbox saves itself once left alone.
        await tester.tap(find.text('Enforce tunnel routes'));
        await tester.pump();
        expect(checked('Enforce tunnel routes'), isTrue);
        expect(control.writes, 1);
        await tester.pump(settingsAutoApplyDelay);
        await tester.pumpAndSettle();
        expect(control.writes, 2);
        expect(control.settings.enforceRoutes, isTrue);
        if (windows) {
          await reveal(tester, find.text('Include all networks'));
          await tester.tap(find.text('Include all networks'));
          await tester.pump(settingsAutoApplyDelay);
          await tester.pumpAndSettle();
          expect(checked('Include all networks'), isFalse);
          expect(
            find.textContaining('cannot be combined with Include all networks'),
            findsOneWidget,
          );
          expect(control.writes, 2);
        }
        // A list enforcement cannot use keeps the dialog open with the reason.
        await editRoutes('Included routes', '0.0.0.0/0');
        expect(inDialog(find.textContaining(needsRoutes)), findsOneWidget);
        expect(control.writes, 2);
        await tester.tap(inDialog(find.text('Cancel')));
        await tester.pumpAndSettle();
        // A refused list keeps the dialog open with what was typed.
        control.reject = true;
        await editRoutes('Excluded routes', '192.168.0.0/16');
        expect(control.writes, 3);
        expect(find.byType(AlertDialog), findsOneWidget);
        expect(
          tester
              .widget<TextField>(inDialog(find.byType(TextField)))
              .controller!
              .text,
          '192.168.0.0/16',
        );
        expect(
          inDialog(find.textContaining('could not be applied')),
          findsOneWidget,
        );
        await tester.tap(inDialog(find.text('Cancel')));
        await tester.pumpAndSettle();
        expect(control.settings.excludedRoutes, isEmpty);
        // A refused checkbox goes back to what is saved.
        await tester.tap(find.text('Enforce tunnel routes'));
        await tester.pump(settingsAutoApplyDelay);
        await tester.pumpAndSettle();
        expect(control.writes, 4);
        expect(checked('Enforce tunnel routes'), isTrue);
        expect(control.connectCalls + control.disconnectCalls, 0);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'a quit within the pause saves a flipped route checkbox ($windows)',
      (tester) async {
        final control = RejectableEditors()
          ..reject = false
          ..settings = const TunnelSettings(
            xrayTunEnabled: true,
            includedRoutes: ['10.0.0.0/8'],
          );
        final quitGate = QuitGate();
        await mount(tester, control, quitGate: quitGate);
        await openNetworkRoutes(tester);
        await reveal(tester, find.text('Enforce tunnel routes'));
        await tester.tap(find.text('Enforce tunnel routes'));
        await tester.pump();
        expect(control.writes, 0);
        final allowed = quitGate.allows();
        await tester.pumpAndSettle();
        expect(await allowed, isTrue);
        expect(control.writes, 1);
        expect(control.settings.enforceRoutes, isTrue);
        expect(quitGate.deciding, isFalse);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'a quit sets deciding while awaiting an in-flight checkbox save and clears it on cancel ($windows)',
      (tester) async {
        final pending = Completer<void>();
        final control = RejectableEditors()
          ..reject = true
          ..pending = pending
          ..settings = const TunnelSettings(
            xrayTunEnabled: true,
            includedRoutes: ['10.0.0.0/8'],
          );
        final quitGate = QuitGate();
        await mount(tester, control, quitGate: quitGate);
        await openNetworkRoutes(tester);
        await reveal(tester, find.text('Enforce tunnel routes'));
        await tester.tap(find.text('Enforce tunnel routes'));
        await tester.pump(settingsAutoApplyDelay);
        expect(control.writes, 1);
        final allowed = quitGate.allows();
        await tester.pump();
        expect(quitGate.deciding, isTrue);
        pending.complete();
        await tester.pumpAndSettle();
        expect(await allowed, isFalse);
        expect(quitGate.deciding, isFalse);
        expect(quitGate.confirming, isFalse);
        await tester.pumpWidget(const SizedBox());
      },
    );

    // Addresses are pasted from lists separated every which way, and a bare
    // address means that one host; the platforms take CIDR only.
    testWidgets(
      'route lists take commas, spaces and bare addresses ($windows)',
      (tester) async {
        final control = RejectableEditors()
          ..reject = false
          ..settings = const TunnelSettings(xrayTunEnabled: true);
        await mount(tester, control);
        await openNetworkRoutes(tester);
        await reveal(tester, find.text('Excluded routes'));
        await tester.tap(find.text('Excluded routes'));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.byType(TextField),
          ),
          '203.0.113.7, 10.0.0.0/8  2001:db8::1,\n192.168.0.0/16,,'
          ' 203.0.113.7/32',
        );
        await tester.tap(find.widgetWithText(FilledButton, 'Save'));
        await tester.pumpAndSettle();
        expect(control.writes, 1);
        expect(control.settings.excludedRoutes, [
          '203.0.113.7/32',
          '10.0.0.0/8',
          '2001:db8::1/128',
          '192.168.0.0/16',
        ]);
        await tester.pumpWidget(const SizedBox());
      },
    );

    for (final kind in ['credentials', 'rename', 'download']) {
      testWidgets('editor retains native-rejected $kind input ($windows)', (
        tester,
      ) async {
        final control = RejectableEditors();
        await mount(tester, control);
        if (kind == 'credentials') {
          await openSettings(tester);
          await selectCategory(tester, SettingsCategory.connection);
          await reveal(tester, find.text('Proxy login'));
          await tester.tap(find.text('Proxy login'));
        } else {
          await tester.tap(find.byKey(const Key('nav-subscriptions')));
          await tester.pumpAndSettle();
          await tester.tap(
            find.byKey(const ValueKey('subscription-actions:group')),
          );
          await tester.pumpAndSettle();
          await tester.tap(
            find.text(kind == 'rename' ? 'Rename' : 'Download options'),
          );
        }
        await tester.pumpAndSettle();
        final field = kind == 'download'
            ? find.byKey(const Key('subscription-fallback-hosts'))
            // The dialog's own first field: Settings has a search field behind it.
            : find
                  .descendant(
                    of: find.byType(AlertDialog),
                    matching: find.byType(TextField),
                  )
                  .first;
        final value = kind == 'download'
            ? 'fallback.example.com'
            : 'Example draft';
        await tester.enterText(field, value);
        if (kind == 'credentials')
          await tester.enterText(
            find.byType(TextField).last,
            'synthetic-password',
          );
        final save = find.widgetWithText(
          FilledButton,
          kind == 'credentials' ? 'Save and enable' : 'Save',
        );
        await tester.tap(save);
        await tester.pumpAndSettle();
        expect(control.writes, 1);
        expect(find.byType(AlertDialog), findsOneWidget);
        expect(tester.widget<TextField>(field).controller!.text, value);
        control.reject = false;
        await tester.tap(save);
        await tester.pumpAndSettle();
        expect(control.writes, 2);
        expect(find.byType(AlertDialog), findsNothing);
        await tester.pumpWidget(const SizedBox());
      });
    }

    for (final structured in [false, true]) {
      testWidgets(
        'routing editor retains rejected draft and blocks duplicate save ($windows, $structured)',
        (tester) async {
          final control = RejectableEditors()..routingSnapshot = routingFixture;
          // The JSON editor is a dialog; the structured one a Routing view.
          final editor = structured
              ? find.byType(RoutingEditor)
              : find.byType(AlertDialog);
          await mount(tester, control);
          await openRoutingOverview(tester);
          await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
          await tester.pumpAndSettle();
          await tester.tap(
            find.text(structured ? 'Edit routing and DNS' : 'Edit JSON'),
          );
          await tester.pumpAndSettle();
          if (structured) {
            await tester.tap(find.text('Advanced'));
            await tester.pumpAndSettle();
          }
          // The Routing page under the JSON dialog has a field of its own.
          final field = structured
              ? find.byKey(const ValueKey('routing-field:Name'))
              : find.descendant(
                  of: find.byType(AlertDialog),
                  matching: find.byType(TextField),
                );
          final value = structured ? 'My draft' : '{"Name":"My draft"}';
          await tester.enterText(field, value);
          final save = find.widgetWithText(FilledButton, 'Validate and save');
          control.pending = Completer<void>();
          await tester.tap(save);
          await tester.pump();
          await tester.tap(save);
          await tester.pump();
          expect(control.writes, 1);
          control.pending!.complete();
          await tester.pumpAndSettle();
          expect(editor, findsOneWidget);
          expect(tester.widget<TextField>(field).controller!.text, value);
          control.reject = false;
          await tester.tap(save);
          await tester.pumpAndSettle();
          expect(control.writes, 2);
          expect(control.submitted, contains('My draft'));
          expect(editor, findsNothing);
          // A completed write must not close a later editor after Cancel.
          Future<void> reopen() async {
            await tester.tap(
              find.byKey(const ValueKey('routing-actions:route')),
            );
            await tester.pumpAndSettle();
            await tester.tap(
              find.text(structured ? 'Edit routing and DNS' : 'Edit JSON'),
            );
            await tester.pumpAndSettle();
          }

          // Cancel cannot hide a save that is still being applied.
          await reopen();
          control.pending = Completer<void>();
          await tester.tap(save);
          await tester.pump();
          await tester.tap(
            find.descendant(of: editor, matching: find.text('Cancel')),
            warnIfMissed: false,
          );
          await tester.pump();
          expect(editor, findsOneWidget);
          control.pending!.complete();
          await tester.pumpAndSettle();
          expect(editor, findsNothing);
          // Esc and an outside click must not discard an open editor's draft.
          await reopen();
          expect(editor, findsOneWidget);
          await tester.sendKeyEvent(LogicalKeyboardKey.escape);
          await tester.tapAt(const Offset(4, 4));
          await tester.pumpAndSettle();
          expect(editor, findsOneWidget);
          await tester.tap(find.text('Cancel').last);
          await tester.pumpAndSettle();

          expect(tester.takeException(), isNull);
          await tester.pumpWidget(const SizedBox());
        },
      );
    }

    for (final fragmentation in [false, true]) {
      testWidgets(
        'settings editor keeps rejected values ($windows, $fragmentation)',
        (tester) async {
          final control = RejectableEditors();
          await mount(tester, control);
          await openSettings(tester);
          await selectCategory(
            tester,
            fragmentation
                ? SettingsCategory.advanced
                : SettingsCategory.connection,
          );
          if (fragmentation) {
            control.reject = false;
            await reveal(tester, find.text('Enable fragmentation'));
            await tester.tap(find.text('Enable fragmentation'));
            await tester.pumpAndSettle();
            control.reject = true;
            control.writes = 0;
          }
          final title = fragmentation
              ? 'Fragmentation options'
              : 'SOCKS5 and HTTP ports';
          await reveal(tester, find.text(title));
          await tester.tap(find.text(title));
          await tester.pumpAndSettle();
          final field = fieldLabeled(
            fragmentation ? 'Fragment length (bytes)' : 'SOCKS5 port',
          );
          final value = fragmentation ? '90-200' : '12080';
          await tester.enterText(field, value);
          await tester.tap(find.widgetWithText(FilledButton, 'Save'));
          await tester.pumpAndSettle();
          expect(find.byType(AlertDialog), findsOneWidget);
          expect(tester.widget<TextField>(field).controller!.text, value);
          control.reject = false;
          await tester.tap(find.widgetWithText(FilledButton, 'Save'));
          await tester.pumpAndSettle();
          expect(find.byType(AlertDialog), findsNothing);
          expect(control.writes, 2);
          await tester.pumpWidget(const SizedBox());
        },
      );
    }
  }
}
