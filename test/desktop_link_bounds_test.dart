import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/import_question.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  final manifest =
      jsonDecode(File('design/url_schemes.json').readAsStringSync())
          as Map<String, Object?>;
  final schemes = (manifest['schemes']! as List<Object?>).cast<String>();
  final maxLinkBytes = manifest['maxLinkBytes']! as int;
  final maxQueuedLinks = manifest['maxQueuedLinks']! as int;

  DesktopProxy makeProxy(
    Future<bool> Function(ImportQuestion question) confirmImport,
    List<String?> notices, [
    List<String>? ioCalls,
  ]) {
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      catalogIO: (method, _) async {
        ioCalls?.add(method);
        throw PlatformException(code: 'storage_busy');
      },
      platformIO: (_, _) async => {},
      domainSync: (op, _) => op == 'classifyLinkAction'
          ? const {'schemaVersion': 1, 'kind': 'nonCommand', 'action': null}
          : const {'kind': 'routing'},
      confirmImport: confirmImport,
    );
    addTearDown(proxy.dispose);
    proxy.control.setImportListener(notices.add);
    return proxy;
  }

  test('accepts every manifest scheme and ignores unknown schemes', () async {
    final asked = <ImportQuestion>[];
    final notices = <String?>[];
    final proxy = makeProxy((question) async {
      asked.add(question);
      return false;
    }, notices);

    expect(schemes, hasLength(16));
    await proxy.handleLinks([
      for (final scheme in schemes) '$scheme://127.0.0.1:443#Fixture',
    ]);
    expect(asked, hasLength(schemes.length));
    expect(notices, [null]);

    asked.clear();
    notices.clear();
    await proxy.handleLinks([
      'http://example.com',
      'https://example.com',
      'mailto:user@example.com',
      'unknown://127.0.0.1:443',
      'VLESS://127.0.0.1:443#Upper',
    ]);
    expect(asked, hasLength(1));
    expect(notices, [null]);
  });

  test('enforces UTF-8 byte limit on multi-byte links', () async {
    const prefix = 'vless://a#';
    final bodyBytes = maxLinkBytes - prefix.length;
    final atLimit = '$prefix${'中' * (bodyBytes ~/ 3)}${'a' * (bodyBytes % 3)}';
    final overLimit = '${atLimit}a';

    expect(utf8.encode(atLimit).length, maxLinkBytes);
    expect(atLimit.length, lessThan(maxLinkBytes));
    expect(utf8.encode(overLimit).length, maxLinkBytes + 1);
    expect(overLimit.length, lessThan(maxLinkBytes));

    final asked = <ImportQuestion>[];
    final notices = <String?>[];
    final ioCalls = <String>[];
    var accept = false;
    final proxy = makeProxy(
      (question) async {
        asked.add(question);
        return accept;
      },
      notices,
      ioCalls,
    );

    await proxy.handleLinks([atLimit]);
    expect(asked, hasLength(1));
    expect(notices, [null]);

    // _handleLinks throws desktopError('import_too_large') before confirming
    // and surfaces it through the import listener as 'links_failed'.
    asked.clear();
    notices.clear();
    accept = true;
    await proxy.handleLinks([overLimit]);
    expect(asked, isEmpty);
    expect(ioCalls, isEmpty);
    expect(notices, ['links_failed']);
  });

  test('caps queued links per batch at maxQueuedLinks', () async {
    final asked = <ImportQuestion>[];
    final notices = <String?>[];
    final proxy = makeProxy((question) async {
      asked.add(question);
      return false;
    }, notices);

    await proxy.handleLinks([
      for (var i = 0; i < maxQueuedLinks; i++) 'vless://127.0.0.1:443#link-$i',
      for (var i = 0; i < 4; i++) 'elarni://routing/dropped-$i',
    ]);
    expect(asked, hasLength(maxQueuedLinks));
    expect(notices, [null]);

    asked.clear();
    notices.clear();
    await proxy.handleLinks([
      for (var i = 0; i < maxQueuedLinks; i++) 'http://example.com/$i',
      'vless://127.0.0.1:443#seventeenth',
    ]);
    expect(asked, isEmpty);
    expect(notices, [null]);
  });
}
