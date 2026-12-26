import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart' show domainFailureCode;
import 'package:elarni/domain_ffi.dart';
import 'package:flutter_test/flutter_test.dart';

/// The shared library the tests open: ELARNI_TEST_DOMAIN, or the local debug build.
final String _path = switch (Platform.environment['ELARNI_TEST_DOMAIN']) {
  final path? when path.isNotEmpty => path,
  _ => 'target/debug/${Platform.isWindows
      ? 'elarni_domain.dll'
      : Platform.isMacOS
      ? 'libelarni_domain.dylib'
      : 'libelarni_domain.so'}',
};

late final ElarniDomainFfi _library;

/// Opens the library before any test runs, so a missing one ends the run with
/// the command that builds it instead of an app error from [liveDomain].
void openLiveDomain() {
  final file = File(_path).absolute;
  if (!file.existsSync()) {
    throw StateError(
      'No shared library at ${file.path}. Run: cargo build --locked -p elarni-domain --target-dir target',
    );
  }
  _library = ElarniDomainFfi.openLibrary(file.path);
}

/// The library [liveDomain] answers with, for app code that opens its own,
/// such as a refresh's compile workers.
String get liveDomainPath => File(_path).absolute.path;

/// Answers [operation] with the real native/elarni-domain library, so tests
/// exercise the rules the apps ship instead of a copy of them. A failure carries
/// the code the apps report it by.
CatalogMap liveDomain(String operation, CatalogMap payload) {
  try {
    return _library.request({
      'schemaVersion': 1,
      'operation': operation,
      'payload': payload,
    });
  } on PerAppTargetChained {
    throw desktopError('per_app_target_chained');
  } on Object catch (error) {
    throw desktopError(domainFailureCode(operation, error));
  }
}

/// [liveDomain] for app code that replays [entry]: it must send the recorded
/// request.
DomainRequest replaying(FixtureCase entry) => (operation, payload) {
  expect(operation, entry.operation, reason: entry.name);
  expect(payload, entry.payload, reason: entry.name);
  return liveDomain(operation, payload);
};

typedef FixtureCase = ({
  String name,
  String operation,
  CatalogMap payload,
  CatalogMap response,
});

/// The golden cases of native/elarni-domain/tests/fixtures/[file], which the
/// Rust tests pin to the library; [key] is the list they are in.
List<FixtureCase> fixtureCases(String file, {String key = 'cases'}) {
  final decoded = catalogMap(
    jsonDecode(
      File('native/elarni-domain/tests/fixtures/$file').readAsStringSync(),
    ),
  );
  return [
    for (final item in catalogList(decoded[key]))
      (
        name: item['name']! as String,
        operation: item['operation'] as String? ?? '',
        payload: catalogMap(item['payload']),
        response: catalogMap(item['response']),
      ),
  ];
}
