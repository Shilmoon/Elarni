import 'dart:convert';
import 'dart:ffi';

import 'package:ffi/ffi.dart';

import 'src/generated/elarni_ffi.g.dart';

/// The compiler refused a per-app target server that dials through another
/// server (ELARNI_STATUS_PER_APP_TARGET_CHAINED); the apps name what to change.
final class PerAppTargetChained extends FormatException {
  const PerAppTargetChained(super.message);
}

/// A native request that failed with [status] (an ELARNI_STATUS_* value): an
/// invalid request this app built (ELARNI_STATUS_INVALID_ARGUMENT) reads
/// apart from input the native code refused (ELARNI_STATUS_COMPILE_ERROR).
final class ElarniDomainFailure extends FormatException {
  const ElarniDomainFailure(this.status, super.message, {this.code});
  final int status;

  /// What the native code calls the refusal (`policy_invalid`), when it names it.
  final String? code;

  /// The native code refused the input itself, such as a feed whose every
  /// server the compiler refuses.
  bool get refusedInput => status == ELARNI_STATUS_COMPILE_ERROR;

  /// The native code refused the input syntax (ELARNI_STATUS_PARSE_ERROR).
  bool get parseError => status == ELARNI_STATUS_PARSE_ERROR;

  /// The native response exceeded the FFI response cap (ELARNI_STATUS_RESPONSE_TOO_LARGE).
  bool get responseTooLarge => status == ELARNI_STATUS_RESPONSE_TOO_LARGE;
}

final class ElarniDomainFfi {
  ElarniDomainFfi._(this._bindings, this._handle);

  static const int supportedAbi = 1;
  static const int supportedSchema = 1;

  final ElarniNativeBindings _bindings;
  final Pointer<ElarniHandle> _handle;
  bool _disposed = false;

  static ElarniDomainFfi openLibrary(String path) =>
      _open(DynamicLibrary.open(path));

  /// Opens the statically linked `elarni-domain` symbols inside the current
  /// process (used on macOS where `libelarni_domain.a` is linked into Runner).
  static ElarniDomainFfi openProcess() => _open(DynamicLibrary.process());

  static ElarniDomainFfi _open(DynamicLibrary library) {
    final bindings = ElarniNativeBindings(library);
    final hasSchemaRange =
        library.providesSymbol('elarni_schema_min') &&
        library.providesSymbol('elarni_schema_max');
    if (bindings.elarni_abi_version() != supportedAbi ||
        (hasSchemaRange &&
            (bindings.elarni_schema_min() > supportedSchema ||
                bindings.elarni_schema_max() < supportedSchema))) {
      throw StateError('Elarni native ABI/schema mismatch.');
    }
    final handle = bindings.elarni_handle_new();
    if (handle == nullptr) {
      throw StateError('Elarni native handle allocation failed.');
    }
    return ElarniDomainFfi._(bindings, handle);
  }

  Map<String, Object?> request(Map<String, Object?> envelope) {
    if (_disposed) {
      throw StateError('ElarniDomainFfi has been disposed.');
    }
    final request = JsonUtf8Encoder().convert(envelope);
    // Matches MAX_REQUEST_BYTES in native/elarni-domain/src/ffi.rs.
    if (request.length > 64 * 1024 * 1024) {
      throw const FormatException('Native request exceeds 64 MiB.');
    }
    return using((arena) {
      final requestPointer = arena<Uint8>(request.length);
      final outputPointer = arena<ElarniBuffer>();
      try {
        requestPointer.asTypedList(request.length).setAll(0, request);
        final status = _bindings.elarni_request(
          _handle,
          requestPointer,
          request.length,
          outputPointer,
        );
        final output = outputPointer.ref;
        final response = output.data == nullptr
            ? const <String, Object?>{}
            : jsonDecode(
                    utf8.decode(
                      output.data.asTypedList(output.len),
                      allowMalformed: false,
                    ),
                  )
                  as Map<String, Object?>;
        if (status != 0) throw failure(status, response);
        return response;
      } finally {
        if (outputPointer.ref.data != nullptr) {
          _bindings.elarni_buffer_free(outputPointer.ref);
        }
      }
    });
  }

  /// What a request that failed with [status] and [response] throws.
  static FormatException failure(int status, Map<String, Object?> response) {
    final message = response['error']?.toString() ?? 'Native request failed.';
    return status == ELARNI_STATUS_PER_APP_TARGET_CHAINED
        ? PerAppTargetChained(message)
        : ElarniDomainFailure(
            status,
            message,
            code: response['code'] as String?,
          );
  }

  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _bindings.elarni_handle_free(_handle);
  }
}
