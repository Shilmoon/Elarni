// The desktop controller also runs in a standalone Dart process without Flutter.
import 'src/headless_services.dart'
    if (dart.library.ui) 'package:flutter/services.dart';

export 'src/headless_services.dart'
    if (dart.library.ui) 'package:flutter/services.dart';

/// Windows/Linux native host [MethodChannel].
MethodChannel desktopPlatformChannel({required bool linux}) =>
    MethodChannel(linux ? 'com.elarni/linux' : 'com.elarni/windows');
