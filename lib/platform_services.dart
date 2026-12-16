// The desktop controller also runs in a standalone Dart process without Flutter.
import 'src/headless_services.dart'
    if (dart.library.ui) 'package:flutter/services.dart';

export 'src/headless_services.dart'
    if (dart.library.ui) 'package:flutter/services.dart';

/// Public Windows/Linux native host channel name (unchanged wire contract).
String desktopPlatformChannelName({required bool linux}) =>
    linux ? 'com.elarni/linux' : 'com.elarni/windows';

/// Windows/Linux native host [MethodChannel].
MethodChannel desktopPlatformChannel({required bool linux}) =>
    MethodChannel(desktopPlatformChannelName(linux: linux));
