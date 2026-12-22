import 'dart:io';

import 'desktop_catalog.dart';
import 'desktop_version.dart';

/// The System info page and the two system switches beside it.
final class DesktopSystemInfo {
  DesktopSystemInfo({
    required this.native,
    required this.platformRequest,
    required this.elapsedMilliseconds,
  });

  final Future<CatalogMap> Function(String, CatalogMap, {Duration? timeout})
  native;
  final DesktopRequest platformRequest;
  final int Function() elapsedMilliseconds;
  String? _coreVersion;
  ({Object? enabled, bool supported, int at})? _vpnService;

  Future<CatalogMap> systemInfo(CatalogMap args) async {
    // Asked once: each question starts a core process.
    try {
      _coreVersion ??= (await native('xrayVersion', {}))['version'] as String?;
    } on Object {
      // The page is still useful without the core's version.
    }
    // The UI reloads on every backend event, so this one is asked again
    // only after half a minute.
    final known = _vpnService;
    final vpnServicePlatform = Platform.isWindows || Platform.isLinux;
    if (vpnServicePlatform &&
        (known == null || elapsedMilliseconds() - known.at >= 30000)) {
      try {
        final status = await native('vpnServiceStatus', {});
        _vpnService = (
          enabled: status['enabled'],
          // Windows always has its service; Linux needs systemd.
          supported: Platform.isWindows || status['supported'] == true,
          at: elapsedMilliseconds(),
        );
      } on Object {
        // The row then reads as off.
        _vpnService = null;
      }
    }
    return {
      ...await platformRequest('systemInfo', args),
      'os': desktopOSVersion(),
      'appVersion': ?desktopAppVersion,
      'coreVersion': ?_coreVersion,
      'vpnService': ?_vpnService?.enabled,
      if (vpnServicePlatform)
        'vpnServiceSupported':
            Platform.isWindows || _vpnService?.supported == true,
    };
  }

  Future<CatalogMap> setVPNService(CatalogMap args) async {
    if (!Platform.isWindows && !Platform.isLinux) {
      throw desktopError('unsupported_method');
    }
    _vpnService = null;
    // The consent prompt waits for the user.
    final service = await native('setVPNService', {
      'enabled': args['enabled'] == true,
    }, timeout: const Duration(seconds: 90));
    _vpnService = (
      enabled: service['enabled'],
      supported: Platform.isWindows || service['supported'] == true,
      at: elapsedMilliseconds(),
    );
    return {'vpnService': service['enabled']};
  }

  // Settings replace their system info with this reply.
  Future<CatalogMap> setLaunchAtLogin(CatalogMap args) async {
    return {
      ...await platformRequest('setLaunchAtLogin', args),
      'appVersion': ?desktopAppVersion,
    };
  }
}
