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
  ({Object? enabled, bool supported, bool bootBlock, bool bootBlockSupported, int at})?
  _vpnService;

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
        _keepStatus(status);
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
      'bootBlock': ?_vpnService?.bootBlock,
      'bootBlockSupported': ?_vpnService?.bootBlockSupported,
    };
  }

  void _keepStatus(CatalogMap status) => _vpnService = (
    enabled: status['enabled'],
    // Windows always has its service; Linux needs systemd.
    supported: Platform.isWindows || status['supported'] == true,
    bootBlock: status['bootBlock'] == true,
    bootBlockSupported: status['bootBlockSupported'] == true,
    at: elapsedMilliseconds(),
  );

  Future<CatalogMap> setVPNService(CatalogMap args) async => {
    'vpnService': (await _change('setVPNService', args))['enabled'],
  };

  Future<CatalogMap> setBootBlock(CatalogMap args) async => {
    'bootBlock': (await _change('setBootBlock', args))['bootBlock'] == true,
  };

  /// Turns Block internet until connected off before what it needs goes: the
  /// kill switch or System-wide VPN. Asks the computer itself, since another
  /// account or the command line can have turned the option on.
  Future<void> endBootBlock() async {
    _keepStatus(await native('vpnServiceStatus', {}));
    if (_vpnService!.bootBlock) await setBootBlock({'enabled': false});
  }

  Future<CatalogMap> _change(String method, CatalogMap args) async {
    if (!Platform.isWindows && !Platform.isLinux) {
      throw desktopError('unsupported_method');
    }
    _vpnService = null;
    // The consent prompt waits for the user.
    final status = await native(method, {
      'enabled': args['enabled'] == true,
    }, timeout: const Duration(seconds: 90));
    _keepStatus(status);
    return status;
  }

  // The app adds this reply to the system info it has.
  Future<CatalogMap> setLaunchAtLogin(CatalogMap args) async {
    return {
      ...await platformRequest('setLaunchAtLogin', args),
      'appVersion': ?desktopAppVersion,
    };
  }
}
