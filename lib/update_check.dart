import 'dart:convert' show utf8;

/// A release a user's update feed names, and the page that offers it.
typedef AvailableUpdate = ({String version, String url});

/// A file a release offers. The core downloads and verifies it; only a
/// release signed with Elarni's release key installs itself.
typedef UpdateAsset = ({String name, String url});

/// The release a core `checkUpdate` call reported against the running build
/// and an optional held version.
typedef UpdateFeedReply = ({
  String version,
  String url,
  bool newer,
  bool newerThanHeld,
  List<UpdateAsset> assets,
});

/// Reads the map returned by the core's `checkUpdate` command, or null when
/// the reply lacks a valid version, https page URL or `newer` flag.
UpdateFeedReply? readUpdateReply(Map<String, Object?> reply) {
  final version = reply['version'], url = reply['url'], newer = reply['newer'];
  if (version is! String ||
      version.isEmpty ||
      url is! String ||
      !isHttpsURL(url) ||
      newer is! bool)
    return null;
  final assets = <UpdateAsset>[];
  if (reply['assets'] case final List rawAssets) {
    for (final entry in rawAssets) {
      if (assets.length == 200) break;
      if (entry is! Map) continue;
      final name = entry['name'], assetURL = entry['url'];
      if (name is String &&
          name.isNotEmpty &&
          assetURL is String &&
          isHttpsURL(assetURL))
        assets.add((name: name, url: assetURL));
    }
  }
  return (
    version: version,
    url: url,
    newer: newer,
    newerThanHeld: reply['newerThanHeld'] == true,
    assets: assets,
  );
}

bool isHttpsURL(String value) {
  if (value.isEmpty || utf8.encode(value).length > 2048) return false;
  for (var i = 0; i < value.length; i++) {
    final code = value.codeUnitAt(i);
    if (code <= 0x20 || code == 0x7f || code == 0x22 || code == 0x27) {
      return false;
    }
  }
  final uri = Uri.tryParse(value);
  if (uri == null ||
      !uri.isScheme('https') ||
      uri.host.isEmpty ||
      uri.userInfo.isNotEmpty) {
    return false;
  }
  // Require literal "://" right after the https scheme (rejecting backslash
  // authority forms like "https:/\\host:65536/?next=https://x/") and reject
  // bare empty userinfo (e.g. "https://@host/") that Uri.tryParse drops.
  if (value.length <= 8 || value.substring(0, 8).toLowerCase() != 'https://') {
    return false;
  }
  final authorityEnd = value.indexOf(RegExp(r'[/?#]'), 8);
  final authority = authorityEnd < 0
      ? value.substring(8)
      : value.substring(8, authorityEnd);
  if (authority.isEmpty || authority.contains('@') || authority.contains('\\')) {
    return false;
  }
  // Parse explicit port strictly as ASCII decimal digits without calling uri.port
  // (which throws FormatException on huge integers and accepts 0x/+ prefixes).
  final String? rawPort;
  if (authority.startsWith('[')) {
    final close = authority.indexOf(']');
    if (close < 0) return false;
    final rest = authority.substring(close + 1);
    if (rest.isEmpty) {
      rawPort = null;
    } else if (rest.startsWith(':')) {
      rawPort = rest.substring(1);
    } else {
      return false;
    }
  } else {
    final colon = authority.indexOf(':');
    if (colon < 0) {
      rawPort = null;
    } else if (authority.indexOf(':', colon + 1) >= 0) {
      return false;
    } else {
      rawPort = authority.substring(colon + 1);
    }
  }
  if (rawPort != null) {
    if (rawPort.isEmpty) return false;
    var port = 0;
    for (var i = 0; i < rawPort.length; i++) {
      final digit = rawPort.codeUnitAt(i) - 0x30;
      if (digit < 0 || digit > 9) return false;
      port = port * 10 + digit;
      if (port > 65535) return false;
    }
    if (port < 1) return false;
  }
  return true;
}

/// Release builds read Elarni's releases until the user changes or clears
/// the feed; debug builds start with the check off.
const elarniReleasesFeed =
    'https://api.github.com/repos/Shilmoon/elarni/releases/latest';
