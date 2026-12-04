import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// A release a user's update feed names, and the page that offers it.
typedef AvailableUpdate = ({String version, String url});

/// A file a release offers. The core downloads and verifies it; only a
/// release signed with Elarni's release key installs itself.
typedef UpdateAsset = ({String name, String url});

/// Reads Elarni's own feed, `{"version": "0.4.0", "url": "https://…"}`, or a
/// GitHub `releases/latest` reply, so a mirror can serve either.
AvailableUpdate? parseUpdateFeed(String body) {
  final Object? value;
  try {
    value = jsonDecode(body);
  } on FormatException {
    return null;
  }
  if (value is! Map) return null;
  // A GitHub reply's own url is its API address; html_url is the page.
  final github = value.containsKey('tag_name');
  final version = value[github ? 'tag_name' : 'version'];
  final url = value[github ? 'html_url' : 'url'];
  if (version is! String || url is! String) return null;
  if (compareVersions(version, '0') == null || !isHttpsURL(url)) return null;
  return (version: version.replaceFirst(RegExp('^[vV]'), ''), url: url);
}

/// The https files a feed's release lists: a GitHub reply's `assets` with
/// their `browser_download_url`, or Elarni's own `assets` with `name` and
/// `url`. Malformed entries are skipped; a list is at most 200 files.
List<UpdateAsset> parseUpdateAssets(String body) {
  final Object? value;
  try {
    value = jsonDecode(body);
  } on FormatException {
    return const [];
  }
  if (value is! Map || value['assets'] is! List) return const [];
  final address = value.containsKey('tag_name')
      ? 'browser_download_url'
      : 'url';
  final assets = <UpdateAsset>[];
  for (final entry in value['assets'] as List) {
    if (assets.length == 200) break;
    if (entry is! Map) continue;
    final name = entry['name'], url = entry[address];
    if (name is String && name.isNotEmpty && url is String && isHttpsURL(url))
      assets.add((name: name, url: url));
  }
  return assets;
}

bool isHttpsURL(String value) {
  if (value.isEmpty || value.length > 2048) return false;
  for (var i = 0; i < value.length; i++) {
    final code = value.codeUnitAt(i);
    if (code <= 0x20 || code == 0x7f || code == 0x22 || code == 0x27) {
      return false;
    }
  }
  final uri = Uri.tryParse(value);
  return uri != null &&
      uri.isScheme('https') &&
      uri.host.isNotEmpty &&
      uri.userInfo.isEmpty;
}

/// Dotted numbers, an optional leading v and an ignored `+build`; anything
/// else (a pre-release tag) is null, so it never raises a notice.
int? compareVersions(String a, String b) {
  List<int>? parts(String value) {
    final match = RegExp(
      r'^[vV]?(\d{1,9}(?:\.\d{1,9})*)(?:\+.*)?$',
    ).firstMatch(value);
    return match?.group(1)!.split('.').map(int.parse).toList();
  }

  final left = parts(a), right = parts(b);
  if (left == null || right == null) return null;
  for (var i = 0; i < left.length || i < right.length; i++) {
    final difference =
        (i < left.length ? left[i] : 0) - (i < right.length ? right[i] : 0);
    if (difference != 0) return difference;
  }
  return 0;
}

/// Release builds read Elarni's releases until the user changes or clears
/// the feed; debug builds start with the check off.
const elarniReleasesFeed =
    'https://api.github.com/repos/Shilmoon/elarni/releases/latest';

/// Tests swap the network for a fixed reply.
Future<String> Function(Uri url) updateFeedFetch = fetchUpdateFeed;

/// A plain GET that carries no device ID. It takes the system's route, so it
/// goes through the tunnel while the VPN is on.
Future<String> fetchUpdateFeed(
  Uri url, {
  Duration timeout = const Duration(seconds: 30),
  HttpClient Function()? clientFactory,
}) async {
  final client = (clientFactory ?? HttpClient.new)()
    ..connectionTimeout = timeout < const Duration(seconds: 10)
        ? timeout
        : const Duration(seconds: 10)
    ..userAgent = 'Elarni';
  final elapsed = Stopwatch()..start();
  var timedOut = false;
  final killer = Timer(timeout, () {
    timedOut = true;
    client.close(force: true);
  });
  Duration remaining() {
    final left = timeout - elapsed.elapsed;
    if (left <= Duration.zero) {
      timedOut = true;
      client.close(force: true);
      throw TimeoutException('The update feed timed out.', timeout);
    }
    return left < const Duration(seconds: 10)
        ? left
        : const Duration(seconds: 10);
  }

  try {
    var target = url;
    for (var redirects = 0; redirects <= 5; redirects++) {
      if (!isHttpsURL(target.toString()))
        throw const FormatException('The update feed must use https.');
      final request = await client.getUrl(target).timeout(remaining())
        ..followRedirects = false;
      final response = await request.close().timeout(remaining());
      final location = response.headers.value(HttpHeaders.locationHeader);
      if (response.isRedirect && location != null) {
        // Cancel without draining an unbounded redirect body.
        await response.listen((_) {}).cancel().timeout(remaining());
        target = target.resolve(location);
        continue;
      }
      if (response.statusCode != HttpStatus.ok) {
        throw HttpException('HTTP ${response.statusCode}', uri: target);
      }
      final body = BytesBuilder(copy: false);
      await for (final chunk in response.timeout(remaining())) {
        if (elapsed.elapsed >= timeout) {
          timedOut = true;
          throw TimeoutException('The update feed timed out.', timeout);
        }
        body.add(chunk);
        // A GitHub release reply with its asset list runs past 64 KB.
        if (body.length > 1024 * 1024)
          throw const FormatException('The update feed is too large.');
      }
      return utf8.decode(body.takeBytes());
    }
    throw HttpException('Too many redirects', uri: url);
  } on Object {
    if (timedOut) {
      throw TimeoutException('The update feed timed out.', timeout);
    }
    rethrow;
  } finally {
    killer.cancel();
    client.close(force: true);
  }
}
