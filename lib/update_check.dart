import 'dart:async';
import 'dart:collection';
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

/// Optional test seam that also observes the local proxy URL selected for
/// [fetchUpdateFeed].
Future<String> Function(Uri url, {String? proxy})? updateFeedFetchWithProxy;

/// A plain GET that carries no device ID. When [proxy] is provided (e.g. the
/// running core's `socks5://` or `http://` loopback listener in Local-Proxy or
/// TUN mode), both the initial request and every redirect route through it.
Future<String> fetchUpdateFeed(
  Uri url, {
  String? proxy,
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
    _configureFeedProxy(client, proxy, remaining);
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

void _configureFeedProxy(
  HttpClient client,
  String? proxy,
  Duration Function() remaining,
) {
  if (proxy == null || proxy.isEmpty) return;
  final proxyUri = Uri.tryParse(proxy);
  if (proxyUri == null || proxyUri.host.isEmpty || proxyUri.port <= 0) {
    throw const FormatException('Invalid proxy URL.');
  }
  final scheme = proxyUri.scheme.toLowerCase();
  if (scheme == 'http') {
    final host = proxyUri.host.contains(':')
        ? '[${proxyUri.host}]'
        : proxyUri.host;
    client.findProxy = (_) => 'PROXY $host:${proxyUri.port}';
    if (proxyUri.userInfo.isNotEmpty) {
      final (user, pass) = _decodeUserInfo(proxyUri.userInfo);
      client.addProxyCredentials(
        proxyUri.host,
        proxyUri.port,
        '',
        HttpClientBasicCredentials(user, pass),
      );
    }
    return;
  }
  if (scheme == 'socks5' || scheme == 'socks5h') {
    client.findProxy = (_) => 'DIRECT';
    client.connectionFactory = (Uri target, String? _, int? __) {
      return _connectSocks5Tls(target, proxyUri, remaining);
    };
    return;
  }
  throw FormatException('Unsupported proxy scheme: $scheme');
}

(String, String) _decodeUserInfo(String userInfo) {
  final sep = userInfo.indexOf(':');
  if (sep < 0) return (Uri.decodeComponent(userInfo), '');
  return (
    Uri.decodeComponent(userInfo.substring(0, sep)),
    Uri.decodeComponent(userInfo.substring(sep + 1)),
  );
}

Future<ConnectionTask<Socket>> _connectSocks5Tls(
  Uri target,
  Uri proxyUri,
  Duration Function() remaining,
) async {
  Socket? raw;
  var cancelled = false;
  final completer = Completer<Socket>();
  final task = ConnectionTask.fromSocket(completer.future, () {
    cancelled = true;
    raw?.destroy();
    if (!completer.isCompleted) {
      completer.completeError(const SocketException('Connection cancelled'));
    }
  });
  unawaited(() async {
    try {
      final socket = await Socket.connect(
        proxyUri.host,
        proxyUri.port,
        timeout: remaining(),
      );
      raw = socket;
      if (cancelled) {
        socket.destroy();
        return;
      }
      final reader = _Socks5Reader(socket);
      try {
        final hasAuth = proxyUri.userInfo.isNotEmpty;
        socket.add(
          hasAuth ? const [0x05, 0x02, 0x00, 0x02] : const [0x05, 0x01, 0x00],
        );
        final greeting = await reader.readExact(2, remaining());
        if (greeting[0] != 0x05) {
          throw const SocketException('Invalid SOCKS5 greeting');
        }
        final method = greeting[1];
        if (method == 0x02) {
          if (!hasAuth) {
            throw const SocketException('SOCKS5 proxy requires authentication');
          }
          final (user, pass) = _decodeUserInfo(proxyUri.userInfo);
          final userBytes = utf8.encode(user);
          final passBytes = utf8.encode(pass);
          if (userBytes.length > 255 || passBytes.length > 255) {
            throw const FormatException('SOCKS5 credentials too long');
          }
          socket.add([
            0x01,
            userBytes.length,
            ...userBytes,
            passBytes.length,
            ...passBytes,
          ]);
          final authReply = await reader.readExact(2, remaining());
          if (authReply[0] != 0x01 || authReply[1] != 0x00) {
            throw const SocketException('SOCKS5 authentication failed');
          }
        } else if (method != 0x00) {
          throw const SocketException('Unsupported SOCKS5 auth method');
        }

        final port = target.hasPort ? target.port : 443;
        final ip = InternetAddress.tryParse(target.host);
        final request = <int>[0x05, 0x01, 0x00];
        if (ip != null && ip.type == InternetAddressType.IPv4) {
          request
            ..add(0x01)
            ..addAll(ip.rawAddress);
        } else if (ip != null && ip.type == InternetAddressType.IPv6) {
          request
            ..add(0x04)
            ..addAll(ip.rawAddress);
        } else {
          final hostBytes = utf8.encode(target.host);
          if (hostBytes.isEmpty || hostBytes.length > 255) {
            throw const FormatException('Invalid SOCKS5 target host');
          }
          request
            ..add(0x03)
            ..add(hostBytes.length)
            ..addAll(hostBytes);
        }
        request
          ..add((port >> 8) & 0xff)
          ..add(port & 0xff);
        socket.add(request);

        final head = await reader.readExact(4, remaining());
        if (head[0] != 0x05 || head[1] != 0x00) {
          throw SocketException('SOCKS5 connect failed (${head[1]})');
        }
        final remainingAddr = switch (head[3]) {
          0x01 => 4 + 2,
          0x04 => 16 + 2,
          0x03 => (await reader.readExact(1, remaining()))[0] + 2,
          _ => throw const SocketException('Invalid SOCKS5 reply address type'),
        };
        await reader.readExact(remainingAddr, remaining());
        if (reader.hasBufferedBytes) {
          throw const SocketException('Unexpected trailing SOCKS5 reply data');
        }
        reader.pause();
      } on Object {
        socket.destroy();
        rethrow;
      }

      if (cancelled) {
        socket.destroy();
        return;
      }
      final secure = await SecureSocket.secure(
        socket,
        host: target.host,
      ).timeout(remaining());
      if (cancelled) {
        secure.destroy();
        return;
      }
      if (!completer.isCompleted) completer.complete(secure);
    } on Object catch (error, stackTrace) {
      raw?.destroy();
      if (!completer.isCompleted) completer.completeError(error, stackTrace);
    }
  }());
  return task;
}

final class _Socks5Reader {
  _Socks5Reader(Socket socket) {
    _sub = socket.listen(
      (chunk) {
        _buffer.addAll(chunk);
        _drainWaiter();
      },
      onError: (Object error, StackTrace stackTrace) {
        _error ??= error;
        _stackTrace ??= stackTrace;
        _drainWaiter();
      },
      onDone: () {
        _done = true;
        _drainWaiter();
      },
      cancelOnError: false,
    );
  }

  late final StreamSubscription<Uint8List> _sub;
  final Queue<int> _buffer = Queue<int>();
  Object? _error;
  StackTrace? _stackTrace;
  bool _done = false;
  ({int need, Completer<Uint8List> completer})? _waiter;

  bool get hasBufferedBytes => _buffer.isNotEmpty;

  void pause() => _sub.pause();

  Future<Uint8List> readExact(int count, Duration timeout) {
    if (_buffer.length >= count) {
      return Future.value(_take(count));
    }
    if (_error != null) {
      return Future.error(_error!, _stackTrace);
    }
    if (_done) {
      return Future.error(const SocketException('SOCKS5 connection closed'));
    }
    final completer = Completer<Uint8List>();
    _waiter = (need: count, completer: completer);
    return completer.future.timeout(timeout);
  }

  Uint8List _take(int count) {
    final out = Uint8List(count);
    for (var i = 0; i < count; i++) {
      out[i] = _buffer.removeFirst();
    }
    return out;
  }

  void _drainWaiter() {
    final waiter = _waiter;
    if (waiter == null) return;
    if (_buffer.length >= waiter.need) {
      _waiter = null;
      if (!waiter.completer.isCompleted) {
        waiter.completer.complete(_take(waiter.need));
      }
      return;
    }
    if (_error != null) {
      _waiter = null;
      if (!waiter.completer.isCompleted) {
        waiter.completer.completeError(_error!, _stackTrace);
      }
      return;
    }
    if (_done) {
      _waiter = null;
      if (!waiter.completer.isCompleted) {
        waiter.completer.completeError(
          const SocketException('SOCKS5 connection closed'),
        );
      }
    }
  }
}
