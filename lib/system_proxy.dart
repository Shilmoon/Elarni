import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

typedef ProxySettings = Map<String, Object?>;

/// The desktop's own proxy setting, which System proxy mode points at the
/// core's loopback HTTP listener.
abstract interface class SystemProxy {
  Future<ProxySettings> read();

  /// Sends traffic to the listener on [port]. [direct] are the names of
  /// other VPNs' networks, which stay direct with all that is under them.
  Future<void> point(int port, List<String> direct);
  Future<void> write(ProxySettings settings);

  /// Whether [settings] still send traffic to [port], so that a restore gives
  /// the user's own setting back.
  bool pointsAt(ProxySettings settings, int port);

  /// Whether [settings] are what [point] made them on every field it sets.
  /// One that differs was changed by another program; a field [point] leaves
  /// alone is not compared.
  bool matchesPoint(ProxySettings settings, int port, List<String> direct);
}

// Local names and private ranges stay direct, as they would without a proxy.
// 100.64.0.0/10 is where a provider's own gateway and the machines of a VPN
// such as Tailscale are; no server reaches either for the user.
const _bypass = [
  'localhost',
  '127.0.0.0/8',
  '::1',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '172.16.0.0/12',
  '192.168.0.0/16',
];

// What a name of another VPN's network may look like. The names go into the
// OS setting between quotes and separators, so nothing else is taken.
final _hostName = RegExp(
  r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$',
);
// A machine has one or two such networks; the Windows list has a length limit.
const _directNames = 16;

/// Points the OS proxy at the listener while Elarni is connected and puts the
/// user's own setting back afterwards, also after a crash: the setting it
/// replaced is saved before it is changed.
final class SystemProxySession {
  SystemProxySession(
    this._os,
    this._backup, {
    Duration Function()? clock,
    this.direct,
  }) : _clock = clock ?? _monotonic();
  final SystemProxy _os;
  final File _backup;
  final Duration Function() _clock;
  /// Reads the names of other VPNs' networks: a company name asked through
  /// the proxy would be looked up by Elarni's server, which does not know it.
  /// The core reads them, and the core's owner is made after this session.
  Future<List<String>> Function()? direct;
  // The names the setting was last pointed with.
  var _direct = const <String>[];
  // An update of the names failed part way: what is read back differs, and
  // not by another program's doing.
  var _halfSet = false;
  // No port is negative, and null is a target too: the user's own setting.
  static const _none = -1;
  // How long a failed target waits, and how often a set one is read back.
  static const _recheck = Duration(seconds: 30);
  // Another program's changes in one session that are set back; the next
  // leaves it the setting.
  static const _changesSetBack = 2;
  int? _port, _failed = _none;
  var _failedAt = Duration.zero, _checkedAt = Duration.zero;
  var _changes = 0, _yielded = false;
  Future<String?> _queue = Future.value();

  static Duration Function() _monotonic() {
    final watch = Stopwatch()..start();
    return () => watch.elapsed;
  }

  /// Remaining time until [sync] for [port] will next act, or null when idle.
  Duration? nextSyncDelay(int? port) {
    final since = port == _failed ? _failedAt : port == _port && port != null && !_yielded ? _checkedAt : null;
    if (since == null) return port != _port ? Duration.zero : null;
    final left = _recheck - (_clock() - since);
    return left.isNegative ? Duration.zero : left;
  }

  /// Moves the OS setting to [port], or back to the user's when null. Returns
  /// a code for the window to word: a failure, or another program's change
  /// to a setting pointed here. A target that failed is tried again after
  /// 30 seconds, without a second report, or at once when the target changes
  /// or [force] is true (explicit disconnect, quit or dispose).
  Future<String?> sync(int? port, {bool force = false}) =>
      _queue = _queue.then((_) => _sync(port, force: force));

  /// Immediately attempts to restore the user's proxy setting, bypassing the
  /// 30-second failure throttle.
  Future<String?> release() => sync(null, force: true);

  /// Restores a setting that a crashed run left pointing at its listener. A
  /// backup that cannot be read restores nothing and would refuse every later
  /// session, so it is dropped after this one report.
  Future<String?> recover() => _queue = _queue.then((_) async {
    try {
      await _restore(dropUnreadable: true);
      return null;
    } on Object {
      return _restoreFailed;
    }
  });

  static const _restoreFailed = 'system_proxy_restore_failed';

  // Null when they cannot be read: the setting then keeps the names it has.
  Future<List<String>?> _readDirect() async {
    final source = direct;
    if (source == null) return const [];
    try {
      final names = {
        for (final name in await source())
          name.toLowerCase().replaceAll(RegExp(r'^\.+|\.+$'), ''),
      }.where(_hostName.hasMatch).toList()..sort();
      return names.take(_directNames).toList();
    } on Object {
      return null;
    }
  }

  Future<String?> _sync(int? port, {bool force = false}) async {
    final now = _clock();
    // Only the session that failed waits, and only for a while; the next one
    // or an explicit teardown tries again at once.
    final retry = port == _failed;
    if (!force && retry && now - _failedAt < _recheck) return null;
    _failed = _none;
    if (port == _port && !retry && !force)
      return port == null ? null : _check(port, now);
    try {
      await _restore();
    } on Object {
      // The sync runs every second and would report this each time.
      _failed = port;
      _failedAt = now;
      return retry ? null : _restoreFailed;
    }
    _port = null;
    if (port == null) return null;
    ProxySettings? previous;
    try {
      previous = await _os.read();
      await _writeBackup({'port': port, 'previous': previous});
      _direct = await _readDirect() ?? const [];
      _halfSet = false;
      await _os.point(port, _direct);
      _port = port;
      _checkedAt = now;
      _changes = 0;
      _yielded = false;
      return null;
    } on Object {
      _failed = port;
      _failedAt = now;
      // A half-applied setting is undone whether or not it points here yet.
      try {
        if (previous != null) await _os.write(previous);
        if (await _backup.exists()) await _backup.delete();
      } on Object {
        // The backup stays, and the setting may point here: the retry, or the
        // next change of target (a disconnect, a quit), restores from it.
        _port = port;
      }
      // The port follows the code: the text still names the listener.
      return retry ? null : 'system_proxy_not_set:$port';
    }
  }

  // Another program (a second VPN client, a corporate agent, the user in the
  // system settings) can change the setting while it points here, and apps
  // then go there. It is read back every 30 seconds and set again; the backup
  // keeps the user's setting from before the session, which a disconnect
  // gives back. A third change leaves the setting to the other program until
  // the next session: two programs that each set it back would flip it forever.
  //
  // Another VPN that comes or goes changes the names that stay direct. The
  // setting follows them at the same check, any number of times and without a
  // word: that change is Elarni's own.
  Future<String?> _check(int port, Duration now) async {
    if (_yielded || now - _checkedAt < _recheck) return null;
    _checkedAt = now;
    final direct = await _readDirect() ?? _direct;
    final bool matches;
    try {
      matches = _os.matchesPoint(await _os.read(), port, _direct);
    } on Object {
      return null; // Read again at the next check.
    }
    // Both are sorted and hold host names only, so the joined text compares them.
    if (matches && direct.join(' ') == _direct.join(' ')) return null;
    final own = matches || _halfSet;
    if (!own && ++_changes > _changesSetBack) {
      _yielded = true;
      return 'system_proxy_taken';
    }
    try {
      await _os.point(port, direct);
    } on Object {
      // Reported once; the next checks try again.
      final reported = _halfSet;
      _halfSet = own;
      return reported && own ? null : 'system_proxy_not_set:$port';
    }
    _direct = direct;
    _halfSet = false;
    return own ? null : 'system_proxy_changed';
  }

  Future<void> _writeBackup(Map<String, Object?> data) async {
    await _backup.parent.create(recursive: true);
    final pending = File('${_backup.path}.tmp');
    await pending.writeAsString(jsonEncode(data), flush: true);
    await pending.rename(_backup.path);
  }

  Future<void> _restore({bool dropUnreadable = false}) async {
    if (!await _backup.exists()) return;
    final int port;
    final ProxySettings previous;
    Map<String, Object?>? pending;
    try {
      final text = utf8.decode(await _backup.readAsBytes());
      final saved = jsonDecode(text) as Map;
      port = saved['port'] as int;
      previous = Map.from(saved['previous'] as Map);
      if (saved['pending'] case final Map rawPending) {
        pending = Map<String, Object?>.from(rawPending);
      }
    } on FileSystemException {
      rethrow; // Not read at all; it may be readable the next time.
    } on Object {
      if (dropUnreadable) await _backup.delete();
      rethrow;
    }
    // A setting the user changed since stays theirs. On Linux Plasma, GNOME
    // and KDE kioslaverc track outstanding restore keys and reload state
    // independently in the backup so partial failures finish on retry instead
    // of deleting the backup prematurely.
    if (_os case final LinuxSystemProxy linux) {
      final failure = await linux.restoreWithProgress(
        port,
        previous,
        pending: pending,
        persist: (state) => _writeBackup({
          'port': port,
          'previous': previous,
          'pending': state,
        }),
      );
      if (failure != null) throw failure;
    } else if (_os.pointsAt(await _os.read(), port)) {
      await _os.write(previous);
    }
    await _backup.delete();
  }

  static SystemProxySession? forPlatform(Map<String, String> env) {
    if (Platform.isWindows) {
      final base = env['LOCALAPPDATA'];
      return base == null
          ? null
          : SystemProxySession(
              WindowsSystemProxy(),
              File('$base/Elarni/system-proxy.json'),
            );
    }
    if (!Platform.isLinux) return null;
    final state =
        env['XDG_STATE_HOME'] ??
        (env['HOME'] == null ? null : '${env['HOME']}/.local/state');
    return state == null
        ? null
        : SystemProxySession(
            LinuxSystemProxy(env),
            File('$state/Elarni/system-proxy.json'),
          );
  }
}

// WinINet's per-connection options (WinInet.h).
const _perConnectionOption = 75,
    _settingsChanged = 39,
    _refresh = 37,
    _flags = 1,
    _server = 2,
    _bypassList = 3,
    _autoConfigURL = 4,
    _flagsUI = 10,
    _direct = 1,
    _proxy = 2,
    _autoProxyURL = 4,
    _autoDetect = 8;

final class _OptionValue extends Union {
  @Uint32()
  external int number;
  external Pointer<Utf16> text;
}

final class _Option extends Struct {
  @Uint32()
  external int option;
  external _OptionValue value;
}

final class _OptionList extends Struct {
  @Uint32()
  external int size;
  external Pointer<Utf16> connection;
  @Uint32()
  external int count;
  @Uint32()
  external int error;
  external Pointer<_Option> options;
}

/// The current user's WinINet setting, which browsers and most apps follow.
/// shortcut: the LAN setting only; dial-up and PPPoE entries keep their own,
/// add RasEnumEntries if users on those report it.
final class WindowsSystemProxy implements SystemProxy {
  // Not a KnownDLL, so name the System32 copy rather than search the app directory.
  late final _wininet = DynamicLibrary.open(
    '${Platform.environment['SystemRoot'] ?? r'C:\Windows'}\\System32\\wininet.dll',
  );
  late final _query = _wininet
      .lookupFunction<
        Int32 Function(Pointer, Uint32, Pointer, Pointer<Uint32>),
        int Function(Pointer, int, Pointer, Pointer<Uint32>)
      >('InternetQueryOptionW');
  late final _set = _wininet
      .lookupFunction<
        Int32 Function(Pointer, Uint32, Pointer, Uint32),
        int Function(Pointer, int, Pointer, int)
      >('InternetSetOptionW');
  late final _globalFree = DynamicLibrary.open('kernel32.dll')
      .lookupFunction<Pointer Function(Pointer), Pointer Function(Pointer)>(
        'GlobalFree',
      );

  bool _call(
    Arena arena,
    List<(int, Object?)> values,
    bool Function(Pointer<_OptionList>) call,
  ) {
    final options = arena<_Option>(values.length);
    for (final (index, (option, value)) in values.indexed) {
      options[index].option = option;
      switch (value) {
        case int number:
          options[index].value.number = number;
        case String text:
          options[index].value.text = text.toNativeUtf16(allocator: arena);
        default:
          options[index].value.text = nullptr;
      }
    }
    final list = arena<_OptionList>();
    list.ref
      ..size = sizeOf<_OptionList>()
      ..connection = nullptr
      ..count = values.length
      ..error = 0
      ..options = options;
    return call(list);
  }

  ProxySettings? _readWith(int flags) => using((arena) {
    final options = <(int, Object?)>[
      (flags, 0),
      (_server, null),
      (_bypassList, null),
      (_autoConfigURL, null),
    ];
    ProxySettings? result;
    _call(arena, options, (list) {
      final size = arena<Uint32>()..value = sizeOf<_OptionList>();
      if (_query(nullptr, _perConnectionOption, list, size) == 0) return false;
      String? text(int index) {
        final value = list.ref.options[index].value.text;
        if (value == nullptr) return null;
        final string = value.toDartString();
        _globalFree(value);
        return string;
      }

      result = {
        'flags': list.ref.options[0].value.number,
        'server': text(1),
        'bypass': text(2),
        'autoConfigURL': text(3),
      };
      return true;
    });
    return result;
  });

  // Windows 7 and later report automatic detection only through FLAGS_UI.
  @override
  Future<ProxySettings> read() async =>
      _readWith(_flagsUI) ??
      _readWith(_flags) ??
      (throw const OSError('InternetQueryOptionW failed'));

  void _apply(List<(int, Object?)> values) {
    final applied = using(
      (arena) => _call(
        arena,
        values,
        (list) =>
            _set(nullptr, _perConnectionOption, list, sizeOf<_OptionList>()) !=
            0,
      ),
    );
    if (!applied) throw const OSError('InternetSetOptionW failed');
    // Running apps reread the setting only when told.
    _set(nullptr, _settingsChanged, nullptr, 0);
    _set(nullptr, _refresh, nullptr, 0);
  }

  // Never emit prefix wildcards such as `10.*` or `192.168.*`: WinINet and
  // Chromium evaluate them as hostname patterns, which also match public
  // domains like `10.attacker.example` and bypass both the proxy and the
  // failed-state System Proxy kill switch.
  //
  // CIDR ranges match only IP literals in Chromium, Edge, Firefox, Electron,
  // Go and curl; `127.0.0.1` and `[::1]` keep exact loopback addresses direct
  // in WinINet/WinHTTP without wildcard matching; `<local>` keeps unqualified
  // intranet names direct.
  static String _bypassText(List<String> direct) => [
    'localhost',
    '127.0.0.1',
    '[::1]',
    '127.0.0.0/8',
    '::1/128',
    '10.0.0.0/8',
    '100.64.0.0/10',
    '172.16.0.0/12',
    '192.168.0.0/16',
    for (final name in direct) ...[name, '*.$name'],
    '<local>',
  ].join(';');

  @override
  Future<void> point(int port, List<String> direct) async => _apply([
    (_flags, _direct | _proxy),
    (_server, '127.0.0.1:$port'),
    (_bypassList, _bypassText(direct)),
  ]);

  // Windows restores the connection type through FLAGS, whichever flag read it.
  @override
  Future<void> write(ProxySettings settings) async => _apply([
    (_flags, settings['flags'] as int),
    (_server, settings['server']),
    (_bypassList, settings['bypass']),
    (_autoConfigURL, settings['autoConfigURL']),
  ]);

  @override
  bool pointsAt(ProxySettings settings, int port) =>
      (settings['flags'] as int) & _proxy != 0 &&
      settings['server'] == '127.0.0.1:$port';

  // A setup script or automatic detection comes before the server, so their
  // flags count; the script address that point leaves alone does not.
  @override
  bool matchesPoint(ProxySettings settings, int port, List<String> direct) =>
      (settings['flags'] as int) & (_proxy | _autoProxyURL | _autoDetect) ==
          _proxy &&
      settings['server'] == '127.0.0.1:$port' &&
      settings['bypass'] == _bypassText(direct);
}

/// GNOME's setting (also read by GTK apps, Chromium and Firefox elsewhere), and
/// on KDE Plasma also kioslaverc. shortcut: other desktops (XFCE, LXQt) have no
/// shared setting; their apps keep using 127.0.0.1:<port> by hand.
final class LinuxSystemProxy implements SystemProxy {
  LinuxSystemProxy(
    this._env, {
    Future<ProcessResult> Function(String, List<String>)? run,
    Duration timeout = const Duration(seconds: 5),
  }) : _run = run,
       _timeout = timeout;
  final Map<String, String> _env;
  final Future<ProcessResult> Function(String, List<String>)? _run;
  final Duration _timeout;

  static final _gnome = [
    ('org.gnome.system.proxy', 'mode'),
    ('org.gnome.system.proxy', 'ignore-hosts'),
    for (final kind in ['http', 'https', 'socks']) ...[
      ('org.gnome.system.proxy.$kind', 'host'),
      ('org.gnome.system.proxy.$kind', 'port'),
    ],
  ];
  static const _kde = [
    'ProxyType',
    'httpProxy',
    'httpsProxy',
    'socksProxy',
    'NoProxyFor',
  ];

  bool get _plasma =>
      (_env['XDG_CURRENT_DESKTOP'] ?? '').toUpperCase().contains('KDE');
  String get _kdeVersion => _env['KDE_SESSION_VERSION'] == '5' ? '5' : '6';

  Future<ProcessResult> _runBounded(String command, List<String> args) async {
    if (_run case final run?) {
      try {
        return await run(command, args).timeout(_timeout);
      } on TimeoutException {
        throw OSError('$command timed out');
      }
    }
    final process = await Process.start(command, args);
    final stdoutFuture = utf8.decoder.bind(process.stdout).join();
    final stderrFuture = utf8.decoder.bind(process.stderr).join();
    try {
      final code = await process.exitCode.timeout(_timeout);
      final out = await stdoutFuture.timeout(_timeout);
      final err = await stderrFuture.timeout(_timeout);
      return ProcessResult(process.pid, code, out, err);
    } on TimeoutException {
      process.kill(ProcessSignal.sigkill);
      unawaited(stdoutFuture.catchError((Object _) => ''));
      unawaited(stderrFuture.catchError((Object _) => ''));
      unawaited(process.exitCode.catchError((Object _) => -1));
      throw OSError('$command timed out');
    }
  }

  Future<String> _out(String command, List<String> args) async {
    final result = await _runBounded(command, args);
    if (result.exitCode != 0) throw OSError('$command failed');
    return (result.stdout as String).trim();
  }

  Future<Map<String, String>> _readGnome() async => {
    for (final (schema, key) in _gnome)
      '$schema $key': await _out('gsettings', ['get', schema, key]),
  };

  Future<Map<String, String>> _readKde() async => {
    for (final key in _kde)
      key: await _out('kreadconfig$_kdeVersion', [
        '--file',
        'kioslaverc',
        '--group',
        'Proxy Settings',
        '--key',
        key,
      ]),
  };

  // gsettings prints and accepts GVariant text, so values go back unparsed.
  @override
  Future<ProxySettings> read() async => {
    'gnome': await _readGnome(),
    if (_plasma) 'kde': await _readKde(),
  };

  static const _gnomeModeKey = 'org.gnome.system.proxy mode';
  static const _kdeModeKey = 'ProxyType';

  // Write host/port/ignore keys before flipping mode/ProxyType so a mid-write
  // interruption never clears the mode while leaving Elarni's host/port behind.
  static Iterable<MapEntry<String, String>> _orderedEntries(
    Map<String, String> values,
    String modeKey,
  ) sync* {
    for (final entry in values.entries) {
      if (entry.key != modeKey) yield entry;
    }
    if (values.containsKey(modeKey)) {
      yield MapEntry(modeKey, values[modeKey]!);
    }
  }

  Future<void> _gnomeWriteKey(String key, String value) {
    final [schema, name] = key.split(' ');
    return _out('gsettings', ['set', schema, name, value]);
  }

  Future<void> _gnomeWrite(Map<String, String> values) async {
    for (final MapEntry(:key, :value) in _orderedEntries(
      values,
      _gnomeModeKey,
    )) {
      await _gnomeWriteKey(key, value);
    }
  }

  Future<void> _kdeWriteKey(String key, String value) =>
      _out('kwriteconfig$_kdeVersion', [
        '--file',
        'kioslaverc',
        '--group',
        'Proxy Settings',
        '--key',
        key,
        value,
      ]);

  Future<void> _kdeReload() => _out('dbus-send', [
    '--type=signal',
    '/KIO/Scheduler',
    'org.kde.KIO.Scheduler.reparseSlaveConfiguration',
    'string:',
  ]);

  Future<void> _kdeWrite(Map<String, String> values) async {
    for (final MapEntry(:key, :value) in _orderedEntries(
      values,
      _kdeModeKey,
    )) {
      await _kdeWriteKey(key, value);
    }
    // KIO apps reread kioslaverc only when told.
    await _kdeReload();
  }

  // Written in this order, and printed back by gsettings and kreadconfig as
  // they are written.
  //
  // GNOME's own resolver, Chromium and Firefox take a name for itself and, with
  // the star, what is under it. KIO takes whatever ends with an entry.
  static Map<String, String> _gnomePoint(int port, List<String> direct) => {
    'org.gnome.system.proxy.http host': "'127.0.0.1'",
    'org.gnome.system.proxy.http port': '$port',
    'org.gnome.system.proxy.https host': "'127.0.0.1'",
    'org.gnome.system.proxy.https port': '$port',
    // A SOCKS entry would take every other protocol.
    'org.gnome.system.proxy.socks host': "''",
    'org.gnome.system.proxy.socks port': '0',
    'org.gnome.system.proxy ignore-hosts':
        '[${[
          ..._bypass,
          for (final name in direct) ...[name, '*.$name'],
        ].map((host) => "'$host'").join(', ')}]',
    'org.gnome.system.proxy mode': "'manual'",
  };

  static Map<String, String> _kdePoint(int port, List<String> direct) => {
    'httpProxy': 'http://127.0.0.1:$port',
    'httpsProxy': 'http://127.0.0.1:$port',
    'socksProxy': '',
    'NoProxyFor': [
      ..._bypass,
      for (final name in direct) ...[name, '.$name'],
    ].join(','),
    'ProxyType': '1',
  };

  @override
  Future<void> point(int port, List<String> direct) async {
    await _gnomeWrite(_gnomePoint(port, direct));
    if (_plasma) await _kdeWrite(_kdePoint(port, direct));
  }

  @override
  Future<void> write(ProxySettings settings) async {
    Object? failure;
    if (settings['gnome'] case final Map gnome) {
      try {
        await _gnomeWrite(gnome.cast());
      } on Object catch (error) {
        failure ??= error;
      }
    }
    if (settings['kde'] case final Map kde when _plasma) {
      try {
        await _kdeWrite(kde.cast());
      } on Object catch (error) {
        failure ??= error;
      }
    }
    if (failure != null) throw failure;
  }

  static bool _gnomePointsAt(Object? values, int port) =>
      values is Map &&
      values['org.gnome.system.proxy mode'] == "'manual'" &&
      values['org.gnome.system.proxy.http host'] == "'127.0.0.1'" &&
      values['org.gnome.system.proxy.http port'] == '$port';

  static bool _kdePointsAt(Object? values, int port) =>
      values is Map &&
      values['ProxyType'] == '1' &&
      values['httpProxy'] == 'http://127.0.0.1:$port';

  /// Restores GNOME and (on Plasma) KDE independently while persisting
  /// remaining per-backend keys and KDE reload work via [persist]. Returns null
  /// only when every backend has finished restoring (including reload) or was
  /// verified to be overridden by the user; otherwise persists the remaining
  /// work and returns the error so the backup is kept for retry.
  Future<Object?> restoreWithProgress(
    int port,
    ProxySettings previous, {
    Map<String, Object?>? pending,
    required Future<void> Function(Map<String, Object?> state) persist,
  }) async {
    Object? failure;
    final state = <String, Object?>{};
    final initializedNow = pending == null;
    if (pending != null) {
      for (final MapEntry(:key, :value) in pending.entries) {
        if (value is! Map) continue;
        final copy = <String, Object?>{};
        if (value['check'] == true) copy['check'] = true;
        if (value['keys'] case final Map rawKeys) {
          copy['keys'] = {
            for (final MapEntry(key: k, value: v) in rawKeys.entries)
              if (k is String && v is String) k: v,
          };
        }
        if (value['reload'] == true) copy['reload'] = true;
        if (copy.isNotEmpty) state[key] = copy;
      }
    } else {
      if (previous['gnome'] case final Map gnome) {
        try {
          if (_gnomePointsAt(await _readGnome(), port)) {
            state['gnome'] = <String, Object?>{
              'keys': Map<String, String>.from(gnome),
            };
          }
        } on Object catch (error) {
          failure ??= error;
          state['gnome'] = <String, Object?>{'check': true};
        }
      }
      if (previous['kde'] case final Map kde when _plasma) {
        try {
          if (_kdePointsAt(await _readKde(), port)) {
            state['kde'] = <String, Object?>{
              'keys': Map<String, String>.from(kde),
              'reload': true,
            };
          }
        } on Object catch (error) {
          failure ??= error;
          state['kde'] = <String, Object?>{'check': true};
        }
      }
      if (state.isEmpty) return failure;
      // Persist the pending plan before mutating any desktop key so a crash or
      // partial failure never causes a retry to misclassify partial writes as
      // a user override.
      await persist(state);
    }

    if (state['gnome'] case final Map rawGnome) {
      final entry = Map<String, Object?>.from(rawGnome);
      if (!initializedNow && entry['check'] == true && previous['gnome'] is Map) {
        try {
          if (_gnomePointsAt(await _readGnome(), port)) {
            entry
              ..remove('check')
              ..['keys'] = Map<String, String>.from(previous['gnome']! as Map);
            state['gnome'] = entry;
            await persist(state);
          } else {
            state.remove('gnome');
          }
        } on Object catch (error) {
          failure ??= error;
          state['gnome'] = entry;
        }
      }
      if (state['gnome'] case final Map active when active['keys'] is Map) {
        final keys = Map<String, String>.from(active['keys']! as Map);
        for (final MapEntry(:key, :value) in _orderedEntries(
          keys,
          _gnomeModeKey,
        ).toList()) {
          try {
            await _gnomeWriteKey(key, value);
            keys.remove(key);
          } on Object catch (error) {
            failure ??= error;
            break;
          }
        }
        if (keys.isEmpty) {
          state.remove('gnome');
        } else {
          state['gnome'] = <String, Object?>{'keys': keys};
        }
      }
    }

    if (!_plasma) {
      state.remove('kde');
    } else if (state['kde'] case final Map rawKde) {
      final entry = Map<String, Object?>.from(rawKde);
      if (!initializedNow && entry['check'] == true && previous['kde'] is Map) {
        try {
          if (_kdePointsAt(await _readKde(), port)) {
            entry
              ..remove('check')
              ..['keys'] = Map<String, String>.from(previous['kde']! as Map)
              ..['reload'] = true;
            state['kde'] = entry;
            await persist(state);
          } else {
            state.remove('kde');
          }
        } on Object catch (error) {
          failure ??= error;
          state['kde'] = entry;
        }
      }
      if (state['kde'] case final Map active when active['check'] != true) {
        final keys = active['keys'] is Map
            ? Map<String, String>.from(active['keys']! as Map)
            : <String, String>{};
        var reload = active['reload'] == true;
        var keyFailed = false;
        for (final MapEntry(:key, :value) in _orderedEntries(
          keys,
          _kdeModeKey,
        ).toList()) {
          try {
            await _kdeWriteKey(key, value);
            keys.remove(key);
          } on Object catch (error) {
            failure ??= error;
            keyFailed = true;
            break;
          }
        }
        if (!keyFailed && keys.isEmpty && reload) {
          try {
            await _kdeReload();
            reload = false;
          } on Object catch (error) {
            failure ??= error;
          }
        }
        if (keys.isEmpty && !reload) {
          state.remove('kde');
        } else {
          state['kde'] = <String, Object?>{'keys': keys, 'reload': reload};
        }
      }
    }

    if (state.isEmpty && failure == null) return null;
    if (state.isNotEmpty) {
      await persist(state);
    }
    return failure ?? const OSError('system proxy restore incomplete');
  }

  /// Restores GNOME and (on Plasma) KDE independently: each backend is only
  /// overwritten if it still points at [port].
  Future<void> restoreIfPointingAt(int port, ProxySettings previous) async {
    final failure = await restoreWithProgress(
      port,
      previous,
      persist: (_) async {},
    );
    if (failure != null) throw failure;
  }

  @override
  bool pointsAt(ProxySettings settings, int port) =>
      _gnomePointsAt(settings['gnome'], port) ||
      (_plasma && _kdePointsAt(settings['kde'], port));

  // read takes only the keys that point writes, so each of them counts.
  @override
  bool matchesPoint(ProxySettings settings, int port, List<String> direct) {
    bool same(Object? values, Map<String, String> pointed) =>
        values is Map &&
        pointed.entries.every((entry) => values[entry.key] == entry.value);
    return same(settings['gnome'], _gnomePoint(port, direct)) &&
        (!_plasma || same(settings['kde'], _kdePoint(port, direct)));
  }
}
