/// Another VPN that is up on this machine, as the core reports it: the name
/// its user knows it by, and whether its routes take all traffic.
typedef OtherVPN = ({String name, bool full});

/// The other VPNs in the core's answer to `otherVPNs`.
List<OtherVPN> otherVPNsFrom(Map<String, Object?> answer) => [
  if (answer['vpns'] case final List<Object?> vpns)
    for (final vpn in vpns)
      if (vpn case {
        'name': final String name,
        'full': final bool full,
      } when name.isNotEmpty)
        (name: name, full: full),
];

/// The notice code for other VPNs that cannot work beside a connection in VPN
/// mode, or null when they can. The kill switch blocks whatever leaves through
/// another VPN's adapter, and two VPNs cannot both take all traffic.
String? otherVPNNotice(List<OtherVPN> vpns, {required bool killSwitch}) {
  if (vpns.isEmpty) return null;
  if (killSwitch) return 'other_vpn_blocked:${vpns.first.name}';
  for (final vpn in vpns)
    if (vpn.full) return 'other_vpn_full_tunnel:${vpn.name}';
  return null;
}

/// Looks for another VPN that cannot work beside the connection, at its start
/// and then every [every] seconds, and tells once while the cause lasts: the
/// same notice comes again only after a check found the cause gone.
class OtherVPNWatch {
  OtherVPNWatch(this._read, {double every = 30}) : _every = every;

  final Future<List<OtherVPN>> Function() _read;
  final double _every;
  double? _next;
  String? _told;
  bool _busy = false;
  int _connection = 0;

  /// When the next check is due (seconds on the caller's clock), or null when due at once.
  double? get nextCheck => _next;

  /// The notice that is due at [now] (seconds on the caller's clock), or null.
  /// Called while the connection is up in VPN mode.
  Future<String?> check(double now, {required bool killSwitch}) async {
    if (_busy || _next != null && now < _next!) return null;
    _busy = true;
    _next = now + _every;
    final connection = _connection;
    try {
      final vpns = await _read();
      if (connection != _connection) return null;
      final code = otherVPNNotice(vpns, killSwitch: killSwitch);
      if (code == _told) return null;
      return _told = code;
    } on Object {
      // A core that cannot answer says nothing about other VPNs.
      return null;
    } finally {
      _busy = false;
    }
  }

  /// The connection is down: the next one is checked as it comes up. What was
  /// told stays told, so reconnecting does not repeat it.
  void rest() {
    if (_next == null) return;
    _next = null;
    _connection++;
  }
}
