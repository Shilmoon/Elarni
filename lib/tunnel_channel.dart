import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'platform_services.dart';
import 'routing_explain.dart';
import 'routing_policy.dart';
import 'update_check.dart' show UpdateAsset;

/// Connection recording exists only in builds made with
/// `--dart-define=ELARNI_RECORDING=true`; release builds compile it out.
const recordingBuild = bool.fromEnvironment('ELARNI_RECORDING');

enum ConnectionAction {
  connect,
  disconnect,
  toggle,
  status;

  static ConnectionAction? decode(Map<String, Object?> reply) {
    final version = reply['schemaVersion'];
    if (version is! int || version != 1) {
      throw const FormatException('Unsupported link action schema version.');
    }
    return switch (reply['kind']) {
      'nonCommand' => reply['action'] == null
          ? null
          : throw const FormatException('Unexpected action for nonCommand link.'),
      'action' => switch (reply['action']) {
        'connect' => connect,
        'disconnect' => disconnect,
        'toggle' => toggle,
        'status' => status,
        _ => throw const FormatException('Unknown link action.'),
      },
      _ => throw const FormatException('Invalid link action kind.'),
    };
  }
}

enum AutomationSelectionPolicy { fixed, lowestLatency, orderedFallback }

final class AutomationTarget {
  const AutomationTarget({
    required this.id,
    required this.url,
    required this.expectedStatus,
    required this.expectedBody,
  });
  final String id;
  final String url;
  final int expectedStatus;
  final String expectedBody;

  Map<String, Object?> toMap() => {
    'id': id,
    'url': url,
    'expectedStatus': expectedStatus,
    'expectedBody': expectedBody,
  };
}

final class AutomationConfiguration {
  const AutomationConfiguration({
    required this.enabled,
    required this.policy,
    required this.subscriptionId,
    required this.nodeIds,
    required this.targets,
    this.russianEntryNodeIds = const [],
  });
  final bool enabled;
  final AutomationSelectionPolicy policy;
  final String subscriptionId;
  final List<String> nodeIds;
  final List<AutomationTarget> targets;

  /// Allowed servers labelled as entering through Russia, tried first while
  /// only they get through.
  final List<String> russianEntryNodeIds;

  Map<String, Object?> toMap() => {
    'schemaVersion': 1,
    'enabled': enabled,
    'policy': policy.name,
    'subscriptionID': subscriptionId,
    'nodeIDs': nodeIds,
    'russianEntryNodeIDs': russianEntryNodeIds,
    'targets': targets.map((target) => target.toMap()).toList(),
  };
}

enum TunnelState {
  disconnected,
  preparing,
  prepared,
  connecting,
  connected,
  disconnecting,
  reasserting,
  reconnecting,
  invalid,
  failed,
}

/// A subscription a backup left out, by name: its provider forbids backups
/// (`sharing_disabled`), or it was never updated, so whether its provider
/// allows them is unknown (`sharing_refresh_required`).
typedef BackupExclusion = ({String name, String reason});

abstract interface class TunnelControl implements RoutingExplain {
  void setImportListener(void Function(String? error)? listener);

  /// The platform says its connection status changed.
  void setStateListener(void Function()? listener);
  Future<SubscriptionSnapshot> setNodeFavorite(String nodeId, bool favorite);

  /// An empty name restores the provider's.
  Future<SubscriptionSnapshot> renameNode(String nodeId, String name);

  /// Refused for the selected server and a subscription's last one.
  Future<SubscriptionSnapshot> deleteNode(String nodeId);

  /// [deleteNode] for each server, all or none.
  Future<SubscriptionSnapshot> deleteNodes(List<String> nodeIds);
  Future<SubscriptionSnapshot> showNode(String nodeId);

  /// The X-HWID this subscription's provider gets.
  Future<String> subscriptionDeviceID(String id);

  /// What a 3x-ui subscription's account page says now (`enabled`, `online`,
  /// `lastOnline`, `usage`), asked live and never stored; null when the
  /// provider has no such page or its answer needs the user's approval.
  Future<Map<String, Object?>?> subscriptionAccountInfo(String id);

  /// How many running programs each per-app rule matches, and why a rule may
  /// match nothing (desktop only).
  /// Checks per-app rules; [apps] are the app list's rules, and the answer
  /// tells which of them a saved rule already is.
  Future<ProcessRuleChecks> checkProcessRules(
    List<String> rules, {
    List<String> apps = const [],
  });

  /// What the selected server sends Direct under the saved settings and its
  /// subscription's routing ([decodeDirectSources]); null when not known. Only
  /// macOS answers: elsewhere the kill switch does not drop Direct traffic.
  Future<List<DirectSource>?> directSources();

  /// Gives this subscription a new device ID; the others keep theirs.
  Future<SubscriptionSnapshot> resetSubscriptionDeviceID(String id);
  Future<Map<String, Object?>> configureAutomation(
    AutomationConfiguration configuration,
  );
  Future<Map<String, Object?>> automationStatus();
  Future<TunnelSettings> tunnelSettings();
  Future<TunnelSettings> updateTunnelSettings(TunnelSettings settings);
  Future<TunnelSettings> updateInboundCredentials(
    String username,
    String password,
  );

  /// The saved SOCKS/HTTP login (username, password), or empty without one.
  Future<Map<String, String>> inboundCredentials();
  Future<SubscriptionSnapshot> subscriptions();
  Future<SubscriptionOperationResult> addSubscription(String url);
  Future<SubscriptionOperationResult> refreshSubscription(
    String id, {
    String? challenge,
    String? format,
  });
  Future<void> openProviderLink(String id, String action);
  Future<void> openTelegramProxy(String id);

  /// Opens the https release page an update feed named.
  Future<void> openUpdateLink(String url);

  /// Reads the https update feed [url] through the core and compares it
  /// against the running build and an optional [held] version:
  /// `{'version', 'url', 'newer', 'newerThanHeld', 'assets'?: [{name, url}]}`.
  Future<Map<String, Object?>> checkUpdate(String url, {String? held});

  /// Desktop core only (Windows and Linux): how this install replaces itself,
  /// `{'kind': 'msi'|'deb'|'appimage'|'', 'silent': bool, 'ready'?: version,
  /// 'failed'?: version}`. An empty kind cannot replace itself.
  Future<Map<String, Object?>> updateStatus();

  /// Desktop core only: downloads a release's files and verifies its
  /// signature, checksum and version, `{'version', 'name', 'silent'}`, or
  /// `{'refused': code}` when the core permanently refuses the release.
  Future<Map<String, Object?>> downloadUpdate(List<UpdateAsset> assets);

  /// Desktop core only: deletes any staged update package and failed-install
  /// marker from the update cache directory.
  Future<void> discardUpdate();

  /// Desktop core only: installs the verified download. Windows answers
  /// `{'exit': true}`: a helper installs once this app exits and, with
  /// [relaunch], starts it again. Linux answers `{'restart': true}`: the new
  /// build runs once the app starts again.
  Future<Map<String, Object?>> installUpdate({required bool relaunch});

  /// Desktop core only: returns the active local tunnel listener proxy URL
  /// (e.g. `socks5://127.0.0.1:<port>`) while connected, or null when idle.
  Future<String?> fetchProxy();

  /// Desktop core only: atomically reserves an idle tunnel slot for a silent
  /// startup update so a concurrent Connect cannot race installer handoff.
  Future<bool> reserveIdleUpdate();

  /// Desktop core only: releases a reservation from [reserveIdleUpdate].
  Future<void> releaseIdleUpdate();

  /// Desktop core only: the Wi-Fi network this computer has joined, read now,
  /// `{'name': String?, 'denied': bool}`. The name is null off Wi-Fi and when
  /// the system keeps it from Elarni (`denied`).
  Future<Map<String, Object?>> currentWiFi();
  Future<Map<String, Object?>> shareClient(
    String id, {
    bool subscription = false,
  });

  /// [text] as a QR code: `{'png': base64}`, without it when it is too long.
  Future<Map<String, Object?>> qrCode(String text);

  /// New server: the text an import adds as exactly one server, made from the
  /// form's [fields] or taken from its advanced [text]; otherwise the `field`
  /// that keeps it from being one ("config" for the advanced text, "server"
  /// when the fields make no usable server). Stores and fetches nothing.
  Future<({String? text, String? field})> composeServer({
    Map<String, Object?>? fields,
    String? text,
  });

  /// The share links of [nodeIds] in a local group, one per line in group
  /// order. A server without one is refused as `no_share_link`, with its name
  /// as the details.
  Future<String> shareLinks(String subscriptionId, List<String> nodeIds);

  /// The server's stored Xray JSON; refused where its provider hides it.
  Future<String> nodeConfig(String nodeId);

  /// The edit must still parse as one Xray server.
  Future<SubscriptionSnapshot> updateNodeConfig(String nodeId, String content);
  Future<SubscriptionOperationResult> importClientProfiles({
    String source = 'text',
    String? content,
  });
  Future<SubscriptionOperationResult> setNodeIPPreference(
    String nodeID,
    String? preference,
  );
  Future<SubscriptionOperationResult> selectProfileGroup(
    String nodeID,
    String group,
    String choice,
  );
  Future<SubscriptionSnapshot> renameSubscription(String id, String? name);
  Future<SubscriptionSnapshot> updateSubscriptionFetchOptions(
    String id,
    Map<String, Object?> options,
  );

  /// Saves an encrypted backup and returns the subscriptions it left out.
  Future<List<BackupExclusion>> exportCatalogBackup(String password);
  Future<SubscriptionSnapshot> restoreCatalogBackup(String password);

  /// Windows, Linux and macOS: why the saved catalog could not be loaded,
  /// `{'code': String?, 'resettable': bool}`; the code is null once it
  /// loads. Asking starts no load.
  Future<Map<String, Object?>> storageStatus();

  /// Windows, Linux and macOS: sets a catalog that cannot be read again
  /// aside in its folder and starts with an empty one, `{'setAside': bool,
  /// 'name': String?, 'state': String}`. Refused (`busy`) unless
  /// [storageStatus] says it is resettable.
  Future<Map<String, Object?>> resetStorage();
  Future<void> repairTunnel();
  Future<SubscriptionSnapshot> deleteSubscription(String id);
  Future<NodeSelectionResult> selectNode(String id);
  Future<RoutingSnapshot> routingProfiles();
  Future<RoutingSnapshot> importRouting(String content);

  /// New profile: saves [content] as one more local profile, under a free
  /// name when another has its name, and never replaces or assigns one.
  /// [RoutingSnapshot.createdId] names it.
  Future<RoutingSnapshot> createRoutingProfile(String content);
  Future<RoutingSnapshot> updateRoutingProfile(String id, String content);
  Future<RoutingSnapshot> duplicateRoutingProfile(String id);
  Future<RoutingSnapshot> deleteRoutingProfile(String id);
  Future<RoutingSnapshot> resetRoutingProfile(String id);
  Future<RoutingSnapshot> setRoutingProfileEnabled(String id, bool enabled);
  Future<RoutingSnapshot> assignRoutingProfile(
    String subscriptionId,
    String? profileId, {
    bool enable = false,
  });
  Future<RoutingSnapshot> refreshRoutingGeofiles(String id, {String? file});

  /// Downloads a routing profile's managed domain lists again, or only
  /// [sourceId]; a failed download keeps the list's last good copy.
  Future<RoutingSnapshot> refreshManagedLists(String id, {String? sourceId});
  Future<String> connect();
  Future<String> disconnect();
  Future<String> state();

  /// Whether the connected server passes traffic, as of the last [state]:
  /// ok, noTraffic, stalled (transfers cut off), exhausted (group retrying), or null
  /// when not checked yet.
  String? get liveness;
  Future<PingResult> pingNode(
    String nodeId, {
    required String protocol,
    required String method,
    required String mode,
    required int timeout,
    required String url,
    int expectedStatus = 204,
    String expectedBody = '',

    /// Reads Cloudflare's /cdn-cgi/trace at [url] to name the server's exit.
    bool trace = false,
  });
  Future<Map<String, Object?>> runtimeMetrics();

  /// The core log's redacted lines after seq [after], oldest first, with the
  /// current level: `{'level': String, 'entries': [{seq, time, level, text}]}`.
  Future<Map<String, Object?>> readLogs({int after = 0});

  /// The running core's recent connections that changed after seq [after] of
  /// list [epoch], oldest change first; for another epoch, the whole list.
  Future<RecentConnections> readConnections({int epoch = 0, int after = 0});

  /// Saves exported log text where the user chooses.
  Future<void> saveLogs(String text);

  /// Saves [bytes] where the user chooses, a file of [kind] (text, png or
  /// json); false when the user cancels the save panel.
  Future<bool> saveFile(String kind, Uint8List bytes);
  Future<Map<String, Object?>> systemInfo();
  Future<Map<String, Object?>> routeTable();

  /// Registers or removes the start at login. With [hidden] the login entry
  /// starts the app hidden in the tray (the menu bar on macOS); Windows and Linux
  /// write it into the login entry, macOS keeps it beside its login item. All
  /// report it back as `launchHidden`.
  Future<Map<String, Object?>> setLaunchAtLogin(
    bool enabled, {
    bool hidden = false,
  });

  /// Windows and Linux: lets this account connect System-wide VPN through the
  /// Elarni VPN service, without a consent prompt each app session; changing it
  /// asks once. Linux offers it only where systemInfo reports
  /// `vpnServiceSupported`. Returns `{'vpnService': bool}`.
  Future<Map<String, Object?>> setVPNService(bool enabled);
  Future<Map<String, Object?>> exportEvidence({
    List<String> issueCodes = const [],
  });

  /// Notes the moment the user saw a problem in the connection recording.
  Future<void> markRecording();

  /// Saves the connection recording as a ZIP the user picks a place for.
  Future<void> exportRecording();
}

/// Policy-routing and shared-group control surface implemented by desktop
/// backends supporting Catalog v2 (Plan §§3.1, 3.3, 3.5, 4.7 PR 34A).
abstract interface class RoutingPolicyControl {
  Future<({int revision, List<PolicyGroup> groups})> policyGroups();

  Future<({int revision, PolicyGroup group, List<PolicyGroup> groups})>
  createPolicyGroup({
    required String name,
    required String strategy,
    required List<PolicyGroupMember> members,
    String? selectedMemberId,
    int? expectedRevision,
  });

  Future<({int revision, PolicyGroup group, List<PolicyGroup> groups})>
  updatePolicyGroup(
    String id, {
    String? name,
    String? strategy,
    List<PolicyGroupMember>? members,
    String? selectedMemberId,
    bool clearSelectedMember = false,
    int? expectedRevision,
  });

  Future<
    ({int revision, Map<String, Object?> impact, List<PolicyGroup> groups})
  >
  deletePolicyGroup(
    String id, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  });

  Future<
    ({
      int revision,
      PolicyGroup group,
      List<PolicyGroup> groups,
      LivePolicyGroupsSnapshot? live,
    })
  >
  selectPolicyMember(
    String id,
    String memberId, {
    int? expectedRevision,
    int? expectedLiveRevision,
    String? session,
    int? expectedGroupGeneration,
    String? requestId,
  });

  Future<LivePolicyGroupsSnapshot> policyGroupStatus();

  Future<LivePolicyGroupsSnapshot> checkPolicyGroup(
    String id, {
    required String session,
    required int expectedRevision,
    required int expectedGroupGeneration,
  });

  Future<({String id, int revision, RoutingPolicy? policy})> routingPolicy(
    String id,
  );

  Future<Map<String, Object?>> validateRoutingPolicy(
    String id,
    RoutingPolicy policy,
  );

  Future<Map<String, Object?>> updateRoutingPolicy(
    String id,
    RoutingPolicy policy, {
    int? expectedRevision,
  });

  Future<Map<String, Object?>> routingPolicyImpact(
    Map<String, Object?> mutation,
  );

  Future<Map<String, Object?>> routingPolicyBatchImpact(
    List<Map<String, Object?>> mutations,
  );

  Future<Map<String, Object?>> exportRoutingProfile(
    String id, {
    String mode = 'preview',
    String format = 'json',
    bool acceptLoss = false,
    bool allowManagedSnapshot = false,
  });

  Future<Map<String, Object?>> policyRepairState();

  Future<Map<String, Object?>> confirmRoutingTarget(
    List<Map<String, Object?>> confirmations, {
    int? expectedRevision,
  });

  Future<Map<String, Object?>> resetRoutingProfilePreview(String id);

  Future<SubscriptionSnapshot> deleteNodeWithPolicy(
    String nodeId, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  });

  Future<SubscriptionSnapshot> deleteNodesWithPolicy(
    List<String> nodeIds, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  });

  Future<SubscriptionSnapshot> deleteSubscriptionWithPolicy(
    String id, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  });

  Future<RoutingSnapshot> updateRoutingProfileWithPolicy(
    String id,
    String content, {
    RoutingPolicy? policy,
    int? expectedRevision,
    bool overwritePolicy = false,
    bool discardPolicy = false,
  });

  Future<RoutingSnapshot> createRoutingProfileWithPolicy(
    String content, {
    RoutingPolicy? policy,
    int? expectedRevision,
  });
}

final class NativeTunnelControl
    implements TunnelControl, RoutingPolicyControl, PolicyRoutingExplain {
  NativeTunnelControl({
    Future<Map<String, Object?>> Function(String, Map<String, Object?>?)?
    invoke,
    void Function(void Function(String?)?)? importListener,
    void Function(void Function()?)? stateListener,
    bool? macOS,
  }) : _invoke = invoke,
       _importListener = importListener,
       _stateListenerRegistrar = stateListener,
       _macOS = macOS ?? Platform.isMacOS;

  final bool _macOS;
  final void Function(void Function(String?)?)? _importListener;
  final void Function(void Function()?)? _stateListenerRegistrar;
  void Function()? _stateListener;
  bool? _policySupported;

  @override
  Future<SubscriptionSnapshot> setNodeFavorite(
    String nodeId,
    bool favorite,
  ) async => SubscriptionSnapshot.fromMap(
    await _mapResult('setNodeFavorite', {
      'nodeId': nodeId,
      'favorite': favorite,
    }),
  );

  @override
  Future<SubscriptionSnapshot> renameNode(String nodeId, String name) async =>
      SubscriptionSnapshot.fromMap(
        await _mapResult('renameNode', {'nodeId': nodeId, 'name': name}),
      );

  @override
  Future<SubscriptionSnapshot> deleteNode(String nodeId) async =>
      SubscriptionSnapshot.fromMap(
        await _mapResult('deleteNode', {'nodeId': nodeId}),
      );

  @override
  Future<SubscriptionSnapshot> deleteNodes(List<String> nodeIds) async =>
      SubscriptionSnapshot.fromMap(
        await _mapResult('deleteNodes', {'nodeIds': nodeIds}),
      );

  @override
  Future<SubscriptionSnapshot> showNode(String nodeId) async =>
      SubscriptionSnapshot.fromMap(
        await _mapResult('showNode', {'nodeId': nodeId}),
      );

  @override
  Future<ProcessRuleChecks> checkProcessRules(
    List<String> rules, {
    List<String> apps = const [],
  }) async => ProcessRuleChecks.fromMap(
    await _mapResult('checkProcessRules', {'rules': rules, 'apps': apps}),
  );

  @override
  Future<String> subscriptionDeviceID(String id) async =>
      (await _mapResult('subscriptionDeviceID', {'id': id}))['deviceId']!
          as String;

  @override
  Future<Map<String, Object?>?> subscriptionAccountInfo(String id) async {
    final info = (await _mapResult('subscriptionAccountInfo', {
      'id': id,
    }))['info'];
    return info is Map ? info.cast<String, Object?>() : null;
  }

  @override
  Future<SubscriptionSnapshot> resetSubscriptionDeviceID(String id) async =>
      SubscriptionSnapshot.fromMap(
        await _mapResult('resetSubscriptionDeviceID', {'id': id}),
      );

  final Future<Map<String, Object?>> Function(String, Map<String, Object?>?)?
  _invoke;
  static const MethodChannel _channel = MethodChannel('com.elarni/tunnel');

  @override
  void setStateListener(void Function()? listener) {
    if (_stateListenerRegistrar != null) {
      _stateListenerRegistrar(listener);
      return;
    }
    _stateListener = listener;
  }

  @override
  void setImportListener(void Function(String? error)? listener) {
    if (_importListener != null) {
      _importListener(listener);
      return;
    }
    _channel.setMethodCallHandler(
      listener == null
          ? null
          : (call) async {
              if (call.method == 'subscriptionsChanged') {
                listener((call.arguments as Map?)?['error'] as String?);
              } else if (call.method == 'stateChanged') {
                _stateListener?.call();
              }
            },
    );
  }

  @override
  Future<Map<String, Object?>> configureAutomation(
    AutomationConfiguration configuration,
  ) => _mapResult('configureAutomation', configuration.toMap());

  @override
  Future<Map<String, Object?>> automationStatus() =>
      _mapResult('automationStatus');

  @override
  Future<TunnelSettings> updateInboundCredentials(
    String username,
    String password,
  ) async => TunnelSettings.fromMap(
    await _mapResult('updateInboundCredentials', <String, Object?>{
      'username': username,
      'password': password,
    }),
  );

  @override
  Future<Map<String, String>> inboundCredentials() async => {
    for (final MapEntry(:key, :value) in (await _mapResult(
      'inboundCredentials',
    )).entries)
      if (value is String) key: value,
  };

  @override
  Future<List<BackupExclusion>> exportCatalogBackup(String password) async => [
    for (final item
        in (await _mapResult('exportCatalogBackup', {
                  'password': password,
                }))['excluded']
                as List? ??
            const [])
      if (item case {'name': final String name, 'reason': final String reason})
        (name: name, reason: reason),
  ];

  @override
  Future<SubscriptionSnapshot> restoreCatalogBackup(String password) async =>
      SubscriptionSnapshot.fromMap(
        await _mapResult('restoreCatalogBackup', {'password': password}),
      );

  @override
  Future<Map<String, Object?>> storageStatus() =>
      _mapResult('storageStatus', <String, Object?>{});

  @override
  Future<Map<String, Object?>> resetStorage() =>
      _mapResult('resetStorage', <String, Object?>{});

  @override
  Future<void> repairTunnel() async {
    await _mapResult('repairTunnel', {});
  }

  @override
  Future<Map<String, Object?>> systemInfo() => _mapResult('systemInfo');

  @override
  Future<Map<String, Object?>> routeTable() => _mapResult('routeTable');

  @override
  Future<Map<String, Object?>> setLaunchAtLogin(
    bool enabled, {
    bool hidden = false,
  }) => _mapResult('setLaunchAtLogin', <String, Object?>{
    'enabled': enabled,
    'hidden': hidden,
  });

  @override
  Future<Map<String, Object?>> setVPNService(bool enabled) =>
      _mapResult('setVPNService', <String, Object?>{'enabled': enabled});

  @override
  Future<SubscriptionSnapshot> subscriptions() async =>
      SubscriptionSnapshot.fromMap(await _mapResult('subscriptions'));

  @override
  Future<SubscriptionOperationResult> addSubscription(String url) async {
    if (url.isEmpty || url.length > 16 * 1024) {
      throw const FormatException('Subscription URL is invalid.');
    }
    return SubscriptionOperationResult.fromMap(
      await _mapResult('addSubscription', <String, Object?>{'url': url}),
    );
  }

  @override
  Future<SubscriptionOperationResult> refreshSubscription(
    String id, {
    String? challenge,
    String? format,
  }) async => SubscriptionOperationResult.fromMap(
    await _mapResult('refreshSubscription', <String, Object?>{
      'id': id,
      'challenge': ?challenge,
      'format': ?format,
    }),
  );

  @override
  Future<void> openProviderLink(String id, String action) async {
    await _mapResult('openProviderLink', <String, Object?>{
      'id': id,
      'action': action,
    });
  }

  @override
  Future<void> openTelegramProxy(String id) async {
    await _mapResult('openTelegramProxy', <String, Object?>{'id': id});
  }

  @override
  Future<void> openUpdateLink(String url) async {
    await _mapResult('openUpdateLink', <String, Object?>{'url': url});
  }

  @override
  Future<Map<String, Object?>> checkUpdate(String url, {String? held}) =>
      _mapResult('checkUpdate', <String, Object?>{
        'url': url,
        if (held != null && held.isNotEmpty) 'held': held,
      });

  @override
  Future<Map<String, Object?>> updateStatus() =>
      _mapResult('updateStatus', <String, Object?>{});

  @override
  Future<Map<String, Object?>> downloadUpdate(List<UpdateAsset> assets) =>
      _mapResult('downloadUpdate', <String, Object?>{
        'assets': [
          for (final asset in assets) {'name': asset.name, 'url': asset.url},
        ],
      });

  @override
  Future<void> discardUpdate() async {
    await _mapResult('discardUpdate', <String, Object?>{});
  }

  @override
  Future<Map<String, Object?>> installUpdate({required bool relaunch}) =>
      _mapResult('installUpdate', <String, Object?>{'relaunch': relaunch});

  @override
  Future<String?> fetchProxy() async {
    final result = await _mapResult('fetchProxy', <String, Object?>{});
    final proxy = result['proxy'];
    return proxy is String && proxy.isNotEmpty ? proxy : null;
  }

  @override
  Future<bool> reserveIdleUpdate() async =>
      (await _mapResult('reserveIdleUpdate', <String, Object?>{}))['reserved'] ==
      true;

  @override
  Future<void> releaseIdleUpdate() async {
    await _mapResult('releaseIdleUpdate', <String, Object?>{});
  }

  @override
  Future<Map<String, Object?>> currentWiFi() =>
      _mapResult('currentWiFi', <String, Object?>{});

  @override
  Future<Map<String, Object?>> shareClient(
    String id, {
    bool subscription = false,
  }) => _mapResult('shareClient', {'id': id, 'subscription': subscription});

  @override
  Future<Map<String, Object?>> qrCode(String text) =>
      _mapResult('qrCode', {'text': text});

  @override
  Future<({String? text, String? field})> composeServer({
    Map<String, Object?>? fields,
    String? text,
  }) async {
    final value = await _mapResult('composeServer', {
      if (fields != null) 'fields': fields,
      if (text != null) 'text': text,
    });
    return (text: value['text'] as String?, field: value['field'] as String?);
  }

  @override
  Future<String> shareLinks(
    String subscriptionId,
    List<String> nodeIds,
  ) async =>
      (await _mapResult('shareLinks', {
            'subscriptionId': subscriptionId,
            'nodeIds': nodeIds,
          }))['text']!
          as String;

  @override
  Future<String> nodeConfig(String nodeId) async =>
      const JsonEncoder.withIndent(
        '  ',
      ).convert((await _mapResult('nodeConfig', {'id': nodeId}))['config']);

  @override
  Future<SubscriptionSnapshot> updateNodeConfig(
    String nodeId,
    String content,
  ) async => SubscriptionSnapshot.fromMap(
    await _mapResult('updateNodeConfig', {
      'nodeId': nodeId,
      'content': content,
    }),
  );

  @override
  Future<SubscriptionOperationResult> importClientProfiles({
    String source = 'text',
    String? content,
  }) async => SubscriptionOperationResult.fromMap(
    await _mapResult('importClientProfiles', <String, Object?>{
      'source': source,
      'content': ?content,
    }),
  );

  @override
  Future<SubscriptionOperationResult> setNodeIPPreference(
    String nodeID,
    String? preference,
  ) async => SubscriptionOperationResult.fromMap(
    await _mapResult('setNodeIPPreference', <String, Object?>{
      'nodeId': nodeID,
      'preference': preference,
    }),
  );

  @override
  Future<SubscriptionOperationResult> selectProfileGroup(
    String nodeID,
    String group,
    String choice,
  ) async => SubscriptionOperationResult.fromMap(
    await _mapResult('selectProfileGroup', <String, Object?>{
      'nodeId': nodeID,
      'group': group,
      'choice': choice,
    }),
  );

  @override
  Future<SubscriptionSnapshot> renameSubscription(
    String id,
    String? name,
  ) async => SubscriptionSnapshot.fromMap(
    await _mapResult('renameSubscription', <String, Object?>{
      'id': id,
      'name': name,
    }),
  );

  @override
  Future<SubscriptionSnapshot> updateSubscriptionFetchOptions(
    String id,
    Map<String, Object?> options,
  ) async => SubscriptionSnapshot.fromMap(
    await _mapResult('updateSubscriptionFetchOptions', {
      'id': id,
      'options': options,
    }),
  );

  @override
  Future<SubscriptionSnapshot> deleteSubscription(String id) async =>
      SubscriptionSnapshot.fromMap(
        await _mapResult('deleteSubscription', <String, Object?>{'id': id}),
      );

  @override
  Future<NodeSelectionResult> selectNode(String id) async {
    final value = await _mapResult('selectNode', <String, Object?>{'id': id});
    return NodeSelectionResult(
      state: value['state'] as String? ?? 'failed',
      subscriptions: SubscriptionSnapshot.fromMap(
        Map<String, Object?>.from(value['subscriptions']! as Map),
      ),
    );
  }

  @override
  Future<RoutingSnapshot> routingProfiles() async =>
      RoutingSnapshot.fromMap(await _mapResult('routingProfiles'));

  @override
  Future<RoutingSnapshot> importRouting(String content) async {
    if (content.isEmpty || content.length > 4 * 1024 * 1024) {
      throw const FormatException('Routing input is invalid.');
    }
    return RoutingSnapshot.fromMap(
      await _mapResult('importRouting', <String, Object?>{'content': content}),
    );
  }

  @override
  Future<RoutingSnapshot> createRoutingProfile(String content) async {
    if (content.isEmpty || content.length > 4 * 1024 * 1024) {
      throw const FormatException('Routing input is invalid.');
    }
    return RoutingSnapshot.fromMap(
      await _mapResult('createRoutingProfile', <String, Object?>{
        'content': content,
      }),
    );
  }

  @override
  Future<RoutingSnapshot> updateRoutingProfile(
    String id,
    String content,
  ) async => RoutingSnapshot.fromMap(
    await _mapResult('updateRoutingProfile', <String, Object?>{
      'id': id,
      'content': content,
    }),
  );

  @override
  Future<RoutingSnapshot> duplicateRoutingProfile(String id) async =>
      RoutingSnapshot.fromMap(
        await _mapResult('duplicateRoutingProfile', <String, Object?>{
          'id': id,
        }),
      );

  @override
  Future<RoutingSnapshot> deleteRoutingProfile(String id) async =>
      RoutingSnapshot.fromMap(
        await _mapResult('deleteRoutingProfile', <String, Object?>{'id': id}),
      );

  @override
  Future<RoutingSnapshot> resetRoutingProfile(String id) async =>
      RoutingSnapshot.fromMap(
        await _mapResult('resetRoutingProfile', <String, Object?>{'id': id}),
      );

  @override
  Future<RoutingSnapshot> setRoutingProfileEnabled(
    String id,
    bool enabled,
  ) async => RoutingSnapshot.fromMap(
    await _mapResult('setRoutingProfileEnabled', <String, Object?>{
      'id': id,
      'enabled': enabled,
    }),
  );

  @override
  Future<RoutingSnapshot> assignRoutingProfile(
    String subscriptionId,
    String? profileId, {
    bool enable = false,
  }) async => RoutingSnapshot.fromMap(
    await _mapResult('assignRoutingProfile', <String, Object?>{
      'subscriptionId': subscriptionId,
      'profileId': profileId,
      if (enable) 'enable': true,
    }),
  );

  @override
  Future<RoutingSnapshot> refreshRoutingGeofiles(
    String id, {
    String? file,
  }) async => RoutingSnapshot.fromMap(
    await _mapResult('refreshRoutingGeofiles', <String, Object?>{
      'id': id,
      'file': file,
    }),
  );

  @override
  Future<RoutingSnapshot> refreshManagedLists(
    String id, {
    String? sourceId,
  }) async => RoutingSnapshot.fromMap(
    await _mapResult('refreshManagedLists', <String, Object?>{
      'id': id,
      'sourceId': sourceId,
    }),
  );

  @override
  Future<RoutingOverviewData> routingOverview({
    required String profile,
    GeoFilePaths files = GeoFilePaths.none,
    bool serverCarriesUdp = true,
  }) async => RoutingOverviewData.fromMap(
    await _mapResult('routingOverview', routingOverviewPayload(
      profile: profile, files: files, serverCarriesUdp: serverCarriesUdp,
    )),
  );

  @override
  Future<RoutingCheckData> routingCheck({
    String? profile,
    GeoFilePaths files = GeoFilePaths.none,
    required String target,
    NetworkRoutes? routes,
  }) async => RoutingCheckData.fromMap(
    await _mapResult('routingCheck', routingCheckPayload(
      profile: profile, files: files, target: target, routes: routes,
    )),
  );

  @override
  Future<RoutingListsData> routingLists([GeoFilePaths files = GeoFilePaths.none]) async =>
      RoutingListsData.fromMap(await _mapResult('routingLists', routingListsPayload(files)));

  @override
  Future<RoutingEntriesData?> routingEntries(
    GeoFilePaths files, String rule, {int limit = 4}
  ) async {
    try {
      return RoutingEntriesData.fromMap(
        await _mapResult('routingEntries', routingEntriesPayload(files, rule, limit: limit)),
      );
    } on PlatformException catch (error) {
      if (error.code == 'not_a_list_rule') return null;
      rethrow;
    }
  }

  @override
  Future<RuleMeaning> routingDescribe(String rule, [GeoFilePaths files = GeoFilePaths.none]) async =>
      RuleMeaning.fromMap(await _mapResult('routingDescribe', routingDescribePayload(rule, files)));

  @override
  Future<RoutePlanData> routePlan({
    required String platform,
    required List<String> includedRoutes,
    List<String> excludedRoutes = const [],
    bool includeAllNetworks = false,
    bool blockWithoutVpn = false,
    bool hideVpnIcon = false,
    bool keepDiscovery = false,
    bool enforceRoutes = false,
  }) async => decodeRoutePlan(
    await _mapResult(
      'routePlan',
      routePlanPayload(
        platform: platform,
        includedRoutes: includedRoutes,
        excludedRoutes: excludedRoutes,
        includeAllNetworks: includeAllNetworks,
        blockWithoutVpn: blockWithoutVpn,
        hideVpnIcon: hideVpnIcon,
        keepDiscovery: keepDiscovery,
        enforceRoutes: enforceRoutes,
      ),
    ),
  );

  @override
  Future<DnsDraftData> dnsDraft({
    required Map<String, Object?> profile,
    List<String>? managedListIds,
  }) async => DnsDraftData.fromMap(
    await _mapResult(
      'dnsDraft',
      dnsDraftPayload(profile: profile, managedListIds: managedListIds),
    ),
  );

  @override
  Future<DnsComposeData> dnsCompose(DnsComposeInput input) async =>
      DnsComposeData.fromMap(await _mapResult('dnsCompose', input.toMap()));

  @override
  Future<RoutingPresetsData> routingPresets() async =>
      RoutingPresetsData.fromMap(await _mapResult('routingPresets', const {}));

  @override
  Future<RoutingDraftNormalizeData> routingDraftNormalize(Map<String, Object?> profile) async =>
      RoutingDraftNormalizeData.fromMap(
        await _mapResult('routingDraft', routingDraftNormalizePayload(profile)),
      );

  @override
  Future<RoutingDraftDescribeData> routingDraftDescribe({
    required Map<String, Object?> before,
    required Map<String, Object?> after,
  }) async {
    try {
      return RoutingDraftDescribeData.fromMap(
        await _mapResult(
          'routingDraft',
          routingDraftDescribePayload(before: before, after: after),
        ),
      );
    } on PlatformException catch (error) {
      if (error.code != 'response_too_large') rethrow;
      return _routingDraftDescribePaged(before: before, after: after);
    }
  }

  Future<RoutingDraftDescribeData> _routingDraftDescribePaged({
    required Map<String, Object?> before,
    required Map<String, Object?> after,
  }) async {
    final changes = <RoutingDraftChange>[];
    var offset = 0;
    var limit = 10000;
    while (true) {
      final RoutingDraftDescribePage page;
      try {
        page = RoutingDraftDescribePage.fromMap(
          await _mapResult(
            'routingDraft',
            routingDraftDescribePayload(
              before: before,
              after: after,
              offset: offset,
              limit: limit,
            ),
          ),
        );
      } on PlatformException catch (error) {
        if (error.code == 'response_too_large' && limit > 1) {
          limit = limit ~/ 2;
          continue;
        }
        rethrow;
      }
      if (page.changes.isEmpty && page.hasMore) {
        throw const FormatException('RoutingDraftDescribePage: stalled pagination');
      }
      changes.addAll(page.changes);
      offset += page.changes.length;
      if (!page.hasMore) break;
    }
    return RoutingDraftDescribeData(changes: changes);
  }

  @override
  Future<RoutingDraftUndoData> routingDraftUndo({
    required Map<String, Object?> before,
    required Map<String, Object?> after,
    required String changeId,
  }) async => RoutingDraftUndoData.fromMap(
    await _mapResult(
      'routingDraft',
      routingDraftUndoPayload(before: before, after: after, changeId: changeId),
    ),
  );

  @override
  Future<RoutingDraftMatchPendingData> routingDraftMatchPending({
    required List<PendingResolverRow> previous,
    required List<PendingResolverRow> next,
  }) async => RoutingDraftMatchPendingData.fromMap(
    await _mapResult(
      'routingDraft',
      routingDraftMatchPendingPayload(previous: previous, next: next),
    ),
  );

  @override
  Future<PolicyOverviewData> policyRoutingOverview(
    Map<String, Object?> payload,
  ) async {
    try {
      return PolicyOverviewData.fromMap(
        await _mapResult('routingOverview', payload),
      );
    } on MissingPluginException {
      throw PlatformException(
        code: 'policy_runtime_unsupported',
        details: 'routingOverview',
      );
    }
  }

  @override
  Future<PolicyCheckData> policyRoutingCheck(
    Map<String, Object?> payload,
  ) async {
    try {
      return PolicyCheckData.fromMap(
        await _mapResult('routingCheck', payload),
      );
    } on MissingPluginException {
      throw PlatformException(
        code: 'policy_runtime_unsupported',
        details: 'routingCheck',
      );
    }
  }

  @override
  Future<List<DirectSource>?> directSources() async {
    if (!_macOS) return null;
    try {
      return decodeDirectSources(await _mapResult('directSources'));
    } on PlatformException {
      return null;
    }
  }

  @override
  Future<TunnelSettings> tunnelSettings() async =>
      TunnelSettings.fromMap(await _mapResult('tunnelSettings'));

  @override
  Future<TunnelSettings> updateTunnelSettings(TunnelSettings settings) async =>
      TunnelSettings.fromMap(
        await _mapResult('updateTunnelSettings', settings.toMap()),
      );

  @override
  Future<String> connect() => _stateResult('connect');

  @override
  Future<String> disconnect() => _stateResult('disconnect');

  @override
  Future<String> state() async {
    final value = await _mapResult('state');
    _liveness = value['liveness'] as String?;
    return value['state'] as String? ?? 'failed';
  }

  String? _liveness;
  @override
  String? get liveness => _liveness;

  @override
  Future<PingResult> pingNode(
    String nodeId, {
    required String protocol,
    required String method,
    required String mode,
    required int timeout,
    required String url,
    int expectedStatus = 204,
    String expectedBody = '',
    bool trace = false,
  }) async {
    if (nodeId.isEmpty ||
        !const <String>{
          'proxy',
          'activeProxy',
          'tcp',
          'icmp',
        }.contains(protocol) ||
        !const <String>{'GET', 'HEAD'}.contains(method) ||
        !const <String>{'default', 'double', 'keepalive'}.contains(mode) ||
        timeout < 5 ||
        timeout > 15 ||
        trace && (method != 'GET' || !protocol.endsWith('roxy'))) {
      throw const FormatException('Ping settings are invalid.');
    }
    // TCP and ICMP never use the URL, and settings hide it for them.
    final target = Uri.tryParse(url);
    if (const <String>{'proxy', 'activeProxy'}.contains(protocol) &&
        (target == null ||
            !target.isAbsolute ||
            !const <String>{'http', 'https'}.contains(target.scheme) ||
            target.userInfo.isNotEmpty)) {
      throw const FormatException('Ping URL is invalid.');
    }
    return PingResult.fromMap(
      await _mapResult('pingNode', <String, Object?>{
        'nodeId': nodeId,
        'protocol': protocol,
        'method': method,
        'mode': mode,
        'timeout': timeout,
        'url': url,
        'expectedStatus': expectedStatus,
        'expectedBody': expectedBody,
        if (trace) 'trace': true,
      }),
    );
  }

  @override
  Future<Map<String, Object?>> runtimeMetrics() => _mapResult('runtimeMetrics');

  @override
  Future<Map<String, Object?>> readLogs({int after = 0}) =>
      _mapResult('readLogs', {'after': after});

  @override
  Future<RecentConnections> readConnections({
    int epoch = 0,
    int after = 0,
  }) async => RecentConnections.fromMap(
    await _mapResult('readConnections', {'epoch': epoch, 'after': after}),
  );

  @override
  Future<void> saveLogs(String text) async {
    await _mapResult('saveLogs', {'content': text});
  }

  @override
  Future<bool> saveFile(String kind, Uint8List bytes) async =>
      (await _mapResult('saveFile', {'kind': kind, 'bytes': bytes}))['saved'] ==
      true;

  @override
  Future<Map<String, Object?>> exportEvidence({
    List<String> issueCodes = const [],
  }) => _mapResult('exportEvidence', {'issueCodes': issueCodes});

  @override
  Future<void> markRecording() => _mapResult('markRecording');

  @override
  Future<void> exportRecording() => _mapResult('exportRecording');

  static List<PolicyGroup> _parsePolicyGroups(Object? raw) => [
    for (final item in raw as List? ?? const <Object?>[])
      if (item is Map) PolicyGroup.fromMap(Map<String, Object?>.from(item)),
  ];

  /// Invokes a v2 routing-policy method channel call, translating unimplemented
  /// host methods (`MissingPluginException`, e.g. macOS before PR 29) into a
  /// structured `PlatformException(code: 'unsupported_operation')`.
  Future<Map<String, Object?>> _policyMapResult(
    String method, [
    Map<String, Object?>? arguments,
  ]) async {
    try {
      return await _mapResult(method, arguments);
    } on MissingPluginException {
      _policySupported = false;
      throw PlatformException(
        code: 'unsupported_operation',
        details: method,
      );
    }
  }

  /// Confirms the native channel actually implements v2 policy handlers before
  /// calling legacy-named write methods (`createRoutingProfile`,
  /// `updateRoutingProfile`, `deleteNode`, `deleteNodes`, `deleteSubscription`)
  /// that older native hosts (such as macOS before PR 29) accept while silently
  /// ignoring extra policy arguments.
  Future<void> _ensurePolicySupported(String method) async {
    final supported = _policySupported;
    if (supported == true) return;
    if (supported == false) {
      throw PlatformException(
        code: 'unsupported_operation',
        details: method,
      );
    }
    try {
      final reply = await _policyMapResult('policyGroups');
      if (!reply.containsKey('groups') && !reply.containsKey('revision')) {
        _policySupported = false;
        throw PlatformException(
          code: 'unsupported_operation',
          details: method,
        );
      }
      _policySupported = true;
    } on PlatformException catch (e) {
      if (e.code == 'unsupported_operation') {
        _policySupported = false;
        throw PlatformException(
          code: 'unsupported_operation',
          details: method,
        );
      }
      rethrow;
    }
  }

  @override
  Future<({int revision, List<PolicyGroup> groups})> policyGroups() async {
    final reply = await _policyMapResult('policyGroups');
    if (reply.containsKey('groups') || reply.containsKey('revision')) {
      _policySupported = true;
    }
    return (
      revision: reply['revision'] as int? ?? 0,
      groups: _parsePolicyGroups(reply['groups']),
    );
  }

  @override
  Future<({int revision, PolicyGroup group, List<PolicyGroup> groups})>
  createPolicyGroup({
    required String name,
    required String strategy,
    required List<PolicyGroupMember> members,
    String? selectedMemberId,
    int? expectedRevision,
  }) async {
    final reply = await _policyMapResult(
      'createPolicyGroup',
      <String, Object?>{
        'name': name,
        'strategy': strategy,
        'members': [for (final m in members) m.toMap()],
        if (selectedMemberId != null) 'selectedMemberId': selectedMemberId,
        if (expectedRevision != null) 'expectedRevision': expectedRevision,
      },
    );
    return (
      revision: reply['revision'] as int? ?? 0,
      group: PolicyGroup.fromMap(
        Map<String, Object?>.from(reply['group']! as Map),
      ),
      groups: _parsePolicyGroups(reply['groups']),
    );
  }

  @override
  Future<({int revision, PolicyGroup group, List<PolicyGroup> groups})>
  updatePolicyGroup(
    String id, {
    String? name,
    String? strategy,
    List<PolicyGroupMember>? members,
    String? selectedMemberId,
    bool clearSelectedMember = false,
    int? expectedRevision,
  }) async {
    final reply = await _policyMapResult(
      'updatePolicyGroup',
      <String, Object?>{
        'id': id,
        if (name != null) 'name': name,
        if (strategy != null) 'strategy': strategy,
        if (members != null) 'members': [for (final m in members) m.toMap()],
        if (selectedMemberId != null) 'selectedMemberId': selectedMemberId,
        if (clearSelectedMember) 'clearSelectedMember': true,
        if (expectedRevision != null) 'expectedRevision': expectedRevision,
      },
    );
    return (
      revision: reply['revision'] as int? ?? 0,
      group: PolicyGroup.fromMap(
        Map<String, Object?>.from(reply['group']! as Map),
      ),
      groups: _parsePolicyGroups(reply['groups']),
    );
  }

  @override
  Future<
    ({int revision, Map<String, Object?> impact, List<PolicyGroup> groups})
  >
  deletePolicyGroup(
    String id, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  }) async {
    final reply = await _policyMapResult(
      'deletePolicyGroup',
      <String, Object?>{
        'id': id,
        if (expectedRevision != null) 'expectedRevision': expectedRevision,
        if (policyResolution != null) 'policyResolution': policyResolution,
      },
    );
    return (
      revision: reply['revision'] as int? ?? 0,
      impact: Map<String, Object?>.from(
        reply['impact'] as Map? ?? const <String, Object?>{},
      ),
      groups: _parsePolicyGroups(reply['groups']),
    );
  }

  @override
  Future<
    ({
      int revision,
      PolicyGroup group,
      List<PolicyGroup> groups,
      LivePolicyGroupsSnapshot? live,
    })
  >
  selectPolicyMember(
    String id,
    String memberId, {
    int? expectedRevision,
    int? expectedLiveRevision,
    String? session,
    int? expectedGroupGeneration,
    String? requestId,
  }) async {
    final reply = await _policyMapResult(
      'selectPolicyMember',
      <String, Object?>{
        'id': id,
        'memberId': memberId,
        if (expectedRevision != null) 'expectedRevision': expectedRevision,
        if (expectedLiveRevision != null)
          'expectedLiveRevision': expectedLiveRevision,
        if (session != null) 'session': session,
        if (expectedGroupGeneration != null)
          'expectedGroupGeneration': expectedGroupGeneration,
        if (requestId != null) 'requestId': requestId,
      },
    );
    return (
      revision: reply['revision'] as int? ?? 0,
      group: PolicyGroup.fromMap(
        Map<String, Object?>.from(reply['group']! as Map),
      ),
      groups: _parsePolicyGroups(reply['groups']),
      live: reply.containsKey('live')
          ? LivePolicyGroupsSnapshot.decode(reply['live'])
          : reply.containsKey('liveStatus')
          ? LivePolicyGroupsSnapshot.decode(reply['liveStatus'])
          : null,
    );
  }

  @override
  Future<LivePolicyGroupsSnapshot> policyGroupStatus() async {
    final reply = await _policyMapResult('policyGroupStatus');
    return LivePolicyGroupsSnapshot.decode(reply);
  }

  @override
  Future<LivePolicyGroupsSnapshot> checkPolicyGroup(
    String id, {
    required String session,
    required int expectedRevision,
    required int expectedGroupGeneration,
  }) async {
    if (id.isEmpty ||
        session.isEmpty ||
        expectedRevision < 0 ||
        expectedGroupGeneration < 0) {
      throw PlatformException(code: 'policy_invalid');
    }
    final reply = await _policyMapResult(
      'checkPolicyGroup',
      <String, Object?>{
        'id': id,
        'session': session,
        'expectedRevision': expectedRevision,
        'expectedGroupGeneration': expectedGroupGeneration,
      },
    );
    return LivePolicyGroupsSnapshot.decode(reply);
  }

  @override
  Future<({String id, int revision, RoutingPolicy? policy})> routingPolicy(
    String id,
  ) async {
    final reply = await _policyMapResult('routingPolicy', <String, Object?>{
      'id': id,
    });
    return (
      id: reply['id'] as String? ?? id,
      revision: reply['revision'] as int? ?? 0,
      policy: reply['policy'] is Map
          ? RoutingPolicy.fromMap(
              Map<String, Object?>.from(reply['policy']! as Map),
            )
          : null,
    );
  }

  @override
  Future<Map<String, Object?>> validateRoutingPolicy(
    String id,
    RoutingPolicy policy,
  ) => _policyMapResult('validateRoutingPolicy', <String, Object?>{
    'id': id,
    'policy': policy.toMap(),
  });

  @override
  Future<Map<String, Object?>> updateRoutingPolicy(
    String id,
    RoutingPolicy policy, {
    int? expectedRevision,
  }) => _policyMapResult('updateRoutingPolicy', <String, Object?>{
    'id': id,
    'policy': policy.toMap(),
    if (expectedRevision != null) 'expectedRevision': expectedRevision,
  });

  @override
  Future<Map<String, Object?>> routingPolicyImpact(
    Map<String, Object?> mutation,
  ) => _policyMapResult('routingPolicyImpact', <String, Object?>{
    'mutation': mutation,
  });

  @override
  Future<Map<String, Object?>> routingPolicyBatchImpact(
    List<Map<String, Object?>> mutations,
  ) => _policyMapResult('routingPolicyImpact', <String, Object?>{
    'mutations': mutations,
  });

  @override
  Future<Map<String, Object?>> exportRoutingProfile(
    String id, {
    String mode = 'preview',
    String format = 'json',
    bool acceptLoss = false,
    bool allowManagedSnapshot = false,
  }) => _policyMapResult('exportRoutingProfile', <String, Object?>{
    'id': id,
    'mode': mode,
    'format': format,
    'acceptLoss': acceptLoss,
    'allowManagedSnapshot': allowManagedSnapshot,
  });

  @override
  Future<Map<String, Object?>> policyRepairState() =>
      _policyMapResult('policyRepairState');

  @override
  Future<Map<String, Object?>> confirmRoutingTarget(
    List<Map<String, Object?>> confirmations, {
    int? expectedRevision,
  }) => _policyMapResult('confirmRoutingTarget', <String, Object?>{
    'confirmations': confirmations,
    if (expectedRevision != null) 'expectedRevision': expectedRevision,
  });

  @override
  Future<Map<String, Object?>> resetRoutingProfilePreview(String id) =>
      _policyMapResult('resetRoutingProfilePreview', <String, Object?>{
        'id': id,
      });

  @override
  Future<SubscriptionSnapshot> deleteNodeWithPolicy(
    String nodeId, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  }) async {
    await _ensurePolicySupported('deleteNode');
    return SubscriptionSnapshot.fromMap(
      await _policyMapResult('deleteNode', <String, Object?>{
        'nodeId': nodeId,
        if (expectedRevision != null) 'expectedRevision': expectedRevision,
        if (policyResolution != null) 'policyResolution': policyResolution,
      }),
    );
  }

  @override
  Future<SubscriptionSnapshot> deleteNodesWithPolicy(
    List<String> nodeIds, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  }) async {
    await _ensurePolicySupported('deleteNodes');
    return SubscriptionSnapshot.fromMap(
      await _policyMapResult('deleteNodes', <String, Object?>{
        'nodeIds': nodeIds,
        if (expectedRevision != null) 'expectedRevision': expectedRevision,
        if (policyResolution != null) 'policyResolution': policyResolution,
      }),
    );
  }

  @override
  Future<SubscriptionSnapshot> deleteSubscriptionWithPolicy(
    String id, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  }) async {
    await _ensurePolicySupported('deleteSubscription');
    return SubscriptionSnapshot.fromMap(
      await _policyMapResult('deleteSubscription', <String, Object?>{
        'id': id,
        if (expectedRevision != null) 'expectedRevision': expectedRevision,
        if (policyResolution != null) 'policyResolution': policyResolution,
      }),
    );
  }

  @override
  Future<RoutingSnapshot> updateRoutingProfileWithPolicy(
    String id,
    String content, {
    RoutingPolicy? policy,
    int? expectedRevision,
    bool overwritePolicy = false,
    bool discardPolicy = false,
  }) async {
    await _ensurePolicySupported('updateRoutingProfile');
    return RoutingSnapshot.fromMap(
      await _policyMapResult('updateRoutingProfile', <String, Object?>{
        'id': id,
        'content': content,
        if (policy != null) 'policy': policy.toMap(),
        if (expectedRevision != null) 'expectedRevision': expectedRevision,
        if (overwritePolicy) 'overwritePolicy': true,
        if (discardPolicy) 'discardPolicy': true,
      }),
    );
  }

  @override
  Future<RoutingSnapshot> createRoutingProfileWithPolicy(
    String content, {
    RoutingPolicy? policy,
    int? expectedRevision,
  }) async {
    await _ensurePolicySupported('createRoutingProfile');
    return RoutingSnapshot.fromMap(
      await _policyMapResult('createRoutingProfile', <String, Object?>{
        'content': content,
        if (policy != null) 'policy': policy.toMap(),
        if (expectedRevision != null) 'expectedRevision': expectedRevision,
      }),
    );
  }

  Future<String> _stateResult(String method) async {
    final value = await _mapResult(method);
    return value['state'] as String? ?? 'failed';
  }

  Future<Map<String, Object?>> _mapResult(
    String method, [
    Map<String, Object?>? arguments,
  ]) async => _invoke != null
      ? await _invoke(method, arguments)
      : await _channel.invokeMapMethod<String, Object?>(method, arguments) ??
            const <String, Object?>{};
}

/// A per-app rule's check: running programs it matches and warnings, each a
/// code (missing, folder, notFolder, script, symlink, case, launcher,
/// bundleName) with an optional suggested rule.
final class ProcessRuleCheck {
  const ProcessRuleCheck(
    this.rule,
    this.running,
    this.warnings, {
    this.versions = const [],
    this.follows = false,
  });
  final String rule;
  final int running;
  final List<(String code, String? suggestion)> warnings;

  /// What the rule names on this computer when that is not its own path
  /// alone: its own first, then its app's other versions.
  final List<ProcessRuleVersion> versions;

  /// The rule names a build, which routing reads it without, so it matches
  /// its app's every version; an "exact:" rule of it does not.
  final bool follows;
}

/// One of the paths a rule names on this computer, with the programs that
/// run from it: the rule's own path, or the same in another version.
final class ProcessRuleVersion {
  const ProcessRuleVersion(this.path, this.running, {this.own = false});
  final String path;
  final int running;
  final bool own;
}

final class ProcessRuleChecks {
  const ProcessRuleChecks(
    this.rules, {
    this.listed = true,
    this.same = const {},
  });

  factory ProcessRuleChecks.fromMap(Map<String, Object?> value) {
    final rules = <String, ProcessRuleCheck>{};
    for (final item in value['rules'] as List? ?? const []) {
      if (item is! Map || item['rule'] is! String) continue;
      final warnings = <(String, String?)>[
        for (final warning in item['warnings'] as List? ?? const [])
          if (warning is Map && warning['code'] is String)
            (
              warning['code'] as String,
              warning['suggestion'] is String &&
                      (warning['suggestion'] as String).isNotEmpty
                  ? warning['suggestion'] as String
                  : null,
            ),
      ];
      final rule = item['rule'] as String;
      rules[rule] = ProcessRuleCheck(
        rule,
        item['running'] is int ? item['running'] as int : 0,
        warnings,
        versions: [
          for (final version
              in item['versions'] is List
                  ? item['versions'] as List
                  : const <Object?>[])
            if (version is Map && version['path'] is String)
              ProcessRuleVersion(
                version['path'] as String,
                version['running'] is int ? version['running'] as int : 0,
                own: version['own'] == true,
              ),
        ],
        follows: item['follows'] == true,
      );
    }
    final same = value['same'];
    return ProcessRuleChecks(
      rules,
      listed: value['listed'] == true,
      same: {
        if (same is Map)
          for (final MapEntry(:key, value: rule) in same.entries)
            if (key is String && rule is String) key: rule,
      },
    );
  }

  final Map<String, ProcessRuleCheck> rules;

  /// For each app-list rule that a saved rule names, that saved rule: the
  /// same rule, or one written for another version of the app. The core
  /// decides it, as it decides routing.
  final Map<String, String> same;

  /// False when the running programs could not be listed.
  final bool listed;
}

/// One routed connection: the app per-app routing found and the outbound that
/// took it. A connection a per-app rule sent through normal routing again is
/// one entry with the later decision's outbound.
final class RecentConnection {
  const RecentConnection({
    required this.key,
    required this.seq,
    required this.time,
    required this.network,
    required this.host,
    required this.port,
    required this.outbound,
    required this.kind,
    this.inbound = '',
    this.rules = const [],
    this.owner = '',
    this.pid = 0,
    this.name = '',
    this.path = '',
    this.app = '',
    this.via = '',
    this.before = '',
    this.ruleSet = '',
    this.policyRevision,
    this.policyGroupSlot,
    this.policyMemberSlot,
    this.policyRuleSlot,
    this.policyGroupGeneration,
    this.policyRouteGeneration,
    this.policyGroupLabel,
    this.policyMemberLabel,
    this.policyServerLabel,
  });

  static RecentConnection? fromMap(Object? value) {
    if (value is! Map || value['key'] is! int || value['seq'] is! int) {
      return null;
    }
    String text(String key) => value[key] is String ? value[key] as String : '';
    String? optText(String key) {
      final raw = value[key];
      return raw is String && raw.isNotEmpty ? raw : null;
    }
    int number(String key) => value[key] is int ? value[key] as int : 0;
    int? nonNegativeInt(String key) {
      final raw = value[key];
      return raw is int && raw >= 0 ? raw : null;
    }
    return RecentConnection(
      key: value['key'] as int,
      seq: value['seq'] as int,
      time: DateTime.fromMillisecondsSinceEpoch(number('time')),
      network: text('network'),
      host: text('host'),
      port: number('port'),
      inbound: text('inbound'),
      outbound: text('outbound'),
      kind: text('kind'),
      rules: [
        for (final rule in value['rules'] as List? ?? const [])
          if (rule is String) rule,
      ],
      owner: text('owner'),
      pid: number('pid'),
      name: text('name'),
      path: text('path'),
      app: text('app'),
      via: text('via'),
      before: text('before'),
      ruleSet: text('ruleSet'),
      policyRevision: nonNegativeInt('policyRevision'),
      policyGroupSlot: nonNegativeInt('policyGroupSlot'),
      policyMemberSlot: nonNegativeInt('policyMemberSlot'),
      policyRuleSlot: nonNegativeInt('policyRuleSlot'),
      policyGroupGeneration: nonNegativeInt('policyGroupGeneration'),
      policyRouteGeneration: nonNegativeInt('policyRouteGeneration'),
      policyGroupLabel:
          optText('policyGroupLabel') ?? optText('policyGroupName'),
      policyMemberLabel: optText('policyMemberLabel'),
      policyServerLabel: optText('policyServerLabel'),
    );
  }

  final int key, seq, port, pid;
  final DateTime time;
  final String network, host, inbound, outbound, name, path;

  /// The rule for the app when its path does not name it: "flatpak:<app id>",
  /// "appimage:<file>" or "service:<name>"; else empty.
  final String app;

  /// The listed program that started this one, when its "children:" rule
  /// took the connection; else empty.
  final String via;

  /// A listed app's connection that was open before the tunnel started:
  /// "reset" when the core closed it, so the app reconnects through the
  /// tunnel; "kept" when the system did not let it. Else empty.
  final String before;

  /// direct, block, proxy, dns, or routing while it waits for its next decision.
  final String kind;

  /// Tags of the rules that took it; the per-app rules' start "elarni-per-app-".
  final List<String> rules;

  /// found; unknown when the lookup failed (the "-1" rule's traffic); empty
  /// when no per-app rule asked.
  final String owner;

  /// Dispatch-time policy ownership slots and optional immutable revision labels.
  final String ruleSet;
  final int? policyRevision;
  final int? policyGroupSlot;
  final int? policyMemberSlot;
  final int? policyRuleSlot;
  final int? policyGroupGeneration;
  final int? policyRouteGeneration;
  final String? policyGroupLabel;
  final String? policyMemberLabel;
  final String? policyServerLabel;

  bool get hasPolicyOwnership =>
      policyGroupLabel != null ||
      policyServerLabel != null ||
      (policyRevision != null &&
          (policyGroupSlot != null || policyRuleSlot != null));

  /// A per-app rule for a listed app (or unidentified traffic) took it; each
  /// listed rule is numbered, and one target can have several:
  /// elarni-per-app-listed-0, -1, ...
  bool get listed =>
      rules.any((rule) => rule.startsWith('elarni-per-app-listed'));

  /// The per-app rules passed it on: not listed.
  bool get unlisted => rules.contains('elarni-per-app-other');
}

/// Freshness state of a live policy group runtime snapshot.
enum LivePolicySnapshotState { active, inactive, stale, unknown }

final class LivePolicyMemberStatus {
  const LivePolicyMemberStatus({
    this.id,
    required this.slot,
    required this.state,
    this.reason,
    this.latencyMs,
    this.sampleAgeMs,
  });

  final String? id;
  final int slot;
  final String state; // available | active | unavailable
  final String? reason;
  final int? latencyMs;
  final int? sampleAgeMs;
}

final class LivePolicyGroupStatus {
  const LivePolicyGroupStatus({
    this.id,
    required this.slot,
    required this.generation,
    required this.strategy,
    required this.state,
    this.activeSlot,
    this.activeMemberId,
    this.reason,
    required this.members,
  });

  final String? id;
  final int slot;
  final int generation;
  final String strategy; // select | fallback | url-test
  final String state; // inactive | checking | ready | degraded | blocked
  final int? activeSlot;
  final String? activeMemberId;
  final String? reason;
  final List<LivePolicyMemberStatus> members;

  LivePolicyMemberStatus? get activeMember {
    final slot = activeSlot;
    if (slot == null) return null;
    for (final m in members) {
      if (m.slot == slot) return m;
    }
    return null;
  }
}

/// Strictly validated runtime snapshot of live policy group state.
/// Any malformed, inconsistent, out-of-bounds, or unknown-version payload fails
/// closed to [LivePolicySnapshotState.unknown] without fabricating choices.
final class LivePolicyGroupsSnapshot {
  const LivePolicyGroupsSnapshot._({
    required this.snapshotState,
    this.session,
    this.revision,
    this.policySequence,
    this.groups = const [],
    this.errorCode,
  });

  const LivePolicyGroupsSnapshot.inactive()
    : this._(snapshotState: LivePolicySnapshotState.inactive);

  const LivePolicyGroupsSnapshot.unknown([String? errorCode])
    : this._(
        snapshotState: LivePolicySnapshotState.unknown,
        errorCode: errorCode,
      );

  static final _controlChar = RegExp(r'[\x00-\x1F\x7F]');
  static const _strategies = {'select', 'fallback', 'url-test'};
  static const _groupStates = {'inactive', 'checking', 'ready', 'degraded', 'blocked'};
  static const _memberStates = {'available', 'active', 'unavailable'};

  static LivePolicyGroupsSnapshot decode(Object? raw) {
    if (raw is! Map) {
      return const LivePolicyGroupsSnapshot.unknown('malformed_snapshot');
    }
    for (final key in const ['version', 'schemaVersion', 'policyVersion']) {
      if (raw.containsKey(key) && raw[key] != 1) {
        return const LivePolicyGroupsSnapshot.unknown('unsupported_version');
      }
    }
    final unknownFlag = raw['unknown'];
    if (unknownFlag != null && unknownFlag is! bool) {
      return const LivePolicyGroupsSnapshot.unknown('invalid_unknown_flag');
    }
    if (unknownFlag == true) {
      final err = raw['error'];
      return LivePolicyGroupsSnapshot.unknown(
        err is String && err.isNotEmpty ? err : 'policy_invalid',
      );
    }
    final staleFlag = raw['stale'];
    if (staleFlag != null && staleFlag is! bool) {
      return const LivePolicyGroupsSnapshot.unknown('invalid_stale_flag');
    }
    final activeFlag = raw['active'];
    if (activeFlag != null && activeFlag is! bool) {
      return const LivePolicyGroupsSnapshot.unknown('invalid_active_flag');
    }
    if (activeFlag == false) {
      final rawGroups = raw['groups'];
      if (rawGroups != null && (rawGroups is! List || rawGroups.isNotEmpty)) {
        return const LivePolicyGroupsSnapshot.unknown('invalid_inactive_groups');
      }
      return const LivePolicyGroupsSnapshot.inactive();
    }
    final session = raw['session'];
    if (session is! String ||
        session.isEmpty ||
        _controlChar.hasMatch(session)) {
      return const LivePolicyGroupsSnapshot.unknown('invalid_session');
    }
    final revision = raw['revision'];
    final policySequence = raw['policySequence'];
    final rawGroups = raw['groups'];
    if (revision is! int ||
        revision < 0 ||
        policySequence is! int ||
        policySequence < 0 ||
        rawGroups is! List) {
      return const LivePolicyGroupsSnapshot.unknown('invalid_header');
    }
    final seenGroupSlots = <int>{};
    final groups = <LivePolicyGroupStatus>[];
    for (final item in rawGroups) {
      if (item is! Map) {
        return const LivePolicyGroupsSnapshot.unknown('invalid_group');
      }
      final slot = item['slot'];
      final generation = item['generation'];
      final strategy = item['strategy'];
      final state = item['state'];
      final rawMembers = item['members'];
      if (slot is! int ||
          slot < 0 ||
          slot >= rawGroups.length ||
          !seenGroupSlots.add(slot) ||
          generation is! int ||
          generation < 0 ||
          strategy is! String ||
          !_strategies.contains(strategy) ||
          state is! String ||
          !_groupStates.contains(state) ||
          rawMembers is! List) {
        return const LivePolicyGroupsSnapshot.unknown('invalid_group_fields');
      }
      final rawId = item['id'];
      final rawGroupId = item['groupId'];
      if (rawId != null && (rawId is! String || rawId.isEmpty)) {
        return const LivePolicyGroupsSnapshot.unknown('invalid_group_id');
      }
      if (rawGroupId != null && (rawGroupId is! String || rawGroupId.isEmpty)) {
        return const LivePolicyGroupsSnapshot.unknown('invalid_group_id');
      }
      if (rawId != null && rawGroupId != null && rawId != rawGroupId) {
        return const LivePolicyGroupsSnapshot.unknown('invalid_group_id');
      }
      final groupId = (rawId ?? rawGroupId) as String?;
      final reason = item['reason'];
      if (reason != null && reason is! String) {
        return const LivePolicyGroupsSnapshot.unknown('invalid_group_reason');
      }
      final seenMemberSlots = <int>{};
      final members = <LivePolicyMemberStatus>[];
      var activeMemberCount = 0;
      for (final m in rawMembers) {
        if (m is! Map) {
          return const LivePolicyGroupsSnapshot.unknown('invalid_member');
        }
        final mSlot = m['slot'];
        final mState = m['state'];
        if (mSlot is! int ||
            mSlot < 0 ||
            mSlot >= rawMembers.length ||
            !seenMemberSlots.add(mSlot) ||
            mState is! String ||
            !_memberStates.contains(mState)) {
          return const LivePolicyGroupsSnapshot.unknown('invalid_member_fields');
        }
        final rawMId = m['id'];
        final rawMemberId = m['memberId'];
        if (rawMId != null && (rawMId is! String || rawMId.isEmpty)) {
          return const LivePolicyGroupsSnapshot.unknown('invalid_member_id');
        }
        if (rawMemberId != null &&
            (rawMemberId is! String || rawMemberId.isEmpty)) {
          return const LivePolicyGroupsSnapshot.unknown('invalid_member_id');
        }
        if (rawMId != null && rawMemberId != null && rawMId != rawMemberId) {
          return const LivePolicyGroupsSnapshot.unknown('invalid_member_id');
        }
        final mId = (rawMId ?? rawMemberId) as String?;
        final mReason = m['reason'];
        if (mReason != null && mReason is! String) {
          return const LivePolicyGroupsSnapshot.unknown('invalid_member_reason');
        }
        final latencyMs = m['latencyMs'];
        if (latencyMs != null && (latencyMs is! int || latencyMs < 0)) {
          return const LivePolicyGroupsSnapshot.unknown('invalid_latency');
        }
        final sampleAgeMs = m['sampleAgeMs'];
        if (sampleAgeMs != null && (sampleAgeMs is! int || sampleAgeMs < 0)) {
          return const LivePolicyGroupsSnapshot.unknown('invalid_sample_age');
        }
        if (mState == 'active') activeMemberCount++;
        members.add(
          LivePolicyMemberStatus(
            id: mId,
            slot: mSlot,
            state: mState,
            reason: mReason as String?,
            latencyMs: latencyMs as int?,
            sampleAgeMs: sampleAgeMs as int?,
          ),
        );
      }
      final activeSlot = item['active'];
      if (activeSlot != null &&
          (activeSlot is! int || activeSlot < 0 || activeSlot >= rawMembers.length)) {
        return const LivePolicyGroupsSnapshot.unknown('active_slot_out_of_bounds');
      }
      final activeMemberId = item['activeMemberId'];
      if (activeMemberId != null &&
          (activeMemberId is! String || activeMemberId.isEmpty || activeSlot == null)) {
        return const LivePolicyGroupsSnapshot.unknown('invalid_active_member_id');
      }
      LivePolicyMemberStatus? activeMember;
      if (activeSlot is int) {
        for (final m in members) {
          if (m.slot == activeSlot) {
            activeMember = m;
            break;
          }
        }
        if (activeMember == null) {
          return const LivePolicyGroupsSnapshot.unknown('active_member_missing');
        }
        if (activeMemberId is String &&
            activeMember.id != null &&
            activeMember.id != activeMemberId) {
          return const LivePolicyGroupsSnapshot.unknown('active_member_id_mismatch');
        }
      }
      if (state == 'ready' || state == 'degraded') {
        if (activeSlot == null ||
            activeMember == null ||
            activeMember.state != 'active' ||
            activeMemberCount != 1) {
          return const LivePolicyGroupsSnapshot.unknown('inconsistent_active_member');
        }
      } else {
        if (activeSlot != null || activeMemberCount != 0) {
          return const LivePolicyGroupsSnapshot.unknown('unexpected_active_member');
        }
      }
      groups.add(
        LivePolicyGroupStatus(
          id: groupId,
          slot: slot,
          generation: generation,
          strategy: strategy,
          state: state,
          activeSlot: activeSlot as int?,
          activeMemberId: activeMemberId as String?,
          reason: reason as String?,
          members: List.unmodifiable(members),
        ),
      );
    }
    final decoded = LivePolicyGroupsSnapshot._(
      snapshotState: LivePolicySnapshotState.active,
      session: session,
      revision: revision,
      policySequence: policySequence,
      groups: List.unmodifiable(groups),
    );
    return staleFlag == true ? decoded.markStale() : decoded;
  }

  final LivePolicySnapshotState snapshotState;
  final String? session;
  final int? revision;
  final int? policySequence;
  final List<LivePolicyGroupStatus> groups;
  final String? errorCode;

  bool get isFresh => snapshotState == LivePolicySnapshotState.active;
  bool get isInactive => snapshotState == LivePolicySnapshotState.inactive;
  bool get isStale => snapshotState == LivePolicySnapshotState.stale;
  bool get isUnknown => snapshotState == LivePolicySnapshotState.unknown;

  LivePolicyGroupsSnapshot markStale() => isFresh || isStale
      ? LivePolicyGroupsSnapshot._(
          snapshotState: LivePolicySnapshotState.stale,
          session: session,
          revision: revision,
          policySequence: policySequence,
          groups: groups,
          errorCode: errorCode,
        )
      : this;

  LivePolicyGroupStatus? groupById(String id) {
    for (final g in groups) {
      if (g.id == id) return g;
    }
    return null;
  }

  RuntimeExplainSnapshot? toRuntimeExplainSnapshot({
    bool usingPreviousConfig = false,
  }) {
    if (!isFresh) return null;
    ExplainGroupState mapGroupState(String s) => switch (s) {
      'inactive' => ExplainGroupState.inactive,
      'checking' => ExplainGroupState.checking,
      'ready' => ExplainGroupState.ready,
      'degraded' => ExplainGroupState.degraded,
      'blocked' => ExplainGroupState.blocked,
      _ => ExplainGroupState.inactive,
    };
    ExplainMemberState mapMemberState(String s) => switch (s) {
      'available' => ExplainMemberState.available,
      'active' => ExplainMemberState.active,
      'unavailable' => ExplainMemberState.unavailable,
      _ => ExplainMemberState.unavailable,
    };
    return RuntimeExplainSnapshot(
      version: 1,
      revision: revision,
      policySequence: policySequence,
      usingPreviousConfig: usingPreviousConfig,
      groups: [
        for (final g in groups)
          RuntimeGroupSnapshot(
            groupId: g.id,
            slot: g.slot,
            generation: g.generation,
            state: mapGroupState(g.state),
            activeMemberId: g.activeMemberId,
            activeSlot: g.activeSlot,
            reason: g.reason,
            members: [
              for (final m in g.members)
                RuntimeMemberSnapshot(
                  memberId: m.id,
                  slot: m.slot,
                  state: mapMemberState(m.state),
                  reason: m.reason,
                  latencyMs: m.latencyMs,
                  sampleAgeMs: m.sampleAgeMs,
                ),
            ],
          ),
      ],
    );
  }
}

/// Immutable dispatch-time labels for one policy group in a specific revision.
final class PolicyGroupLabelSnapshot {
  const PolicyGroupLabelSnapshot({
    required this.name,
    this.memberLabels = const {},
  });

  final String name;
  final Map<int, String> memberLabels;
}

/// Immutable dispatch-time labels captured for a single policy revision.
final class PolicyRevisionLabels {
  const PolicyRevisionLabels({
    required this.revision,
    this.groupsBySlot = const {},
    this.ruleServerLabels = const {},
    this.ruleGroupSlots = const {},
  });

  final int revision;
  final Map<int, PolicyGroupLabelSnapshot> groupsBySlot;
  final Map<int, String> ruleServerLabels;
  final Map<int, int> ruleGroupSlots;
}

/// Resolved historical connection policy exit label.
final class ResolvedConnectionPolicyLabel {
  const ResolvedConnectionPolicyLabel({
    this.groupName,
    this.memberName,
    this.serverName,
  });

  final String? groupName;
  final String? memberName;
  final String? serverName;
}

/// Bounded revision-keyed store for historical connection policy labels.
/// Strictly matches `connection.policyRevision` and NEVER falls back to a
/// newer or different catalog revision when `policyRevision != catalog.revision`.
final class PolicyRevisionLabelStore {
  PolicyRevisionLabelStore({this.maxRevisions = 32});

  final int maxRevisions;
  final Map<int, PolicyRevisionLabels> _revisions = {};

  void record(PolicyRevisionLabels labels) {
    if (_revisions.containsKey(labels.revision)) return;
    _revisions[labels.revision] = labels;
    while (_revisions.length > maxRevisions) {
      _revisions.remove(_revisions.keys.first);
    }
  }

  /// Captures immutable group and member labels for [revision] strictly from an
  /// authoritative live runtime snapshot whose revision matches BOTH [revision]
  /// and [catalogRevision]. Never guesses runtime slots from catalog order and
  /// never attributes a newer/pending catalog's labels to an older revision.
  void captureFromSnapshot({
    required int revision,
    required int catalogRevision,
    required List<PolicyGroup> groups,
    required Map<String, String> serverLabelsByNodeId,
    required LivePolicyGroupsSnapshot live,
    Map<int, String> ruleServerLabels = const {},
    Map<int, int> ruleGroupSlots = const {},
  }) {
    if (revision < 0 ||
        catalogRevision != revision ||
        _revisions.containsKey(revision) ||
        !live.isFresh ||
        live.revision != revision ||
        live.groups.isEmpty) {
      return;
    }
    final groupsById = {for (final g in groups) g.id: g};
    final groupsBySlot = <int, PolicyGroupLabelSnapshot>{};
    for (final liveGroup in live.groups) {
      final cfg = liveGroup.id == null ? null : groupsById[liveGroup.id!];
      if (cfg == null) continue;
      final cfgMembers = {for (final m in cfg.members) m.id: m};
      final memberLabels = <int, String>{};
      for (final lm in liveGroup.members) {
        final cm = lm.id == null ? null : cfgMembers[lm.id!];
        final label = cm == null ? null : serverLabelsByNodeId[cm.server.nodeId];
        if (label != null && label.isNotEmpty) {
          memberLabels[lm.slot] = label;
        }
      }
      groupsBySlot[liveGroup.slot] = PolicyGroupLabelSnapshot(
        name: cfg.name,
        memberLabels: Map.unmodifiable(memberLabels),
      );
    }
    if (groupsBySlot.isEmpty && ruleServerLabels.isEmpty) return;
    record(
      PolicyRevisionLabels(
        revision: revision,
        groupsBySlot: Map.unmodifiable(groupsBySlot),
        ruleServerLabels: Map.unmodifiable(ruleServerLabels),
        ruleGroupSlots: Map.unmodifiable(ruleGroupSlots),
      ),
    );
  }

  PolicyRevisionLabels? lookup(int revision) => _revisions[revision];

  ResolvedConnectionPolicyLabel? resolve(RecentConnection connection) {
    if (connection.policyGroupLabel != null ||
        connection.policyServerLabel != null) {
      return ResolvedConnectionPolicyLabel(
        groupName: connection.policyGroupLabel,
        memberName: connection.policyMemberLabel,
        serverName: connection.policyServerLabel,
      );
    }
    final rev = connection.policyRevision;
    if (rev == null) return null;
    final labels = _revisions[rev];
    if (labels == null) return null;
    if (connection.policyGroupSlot case final gSlot?) {
      final group = labels.groupsBySlot[gSlot];
      if (group == null) return null;
      final mSlot = connection.policyMemberSlot;
      return ResolvedConnectionPolicyLabel(
        groupName: group.name,
        memberName: mSlot == null ? null : group.memberLabels[mSlot],
      );
    }
    if (connection.policyRuleSlot case final rSlot?) {
      final server = labels.ruleServerLabels[rSlot];
      if (server != null) {
        return ResolvedConnectionPolicyLabel(serverName: server);
      }
      final gSlot = labels.ruleGroupSlots[rSlot];
      if (gSlot != null) {
        final group = labels.groupsBySlot[gSlot];
        if (group != null) {
          final mSlot = connection.policyMemberSlot;
          return ResolvedConnectionPolicyLabel(
            groupName: group.name,
            memberName: mSlot == null ? null : group.memberLabels[mSlot],
          );
        }
      }
    }
    return null;
  }
}

final class RecentConnections {
  const RecentConnections(this.epoch, this.seq, this.connections);

  factory RecentConnections.fromMap(Map<String, Object?> value) =>
      RecentConnections(
        value['epoch'] is int ? value['epoch'] as int : 0,
        value['seq'] is int ? value['seq'] as int : 0,
        [
          for (final item in value['connections'] as List? ?? const [])
            ?RecentConnection.fromMap(item),
        ],
      );

  /// Names the core's list; 0 when no tunnel is running.
  final int epoch, seq;
  final List<RecentConnection> connections;
}

final class PingResult {
  const PingResult({
    required this.nodeId,
    required this.status,
    required this.latencyMs,
    required this.timestamp,
    this.configurationRevision,
    this.protocol,
    this.exitIP,
    this.exitCountry,
  });

  factory PingResult.fromMap(Map<String, Object?> value) {
    final exit = value['exit'] as Map?;
    return PingResult(
      nodeId: value['nodeId'] as String,
      status: value['status'] as String,
      latencyMs: value['latencyMs'] as int,
      timestamp: (value['timestamp'] as num).toDouble(),
      configurationRevision: value['configurationRevision'] as String?,
      protocol: value['protocol'] as String?,
      exitIP: exit?['ip'] as String?,
      exitCountry: exit?['country'] as String?,
    );
  }

  final String nodeId;
  final String status;
  final int latencyMs;
  final double timestamp;
  final String? configurationRevision, protocol;

  /// Where a trace test reached the internet: an address and an ISO country code.
  final String? exitIP, exitCountry;
}

/// The macOS kill switch. Off: the app may stop and restart the tunnel after a
/// failure. Standard: after a failure the tunnel's routes stay and the app
/// never stops it by itself. Strict: also Include all networks, the system
/// sending every connection into the tunnel.
enum KillSwitchLevel { off, standard, strict }

final class TunnelSettings {
  const TunnelSettings({
    this.schemaVersion = 1,
    this.fragmentationEnabled = false,
    this.fragmentPackets = 'tlshello',
    this.fragmentLength = '100-200',
    this.fragmentInterval = '0-1',
    this.muxEnabled = false,
    this.tlsFingerprint = 'server',
    this.preferredIP = 'ipv4',
    this.profilePreferredIP = 'inherit',
    this.profileDNSMode = 'inherit',
    this.customDNS,
    this.httpInboundEnabled = false,
    this.socksPort = 10890,
    this.httpPort = 10891,
    this.allowLAN = false,
    this.inboundAuthEnabled = false,
    this.inboundCredentialsConfigured = false,
    this.onDemandEnabled = false,
    this.connectOnUntrustedWiFi = false,
    this.trustedWiFiNetworks = const <String>[],
    this.subscriptionAutoUpdateHours = 4,
    this.enforceRoutes = false,
    this.includeAllNetworks = false,
    this.protectOnFailure = false,
    this.blockWithoutVPN = false,
    this.disconnectOnSleep = false,
    this.useDNSFromJSON = true,
    this.resolveServer = false,
    this.xrayTunEnabled = false,
    this.systemProxyEnabled = false,
    this.perAppMode = 'off',
    this.perAppProcesses = const <String>[],
    this.perAppTargets = const <String, String>{},
    this.memoryLimitMB = 0,
    this.idleTimeoutSeconds = 1800,
    this.tcpMaxConnections = 2048,
    this.udpMaxConnections = 1024,
    this.sniffingEnabled = true,
    this.monitoringEnabled = false,
    this.logLevel = 'warning',
    this.recordDiagnostics = false,
    this.hideVPNIcon = false,
    this.answerInbound = false,
    this.includedRoutes = const <String>['0.0.0.0/0', '::/0'],
    this.excludedRoutes = const <String>[],
  });

  factory TunnelSettings.fromMap(Map<String, Object?> value) => TunnelSettings(
    schemaVersion: value['schemaVersion'] as int? ?? 1,
    fragmentationEnabled: value['fragmentationEnabled'] as bool? ?? false,
    fragmentPackets: value['fragmentPackets'] as String? ?? 'tlshello',
    fragmentLength: value['fragmentLength'] as String? ?? '100-200',
    fragmentInterval: value['fragmentInterval'] as String? ?? '0-1',
    muxEnabled: value['muxEnabled'] as bool? ?? false,
    tlsFingerprint: value['tlsFingerprint'] as String? ?? 'server',
    preferredIP: value['preferredIP'] as String? ?? 'ipv4',
    profilePreferredIP: value['profilePreferredIP'] as String? ?? 'inherit',
    profileDNSMode:
        value['profileDNSMode'] as String? ??
        (value['useDNSFromJSON'] == false ? 'default' : 'inherit'),
    customDNS: switch (value['customDNS']) {
      final Map fields => Map<String, Object?>.from(fields),
      _ => null,
    },
    httpInboundEnabled: value['httpInboundEnabled'] as bool? ?? false,
    socksPort: value['socksPort'] as int? ?? 10890,
    httpPort: value['httpPort'] as int? ?? 10891,
    allowLAN: value['allowLAN'] as bool? ?? false,
    inboundAuthEnabled: value['inboundAuthEnabled'] as bool? ?? false,
    inboundCredentialsConfigured:
        value['inboundCredentialsConfigured'] as bool? ?? false,
    onDemandEnabled: value['onDemandEnabled'] as bool? ?? false,
    connectOnUntrustedWiFi: value['connectOnUntrustedWiFi'] as bool? ?? false,
    trustedWiFiNetworks: List<String>.from(
      value['trustedWiFiNetworks'] as List? ?? const <String>[],
    ),
    subscriptionAutoUpdateHours:
        value['subscriptionAutoUpdateHours'] as int? ?? 4,
    enforceRoutes: value['enforceRoutes'] as bool? ?? false,
    includeAllNetworks: value['includeAllNetworks'] as bool? ?? false,
    protectOnFailure: value['protectOnFailure'] as bool? ?? false,
    blockWithoutVPN: value['blockWithoutVPN'] as bool? ?? false,
    disconnectOnSleep: value['disconnectOnSleep'] as bool? ?? false,
    useDNSFromJSON: value['useDNSFromJSON'] as bool? ?? true,
    resolveServer: value['resolveServer'] as bool? ?? false,
    xrayTunEnabled: value['xrayTunEnabled'] as bool? ?? false,
    systemProxyEnabled: value['systemProxyEnabled'] as bool? ?? false,
    perAppMode: value['perAppMode'] as String? ?? 'off',
    perAppProcesses: List<String>.from(
      value['perAppProcesses'] as List? ?? const <String>[],
    ),
    perAppTargets: Map<String, String>.from(
      value['perAppTargets'] as Map? ?? const <String, String>{},
    ),
    memoryLimitMB: value['memoryLimitMB'] as int? ?? 0,
    idleTimeoutSeconds: value['idleTimeoutSeconds'] as int? ?? 1800,
    tcpMaxConnections: value['tcpMaxConnections'] as int? ?? 2048,
    udpMaxConnections: value['udpMaxConnections'] as int? ?? 1024,
    sniffingEnabled: value['sniffingEnabled'] as bool? ?? true,
    monitoringEnabled: value['monitoringEnabled'] as bool? ?? false,
    logLevel: value['logLevel'] as String? ?? 'warning',
    // A build without the recorder drops the setting a recording build saved.
    recordDiagnostics:
        recordingBuild && (value['recordDiagnostics'] as bool? ?? false),
    hideVPNIcon: value['hideVPNIcon'] as bool? ?? false,
    answerInbound: value['answerInbound'] as bool? ?? false,
    includedRoutes: List<String>.from(
      value['includedRoutes'] as List? ?? const <String>['0.0.0.0/0', '::/0'],
    ),
    excludedRoutes: List<String>.from(
      value['excludedRoutes'] as List? ?? const <String>[],
    ),
  );

  final int schemaVersion;
  final bool fragmentationEnabled;
  final String fragmentPackets, fragmentLength, fragmentInterval;

  bool get validFragmentation {
    bool range(String value, int min, int max) {
      if (value.length > 11 || !RegExp(r'^[0-9]+(?:-[0-9]+)?$').hasMatch(value))
        return false;
      final parts = value.split('-').map(int.parse).toList();
      return parts.first >= min &&
          parts.first <= parts.last &&
          parts.last <= max;
    }

    return (fragmentPackets == 'tlshello' ||
            range(fragmentPackets, 1, 65535)) &&
        range(fragmentLength, 1, 65535) &&
        range(fragmentInterval, 0, 1000);
  }

  final bool muxEnabled;

  /// One of [tlsFingerprints]: the TLS hello of server connections. 'server' keeps
  /// the one each server's link names.
  final String tlsFingerprint;
  static const tlsFingerprints = [
    'server',
    'chrome',
    'firefox',
    'safari',
    'random',
    'randomized',
  ];
  final String preferredIP;
  final String profilePreferredIP;
  final String profileDNSMode;

  /// Settings > DNS's own resolvers: a routing profile's DNS fields, as the
  /// domain's `customDns` checked them. Used for every server while
  /// [profileDNSMode] is `custom`, and kept as it is under another choice.
  final Map<String, Object?>? customDNS;
  final bool httpInboundEnabled;
  final int socksPort;
  final int httpPort;
  final bool allowLAN;
  final bool inboundAuthEnabled;
  final bool inboundCredentialsConfigured;
  final bool onDemandEnabled;

  /// Joining a Wi-Fi network whose name is not in [trustedWiFiNetworks] connects.
  final bool connectOnUntrustedWiFi;
  final List<String> trustedWiFiNetworks;

  /// Up to 64 names of 1-32 bytes without control characters, as Wi-Fi allows.
  bool get validTrustedWiFi =>
      trustedWiFiNetworks.length <= 64 &&
      trustedWiFiNetworks.every(
        (name) =>
            name.isNotEmpty &&
            utf8.encode(name).length <= 32 &&
            !RegExp(r'[\x00-\x1f\x7f]').hasMatch(name),
      );
  final int subscriptionAutoUpdateHours;
  final bool enforceRoutes;
  final bool includeAllNetworks;

  /// macOS: after a failure the tunnel's routes stay and the app does not
  /// stop it by itself. Only Windows and Linux ignore it.
  final bool protectOnFailure;

  /// The macOS kill switch, derived: Strict is [includeAllNetworks] whatever
  /// [protectOnFailure] says, so a record an older version saved stays Strict.
  KillSwitchLevel get killSwitchLevel => includeAllNetworks
      ? KillSwitchLevel.strict
      : protectOnFailure
      ? KillSwitchLevel.standard
      : KillSwitchLevel.off;

  /// These settings with [level] chosen, both fields as one choice.
  TunnelSettings withKillSwitchLevel(KillSwitchLevel level) => copyWith(
    includeAllNetworks: level == KillSwitchLevel.strict,
    protectOnFailure: level != KillSwitchLevel.off,
  );

  // Windows and Linux keep their tunnel guard after an unexpected exit.
  final bool blockWithoutVPN;
  final bool disconnectOnSleep;
  final bool useDNSFromJSON;
  final bool resolveServer;
  final bool xrayTunEnabled;
  // With the TUN off, Windows and Linux also point the OS proxy at the HTTP listener.
  final bool systemProxyEnabled;
  bool get systemProxy => systemProxyEnabled && !xrayTunEnabled;

  /// The listeners the core opens. Apps that follow the system proxy cannot
  /// log in, so System proxy mode serves this user's apps without one.
  TunnelSettings get listeners => systemProxy
      ? copyWith(
          httpInboundEnabled: true,
          allowLAN: false,
          inboundAuthEnabled: false,
        )
      : this;
  final String perAppMode;
  final List<String> perAppProcesses;

  /// A listed app's own target: direct, routing, block, node:<server ID> or
  /// proxy:<URL>. Apps without one take the mode's.
  final Map<String, String> perAppTargets;

  bool get validPerApp => perAppError == null;

  /// Why the per-app part cannot be saved, or null when it can: mode (one the
  /// core does not know, or an active one without the TUN), empty (an active
  /// mode without apps), count (more than 256 rules), rule, target, or
  /// ownPort with the rule whose local proxy is on one of these settings' own
  /// proxy ports. ownPort is said only when nothing else is wrong.
  ({String cause, String? rule})? get perAppError {
    if (!{'off', 'bypass', 'proxyOnly'}.contains(perAppMode) ||
        perAppMode != 'off' && !xrayTunEnabled) {
      return (cause: 'mode', rule: null);
    }
    if (perAppMode != 'off' && perAppProcesses.isEmpty) {
      return (cause: 'empty', rule: null);
    }
    if (perAppProcesses.length > 256) return (cause: 'count', rule: null);
    if (!perAppProcesses.every(_validPerAppRule)) {
      return (cause: 'rule', rule: null);
    }
    final ownPorts = <String>{};
    for (final MapEntry(key: rule, value: target) in perAppTargets.entries) {
      final problem = !perAppProcesses.contains(rule)
          ? 'unlisted'
          : switch (target) {
              'direct' || 'routing' || 'block' => null,
              _ when target.startsWith('node:') =>
                target.length > 5 && utf8.encode(target.substring(5)).length <= 128
                    ? null
                    : 'node',
              _ when target.startsWith('proxy:') => perAppProxyError(
                target.substring(6),
                this,
              ),
              _ => 'unknown',
            };
      if (problem == 'ownPort') {
        ownPorts.add(rule);
      } else if (problem != null) {
        return (cause: 'target', rule: null);
      }
    }
    if (ownPorts.isNotEmpty) {
      final first = perAppProcesses.firstWhere(
        ownPorts.contains,
        orElse: () => ownPorts.first,
      );
      return (cause: 'ownPort', rule: first);
    }
    return null;
  }

  static bool _validPerAppRule(String name) =>
      name.isNotEmpty &&
      utf8.encode(name).length <= 1024 &&
      name == name.trim() &&
      !RegExp(r'[\x00-\x1f\x7f-\x9f]').hasMatch(name) &&
      // "children:" wraps one rule of a program.
      !(name.startsWith('children:') &&
          (name.length == 9 ||
              name == 'children:-1' ||
              name.startsWith('children:children:'))) &&
      // "exact:" names a path.
      name != 'exact:' &&
      name != 'children:exact:';

  /// Why a per-app proxy target is refused, as a code the interface words
  /// (scheme, notLocal, noPort, extra, ownPort), or null. The core takes
  /// SOCKS5 or HTTP on this device without a login.
  static String? perAppProxyError(String text, TunnelSettings settings) {
    final trimmed = text.trim();
    if (trimmed.isEmpty ||
        RegExp(r'[\x00-\x20\x7f\\]').hasMatch(trimmed)) {
      return 'scheme';
    }
    final schemeEnd = trimmed.indexOf('://');
    if (schemeEnd < 0) return 'scheme';
    final rest = trimmed.substring(schemeEnd + 3);
    final tailIndex = rest.indexOf(RegExp(r'[/?#]'));
    final rawAuthority = tailIndex < 0 ? rest : rest.substring(0, tailIndex);
    final rawTail = tailIndex < 0 ? '' : rest.substring(tailIndex);
    final hostPort = rawAuthority.contains('@')
        ? rawAuthority.substring(rawAuthority.lastIndexOf('@') + 1)
        : rawAuthority;
    final portSep = hostPort.startsWith('[')
        ? (hostPort.indexOf(']:') >= 0 ? hostPort.indexOf(']:') + 1 : -1)
        : hostPort.indexOf(':');
    if (portSep >= 0) {
      final rawPort = hostPort.substring(portSep + 1);
      if (rawPort.isNotEmpty && !RegExp(r'^[0-9]+$').hasMatch(rawPort)) {
        return 'scheme';
      }
    }
    final uri = Uri.tryParse(trimmed);
    if (uri == null || !{'socks', 'socks5', 'http'}.contains(uri.scheme)) {
      return 'scheme';
    }
    final int port;
    try {
      port = uri.port;
    } on FormatException {
      return 'scheme';
    }
    if (port < 0 || port > 65535) return 'scheme';
    if (uri.host != 'localhost' &&
        !(InternetAddress.tryParse(uri.host)?.isLoopback ?? false)) {
      return 'notLocal';
    }
    // HTTP defaults to port 80; SOCKS has no default.
    if (port == 0) return 'noPort';
    if (uri.userInfo.isNotEmpty ||
        rawAuthority.contains('@') ||
        !{'', '/'}.contains(uri.path) ||
        !{'', '/'}.contains(rawTail) ||
        uri.hasQuery ||
        uri.hasFragment) {
      return 'extra';
    }
    if (port == settings.socksPort ||
        settings.httpInboundEnabled && port == settings.httpPort) {
      return 'ownPort';
    }
    return null;
  }

  final int memoryLimitMB;
  final int idleTimeoutSeconds;
  final int tcpMaxConnections;
  final int udpMaxConnections;
  final bool sniffingEnabled;
  final bool monitoringEnabled;

  /// One of [logLevels]; the core keeps lines at this severity and above.
  final String logLevel;
  static const logLevels = ['none', 'error', 'warning', 'info', 'debug'];
  // Connection metadata for troubleshooting; the core records only while this is on,
  // in a [recordingBuild].
  final bool recordDiagnostics;
  final bool hideVPNIcon;
  // Linux: connections that arrive from outside are answered outside the tunnel,
  // so a server keeps SSH and its published ports while the VPN is on.
  final bool answerInbound;
  final List<String> includedRoutes;
  final List<String> excludedRoutes;

  // Every VPN core refuses to enforce default routes, which the defaults include.
  /// What route enforcement conflicts with, as a code the interface words
  /// (includeAllNetworks, blockWithoutVPN, defaultRoutes), or null.
  String? get routeEnforcementError {
    if (!enforceRoutes) return null;
    if (includeAllNetworks) return 'includeAllNetworks';
    if (blockWithoutVPN) return 'blockWithoutVPN';
    if (includedRoutes.any((route) => RegExp(r'/0+$').hasMatch(route.trim()))) {
      return 'defaultRoutes';
    }
    return null;
  }

  Map<String, Object?> toMap() => <String, Object?>{
    'schemaVersion': schemaVersion,
    'fragmentationEnabled': fragmentationEnabled,
    'fragmentPackets': fragmentPackets,
    'fragmentLength': fragmentLength,
    'fragmentInterval': fragmentInterval,
    'muxEnabled': muxEnabled,
    'tlsFingerprint': tlsFingerprint,
    'preferredIP': preferredIP,
    'profilePreferredIP': profilePreferredIP == 'inherit'
        ? null
        : profilePreferredIP,
    'profileDNSMode': profileDNSMode,
    'customDNS': customDNS,
    'httpInboundEnabled': httpInboundEnabled,
    'socksPort': socksPort,
    'httpPort': httpPort,
    'allowLAN': allowLAN,
    'inboundAuthEnabled': inboundAuthEnabled,
    'onDemandEnabled': onDemandEnabled,
    'connectOnUntrustedWiFi': connectOnUntrustedWiFi,
    'trustedWiFiNetworks': trustedWiFiNetworks,
    'subscriptionAutoUpdateHours': subscriptionAutoUpdateHours,
    'enforceRoutes': enforceRoutes,
    'includeAllNetworks': includeAllNetworks,
    'protectOnFailure': protectOnFailure,
    'blockWithoutVPN': blockWithoutVPN,
    'disconnectOnSleep': disconnectOnSleep,
    'useDNSFromJSON': useDNSFromJSON,
    'resolveServer': resolveServer,
    'xrayTunEnabled': xrayTunEnabled,
    'systemProxyEnabled': systemProxyEnabled,
    'perAppMode': perAppMode,
    'perAppProcesses': perAppProcesses,
    'perAppTargets': perAppTargets,
    'memoryLimitMB': memoryLimitMB,
    'idleTimeoutSeconds': idleTimeoutSeconds,
    'tcpMaxConnections': tcpMaxConnections,
    'udpMaxConnections': udpMaxConnections,
    'sniffingEnabled': sniffingEnabled,
    'monitoringEnabled': monitoringEnabled,
    'logLevel': logLevel,
    'recordDiagnostics': recordDiagnostics,
    'hideVPNIcon': hideVPNIcon,
    'answerInbound': answerInbound,
    'includedRoutes': includedRoutes,
    'excludedRoutes': excludedRoutes,
  };

  /// Portable settings subset sent to Rust `settingsPlan`; platform-only fields
  /// (`xrayTunEnabled`, `systemProxyEnabled`, `blockWithoutVPN`, `perApp*`, etc.)
  /// stay in the desktop host.
  Map<String, Object?> portableMap() => <String, Object?>{
    'schemaVersion': schemaVersion,
    'socksPort': socksPort,
    'httpPort': httpPort,
    'httpInboundEnabled': httpInboundEnabled,
    'allowLAN': allowLAN,
    'inboundAuthEnabled': inboundAuthEnabled,
    'subscriptionAutoUpdateHours': subscriptionAutoUpdateHours,
    'preferredIP': preferredIP,
    'profilePreferredIP': profilePreferredIP == 'inherit'
        ? null
        : profilePreferredIP,
    'profileDNSMode': profileDNSMode,
    'useDNSFromJSON': useDNSFromJSON,
    if (customDNS != null) 'customDNS': customDNS,
    'sniffingEnabled': sniffingEnabled,
    'fragmentationEnabled': fragmentationEnabled,
    'fragmentPackets': fragmentPackets,
    'fragmentLength': fragmentLength,
    'fragmentInterval': fragmentInterval,
    'muxEnabled': muxEnabled,
    'tlsFingerprint': tlsFingerprint,
    'memoryLimitMB': memoryLimitMB,
    'idleTimeoutSeconds': idleTimeoutSeconds,
    'tcpMaxConnections': tcpMaxConnections,
    'udpMaxConnections': udpMaxConnections,
    'logLevel': logLevel,
    'includedRoutes': includedRoutes,
    'excludedRoutes': excludedRoutes,
    'trustedWiFiNetworks': trustedWiFiNetworks,
  };

  TunnelSettings copyWith({
    bool? fragmentationEnabled,
    String? fragmentPackets,
    String? fragmentLength,
    String? fragmentInterval,
    bool? muxEnabled,
    String? tlsFingerprint,
    String? preferredIP,
    String? profilePreferredIP,
    String? profileDNSMode,
    Map<String, Object?>? customDNS,
    bool? httpInboundEnabled,
    int? socksPort,
    int? httpPort,
    bool? allowLAN,
    bool? inboundAuthEnabled,
    bool? onDemandEnabled,
    bool? connectOnUntrustedWiFi,
    List<String>? trustedWiFiNetworks,
    int? subscriptionAutoUpdateHours,
    bool? enforceRoutes,
    bool? includeAllNetworks,
    bool? protectOnFailure,
    bool? blockWithoutVPN,
    bool? disconnectOnSleep,
    bool? useDNSFromJSON,
    bool? resolveServer,
    bool? xrayTunEnabled,
    bool? systemProxyEnabled,
    String? perAppMode,
    List<String>? perAppProcesses,
    Map<String, String>? perAppTargets,
    int? memoryLimitMB,
    int? idleTimeoutSeconds,
    int? tcpMaxConnections,
    int? udpMaxConnections,
    bool? sniffingEnabled,
    bool? monitoringEnabled,
    String? logLevel,
    bool? recordDiagnostics,
    bool? hideVPNIcon,
    bool? answerInbound,
    List<String>? includedRoutes,
    List<String>? excludedRoutes,
  }) => TunnelSettings(
    schemaVersion: schemaVersion,
    fragmentationEnabled: fragmentationEnabled ?? this.fragmentationEnabled,
    fragmentPackets: fragmentPackets ?? this.fragmentPackets,
    fragmentLength: fragmentLength ?? this.fragmentLength,
    fragmentInterval: fragmentInterval ?? this.fragmentInterval,
    muxEnabled: muxEnabled ?? this.muxEnabled,
    tlsFingerprint: tlsFingerprint ?? this.tlsFingerprint,
    preferredIP: preferredIP ?? this.preferredIP,
    profilePreferredIP: profilePreferredIP ?? this.profilePreferredIP,
    profileDNSMode: profileDNSMode ?? this.profileDNSMode,
    customDNS: customDNS ?? this.customDNS,
    httpInboundEnabled: httpInboundEnabled ?? this.httpInboundEnabled,
    socksPort: socksPort ?? this.socksPort,
    httpPort: httpPort ?? this.httpPort,
    allowLAN: allowLAN ?? this.allowLAN,
    inboundAuthEnabled: inboundAuthEnabled ?? this.inboundAuthEnabled,
    inboundCredentialsConfigured: inboundCredentialsConfigured,
    onDemandEnabled: onDemandEnabled ?? this.onDemandEnabled,
    connectOnUntrustedWiFi:
        connectOnUntrustedWiFi ?? this.connectOnUntrustedWiFi,
    trustedWiFiNetworks: trustedWiFiNetworks ?? this.trustedWiFiNetworks,
    subscriptionAutoUpdateHours:
        subscriptionAutoUpdateHours ?? this.subscriptionAutoUpdateHours,
    enforceRoutes: enforceRoutes ?? this.enforceRoutes,
    includeAllNetworks: includeAllNetworks ?? this.includeAllNetworks,
    protectOnFailure: protectOnFailure ?? this.protectOnFailure,
    blockWithoutVPN: blockWithoutVPN ?? this.blockWithoutVPN,
    disconnectOnSleep: disconnectOnSleep ?? this.disconnectOnSleep,
    useDNSFromJSON: useDNSFromJSON ?? this.useDNSFromJSON,
    resolveServer: resolveServer ?? this.resolveServer,
    xrayTunEnabled: xrayTunEnabled ?? this.xrayTunEnabled,
    systemProxyEnabled: systemProxyEnabled ?? this.systemProxyEnabled,
    perAppMode: perAppMode ?? this.perAppMode,
    perAppProcesses: perAppProcesses ?? this.perAppProcesses,
    perAppTargets: perAppTargets ?? this.perAppTargets,
    memoryLimitMB: memoryLimitMB ?? this.memoryLimitMB,
    idleTimeoutSeconds: idleTimeoutSeconds ?? this.idleTimeoutSeconds,
    tcpMaxConnections: tcpMaxConnections ?? this.tcpMaxConnections,
    udpMaxConnections: udpMaxConnections ?? this.udpMaxConnections,
    sniffingEnabled: sniffingEnabled ?? this.sniffingEnabled,
    monitoringEnabled: monitoringEnabled ?? this.monitoringEnabled,
    logLevel: logLevel ?? this.logLevel,
    recordDiagnostics: recordDiagnostics ?? this.recordDiagnostics,
    hideVPNIcon: hideVPNIcon ?? this.hideVPNIcon,
    answerInbound: answerInbound ?? this.answerInbound,
    includedRoutes: includedRoutes ?? this.includedRoutes,
    excludedRoutes: excludedRoutes ?? this.excludedRoutes,
  );
}

/// Encodes [value] as JSON with every map's keys sorted lexicographically so
/// equivalent payloads compare equal regardless of platform map iteration order.
String canonicalJsonEncode(Object? value) {
  Object? canonical(Object? item) {
    if (item is Map) {
      final entries = <MapEntry<String, Object?>>[];
      for (final entry in item.entries) {
        final key = entry.key;
        if (key is! String) throw JsonUnsupportedObjectError(item);
        entries.add(MapEntry(key, canonical(entry.value)));
      }
      entries.sort((a, b) => a.key.compareTo(b.key));
      return {for (final entry in entries) entry.key: entry.value};
    }
    if (item is List) {
      return [for (final element in item) canonical(element)];
    }
    return item;
  }

  return jsonEncode(canonical(value));
}

final class SubscriptionSnapshot {
  const SubscriptionSnapshot({
    required this.subscriptions,
    this.selectedNodeId,
    this.signature,
    this.catalogVersion = 1,
    this.revision = 0,
    this.policyGroups = const <PolicyGroup>[],
  });

  factory SubscriptionSnapshot.fromMap(Map<String, Object?> value) {
    final groups =
        value['subscriptions'] as List<Object?>? ?? const <Object?>[];
    String? signature;
    try {
      signature = canonicalJsonEncode(value);
    } on Object {
      signature = null;
    }
    return SubscriptionSnapshot(
      signature: signature,
      selectedNodeId: value['selectedNodeId'] as String?,
      catalogVersion: value['catalogVersion'] as int? ?? 1,
      revision: value['revision'] as int? ?? 0,
      policyGroups: [
        for (final item in value['policyGroups'] as List? ?? const [])
          if (item is Map)
            PolicyGroup.fromMap(Map<String, Object?>.from(item)),
      ],
      subscriptions: groups
          .map(
            (item) => SubscriptionGroup.fromMap(
              Map<String, Object?>.from(item! as Map),
            ),
          )
          .toList(growable: false),
    );
  }

  final List<SubscriptionGroup> subscriptions;
  final String? selectedNodeId;
  final int catalogVersion;
  final int revision;
  final List<PolicyGroup> policyGroups;

  /// Encoded source map, when known; equal signatures describe equal snapshots.
  final String? signature;
}

enum SubscriptionRisk { cleartextHttp, loopbackTarget, privateTarget }

SubscriptionRisk _subscriptionRisk(Object? code) => switch (code) {
  'cleartext_http' => SubscriptionRisk.cleartextHttp,
  'loopback_target' => SubscriptionRisk.loopbackTarget,
  'private_target' => SubscriptionRisk.privateTarget,
  _ => throw const FormatException('Unknown subscription risk.'),
};

final class SubscriptionSafetyWarning {
  const SubscriptionSafetyWarning({
    required this.subscriptionId,
    required this.risks,
    required this.challenge,
    this.destinations = const <String>[],
  });

  factory SubscriptionSafetyWarning.fromMap(Map<String, Object?> value) {
    final codes = value['riskCodes'] as List<Object?>? ?? const <Object?>[];
    final risks = codes.map(_subscriptionRisk).toList(growable: false);
    if (risks.isEmpty) {
      throw const FormatException('Subscription warning has no risks.');
    }
    return SubscriptionSafetyWarning(
      subscriptionId: value['subscriptionId']! as String,
      risks: risks,
      challenge: value['challenge']! as String,
      destinations: (value['destinations'] as List<Object?>? ?? const [])
          .whereType<String>()
          .toList(growable: false),
    );
  }

  final String subscriptionId;
  final List<SubscriptionRisk> risks;
  final String challenge;

  /// Scheme, host and port of each fetch this approval covers.
  final List<String> destinations;
}

final class SubscriptionOperationResult {
  const SubscriptionOperationResult({
    required this.snapshot,
    this.warning,
    this.notice,
  });

  factory SubscriptionOperationResult.fromMap(Map<String, Object?> value) {
    final warning = value['warning'];
    return SubscriptionOperationResult(
      snapshot: SubscriptionSnapshot.fromMap(
        Map<String, Object?>.from(value['subscriptions']! as Map),
      ),
      warning: warning == null
          ? null
          : SubscriptionSafetyWarning.fromMap(
              Map<String, Object?>.from(warning as Map),
            ),
      notice: value['notice'] as String?,
    );
  }

  final SubscriptionSnapshot snapshot;
  final SubscriptionSafetyWarning? warning;

  /// What the refresh changed that the user should know, worded by macOS
  /// (the selected server it replaced); Windows and Linux use the listener.
  final String? notice;
}

/// A subscription download failure's short label and its text, which says whether
/// the device, the network or the provider must act. Desktop errors and the interface share it.
const subscriptionFailures = <String, (String, String)>{
  'fetch_failed': (
    'Download failed',
    'The download failed. Check this device’s network, then retry.',
  ),
  'dns_failed': (
    'Address lookup failed',
    'The address could not be looked up. Check this device’s network and DNS, then retry.',
  ),
  'provider_unreachable': (
    'Provider unreachable',
    'The provider’s server did not answer. Your network may block it, or it is down. Retry later or ask the provider for a mirror.',
  ),
  'provider_error': (
    'Provider error',
    'The provider’s server reported an error. Nothing is wrong with Elarni or this device; retry later.',
  ),
  'rate_limited': (
    'Rate limited',
    'The provider is limiting requests. Elarni retries later; wait before refreshing again.',
  ),
  'subscription_denied': (
    'Access refused',
    'The provider refused the request. The subscription may have expired, run out of traffic or reached its device limit. Contact the provider.',
  ),
  'subscription_unavailable': (
    'Link removed',
    'The provider removed or changed this link. Ask the provider for a new one.',
  ),
  // A feed only Happ can decrypt (an Encrypt-Tag header and ?key= in its URL).
  'encrypted_feed': (
    'Encrypted for another app',
    'The provider encrypted this subscription for another app, such as Happ, and Elarni cannot read it. Ask the provider for a link without encryption.',
  ),
};

/// Canonical desktop wire statuses emitted by both macOS and Windows/Linux.
const canonicalDesktopSubscriptionStatuses = <String>{
  'ready',
  'refreshing',
  'pending',
  'approval_required',
  'refresh_failed',
  'device_required',
  'device_limit',
};

/// Normalizes a desktop subscription status to the canonical wire vocabulary.
/// Legacy Windows/Linux status words (`needsApproval`, `failed` + `refreshError`)
/// are accepted for backwards compatibility with older snapshots and fixtures.
String canonicalDesktopSubscriptionStatus(
  String status, [
  Object? refreshError,
]) => switch ((status, refreshError)) {
  ('needsApproval', _) => 'approval_required',
  ('failed', 'hwid_required') => 'device_required',
  ('failed', 'hwid_limit') => 'device_limit',
  ('failed', _) => 'refresh_failed',
  (final canonical, _) => canonical,
};

final class SubscriptionGroup {
  static bool validFallbackHost(String host) {
    final bracketed = host.startsWith('[') && host.endsWith(']');
    final uri = Uri.tryParse('https://$host');
    return host.isNotEmpty &&
        host.length <= 253 &&
        RegExp(r'^[a-zA-Z0-9.\-:\[\]]+$').hasMatch(host) &&
        (bracketed ||
            (!host.contains(':') &&
                !host.contains('[') &&
                !host.contains(']'))) &&
        uri != null &&
        uri.host.isNotEmpty &&
        uri.userInfo.isEmpty &&
        !uri.hasPort &&
        uri.path.isEmpty &&
        !uri.hasQuery &&
        !uri.hasFragment;
  }

  const SubscriptionGroup({
    required this.id,
    required this.name,
    required this.status,
    required this.nodes,
    this.risks = const <SubscriptionRisk>[],
    this.lastSuccessfulFetch,
    this.metadata = const <String, Object?>{},
    this.actions = const <String>[],
    this.format = 'source',
    this.isLocal = false,
    this.fallbackHosts = const <String>[],
    this.fetchOptions = const <String, String>{},
    this.hiddenNodes = const [],
    this.notices = const <String>[],
  });

  factory SubscriptionGroup.fromMap(Map<String, Object?> value) {
    final nodes = value['nodes'] as List<Object?>? ?? const <Object?>[];
    return SubscriptionGroup(
      id: value['id']! as String,
      name: value['name']! as String,
      status: canonicalDesktopSubscriptionStatus(
        value['status']! as String,
        value['refreshError'],
      ),
      risks: (value['riskCodes'] as List<Object?>? ?? const <Object?>[])
          .map(_subscriptionRisk)
          .toList(growable: false),
      lastSuccessfulFetch: (value['lastSuccessfulFetch'] as num?)?.toDouble(),
      metadata: Map<String, Object?>.from(
        value['metadata'] as Map? ?? const {},
      ),
      actions: (value['actions'] as List<Object?>? ?? const []).cast<String>(),
      format: value['format'] as String? ?? 'source',
      isLocal: value['isLocal'] as bool? ?? false,
      fallbackHosts: List<String>.from(
        value['fallbackHosts'] as List? ?? const <String>[],
      ),
      // 0.3.6 stored a headless client's non-text options; skip them so the catalog stays readable.
      fetchOptions: {
        for (final MapEntry(:key, value: option)
            in (value['fetchOptions'] as Map? ?? const {}).entries)
          if (option is String) key as String: option,
      },
      hiddenNodes: [
        for (final item in value['hiddenNodes'] as List? ?? const [])
          (id: item['id'] as String, name: item['name'] as String),
      ],
      notices: List<String>.from(value['notices'] as List? ?? const []),
      nodes: nodes
          .map(
            (item) => SubscriptionNode.fromMap(
              Map<String, Object?>.from(item! as Map),
            ),
          )
          .toList(growable: false),
    );
  }

  final String id;
  final String name;
  final String status;
  final List<SubscriptionRisk> risks;
  final double? lastSuccessfulFetch;
  final List<SubscriptionNode> nodes;
  final Map<String, Object?> metadata;
  final List<String> actions;
  final String format;
  final bool isLocal;
  final List<String> fallbackHosts;
  final Map<String, String> fetchOptions;

  /// Provider servers the user hid; refreshes keep them out of [nodes].
  final List<({String id, String name})> hiddenNodes;

  /// The provider's message lines of the last refresh, such as the traffic
  /// left; at most five, shown under the subscription's name.
  final List<String> notices;
}

/// Parsed provider location metadata produced by `elarni-domain`'s `serverLocation`.
final class ParsedServerLocation {
  const ParsedServerLocation({
    this.code,
    this.russianEntry = false,
    this.displayName,
  });

  factory ParsedServerLocation.fromMap(Map<String, Object?> value) =>
      ParsedServerLocation(
        code: value['code'] is String && (value['code']! as String).isNotEmpty
            ? value['code']! as String
            : null,
        russianEntry: value['russianEntry'] == true,
        displayName: value['displayName'] as String?,
      );

  static final _cache = <String, ParsedServerLocation>{};

  static ParsedServerLocation? lookup(String name) => _cache[name];

  static void remember(String name, ParsedServerLocation parsed) {
    // shortcut: drops the whole cache at a cap, enough for provider lists.
    if (_cache.length >= 8192) _cache.clear();
    _cache[name] = parsed;
  }

  static void clearCache() => _cache.clear();

  final String? code;
  final bool russianEntry;
  final String? displayName;
}

final class SubscriptionNode {
  const SubscriptionNode({
    required this.id,
    required this.name,
    required this.protocol,
    required this.transport,
    required this.security,
    required this.selected,
    this.format = 'xrayOutbound',
    this.serverRouting = false,
    this.groups = const [],
    this.ipPreference,
    this.favorite = false,
    this.configurationRevision,
    this.lastSuccessAt,
    this.lastSuccessCurrent = false,
    this.probeKeys = const {},
    this.location,
    this.eligibility,
  });

  factory SubscriptionNode.fromMap(Map<String, Object?> value) {
    final name = value['name']! as String;
    final rawLocation = value['location'];
    final location = rawLocation is Map
        ? ParsedServerLocation.fromMap(Map<String, Object?>.from(rawLocation))
        : null;
    if (location != null) ParsedServerLocation.remember(name, location);
    return SubscriptionNode(
      id: value['id']! as String,
      name: name,
      protocol: value['protocol']! as String,
      transport: value['transport']! as String,
      security: value['security']! as String,
      selected: value['selected']! as bool,
      format: value['format'] as String? ?? 'xrayOutbound',
      serverRouting: value['serverRouting'] == true,
      ipPreference: value['ipPreference'] as String?,
      favorite: value['favorite'] == true,
      configurationRevision: value['configurationRevision'] as String?,
      lastSuccessAt: (value['lastSuccessAt'] as num?)?.toDouble(),
      lastSuccessCurrent: value['lastSuccessCurrent'] == true,
      probeKeys: {
        for (final key in value['probeKeys'] as List? ?? const [])
          if (key is String) key,
      },
      groups: (value['groups'] as List<Object?>? ?? const [])
          .map(
            (item) => ProfileGroupChoice.fromMap(
              Map<String, Object?>.from(item! as Map),
            ),
          )
          .toList(),
      location: location,
      eligibility: switch (value['policyEligible']) {
        true => 'eligible',
        false =>
          value['policyIneligibleReason'] as String? ??
              value['eligibility'] as String? ??
              'ineligible',
        _ => value['eligibility'] as String?,
      },
    );
  }

  final String id;
  final String name;
  final String protocol;
  final String transport;
  final String security;
  final bool selected;
  final String format;

  /// Whether this server is a full Xray configuration whose own routing graph
  /// decides connections delegated to Proxy.
  final bool serverRouting;
  final List<ProfileGroupChoice> groups;
  final String? ipPreference;
  final bool favorite, lastSuccessCurrent;
  final String? configurationRevision;
  final double? lastSuccessAt;
  // The hosts a probe dials and the SNI its handshake names: tests that
  // share one are spaced (hashed on Apple platforms).
  final Set<String> probeKeys;
  final ParsedServerLocation? location;
  final String? eligibility;
  String get revision => configurationRevision ?? id;
  bool get isVPN => format != 'telegram';
}

final class ProfileGroupChoice {
  const ProfileGroupChoice({
    required this.name,
    required this.options,
    required this.selected,
    this.type = 'select',
  });
  factory ProfileGroupChoice.fromMap(Map<String, Object?> value) {
    final options = (value['options']! as List).cast<String>();
    final selected = value['selected'] as String?;
    return ProfileGroupChoice(
      name: value['name']! as String,
      options: options,
      selected: selected ?? (options.isNotEmpty ? options.first : ''),
      type: value['type'] as String? ?? 'select',
    );
  }
  final String name;
  final List<String> options;
  final String selected;
  final String type;
  bool get isManualSelect => type == 'select';
}

final class NodeSelectionResult {
  const NodeSelectionResult({required this.state, required this.subscriptions});

  final String state;
  final SubscriptionSnapshot subscriptions;
}

final class RoutingSnapshot {
  const RoutingSnapshot({
    required this.profiles,
    required this.assignments,
    this.duplicatedId,
    this.createdId,
    this.catalogVersion = 1,
    this.revision = 0,
    this.policyGroups = const <PolicyGroup>[],
  });

  factory RoutingSnapshot.fromMap(Map<String, Object?> value) =>
      RoutingSnapshot(
        profiles: (value['profiles'] as List<Object?>? ?? const <Object?>[])
            .map(
              (item) => RoutingProfile.fromMap(
                Map<String, Object?>.from(item! as Map),
              ),
            )
            .toList(growable: false),
        assignments: Map<String, String>.from(
          value['assignments'] as Map? ?? const <String, String>{},
        ),
        duplicatedId: value['duplicatedId'] as String?,
        createdId: value['createdId'] as String?,
        catalogVersion: value['catalogVersion'] as int? ?? 1,
        revision: value['revision'] as int? ?? 0,
        policyGroups: [
          for (final item in value['policyGroups'] as List? ?? const [])
            if (item is Map)
              PolicyGroup.fromMap(Map<String, Object?>.from(item)),
        ],
      );

  final List<RoutingProfile> profiles;
  final Map<String, String> assignments;
  // Returned by duplicateRoutingProfile so the page opens the exact copy.
  final String? duplicatedId;
  // Returned by createRoutingProfile: the profile New profile saved.
  final String? createdId;
  final int catalogVersion;
  final int revision;
  final List<PolicyGroup> policyGroups;
}

/// Per-list status of a routing profile's managed domain source.
typedef ManagedSourceStatus = ({
  String id,
  double? lastSuccessfulFetch,
  String? error,
});

const desktopManagedApprovalMessage =
    'This source needs approval before it can be contacted.';
const desktopManagedFetchFailedMessage =
    'The download failed. Check this device’s network, then retry.';

/// Normalizes a desktop routing profile origin to `'subscription'` or `'manual'`.
String canonicalDesktopRoutingSource(
  Object? source, {
  Object? providerSubscriptionId,
}) =>
    (providerSubscriptionId is String && providerSubscriptionId.isNotEmpty) ||
            source == 'subscription' ||
            source == 'provider'
        ? 'subscription'
        : 'manual';

List<ManagedSourceStatus> parseDesktopManagedStatus(Object? raw) => [
  for (final item in raw as List? ?? const [])
    if (item case {'id': final String id})
      (
        id: id,
        lastSuccessfulFetch: (item['lastSuccessfulFetch'] as num?)?.toDouble(),
        error: item['error'] is String && (item['error']! as String).isNotEmpty
            ? item['error']! as String
            : null,
      ),
];

/// Resolves canonical managed-list error code and summary text, falling back to
/// per-list `managedStatus` categories for older macOS snapshots.
({String? code, String? message}) canonicalDesktopManagedError({
  Object? code,
  Object? message,
  List<ManagedSourceStatus> managedStatus = const [],
}) {
  final text = message is String && message.isNotEmpty ? message : null;
  final errorCode = code is String && code.isNotEmpty ? code : null;
  if (text != null) {
    return (code: errorCode, message: text);
  }
  if (errorCode != null) {
    return (
      code: errorCode,
      message: switch (errorCode) {
        'approval_required' => desktopManagedApprovalMessage,
        'fetch_failed' => desktopManagedFetchFailedMessage,
        _ =>
          subscriptionFailures[errorCode]?.$2 ??
              desktopManagedFetchFailedMessage,
      },
    );
  }
  final category = managedStatus
      .map((item) => item.error)
      .whereType<String>()
      .firstOrNull;
  return switch (category) {
    null => (code: null, message: null),
    'authorization' => (
      code: 'approval_required',
      message: desktopManagedApprovalMessage,
    ),
    _ => (code: 'fetch_failed', message: desktopManagedFetchFailedMessage),
  };
}

final class RoutingProfile {
  const RoutingProfile({
    required this.id,
    required this.name,
    required this.source,
    required this.edited,
    required this.enabled,
    required this.geofileStatus,
    required this.json,
    this.geofiles = const [],
    this.geofileError,
    this.geofileErrorCode,
    this.reductionStatus = 'disabled',
    this.skippedGeodata = const [],
    this.providerSubscriptionId,
    this.managedStatus = const [],
    this.managedError,
    this.managedErrorCode,
    this.managedLists = const {},
    this.managedRevisions = const {},
    this.policy,
  });

  bool get fromSubscription =>
      canonicalDesktopRoutingSource(source) == 'subscription';

  factory RoutingProfile.fromMap(Map<String, Object?> value) {
    final managedStatus = parseDesktopManagedStatus(value['managedStatus']);
    final managed = canonicalDesktopManagedError(
      code: value['managedErrorCode'],
      message: value['managedError'],
      managedStatus: managedStatus,
    );
    return RoutingProfile(
      id: value['id']! as String,
      name: value['name']! as String,
      source: canonicalDesktopRoutingSource(
        value['source'],
        providerSubscriptionId: value['providerSubscriptionId'],
      ),
      edited: value['edited']! as bool,
      enabled: value['enabled']! as bool,
      geofileStatus: value['geofileStatus']! as String,
      json: value['json']! as String,
      geofiles: (value['geofiles'] as List? ?? const [])
          .map((item) => Map<String, Object?>.from(item as Map))
          .toList(),
      geofileError: value['geofileError'] as String?,
      geofileErrorCode: value['geofileErrorCode'] as String?,
      reductionStatus: value['reductionStatus'] as String? ?? 'disabled',
      skippedGeodata: List<String>.from(
        value['skippedGeodata'] as List? ?? const [],
      ),
      providerSubscriptionId: value['providerSubscriptionId'] as String?,
      managedStatus: managedStatus,
      managedError: managed.message,
      managedErrorCode: managed.code,
      managedLists: _parseManagedLists(value['managedLists'] ?? value['lists']),
      managedRevisions: _parseManagedRevisions(
        value['managedRevisions'],
        value['managedLists'] ?? value['lists'],
      ),
      policy: value['policy'] is Map
          ? RoutingPolicy.fromMap(
              Map<String, Object?>.from(value['policy']! as Map),
            )
          : null,
    );
  }

  static Map<String, List<String>> _parseManagedLists(Object? raw) {
    if (raw is! Map || raw.isEmpty) return const {};
    final out = <String, List<String>>{};
    for (final MapEntry(:key, :value) in raw.entries) {
      if (key is! String || key.isEmpty) continue;
      if (value is List) {
        out[key] = List.unmodifiable([
          for (final item in value)
            if (item is String) item,
        ]);
      } else if (value is Map &&
          value['state'] == 'ready' &&
          value['domains'] is List) {
        out[key] = List.unmodifiable([
          for (final item in value['domains']! as List)
            if (item is String) item,
        ]);
      }
    }
    return out.isEmpty ? const {} : Map.unmodifiable(out);
  }

  static Map<String, String> _parseManagedRevisions(
    Object? rawRevs,
    Object? rawLists,
  ) {
    final out = <String, String>{};
    if (rawLists is Map) {
      for (final MapEntry(:key, :value) in rawLists.entries) {
        if (key is String &&
            key.isNotEmpty &&
            value is Map &&
            value['revision'] is String &&
            (value['revision']! as String).isNotEmpty) {
          out[key] = value['revision']! as String;
        }
      }
    }
    if (rawRevs is Map) {
      for (final MapEntry(:key, :value) in rawRevs.entries) {
        if (key is String &&
            key.isNotEmpty &&
            value is String &&
            value.isNotEmpty) {
          out[key] = value;
        }
      }
    }
    return out.isEmpty ? const {} : Map.unmodifiable(out);
  }
  final String id;
  final String name;
  final String source;
  final bool edited;
  final bool enabled;
  final String geofileStatus;
  final String json;
  final List<Map<String, Object?>> geofiles;
  final String? geofileError;
  // The failures' codes, which the interface words. macOS, and geofile
  // failures saved by older versions, have the message alone.
  final String? geofileErrorCode;
  final String reductionStatus;
  // Codes the geofiles lack, which Direct, Block and domestic DNS rules skip.
  final List<String> skippedGeodata;
  final String? providerSubscriptionId;
  final List<ManagedSourceStatus> managedStatus;
  // Why the last managed list refresh failed; the lists in use are kept.
  final String? managedError;
  final String? managedErrorCode;
  final Map<String, List<String>> managedLists;
  final Map<String, String> managedRevisions;
  final RoutingPolicy? policy;
}

/// Derives searchable [PolicyServerOption] entries from [snapshot], preserving
/// subscription disambiguation and including hidden nodes as disabled choices.
List<PolicyServerOption> policyServerOptionsFromSnapshot(
  SubscriptionSnapshot snapshot, {
  Map<ServerRef, String> eligibilityOverrides = const {},
}) {
  String derive(SubscriptionNode node) {
    if (!node.isVPN) return 'ineligible';
    final proto = node.protocol.toLowerCase();
    if (proto == 'freedom' || proto == 'blackhole') return 'ineligible';
    if (node.protocol == 'Xray profile' && node.groups.isEmpty) {
      return 'ambiguous';
    }
    return 'eligible';
  }

  return [
    for (final group in snapshot.subscriptions) ...[
      for (final node in group.nodes)
        PolicyServerOption(
          ref: ServerRef(subscriptionId: group.id, nodeId: node.id),
          name: node.name,
          subscriptionName: group.name,
          protocol: node.protocol,
          eligibility:
              eligibilityOverrides[ServerRef(
                subscriptionId: group.id,
                nodeId: node.id,
              )] ??
              node.eligibility ??
              derive(node),
        ),
      for (final hidden in group.hiddenNodes)
        PolicyServerOption(
          ref: ServerRef(subscriptionId: group.id, nodeId: hidden.id),
          name: hidden.name,
          subscriptionName: group.name,
          protocol: '',
          hidden: true,
          eligibility: 'ineligible',
        ),
    ],
  ];
}
