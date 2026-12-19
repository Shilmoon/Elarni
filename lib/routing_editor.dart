import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:flutter/cupertino.dart' show CupertinoIcons;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'elarni_widgets.dart';
import 'latest_request.dart';
import 'per_app_routing.dart' show policyServerLabels;
import 'routing_explain.dart';
import 'routing_overview.dart';
import 'routing_policy.dart';
import 'routing_rule_text.dart';
import 'routing_rules_editor.dart';
import 'strings.dart';

/// What the app asks an open editor before it leaves it.
final class RoutingEditorDraft {
  RoutingEditorDraft({this.openedRevision = 0});

  /// Whether Save would change the profile.
  bool dirty = false;

  /// Catalog revision captured when this draft was opened or explicitly reloaded.
  int openedRevision;
}

/// A routing profile's editor, as a page of the Routing page: the rules, DNS
/// and advanced settings, with a site check and what Save will change.
class RoutingEditor extends StatefulWidget {
  const RoutingEditor({
    super.key,
    required this.json,
    required this.explain,
    this.onSave,
    this.onClose,
    this.initialSection = 0,
    this.geofiles = const [],
    this.draft,
    this.serverCarriesUdp = true,
    this.overviewSettle = const Duration(milliseconds: 150),
    this.describeSettle,
    this.checkSettle,
    this.customDns = false,
    this.systemDnsUnavailable = false,
    this.systemDnsNotice,
    this.policyEnabled = false,
    this.initialPolicy,
    this.servers = const [],
    this.policyGroups = const [],
    this.linkedGroupCounts = const {},
    this.onSaveWithPolicy,
    this.onCreateGroup,
    this.onEditGroup,
    this.onDeleteGroup,
    this.runningSnapshotDiverged = false,
    this.pendingRepairCount = 0,
    this.onOpenRepair,
    this.onReload,
  });
  final String json;

  /// Settings > DNS's Custom DNS: the DNS section alone, under its own title
  /// and scope, with no geodata lists; Save gives only the domain's Custom DNS fields.
  final bool customDns;

  /// App-lifetime explanation client backed by `elarni-domain`.
  final RoutingExplainClient explain;
  final Future<bool> Function(String)? onSave;

  /// Policy-aware save callback: [policy] is `null` for untouched legacy v1
  /// profiles, and [policyOnly] is `true` when only local policy/order/target
  /// bindings changed so verified managed lists keep their content and digests.
  final Future<bool> Function(
    String json,
    RoutingPolicy? policy, {
    required bool policyOnly,
  })? onSaveWithPolicy;

  /// Enables v2 per-rule targets, custom rules, and server groups.
  final bool policyEnabled;

  /// Existing v2 local policy, or `null` for a legacy v1 profile.
  final RoutingPolicy? initialPolicy;

  /// Catalog servers eligible/disabled for target selection.
  final List<PolicyServerOption> servers;

  /// Shared catalog policy groups.
  final List<PolicyGroup> policyGroups;

  /// Number of routing profiles referencing each group ID.
  final Map<String, int> linkedGroupCounts;

  /// Group CRUD callbacks provided by the app shell.
  final Future<PolicyGroup?> Function()? onCreateGroup;
  final Future<void> Function(PolicyGroup group)? onEditGroup;
  final Future<void> Function(PolicyGroup group)? onDeleteGroup;

  /// Whether the running tunnel is still using a previous snapshot.
  final bool runningSnapshotDiverged;

  /// Number of pending identity confirmations or broken targets needing repair.
  final int pendingRepairCount;

  /// Opens the target repair flow.
  final VoidCallback? onOpenRepair;

  /// Reloads the latest profile and policy after a revision conflict.
  final Future<({String json, RoutingPolicy? policy})?> Function()? onReload;

  /// Called with the saved profile, or null on Cancel; without it the editor
  /// closes its route.
  final void Function(String? saved)? onClose;
  final int initialSection;

  /// The profile's geofiles as its state reports them, to read their lists.
  final List<Map<String, Object?>> geofiles;
  final RoutingEditorDraft? draft;

  /// Whether the chosen server carries UDP; an HTTP server does not.
  final bool serverCarriesUdp;

  /// Debounce before querying `routingOverview` on draft edits; tests inject
  /// [Duration.zero].
  final Duration overviewSettle;

  /// Debounce before querying `routingDescribe` on typed-rule edits; defaults
  /// to [overviewSettle].
  final Duration? describeSettle;

  /// Debounce before querying `routingCheck` in the check panel; defaults to
  /// [overviewSettle].
  final Duration? checkSettle;

  /// The kill switch keeps lookups off the network (Apple's Include all
  /// networks): System DNS names go to the resolvers instead.
  final bool systemDnsUnavailable;

  /// Why the running tunnel's System DNS cannot ask the network (Windows
  /// VPN), said in place of where its names go; null while it can.
  final String? systemDnsNotice;

  @override
  State<RoutingEditor> createState() => _RoutingEditorState();
}

class _RoutingEditorState extends State<RoutingEditor> {
  late Map<String, dynamic> _original;
  late Map<String, dynamic> _profile;
  final _fields = <String, TextEditingController>{};

  /// The resolvers in the order they are asked.
  final _dnsRows = <_DnsRow>[];
  List<DnsDraftRow> _placedRows = const [];

  /// The names the network's own resolver is asked for first; null when
  /// System DNS is off.
  List<String>? _system;
  final _systemAdd = TextEditingController();

  /// Host keys present when the editor opened (preserved across Undo reloads).
  List<String> _importedHosts = const [];
  bool _fakeDns = false;

  /// The profile named its second resolver's sites only by its DNS lists.
  bool _domesticDomainsAbsent = false;
  String? _implicitOwnerId;
  bool _unsupportedDns = false;
  int _nextRowId = 0;
  int _dnsLoadGeneration = 0;
  int _systemGeneration = 0;
  bool _dnsReady = false;
  bool _loadingDns = false;
  DnsComposeInput? _baselineDnsInput;
  String? _error;
  bool _staleConflict = false;
  bool _saving = false;
  RoutingPresetsData? _presets;
  var _presetsGeneration = 0;
  bool _undoing = false;
  DnsComposeData? _baselineDnsComposed;
  Map<String, dynamic>? _normalizedProfile;
  RoutingPolicy? _baselinePolicy;
  RoutingPolicy? _policy;
  final _undoStack = <({Map<String, dynamic> profile, RoutingPolicy? policy})>[];
  final _redoStack = <({Map<String, dynamic> profile, RoutingPolicy? policy})>[];
  final _editorFocus = FocusNode();
  final _pendingAdds = <void Function({bool notify})>{};
  void Function({bool notify})? _pendingSystemAdd;
  late int _section;
  List<RuleAction> _routeOrder = const [
    RuleAction.block,
    RuleAction.proxy,
    RuleAction.direct,
  ];
  bool? _proxyFallback;
  bool _initialNormalized = false;
  late String _initialRawJson;
  late Map<String, dynamic> _initialRawProfile;
  late Map<String, String> _initialListTexts;
  Object? _initialRouteOrder;
  Object? _initialGlobalProxy;

  late LatestRequest<RoutingOverviewData> _overview =
      LatestRequest<RoutingOverviewData>(settle: widget.overviewSettle)
        ..addListener(_onOverviewChanged);
  late LatestRequest<DnsComposeData> _dnsCompose =
      LatestRequest<DnsComposeData>(settle: widget.overviewSettle)
        ..addListener(_onDnsComposeChanged);
  late final LatestRequest<RoutingDraftNormalizeData> _draftNormalize =
      LatestRequest<RoutingDraftNormalizeData>(settle: Duration.zero)
        ..addListener(_onDraftNormalizeChanged);
  late final LatestRequest<RoutingDraftDescribeData> _draftDescribe =
      LatestRequest<RoutingDraftDescribeData>(settle: Duration.zero)
        ..addListener(_onDraftDescribeChanged);
  // Accumulated rule views from every successful overview, keyed by
  // (field, rule text) so identical text in site and IP fields stays distinct.
  final _labels = <(RuleField, String), RuleView>{};

  static const _legacyDnsOwnedFields = <String>[
    'RemoteDNSIp',
    'RemoteDns',
    'DomesticDNSIp',
    'DomesticDns',
    'FakeDns',
  ];

  Set<String> get _dnsOwnedFields {
    final keys = <String>{..._legacyDnsOwnedFields};
    final presets = _presets ?? widget.explain.peekPresets();
    if (presets != null) keys.addAll(presets.customDnsFields);
    final compose = _dnsCompose.value;
    if (compose != null) {
      keys
        ..addAll(compose.set.keys)
        ..addAll(compose.remove)
        ..addAll(compose.previewSet.keys)
        ..addAll(compose.previewRemove);
    }
    return keys;
  }

  static const _lists = <String>[
    'DirectSites',
    'DirectIp',
    'ProxySites',
    'ProxyIp',
    'BlockSites',
    'BlockIp',
  ];

  /// The geofile URLs by their key, with the alias the decoder also reads.
  static const _geofiles = {'Geoipurl': 'GeoipUrl', 'Geositeurl': 'GeositeUrl'};

  /// The most managed domain lists the decoder accepts.
  static const _maxSources = 125;
  static final _random = Random.secure();

  // The geofile URLs, managed domain lists and static DNS hosts are written
  // back only when edited, so an untouched profile saves as it came.
  final _geofileFields = <String, TextEditingController>{};
  final _geofileTexts = <String, String>{};
  // The geofile keys and aliases as the profile came, absent ones left out.
  final _geofileSaved = <String, Object?>{};
  final _sources =
      <({Map<String, dynamic> source, TextEditingController url})>[];
  final _hosts =
      <({TextEditingController host, TextEditingController address})>[];
  // Fields of removed rows, disposed with the editor: the frame that removes
  // a row still has its text field.
  final _removed = <TextEditingController>[];

  @override
  void initState() {
    super.initState();
    _section = widget.initialSection;
    _initFromSource(widget.json, widget.initialPolicy);
  }

  void _initFromSource(String rawJson, RoutingPolicy? initialPolicy) {
    _original = Map<String, dynamic>.from(jsonDecode(rawJson) as Map);
    final profile = _cloneProfile(_original);
    _initialRawProfile = _cloneProfile(_original);
    _initialRouteOrder = profile['RouteOrder'];
    _initialGlobalProxy = profile['GlobalProxy'];
    _initialNormalized = false;
    _normalizedProfile = null;
    _dnsReady = false;
    _geofileTexts.clear();
    _geofileSaved.clear();
    for (final MapEntry(key: key, value: alias) in _geofiles.entries) {
      _geofileTexts[key] = '${profile[key] ?? profile[alias] ?? ''}';
      for (final name in [key, alias]) {
        if (profile.containsKey(name)) _geofileSaved[name] = profile[name];
      }
    }
    _baselinePolicy = _clonePolicy(initialPolicy);
    _policy = _clonePolicy(_baselinePolicy);
    _load(profile, initial: true);
    _loadPresets();
    if (_dnsReady) _syncNormalize(_profile, notify: false);
  }

  void _loadPresets() {
    final client = widget.explain;
    final generation = ++_presetsGeneration;
    final cached = client.peekPresets();
    _presets = cached;
    if (cached != null) return;
    unawaited(
      client.routingPresets().then(
        (presets) {
          if (!mounted ||
              _presetsGeneration != generation ||
              !identical(widget.explain, client)) {
            return;
          }
          _presets = presets;
        },
        onError: (Object _) {},
      ),
    );
  }

  Future<RoutingPresetsData?> _resolvePresets() async {
    final client = widget.explain;
    final cached = _presets ?? client.peekPresets();
    if (cached != null) return _presets = cached;
    final generation = _presetsGeneration;
    try {
      final loaded = await client.routingPresets();
      if (!mounted ||
          _presetsGeneration != generation ||
          !identical(widget.explain, client)) {
        return null;
      }
      return _presets = loaded;
    } on Object {
      if (mounted) setState(() => _error = l10n.routingChangeFailed);
      return null;
    }
  }

  Future<void> _applyRussianSitesPreset() async {
    final cached = _presets ?? widget.explain.peekPresets();
    if (cached != null) {
      _presets = cached;
      _addSites('DirectSites', cached.russianSites);
      return;
    }
    var cancelled = false;
    late final void Function({bool notify}) cancel;
    void finish({bool notify = true}) {
      if (_pendingAdds.remove(cancel) && notify && mounted) setState(() {});
    }

    cancel = ({bool notify = true}) {
      cancelled = true;
      finish(notify: notify);
    };
    setState(() => _pendingAdds.add(cancel));
    try {
      final presets = await _resolvePresets();
      if (cancelled || presets == null || !mounted) return;
      _addSites('DirectSites', presets.russianSites);
    } finally {
      finish();
    }
  }

  @override
  void didUpdateWidget(RoutingEditor oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.overviewSettle != oldWidget.overviewSettle) {
      _overview
        ..removeListener(_onOverviewChanged)
        ..dispose();
      _overview = LatestRequest<RoutingOverviewData>(
        settle: widget.overviewSettle,
      )..addListener(_onOverviewChanged);
      _dnsCompose
        ..removeListener(_onDnsComposeChanged)
        ..dispose();
      _dnsCompose = LatestRequest<DnsComposeData>(
        settle: widget.overviewSettle,
      )..addListener(_onDnsComposeChanged);
    }
    if (!identical(widget.explain, oldWidget.explain)) {
      _labels.clear();
      _dnsCompose.clear(keepLastGood: true, notify: false);
      _draftNormalize.clear(keepLastGood: true, notify: false);
      _draftDescribe.clear(keepLastGood: true, notify: false);
      for (final cancel in _pendingAdds.toList()) {
        cancel(notify: false);
      }
      if (!_dnsReady || _loadingDns) {
        _loadDns(_profile, initial: !_dnsReady);
      }
      _loadPresets();
    }
    if (_dnsReady && !_loadingDns) {
      final composed = _syncDnsCompose(_dnsComposeInput());
      if (composed != null) {
        final draft = _composeWith(composed);
        final draftJson = jsonEncode(draft);
        _syncDescribe(draft, draftJson, notify: false);
        _syncOverview(draftJson, notify: false);
      }
      _syncNormalize(_profile, notify: false);
    }
    if (!routingPolicyEquals(widget.initialPolicy, oldWidget.initialPolicy) &&
        routingPolicyEquals(_policy, _baselinePolicy) &&
        _dnsReady &&
        _sameJson(_compose(), _baseline)) {
      _baselinePolicy = _clonePolicy(widget.initialPolicy);
      _policy = _clonePolicy(_baselinePolicy);
    }
  }

  /// Shows [profile] in the fields: as it opened, or as an undo leaves it.
  void _load(
    Map<String, dynamic> profile, {
    required bool initial,
    List<DnsDraftRow>? previousPlaced,
    bool reconcilePolicy = false,
  }) {
    _profile = profile;
    for (final MapEntry(key: key, value: alias) in _geofiles.entries) {
      (_geofileFields[key] ??= TextEditingController()).text =
          '${profile[key] ?? profile[alias] ?? ''}';
    }
    for (final row in _sources) {
      _removed.add(row.url);
    }
    _sources.clear();
    if (profile['ManagedSources'] case final List sources) {
      for (final source in sources) {
        if (source is Map) {
          _sources.add((
            source: Map<String, dynamic>.from(source),
            url: TextEditingController(text: '${source['url'] ?? ''}'),
          ));
        }
      }
    }
    if (reconcilePolicy) {
      _reconcilePolicyAfterUndo();
    }
    // As the native decoder does: geofiles are reduced unless the profile opts out.
    _profile['UseChunkFiles'] ??= 'true';
    for (final key in <String>['Name', ..._lists]) {
      final value = _profile[key];
      (_fields[key] ??= TextEditingController()).text = value is List
          ? value.join('\n')
          : value?.toString() ?? '';
    }
    if (initial) {
      _initialListTexts = {
        for (final key in _lists) key: _fields[key]!.text,
      };
      _baseline = _composeBase();
      _baselineJson = jsonEncode(_baseline);
      _initialRawJson = _baselineJson;
    }
    _loadDns(profile, initial: initial, previousPlaced: previousPlaced);
  }

  void _cancelPendingSystemAdd() {
    _systemGeneration++;
    _pendingSystemAdd?.call(notify: false);
  }

  static List<PendingResolverRow> _pendingRowsOf(List<DnsDraftRow> rows) => [
    for (final row in rows)
      PendingResolverRow(
        type: row.type,
        ip: row.ip,
        url: row.url,
        domains: row.domains == null ? null : [...row.domains!],
        lists: [...row.lists],
      ),
  ];

  void _loadDns(
    Map<String, dynamic> profile, {
    required bool initial,
    List<DnsDraftRow>? previousPlaced,
  }) {
    final gen = ++_dnsLoadGeneration;
    _cancelPendingSystemAdd();
    final client = widget.explain, snapshot = _cloneProfile(profile);
    bool current() => mounted && gen == _dnsLoadGeneration && identical(widget.explain, client);
    void beginAsync() {
      _loadingDns = true;
      if (_dnsReady) FocusManager.instance.primaryFocus?.unfocus();
    }
    bool rowsUnchanged(DnsDraftData draft) =>
        !initial &&
        _dnsRows.length == draft.rows.length &&
        Iterable<int>.generate(_dnsRows.length).every((i) => _sameRow(_dnsRows[i].toDraftRow(), draft.rows[i]));
    bool needsMatchPending(DnsDraftData draft) =>
        !initial &&
        !rowsUnchanged(draft) &&
        _dnsRows.any((row) => row.add.text.isNotEmpty || row.stash.isNotEmpty) &&
        draft.placedRows.isNotEmpty;
    List<PendingResolverRow> prevPendingRows() => _pendingRowsOf(
      previousPlaced != null && previousPlaced.length == _dnsRows.length
          ? previousPlaced
          : _effectivePlaced(dnsComposeCurrent: false),
    );
    Future<void> finish(DnsComposeInput input) async {
      try {
        final composed = client.peekDnsCompose(input) ?? await client.dnsCompose(input);
        if (!current()) return;
        setState(() => _applyLoadedCompose(composed, input, client, initial: initial));
      } on Object {
        if (current()) setState(() { _loadingDns = false; _error = l10n.routingChangeFailed; });
      }
    }
    Future<void> finishDraft(DnsDraftData draft) async {
      try {
        List<int?>? matches;
        if (needsMatchPending(draft)) {
          final prevRows = prevPendingRows();
          final nextRows = _pendingRowsOf(draft.placedRows);
          final matched =
              client.peekDraftMatchPending(previous: prevRows, next: nextRows) ??
              await client.routingDraftMatchPending(previous: prevRows, next: nextRows);
          if (!current()) return;
          matches = matched.matches;
        }
        _applyDnsDraft(draft, initial: initial, pendingMatches: matches);
        await finish(_dnsComposeInput());
      } on Object {
        if (current()) setState(() { _loadingDns = false; _error = l10n.routingChangeFailed; });
      }
    }
    if (client.peekDnsDraft(profile: snapshot) case final draft?) {
      List<int?>? matches;
      if (needsMatchPending(draft)) {
        final prevRows = prevPendingRows();
        final nextRows = _pendingRowsOf(draft.placedRows);
        final cachedMatch = client.peekDraftMatchPending(previous: prevRows, next: nextRows);
        if (cachedMatch == null) {
          beginAsync();
          unawaited(finishDraft(draft));
          return;
        }
        matches = cachedMatch.matches;
      }
      _applyDnsDraft(draft, initial: initial, pendingMatches: matches);
      final input = _dnsComposeInput();
      if (client.peekDnsCompose(input) case final composed?) {
        _applyLoadedCompose(composed, input, client, initial: initial);
        return;
      }
      beginAsync();
      unawaited(finish(input));
      return;
    }
    beginAsync();
    unawaited(() async {
      try {
        final draft = await client.dnsDraft(profile: snapshot);
        if (!current()) return;
        await finishDraft(draft);
      } on Object {
        if (current()) setState(() { _loadingDns = false; _error = l10n.routingChangeFailed; });
      }
    }());
  }

  static bool _sameRow(DnsDraftRow a, DnsDraftRow b) =>
      a.type == b.type && a.url == b.url && a.ip == b.ip &&
      _sameJson(a.domains, b.domains) && _sameJson(a.lists, b.lists);

  void _applyDnsDraft(
    DnsDraftData draft, {
    required bool initial,
    List<int?>? pendingMatches,
  }) {
    final unchanged = !initial &&
        _dnsRows.length == draft.rows.length &&
        Iterable<int>.generate(_dnsRows.length).every((i) => _sameRow(_dnsRows[i].toDraftRow(), draft.rows[i]));
    if (!unchanged) {
      final oldRows = initial ? const <_DnsRow>[] : List<_DnsRow>.of(_dnsRows);
      final nextRows = <_DnsRow>[];
      for (final (index, item) in draft.rows.indexed) {
        final row = _DnsRow(item);
        final matchIndex =
            pendingMatches != null && index < pendingMatches.length
            ? pendingMatches[index]
            : null;
        if (matchIndex != null &&
            matchIndex >= 0 &&
            matchIndex < oldRows.length) {
          final old = oldRows[matchIndex];
          row.add.text = old.add.text;
          row.stash = row.domains == null ? [...old.stash] : [...row.domains!];
        } else {
          row.stash = [...?row.domains];
        }
        nextRows.add(row);
      }
      for (final row in _dnsRows) { _removed.addAll(row.controllers); }
      _dnsRows..clear()..addAll(nextRows);
      _nextRowId = max(_nextRowId, draft.rows.length);
    }
    for (final row in _hosts) { _removed.addAll([row.host, row.address]); }
    _hosts..clear()..addAll([
      for (final e in draft.hosts)
        (host: TextEditingController(text: e.host), address: TextEditingController(text: e.address)),
    ]);
    if (initial) _importedHosts = [...draft.importedHosts];
    _system = draft.system == null ? null : [...draft.system!];
    if (_system == null) _systemAdd.clear();
    _fakeDns = draft.fakeDns;
    _domesticDomainsAbsent = draft.domesticDomainsAbsent;
    var ownerId = draft.implicitOwnerId;
    if (unchanged && ownerId != null) {
      final idx = draft.rows.indexWhere((r) => r.id == ownerId);
      if (idx >= 0 && idx < _dnsRows.length) ownerId = _dnsRows[idx].id;
    }
    _implicitOwnerId = ownerId;
    _unsupportedDns = draft.unsupported;
    _placedRows = unchanged && draft.placedRows.length == _dnsRows.length
        ? [
            for (var i = 0; i < draft.placedRows.length; i++)
              DnsDraftRow(
                id: _dnsRows[i].id, type: draft.placedRows[i].type, url: draft.placedRows[i].url,
                ip: draft.placedRows[i].ip, domains: draft.placedRows[i].domains, lists: draft.placedRows[i].lists,
              ),
          ]
        : draft.placedRows;
  }

  void _applyLoadedCompose(
    DnsComposeData composed,
    DnsComposeInput input,
    RoutingExplainClient client, {
    required bool initial,
  }) {
    _placedRows = composed.placedRows;
    _dnsCompose.resolve((client, client.cacheEpoch, input), composed, notify: false);
    _loadingDns = false;
    if (initial) {
      _baselineDnsInput = input;
      _baselineDnsComposed = composed;
      _baseline = _normalizedProfile != null
          ? _applyComposed(_composeNormalizedBase(_normalizedProfile!), composed)
          : _applyComposed(_cloneProfile(_baseline), composed);
      _baselineJson = jsonEncode(_baseline);
      _initialRawJson = _baselineJson;
      _dnsReady = true;
    }
    final built = _composeWith(composed);
    final builtJson = jsonEncode(built);
    final diffDraft = _diffDraftForDescribe(built);
    _syncNormalize(_profile, notify: false);
    _syncDescribe(diffDraft, jsonEncode(diffDraft), notify: false);
    _syncOverview(builtJson, notify: false);
  }

  bool _isDnsComposeCurrent(DnsComposeInput input) {
    final key = _dnsCompose.key;
    return !_dnsCompose.pending &&
        _dnsCompose.error == null &&
        _dnsCompose.hasValue &&
        key is (RoutingExplainClient, int, DnsComposeInput) &&
        identical(key.$1, widget.explain) &&
        key.$3 == input;
  }

  void _undo(ChangeLine change) {
    if (change.onRevert case final revert?) {
      _pushUndo();
      setState(() => revert());
      return;
    }
    unawaited(_undoChange(change));
  }

  Map<String, dynamic> _diffDraftForDescribe(Map<String, dynamic> draft) {
    final policy = _policy;
    if (policy == null) return draft;
    final diffDraft = _cloneProfile(draft);
    if (_baseline.containsKey('RouteOrder')) {
      diffDraft['RouteOrder'] = _cloneJsonValue(_baseline['RouteOrder']);
    } else {
      diffDraft.remove('RouteOrder');
    }
    if (_baseline['ManagedSources'] is List &&
        diffDraft['ManagedSources'] is List) {
      final baselineDest = <String, Object?>{
        for (final s in _baseline['ManagedSources'] as List)
          if (s is Map && s['id'] is String)
            s['id'] as String: s['destination'],
      };
      final policyManagedIds = <String>{
        for (final r in policy.rules)
          if (r.kind == 'managed' && r.sourceId != null && r.target != null)
            r.sourceId!,
      };
      diffDraft['ManagedSources'] = [
        for (final s in diffDraft['ManagedSources'] as List)
          if (s is Map &&
              s['id'] is String &&
              s['destination'] != 'dns' &&
              policyManagedIds.contains(s['id']) &&
              baselineDest[s['id']] != null &&
              baselineDest[s['id']] != 'dns')
            {...s, 'destination': baselineDest[s['id']]}
          else
            s,
      ];
    }
    return diffDraft;
  }

  void _reconcilePolicyAfterUndo() {
    final policy = _policy;
    if (policy == null) return;
    final nonDnsSources = <String, String?>{
      for (final row in _sources)
        if (row.source['id'] case final String sid when sid.isNotEmpty)
          if (row.source['destination'] != 'dns')
            sid: row.source['destination'] as String?,
    };
    final nextRules = <PolicyRule>[
      for (final r in policy.rules)
        if (r.kind != 'managed' ||
            (r.sourceId != null && nonDnsSources.containsKey(r.sourceId)))
          r,
    ];
    final presentManaged = <String>{
      for (final r in nextRules)
        if (r.kind == 'managed' && r.sourceId != null) r.sourceId!,
    };
    final baseRules = _baselinePolicy?.rules ?? const <PolicyRule>[];
    String ruleKeyOf(PolicyRule r) => switch (r.kind) {
      'builtin' => 'b:${r.action}',
      'custom' => 'c:${r.id}',
      'managed' => 'm:${r.sourceId}',
      _ => r.kind,
    };
    for (final entry in nonDnsSources.entries) {
      if (presentManaged.contains(entry.key)) continue;
      final baseIdx = baseRules.indexWhere(
        (r) => r.kind == 'managed' && r.sourceId == entry.key,
      );
      final restored = baseIdx >= 0
          ? baseRules[baseIdx]
          : PolicyRule(
              kind: 'managed',
              sourceId: entry.key,
              target: _targetForActionName(entry.value),
            );
      if (baseIdx >= 0) {
        final currentPos = <String, int>{
          for (var i = 0; i < nextRules.length; i++) ruleKeyOf(nextRules[i]): i,
        };
        var minPos = 0;
        for (var j = baseIdx - 1; j >= 0; j--) {
          if (currentPos[ruleKeyOf(baseRules[j])] case final pos?) {
            minPos = pos + 1;
            break;
          }
        }
        var maxPos = nextRules.length;
        for (var j = baseIdx + 1; j < baseRules.length; j++) {
          if (currentPos[ruleKeyOf(baseRules[j])] case final pos?) {
            maxPos = pos;
            break;
          }
        }
        final insertAt = minPos <= maxPos
            ? baseIdx.clamp(minPos, maxPos)
            : minPos.clamp(0, nextRules.length);
        nextRules.insert(insertAt, restored);
      } else {
        nextRules.add(restored);
      }
      presentManaged.add(entry.key);
    }
    _policy = RoutingPolicy(version: policy.version, rules: nextRules);
    _syncSourcesWithPolicy(_policy!);
  }

  Future<void> _undoChange(ChangeLine change) async {
    if (!_dnsReady ||
        _loadingDns ||
        _saving ||
        _undoing ||
        _pendingAdds.isNotEmpty) {
      return;
    }
    final input = _dnsComposeInput();
    if (!_isDnsComposeCurrent(input)) return;
    final afterComposed = _dnsCompose.value!;
    final client = widget.explain;
    final before = _cloneProfile(_baseline);
    final composedAfter = _composeWith(afterComposed);
    final afterJson = jsonEncode(composedAfter);
    final after = _diffDraftForDescribe(composedAfter);
    final previousPlaced = _effectivePlaced(dnsComposeCurrent: true);
    setState(() => _undoing = true);
    try {
      final undone = await client.routingDraftUndo(
        before: before,
        after: after,
        changeId: change.id,
      );
      if (!mounted ||
          !identical(widget.explain, client) ||
          _dnsComposeInput() != input ||
          jsonEncode(_composeWith(afterComposed)) != afterJson) {
        return;
      }
      final nextProfile = undone.cloneProfile();
      _pushUndo();
      setState(() {
        _error = null;
        _load(
          nextProfile,
          initial: false,
          previousPlaced: previousPlaced,
          reconcilePolicy: true,
        );
      });
    } on Object {
      if (mounted) setState(() => _error = l10n.routingChangeFailed);
    } finally {
      if (mounted) setState(() => _undoing = false);
    }
  }

  Map<String, dynamic> _composeNormalizedBase(Map<String, dynamic> normalized) {
    final profile = _cloneProfile(normalized);
    for (final key in _dnsOwnedFields) {
      if (_original.containsKey(key)) {
        profile[key] = _cloneJsonValue(_original[key]);
      } else {
        profile.remove(key);
      }
    }
    profile['UseChunkFiles'] ??= 'true';
    for (final key in _lists) {
      final value = profile[key];
      final text = value is List ? value.join('\n') : value?.toString() ?? '';
      profile[key] = text
          .trim()
          .split(RegExp(r'[\r\n]+'))
          .map((item) => item.trim())
          .where((item) => item.isNotEmpty)
          .toSet()
          .toList();
    }
    final nameText = (profile['Name']?.toString() ?? '').trim();
    profile['Name'] = nameText.isEmpty ? null : nameText;
    for (final MapEntry(key: key, value: alias) in _geofiles.entries) {
      for (final name in [key, alias]) {
        if (_geofileSaved.containsKey(name)) {
          profile[name] = _geofileSaved[name];
        } else {
          profile.remove(name);
        }
      }
    }
    return profile;
  }

  void _applyNormalized(RoutingDraftNormalizeData normalized) {
    if (!_initialNormalized) {
      _initialNormalized = true;
      final normalizedProfile = normalized.cloneProfile();
      _normalizedProfile = normalizedProfile;
      if (_profile['RouteOrder'] == _initialRouteOrder) {
        _routeOrder = normalized.routeOrder;
      }
      if (_profile['GlobalProxy'] == _initialGlobalProxy) {
        _proxyFallback = normalized.proxyFallback;
      }
      for (final key in _lists) {
        final controller = _fields[key];
        if (controller != null && controller.text == _initialListTexts[key]) {
          final value = normalizedProfile[key];
          controller.text = value is List
              ? value.join('\n')
              : value?.toString() ?? '';
        }
      }
      if (_dnsReady && _baselineDnsComposed != null) {
        _baseline = _applyComposed(
          _composeNormalizedBase(normalizedProfile),
          _baselineDnsComposed,
        );
        _baselineJson = jsonEncode(_baseline);
      }
      return;
    }
    _routeOrder = normalized.routeOrder;
    _proxyFallback = normalized.proxyFallback;
  }

  void _onDraftNormalizeChanged() {
    if (_draftNormalize.value case final normalized?) {
      _applyNormalized(normalized);
    }
    if (mounted) setState(() {});
  }

  void _onDraftDescribeChanged() {
    if (mounted) setState(() {});
  }

  void _syncNormalize(Map<String, dynamic> profile, {required bool notify}) {
    final client = widget.explain;
    final key = !_initialNormalized
        ? (client, client.cacheEpoch, 'initial', _initialRawJson)
        : (
            client,
            client.cacheEpoch,
            profile['RouteOrder'],
            profile['GlobalProxy'],
          );
    if (_draftNormalize.key == key &&
        (_draftNormalize.hasValue || _draftNormalize.pending)) {
      return;
    }
    final snapshot = _cloneProfile(
      !_initialNormalized ? _initialRawProfile : profile,
    );
    final cached = client.peekDraftNormalize(snapshot);
    if (cached != null) {
      _applyNormalized(cached);
      _draftNormalize.resolve(key, cached, notify: notify);
      return;
    }
    _draftNormalize.ask(
      key,
      () => client.routingDraftNormalize(snapshot),
      notify: notify,
    );
  }

  void _syncDescribe(
    Map<String, dynamic> draft,
    String draftJson, {
    required bool notify,
  }) {
    final client = widget.explain;
    final key = (client, client.cacheEpoch, _baselineJson, draftJson);
    final cached = client.peekDraftDescribe(before: _baseline, after: draft);
    if (cached != null) {
      _draftDescribe.resolve(key, cached, notify: notify);
      return;
    }
    final before = _cloneProfile(_baseline);
    final after = _cloneProfile(draft);
    _draftDescribe.ask(
      key,
      () => client.routingDraftDescribe(before: before, after: after),
      notify: notify,
    );
  }

  Map<String, dynamic> _compose() =>
      _composeWith(_dnsCompose.value ?? _dnsCompose.lastGood);

  static RoutingPolicy? _clonePolicy(RoutingPolicy? policy) =>
      policy == null ? null : RoutingPolicy.fromMap(policy.toMap());

  ({Map<String, dynamic> profile, RoutingPolicy? policy}) _captureSnapshot() => (
    profile: Map<String, dynamic>.from(
      jsonDecode(jsonEncode(_compose())) as Map,
    ),
    policy: _clonePolicy(_policy),
  );

  void _pushUndo() {
    _undoStack.add(_captureSnapshot());
    if (_undoStack.length > 50) _undoStack.removeAt(0);
    _redoStack.clear();
    _error = null;
    _staleConflict = false;
  }

  void _applySnapshot(
    ({Map<String, dynamic> profile, RoutingPolicy? policy}) snapshot,
  ) {
    final copy = Map<String, dynamic>.from(
      jsonDecode(jsonEncode(snapshot.profile)) as Map,
    );
    _load(copy, initial: false);
    _policy = _clonePolicy(snapshot.policy);
    _error = null;
    _staleConflict = false;
  }

  void _undoStep() {
    if (_undoStack.isEmpty) return;
    _redoStack.add(_captureSnapshot());
    final previous = _undoStack.removeLast();
    setState(() => _applySnapshot(previous));
    _editorFocus.requestFocus();
  }

  void _redoStep() {
    if (_redoStack.isEmpty) return;
    _undoStack.add(_captureSnapshot());
    final next = _redoStack.removeLast();
    setState(() => _applySnapshot(next));
    _editorFocus.requestFocus();
  }

  void _discardAll() {
    setState(() {
      _undoStack.clear();
      _redoStack.clear();
      _applySnapshot((profile: _baseline, policy: _baselinePolicy));
    });
  }

  Future<void> _reloadFromServer() async {
    final reload = widget.onReload;
    if (reload == null || _saving) return;
    setState(() => _saving = true);
    try {
      final fresh = await reload();
      if (fresh == null || !mounted) return;
      setState(() {
        _undoStack.clear();
        _redoStack.clear();
        _error = null;
        _staleConflict = false;
        _initFromSource(fresh.json, fresh.policy);
      });
    } on PlatformException catch (e) {
      if (mounted) setState(() => _error = policyErrorMessage(e));
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  KeyEventResult _handleKeyEvent(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent) return KeyEventResult.ignored;
    if (FocusManager.instance.primaryFocus?.context?.widget is EditableText) {
      return KeyEventResult.ignored;
    }
    final primary = HardwareKeyboard.instance.isMetaPressed ||
        HardwareKeyboard.instance.isControlPressed;
    if (!primary) return KeyEventResult.ignored;
    if (event.logicalKey == LogicalKeyboardKey.keyZ) {
      if (HardwareKeyboard.instance.isShiftPressed) {
        if (_redoStack.isNotEmpty) {
          _redoStep();
          return KeyEventResult.handled;
        }
      } else if (_undoStack.isNotEmpty) {
        _undoStep();
        return KeyEventResult.handled;
      }
    } else if (event.logicalKey == LogicalKeyboardKey.keyY &&
        HardwareKeyboard.instance.isControlPressed &&
        _redoStack.isNotEmpty) {
      _redoStep();
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  String _newPolicyRuleId() =>
      'r-${List.generate(8, (_) => _random.nextInt(256).toRadixString(16).padLeft(2, '0')).join()}';

  RoutingPolicy _ensurePolicy() {
    if (_policy case final existing?) return existing;
    final rules = <PolicyRule>[
      for (final action in _order)
        PolicyRule(kind: 'builtin', action: action.name),
      for (final row in _sources)
        if (RuleAction.values.any((a) => a.name == row.source['destination']))
          PolicyRule(
            kind: 'managed',
            sourceId: '${row.source['id']}',
            target: _targetForActionName(row.source['destination'] as String?),
          ),
    ];
    return _policy = RoutingPolicy(version: routingPolicyVersion, rules: rules);
  }

  PolicyTarget _targetForActionName(String? name) => switch (name) {
    'direct' => PolicyTarget.direct,
    'proxy' => PolicyTarget.proxy,
    _ => PolicyTarget.block,
  };

  void _syncSourcesWithPolicy(RoutingPolicy policy) {
    final order = policy.routeOrder;
    if (order.isNotEmpty) _profile['RouteOrder'] = order;
    final targetBySourceId = <String, PolicyTarget>{
      for (final rule in policy.rules)
        if (rule.kind == 'managed' &&
            rule.sourceId != null &&
            rule.target != null)
          rule.sourceId!: rule.target!,
    };
    for (final row in _sources) {
      if (row.source['destination'] == 'dns') continue;
      final sid = '${row.source['id'] ?? ''}';
      final target = targetBySourceId[sid];
      if (target != null) {
        row.source['destination'] = switch (target.kind) {
          'direct' => 'direct',
          'proxy' => 'proxy',
          _ => 'block',
        };
      }
    }
  }

  void _onPolicyChanged(RoutingPolicy next) {
    _pushUndo();
    setState(() {
      _policy = next;
      _syncSourcesWithPolicy(next);
    });
  }

  void _moveRuleToTarget(
    RuleAction from,
    String rule,
    RuleField field,
    PolicyTarget target,
  ) {
    if (target.kind == 'unavailable') return;
    _pushUndo();
    setState(() {
      for (final suffix in ['Sites', 'Ip']) {
        final key = '${ruleKey(from)}$suffix';
        final lines = _fields[key]!.text
            .split(RegExp(r'[\r\n]+'))
            .map((l) => l.trim())
            .where((l) => l.isNotEmpty && l != rule)
            .toList();
        _fields[key]!.text = lines.join('\n');
      }
      final builtIn = switch (target.kind) {
        'block' => RuleAction.block,
        'direct' => RuleAction.direct,
        'proxy' => RuleAction.proxy,
        _ => null,
      };
      if (builtIn != null && _policy == null) {
        final key =
            '${ruleKey(builtIn)}${field == RuleField.ips ? 'Ip' : 'Sites'}';
        final lines = _fields[key]!.text
            .split(RegExp(r'[\r\n]+'))
            .map((l) => l.trim())
            .where((l) => l.isNotEmpty)
            .toList();
        if (!lines.contains(rule)) lines.add(rule);
        _fields[key]!.text = lines.join('\n');
        return;
      }
      final policy = _ensurePolicy();
      final created = PolicyRule(
        kind: 'custom',
        id: _newPolicyRuleId(),
        domains: field == RuleField.sites ? [rule] : const [],
        ips: field == RuleField.ips ? [rule] : const [],
        target: target,
      );
      final idx = policy.rules.indexWhere(
        (r) => r.kind == 'builtin' && r.action == from.name,
      );
      final nextRules = [...policy.rules];
      nextRules.insert(idx < 0 ? nextRules.length : idx, created);
      _policy = RoutingPolicy(version: policy.version, rules: nextRules);
      _syncSourcesWithPolicy(_policy!);
    });
  }

  void _setManagedTarget(ManagedRow row, PolicyTarget target) {
    if (target.kind == 'unavailable') return;
    _pushUndo();
    setState(() {
      final builtIn = switch (target.kind) {
        'block' => 'block',
        'direct' => 'direct',
        'proxy' => 'proxy',
        _ => null,
      };
      if (builtIn != null && _policy == null) {
        row.source['destination'] = builtIn;
        return;
      }
      final sid = '${row.source['id'] ?? ''}';
      final policy = _ensurePolicy();
      var found = false;
      final nextRules = [
        for (final r in policy.rules)
          if (r.kind == 'managed' && r.sourceId == sid) ...[
            (() {
              found = true;
              return PolicyRule(kind: 'managed', sourceId: sid, target: target);
            })(),
          ] else
            r,
      ];
      if (!found && sid.isNotEmpty) {
        nextRules.add(
          PolicyRule(kind: 'managed', sourceId: sid, target: target),
        );
      }
      _policy = RoutingPolicy(version: policy.version, rules: nextRules);
      _syncSourcesWithPolicy(_policy!);
    });
  }

  void _syncPolicySourceRemoved(String sid) {
    final policy = _policy;
    if (policy == null || sid.isEmpty) return;
    _policy = RoutingPolicy(
      version: policy.version,
      rules: [
        for (final r in policy.rules)
          if (!(r.kind == 'managed' && r.sourceId == sid)) r,
      ],
    );
  }

  void _syncPolicySourceDestination(String sid, String? dest) {
    final policy = _policy;
    if (policy == null || sid.isEmpty) return;
    if (dest == 'dns' || dest == null) {
      _syncPolicySourceRemoved(sid);
      return;
    }
    final target = _targetForActionName(dest);
    var found = false;
    final nextRules = [
      for (final r in policy.rules)
        if (r.kind == 'managed' && r.sourceId == sid) ...[
          (() {
            found = true;
            return PolicyRule(kind: 'managed', sourceId: sid, target: target);
          })(),
        ] else
          r,
    ];
    if (!found) {
      nextRules.add(PolicyRule(kind: 'managed', sourceId: sid, target: target));
    }
    _policy = RoutingPolicy(version: policy.version, rules: nextRules);
  }

  /// Whether [after] differs from [before] solely in fields managed by
  /// `updateRoutingPolicy` (`RouteOrder` and non-DNS `ManagedSources[].destination`),
  /// allowing target-only edits to preserve verified managed list digests.
  static bool _isPolicyOnlyEdit(
    Map<String, dynamic> before,
    Map<String, dynamic> after,
  ) {
    Map<String, dynamic> normalize(Map<String, dynamic> raw) {
      final copy = Map<String, dynamic>.from(
        jsonDecode(jsonEncode(raw)) as Map,
      );
      copy.remove('RouteOrder');
      if (copy['ManagedSources'] case final List sources) {
        copy['ManagedSources'] = [
          for (final item in sources)
            if (item is Map)
              {
                ...Map<String, dynamic>.from(item),
                if (item['destination'] != 'dns') 'destination': 'block',
              }
            else
              item,
        ];
      }
      return copy;
    }

    return _sameJson(normalize(before), normalize(after));
  }

  List<ChangeLine> _policyChanges(Map<String, dynamic> draft) {
    if (routingPolicyEquals(_baselinePolicy, _policy)) return const [];
    final serverNames = policyServerLabels(widget.servers);
    final groupsById = {for (final g in widget.policyGroups) g.id: g};
    String labelFor(PolicyTarget t) => policyTargetLabel(
      t,
      serverNames: serverNames,
      groupsById: groupsById,
    );

    final lines = <ChangeLine>[];
    final beforeCustom = <String, PolicyRule>{
      if (_baselinePolicy != null)
        for (final r in _baselinePolicy!.rules)
          if (r.kind == 'custom' && r.id != null) r.id!: r,
    };
    final afterCustom = <String, PolicyRule>{
      if (_policy != null)
        for (final r in _policy!.rules)
          if (r.kind == 'custom' && r.id != null) r.id!: r,
    };

    for (final entry in afterCustom.entries) {
      final prev = beforeCustom[entry.key];
      final cur = entry.value;
      if (prev == null) {
        lines.add(
          ChangeLine(
            '+',
            l10n.policyChangeCustomAdded(labelFor(cur.target!)),
            onRevert: () {
              final p = _policy;
              if (p == null) return;
              final next = RoutingPolicy(
                version: p.version,
                rules: [
                  for (final r in p.rules)
                    if (!(r.kind == 'custom' && r.id == entry.key)) r,
                ],
              );
              _policy = _baselinePolicy == null &&
                      next.rules.every((r) => r.kind != 'custom') &&
                      next.rules
                          .where((r) => r.kind == 'managed')
                          .every(
                            (r) =>
                                r.target?.kind == 'block' ||
                                r.target?.kind == 'direct' ||
                                r.target?.kind == 'proxy',
                          )
                  ? null
                  : next;
            },
          ),
        );
      } else if (prev.target != cur.target ||
          jsonEncode(prev.domains) != jsonEncode(cur.domains) ||
          jsonEncode(prev.ips) != jsonEncode(cur.ips)) {
        final summary = [...cur.domains, ...cur.ips].take(2).join(', ');
        lines.add(
          ChangeLine(
            '~',
            l10n.policyChangeTargetChanged(
              summary.isEmpty ? l10n.policyCustomRuleTitle : summary,
              labelFor(prev.target!),
              labelFor(cur.target!),
            ),
            onRevert: () {
              final p = _policy;
              if (p == null) return;
              _policy = RoutingPolicy(
                version: p.version,
                rules: [
                  for (final r in p.rules)
                    if (r.kind == 'custom' && r.id == entry.key) prev else r,
                ],
              );
            },
          ),
        );
      }
    }
    String ruleKeyOf(PolicyRule r) => switch (r.kind) {
      'builtin' => 'b:${r.action}',
      'custom' => 'c:${r.id}',
      'managed' => 'm:${r.sourceId}',
      _ => r.kind,
    };

    for (final entry in beforeCustom.entries) {
      if (afterCustom.containsKey(entry.key)) continue;
      final prev = entry.value;
      lines.add(
        ChangeLine(
          '−',
          l10n.policyChangeCustomRemoved(labelFor(prev.target!)),
          onRevert: () {
            final p = _ensurePolicy();
            final baseRules = _baselinePolicy?.rules ?? const <PolicyRule>[];
            final targetKey = ruleKeyOf(prev);
            final oldIndex = baseRules.indexWhere(
              (r) => ruleKeyOf(r) == targetKey,
            );
            final currentPos = <String, int>{
              for (var i = 0; i < p.rules.length; i++) ruleKeyOf(p.rules[i]): i,
            };
            var minPos = 0;
            if (oldIndex > 0) {
              for (var j = oldIndex - 1; j >= 0; j--) {
                if (currentPos[ruleKeyOf(baseRules[j])] case final pos?) {
                  minPos = pos + 1;
                  break;
                }
              }
            }
            var maxPos = p.rules.length;
            if (oldIndex >= 0) {
              for (var j = oldIndex + 1; j < baseRules.length; j++) {
                if (currentPos[ruleKeyOf(baseRules[j])] case final pos?) {
                  maxPos = pos;
                  break;
                }
              }
            }
            final desired = oldIndex < 0 ? p.rules.length : oldIndex;
            final insertAt = minPos <= maxPos
                ? desired.clamp(minPos, maxPos)
                : minPos.clamp(0, p.rules.length);
            final nextRules = [...p.rules]..insert(insertAt, prev);
            _policy = RoutingPolicy(version: p.version, rules: nextRules);
            _syncSourcesWithPolicy(_policy!);
          },
        ),
      );
    }

    // Managed rule target changes.
    final beforeManaged = <String, PolicyTarget>{};
    if (_baselinePolicy != null) {
      for (final r in _baselinePolicy!.rules) {
        if (r.kind == 'managed' && r.sourceId != null && r.target != null) {
          beforeManaged[r.sourceId!] = r.target!;
        }
      }
    } else if (_baseline['ManagedSources'] case final List sources) {
      for (final s in sources) {
        if (s is Map && s['id'] is String && s['destination'] != 'dns') {
          beforeManaged[s['id'] as String] = _targetForActionName(
            s['destination'] as String?,
          );
        }
      }
    }
    final afterManaged = <String, PolicyTarget>{
      if (_policy != null)
        for (final r in _policy!.rules)
          if (r.kind == 'managed' && r.sourceId != null && r.target != null)
            r.sourceId!: r.target!,
    };
    for (final entry in afterManaged.entries) {
      final prev = beforeManaged[entry.key];
      if (prev != null && prev != entry.value) {
        final row = _sources
            .where((r) => '${r.source['id']}' == entry.key)
            .firstOrNull;
        final name = managedListName(row?.url.text.trim() ?? entry.key);
        lines.add(
          ChangeLine(
            '~',
            l10n.policyChangeTargetChanged(
              name,
              labelFor(prev),
              labelFor(entry.value),
            ),
            onRevert: () {
              if (row != null) {
                final p = _policy;
                if (p == null) return;
                final next = RoutingPolicy(
                  version: p.version,
                  rules: [
                    for (final r in p.rules)
                      if (r.kind == 'managed' && r.sourceId == entry.key)
                        PolicyRule(
                          kind: 'managed',
                          sourceId: entry.key,
                          target: prev,
                        )
                      else
                        r,
                  ],
                );
                _policy = _baselinePolicy == null &&
                        next.rules.every((r) => r.kind != 'custom') &&
                        next.rules
                            .where((r) => r.kind == 'managed')
                            .every(
                              (r) =>
                                  r.target == beforeManaged[r.sourceId],
                            )
                    ? null
                    : next;
                row.source['destination'] = switch (prev.kind) {
                  'direct' => 'direct',
                  'proxy' => 'proxy',
                  _ => 'block',
                };
              }
            },
          ),
        );
      }
    }

    // Unified rule order change (when policy existed or now has custom/managed placement).
    List<String> keysOf(RoutingPolicy? p) => p == null
        ? const []
        : [
            for (final r in p.rules)
              switch (r.kind) {
                'builtin' => 'b:${r.action}',
                'custom' => 'c:${r.id}',
                'managed' => 'm:${r.sourceId}',
                _ => r.kind,
              },
          ];
    final beforeKeys = keysOf(_baselinePolicy);
    final afterKeys = keysOf(_policy);
    if (_baselinePolicy != null &&
        _policy != null &&
        beforeKeys.length == afterKeys.length &&
        beforeKeys.toSet().length == afterKeys.toSet().length &&
        beforeKeys.toSet().containsAll(afterKeys) &&
        jsonEncode(beforeKeys) != jsonEncode(afterKeys)) {
      lines.add(
        ChangeLine(
          '~',
          l10n.policyChangeRuleOrder,
          onRevert: () {
            final base = _baselinePolicy;
            final cur = _policy;
            if (base == null || cur == null) return;
            final byKey = {
              for (final r in cur.rules)
                switch (r.kind) {
                  'builtin' => 'b:${r.action}',
                  'custom' => 'c:${r.id}',
                  'managed' => 'm:${r.sourceId}',
                  _ => r.kind,
                }: r,
            };
            final restored = [
              for (final key in beforeKeys)
                if (byKey[key] case final rule?) rule,
            ];
            _policy = RoutingPolicy(version: cur.version, rules: restored);
            _syncSourcesWithPolicy(_policy!);
          },
        ),
      );
    }
    return lines;
  }

  void _onOverviewChanged() {
    if (_overview.value case final value?) _rememberLabels(value);
    if (mounted) setState(() {});
  }

  void _onDnsComposeChanged() {
    if (_dnsCompose.value case final value?) {
      _placedRows = value.placedRows;
    }
    if (mounted) setState(() {});
  }

  void _rememberLabels(RoutingOverviewData overview) {
    for (final group in overview.groups) {
      for (final rule in group.rules) {
        _labels[(rule.field, rule.text)] = rule;
      }
    }
    for (final resolver in overview.dns.resolvers) {
      for (final site in resolver.sites) {
        _labels[(site.field, site.text)] = site;
      }
    }
  }

  GeoFilePaths get _draftFiles => GeoFilePaths.fromGeofiles(_savedGeofiles);

  void _syncOverview(String profileJson, {required bool notify}) {
    final client = widget.explain;
    final files = _draftFiles;
    final udp = widget.serverCarriesUdp;
    final key = (client, client.cacheEpoch, profileJson, files, udp);
    final cached = client.peekOverview(
      profile: profileJson,
      files: files,
      serverCarriesUdp: udp,
    );
    if (cached != null) {
      _rememberLabels(cached);
      _overview.resolve(key, cached, notify: notify);
      return;
    }
    _overview.ask(
      key,
      () => client.routingOverview(
        profile: profileJson,
        files: files,
        serverCarriesUdp: udp,
      ),
      notify: notify,
    );
  }

  /// How a rule reads in a change line, disambiguated by site vs IP field.
  String _ruleNameOf(String rule, {bool network = false}) {
    final primary = network ? RuleField.ips : RuleField.sites;
    final fallback = network ? RuleField.sites : RuleField.ips;
    final view = _labels[(primary, rule)] ?? _labels[(fallback, rule)];
    return view == null ? rule : ruleViewName(view);
  }

  /// The profile as it opened, written as Save writes it, so only edits
  /// count as changes.
  late Map<String, dynamic> _baseline;
  late String _baselineJson;

  @override
  void dispose() {
    _editorFocus.dispose();
    _overview
      ..removeListener(_onOverviewChanged)
      ..dispose();
    _dnsCompose
      ..removeListener(_onDnsComposeChanged)
      ..dispose();
    _draftNormalize
      ..removeListener(_onDraftNormalizeChanged)
      ..dispose();
    _draftDescribe
      ..removeListener(_onDraftDescribeChanged)
      ..dispose();
    _systemAdd.dispose();
    for (final field in [
      for (final row in _dnsRows) ...row.controllers,
      ..._fields.values,
      ..._geofileFields.values,
      for (final source in _sources) source.url,
      for (final host in _hosts) ...[host.host, host.address],
      ..._removed,
    ]) {
      field.dispose();
    }
    super.dispose();
  }

  bool _enabled(String key) => _profile[key] == true || _profile[key] == 'true';

  /// A one-line field of the profile, as tall as the buttons beside it.
  /// A field whose label sits outside it; [name] is what a screen reader
  /// says for it, as the hint is gone once the field holds text.
  Widget _field(
    String key, {
    String? name,
    String? hint,
    TextEditingController? controller,
    ValueChanged<String>? onSubmitted,
    Key? fieldKey,
  }) {
    final field = TextField(
      key: fieldKey ?? ValueKey('routing-field:$key'),
      controller: controller ?? _fields[key],
      decoration: InputDecoration(hintText: hint),
      onSubmitted: onSubmitted,
    );
    return name == null ? field : Semantics(label: name, child: field);
  }

  List<String> get _dnsListIds => [
    for (final row in _sources)
      if (row.source['destination'] == 'dns') '${row.source['id']}',
  ];

  DnsComposeInput _dnsComposeInput({
    List<String>? systemOverride,
    bool previewPatch = true,
    bool deduplicateSystem = false,
  }) => DnsComposeInput(
    original: _original,
    rows: [for (final row in _dnsRows) row.toDraftRow()],
    system: systemOverride ?? (_system == null ? null : [..._system!]),
    hosts: [
      for (final row in _hosts)
        DnsHostRow(
          host: row.host.text.trim(),
          address: row.address.text.trim(),
        ),
    ],
    importedHosts: _importedHosts,
    fakeDns: _fakeDns,
    managedListIds: _dnsListIds,
    domesticDomainsAbsent: _domesticDomainsAbsent,
    implicitOwnerId: _implicitOwnerId,
    unsupported: _unsupportedDns,
    customDns: widget.customDns,
    previewPatch: previewPatch,
    deduplicateSystem: deduplicateSystem,
  );

  DnsComposeData? _syncDnsCompose(DnsComposeInput input) {
    final client = widget.explain;
    final key = (client, client.cacheEpoch, input);
    final cached = client.peekDnsCompose(input);
    if (cached != null) {
      _placedRows = cached.placedRows;
      _dnsCompose.resolve(key, cached, notify: false);
      return cached;
    }
    _dnsCompose.ask(key, () => client.dnsCompose(input), notify: false);
    if (!_dnsCompose.pending &&
        _dnsCompose.error == null &&
        _dnsCompose.hasValue &&
        _dnsCompose.key == key) {
      return _dnsCompose.value;
    }
    return null;
  }

  /// Non-DNS fields of the profile, with DNS-owned keys reset to [_original]
  /// so a `dnsCompose` delta always applies cleanly onto the same base.
  Map<String, dynamic> _composeBase() {
    final profile = Map<String, dynamic>.from(_profile);
    for (final key in _dnsOwnedFields) {
      if (_original.containsKey(key)) {
        profile[key] = _cloneJsonValue(_original[key]);
      } else {
        profile.remove(key);
      }
    }
    for (final entry in _fields.entries) {
      final text = entry.value.text.trim();
      if (_lists.contains(entry.key)) {
        profile[entry.key] = text
            .split(RegExp(r'[\r\n]+'))
            .map((item) => item.trim())
            .where((item) => item.isNotEmpty)
            .toSet()
            .toList();
      } else {
        profile[entry.key] = entry.key == 'Name' && text.isEmpty ? null : text;
      }
    }
    for (final MapEntry(key: key, value: alias) in _geofiles.entries) {
      final text = _geofileFields[key]!.text.trim();
      if (text == _geofileTexts[key]!.trim()) {
        // As it came, even after an undo loaded an edited link.
        for (final name in [key, alias]) {
          if (_geofileSaved.containsKey(name)) {
            profile[name] = _geofileSaved[name];
          } else {
            profile.remove(name);
          }
        }
        continue;
      }
      profile[key] = text;
      profile.remove(alias);
    }
    // A profile without lists gets no empty ones.
    final sources = [
      for (final row in _sources) {...row.source, 'url': row.url.text.trim()},
    ];
    if ((sources.isNotEmpty || profile.containsKey('ManagedSources')) &&
        jsonEncode(sources) != jsonEncode(profile['ManagedSources'])) {
      profile['ManagedSources'] = sources;
    }
    if (_policy case final policy?) {
      final order = policy.routeOrder;
      if (order.isNotEmpty) profile['RouteOrder'] = order;
      syncManagedDestinationsOnProfile(profile, policy);
    }
    return profile;
  }

  Map<String, dynamic> _applyComposed(
    Map<String, dynamic> profile,
    DnsComposeData? composed,
  ) {
    if (composed != null) {
      applyDnsPatch(
        profile,
        composed.ok ? composed.set : composed.previewSet,
        composed.ok ? composed.remove : composed.previewRemove,
      );
    }
    return profile;
  }

  Map<String, dynamic> _composeWith(DnsComposeData? composed) =>
      _applyComposed(_composeBase(), composed);

  String _dnsIssueMessage(DnsComposeIssue issue) {
    String resolverName() => l10n.dnsResolverNumber((issue.rowIndex ?? 0) + 1);
    return switch (issue.code) {
      'invalidResolverType' || 'invalidResolverIp' =>
        l10n.routingDnsNeedsResolver(resolverName()),
      'invalidResolverUrl' =>
        l10n.routingDnsNeedsHttpsUrl(resolverName()),
      'noGeneralResolver' || 'emptyResolvers' => l10n.dnsKeepOneGeneral,
      'emptySystemNames' => l10n.dnsSystemNeedsName,
      'tooManySystemNames' => l10n.dnsSystemTooMany(maxSystemDnsNames),
      'invalidSystemName' || 'duplicateSystemName' =>
        l10n.dnsNameInvalid(issue.value ?? ''),
      'invalidHostName' ||
      'invalidHostAddress' ||
      'duplicateHostName' ||
      'tooManyHosts' => l10n.dnsHostsInvalid,
      'missingListOwner' => l10n.dnsMoveListsFirst,
      _ => l10n.routingChangeFailed,
    };
  }

  Future<void> _save() async {
    if (_saving || _undoing || _loadingDns || !_dnsReady || _pendingAdds.isNotEmpty) return;
    final profile = _composeBase();
    for (final key in ['DirectIp', 'ProxyIp', 'BlockIp']) {
      if (!(profile[key] as List).cast<String>().every(validIpTarget)) {
        setState(() {
          _error = l10n.routingIpTargetsInvalid(key);
          _staleConflict = false;
        });
        return;
      }
    }
    final input = _dnsComposeInput();
    final route = ModalRoute.of(context);
    setState(() {
      _saving = true;
      _error = null;
      _staleConflict = false;
    });
    try {
      final DnsComposeData composed;
      try {
        composed =
            widget.explain.peekDnsCompose(input) ??
            await widget.explain.dnsCompose(input);
      } on Object {
        if (mounted) setState(() => _error = l10n.routingChangeFailed);
        return;
      }
      if (!mounted) return;
      if (!composed.ok) {
        setState(
          () => _error = composed.issues.isEmpty
              ? l10n.routingChangeFailed
              : _dnsIssueMessage(composed.issues.first),
        );
        return;
      }
      applyDnsPatch(profile, composed.set, composed.remove);
      final List<String>? customFields;
      if (widget.customDns) {
        final presets = await _resolvePresets();
        if (presets == null || !mounted) return;
        customFields = presets.customDnsFields;
      } else {
        customFields = null;
      }
      final content = jsonEncode(
        customFields != null
            ? {
                for (final key in customFields)
                  if (profile[key] case final value?) key: value,
              }
            : profile,
      );
      final policyOnly =
          !widget.customDns &&
          _policy != null &&
          _isPolicyOnlyEdit(_baseline, profile);
      final bool saved;
      if (widget.onSaveWithPolicy != null) {
        saved = await widget.onSaveWithPolicy!(
          content,
          widget.customDns ? null : _policy,
          policyOnly: policyOnly,
        );
      } else if (widget.onSave != null) {
        saved = await widget.onSave!(content);
      } else {
        saved = true;
      }
      if (!saved) {
        if (mounted) setState(() => _error = l10n.routingChangeFailed);
        return;
      }
      if (!mounted) return;
      widget.draft?.dirty = false;
      if (widget.onClose case final close?) {
        close(content);
      } else if (route?.isCurrent == true) {
        Navigator.pop(context, content);
      }
    } on PlatformException catch (e) {
      if (mounted) {
        setState(() {
          _error = policyErrorMessage(e);
          _staleConflict =
              e.code == 'policy_revision_conflict' ||
              e.code == 'revision_conflict';
        });
      }
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  void _cancel() {
    widget.draft?.dirty = false;
    if (widget.onClose case final close?) {
      close(null);
    } else {
      Navigator.maybePop(context);
    }
  }

  /// The groups in the order the profile checks them, resolved by Rust `routingDraft`.
  List<RuleAction> get _order => _routeOrder;

  /// The geofiles whose link is as saved: an edited link's file is not
  /// downloaded yet.
  List<Map<String, Object?>> get _savedGeofiles => [
    for (final file in widget.geofiles)
      if (switch (file['name']) {
            'geosite' => 'Geositeurl',
            'geoip' => 'Geoipurl',
            _ => null,
          }
          case final key?
          when _geofileFields[key]!.text.trim() == _geofileTexts[key]!.trim())
        file,
  ];

  // Keeps the user's lines first and adds each preset entry once.
  void _addSites(String key, List<String> sites) {
    _pushUndo();
    final field = _fields[key]!;
    final current = field.text
        .split(RegExp(r'[\r\n]+'))
        .map((item) => item.trim())
        .where((item) => item.isNotEmpty)
        .toList();
    field.text = [
      ...current,
      ...sites.where((site) => !current.contains(site)),
    ].join('\n');
  }

  void _moveSource(int index, int delta) {
    final target = index + delta;
    if (target < 0 || target >= _sources.length) return;
    _pushUndo();
    setState(() {
      final item = _sources.removeAt(index);
      _sources.insert(target, item);
    });
  }

  bool _addSource(String url, RuleAction action) {
    if (_sources.length >= _maxSources) return false;
    _pushUndo();
    final created = {..._newSource(), 'destination': action.name};
    setState(() {
      _sources.add((
        source: created,
        url: TextEditingController(text: url),
      ));
      _syncPolicySourceDestination('${created['id']}', action.name);
    });
    return true;
  }

  PendingRuleAdd _submitRules(
    RuleAction action,
    List<String> items,
    bool Function() isInline,
  ) {
    final client = widget.explain, files = _draftFiles;
    final before = _captureSnapshot();
    var cancelled = false;
    late final void Function({bool notify}) cancel;
    void finish({bool notify = true}) {
      if (_pendingAdds.remove(cancel) && notify && mounted) setState(() {});
    }

    cancel = ({bool notify = true}) {
      cancelled = true;
      finish(notify: notify);
    };
    setState(() => _pendingAdds.add(cancel));
    final done = () async {
      try {
        final error = await classifyAndAddRules(
          explain: client,
          files: files,
          action: action,
          items: items,
          fields: _fields,
          onAddSource: _addSource,
          cancelled: () =>
              cancelled || !mounted || !identical(widget.explain, client),
        );
        if (error == null &&
            !cancelled &&
            mounted &&
            !_sameJson(before.profile, _compose())) {
          _undoStack.add(before);
          if (_undoStack.length > 50) _undoStack.removeAt(0);
          _redoStack.clear();
        }
        if (error != null && !cancelled && !isInline() && mounted)
          _error = error;
        return error;
      } finally {
        finish();
      }
    }();
    return (done: done, cancel: cancel);
  }

  Widget _rules(
    RoutingOverviewData? overview, {
    required bool unreadable,
  }) => RuleLanes(
    labels: _labels,
    overview: overview,
    unreadable: unreadable,
    fields: _fields,
    order: _order,
    onOrder: (order) {
      _pushUndo();
      setState(() {
        _profile['RouteOrder'] = order.map((action) => action.name).join('-');
        _routeOrder = order;
      });
    },
    // The decoder sends what no rule takes to the server unless told not to.
    proxyFallback:
        _proxyFallback ??
        (_profile['GlobalProxy'] == null || _enabled('GlobalProxy')),
    onFallback: (value) {
      _pushUndo();
      setState(() {
        _profile['GlobalProxy'] = value.toString();
        _proxyFallback = value;
      });
    },
    sources: _sources,
    onAddSource: _addSource,
    onSource: (row, to) {
      _pushUndo();
      setState(() {
        final sid = '${row.source['id'] ?? ''}';
        if (to == null) {
          _sources.remove(row);
          _removed.add(row.url);
          _syncPolicySourceRemoved(sid);
        } else {
          row.source['destination'] = to.name;
          _syncPolicySourceDestination(sid, to.name);
        }
      });
    },
    explain: widget.explain,
    files: _draftFiles,
    describeSettle: widget.describeSettle ?? widget.overviewSettle,
    onSubmitRules: _submitRules,
    policyEnabled: widget.policyEnabled && !widget.customDns,
    policy: _policy,
    onPolicyChanged: _onPolicyChanged,
    onBeforeEdit: _pushUndo,
    servers: widget.servers,
    policyGroups: widget.policyGroups,
    linkedGroupCounts: widget.linkedGroupCounts,
    onCreateGroup: widget.onCreateGroup,
    onEditGroup: widget.onEditGroup,
    onDeleteGroup: widget.onDeleteGroup,
    onMoveRuleToTarget: _moveRuleToTarget,
    onManagedTargetChanged: _setManagedTarget,
    onOpenRepair: widget.onOpenRepair,
    extras: {
      RuleAction.direct: MenuAnchor(
        menuChildren: [
          MenuItemButton(
            onPressed: () => unawaited(_applyRussianSitesPreset()),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(l10n.russianSitesDirect),
                Text(
                  l10n.russianSitesPresetHelp,
                  style: Theme.of(context).textTheme.bodySmall,
                ),
              ],
            ),
          ),
        ],
        builder: (context, controller, child) => TextButton.icon(
          key: const Key('routing-preset:Direct'),
          onPressed: () =>
              controller.isOpen ? controller.close() : controller.open(),
          icon: const Icon(CupertinoIcons.plus, size: 18),
          label: Text(l10n.addPreset),
        ),
      ),
    },
  );

  /// Makes [placed] (the resolvers as the decoder reads them) the stored
  /// ones before their sites, lists or order change: a second resolver that
  /// answers the DNS lists because the profile names no sites for it keeps
  /// them once the resolvers change around it.
  void _keepPlaced(List<DnsDraftRow> placed) {
    for (final (index, row) in _dnsRows.indexed) {
      row.domains = placed[index].domains == null
          ? null
          : [...placed[index].domains!];
      row.lists = [...placed[index].lists];
    }
  }

  List<DnsDraftRow> _effectivePlaced({required bool dnsComposeCurrent}) {
    if (_placedRows.length == _dnsRows.length &&
        Iterable<int>.generate(_dnsRows.length).every((i) => _placedRows[i].id == _dnsRows[i].id)) {
      if (dnsComposeCurrent) return _placedRows;
      final unchanged = Iterable<int>.generate(_dnsRows.length).every((i) {
        final row = _dnsRows[i], placed = _placedRows[i];
        return (row.domains == null || _sameJson(row.domains, placed.domains)) &&
            !(row.domains == null && placed.domains != null && !_domesticDomainsAbsent) &&
            (row.lists.isEmpty || _sameJson(row.lists, placed.lists));
      });
      if (unchanged) return _placedRows;
    }
    return [for (final row in _dnsRows) row.toDraftRow()];
  }

  /// The DNS tab: System DNS and the resolvers in the order they are asked,
  /// each with the names it answers and where its own lookups go; the
  /// addresses answered without a lookup; and Fake DNS.
  Widget _dns(
    DnsView? dns, {
    required bool unreadable,
    required bool dnsComposeCurrent,
  }) {
    final scheme = Theme.of(context).colorScheme;
    final subtle = TextStyle(color: scheme.onSurfaceVariant, fontSize: 12.5);
    final dnsLists = {
      for (final row in _sources)
        if (row.source['destination'] == 'dns')
          '${row.source['id']}': row.url.text.trim(),
    };
    final placed = _effectivePlaced(dnsComposeCurrent: dnsComposeCurrent);
    void keep() => _keepPlaced(placed);
    final generals = placed.where((row) => row.general).length;
    String listName(String id) => switch (dnsLists[id]) {
      final url? when url.isNotEmpty => managedListName(url),
      _ => l10n.downloadedLists,
    };

    Widget badge(Widget child) => Container(
      width: 22,
      height: 22,
      margin: const EdgeInsets.only(top: 9),
      alignment: Alignment.center,
      decoration: BoxDecoration(
        color: scheme.surfaceContainerHighest,
        shape: BoxShape.circle,
      ),
      child: DefaultTextStyle.merge(
        style: const TextStyle(fontSize: 11.5, fontWeight: FontWeight.w700),
        child: child,
      ),
    );

    Widget action(
      Key key,
      String tooltip,
      IconData icon,
      VoidCallback? onPressed,
    ) => IconButton(
      key: key,
      tooltip: tooltip,
      iconSize: 16,
      visualDensity: VisualDensity.compact,
      onPressed: onPressed,
      icon: Icon(icon),
    );

    // Names typed into [field], added to [names] once each; the first that
    // is not one stays in the field with an error.
    Widget adder({
      required String key,
      required TextEditingController field,
      required String hint,
      required void Function(String text) onAdd,
      bool busy = false,
      Widget? extra,
    }) => LayoutBuilder(
      builder: (context, constraints) {
        final input = _field(
          key,
          name: hint,
          controller: field,
          hint: hint,
          onSubmitted: busy ? null : onAdd,
          fieldKey: ValueKey('routing-field:$key'),
        );
        final add = ValueListenableBuilder<TextEditingValue>(
          valueListenable: field,
          builder: (context, value, child) => FilledButton.tonal(
            key: ValueKey('routing-$key'),
            onPressed: busy || value.text.trim().isEmpty
                ? null
                : () => onAdd(field.text),
            child: child,
          ),
          child: Text(l10n.addRule),
        );
        if (constraints.maxWidth >= 380) {
          return Row(
            children: [
              Expanded(child: input),
              const SizedBox(width: 8),
              add,
              if (extra != null) ...[const SizedBox(width: 8), extra],
            ],
          );
        }
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            input,
            const SizedBox(height: 8),
            Wrap(
              alignment: WrapAlignment.end,
              spacing: 8,
              runSpacing: 6,
              children: [add, ?extra],
            ),
          ],
        );
      },
    );

    Widget chips(List<Widget> children) => Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Wrap(spacing: 6, runSpacing: 6, children: children),
    );

    Widget resolver(int index, _DnsRow row) {
      final type = row.type;
      final doh = type == 'DoH';
      final sites = placed[index].domains;
      final lists = placed[index].lists;
      final lastGeneral = sites == null && generals == 1;
      final earlier = placed.take(index).where((item) => item.general).length;
      final caption = switch (sites) {
        null when earlier == 0 =>
          index == 0 ? l10n.dnsAskedFirst : l10n.dnsAskedForOthers,
        null when earlier == 1 => l10n.routingDnsSecond,
        null => l10n.routingDnsLater,
        final sites when sites.isEmpty && lists.isEmpty =>
          l10n.routingDnsNoSites,
        _ => l10n.dnsAskedForSites,
      };
      final views = dns?.resolvers;
      final goes = views != null && index < views.length
          ? views[index].route
          : null;
      final name = l10n.dnsResolverNumber(index + 1);
      void addSites(String text) {
        final current = sites!;
        final added = text
            .split(RegExp(r'\s+'))
            .where((item) => item.isNotEmpty);
        setState(() {
          keep();
          row.domains = [
            ...current,
            ...added.toSet().where((item) => !current.contains(item)),
          ];
          row.add.clear();
        });
      }

      final others = [
        for (final (other, item) in placed.indexed)
          if (other != index && !item.general) other,
      ];
      return Row(
        key: ValueKey('routing-dns:$index'),
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          badge(Text('${index + 1}')),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                ConstrainedBox(
                  constraints: const BoxConstraints(minHeight: 40),
                  child: Row(
                    children: [
                      Expanded(
                        child: Wrap(
                          spacing: 8,
                          runSpacing: 4,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            Text(
                              caption,
                              key: ValueKey('routing-dns-caption:$index'),
                            ),
                            if (goes != null)
                              Wrap(
                                spacing: 6,
                                runSpacing: 4,
                                crossAxisAlignment: WrapCrossAlignment.center,
                                children: [
                                  Text(l10n.dnsLookupsGo, style: subtle),
                                  RuleOutcome(goes, compact: true),
                                ],
                              ),
                          ],
                        ),
                      ),
                      action(
                        ValueKey('routing-dns-up:$index'),
                        l10n.dnsMoveUp,
                        CupertinoIcons.arrow_up,
                        index == 0
                            ? null
                            : () => setState(() {
                                keep();
                                _dnsRows.insert(
                                  index - 1,
                                  _dnsRows.removeAt(index),
                                );
                              }),
                      ),
                      action(
                        ValueKey('routing-dns-down:$index'),
                        l10n.dnsMoveDown,
                        CupertinoIcons.arrow_down,
                        index == _dnsRows.length - 1
                            ? null
                            : () => setState(() {
                                keep();
                                _dnsRows.insert(
                                  index + 1,
                                  _dnsRows.removeAt(index),
                                );
                              }),
                      ),
                      action(
                        ValueKey('routing-dns-remove:$index'),
                        lastGeneral
                            ? l10n.dnsKeepOneGeneral
                            : lists.isNotEmpty
                            ? l10n.dnsMoveListsFirst
                            : l10n.dnsRemoveResolver,
                        CupertinoIcons.xmark,
                        lastGeneral || lists.isNotEmpty
                            ? null
                            : () => setState(() {
                                keep();
                                _dnsRows.remove(row);
                                _removed.addAll(row.controllers);
                              }),
                      ),
                    ],
                  ),
                ),
                Row(
                  children: [
                    SegmentSwitch<String?>(
                      keyPrefix: 'routing-dns-type:$index',
                      segments: [
                        (value: 'DoH', label: l10n.dnsTypeDoh),
                        (value: 'DoU', label: l10n.dnsTypeUdp),
                      ],
                      selected: type,
                      onSelected: (value) => setState(() => row.type = value),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: doh
                          ? _field(
                              'dns-url',
                              name: '$name, ${l10n.httpsUrl}',
                              hint: l10n.httpsUrl,
                              controller: row.url,
                              fieldKey: ValueKey('routing-dns-url:$index'),
                            )
                          : _field(
                              'dns-ip',
                              name: '$name, ${l10n.resolverIp}',
                              hint: l10n.resolverIp,
                              controller: row.ip,
                              fieldKey: ValueKey('routing-dns-ip:$index'),
                            ),
                    ),
                  ],
                ),
                if (doh)
                  Padding(
                    padding: const EdgeInsets.only(top: 8),
                    child: Align(
                      alignment: AlignmentDirectional.centerStart,
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(maxWidth: 220),
                        child: ElarniField(
                          label: l10n.bootstrapIp,
                          semanticLabel: '$name, ${l10n.bootstrapIp}',
                          child: _field(
                            'dns-ip',
                            controller: row.ip,
                            fieldKey: ValueKey('routing-dns-ip:$index'),
                          ),
                        ),
                      ),
                    ),
                  ),
                ElarniSwitchTile(
                  key: ValueKey('routing-dns-explicit:$index'),
                  contentPadding: EdgeInsets.zero,
                  title: ElarniHelpLabel(
                    l10n.dnsOnlySomeSites,
                    help: lastGeneral
                        ? l10n.dnsKeepOneGeneral
                        : lists.isNotEmpty
                        ? l10n.dnsMoveListsFirst
                        : l10n.dnsOnlySomeSitesHelp,
                  ),
                  value: sites != null,
                  onChanged: lastGeneral || lists.isNotEmpty
                      ? null
                      : (value) => setState(() {
                          keep();
                          _domesticDomainsAbsent = false;
                          if (value) {
                            row.domains = row.stash;
                          } else {
                            row.stash = row.domains!;
                            row.domains = null;
                          }
                        }),
                ),
                if (sites != null) ...[
                  if (sites.isNotEmpty || lists.isNotEmpty)
                    chips([
                      for (final site in sites)
                        switch (_labels[(RuleField.sites, site)]) {
                          final view => RuleChip(
                            key: ValueKey('routing-dns-site:$index:$site'),
                            label: view == null ? site : ruleViewLabel(view),
                            detail: view == null ? null : ruleViewSize(view),
                            tooltip: site,
                            onRemove: () => setState(() {
                              keep();
                              row.domains = [...sites]..remove(site);
                            }),
                            removeKey: ValueKey(
                              'routing-dns-remove:$index:$site',
                            ),
                          ),
                        },
                      for (final id in lists)
                        MenuAnchor(
                          menuChildren: [
                            for (final other in others)
                              MenuItemButton(
                                key: ValueKey('routing-dns-list-to:$id:$other'),
                                onPressed: () => setState(() {
                                  keep();
                                  row.lists = [...row.lists]..remove(id);
                                  _dnsRows[other].lists = [
                                    ..._dnsRows[other].lists,
                                    id,
                                  ];
                                }),
                                child: Text(l10n.dnsListAnsweredBy(other + 1)),
                              ),
                          ],
                          builder: (context, controller, child) => RuleChip(
                            key: ValueKey('routing-dns-list:$index:$id'),
                            label: listName(id),
                            tooltip: others.isEmpty
                                ? l10n.dnsListOnlyHere
                                : l10n.dnsListMove,
                            onRemove: null,
                            onTap: others.isEmpty
                                ? null
                                : () => controller.isOpen
                                      ? controller.close()
                                      : controller.open(),
                          ),
                        ),
                    ]),
                  adder(
                    key: 'dns-add:$index',
                    field: row.add,
                    hint: l10n.dnsAddSiteHint,
                    onAdd: addSites,
                    // Custom DNS has no profile whose geodata files a list
                    // reads.
                    extra: widget.customDns
                        ? null
                        : OutlinedButton(
                      key: ValueKey('routing-dns-add-list:$index'),
                      onPressed: () async {
                        final rule = await pickList(
                          context,
                          title: l10n.addList,
                          explain: widget.explain,
                          files: _draftFiles,
                          kinds: const {ListKind.sites},
                        );
                        if (rule != null && mounted) addSites(rule);
                      },
                      child: Text(l10n.addList),
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      );
    }

    Future<void> addSystem(String text) async {
      final current = _system;
      if (current == null || !_dnsReady || _loadingDns || _pendingSystemAdd != null) return;
      final tokens = text.split(RegExp(r'[\s,]+')).where((s) => s.isNotEmpty).toList();
      if (tokens.isEmpty) {
        setState(() { _cancelPendingSystemAdd(); if (_systemAdd.text == text) _systemAdd.clear(); _error = null; });
        return;
      }
      final input = _dnsComposeInput(
        systemOverride: [...current, ...tokens], previewPatch: false, deduplicateSystem: true,
      );
      _cancelPendingSystemAdd();
      final gen = _systemGeneration, loadGen = _dnsLoadGeneration, client = widget.explain;
      void applyResult(DnsComposeData result) {
        for (final issue in result.issues) {
          if (const {'invalidSystemName', 'tooManySystemNames', 'unsupportedDnsLookups'}.contains(issue.code)) {
            _error = _dnsIssueMessage(issue);
            return;
          }
        }
        if (result.normalizedSystem case final normalized?) {
          _system = [...normalized];
          if (_systemAdd.text == text) _systemAdd.clear();
          _error = null;
        } else {
          _error = l10n.routingChangeFailed;
        }
      }
      if (client.peekDnsCompose(input) case final cached?) { setState(() => applyResult(cached)); return; }
      var cancelled = false;
      late final void Function({bool notify}) cancel;
      void finish({bool notify = true}) {
        if (identical(_pendingSystemAdd, cancel)) _pendingSystemAdd = null;
        if (_pendingAdds.remove(cancel) && notify && mounted) setState(() {});
      }
      cancel = ({bool notify = true}) { cancelled = true; finish(notify: notify); };
      _pendingSystemAdd = cancel;
      setState(() => _pendingAdds.add(cancel));
      bool valid() => !cancelled && mounted && gen == _systemGeneration && loadGen == _dnsLoadGeneration && identical(widget.explain, client);
      try {
        final DnsComposeData result;
        try {
          result = await client.dnsCompose(input);
        } on Object {
          if (valid()) setState(() { finish(notify: false); _error = l10n.routingChangeFailed; });
          return;
        }
        if (!valid() || _system == null) return;
        setState(() { finish(notify: false); applyResult(result); });
      } finally {
        finish();
      }
    }

    final system = _system;
    final systemRow = system == null
        ? null
        : Row(
            key: const Key('routing-dns-system'),
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              badge(const Icon(CupertinoIcons.wifi, size: 13)),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    ConstrainedBox(
                      constraints: const BoxConstraints(minHeight: 40),
                      child: Row(
                        children: [
                          Expanded(child: Text(l10n.dnsSystemTitle)),
                          action(
                            const Key('routing-dns-system-remove'),
                            l10n.dnsSystemRemove,
                            CupertinoIcons.xmark,
                            () => setState(() {
                              _cancelPendingSystemAdd();
                              _system = null;
                              _systemAdd.clear();
                            }),
                          ),
                        ],
                      ),
                    ),
                    if (widget.systemDnsUnavailable || widget.systemDnsNotice != null)
                      Padding(
                        padding: const EdgeInsets.only(top: 4),
                        child: Text(
                          widget.systemDnsNotice ?? l10n.dnsSystemStrict,
                          key: const Key('routing-dns-system-strict'),
                          style: subtle.copyWith(color: scheme.error),
                        ),
                      )
                    else ...[
                      Text(l10n.dnsSystemOnly, style: subtle),
                      Text(l10n.dnsSystemFallback, style: subtle),
                    ],
                    const SizedBox(height: 8),
                    if (system.isNotEmpty)
                      chips([
                        for (final name in system)
                          RuleChip(
                            key: ValueKey('routing-dns-system:$name'),
                            label: name,
                            tooltip: name,
                            onRemove: () => setState(() {
                              _cancelPendingSystemAdd();
                              system.remove(name);
                            }),
                            removeKey: ValueKey(
                              'routing-dns-system-remove:$name',
                            ),
                          ),
                      ]),
                    adder(
                      key: 'dns-system-add',
                      field: _systemAdd,
                      hint: l10n.dnsSystemAddHint,
                      busy: _pendingSystemAdd != null,
                      onAdd: (text) => unawaited(addSystem(text)),
                    ),
                  ],
                ),
              ),
            ],
          );

    final addLookup = MenuAnchor(
      menuChildren: [
        MenuItemButton(
          key: const Key('routing-dns-add-resolver'),
          onPressed: _dnsRows.length >= maxDnsLookups
              ? null
              : () => setState(() {
                  keep();
                  _dnsRows.add(
                    _DnsRow(DnsDraftRow(id: 'r${_nextRowId++}', type: 'DoU')),
                  );
                }),
          child: Text(l10n.dnsAddResolver),
        ),
        MenuItemButton(
          key: const Key('routing-dns-add-system'),
          onPressed: _system != null
              ? null
              : () => setState(() {
                  _cancelPendingSystemAdd();
                  _system = [];
                }),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(l10n.dnsSystemTitle),
              Text(
                widget.systemDnsNotice ?? l10n.dnsSystemOnly,
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ],
          ),
        ),
      ],
      builder: (context, controller, child) => TextButton.icon(
        key: const Key('routing-dns-add-lookup'),
        onPressed: () =>
            controller.isOpen ? controller.close() : controller.open(),
        icon: const Icon(CupertinoIcons.plus, size: 18),
        label: Text(l10n.dnsAddLookup),
      ),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _Section(
          title: Text(l10n.routingDnsLookups),
          hint: l10n.dnsLookupsHint,
          children: [
            if (unreadable)
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Text(
                  l10n.checkUnreadable,
                  key: const Key('routing-dns-unreadable'),
                  style: subtle,
                ),
              ),
            if (systemRow != null) ...[systemRow, const Divider(height: 24)],
            for (final (index, row) in _dnsRows.indexed) ...[
              if (index > 0) const Divider(height: 24),
              KeyedSubtree(key: ObjectKey(row), child: resolver(index, row)),
            ],
            if (dnsLists.isNotEmpty && placed.every((row) => row.general))
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Text(
                  l10n.dnsListsNeedSites,
                  key: const Key('routing-dns-lists-unused'),
                  style: subtle,
                ),
              ),
            const SizedBox(height: 8),
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: addLookup,
            ),
          ],
        ),
        _Section(
          key: const Key('routing-dns-hosts-section'),
          title: Text(l10n.dnsFixedAddresses),
          hint: l10n.dnsFixedHint,
          children: [
            if (_hosts.isNotEmpty)
              Padding(
                padding: const EdgeInsets.only(bottom: 4),
                child: Row(
                  children: [
                    Expanded(child: Text(l10n.dnsHostSite, style: subtle)),
                    const SizedBox(width: 10),
                    Expanded(child: Text(l10n.dnsHostAddress, style: subtle)),
                    const SizedBox(width: 36),
                  ],
                ),
              ),
            for (final (index, row) in _hosts.indexed)
              Padding(
                // Records have no identity; the row's field has.
                key: ObjectKey(row.host),
                padding: const EdgeInsets.only(bottom: 6),
                child: Row(
                  children: [
                    Expanded(
                      child: Semantics(
                        label: l10n.dnsHostSite,
                        child: TextField(
                          key: ValueKey('routing-host:$index'),
                          controller: row.host,
                          decoration: InputDecoration(
                            hintText: l10n.dnsHostNameHint,
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Semantics(
                        label: l10n.dnsHostAddress,
                        child: TextField(
                          key: ValueKey('routing-host-address:$index'),
                          controller: row.address,
                          decoration: InputDecoration(
                            hintText: l10n.ipv4OrIpv6Address,
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(width: 4),
                    IconButton(
                      key: ValueKey('routing-host-remove:$index'),
                      tooltip: l10n.removeHost,
                      iconSize: 16,
                      onPressed: () => setState(() {
                        _hosts.remove(row);
                        _removed.addAll([row.host, row.address]);
                      }),
                      icon: const Icon(CupertinoIcons.xmark),
                    ),
                  ],
                ),
              ),
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: TextButton.icon(
                key: const Key('routing-host-add'),
                onPressed: () => setState(
                  () => _hosts.add((
                    host: TextEditingController(),
                    address: TextEditingController(),
                  )),
                ),
                icon: const Icon(CupertinoIcons.plus, size: 18),
                label: Text(l10n.addDnsHost),
              ),
            ),
          ],
        ),
        _Section(
          title: Text(l10n.routingDnsFake),
          trailing: Semantics(
            label: l10n.routingDnsFake,
            child: ElarniSwitch(
              key: const Key('routing-fake-dns'),
              value: _fakeDns,
              onChanged: (value) => setState(() => _fakeDns = value),
            ),
          ),
          children: [
            DefaultTextStyle.merge(
              style: subtle,
              child: ElarniHelpLabel(
                l10n.fakeDnsHelp,
                help: l10n.keepDomainIdentityHelp,
              ),
            ),
          ],
        ),
      ],
    );
  }

  /// A new managed domain list as Android adds one.
  Map<String, dynamic> _newSource() => {
    'id': List.generate(
      32,
      (_) => _random.nextInt(256).toRadixString(16).padLeft(2, '0'),
    ).join(),
    'url': '',
    'destination': 'block',
    'matchMode': 'subdomains',
  };

  /// The Advanced tab: the name, when network lists see a site's address,
  /// the list files, and the downloaded lists.
  Widget _advanced() {
    final subtle = TextStyle(
      color: Theme.of(context).colorScheme.onSurfaceVariant,
      fontSize: 12.5,
    );
    Widget labelled(String label, Widget field) => Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: ElarniField(label: label, child: field),
    );
    // The core resolves a name when no rule matches it unless told otherwise.
    final strategy = switch (_profile['DomainStrategy']) {
      final String value when const ['AsIs', 'IPOnDemand'].contains(value) =>
        value,
      _ => 'IPIfNonMatch',
    };
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _Section(children: [labelled(l10n.profileName, _field('Name'))]),
        _Section(
          title: ElarniHelpLabel(
            l10n.networkListsTitle,
            help: l10n.networkListsHelp,
          ),
          children: [
            RadioGroup<String>(
              groupValue: strategy,
              onChanged: (value) {
                if (value != null) {
                  setState(() => _profile['DomainStrategy'] = value);
                }
              },
              child: Column(
                children: [
                  for (final (value, label, note) in [
                    ('AsIs', l10n.strategyAsIs, null),
                    (
                      'IPIfNonMatch',
                      l10n.strategyIfNoMatch,
                      l10n.strategyIfNoMatchNote,
                    ),
                    ('IPOnDemand', l10n.strategyOnDemand, null),
                  ])
                    ElarniRadioTile<String>(
                      key: ValueKey('routing-strategy:$value'),
                      value: value,
                      title: label,
                      subtitle: note,
                    ),
                ],
              ),
            ),
          ],
        ),
        _Section(
          title: Text(l10n.listFilesTitle),
          children: [
            for (final (key, label) in [
              ('Geositeurl', l10n.listSectionSites),
              ('Geoipurl', l10n.listSectionNetworks),
            ])
              labelled(
                label,
                _field(
                  key,
                  controller: _geofileFields[key],
                  hint: l10n.listUrl,
                ),
              ),
            ElarniSwitchTile(
              contentPadding: EdgeInsets.zero,
              title: ElarniHelpLabel(
                l10n.reduceRoutingDataSize,
                help: l10n.reduceRoutingDataHelp,
              ),
              value: _enabled('UseChunkFiles'),
              onChanged: (value) =>
                  setState(() => _profile['UseChunkFiles'] = value.toString()),
            ),
          ],
        ),
        _Section(
          title: ElarniHelpLabel(
            l10n.downloadedLists,
            help: l10n.managedDomainListsHelp,
          ),
          trailing: TextButton.icon(
            key: const Key('routing-source-add'),
            onPressed: _sources.length >= _maxSources
                ? null
                : () {
                    _pushUndo();
                    final created = _newSource();
                    setState(() {
                      _sources.add((
                        source: created,
                        url: TextEditingController(),
                      ));
                      _syncPolicySourceDestination(
                        '${created['id']}',
                        '${created['destination']}',
                      );
                    });
                  },
            icon: const Icon(CupertinoIcons.plus, size: 18),
            label: Text(l10n.addList),
          ),
          children: [
            if (_sources.isEmpty) Text(l10n.downloadedListsNone, style: subtle),
            for (final (index, row) in _sources.indexed)
              Padding(
                // Records have no identity; the row's field has.
                key: ObjectKey(row.url),
                padding: EdgeInsets.only(top: index == 0 ? 0 : 12),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Row(
                      children: [
                        Expanded(
                          child: _field(
                            'source-url',
                            name: l10n.listUrl,
                            fieldKey: ValueKey('routing-source-url:$index'),
                            controller: row.url,
                            hint: l10n.listUrl,
                          ),
                        ),
                        const SizedBox(width: 4),
                        IconButton(
                          key: ValueKey('routing-source-up:$index'),
                          tooltip: l10n.moveGroupUp,
                          iconSize: 16,
                          visualDensity: VisualDensity.compact,
                          onPressed: index == 0
                              ? null
                              : () => _moveSource(index, -1),
                          icon: const Icon(CupertinoIcons.arrow_up),
                        ),
                        IconButton(
                          key: ValueKey('routing-source-down:$index'),
                          tooltip: l10n.moveGroupDown,
                          iconSize: 16,
                          visualDensity: VisualDensity.compact,
                          onPressed: index == _sources.length - 1
                              ? null
                              : () => _moveSource(index, 1),
                          icon: const Icon(CupertinoIcons.arrow_down),
                        ),
                        IconButton(
                          key: ValueKey('routing-source-remove:$index'),
                          tooltip: l10n.removeList,
                          iconSize: 16,
                          onPressed: () {
                            _pushUndo();
                            setState(() {
                              final sid = '${row.source['id'] ?? ''}';
                              _sources.remove(row);
                              _removed.add(row.url);
                              _syncPolicySourceRemoved(sid);
                            });
                          },
                          icon: const Icon(CupertinoIcons.xmark),
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        Text(l10n.sitesGoTo, style: subtle),
                        SegmentSwitch<String?>(
                          keyPrefix: 'routing-source-destination:$index',
                          segments: [
                            for (final action in RuleAction.values)
                              (value: action.name, label: actionName(action)),
                            (value: 'dns', label: l10n.directDns),
                          ],
                          selected: row.source['destination'] as String?,
                          onSelected: (value) {
                            _pushUndo();
                            setState(() {
                              row.source['destination'] = value;
                              _syncPolicySourceDestination(
                                '${row.source['id'] ?? ''}',
                                value,
                              );
                            });
                          },
                        ),
                        SegmentSwitch<String?>(
                          keyPrefix: 'routing-source-matchMode:$index',
                          segments: [
                            (value: 'exact', label: l10n.exactDomains),
                            (
                              value: 'subdomains',
                              label: l10n.includeSubdomains,
                            ),
                          ],
                          selected: row.source['matchMode'] as String?,
                          onSelected: (value) {
                            _pushUndo();
                            setState(() => row.source['matchMode'] = value);
                          },
                        ),
                      ],
                    ),
                  ],
                ),
              ),
          ],
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    // Each edit updates the check and the changes.
    listenable: Listenable.merge([
      ..._fields.values,
      ..._geofileFields.values,
      for (final row in _sources) row.url,
      for (final row in _hosts) ...[row.host, row.address],
      for (final row in _dnsRows) ...[row.url, row.ip],
    ]),
    builder: (context, _) => _page(context),
  );

  Widget _blockEdits(bool blocked, Widget child) => AbsorbPointer(
        absorbing: blocked,
        child: Focus(
          canRequestFocus: false, skipTraversal: true,
          descendantsAreFocusable: !blocked, descendantsAreTraversable: !blocked,
          child: ExcludeSemantics(
            excluding: blocked,
            child: Opacity(opacity: blocked ? 0.6 : 1, child: child),
          ),
        ),
      );

  Widget _page(BuildContext context) {
    final dnsInput = _dnsReady && !_loadingDns ? _dnsComposeInput() : null;
    final dnsComposed = dnsInput == null ? null : _syncDnsCompose(dnsInput);
    final draft = _composeWith(dnsComposed ?? _dnsCompose.lastGood);
    final profileJson = jsonEncode(draft);
    final diffDraft = _diffDraftForDescribe(draft);
    if (dnsComposed != null) {
      _syncOverview(profileJson, notify: false);
      _syncDescribe(diffDraft, jsonEncode(diffDraft), notify: false);
    }
    if (_dnsReady) _syncNormalize(_profile, notify: false);
    final unreadable = _overview.error != null || _dnsCompose.error != null;
    final overview = unreadable ? null : _overview.value;
    final canUndo =
        _dnsReady &&
        !_loadingDns &&
        !_saving &&
        !_undoing &&
        _pendingAdds.isEmpty &&
        dnsComposed != null &&
        !_draftDescribe.pending &&
        _draftDescribe.error == null;
    final rawChanges = !_dnsReady || _draftDescribe.error != null
        ? const <RoutingDraftChange>[]
        : (_draftDescribe.value ?? _draftDescribe.lastGood)?.changes ??
            const <RoutingDraftChange>[];
    final policyChanges = _policyChanges(draft);
    final changes = [
      ...formatRoutingDraftChanges(rawChanges, _ruleNameOf),
      ...policyChanges,
    ];
    final dirty =
        _dnsReady &&
        (changes.isNotEmpty ||
            !_sameJson(diffDraft, _baseline) ||
            !routingPolicyEquals(_policy, _baselinePolicy) ||
            _pendingAdds.isNotEmpty ||
            (dnsComposed == null &&
                dnsInput != null &&
                dnsInput != _baselineDnsInput));
    // What Save would write, whether or not the change list names it.
    widget.draft?.dirty = dirty;
    final brightness = Theme.of(context).brightness;
    final unavailableCount = _policy == null
        ? 0
        : _policy!.rules
              .where((r) => r.target?.kind == 'unavailable')
              .length;
    final repairTotal = max(widget.pendingRepairCount, unavailableCount);
    final showRepairBanner =
        !widget.customDns &&
        (widget.runningSnapshotDiverged || repairTotal > 0);
    final showPendingBar =
        !widget.customDns && (dirty || _redoStack.isNotEmpty);
    final side = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (!widget.customDns)
          RuleCheckPanel(
          key: const Key('routing-check-panel'),
          systemDnsUnavailable: widget.systemDnsUnavailable || widget.systemDnsNotice != null,
          explain: widget.explain,
          profileJson: profileJson,
          files: _draftFiles,
          overview: overview,
          labels: _labels,
          settle: widget.checkSettle ?? widget.overviewSettle,
        ),
        ChangesPanel(
          changes: changes,
          failed: _draftDescribe.error != null,
          onUndo: canUndo ? _undo : null,
        ),
      ],
    );
    final section = KeyedSubtree(
      key: ValueKey('routing-section:$_section'),
      child: switch (widget.customDns ? 1 : _section) {
        0 => _rules(overview, unreadable: unreadable),
        1 => _dns(overview?.dns, unreadable: unreadable, dnsComposeCurrent: dnsComposed != null),
        _ => _advanced(),
      },
    );
    final content = _blockEdits(_loadingDns, section);
    return Focus(
      focusNode: _editorFocus,
      onKeyEvent: _handleKeyEvent,
      child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        LayoutBuilder(
          builder: (context, constraints) {
            final title = Semantics(
              header: true,
              child: Text(
                widget.customDns
                    ? l10n.customDns
                    : _profile['Name']?.toString() ?? l10n.routingAndDns,
                style: elarniTitleStyle(context),
              ),
            );
            final actions = [
              TextButton(
                // Cancel cannot hide a save that is still being applied.
                onPressed: _saving ? null : _cancel,
                child: Text(l10n.cancel),
              ),
              const SizedBox(width: 8),
              FilledButton(
                onPressed: _saving || _undoing || _loadingDns || !_dnsReady || _pendingAdds.isNotEmpty
                    ? null
                    : _save,
                child: Text(l10n.validateAndSave),
              ),
            ];
            // Narrow, the buttons go under the name.
            if (constraints.maxWidth >= 560) {
              return Row(
                children: [
                  Expanded(child: title),
                  ...actions,
                ],
              );
            }
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                title,
                const SizedBox(height: 6),
                Wrap(
                  alignment: WrapAlignment.end,
                  runSpacing: 6,
                  children: actions,
                ),
              ],
            );
          },
        ),
        const SizedBox(height: 4),
        // Its scope, before Save: every server, while it is chosen.
        if (widget.customDns)
          Text(
            l10n.customDnsScope,
            key: const Key('custom-dns-scope'),
            style: TextStyle(
              color: Theme.of(context).colorScheme.onSurfaceVariant,
            ),
          )
        else
          Align(
          alignment: AlignmentDirectional.centerStart,
          child: SegmentSwitch<int>(
            key: const Key('routing-editor-tabs'),
            keyPrefix: 'routing-tab',
            segments: [
              (value: 0, label: l10n.rulesTab),
              (value: 1, label: SettingsCategory.dns.label),
              (value: 2, label: l10n.settingsAdvanced),
            ],
            selected: _section,
            disabled: _dnsReady ? const <int>{} : const {0, 1, 2},
            onSelected: (index) => setState(() => _section = index),
          ),
        ),
        if (showRepairBanner)
          Padding(
            padding: const EdgeInsets.only(top: 10),
            child: Container(
              key: const Key('routing-repair-banner'),
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              decoration: BoxDecoration(
                color: (unavailableCount > 0
                        ? ElarniPalette.dangerBackground
                        : ElarniPalette.warningBackground)
                    .of(brightness),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(
                  color: (unavailableCount > 0
                          ? ElarniPalette.danger
                          : ElarniPalette.warning)
                      .of(brightness)
                      .withValues(alpha: 0.35),
                ),
              ),
              child: Wrap(
                spacing: 10,
                runSpacing: 6,
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(
                        CupertinoIcons.exclamationmark_triangle_fill,
                        size: 16,
                        color: (unavailableCount > 0
                                ? ElarniPalette.danger
                                : ElarniPalette.warning)
                            .of(brightness),
                      ),
                      const SizedBox(width: 8),
                      Flexible(
                        child: Text(
                          [
                            if (widget.runningSnapshotDiverged)
                              l10n.policyUsingPreviousConfiguration,
                            if (repairTotal > 0)
                              l10n.policyRepairSummary(repairTotal),
                          ].join(' · '),
                          style: TextStyle(
                            color: (unavailableCount > 0
                                    ? ElarniPalette.danger
                                    : ElarniPalette.warning)
                                .of(brightness),
                            fontSize: 12.5,
                            fontWeight: FontWeight.w500,
                          ),
                        ),
                      ),
                    ],
                  ),
                  if (widget.onOpenRepair case final openRepair?)
                    OutlinedButton(
                      key: const Key('routing-open-repair'),
                      onPressed: openRepair,
                      child: Text(l10n.policyRepairAction),
                    ),
                ],
              ),
            ),
          ),
        if (showPendingBar)
          Padding(
            padding: const EdgeInsets.only(top: 10),
            child: Container(
              key: const Key('routing-pending-bar'),
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
              decoration: BoxDecoration(
                color: ElarniPalette.inverse.of(brightness),
                borderRadius: BorderRadius.circular(10),
              ),
              child: Wrap(
                spacing: 8,
                runSpacing: 4,
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  if (dirty)
                    Text(
                      l10n.policyPendingChanges(max(1, changes.length)),
                      style: TextStyle(
                        color: ElarniPalette.onInverse.of(brightness),
                        fontSize: 12.5,
                        fontWeight: FontWeight.w500,
                      ),
                    ),
                  Wrap(
                    spacing: 4,
                    runSpacing: 4,
                    children: [
                      TextButton.icon(
                        key: const Key('routing-undo-action'),
                        style: TextButton.styleFrom(
                          foregroundColor: ElarniPalette.onInverse.of(
                            brightness,
                          ),
                          visualDensity: VisualDensity.compact,
                        ),
                        onPressed: _undoStack.isEmpty ? null : _undoStep,
                        icon: const Icon(
                          CupertinoIcons.arrow_uturn_left,
                          size: 14,
                        ),
                        label: Text(l10n.undoChange),
                      ),
                      TextButton.icon(
                        key: const Key('routing-redo-action'),
                        style: TextButton.styleFrom(
                          foregroundColor: ElarniPalette.onInverse.of(
                            brightness,
                          ),
                          visualDensity: VisualDensity.compact,
                        ),
                        onPressed: _redoStack.isEmpty ? null : _redoStep,
                        icon: const Icon(
                          CupertinoIcons.arrow_uturn_right,
                          size: 14,
                        ),
                        label: Text(l10n.policyRedo),
                      ),
                      if (dirty)
                        TextButton(
                          key: const Key('routing-discard-action'),
                          style: TextButton.styleFrom(
                            foregroundColor: ElarniPalette.onInverse.of(
                              brightness,
                            ),
                            visualDensity: VisualDensity.compact,
                          ),
                          onPressed: _discardAll,
                          child: Text(l10n.perAppDiscardAll),
                        ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        if (_error != null)
          Padding(
            padding: const EdgeInsets.only(top: 12),
            child: Semantics(
              liveRegion: true,
              child: Wrap(
                spacing: 10,
                runSpacing: 6,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    _error!,
                    style: TextStyle(
                      color: ElarniPalette.danger.of(brightness),
                    ),
                  ),
                  if (_staleConflict && widget.onReload != null)
                    OutlinedButton(
                      key: const Key('routing-error-reload'),
                      onPressed: _saving ? null : _reloadFromServer,
                      child: Text(l10n.policyReload),
                    ),
                ],
              ),
            ),
          ),
        const SizedBox(height: 12),
        // The name, Save and the tabs stay in view; the section scrolls, and
        // beside a wide one the check and the changes scroll on their own.
        if (!_dnsReady)
          Expanded(
            child: _loadingDns
                ? Align(
                    alignment: AlignmentDirectional.topStart,
                    child: Text(
                      l10n.checkReading,
                      key: const Key('routing-editor-loading'),
                      style: TextStyle(color: Theme.of(context).colorScheme.onSurfaceVariant),
                    ),
                  )
                : const SizedBox.shrink(),
          )
        else
        Expanded(
          child: LayoutBuilder(
            builder: (context, constraints) => constraints.maxWidth >= 820
                ? Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Expanded(
                        child: SingleChildScrollView(
                          padding: const EdgeInsetsDirectional.only(
                            end: 4,
                            bottom: 24,
                          ),
                          child: content,
                        ),
                      ),
                      const SizedBox(width: 16),
                      SizedBox(
                        width: 280,
                        child: SingleChildScrollView(child: side),
                      ),
                    ],
                  )
                : SingleChildScrollView(
                    padding: const EdgeInsets.only(bottom: 24),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [content, const SizedBox(height: 16), side],
                    ),
                  ),
          ),
        ),
      ],
    ),
    );
  }
}

/// A part of a tab in a box: a title with a note or a control beside it.
class _Section extends StatelessWidget {
  const _Section({
    super.key,
    required this.children,
    this.title,
    this.hint,
    this.trailing,
  });

  final Widget? title;
  final String? hint;
  final Widget? trailing;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Material(
        color: scheme.surface,
        shape: RoundedRectangleBorder(
          side: BorderSide(color: scheme.outlineVariant),
          borderRadius: BorderRadius.circular(10),
        ),
        child: Padding(
          padding: const EdgeInsets.fromLTRB(14, 10, 14, 12),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (title != null || trailing != null)
                ConstrainedBox(
                  constraints: const BoxConstraints(minHeight: 32),
                  child: Row(
                    children: [
                      // A narrow section puts its hint under the title.
                      Expanded(
                        child: Wrap(
                          spacing: 10,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            if (title case final title?)
                              Semantics(
                                header: true,
                                child: DefaultTextStyle.merge(
                                  style: elarniSectionStyle(context),
                                  child: title,
                                ),
                              ),
                            if (hint != null)
                              Text(
                                hint!,
                                style: TextStyle(
                                  color: scheme.onSurfaceVariant,
                                  fontSize: 12.5,
                                ),
                              ),
                          ],
                        ),
                      ),
                      ?trailing,
                    ],
                  ),
                ),
              if (title != null || trailing != null) const SizedBox(height: 6),
              ...children,
            ],
          ),
        ),
      ),
    );
  }
}

/// A resolver of the DNS tab while it is edited.
final class _DnsRow {
  _DnsRow(DnsDraftRow row)
    : id = row.id,
      type = row.type,
      url = TextEditingController(text: row.url),
      ip = TextEditingController(text: row.ip),
      domains = row.domains?.toSet().toList(),
      lists = [...row.lists];

  final String id;
  String? type;
  final TextEditingController url, ip;

  /// What its site field holds before it is added.
  final add = TextEditingController();

  /// Null while it answers every name no resolver has as its own.
  List<String>? domains;
  List<String> lists;

  /// Its sites while it answers every name, back when it answers only some.
  List<String> stash = [];

  List<TextEditingController> get controllers => [url, ip, add];

  DnsDraftRow toDraftRow() => DnsDraftRow(
    id: id,
    type: type,
    url: url.text.trim(),
    ip: ip.text.trim(),
    domains: domains == null ? null : [...domains!],
    lists: [...lists],
  );
}

Map<String, dynamic> _cloneProfile(Map<String, dynamic> map) =>
    Map<String, dynamic>.from(jsonDecode(jsonEncode(map)) as Map);

Object? _cloneJsonValue(Object? value) => switch (value) {
  final Map map => <String, dynamic>{
    for (final MapEntry(:key, :value) in map.entries)
      '$key': _cloneJsonValue(value),
  },
  final List list => [for (final item in list) _cloneJsonValue(item)],
  _ => value,
};

/// Whether [a] and [b] hold the same JSON values, whatever the order of
/// their keys.
bool _sameJson(Object? a, Object? b) => switch ((a, b)) {
  (final Map a, final Map b) =>
    a.length == b.length &&
        a.keys.every((key) => b.containsKey(key) && _sameJson(a[key], b[key])),
  (final List a, final List b) =>
    a.length == b.length &&
        Iterable<int>.generate(a.length).every((i) => _sameJson(a[i], b[i])),
  _ => a == b,
};
