import 'dart:convert' show utf8;

import 'package:flutter/cupertino.dart' show CupertinoIcons;
import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter/material.dart';

import 'connection_support.dart';
import 'desktop_automation.dart' show recoveryDecision;
import 'desktop_catalog.dart' show DomainRequest;
import 'elarni_widgets.dart';
import 'server_locations.dart';
import 'strings.dart';
import 'tunnel_channel.dart';

const defaultRecoveryPrimaryTarget = AutomationTarget(
  id: 'target1',
  url: 'https://www.gstatic.com/generate_204',
  expectedStatus: 204,
  expectedBody: '',
);
const defaultRecoverySecondTarget = AutomationTarget(
  id: 'target2',
  url: 'https://cp.cloudflare.com/generate_204',
  expectedStatus: 204,
  expectedBody: '',
);

AutomationTarget _target(
  String id,
  String url, [
  int status = 204,
  String body = '',
]) => AutomationTarget(
  id: id,
  url: url,
  expectedStatus: status,
  expectedBody: body,
);

AutomationTarget _decodeTarget(Object? raw) {
  final map = raw! as Map;
  return AutomationTarget(
    id: map['id']! as String,
    url: map['url']! as String,
    expectedStatus: (map['expectedStatus']! as num).toInt(),
    expectedBody: map['expectedBody']! as String,
  );
}

typedef RecoveryEditorPlan = ({
  bool targetsAreAutomatic,
  List<String> backups,
  List<String> nodeIds,
  AutomationSelectionPolicy policy,
  List<AutomationTarget> targets,
  String? secondHost,
  bool secondAutomatic,
});

RecoveryEditorPlan planRecoveryEditor({
  required bool savedEnabled,
  required AutomationSelectionPolicy savedPolicy,
  required List<String> savedNodeIds,
  required List<AutomationTarget> savedPlanTargets,
  required bool enabled,
  required bool planEdited,
  required bool fastest,
  required bool ownAddress,
  required List<String> draftNodes,
  required String? selectedId,
  required List<String> availableIds,
  required AutomationTarget? typedTarget,
  required List<AutomationTarget> savedTargets,
  DomainRequest? domain,
}) {
  final reply = recoveryDecision({
    'op': 'planEditor',
    'defaultPrimaryId': 'target1',
    'defaultSecondaryId': 'target2',
    'saved': {
      'enabled': savedEnabled,
      'policy': savedPolicy.name,
      'nodeIds': savedNodeIds,
      'targets': [for (final t in savedPlanTargets) t.toMap()],
    },
    'enabled': enabled,
    'planEdited': planEdited,
    'fastest': fastest,
    'ownAddress': ownAddress,
    'draftNodes': draftNodes,
    'selectedId': selectedId,
    'availableIds': availableIds,
    'typedTarget': typedTarget?.toMap(),
    'savedTargets': [for (final t in savedTargets) t.toMap()],
  }, domain: domain);
  return (
    targetsAreAutomatic: reply['targetsAreAutomatic']! as bool,
    backups: (reply['backups']! as List).cast<String>().toList(),
    nodeIds: (reply['nodeIds']! as List).cast<String>().toList(),
    policy: _parsePolicy(reply['policy']),
    targets: [for (final item in reply['targets']! as List) _decodeTarget(item)],
    secondHost: reply['secondHost'] as String?,
    secondAutomatic: reply['secondAutomatic']! as bool,
  );
}

bool recoveryTargetsAreAutomatic(
  List<AutomationTarget> saved, {
  DomainRequest? domain,
}) => planRecoveryEditor(
  savedEnabled: false,
  savedPolicy: AutomationSelectionPolicy.fixed,
  savedNodeIds: const [],
  savedPlanTargets: saved,
  enabled: false,
  planEdited: false,
  fastest: false,
  ownAddress: false,
  draftNodes: const [],
  selectedId: null,
  availableIds: const [],
  typedTarget: null,
  savedTargets: saved,
  domain: domain,
).targetsAreAutomatic;

List<AutomationTarget> resolveRecoveryTargets({
  required bool ownAddress,
  AutomationTarget? typedTarget,
  List<AutomationTarget> savedTargets = const [],
  required bool hasBackups,
  DomainRequest? domain,
}) => planRecoveryEditor(
  savedEnabled: false,
  savedPolicy: AutomationSelectionPolicy.fixed,
  savedNodeIds: const [],
  savedPlanTargets: savedTargets,
  enabled: true,
  planEdited: true,
  fastest: false,
  ownAddress: ownAddress,
  draftNodes: hasBackups ? const ['_backup'] : const [],
  selectedId: '_selected',
  availableIds: const ['_selected', '_backup'],
  typedTarget: typedTarget,
  savedTargets: savedTargets,
  domain: domain,
).targets;

AutomationTarget? _parseOwnTarget(
  String rawUrl,
  String rawStatus,
  String body,
) {
  final text = rawUrl.trim(), url = Uri.tryParse(text);
  final status = int.tryParse(rawStatus.trim());
  final host = (url?.host.toLowerCase() ?? '').replaceFirst(RegExp(r'\.$'), '');
  if (url == null ||
      utf8.encode(text).length > 4096 ||
      utf8.encode(body).length > 4096 ||
      !{'https', 'http'}.contains(url.scheme) ||
      host.isEmpty ||
      url.userInfo.isNotEmpty ||
      url.hasFragment ||
      RegExp(r'[\x00-\x20\x7f]').hasMatch(text) ||
      status == null ||
      status < 200 ||
      status > 299) {
    return null;
  }
  final int port;
  try {
    port = url.port;
  } on FormatException {
    return null;
  }
  if (port < 1 || port > 65535) return null;
  return _target('target1', text, status, body);
}

AutomationSelectionPolicy _parsePolicy(Object? value) => switch (value) {
  'lowestLatency' => AutomationSelectionPolicy.lowestLatency,
  'orderedFallback' => AutomationSelectionPolicy.orderedFallback,
  _ => AutomationSelectionPolicy.fixed,
};

Set<String> _vpnNodeIds(List<SubscriptionGroup> groups) => {
  for (final g in groups)
    for (final n in g.nodes)
      if (n.isVPN) n.id,
};

AutomationConfiguration deriveRecoveryConfiguration({
  required List<SubscriptionGroup> groups,
  required String selectedId,
  required bool enabled,
  required bool planEdited,
  required List<String> backups,
  required bool fastest,
  required bool ownAddress,
  required AutomationTarget? typedTarget,
  required AutomationSelectionPolicy savedPolicy,
  required List<String> savedNodeIds,
  required List<AutomationTarget> savedTargets,
  DomainRequest? domain,
}) {
  final plan = planRecoveryEditor(
    savedEnabled: enabled,
    savedPolicy: savedPolicy,
    savedNodeIds: savedNodeIds,
    savedPlanTargets: savedTargets,
    enabled: enabled,
    planEdited: planEdited,
    fastest: fastest,
    ownAddress: ownAddress,
    draftNodes: backups,
    selectedId: selectedId,
    availableIds: _vpnNodeIds(groups).toList(),
    typedTarget: typedTarget,
    savedTargets: savedTargets,
    domain: domain,
  );
  final nodes = {
    for (final g in groups)
      for (final n in g.nodes) n.id: n,
  };
  return AutomationConfiguration(
    enabled: enabled,
    policy: plan.policy,
    subscriptionId: groups
        .firstWhere(
          (g) => g.nodes.any((n) => n.id == selectedId),
          orElse: () => groups.first,
        )
        .id,
    nodeIds: plan.nodeIds,
    russianEntryNodeIds: [
      for (final id in plan.nodeIds)
        if (nodes[id] case final n? when ServerLocation.isRussianEntry(n)) id,
    ],
    targets: plan.targets,
  );
}

Column _col(List<Widget> children) => Column(
  mainAxisSize: MainAxisSize.min,
  crossAxisAlignment: CrossAxisAlignment.start,
  children: children,
);

class ConnectionRecoveryDialog extends StatefulWidget {
  const ConnectionRecoveryDialog({
    super.key,
    required this.groups,
    required this.selectedId,
    required this.snapshot,
    required this.save,
    this.domain,
  });
  final List<SubscriptionGroup> groups;
  final String selectedId;
  final Map<String, Object?> snapshot;
  final Future<void> Function(AutomationConfiguration) save;
  final DomainRequest? domain;

  @override
  State<ConnectionRecoveryDialog> createState() =>
      _ConnectionRecoveryDialogState();
}

class _ConnectionRecoveryDialogState extends State<ConnectionRecoveryDialog> {
  late bool _enabled, _fastest, _ownAddress;
  late final List<String> _backups, _initialBackups, _savedNodeIds;
  late final AutomationSelectionPolicy _savedPolicy;
  late final List<AutomationTarget> _savedTargets;
  late final TextEditingController _url, _status, _body;
  late final (bool, bool, String, String, String) _initialPlan;
  bool _checksExpanded = false, _saving = false;
  String? _error;

  (bool, bool, String, String, String) get _plan =>
      (_fastest, _ownAddress, _url.text, _status.text, _body.text);

  bool get _planEdited =>
      _plan != _initialPlan || !listEquals(_backups, _initialBackups);

  @override
  void initState() {
    super.initState();
    final config = widget.snapshot['configuration'] as Map? ?? {};
    _savedPolicy = _parsePolicy(config['policy']);
    _savedNodeIds = ((config['nodeIDs'] as List?) ?? [])
        .whereType<String>()
        .toList();
    _enabled = config['enabled'] == true;
    _fastest = _savedPolicy == AutomationSelectionPolicy.lowestLatency;
    final available = _vpnNodeIds(widget.groups);
    final seen = {widget.selectedId};
    _backups = [
      if (_savedPolicy != AutomationSelectionPolicy.fixed)
        for (final id in _savedNodeIds)
          if (available.contains(id) && seen.add(id)) id,
    ];
    final raw = ((config['targets'] as List?) ?? []).whereType<Map>().toList();
    _savedTargets = [
      for (final (i, m) in raw.indexed)
        _target(
          m['id'] is String && (m['id'] as String).isNotEmpty
              ? m['id'] as String
              : 'target${i + 1}',
          m['url'] as String? ?? '',
          (m['expectedStatus'] as num?)?.toInt() ?? 204,
          m['expectedBody'] as String? ?? '',
        ),
    ];
    _ownAddress = !recoveryTargetsAreAutomatic(
      _savedTargets,
      domain: widget.domain,
    );
    final first = _ownAddress ? _savedTargets.first : null;
    _url = TextEditingController(text: first?.url ?? '')
      ..addListener(_onUrlChanged);
    _status = TextEditingController(text: '${first?.expectedStatus ?? 204}');
    _body = TextEditingController(text: first?.expectedBody ?? '');
    _initialBackups = List.of(_backups);
    _initialPlan = _plan;
  }

  void _onUrlChanged() => setState(() {});

  @override
  void dispose() {
    _url
      ..removeListener(_onUrlChanged)
      ..dispose();
    _status.dispose();
    _body.dispose();
    super.dispose();
  }

  String? _secondCheckNote() {
    final plan = planRecoveryEditor(
      savedEnabled: _enabled,
      savedPolicy: _savedPolicy,
      savedNodeIds: _savedNodeIds,
      savedPlanTargets: _savedTargets,
      enabled: true,
      planEdited: true,
      fastest: _fastest,
      ownAddress: true,
      draftNodes: _backups,
      selectedId: widget.selectedId,
      availableIds: _vpnNodeIds(widget.groups).toList(),
      typedTarget: _target('target1', _url.text.trim()),
      savedTargets: _savedTargets,
      domain: widget.domain,
    );
    final host = plan.secondHost;
    if (host == null) return null;
    return plan.secondAutomatic
        ? l10n.recoverySecondCheckAuto(host)
        : l10n.recoverySecondCheckSaved(host);
  }

  void _moveBackup(int i, int delta) {
    final to = i + delta;
    if (to < 0 || to >= _backups.length) return;
    setState(() => _backups.insert(to, _backups.removeAt(i)));
  }

  void _update(VoidCallback fn) => setState(() {
    fn();
    _error = null;
  });

  Future<void> _pickBackups() async {
    final result = await _showBackupPicker(context, widget.groups, {
      widget.selectedId,
      ..._backups,
    });
    if (result != null && result.isNotEmpty && mounted) {
      _update(() => _backups.addAll(result));
    }
  }

  Future<void> _save() async {
    final typedTarget = _ownAddress
        ? _parseOwnTarget(_url.text, _status.text, _body.text)
        : null;
    if (_enabled && _ownAddress && typedTarget == null) {
      setState(() {
        _checksExpanded = true;
        _error = l10n.recoveryTargetInvalid(1);
      });
      return;
    }
    _update(() => _saving = true);
    try {
      await widget.save(
        deriveRecoveryConfiguration(
          groups: widget.groups,
          selectedId: widget.selectedId,
          enabled: _enabled,
          planEdited: _planEdited,
          backups: _backups,
          fastest: _fastest,
          ownAddress: _ownAddress,
          typedTarget: typedTarget,
          savedPolicy: _savedPolicy,
          savedNodeIds: _savedNodeIds,
          savedTargets: _savedTargets,
          domain: widget.domain,
        ),
      );
      if (mounted) Navigator.pop(context);
    } on Object catch (error) {
      if (mounted) {
        setState(() => _error = ConnectionIssue.from(error).description);
      }
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  Widget _card(List<Widget> children) => Card(
    clipBehavior: Clip.antiAlias,
    child: Column(mainAxisSize: MainAxisSize.min, children: children),
  );

  Widget _badge(ColorScheme s, String text, {bool muted = false}) =>
      CircleAvatar(
        radius: 12,
        backgroundColor: muted ? s.surfaceContainerHighest : s.primary,
        foregroundColor: muted ? s.onSurfaceVariant : s.onPrimary,
        child: Text(
          text,
          style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
        ),
      );

  Widget _planCard(ColorScheme s, TextStyle? subtle, bool unsupported) {
    final info = {
      for (final g in widget.groups)
        for (final n in g.nodes) n.id: (n.name, g.name),
    };
    final selected = info[widget.selectedId]?.$1 ?? widget.selectedId;
    IconButton btn(String k, String tip, IconData i, VoidCallback? fn) =>
        IconButton(
          key: ValueKey(k),
          tooltip: tip,
          icon: Icon(i, size: 18),
          onPressed: fn,
        );
    return _card([
      ListTile(
        leading: _badge(s, '1'),
        title: Text(l10n.recoveryReconnectTo(selected)),
        subtitle: Text(l10n.recoverySelectedServer, style: subtle),
      ),
      for (final (i, id) in _backups.indexed) ...[
        const Divider(height: 1),
        ListTile(
          leading: _badge(s, '${i + 2}'),
          title: Text(l10n.recoveryThenTry(info[id]?.$1 ?? id)),
          subtitle: info[id] == null ? null : Text(info[id]!.$2, style: subtle),
          trailing: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              btn(
                'backup-up:$id',
                l10n.moveGroupUp,
                CupertinoIcons.arrow_up,
                _saving || i == 0 ? null : () => _moveBackup(i, -1),
              ),
              btn(
                'backup-down:$id',
                l10n.moveGroupDown,
                CupertinoIcons.arrow_down,
                _saving || i == _backups.length - 1
                    ? null
                    : () => _moveBackup(i, 1),
              ),
              btn(
                'backup-remove:$id',
                l10n.recoveryRemoveBackup,
                CupertinoIcons.xmark,
                _saving ? null : () => setState(() => _backups.removeAt(i)),
              ),
            ],
          ),
        ),
      ],
      const Divider(height: 1),
      ListTile(
        key: const Key('recovery-add-backup'),
        enabled: !_saving && !unsupported,
        tileColor: s.surfaceContainerLow,
        leading: _badge(s, '+', muted: true),
        title: Text(
          l10n.recoveryAddBackup,
          style: TextStyle(
            color: unsupported
                ? s.onSurface.withValues(alpha: ElarniPalette.disabledOpacity)
                : s.primary,
            fontWeight: FontWeight.w500,
          ),
        ),
        onTap: _saving || unsupported ? null : _pickBackups,
      ),
      if (_backups.isNotEmpty) ...[
        const Divider(height: 1),
        ListTile(
          leading: _badge(s, '!', muted: true),
          title: Text(
            l10n.recoveryIfNoneWorks,
            style: TextStyle(color: s.onSurfaceVariant),
          ),
        ),
      ],
    ]);
  }

  Widget _ownFields(TextStyle? subtle) {
    final secondNote = _secondCheckNote();
    Widget field(
      TextEditingController c,
      String label, [
      String? key,
      TextInputType? type,
    ]) => ElarniField(
      label: label,
      child: TextField(
        key: key == null ? null : ValueKey(key),
        controller: c,
        enabled: !_saving,
        keyboardType: type,
      ),
    );
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 4, 16, 14),
      child: _col([
        field(_url, l10n.checkUrl, 'recovery-url:0'),
        const SizedBox(height: 8),
        field(
          _status,
          l10n.expectedHttpStatus,
          'recovery-status:0',
          TextInputType.number,
        ),
        const SizedBox(height: 8),
        field(_body, l10n.expectedResponseBody),
        if (secondNote != null) ...[
          const SizedBox(height: 10),
          Text(secondNote, style: subtle),
        ],
      ]),
    );
  }

  Widget _checksCard(TextStyle? subtle) => _card([
    ListTile(
      key: const Key('recovery-checks'),
      title: Text(l10n.recoveryHowChecked),
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(
            _ownAddress ? l10n.recoveryCheckOwnAddress : l10n.automatic,
            style: subtle,
          ),
          const SizedBox(width: 4),
          Icon(
            _checksExpanded
                ? CupertinoIcons.chevron_up
                : CupertinoIcons.chevron_down,
          ),
        ],
      ),
      onTap: () => setState(() => _checksExpanded = !_checksExpanded),
    ),
    if (_checksExpanded) ...[
      const Divider(height: 1),
      RadioGroup<bool>(
        groupValue: _ownAddress,
        onChanged: _saving
            ? (_) {}
            : (v) {
                if (v != null) _update(() => _ownAddress = v);
              },
        child: _col([
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
            child: _col([
              ElarniRadioTile<bool>(
                key: const Key('recovery-check-auto'),
                value: false,
                enabled: !_saving,
                title: l10n.automatic,
                subtitle: _backups.isEmpty
                    ? l10n.recoveryCheckAutoSingle
                    : l10n.recoveryCheckAutoPair,
              ),
              ElarniRadioTile<bool>(
                key: const Key('recovery-check-own'),
                value: true,
                enabled: !_saving,
                title: l10n.recoveryCheckOwnAddress,
              ),
            ]),
          ),
          if (_ownAddress) _ownFields(subtle),
        ]),
      ),
    ],
  ]);

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final s = theme.colorScheme;
    final subtle = theme.textTheme.bodySmall?.copyWith(
      color: s.onSurfaceVariant,
    );
    final policyUnsupported = widget.snapshot['policySupported'] == false;
    final note = policyUnsupported
        ? ConnectionIssue.forCode('unsupportedPolicy').description
        : widget.snapshot['checksSupported'] == false
        ? l10n.recoveryBackupsWithoutChecks
        : null;

    return AlertDialog(
      constraints: const BoxConstraints(minWidth: 280, maxWidth: 548),
      title: Text(l10n.connectionRecovery),
      scrollable: true,
      content: SizedBox(
        width: 500,
        child: _col([
          ElarniSwitchTile(
            key: const Key('recovery-enabled'),
            contentPadding: EdgeInsets.zero,
            title: Text(l10n.recoveryRestoreAutomatically),
            subtitle: Text(l10n.recoveryStopCancels),
            value: _enabled,
            onChanged: _saving ? null : (v) => _update(() => _enabled = v),
          ),
          if (note != null) ...[
            const SizedBox(height: 12),
            DetailNotice(
              icon: CupertinoIcons.exclamationmark_triangle,
              title: note,
              warning: true,
            ),
          ],
          if (_enabled) ...[
            const SizedBox(height: 16),
            Text(l10n.recoveryIfDrops, style: elarniGroupStyle(context)),
            const SizedBox(height: 8),
            _planCard(s, subtle, policyUnsupported),
            if (_backups.isNotEmpty) ...[
              const SizedBox(height: 8),
              ElarniSwitchTile(
                key: const Key('recovery-fastest'),
                contentPadding: EdgeInsets.zero,
                title: Text(l10n.recoveryUseFastestBackup),
                value: _fastest,
                onChanged: _saving ? null : (v) => setState(() => _fastest = v),
              ),
              Text(l10n.recoveryTcpFirstHelp, style: subtle),
            ],
            const SizedBox(height: 16),
            _checksCard(subtle),
          ],
          if (_error != null) ...[
            const SizedBox(height: 16),
            Semantics(
              liveRegion: true,
              child: Text(_error!, style: TextStyle(color: s.error)),
            ),
          ],
        ]),
      ),
      actions: [
        TextButton(
          onPressed: _saving ? null : () => Navigator.pop(context),
          child: Text(l10n.cancel),
        ),
        FilledButton(
          onPressed:
              _saving || (_enabled && _backups.isNotEmpty && policyUnsupported)
              ? null
              : _save,
          child: Text(_saving ? l10n.savingEllipsis : l10n.save),
        ),
      ],
    );
  }
}

Future<List<String>?> _showBackupPicker(
  BuildContext context,
  List<SubscriptionGroup> groups,
  Set<String> excluded,
) {
  var query = '';
  final picked = <String>[];
  return showDialog<List<String>>(
    context: context,
    builder: (context) => StatefulBuilder(
      builder: (context, setDialog) {
        final q = query.trim().toLowerCase();
        final sections = [
          for (final g in groups)
            // Recovery runs VPN servers only; a Telegram proxy fails on save.
            if (g.nodes
                    .where(
                      (n) =>
                          n.isVPN &&
                          !excluded.contains(n.id) &&
                          (q.isEmpty ||
                              n.name.toLowerCase().contains(q) ||
                              g.name.toLowerCase().contains(q)),
                    )
                    .toList()
                case final nodes when nodes.isNotEmpty)
              (g.name, nodes),
        ];
        return AlertDialog(
          constraints: const BoxConstraints(minWidth: 280, maxWidth: 508),
          title: Text(l10n.recoveryAddBackup),
          scrollable: true,
          content: SizedBox(
            width: 460,
            child: _col([
              TextField(
                key: const Key('recovery-backup-search'),
                onChanged: (v) => setDialog(() => query = v),
                decoration: InputDecoration(
                  hintText: l10n.searchServers,
                  prefixIcon: const Icon(CupertinoIcons.search, size: 18),
                ),
              ),
              if (sections.isEmpty) ...[
                const SizedBox(height: 16),
                Text(l10n.noMatchingServers),
              ],
              for (final (name, nodes) in sections) ...[
                const SizedBox(height: 12),
                Text(name, style: elarniGroupStyle(context)),
                for (final n in nodes)
                  CheckboxListTile(
                    key: ValueKey('backup:${n.id}'),
                    contentPadding: EdgeInsets.zero,
                    title: Text(n.name),
                    value: picked.contains(n.id),
                    onChanged: (v) => setDialog(
                      () => v == true ? picked.add(n.id) : picked.remove(n.id),
                    ),
                  ),
              ],
            ]),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context),
              child: Text(l10n.cancel),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(context, List.of(picked)),
              child: Text(l10n.done),
            ),
          ],
        );
      },
    ),
  );
}
