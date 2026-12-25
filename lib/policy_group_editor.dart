import 'dart:convert';
import 'dart:math';

import 'package:flutter/cupertino.dart' show CupertinoIcons;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'elarni_widgets.dart';
import 'per_app_routing.dart' show perAppRuleName, pickPolicyServer, policyServerLabels;
import 'routing_policy.dart';
import 'routing_rule_text.dart';
import 'strings.dart';

final _memberIdRandom = Random.secure();

String _newMemberId() =>
    'm-${List.generate(8, (_) => _memberIdRandom.nextInt(256).toRadixString(16).padLeft(2, '0')).join()}';

bool _isRevisionConflict(Object error) =>
    error is PlatformException &&
    (error.code == 'policy_revision_conflict' ||
        error.code == 'revision_conflict');

/// Result returned when [showPolicyGroupEditor] saves or deletes a group.
typedef PolicyGroupSaveCallback =
    Future<({int revision, PolicyGroup group})> Function({
      required String name,
      required String strategy,
      required List<PolicyGroupMember> members,
      String? selectedMemberId,
      bool clearSelectedMember,
      required int expectedRevision,
    });

/// Reload callback invoked after a stale `policy_revision_conflict`.
typedef PolicyGroupReloadCallback =
    Future<({int revision, PolicyGroup? group})> Function();

/// Opens the create/edit dialog for a shared [PolicyGroup].
Future<({int revision, PolicyGroup group})?> showPolicyGroupEditor(
  BuildContext context, {
  PolicyGroup? initial,
  required List<PolicyServerOption> servers,
  required int expectedRevision,
  int linkedProfileCount = 0,
  required PolicyGroupSaveCallback onSave,
  PolicyGroupReloadCallback? onReload,
  Future<bool> Function(int expectedRevision, String name)? onDelete,
}) => showDialog<({int revision, PolicyGroup group})>(
  context: context,
  barrierDismissible: false,
  builder: (context) => PolicyGroupEditorDialog(
    initial: initial,
    servers: servers,
    expectedRevision: expectedRevision,
    linkedProfileCount: linkedProfileCount,
    onSave: onSave,
    onReload: onReload,
    onDelete: onDelete,
  ),
);

/// Dialog for creating or editing a shared catalog [PolicyGroup] (`select`,
/// `fallback`, `url-test`) with 128-byte UTF-8 name validation, stable member
/// IDs across reorders, duplicate ref rejection, and revision-conflict reload.
class PolicyGroupEditorDialog extends StatefulWidget {
  const PolicyGroupEditorDialog({
    super.key,
    this.initial,
    required this.servers,
    required this.expectedRevision,
    this.linkedProfileCount = 0,
    required this.onSave,
    this.onReload,
    this.onDelete,
  });

  final PolicyGroup? initial;
  final List<PolicyServerOption> servers;
  final int expectedRevision;
  final int linkedProfileCount;
  final PolicyGroupSaveCallback onSave;
  final PolicyGroupReloadCallback? onReload;
  final Future<bool> Function(int expectedRevision, String name)? onDelete;

  @override
  State<PolicyGroupEditorDialog> createState() =>
      _PolicyGroupEditorDialogState();
}

class _PolicyGroupEditorDialogState extends State<PolicyGroupEditorDialog> {
  late final TextEditingController _name;
  late String _strategy;
  late List<PolicyGroupMember> _members;
  String? _selectedMemberId;
  String? _blockedReason;
  late int _revision;
  late String _opened;
  late String _openedName;
  String? _error;
  bool _revisionConflict = false;
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    _revision = widget.expectedRevision;
    _name = TextEditingController();
    _loadGroup(widget.initial);
  }

  static String _stored(PolicyGroup? group) => jsonEncode(group?.toMap());

  void _loadGroup(PolicyGroup? group) {
    _opened = _stored(group);
    _name.text = _openedName = group?.name ?? '';
    _strategy = group?.strategy ?? 'select';
    _members = [for (final m in group?.members ?? const []) m];
    _selectedMemberId = group?.selectedMemberId;
    _blockedReason = group?.blockedReason;
    if (_strategy == 'select' &&
        _blockedReason == null &&
        _selectedMemberId == null &&
        _members.isNotEmpty) {
      _selectedMemberId = _members.first.id;
    }
    if (_strategy != 'select') _selectedMemberId = null;
  }

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  void _setStrategy(String next) {
    if (next == _strategy) return;
    setState(() {
      _strategy = next;
      _error = null;
      _revisionConflict = false;
      if (next == 'select') {
        if (_selectedMemberId == null ||
            !_members.any((m) => m.id == _selectedMemberId)) {
          _selectedMemberId = _members.firstOrNull?.id;
        }
      } else {
        // Plan §3.1: selectedMemberId is forbidden on fallback and url-test.
        _selectedMemberId = null;
      }
      if (_members.isNotEmpty &&
          (next != 'select' || _selectedMemberId != null)) {
        _blockedReason = null;
      }
    });
  }

  Future<void> _addMember() async {
    final picked = await pickPolicyServer(
      context,
      servers: widget.servers,
      excluded: {for (final m in _members) m.server},
      title: l10n.policyGroupAddServer,
    );
    if (picked == null || !mounted) return;
    if (_members.any((m) => m.server == picked.ref)) {
      setState(() => _error = l10n.policyServerAlreadyInGroup);
      return;
    }
    if (_members.length >= maxPolicyGroupMembers) {
      setState(() => _error = l10n.policyErrorBudgetExceeded);
      return;
    }
    final member = PolicyGroupMember(id: _newMemberId(), server: picked.ref);
    setState(() {
      _members = [..._members, member];
      if (_strategy == 'select' && _selectedMemberId == null) {
        _selectedMemberId = member.id;
      }
      _blockedReason = null;
      _error = null;
    });
  }

  void _moveMember(int index, int delta) {
    final target = index + delta;
    if (target < 0 || target >= _members.length) return;
    setState(() {
      final list = [..._members];
      final item = list.removeAt(index);
      list.insert(target, item);
      _members = list;
      _error = null;
    });
  }

  void _removeMember(int index) {
    if (_members.length <= 1) {
      setState(() => _error = l10n.policyGroupLastMemberWarning);
      return;
    }
    setState(() {
      final removed = _members[index];
      _members = [
        for (var i = 0; i < _members.length; i++)
          if (i != index) _members[i],
      ];
      if (_selectedMemberId == removed.id) {
        _selectedMemberId = _strategy == 'select'
            ? _members.firstOrNull?.id
            : null;
      }
      _error = null;
    });
  }

  Future<void> _reload() async {
    final reload = widget.onReload;
    if (reload == null || _saving) return;
    setState(() => _saving = true);
    try {
      final latest = await reload();
      if (!mounted) return;
      setState(() {
        _revision = latest.revision;
        _revisionConflict = false;
        _error = null;
        if (latest.group != null) {
          _loadGroup(latest.group);
        }
      });
    } on Object catch (error) {
      if (mounted) setState(() => _error = policyErrorMessage(error));
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  /// A change elsewhere in the catalog, such as a refreshed subscription, does
  /// not hold a save or a delete up; one of this group does.
  Future<void> _followCatalog() async {
    if (await widget.onReload?.call() case final now?
        when _stored(now.group) == _opened) {
      _revision = now.revision;
    }
  }

  Future<void> _delete() async {
    if (_saving) return;
    setState(() {
      _saving = true;
      _error = null;
      _revisionConflict = false;
    });
    try {
      await _followCatalog();
      if (await widget.onDelete!(_revision, _openedName) && mounted) {
        Navigator.pop(context);
      }
    } on Object catch (error) {
      if (!mounted) return;
      setState(() {
        _revisionConflict = _isRevisionConflict(error);
        _error = policyErrorMessage(error);
      });
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  Future<void> _save() async {
    if (_saving) return;
    final trimmed = _name.text.trim();
    if (!isValidPolicyGroupName(_name.text)) {
      setState(() => _error = l10n.policyGroupNameInvalid);
      return;
    }
    if (_members.isEmpty) {
      setState(() => _error = l10n.policyGroupEmptyError);
      return;
    }
    if (_strategy == 'select' &&
        (_selectedMemberId == null ||
            !_members.any((m) => m.id == _selectedMemberId))) {
      setState(() => _error = l10n.policyGroupNeedsSelection);
      return;
    }
    setState(() {
      _saving = true;
      _error = null;
      _revisionConflict = false;
    });
    try {
      await _followCatalog();
      final saved = await widget.onSave(
        name: trimmed,
        strategy: _strategy,
        members: _members,
        selectedMemberId: _strategy == 'select' ? _selectedMemberId : null,
        clearSelectedMember: _strategy != 'select',
        expectedRevision: _revision,
      );
      if (mounted) Navigator.pop(context, saved);
    } on Object catch (error) {
      if (!mounted) return;
      setState(() {
        _revisionConflict = _isRevisionConflict(error);
        _error = policyErrorMessage(error);
      });
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final brightness = Theme.of(context).brightness;
    final subtle = TextStyle(color: scheme.onSurfaceVariant, fontSize: 12.5);
    final labels = policyServerLabels(widget.servers);
    final serverByRef = {for (final s in widget.servers) s.ref: s};
    final nameBytes = policyGroupNameUtf8Bytes(_name.text);
    final nameTooLong = nameBytes > maxPolicyGroupNameBytes;
    final isBlocked = _blockedReason != null ||
        (widget.initial != null && _members.isEmpty);
    final blockTone = _blockedReason == 'identityChanged'
        ? statusToneColors(context, StatusTone.warning)
        : statusToneColors(context, StatusTone.bad);

    final narrow = MediaQuery.sizeOf(context).width < 520;
    return AlertDialog(
      key: const Key('policy-group-editor-dialog'),
      constraints: const BoxConstraints(minWidth: 280, maxWidth: 560),
      title: Text(
        widget.initial == null ? l10n.policyNewGroup : l10n.policyEditGroup,
      ),
      scrollable: true,
      content: SizedBox(
        width: 500,
        child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (isBlocked) ...[
                  Container(
                    key: const Key('policy-group-blocked-banner'),
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: blockTone.$2,
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          l10n.policyGroupBlockedBanner(
                            _name.text.trim().isEmpty
                                ? l10n.policyTargetServerGroup
                                : _name.text.trim(),
                          ),
                          style: elarniGroupStyle(context).copyWith(
                            color: blockTone.$1,
                          ),
                        ),
                        if (_blockedReason != null) ...[
                          const SizedBox(height: 2),
                          Text(
                            policyUnavailableReasonText(_blockedReason),
                            style: TextStyle(
                              fontSize: 12.5,
                              color: blockTone.$1,
                            ),
                          ),
                        ],
                        const SizedBox(height: 6),
                        OutlinedButton(
                          key: const Key('policy-group-choose-replacement'),
                          onPressed: _saving ? null : _addMember,
                          child: Text(l10n.policyChooseReplacement),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 12),
                ],
                ElarniField(
                  label: l10n.policyGroupName,
                  child: TextField(
                    key: const Key('policy-group-name'),
                    controller: _name,
                    autofocus: widget.initial == null,
                    decoration: InputDecoration(
                      hintText: l10n.policyGroupNameHint,
                      helperText: l10n.policyGroupNameBytes(
                        nameBytes,
                        maxPolicyGroupNameBytes,
                      ),
                      errorText: nameTooLong ? l10n.policyGroupNameInvalid : null,
                    ),
                    onChanged: (_) => setState(() => _error = null),
                  ),
                ),
                const SizedBox(height: 14),
                Text(
                  l10n.policyGroupStrategy,
                  style: elarniFieldLabelStyle(context),
                ),
                const SizedBox(height: elarniFieldLabelGap),
                if (narrow)
                  RadioGroup<String>(
                    groupValue: _strategy,
                    onChanged: (value) {
                      if (value != null && !_saving) _setStrategy(value);
                    },
                    child: Column(
                      children: [
                        for (final strategy in const [
                          'select',
                          'fallback',
                          'url-test',
                        ])
                          ElarniRadioTile<String>(
                            key: ValueKey('policy-group-strategy:$strategy'),
                            value: strategy,
                            title: policyStrategyLabel(strategy),
                          ),
                      ],
                    ),
                  )
                else
                  Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: SegmentSwitch<String>(
                      key: const Key('policy-group-strategy'),
                      keyPrefix: 'policy-group-strategy',
                      segments: [
                        (value: 'select', label: l10n.policyStrategySelect),
                        (value: 'fallback', label: l10n.policyStrategyFallback),
                        (value: 'url-test', label: l10n.policyStrategyUrlTest),
                      ],
                      selected: _strategy,
                      disabled: _saving
                          ? const {'select', 'fallback', 'url-test'}
                          : const {},
                      onSelected: _setStrategy,
                    ),
                  ),
                if (widget.initial != null) ...[
                  const SizedBox(height: 10),
                  Text(
                    l10n.policyGroupLinkedProfiles(widget.linkedProfileCount),
                    key: const Key('policy-group-linked-count'),
                    style: subtle,
                  ),
                ],
                const SizedBox(height: 14),
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    Text(
                      l10n.policyGroupMembers,
                      style: elarniFieldLabelStyle(context),
                    ),
                    OutlinedButton.icon(
                      key: const Key('policy-group-add-server'),
                      onPressed:
                          _saving || _members.length >= maxPolicyGroupMembers
                          ? null
                          : _addMember,
                      icon: const Icon(CupertinoIcons.plus, size: 16),
                      label: Text(l10n.policyGroupAddServer),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                if (_members.isEmpty)
                  Text(l10n.policyGroupEmptyError, style: subtle)
                else
                  Container(
                    decoration: BoxDecoration(
                      color: ElarniPalette.raised.of(brightness),
                      border: Border.all(
                        color: ElarniPalette.border.of(brightness),
                      ),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Column(
                      children: [
                        for (var i = 0; i < _members.length; i++) ...[
                          if (i > 0) const Divider(height: 1),
                          _memberRow(
                            context,
                            i,
                            _members[i],
                            labels,
                            serverByRef[_members[i].server],
                          ),
                        ],
                      ],
                    ),
                  ),
                if (_error != null) ...[
                  const SizedBox(height: 12),
                  Container(
                    key: const Key('policy-group-error'),
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: (_revisionConflict
                              ? ElarniPalette.warningBackground
                              : ElarniPalette.dangerBackground)
                          .of(brightness),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Semantics(
                          liveRegion: true,
                          child: Text(
                            _error!,
                            style: TextStyle(
                              fontSize: 13,
                              color: (_revisionConflict
                                      ? ElarniPalette.warning
                                      : ElarniPalette.danger)
                                  .of(brightness),
                            ),
                          ),
                        ),
                        if (_revisionConflict && widget.onReload != null) ...[
                          const SizedBox(height: 8),
                          OutlinedButton(
                            key: const Key('policy-group-reload'),
                            onPressed: _saving ? null : _reload,
                            child: Text(l10n.policyReload),
                          ),
                        ],
                      ],
                    ),
                  ),
                ],
              ],
            ),
      ),
      actions: [
        if (widget.initial != null && widget.onDelete != null)
          TextButton(
            key: const Key('policy-group-dialog-delete'),
            style: TextButton.styleFrom(
              foregroundColor: ElarniPalette.danger.of(brightness),
            ),
            onPressed: _saving ? null : _delete,
            child: Text(l10n.delete),
          ),
        TextButton(
          onPressed: _saving ? null : () => Navigator.pop(context),
          child: Text(l10n.cancel),
        ),
        FilledButton(
          key: const Key('policy-group-save'),
          onPressed: _saving ? null : _save,
          child: Text(l10n.save),
        ),
      ],
    );
  }

  Widget _memberRow(
    BuildContext context,
    int index,
    PolicyGroupMember member,
    Map<ServerRef, String> labels,
    PolicyServerOption? option,
  ) {
    final brightness = Theme.of(context).brightness;
    final scheme = Theme.of(context).colorScheme;
    final isSelect = _strategy == 'select';
    final isActive = isSelect && _selectedMemberId == member.id;
    final label = labels[member.server] ?? l10n.policyTargetMissingServer;
    final ineligible = option == null || !option.isEligible;
    final subtitle = option == null
        ? l10n.policyReasonMissing
        : !option.isEligible
        ? policyEligibilityReason(option.eligibility, hidden: option.hidden)
        : [
            if (option.subscriptionName.isNotEmpty) option.subscriptionName,
            if (option.protocol.isNotEmpty) option.protocol,
          ].join(' · ');

    return Focus(
      onKeyEvent: (_, event) {
        if (event is! KeyDownEvent && event is! KeyRepeatEvent) {
          return KeyEventResult.ignored;
        }
        if (event.logicalKey == LogicalKeyboardKey.arrowUp && index > 0) {
          _moveMember(index, -1);
          return KeyEventResult.handled;
        }
        if (event.logicalKey == LogicalKeyboardKey.arrowDown &&
            index < _members.length - 1) {
          _moveMember(index, 1);
          return KeyEventResult.handled;
        }
        return KeyEventResult.ignored;
      },
      child: Padding(
        key: ValueKey('policy-group-member:${member.id}'),
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
        child: Row(
          children: [
            if (isSelect) ...[
              Semantics(
                label: l10n.policyActiveServer,
                selected: isActive,
                child: IconButton(
                  key: ValueKey('policy-group-select:${member.id}'),
                  tooltip: l10n.policyActiveServer,
                  iconSize: 18,
                  visualDensity: VisualDensity.compact,
                  onPressed: _saving
                      ? null
                      : () => setState(() {
                          _selectedMemberId = member.id;
                          _blockedReason = null;
                          _error = null;
                        }),
                  icon: Icon(
                    isActive
                        ? CupertinoIcons.checkmark_circle_fill
                        : CupertinoIcons.circle,
                    color: isActive
                        ? ElarniPalette.good.of(brightness)
                        : scheme.onSurfaceVariant,
                  ),
                ),
              ),
              const SizedBox(width: 4),
            ] else ...[
              SizedBox(
                width: 24,
                child: Text(
                  '${index + 1}.',
                  style: TextStyle(
                    fontSize: 12.5,
                    color: scheme.onSurfaceVariant,
                  ),
                ),
              ),
            ],
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Wrap(
                    spacing: 6,
                    runSpacing: 2,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      Text(
                        label,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                      if (isActive)
                        Container(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 7,
                            vertical: 1.5,
                          ),
                          decoration: ShapeDecoration(
                            color: ElarniPalette.goodBackground.of(brightness),
                            shape: const StadiumBorder(),
                          ),
                          child: Text(
                            l10n.policyActiveServer,
                            style: TextStyle(
                              fontSize: 11,
                              fontWeight: FontWeight.w600,
                              color: ElarniPalette.good.of(brightness),
                            ),
                          ),
                        ),
                    ],
                  ),
                  if (subtitle.isNotEmpty)
                    Text(
                      subtitle,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 12,
                        color: ineligible
                            ? ElarniPalette.danger.of(brightness)
                            : scheme.onSurfaceVariant,
                      ),
                    ),
                ],
              ),
            ),
            IconButton(
              key: ValueKey('policy-group-up:${member.id}'),
              tooltip: l10n.moveGroupUp,
              iconSize: 16,
              visualDensity: VisualDensity.compact,
              onPressed: _saving || index == 0
                  ? null
                  : () => _moveMember(index, -1),
              icon: const Icon(CupertinoIcons.arrow_up),
            ),
            IconButton(
              key: ValueKey('policy-group-down:${member.id}'),
              tooltip: l10n.moveGroupDown,
              iconSize: 16,
              visualDensity: VisualDensity.compact,
              onPressed: _saving || index == _members.length - 1
                  ? null
                  : () => _moveMember(index, 1),
              icon: const Icon(CupertinoIcons.arrow_down),
            ),
            IconButton(
              key: ValueKey('policy-group-remove:${member.id}'),
              tooltip: l10n.remove,
              iconSize: 16,
              visualDensity: VisualDensity.compact,
              onPressed: _saving ? null : () => _removeMember(index),
              icon: const Icon(CupertinoIcons.xmark),
            ),
          ],
        ),
      ),
    );
  }
}

/// Shared server groups card rendered inside Rules when the user already has
/// groups or opens advanced group destinations (Plan §2.6).
class PolicyGroupsSection extends StatelessWidget {
  const PolicyGroupsSection({
    super.key,
    required this.groups,
    required this.servers,
    this.linkedCounts = const {},
    this.onCreate,
    this.onEdit,
    this.onDelete,
  });

  final List<PolicyGroup> groups;
  final List<PolicyServerOption> servers;
  final Map<String, int> linkedCounts;
  final VoidCallback? onCreate;
  final ValueChanged<PolicyGroup>? onEdit;
  final ValueChanged<PolicyGroup>? onDelete;

  @override
  Widget build(BuildContext context) {
    final brightness = Theme.of(context).brightness;
    final scheme = Theme.of(context).colorScheme;
    final subtle = TextStyle(color: scheme.onSurfaceVariant, fontSize: 12.5);
    final serverNames = policyServerLabels(servers);
    return Container(
      key: const Key('policy-groups-section'),
      margin: const EdgeInsets.only(bottom: 10),
      padding: const EdgeInsets.fromLTRB(12, 10, 12, 10),
      decoration: BoxDecoration(
        color: ElarniPalette.page.of(brightness),
        border: Border.all(color: ElarniPalette.border.of(brightness)),
        borderRadius: BorderRadius.circular(10),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 8,
            runSpacing: 6,
            children: [
              Semantics(
                header: true,
                child: Text(
                  l10n.policyServerGroups,
                  style: elarniSectionStyle(context),
                ),
              ),
              if (onCreate != null)
                TextButton.icon(
                  key: const Key('policy-group-create'),
                  onPressed: groups.length >= maxPolicyGroups ? null : onCreate,
                  icon: const Icon(CupertinoIcons.plus, size: 16),
                  label: Text(l10n.policyNewGroup),
                ),
            ],
          ),
          if (groups.isEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 6),
              child: Text(l10n.policyGroupNoneYet, style: subtle),
            )
          else
            for (final group in groups)
              _groupTile(context, group, serverNames),
        ],
      ),
    );
  }

  Widget _groupTile(
    BuildContext context,
    PolicyGroup group,
    Map<ServerRef, String> serverNames,
  ) {
    final brightness = Theme.of(context).brightness;
    final scheme = Theme.of(context).colorScheme;
    final activeMember = group.selectedMemberId == null
        ? null
        : group.members
              .where((m) => m.id == group.selectedMemberId)
              .firstOrNull;
    final activeLabel = activeMember == null
        ? null
        : serverNames[activeMember.server] ?? l10n.policyTargetMissingServer;
    final linked = linkedCounts[group.id] ?? 0;
    final meta = [
      policyStrategyLabel(group.strategy),
      l10n.policyGroupMemberCount(group.members.length),
      if (activeLabel != null) '${l10n.policyActiveServer}: $activeLabel',
      if (linked > 0) l10n.policyGroupLinkedProfiles(linked),
    ].join(' · ');

    return Container(
      key: ValueKey('policy-group-card:${group.id}'),
      margin: const EdgeInsets.only(top: 8),
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: ElarniPalette.raised.of(brightness),
        border: Border.all(
          color: group.isRepairBlocked
              ? ElarniPalette.danger.of(brightness).withValues(alpha: 0.5)
              : ElarniPalette.border.of(brightness),
        ),
        borderRadius: BorderRadius.circular(8),
      ),
      child: LayoutBuilder(
        builder: (context, constraints) {
          final info = Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Wrap(
                spacing: 8,
                runSpacing: 4,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(group.name, style: elarniGroupStyle(context)),
                  if (group.isRepairBlocked)
                    Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 7,
                        vertical: 2,
                      ),
                      decoration: ShapeDecoration(
                        color: ElarniPalette.dangerBackground.of(brightness),
                        shape: const StadiumBorder(),
                      ),
                      child: Text(
                        l10n.policyTrafficIsBlocked,
                        style: TextStyle(
                          fontSize: 11.5,
                          fontWeight: FontWeight.w600,
                          color: ElarniPalette.danger.of(brightness),
                        ),
                      ),
                    ),
                ],
              ),
              const SizedBox(height: 2),
              Text(
                group.isRepairBlocked
                    ? '${l10n.policyNoAvailableServers} · ${policyUnavailableReasonText(group.blockedReason)}'
                    : meta,
                style: TextStyle(
                  fontSize: 12.5,
                  color: group.isRepairBlocked
                      ? ElarniPalette.danger.of(brightness)
                      : scheme.onSurfaceVariant,
                ),
              ),
            ],
          );
          final actions = Wrap(
            spacing: 4,
            children: [
              if (onEdit != null)
                TextButton(
                  key: ValueKey('policy-group-edit:${group.id}'),
                  onPressed: () => onEdit!(group),
                  child: Text(
                    group.isRepairBlocked
                        ? l10n.policyChooseReplacement
                        : l10n.edit,
                  ),
                ),
              if (onDelete != null)
                TextButton(
                  key: ValueKey('policy-group-delete:${group.id}'),
                  style: TextButton.styleFrom(
                    foregroundColor: ElarniPalette.danger.of(brightness),
                  ),
                  onPressed: () => onDelete!(group),
                  child: Text(l10n.delete),
                ),
            ],
          );
          if (constraints.maxWidth < 420) {
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                info,
                Align(alignment: AlignmentDirectional.centerEnd, child: actions),
              ],
            );
          }
          return Row(
            children: [
              Expanded(child: info),
              const SizedBox(width: 8),
              actions,
            ],
          );
        },
      ),
    );
  }
}

/// Pre-deletion impact confirmation dialog showing affected routing profiles,
/// server groups, and Per-App rules, and requiring explicit resolution when
/// `impact['requiresResolution'] == true`.
Future<Map<String, Object?>?> showPolicyImpactConfirmDialog(
  BuildContext context, {
  required String title,
  required String question,
  required String confirmLabel,
  required Map<String, Object?> impact,
  required List<PolicyServerOption> servers,
  required List<PolicyGroup> groups,
  Map<String, String> profileNames = const {},
  List<String> perAppRules = const [],
  Set<ServerRef> excludedServers = const {},
  String? excludedGroupId,
}) => showDialog<Map<String, Object?>>(
  context: context,
  barrierDismissible: false,
  builder: (context) => _PolicyImpactDialog(
    title: title,
    question: question,
    confirmLabel: confirmLabel,
    impact: impact,
    servers: servers,
    groups: groups,
    profileNames: profileNames,
    perAppRules: perAppRules,
    excludedServers: excludedServers,
    excludedGroupId: excludedGroupId,
  ),
);

class _PolicyImpactDialog extends StatefulWidget {
  const _PolicyImpactDialog({
    required this.title,
    required this.question,
    required this.confirmLabel,
    required this.impact,
    required this.servers,
    required this.groups,
    required this.profileNames,
    required this.perAppRules,
    required this.excludedServers,
    required this.excludedGroupId,
  });

  final String title, question, confirmLabel;
  final Map<String, Object?> impact;
  final List<PolicyServerOption> servers;
  final List<PolicyGroup> groups;
  final Map<String, String> profileNames;
  final List<String> perAppRules;
  final Set<ServerRef> excludedServers;
  final String? excludedGroupId;

  @override
  State<_PolicyImpactDialog> createState() => _PolicyImpactDialogState();
}

class _PolicyImpactDialogState extends State<_PolicyImpactDialog> {
  String? _action; // 'block' or 'replaceWith'
  PolicyTarget? _replacement;

  bool get _requiresResolution =>
      widget.impact['requiresResolution'] == true ||
      widget.impact['blockingError'] == 'policy_group_in_use';

  bool get _canConfirm {
    if (!_requiresResolution) return true;
    if (_action == 'block') return true;
    return _action == 'replaceWith' && _replacement != null;
  }

  Future<void> _chooseReplacement() async {
    final picked = await pickPolicyServer(
      context,
      servers: widget.servers,
      excluded: widget.excludedServers,
      title: l10n.policyChooseReplacement,
    );
    if (picked != null && mounted) {
      setState(() {
        _action = 'replaceWith';
        _replacement = PolicyTarget(kind: 'server', server: picked.ref);
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final brightness = Theme.of(context).brightness;
    final scheme = Theme.of(context).colorScheme;
    final affectedProfiles = [
      for (final item in widget.impact['affectedProfiles'] as List? ?? const [])
        if (item is Map) Map<String, Object?>.from(item),
    ];
    final affectedGroups = [
      for (final item in widget.impact['affectedGroups'] as List? ?? const [])
        if (item is Map) Map<String, Object?>.from(item),
    ];
    final groupNames = {for (final g in widget.groups) g.id: g.name};
    final serverNames = policyServerLabels(widget.servers);
    final groupsById = {for (final g in widget.groups) g.id: g};
    final replacementLabel = _replacement == null
        ? null
        : policyTargetLabel(
            _replacement!,
            serverNames: serverNames,
            groupsById: groupsById,
          );
    final eligibleGroups = [
      for (final g in widget.groups)
        if (g.id != widget.excludedGroupId && !g.isRepairBlocked) g,
    ];

    return AlertDialog(
      key: const Key('policy-impact-dialog'),
      constraints: const BoxConstraints(minWidth: 280, maxWidth: 540),
      title: Text(widget.title),
      scrollable: true,
      content: SizedBox(
        width: 480,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(widget.question),
            if (affectedProfiles.isNotEmpty || affectedGroups.isNotEmpty) ...[
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: ElarniPalette.warningBackground.of(brightness),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      l10n.policyImpactSummary,
                      style: elarniGroupStyle(context).copyWith(
                        color: ElarniPalette.warning.of(brightness),
                      ),
                    ),
                    if (affectedProfiles.isNotEmpty) ...[
                      const SizedBox(height: 6),
                      Text(
                        l10n.policyImpactAffectedProfiles(
                          affectedProfiles.length,
                        ),
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: ElarniPalette.warning.of(brightness),
                        ),
                      ),
                      for (final p in affectedProfiles)
                        Text(
                          '• ${l10n.policyImpactProfileLine(widget.profileNames[p['profileId']] ?? '${p['profileId']}', p['affectedRules'] is List ? (p['affectedRules']! as List).length : (p['affectedRuleCount'] as int? ?? 1))}',
                          style: TextStyle(
                            fontSize: 12.5,
                            color: ElarniPalette.warning.of(brightness),
                          ),
                        ),
                    ],
                    if (affectedGroups.isNotEmpty) ...[
                      const SizedBox(height: 6),
                      Text(
                        l10n.policyImpactAffectedGroups(affectedGroups.length),
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: ElarniPalette.warning.of(brightness),
                        ),
                      ),
                      for (final g in affectedGroups)
                        Text(
                          '• ${switch (g['consequence']) {
                            'selectedMemberLostBlocked' => l10n.policyImpactGroupSelectedLost(groupNames[g['groupId']] ?? '${g['groupId']}'),
                            'becomesEmptyBlocked' => l10n.policyImpactGroupEmpty(groupNames[g['groupId']] ?? '${g['groupId']}'),
                            _ => l10n.policyImpactGroupContinues(groupNames[g['groupId']] ?? '${g['groupId']}'),
                          }}',
                          style: TextStyle(
                            fontSize: 12.5,
                            color: ElarniPalette.warning.of(brightness),
                          ),
                        ),
                    ],
                  ],
                ),
              ),
            ],
            if (widget.perAppRules.isNotEmpty) ...[
              const SizedBox(height: 10),
              Text(
                l10n.perAppTargetsFollowRouting(
                  widget.perAppRules.map(perAppRuleName).toSet().join(', '),
                ),
                style: TextStyle(color: scheme.onSurfaceVariant, fontSize: 13),
              ),
            ],
            if (_requiresResolution) ...[
              const SizedBox(height: 14),
              Text(
                l10n.policyImpactChooseResolution,
                style: elarniFieldLabelStyle(context),
              ),
              const SizedBox(height: 6),
              RadioGroup<String>(
                groupValue: _action,
                onChanged: (value) {
                  if (value == null) return;
                  setState(() {
                    _action = value;
                    if (value == 'block') _replacement = null;
                  });
                },
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    ElarniRadioTile<String>(
                      key: const Key('policy-impact-block'),
                      value: 'block',
                      title: l10n.policyImpactResolutionBlock,
                    ),
                    ElarniRadioTile<String>(
                      key: const Key('policy-impact-replace'),
                      value: 'replaceWith',
                      title: l10n.policyImpactResolutionReplace,
                      subtitle: replacementLabel == null
                          ? null
                          : l10n.policyImpactReplacementSelected(
                              replacementLabel,
                            ),
                    ),
                  ],
                ),
              ),
              if (_action == 'replaceWith') ...[
                const SizedBox(height: 6),
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    OutlinedButton(
                      key: const Key('policy-impact-pick-server'),
                      onPressed: _chooseReplacement,
                      child: Text(l10n.policyPickServer),
                    ),
                    if (widget.excludedGroupId != null &&
                        eligibleGroups.isNotEmpty)
                      MenuAnchor(
                        menuChildren: [
                          for (final g in eligibleGroups)
                            MenuItemButton(
                              key: ValueKey('policy-impact-group:${g.id}'),
                              onPressed: () => setState(() {
                                _replacement = PolicyTarget(
                                  kind: 'group',
                                  groupId: g.id,
                                );
                              }),
                              child: Text(g.name),
                            ),
                        ],
                        builder: (context, controller, _) => OutlinedButton(
                          key: const Key('policy-impact-pick-group'),
                          onPressed: () => controller.isOpen
                              ? controller.close()
                              : controller.open(),
                          child: Text(l10n.policyTargetServerGroup),
                        ),
                      ),
                  ],
                ),
              ],
            ],
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(l10n.cancel),
        ),
        ElarniDangerButton(
          key: const Key('policy-impact-confirm'),
          onPressed: _canConfirm
              ? () => Navigator.pop(
                  context,
                  !_requiresResolution
                      ? const <String, Object?>{}
                      : _action == 'block'
                      ? const <String, Object?>{'action': 'block'}
                      : <String, Object?>{
                          'action': 'replaceWith',
                          'target': _replacement!.toMap(),
                        },
                )
              : null,
          child: Text(widget.confirmLabel),
        ),
      ],
    );
  }
}

/// Safe public export preview and explicit consent dialog (Plan §3.3).
Future<({bool acceptLoss, bool allowManagedSnapshot})?>
showRoutingExportConsentDialog(
  BuildContext context, {
  required String profileName,
  required Map<String, Object?> loss,
}) => showDialog<({bool acceptLoss, bool allowManagedSnapshot})>(
  context: context,
  barrierDismissible: false,
  builder: (context) =>
      _RoutingExportConsentDialog(profileName: profileName, loss: loss),
);

class _RoutingExportConsentDialog extends StatefulWidget {
  const _RoutingExportConsentDialog({
    required this.profileName,
    required this.loss,
  });

  final String profileName;
  final Map<String, Object?> loss;

  @override
  State<_RoutingExportConsentDialog> createState() =>
      _RoutingExportConsentDialogState();
}

class _RoutingExportConsentDialogState
    extends State<_RoutingExportConsentDialog> {
  bool _acceptLoss = false;
  bool _acceptSnapshot = false;

  int _count(String key) => widget.loss[key] is int ? widget.loss[key]! as int : 0;

  // hasLoss also says that only the list snapshot needs consent.
  bool get _needsLossConsent => widget.loss['requiresLossConsent'] == true;

  bool get _needsSnapshotConsent =>
      widget.loss['requiresManagedSnapshotConsent'] == true;

  bool get _canExport =>
      (!_needsLossConsent || _acceptLoss) &&
      (!_needsSnapshotConsent || _acceptSnapshot);

  @override
  Widget build(BuildContext context) {
    final brightness = Theme.of(context).brightness;
    final servers = _count('downgradedServerRules');
    final groups = _count('downgradedGroupRules');
    final unavailable = _count('downgradedUnavailableRules');
    final managed = _count('downgradedManagedRules');
    final snapshots = _count('snapshottedManagedSources');

    return AlertDialog(
      key: const Key('policy-export-consent-dialog'),
      constraints: const BoxConstraints(minWidth: 280, maxWidth: 520),
      title: Text(l10n.policyExportConsentTitle),
      scrollable: true,
      content: SizedBox(
        width: 460,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              widget.profileName,
              style: elarniSectionStyle(context),
            ),
            const SizedBox(height: 8),
            Text(l10n.policyExportConsentIntro),
            if (servers > 0 ||
                groups > 0 ||
                unavailable > 0 ||
                managed > 0) ...[
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: ElarniPalette.warningBackground.of(brightness),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    if (servers > 0)
                      Text(
                        l10n.policyExportDowngradeServers(servers),
                        style: TextStyle(
                          fontSize: 13,
                          color: ElarniPalette.warning.of(brightness),
                        ),
                      ),
                    if (groups > 0)
                      Text(
                        l10n.policyExportDowngradeGroups(groups),
                        style: TextStyle(
                          fontSize: 13,
                          color: ElarniPalette.warning.of(brightness),
                        ),
                      ),
                    if (unavailable > 0)
                      Text(
                        l10n.policyExportDowngradeUnavailable(unavailable),
                        style: TextStyle(
                          fontSize: 13,
                          color: ElarniPalette.warning.of(brightness),
                        ),
                      ),
                    if (managed > 0)
                      Text(
                        l10n.policyExportDowngradeManaged(managed),
                        style: TextStyle(
                          fontSize: 13,
                          color: ElarniPalette.warning.of(brightness),
                        ),
                      ),
                  ],
                ),
              ),
            ],
            if (_needsLossConsent) ...[
              const SizedBox(height: 10),
              CheckboxListTile(
                key: const Key('policy-export-accept-loss'),
                contentPadding: EdgeInsets.zero,
                controlAffinity: ListTileControlAffinity.leading,
                value: _acceptLoss,
                onChanged: (value) =>
                    setState(() => _acceptLoss = value == true),
                title: Text(l10n.policyExportAcceptLoss),
              ),
            ],
            if (_needsSnapshotConsent) ...[
              const SizedBox(height: 6),
              CheckboxListTile(
                key: const Key('policy-export-accept-snapshot'),
                contentPadding: EdgeInsets.zero,
                controlAffinity: ListTileControlAffinity.leading,
                value: _acceptSnapshot,
                onChanged: (value) =>
                    setState(() => _acceptSnapshot = value == true),
                title: Text(
                  l10n.policyExportAcceptSnapshot(snapshots > 0 ? snapshots : 1),
                ),
              ),
            ],
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(l10n.cancel),
        ),
        FilledButton(
          key: const Key('policy-export-confirm'),
          onPressed: _canExport
              ? () => Navigator.pop(context, (
                  acceptLoss: _acceptLoss,
                  allowManagedSnapshot: _acceptSnapshot,
                ))
              : null,
          child: Text(l10n.policyExportContinue),
        ),
      ],
    );
  }
}

/// Identity-change and unavailable-target repair dialog (Plan §2.4, §2.6).
Future<void> showPolicyRepairDialog(
  BuildContext context, {
  required Map<String, Object?> repairState,
  required List<PolicyServerOption> servers,
  required List<PolicyGroup> groups,
  Map<String, String> profileNames = const {},
  required Future<Map<String, Object?>> Function(
    Map<String, Object?> confirmation,
    int expectedRevision,
  )
  onConfirmTarget,
  required Future<Map<String, Object?>> Function(
    Map<String, Object?> item,
    PolicyTarget replacement,
    int expectedRevision,
  )
  onRepairRule,
  required Future<Map<String, Object?>> Function(
    PolicyGroup group,
    int expectedRevision,
  )
  onRepairGroup,
  Future<Map<String, Object?>> Function()? onReload,
}) => showDialog<void>(
  context: context,
  barrierDismissible: false,
  builder: (context) => PolicyRepairDialog(
    repairState: repairState,
    servers: servers,
    groups: groups,
    profileNames: profileNames,
    onConfirmTarget: onConfirmTarget,
    onRepairRule: onRepairRule,
    onRepairGroup: onRepairGroup,
    onReload: onReload,
  ),
);

class PolicyRepairDialog extends StatefulWidget {
  const PolicyRepairDialog({
    super.key,
    required this.repairState,
    required this.servers,
    required this.groups,
    required this.profileNames,
    required this.onConfirmTarget,
    required this.onRepairRule,
    required this.onRepairGroup,
    this.onReload,
  });

  final Map<String, Object?> repairState;
  final List<PolicyServerOption> servers;
  final List<PolicyGroup> groups;
  final Map<String, String> profileNames;
  final Future<Map<String, Object?>> Function(
    Map<String, Object?> confirmation,
    int expectedRevision,
  )
  onConfirmTarget;
  final Future<Map<String, Object?>> Function(
    Map<String, Object?> item,
    PolicyTarget replacement,
    int expectedRevision,
  )
  onRepairRule;
  final Future<Map<String, Object?>> Function(
    PolicyGroup group,
    int expectedRevision,
  )
  onRepairGroup;
  final Future<Map<String, Object?>> Function()? onReload;

  @override
  State<PolicyRepairDialog> createState() => _PolicyRepairDialogState();
}

class _PolicyRepairDialogState extends State<PolicyRepairDialog> {
  late Map<String, Object?> _state;
  late List<PolicyGroup> _groups;
  String? _error;
  bool _revisionConflict = false;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    _state = Map<String, Object?>.from(widget.repairState);
    _groups = List<PolicyGroup>.from(widget.groups);
  }

  int get _revision => _state['revision'] is int ? _state['revision']! as int : 0;

  static List<PolicyGroup>? _groupsFromState(Map<String, Object?> state) {
    final raw = state['groups'];
    if (raw is! List) return null;
    return [
      for (final item in raw)
        if (item is PolicyGroup)
          item
        else if (item is Map)
          PolicyGroup.fromMap(Map<String, Object?>.from(item)),
    ];
  }

  Future<void> _run(Future<Map<String, Object?>> Function() op) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
      _revisionConflict = false;
    });
    try {
      final next = await op();
      if (mounted) {
        final nextGroups = _groupsFromState(next);
        setState(() {
          _state = Map<String, Object?>.from(next);
          if (nextGroups != null) _groups = nextGroups;
        });
      }
    } on Object catch (error) {
      if (mounted) {
        setState(() {
          _revisionConflict = _isRevisionConflict(error);
          _error = policyErrorMessage(error);
        });
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final brightness = Theme.of(context).brightness;
    final scheme = Theme.of(context).colorScheme;
    final serverNames = policyServerLabels(widget.servers);
    final groupsById = {for (final g in _groups) g.id: g};
    final diverged = _state['runningSnapshotDiverged'] == true;
    final pending = [
      for (final item in _state['pending'] as List? ?? const [])
        if (item is Map) Map<String, Object?>.from(item),
    ];
    final items = [
      for (final item in _state['items'] as List? ?? const [])
        if (item is Map) Map<String, Object?>.from(item),
    ];

    String locatorTitle(Map<String, Object?> locator) => switch (locator['kind']) {
      'customRule' =>
        '${widget.profileNames[locator['profileId']] ?? locator['profileId']} · ${l10n.policyCustomRuleTitle}',
      'managedRule' =>
        '${widget.profileNames[locator['profileId']] ?? locator['profileId']} · ${l10n.routingDownloadedList}',
      'groupMember' =>
        groupsById[locator['groupId']]?.name ?? l10n.policyTargetServerGroup,
      _ => l10n.policyRepairTitle,
    };

    return AlertDialog(
      key: const Key('policy-repair-dialog'),
      constraints: const BoxConstraints(minWidth: 280, maxWidth: 560),
      title: Text(l10n.policyRepairTitle),
      scrollable: true,
      content: SizedBox(
        width: 500,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (diverged) ...[
              Container(
                key: const Key('policy-repair-previous-config'),
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: ElarniPalette.inverse.of(brightness),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Text(
                  l10n.policyUsingPreviousConfiguration,
                  style: TextStyle(
                    fontWeight: FontWeight.w600,
                    color: ElarniPalette.onInverse.of(brightness),
                  ),
                ),
              ),
              const SizedBox(height: 12),
            ],
            if (pending.isEmpty && items.isEmpty)
              Text(
                l10n.policyRepairNoPending,
                style: TextStyle(color: scheme.onSurfaceVariant),
              ),
            for (var i = 0; i < pending.length; i++)
              () {
                final entry = pending[i];
                final locator = Map<String, Object?>.from(
                  entry['locator'] as Map? ?? const {},
                );
                final details = Map<String, Object?>.from(
                  entry['pending'] as Map? ?? const {},
                );
                final candMap = Map<String, Object?>.from(
                  details['candidateServer'] as Map? ?? const {},
                );
                final candRef =
                    candMap['subscriptionId'] is String &&
                        candMap['nodeId'] is String
                    ? ServerRef(
                        subscriptionId: candMap['subscriptionId']! as String,
                        nodeId: candMap['nodeId']! as String,
                      )
                    : null;
                final candName =
                    (candRef != null ? serverNames[candRef] : null) ??
                    details['candidateLabel'] as String? ??
                    l10n.policyTargetServer;
                Map<String, Object?> buildConfirmation(
                  Map<String, Object?> decision,
                ) => {
                  'locator': locator,
                  'expectedRevision': _revision,
                  'candidateServer': candMap,
                  'candidateIdentityDigest': details['candidateIdentityDigest'],
                  'decision': decision,
                };
                return Container(
                  key: ValueKey('policy-repair-pending:$i'),
                  margin: const EdgeInsets.only(bottom: 10),
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: ElarniPalette.warningBackground.of(brightness),
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        locatorTitle(locator),
                        style: elarniGroupStyle(context).copyWith(
                          color: ElarniPalette.warning.of(brightness),
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        l10n.policyRepairConfirmCandidate(candName),
                        style: TextStyle(
                          fontSize: 12.5,
                          color: ElarniPalette.warning.of(brightness),
                        ),
                      ),
                      const SizedBox(height: 8),
                      Wrap(
                        spacing: 8,
                        runSpacing: 6,
                        children: [
                          FilledButton(
                            key: ValueKey('policy-repair-confirm:$i'),
                            onPressed: _busy
                                ? null
                                : () => _run(
                                    () => widget.onConfirmTarget(
                                      buildConfirmation(
                                        const {'kind': 'acceptCandidate'},
                                      ),
                                      _revision,
                                    ),
                                  ),
                            child: Text(l10n.policyConfirmServerChange),
                          ),
                          OutlinedButton(
                            key: ValueKey('policy-repair-replace-pending:$i'),
                            onPressed: _busy
                                ? null
                                : () async {
                                    final picked = await pickPolicyServer(
                                      context,
                                      servers: widget.servers,
                                      title: l10n.policyChooseReplacement,
                                    );
                                    if (picked == null || !mounted) return;
                                    await _run(
                                      () => widget.onConfirmTarget(
                                        buildConfirmation({
                                          'kind': 'replaceWith',
                                          'server': picked.ref.toMap(),
                                        }),
                                        _revision,
                                      ),
                                    );
                                  },
                            child: Text(l10n.policyChooseReplacement),
                          ),
                          TextButton(
                            key: ValueKey('policy-repair-block-pending:$i'),
                            onPressed: _busy
                                ? null
                                : () => _run(
                                    () => widget.onConfirmTarget(
                                      buildConfirmation(
                                        const {'kind': 'block'},
                                      ),
                                      _revision,
                                    ),
                                  ),
                            child: Text(l10n.policyRepairKeepBlocked),
                          ),
                        ],
                      ),
                    ],
                  ),
                );
              }(),
            for (var i = 0; i < items.length; i++)
              () {
                final item = items[i];
                final isGroup = item['kind'] == 'group';
                final group = isGroup ? groupsById[item['groupId']] : null;
                final reason = item['reason'] as String?;
                return Container(
                  key: ValueKey('policy-repair-item:$i'),
                  margin: const EdgeInsets.only(bottom: 10),
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: ElarniPalette.dangerBackground.of(brightness),
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        isGroup
                            ? (group?.name ?? l10n.policyTargetServerGroup)
                            : '${widget.profileNames[item['profileId']] ?? item['profileId']} · ${item['kind'] == 'managedRule' ? l10n.routingDownloadedList : l10n.policyCustomRuleTitle}',
                        style: elarniGroupStyle(context).copyWith(
                          color: ElarniPalette.danger.of(brightness),
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        '${policyUnavailableReasonText(reason)} · ${l10n.policyTrafficIsBlocked}',
                        style: TextStyle(
                          fontSize: 12.5,
                          color: ElarniPalette.danger.of(brightness),
                        ),
                      ),
                      const SizedBox(height: 8),
                      Wrap(
                        spacing: 8,
                        runSpacing: 6,
                        children: [
                          OutlinedButton(
                            key: ValueKey('policy-repair-replace:$i'),
                            onPressed: _busy
                                ? null
                                : () async {
                                    if (isGroup && group != null) {
                                      await _run(
                                        () => widget.onRepairGroup(
                                          group,
                                          _revision,
                                        ),
                                      );
                                      return;
                                    }
                                    final picked = await pickPolicyServer(
                                      context,
                                      servers: widget.servers,
                                      title: l10n.policyChooseReplacement,
                                    );
                                    if (picked == null || !mounted) return;
                                    await _run(
                                      () => widget.onRepairRule(
                                        item,
                                        PolicyTarget(
                                          kind: 'server',
                                          server: picked.ref,
                                        ),
                                        _revision,
                                      ),
                                    );
                                  },
                            child: Text(l10n.policyChooseReplacement),
                          ),
                          if (!isGroup)
                            TextButton(
                              key: ValueKey('policy-repair-block:$i'),
                              onPressed: _busy
                                  ? null
                                  : () => _run(
                                      () => widget.onRepairRule(
                                        item,
                                        PolicyTarget.block,
                                        _revision,
                                      ),
                                    ),
                              child: Text(l10n.policyRepairKeepBlocked),
                            ),
                        ],
                      ),
                    ],
                  ),
                );
              }(),
            if (_error != null) ...[
              const SizedBox(height: 8),
              Text(
                _error!,
                key: const Key('policy-repair-error'),
                style: TextStyle(
                  color: (_revisionConflict
                          ? ElarniPalette.warning
                          : ElarniPalette.danger)
                      .of(brightness),
                ),
              ),
              if (_revisionConflict && widget.onReload != null) ...[
                const SizedBox(height: 6),
                Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: OutlinedButton(
                    key: const Key('policy-repair-reload'),
                    onPressed: _busy ? null : () => _run(widget.onReload!),
                    child: Text(l10n.policyReload),
                  ),
                ),
              ],
            ],
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: _busy ? null : () => Navigator.pop(context),
          child: Text(l10n.close),
        ),
      ],
    );
  }
}
