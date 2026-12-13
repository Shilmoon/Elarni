import 'dart:async';
import 'dart:convert';

import 'package:flutter/cupertino.dart' show CupertinoIcons;
import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter/material.dart';
import 'package:flutter/semantics.dart' show CustomSemanticsAction;
import 'package:flutter/services.dart';

import 'elarni_widgets.dart';
import 'latest_request.dart';
import 'routing_explain.dart';
import 'routing_overview.dart';
import 'routing_rule_text.dart';
import 'strings.dart';

/// A downloaded domain list of a profile, with its link as edited.
typedef ManagedRow = ({Map<String, dynamic> source, TextEditingController url});

/// Handle for a parent-owned async rule add that survives tab switches.
typedef PendingRuleAdd = ({Future<String?> done, VoidCallback cancel});

/// Describes [items] via [explain] and adds valid rules to [fields] or
/// [onAddSource]. Returns `null` on success/cancel, else an error message.
Future<String?> classifyAndAddRules({
  required RoutingExplainClient explain, required GeoFilePaths files,
  required RuleAction action, required List<String> items,
  required Map<String, TextEditingController> fields,
  required bool Function(String url, RuleAction action) onAddSource,
  required bool Function() cancelled,
}) async {
  try {
    final meanings = <RuleMeaning?>[];
    for (final item in items) {
      if (_isLink(item)) { meanings.add(null); continue; }
      final meaning = await explain.routingDescribe(item, files);
      if (cancelled()) return null;
      meanings.add(meaning);
    }
    for (var i = 0; i < items.length; i++) {
      if (meanings[i]?.invalidAddress == true) return l10n.ruleInvalidAddress(items[i]);
    }
    for (var i = 0; i < items.length; i++) {
      final item = items[i];
      if (_isLink(item)) {
        if (!onAddSource(item, action)) return l10n.routingListLimit;
      } else {
        final key = '${ruleKey(action)}${meanings[i]?.isNetwork == true ? 'Ip' : 'Sites'}';
        final lines = fields[key]!.text.split(RegExp(r'[\r\n]+')).map((l) => l.trim()).where((l) => l.isNotEmpty).toList();
        if (!lines.contains(item)) fields[key]!.text = [...lines, item].join('\n');
      }
    }
    return null;
  } on Object {
    return cancelled() ? null : l10n.checkUnreadable;
  }
}

// Mirrors the per-target checks of native decode_routing: routing.rs
// validation and the IP rule check in compiler.rs (native/elarni-domain).
bool validIpTarget(String text) {
  // Rust char::is_whitespace; RegExp \s differs at U+0085 and U+FEFF.
  if (RegExp(r'[\t-\r \u0085   -     　]').hasMatch(text) ||
      utf8.encode(text).length > 512) {
    return false;
  }
  final target = text.replaceFirst(RegExp('^!+'), '');
  if (RegExp('^(geoip|ext|ext-ip):').hasMatch(target)) return true;
  final slash = target.indexOf('/');
  final address = slash < 0 ? target : target.substring(0, slash);
  final List<int> bytes;
  try {
    // Unlike InternetAddress.tryParse, these match Rust's IpAddr grammar on
    // every platform: no scope IDs and no leading zeros.
    bytes = address.contains(':')
        ? Uri.parseIPv6Address(address)
        : Uri.parseIPv4Address(address);
  } on Object {
    // Some malformed input such as 1:2:3:4:5:6:7::8 throws IndexError.
    return false;
  }
  if (slash < 0) return true;
  final prefix = target.substring(slash + 1);
  // Rust u8 parsing: an optional + and decimal digits.
  final bits = RegExp(r'^\+?[0-9]+$').hasMatch(prefix)
      ? int.tryParse(prefix)
      : null;
  return bits != null && bits <= bytes.length * 8;
}

String _host(String url) => Uri.tryParse(url)?.host.nonEmpty ?? url;

bool _isLink(String text) =>
    RegExp(r'^https?://', caseSensitive: false).hasMatch(text);

extension on String {
  String? get nonEmpty => isEmpty ? null : this;
}

/// The Rules tab: the rule groups in the order they are checked, each rule a
/// chip that says what it is, and what no rule takes at the end.
///
/// The group's rules stay in [fields], one per line, as the text boxes edit
/// them; the lanes read and write those lines.
class RuleLanes extends StatefulWidget {
  const RuleLanes({
    super.key,
    required this.fields,
    required this.order,
    required this.onOrder,
    required this.proxyFallback,
    required this.onFallback,
    required this.sources,
    required this.onAddSource,
    required this.onSource,
    required this.explain,
    this.files = GeoFilePaths.none,
    this.describeSettle = const Duration(milliseconds: 150),
    this.onSubmitRules,
    this.labels = const {},
    this.overview,
    this.unreadable = false,
    this.extras = const {},
  });

  /// '<Group>Sites' and '<Group>Ip' for each group, as [ruleKey] names it.
  final Map<String, TextEditingController> fields;
  final List<RuleAction> order;
  final ValueChanged<List<RuleAction>> onOrder;
  final bool proxyFallback;
  final ValueChanged<bool> onFallback;
  final List<ManagedRow> sources;

  /// Adds a downloaded list to a group; false when no more fit.
  final bool Function(String url, RuleAction action) onAddSource;

  /// Moves a downloaded list to [to], or removes it when [to] is null.
  final void Function(ManagedRow row, RuleAction? to) onSource;
  final RoutingExplainClient explain;
  final GeoFilePaths files;
  final Duration describeSettle;
  final PendingRuleAdd Function(RuleAction action, List<String> items, bool Function() isInline)? onSubmitRules;

  /// Accumulated rule views keyed by `(field, rule text)` from successful
  /// overviews.
  final Map<(RuleField, String), RuleView> labels;

  /// Current settled overview for overlaps and overlap example labels; `null`
  /// while pending or unreadable.
  final RoutingOverviewData? overview;

  /// Whether the current draft failed to parse or `elarni-domain` was
  /// unavailable.
  final bool unreadable;

  /// More controls in a group's header, such as Direct's preset.
  final Map<RuleAction, Widget> extras;

  @override
  State<RuleLanes> createState() => _RuleLanesState();
}

class _RuleLanesState extends State<RuleLanes> {
  final _adds = {
    for (final action in RuleAction.values) action: TextEditingController(),
  };
  late var _addDescribes = _createAddDescribes();
  final _addErrors = <RuleAction, String>{};
  final _adding = <RuleAction>{};
  final _addGen = <RuleAction, int>{};
  final _addCancels = <RuleAction, VoidCallback>{};
  final _asText = <RuleAction>{};
  final _showAll = <RuleAction>{};

  /// The chip whose details show: a rule, or a downloaded list's id.
  ({RuleAction action, String rule})? _selected;

  // Indexed once per overview overlaps list so every chip lookup is O(1).
  List<OverlapView>? _indexedOverlaps;
  Map<(RuleAction, bool, String), OverlapView> _overlapsByField = const {};
  Map<(RuleAction, String), OverlapView> _overlapsByRule = const {};

  // Single sites past this many share one chip until it is opened.
  static const _shownSingles = 8;

  void _syncOverlaps() {
    final overlaps = widget.overview?.overlaps;
    if (identical(overlaps, _indexedOverlaps)) return;
    _indexedOverlaps = overlaps;
    if (overlaps == null || overlaps.isEmpty) {
      _overlapsByField = const {};
      _overlapsByRule = const {};
      return;
    }
    final byField = <(RuleAction, bool, String), OverlapView>{};
    final byRule = <(RuleAction, String), OverlapView>{};
    for (final item in overlaps) {
      byField.putIfAbsent((item.action, item.sites, item.rule), () => item);
      byRule.putIfAbsent((item.action, item.rule), () => item);
    }
    _overlapsByField = byField;
    _overlapsByRule = byRule;
  }

  Map<RuleAction, LatestRequest<RuleMeaning>> _createAddDescribes() => {
    for (final action in RuleAction.values)
      action: LatestRequest<RuleMeaning>(settle: widget.describeSettle)
        ..addListener(_onDescribeChanged),
  };

  void _onDescribeChanged() {
    if (mounted) setState(() {});
  }

  void _syncAddDescribe(RuleAction action, String typed, {required bool notify}) {
    final request = _addDescribes[action]!;
    if (typed.isEmpty) return request.clear(notify: notify);
    final client = widget.explain, files = widget.files;
    final key = (client, client.cacheEpoch, typed, files);
    if (client.peekDescribe(typed, files) case final cached?) {
      return request.resolve(key, cached, notify: notify);
    }
    request.ask(key, () => client.routingDescribe(typed, files), notify: notify);
  }

  void _cancelAdd(RuleAction action) {
    _addGen[action] = (_addGen[action] ?? 0) + 1;
    _adding.remove(action);
    _addErrors.remove(action);
    _addCancels.remove(action)?.call();
  }

  @override
  void didUpdateWidget(RuleLanes oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.describeSettle != oldWidget.describeSettle) {
      for (final r in _addDescribes.values) { r..removeListener(_onDescribeChanged)..dispose(); }
      _addDescribes = _createAddDescribes();
    }
    if (!identical(widget.explain, oldWidget.explain) || widget.files != oldWidget.files) {
      for (final a in RuleAction.values) { _addGen[a] = (_addGen[a] ?? 0) + 1; }
      _adding.clear();
      final cancels = _addCancels.values.toList();
      _addCancels.clear();
      if (cancels.isNotEmpty) {
        WidgetsBinding.instance.addPostFrameCallback((_) { for (final c in cancels) { c(); } });
      }
    }
  }

  @override
  void dispose() {
    // Do not cancel parent-owned submits on unmount (e.g. tab switch).
    _addCancels.clear();
    for (final r in _addDescribes.values) { r..removeListener(_onDescribeChanged)..dispose(); }
    for (final field in _adds.values) { field.dispose(); }
    super.dispose();
  }

  String _key(RuleAction action, {required bool network}) =>
      '${ruleKey(action)}${network ? 'Ip' : 'Sites'}';

  List<String> _lines(String key) => widget.fields[key]!.text
      .split(RegExp(r'[\r\n]+'))
      .map((line) => line.trim())
      .where((line) => line.isNotEmpty)
      .toList();

  void _write(String key, List<String> lines) =>
      widget.fields[key]!.text = lines.join('\n');

  // A chip's rule is wherever the group holds it, site or network rules,
  // whatever its text looks like: an ext: list can be either.
  void _remove(RuleAction action, String rule) {
    for (final network in [false, true]) {
      final key = _key(action, network: network);
      final lines = _lines(key);
      if (lines.contains(rule)) {
        _write(key, lines..removeWhere((line) => line == rule));
      }
    }
    setState(() {
      if (_selected == (action: action, rule: rule)) _selected = null;
    });
  }

  void _move(RuleAction from, RuleAction to, String rule) {
    for (final network in [false, true]) {
      final source = _key(from, network: network);
      final lines = _lines(source);
      if (!lines.contains(rule)) continue;
      _write(source, lines..removeWhere((line) => line == rule));
      final target = _key(to, network: network);
      final into = _lines(target);
      if (!into.contains(rule)) _write(target, into..add(rule));
    }
    // The chip, with its popover, is now in the other group.
    setState(() => _selected = null);
  }

  void _replace(RuleAction action, String rule, String next) {
    final key = _key(action, network: false);
    final lines = _lines(key);
    final at = lines.indexOf(rule);
    if (at < 0) return;
    if (lines.contains(next)) {
      lines.removeAt(at);
    } else {
      lines[at] = next;
    }
    _write(key, lines);
    setState(() => _selected = null);
  }

  /// Adds each rule of the group's add field; nothing when one is wrong.
  Future<void> _addTyped(RuleAction action) async {
    if (_adding.contains(action)) return;
    final field = _adds[action]!;
    // No rule has a space: a pasted list adds each of its rules.
    final items = field.text.split(RegExp(r'\s+')).where((i) => i.isNotEmpty).toList();
    if (items.isEmpty) return;
    final client = widget.explain, files = widget.files, gen = (_addGen[action] ?? 0) + 1;
    _addGen[action] = gen;
    setState(() { _adding.add(action); _addErrors.remove(action); });
    bool stale() => !mounted || _addGen[action] != gen || !identical(widget.explain, client) || widget.files != files;
    final Future<String?> done;
    if (widget.onSubmitRules case final submit?) {
      final pending = submit(action, items, () => !stale());
      _addCancels[action] = pending.cancel;
      done = pending.done;
    } else {
      done = classifyAndAddRules(explain: client, files: files, action: action, items: items, fields: widget.fields, onAddSource: widget.onAddSource, cancelled: stale);
    }
    final error = await done;
    if (stale()) return;
    _addCancels.remove(action);
    if (error != null) return setState(() { _adding.remove(action); _addErrors[action] = error; });
    field.clear();
    _addDescribes[action]!.clear(notify: false);
    setState(() { _adding.remove(action); _addErrors.remove(action); });
  }

  void _addRule(RuleAction action, String rule, {required bool network}) {
    final key = _key(action, network: network);
    final lines = _lines(key);
    if (!lines.contains(rule)) _write(key, lines..add(rule));
  }

  Future<void> _pickList(RuleAction action) async {
    final used = <String, RuleAction>{};
    for (final group in RuleAction.values) {
      for (final field in const [RuleField.sites, RuleField.ips]) {
        for (final rule in _lines(_key(group, network: field == RuleField.ips))) {
          final list = widget.labels[(field, rule)]?.list;
          used[list == null ? rule.toLowerCase() : '${list.kind == ListKind.sites ? 'geosite' : 'geoip'}:${list.code}'] = group;
        }
      }
    }
    final picked = await _pickListEntry(
      context, title: l10n.addListTo(actionName(action)), explain: widget.explain, files: widget.files, used: used,
    );
    if (picked != null && mounted) {
      _addRule(action, picked.rule, network: picked.kind == ListKind.networks);
      setState(() {});
    }
  }

  @override
  Widget build(BuildContext context) {
    _syncOverlaps();
    final subtle = TextStyle(
      color: Theme.of(context).colorScheme.onSurfaceVariant,
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(l10n.routingLanesHint, style: subtle),
        if (widget.unreadable)
          Padding(
            padding: const EdgeInsets.only(top: 6),
            child: Text(
              l10n.checkUnreadable,
              key: const Key('routing-rules-unreadable'),
              style: subtle,
            ),
          ),
        const SizedBox(height: 10),
        ReorderableListView(
          shrinkWrap: true,
          physics: const NeverScrollableScrollPhysics(),
          buildDefaultDragHandles: false,
          // The new index already leaves out the moved group.
          onReorderItem: (from, to) {
            final order = [...widget.order];
            order.insert(to, order.removeAt(from));
            widget.onOrder(order);
          },
          children: [
            for (final (index, action) in widget.order.indexed)
              _lane(context, index, action),
          ],
        ),
        ?_managed(context),
        _Box(
          key: const Key('routing-fallback-row'),
          child: Row(
            children: [
              Expanded(
                child: Text(
                  l10n.routingStepOther,
                  style: elarniSectionStyle(context),
                ),
              ),
              ElarniSelect<bool>(
                key: const Key('routing-fallback'),
                value: widget.proxyFallback,
                items: [
                  DropdownMenuItem(value: true, child: Text(l10n.useProxy)),
                  DropdownMenuItem(
                    value: false,
                    child: Text(l10n.connectDirectly),
                  ),
                ],
                onChanged: (value) {
                  if (value != null) widget.onFallback(value);
                },
              ),
            ],
          ),
        ),
      ],
    );
  }

  /// Moves the group at [index] by [step]: up is -1.
  void _shift(int index, int step) {
    final to = index + step;
    if (to < 0 || to >= widget.order.length) return;
    final order = [...widget.order];
    widget.onOrder(order..insert(to, order.removeAt(index)));
  }

  /// A group's drag handle, which a keyboard reaches too: ↑ and ↓ move the
  /// group, as do a screen reader's Move up and Move down.
  Widget _handle(int index, RuleAction action) => Semantics(
    customSemanticsActions: {
      if (index > 0)
        CustomSemanticsAction(label: l10n.moveGroupUp): () => _shift(index, -1),
      if (index < widget.order.length - 1)
        CustomSemanticsAction(label: l10n.moveGroupDown): () =>
            _shift(index, 1),
    },
    child: Focus(
      key: ValueKey('routing-drag-focus:${action.name}'),
      onKeyEvent: (node, event) {
        if (event is! KeyDownEvent && event is! KeyRepeatEvent) {
          return KeyEventResult.ignored;
        }
        final step = switch (event.logicalKey) {
          LogicalKeyboardKey.arrowUp => -1,
          LogicalKeyboardKey.arrowDown => 1,
          _ => 0,
        };
        if (step == 0) return KeyEventResult.ignored;
        _shift(index, step);
        return KeyEventResult.handled;
      },
      child: Builder(
        builder: (context) {
          final scheme = Theme.of(context).colorScheme;
          return Container(
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(4),
              border: Border.all(
                color: Focus.of(context).hasFocus
                    ? scheme.primary
                    : Colors.transparent,
                width: 2,
              ),
            ),
            child: Icon(
              CupertinoIcons.line_horizontal_3,
              key: ValueKey('routing-drag:${action.name}'),
              size: 18,
              color: scheme.outline,
            ),
          );
        },
      ),
    ),
  );

  /// The downloaded lists, in the order the core checks them: after every
  /// group's rules.
  Widget? _managed(BuildContext context) {
    final rows = [
      for (final row in widget.sources)
        if (RuleAction.values.any(
          (action) => action.name == row.source['destination'],
        ))
          row,
    ];
    if (rows.isEmpty) return null;
    // Runs of lists that go the same way.
    final runs = <(RuleAction, List<ManagedRow>)>[];
    for (final row in rows) {
      final action = RuleAction.values.byName('${row.source['destination']}');
      if (runs.lastOrNull case (final last, final items) when last == action) {
        items.add(row);
      } else {
        runs.add((action, [row]));
      }
    }
    Widget chip(RuleAction action, ManagedRow row) {
      final id = '${row.source['id']}';
      void remove() {
        widget.onSource(row, null);
        setState(() => _selected = null);
      }

      return _popover(
        action: action,
        rule: 'source:$id',
        details: (close) => _details(context, action, 'source:$id', row, close),
        chip: (open) => RuleChip(
          key: ValueKey('routing-chip:source:$id'),
          label: _host(row.url.text.trim()),
          detail: l10n.routingDownloadedList,
          selected: _selected == (action: action, rule: 'source:$id'),
          tooltip: row.url.text.trim(),
          onTap: open,
          onRemove: remove,
          removeKey: ValueKey('routing-remove:source:$id'),
        ),
      );
    }

    return _Box(
      key: const Key('routing-managed-lists'),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            l10n.routingManagedSection,
            style: elarniGroupStyle(context),
          ),
          for (final (action, items) in runs)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: RuleOutcome(action),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: [for (final row in items) chip(action, row)],
                    ),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }

  OverlapView? _overlapFor(RuleAction action, RuleField field, String rule) =>
      _overlapsByField[(action, field == RuleField.sites, rule)] ??
      _overlapsByRule[(action, rule)];

  Widget _lane(BuildContext context, int index, RuleAction action) {
    final scheme = Theme.of(context).colorScheme;
    final subtle = TextStyle(color: scheme.onSurfaceVariant);
    final siteLines = _lines(_key(action, network: false));
    final ipLines = _lines(_key(action, network: true));
    final siteSet = siteLines.toSet();
    // Save keeps each rule once; so do the chips.
    final rules = {...siteLines, ...ipLines}.toList();
    final chips = <Widget>[], singles = <Widget>[];
    for (final rule in rules) {
      final field = siteSet.contains(rule) ? RuleField.sites : RuleField.ips;
      final view = widget.labels[(field, rule)];
      final name = view == null ? rule : ruleViewLabel(view);
      final size = view == null ? null : ruleViewSize(view);
      final plain = view?.plain ?? false;
      final overlap = _overlapFor(action, field, rule);
      final chip = _popover(
        action: action,
        rule: rule,
        details: (close) => _details(
          context,
          action,
          rule,
          null,
          close,
          view: view,
          field: field,
          overlap: overlap,
        ),
        chip: (open) => RuleChip(
          key: ValueKey('routing-chip:$rule'),
          label: name,
          detail: plain ? l10n.routingContains : size,
          warn: plain,
          overlap: overlap,
          selected: _selected == (action: action, rule: rule),
          tooltip: rule,
          onTap: open,
          onRemove: () => _remove(action, rule),
          removeKey: ValueKey('routing-remove:$rule'),
        ),
      );
      (view?.list == null ? singles : chips).add(chip);
    }
    final collapse =
        singles.length > _shownSingles && !_showAll.contains(action);
    final count = rules.length;
    final text = _asText.contains(action);
    return _Box(
      key: ValueKey('routing-lane:${action.name}'),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          LayoutBuilder(
            builder: (context, constraints) {
              final title = [
                ReorderableDragStartListener(
                  index: index,
                  child: Tooltip(
                    message: l10n.dragToReorder,
                    child: MouseRegion(
                      cursor: SystemMouseCursors.grab,
                      child: _handle(index, action),
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                RuleOutcome(action),
                const SizedBox(width: 8),
                // The count takes the free space: the actions sit at the end.
                Expanded(
                  child: Text(l10n.routingRuleCount(count), style: subtle),
                ),
              ];
              final actions = [
                ?widget.extras[action],
                TextButton(
                  key: ValueKey('routing-text:${action.name}'),
                  onPressed: () => setState(() {
                    _cancelAdd(action);
                    text ? _asText.remove(action) : _asText.add(action);
                    _selected = null;
                  }),
                  child: Text(text ? l10n.showRules : l10n.editAsText),
                ),
              ];
              // A narrow lane puts its actions on a row of their own.
              if (constraints.maxWidth >= 480) {
                return Row(children: [...title, ...actions]);
              }
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Row(children: title),
                  Wrap(alignment: WrapAlignment.end, children: actions),
                ],
              );
            },
          ),
          if (text) ...[
            for (final (network, label, hint) in [
              (false, l10n.domains, l10n.domainRulesHint),
              (true, l10n.ipAddressesAndNetworks, l10n.ipRulesHint),
            ])
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 8),
                child: ElarniField(
                  label: label,
                  child: TextField(
                    key: ValueKey(
                      'routing-field:${_key(action, network: network)}',
                    ),
                    controller: widget.fields[_key(action, network: network)],
                    minLines: 2,
                    maxLines: 8,
                    decoration: InputDecoration(
                      helperText: hint,
                      helperMaxLines: 3,
                    ),
                  ),
                ),
              ),
          ] else ...[
            if (count > 0) ...[
              const SizedBox(height: 8),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  ...chips,
                  ...collapse ? singles.take(_shownSingles) : singles,
                  if (collapse)
                    ActionChip(
                      key: ValueKey('routing-more:${action.name}'),
                      label: Text(
                        l10n.routingMoreRules(singles.length - _shownSingles),
                      ),
                      onPressed: () => setState(() => _showAll.add(action)),
                    ),
                ],
              ),
            ],
            const SizedBox(height: 8),
            _addRow(context, action),
          ],
        ],
      ),
    );
  }

  /// A [chip] that opens [details] under it, over the page, so nothing
  /// below moves; Esc, a click outside or a second click closes them.
  Widget _popover({
    required RuleAction action,
    required String rule,
    required Widget Function(VoidCallback open) chip,
    required Widget Function(VoidCallback close) details,
  }) {
    final key = (action: action, rule: rule);
    // Keyed by its rule: after a move, the next chip must not take over
    // this one's open popover.
    return MenuAnchor(
      key: ValueKey('routing-popover:$rule'),
      alignmentOffset: const Offset(0, 6),
      style: const MenuStyle(
        padding: WidgetStatePropertyAll(EdgeInsets.zero),
      ),
      onOpen: () => setState(() => _selected = key),
      onClose: () {
        if (mounted && _selected == key) setState(() => _selected = null);
      },
      menuChildren: [
        Builder(
          builder: (context) =>
              details(() => MenuController.maybeOf(context)?.close()),
        ),
      ],
      builder: (context, controller, _) => chip(
        () => controller.isOpen ? controller.close() : controller.open(),
      ),
    );
  }

  /// What a chip's rule is, and where it can go.
  Widget _details(
    BuildContext context,
    RuleAction action,
    String rule,
    ManagedRow? row,
    VoidCallback close, {
    RuleView? view,
    RuleField field = RuleField.sites,
    OverlapView? overlap,
  }) {
    final scheme = Theme.of(context).colorScheme;
    final subtle = TextStyle(color: scheme.onSurfaceVariant, fontSize: 12.5);
    final String name;
    final String? size, managedWords;
    if (row != null) {
      final url = row.url.text.trim();
      name = _host(url);
      size = l10n.routingDownloadedList;
      managedWords = l10n.ruleManaged(
        url,
        row.source['matchMode'] == 'exact'
            ? l10n.exactDomains
            : l10n.includeSubdomains,
      );
    } else {
      name = view == null ? rule : ruleViewLabel(view);
      size = view == null ? null : ruleViewSize(view);
      managedWords = null;
    }
    void move(RuleAction to) {
      if (to == action) return;
      if (row != null) {
        widget.onSource(row, to);
        setState(() => _selected = null);
      } else {
        _move(action, to, rule);
      }
    }

    // Focus moves in, so Esc reaches the popover and closes it.
    return Focus(
      autofocus: true,
      child: SizedBox(
        key: const Key('routing-rule-details'),
        width: 320,
        child: Padding(
          padding: const EdgeInsetsDirectional.fromSTEB(14, 4, 4, 12),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text.rich(
                      TextSpan(
                        text: name,
                        style: elarniSectionStyle(context),
                        children: [
                          if (size != null)
                            TextSpan(
                              text: '   $size',
                              style: subtle.copyWith(
                                fontWeight: FontWeight.normal,
                              ),
                            ),
                        ],
                      ),
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                  IconButton(
                    key: const Key('routing-detail-close'),
                    tooltip: l10n.close,
                    iconSize: 16,
                    visualDensity: VisualDensity.compact,
                    onPressed: close,
                    icon: Icon(CupertinoIcons.xmark, color: scheme.outline),
                  ),
                ],
              ),
              if (managedWords != null)
                Padding(
                  padding: const EdgeInsetsDirectional.only(end: 10),
                  child: SelectableText(managedWords, style: subtle),
                )
              else
                _RuleMeaningSection(
                  rule: rule,
                  field: field,
                  view: view,
                  explain: widget.explain,
                  files: widget.files,
                  style: subtle,
                  onReplace: (next) => _replace(action, rule, next),
                ),
              if (overlap != null) _overlapBox(context, overlap),
              const SizedBox(height: 10),
              Padding(
                padding: const EdgeInsetsDirectional.only(end: 10),
                // Remove goes under the groups when longer words leave no room.
                child: Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    SegmentSwitch<RuleAction>(
                      key: const Key('routing-move'),
                      keyPrefix: 'routing-move',
                      segments: [
                        for (final target in RuleAction.values)
                          (value: target, label: actionName(target)),
                      ],
                      selected: action,
                      onSelected: move,
                    ),
                    TextButton(
                      key: const Key('routing-detail-remove'),
                      style: TextButton.styleFrom(
                        foregroundColor: scheme.error,
                      ),
                      onPressed: row != null
                          ? () {
                              widget.onSource(row, null);
                              setState(() => _selected = null);
                            }
                          : () => _remove(action, rule),
                      child: Text(l10n.remove),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  /// What groups checked earlier take of a rule, with where each goes.
  Widget _overlapBox(BuildContext context, OverlapView overlap) {
    final (foreground, background) = statusToneColors(
      context,
      StatusTone.warning,
    );
    final (:heading, lines: _) = overlapText(overlap);
    final exampleField = overlap.sites ? RuleField.sites : RuleField.ips;
    String exampleLabel(RuleAction action, String rule) {
      final view =
          widget.labels[(exampleField, rule)] ??
          (widget.overview == null
              ? null
              : findRuleView(
                  widget.overview!,
                  rule,
                  action: action,
                  field: exampleField,
                ));
      return view == null ? rule : ruleViewLabel(view);
    }

    return Container(
      key: const Key('routing-overlap-details'),
      margin: const EdgeInsetsDirectional.only(top: 8, end: 10),
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: background.withValues(alpha: 0.6),
        borderRadius: BorderRadius.circular(10),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            heading,
            style: elarniGroupStyle(context).copyWith(color: foreground),
          ),
          for (final example in overlap.examples)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Wrap(
                spacing: 5,
                runSpacing: 2,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    '${example.item} →',
                    style: const TextStyle(fontSize: 12.5),
                  ),
                  RuleOutcome(example.action, compact: true),
                  Text(
                    l10n.checkBy(exampleLabel(example.action, example.rule)),
                    style: const TextStyle(fontSize: 12.5),
                  ),
                ],
              ),
            ),
          if (overlap.taken > overlap.examples.length)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(
                l10n.overlapMore(overlap.taken - overlap.examples.length),
                style: TextStyle(
                  fontSize: 12.5,
                  color: Theme.of(context).colorScheme.onSurfaceVariant,
                ),
              ),
            ),
        ],
      ),
    );
  }

  Widget _addRow(BuildContext context, RuleAction action) {
    final field = _adds[action]!;
    final typed = field.text.trim().split(RegExp(r'\s+')).first;
    _syncAddDescribe(action, typed, notify: false);
    final describe = _addDescribes[action]!;
    final error = _addErrors[action];
    final adding = _adding.contains(action);
    final subtle = TextStyle(
      color: Theme.of(context).colorScheme.onSurfaceVariant,
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        LayoutBuilder(
          builder: (context, constraints) {
            // Enter adds; a pasted list keeps its lines, which a one-line
            // field would join.
            final input = CallbackShortcuts(
              bindings: {
                const SingleActivator(LogicalKeyboardKey.enter): () =>
                    unawaited(_addTyped(action)),
                const SingleActivator(LogicalKeyboardKey.numpadEnter): () =>
                    unawaited(_addTyped(action)),
              },
              child: TextField(
                key: ValueKey('routing-add:${action.name}'),
                controller: field,
                minLines: 1,
                maxLines: 4,
                decoration: InputDecoration(
                  hintText: l10n.addRuleHint,
                  errorText: error,
                ),
                onChanged: (value) => setState(() {
                  _cancelAdd(action);
                  _syncAddDescribe(action, value.trim().split(RegExp(r'\s+')).first, notify: false);
                }),
              ),
            );
            final buttons = [
              FilledButton.tonal(
                key: ValueKey('routing-add-button:${action.name}'),
                onPressed: typed.isEmpty || adding
                    ? null
                    : () => unawaited(_addTyped(action)),
                child: Text(l10n.addRule),
              ),
              const SizedBox(width: 8),
              OutlinedButton(
                key: ValueKey('routing-add-list:${action.name}'),
                onPressed: () => unawaited(_pickList(action)),
                child: Text(l10n.addList),
              ),
            ];
            // Narrow, the buttons go under the field.
            if (constraints.maxWidth < 480) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  input,
                  const SizedBox(height: 6),
                  Wrap(
                    alignment: WrapAlignment.end,
                    runSpacing: 6,
                    children: buttons,
                  ),
                ],
              );
            }
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(child: input),
                const SizedBox(width: 8),
                ...buttons,
              ],
            );
          },
        ),
        if (typed.isNotEmpty && error == null)
          Container(
            key: ValueKey('routing-add-explain:${action.name}'),
            margin: const EdgeInsets.only(top: 6),
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
            decoration: BoxDecoration(
              color: Theme.of(context).colorScheme.surfaceContainerLow,
              borderRadius: BorderRadius.circular(10),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                if (describe.pending)
                  Text(l10n.checkReading, style: subtle)
                else if (describe.error != null)
                  Text(l10n.checkUnreadable, style: subtle)
                else if (describe.value case final meaning?) ...[
                  Text(ruleMeaningText(meaning)),
                  if (meaning.form == RuleMeaningForm.plain &&
                      meaning.suggestion != null) ...[
                    Text(l10n.rulePlainHint(meaning.text ?? typed)),
                    TextButton(
                      key: ValueKey('routing-add-use-domain:${action.name}'),
                      onPressed: adding
                          ? null
                          : () => setState(() {
                              _cancelAdd(action);
                              field.text = meaning.suggestion!;
                            }),
                      child: Text(l10n.useRule(meaning.suggestion!)),
                    ),
                  ],
                ],
              ],
            ),
          ),
      ],
    );
  }
}

typedef _DetailText = ({String words, String? suggestion});

/// Async summary + optional `domain:` suggestion inside a chip's details
/// popover; mounted only while the popover is open.
class _RuleMeaningSection extends StatefulWidget {
  const _RuleMeaningSection({
    required this.rule, required this.field, required this.view, required this.explain,
    required this.files, required this.style, required this.onReplace,
  });
  final String rule;
  final RuleField field;
  final RuleView? view;
  final RoutingExplainClient explain;
  final GeoFilePaths files;
  final TextStyle style;
  final ValueChanged<String> onReplace;
  @override
  State<_RuleMeaningSection> createState() => _RuleMeaningSectionState();
}

class _RuleMeaningSectionState extends State<_RuleMeaningSection> {
  late final _request = LatestRequest<_DetailText>(settle: Duration.zero)..addListener(_onChanged);
  @override
  void initState() { super.initState(); _sync(notify: false); }
  @override
  void didUpdateWidget(_RuleMeaningSection oldWidget) { super.didUpdateWidget(oldWidget); _sync(notify: false); }
  @override
  void dispose() { _request..removeListener(_onChanged)..dispose(); super.dispose(); }
  void _onChanged() { if (mounted) setState(() {}); }

  _DetailText _fromMeaning(RuleMeaning meaning) => (
    words: ruleMeaningText(meaning),
    suggestion: meaning.form == RuleMeaningForm.plain ? meaning.suggestion : null,
  );

  String? _entriesSummary(RoutingEntriesData? entries, RuleField field, RuleView? view) =>
      entries == null || (field == RuleField.sites && entries.kind == ListKind.networks)
          ? null
          : ruleEntriesSummary(entries, kind: view?.list?.kind, inverted: view?.inverted);

  void _sync({required bool notify}) {
    final client = widget.explain, files = widget.files, rule = widget.rule, field = widget.field, view = widget.view;
    final key = (client, client.cacheEpoch, rule, field, view?.plain, view?.list, view?.inverted, files);
    if (view?.plain == true) return _request.resolve(key, _fromMeaning(chipMeaning(rule, field, view, null)!), notify: notify);
    if (view == null || view.list != null) {
      if (_entriesSummary(client.peekEntries(files, rule, limit: 4), field, view) case final s?) {
        return _request.resolve(key, (words: s, suggestion: null), notify: notify);
      }
      return _request.ask(key, () async {
        if (_entriesSummary(await client.routingEntries(files, rule, limit: 4), field, view) case final s?) return (words: s, suggestion: null);
        return _fromMeaning(chipMeaning(rule, field, view, await client.routingDescribe(rule, files))!);
      }, notify: notify);
    }
    if (client.peekDescribe(rule, files) case final cached?) {
      return _request.resolve(key, _fromMeaning(chipMeaning(rule, field, view, cached)!), notify: notify);
    }
    _request.ask(key, () async => _fromMeaning(chipMeaning(rule, field, view, await client.routingDescribe(rule, files))!), notify: notify);
  }

  @override
  Widget build(BuildContext context) {
    _sync(notify: false);
    final (words, wordsKey, suggestion) = _request.pending
        ? (l10n.checkReading, const Key('routing-detail-reading'), null)
        : _request.error != null
        ? (l10n.checkUnreadable, const Key('routing-detail-unreadable'), null)
        : (_request.value?.words, null, widget.field == RuleField.sites ? _request.value?.suggestion : null);
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        if (words != null && words.isNotEmpty)
          Padding(
            padding: const EdgeInsetsDirectional.only(end: 10),
            child: SelectableText(words, key: wordsKey, style: widget.style),
          ),
        if (suggestion != null)
          TextButton(
            key: const Key('routing-use-domain'),
            style: elarniCompactButton(context),
            onPressed: () => widget.onReplace(suggestion),
            child: Text(l10n.useRule(suggestion)),
          ),
      ],
    );
  }
}

/// Asks for one of the lists of the profile's files, of [kinds]; null when
/// none is picked. [used] names the group a list is in already.
Future<String?> pickList(
  BuildContext context, {
  required String title, required RoutingExplainClient explain,
  GeoFilePaths files = GeoFilePaths.none, Map<String, RuleAction> used = const {},
  Set<ListKind> kinds = const {ListKind.sites, ListKind.networks},
}) async => (await _pickListEntry(
  context, title: title, explain: explain, files: files, used: used, kinds: kinds,
))?.rule;

Future<({String rule, ListKind kind})?> _pickListEntry(
  BuildContext context, {
  required String title, required RoutingExplainClient explain,
  GeoFilePaths files = GeoFilePaths.none, Map<String, RuleAction> used = const {},
  Set<ListKind> kinds = const {ListKind.sites, ListKind.networks},
}) => showDialog<({String rule, ListKind kind})>(
  context: context,
  builder: (context) => _ListPicker(title: title, explain: explain, files: files, used: used, kinds: kinds),
);

/// The lists of the profile's files to add one from.
class _ListPicker extends StatefulWidget {
  const _ListPicker({
    required this.title, required this.explain, required this.files, required this.used, required this.kinds,
  });
  final String title;
  final RoutingExplainClient explain;
  final GeoFilePaths files;
  final Map<String, RuleAction> used;
  final Set<ListKind> kinds;
  @override
  State<_ListPicker> createState() => _ListPickerState();
}

class _ListPickerState extends State<_ListPicker> {
  final _search = TextEditingController();
  late final _request = LatestRequest<RoutingListsData>(settle: Duration.zero)..addListener(_onChanged);
  @override
  void initState() { super.initState(); _sync(notify: false); }
  @override
  void didUpdateWidget(_ListPicker oldWidget) { super.didUpdateWidget(oldWidget); _sync(notify: false); }
  @override
  void dispose() { _request..removeListener(_onChanged)..dispose(); _search.dispose(); super.dispose(); }
  void _onChanged() { if (mounted) setState(() {}); }

  void _sync({required bool notify}) {
    final client = widget.explain, files = widget.files, key = (client, client.cacheEpoch, files);
    if (client.peekLists(files) case final cached?) return _request.resolve(key, cached, notify: notify);
    _request.ask(key, () => client.routingLists(files), notify: notify);
  }

  @override
  Widget build(BuildContext context) {
    _sync(notify: false);
    final query = _search.text.trim().toLowerCase();
    final subtle = TextStyle(
      color: Theme.of(context).colorScheme.onSurfaceVariant,
    );
    final data = _request.value;
    final sections = <Widget>[];
    for (final (kind, raw, heading) in [
      (ListKind.sites, data?.sites, l10n.listSectionSites),
      (ListKind.networks, data?.networks, l10n.listSectionNetworks),
    ]) {
      if (raw == null || !widget.kinds.contains(kind)) continue;
      final items =
          [
                for (final item in raw)
                  if (item.count > 0)
                    (item: item, name: ruleLabelText(item.label)),
              ]
              .where(
                (entry) =>
                    query.isEmpty ||
                    entry.item.rule.toLowerCase().contains(query) ||
                    entry.name.toLowerCase().contains(query),
              )
              .toList()
            ..sort(
              (a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()),
            );
      if (items.isEmpty) continue;
      sections.add(
        Padding(
          padding: const EdgeInsets.fromLTRB(8, 10, 8, 2),
          child: Text(
            heading,
            style: elarniGroupStyle(context),
          ),
        ),
      );
      for (final entry in items) {
        final item = entry.item;
        sections.add(
          ListTile(
            key: ValueKey('routing-list-item:${item.rule}'),
            dense: true,
            title: Text(entry.name),
            subtitle: entry.name.toLowerCase() == item.code
                ? null
                : Text(item.rule),
            trailing: Text.rich(
              TextSpan(
                children: [
                  if (widget.used[item.rule] case final group?)
                    TextSpan(text: '${l10n.inGroup(actionName(group))}   '),
                  TextSpan(text: ruleListSize(kind, item.count)),
                ],
              ),
              style: subtle,
            ),
            onTap: () => Navigator.pop(context, (rule: item.rule, kind: kind)),
          ),
        );
      }
    }
    final read =
        data != null &&
        ((widget.kinds.contains(ListKind.sites) && data.sites != null) ||
            (widget.kinds.contains(ListKind.networks) && data.networks != null));
    return AlertDialog(
      constraints: const BoxConstraints(minWidth: 280, maxWidth: 508),
      title: Text(widget.title),
      content: SizedBox(
        width: 460,
        height: 460,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (read)
              TextField(
                key: const Key('routing-list-search'),
                controller: _search,
                autofocus: true,
                decoration: InputDecoration(
                  hintText: l10n.searchLists,
                  prefixIcon: const Icon(CupertinoIcons.search, size: 18),
                ),
                onChanged: (_) => setState(() {}),
              ),
            Expanded(
              child: _request.pending
                  ? Padding(padding: const EdgeInsets.only(top: 8), child: Text(l10n.checkReading, key: const Key('routing-list-reading'), style: subtle))
                  : _request.error != null
                  ? Padding(padding: const EdgeInsets.only(top: 8), child: Text(l10n.checkUnreadable, key: const Key('routing-list-error'), style: subtle))
                  : read
                  ? sections.isEmpty
                        ? Padding(
                            padding: const EdgeInsets.only(top: 8),
                            child: Text(
                              l10n.noMatchingLists,
                              key: const Key('routing-list-empty'),
                              style: subtle,
                            ),
                          )
                        : ListView(children: sections)
                  : Padding(padding: const EdgeInsets.only(top: 8), child: Text(l10n.listsNotRead)),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(l10n.cancel),
        ),
      ],
    );
  }
}

class _Box extends StatelessWidget {
  const _Box({super.key, required this.child});

  final Widget child;

  @override
  Widget build(BuildContext context) => Container(
    margin: const EdgeInsets.only(bottom: 10),
    padding: const EdgeInsets.fromLTRB(12, 10, 12, 10),
    decoration: BoxDecoration(
      color: Theme.of(context).colorScheme.surface,
      border: Border.all(color: Theme.of(context).colorScheme.outlineVariant),
      borderRadius: BorderRadius.circular(10),
    ),
    child: child,
  );
}

/// A rule as a chip: its name and what it holds, a mark when groups checked
/// earlier take some of it, and a button that removes it; without
/// [onRemove], a chip that [onTap] opens a menu for.
class RuleChip extends StatelessWidget {
  const RuleChip({
    super.key,
    required this.label,
    required this.onRemove,
    this.onTap,
    this.removeKey,
    this.detail,
    this.warn = false,
    this.selected = false,
    this.tooltip,
    this.overlap,
  });

  final String label;
  final String? detail;
  final bool warn, selected;
  final OverlapView? overlap;
  final String? tooltip;
  final VoidCallback? onTap;
  final VoidCallback? onRemove;
  final Key? removeKey;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final chip = Material(
      color: selected
          ? scheme.secondaryContainer
          : warn
          ? scheme.tertiaryContainer.withValues(alpha: 0.45)
          : scheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(
        side: BorderSide(
          color: selected
              ? scheme.primary
              : overlap != null
              ? statusToneColors(
                  context,
                  StatusTone.warning,
                ).$1.withValues(alpha: 0.45)
              : scheme.outlineVariant,
        ),
        borderRadius: BorderRadius.circular(6),
      ),
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(6),
        child: Container(
          height: 26,
          padding: const EdgeInsetsDirectional.fromSTEB(9, 0, 3, 0),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Flexible(
                child: Text.rich(
                  TextSpan(
                    text: label,
                    children: [
                      if (detail != null)
                        TextSpan(
                          text: ' · $detail',
                          style: TextStyle(color: scheme.onSurfaceVariant),
                        ),
                    ],
                  ),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              if (overlap != null) ...[
                const SizedBox(width: 6),
                OverlapBadge.view(overlap!),
              ],
              const SizedBox(width: 3),
              if (onRemove case final remove?)
                IconButton(
                  key: removeKey,
                  tooltip: l10n.removeRule(label),
                  iconSize: 13,
                  constraints: const BoxConstraints.tightFor(
                    width: 20,
                    height: 20,
                  ),
                  padding: EdgeInsets.zero,
                  style: IconButton.styleFrom(
                    tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                  ),
                  onPressed: remove,
                  icon: Icon(CupertinoIcons.xmark, color: scheme.outline),
                )
              else
                SizedBox(
                  width: 20,
                  height: 20,
                  child: onTap == null
                      ? null
                      : Icon(
                          CupertinoIcons.chevron_down,
                          size: 12,
                          color: scheme.outline,
                        ),
                ),
            ],
          ),
        ),
      ),
    );
    return tooltip == null || tooltip == label
        ? chip
        : Tooltip(
            message: tooltip,
            waitDuration: const Duration(milliseconds: 600),
            child: chip,
          );
  }
}

/// A side panel of the editor.
class EditorPanel extends StatelessWidget {
  const EditorPanel({super.key, required this.title, required this.children});

  final String title;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) => _Box(
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Semantics(
          header: true,
          child: Text(title, style: elarniSectionStyle(context)),
        ),
        const SizedBox(height: 8),
        ...children,
      ],
    ),
  );
}

/// Checks where a site or an address goes under the rules as edited.
class RuleCheckPanel extends StatefulWidget {
  const RuleCheckPanel({
    super.key, required this.explain, required this.profileJson, this.files = GeoFilePaths.none,
    this.systemDnsUnavailable = false,
    this.overview, this.labels = const {}, this.settle = const Duration(milliseconds: 150),
  });
  final bool systemDnsUnavailable;
  final RoutingExplainClient explain;
  final String profileJson;
  final GeoFilePaths files;
  final RoutingOverviewData? overview;
  final Map<(RuleField, String), RuleView> labels;
  final Duration settle;
  @override
  State<RuleCheckPanel> createState() => _RuleCheckPanelState();
}

class _RuleCheckPanelState extends State<RuleCheckPanel> {
  final _input = TextEditingController();
  late var _request = LatestRequest<RoutingCheckData>(settle: widget.settle)..addListener(_onChanged);
  @override
  void initState() { super.initState(); _sync(notify: false); }
  @override
  void didUpdateWidget(RuleCheckPanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.settle != oldWidget.settle) {
      _request..removeListener(_onChanged)..dispose();
      _request = LatestRequest<RoutingCheckData>(settle: widget.settle)..addListener(_onChanged);
    }
    _sync(notify: false);
  }
  @override
  void dispose() { _request..removeListener(_onChanged)..dispose(); _input.dispose(); super.dispose(); }
  void _onChanged() { if (mounted) setState(() {}); }

  void _sync({required bool notify}) {
    final target = _input.text.trim();
    if (target.isEmpty) return _request.clear(notify: notify);
    final client = widget.explain, profile = widget.profileJson, files = widget.files;
    final key = (client, client.cacheEpoch, profile, files, target);
    if (client.peekCheck(profile: profile, files: files, target: target) case final cached?) {
      return _request.resolve(key, cached, notify: notify);
    }
    _request.ask(key, () => client.routingCheck(profile: profile, files: files, target: target), notify: notify);
  }

  String _ruleName(String rule, {RuleAction? action, RuleField? field}) {
    if (_isLink(rule)) return managedListName(rule);
    final overview = widget.overview;
    final view =
        (overview == null
            ? null
            : findRuleView(overview, rule, action: action, field: field)) ??
        widget.labels[(field ?? RuleField.sites, rule)] ??
        widget.labels[(field == RuleField.ips ? RuleField.sites : RuleField.ips, rule)];
    return view == null ? rule : ruleViewName(view);
  }

  @override
  Widget build(BuildContext context) {
    _sync(notify: false);
    final subtle = TextStyle(
      color: Theme.of(context).colorScheme.onSurfaceVariant,
    );
    final text = _input.text.trim();
    final check = text.isEmpty ? null : _request.value;
    final action = check?.action;
    final field = check?.target == null
        ? null
        : check!.target!.isAddress
        ? RuleField.ips
        : RuleField.sites;
    String name(String rule, {RuleAction? group}) =>
        _ruleName(rule, action: group, field: field);
    Widget note(String label, {Key? key}) => Padding(
      padding: const EdgeInsets.only(top: 6),
      child: Text(label, key: key, style: subtle),
    );
    return EditorPanel(
      title: l10n.checkASite,
      children: [
        TextField(
          key: const Key('routing-check'),
          controller: _input,
          decoration: InputDecoration(hintText: l10n.checkHint),
          onChanged: (_) => setState(() => _sync(notify: false)),
        ),
        if (text.isNotEmpty && _request.pending)
          note(l10n.checkReading, key: const Key('routing-check-reading'))
        else if (text.isNotEmpty && _request.error != null)
          note(l10n.checkUnreadable, key: const Key('routing-check-unreadable'))
        else if (check != null && check.target != null && action != null) ...[
          const SizedBox(height: 8),
          Wrap(
            key: const Key('routing-check-result'),
            spacing: 6,
            runSpacing: 4,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              if (check.uncertain) Text(l10n.checkMayBe),
              RuleOutcome(action),
              Text(
                check.hit == null
                    ? l10n.checkNoRule
                    : l10n.checkBy(name(check.hit!.rule, group: check.hit!.action)),
              ),
            ],
          ),
          for (final also in check.alsoMatch)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(
                l10n.checkAlso(
                  name(also.rule, group: also.action),
                  actionName(also.action),
                  actionName(action),
                ),
                style: subtle,
              ),
            ),
          if (check.note case final noteKind?)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(
                noteKind == CheckNote.addressNext
                    ? l10n.checkAddressNext
                    : l10n.checkAddressFirst,
                style: subtle,
              ),
            ),
          if (check.unchecked.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(
                l10n.checkUnchecked(check.unchecked.map(name).join(', ')),
                style: subtle,
              ),
            ),
          if (check.dns case final dns?)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: Text(
                checkDnsText(dns, widget.overview?.dns, systemDnsUnavailable: widget.systemDnsUnavailable),
                key: const Key('routing-check-dns'),
                style: subtle,
              ),
            ),
        ] else if (text.isNotEmpty && check != null && check.target == null)
          note(l10n.checkInvalid)
        else if (text.isNotEmpty && check != null)
          note(l10n.checkUnreadable, key: const Key('routing-check-unreadable')),
      ],
    );
  }
}

/// A change Save makes: '+' added, '−' removed, '→' moved, '~' changed;
/// [revert] gives the profile with this change alone undone.
final class ChangeLine {
  const ChangeLine(this.sign, this.text, this.revert);

  final String sign, text;
  final Map<String, dynamic> Function() revert;

  @override
  String toString() => '$sign $text';
}

const _ruleKeys = {
  'BlockSites',
  'BlockIp',
  'DirectSites',
  'DirectIp',
  'ProxySites',
  'ProxyIp',
  'RouteOrder',
  'GlobalProxy',
  'ManagedSources',
};

/// The keys that name a profile's resolvers.
const _dnsKeys = {
  'RemoteDNSType',
  'RemoteDNSIP',
  'RemoteDNSDomain',
  'DomesticDNSType',
  'DomesticDNSIP',
  'DomesticDNSDomain',
  'DomesticDNSDomains',
  'DnsLookups',
};

String _settingLabel(String key) => switch (key) {
  'Name' => l10n.profileName,
  'RemoteDNSType' || 'RemoteDNSIP' || 'RemoteDNSDomain' => l10n.remoteDns,
  'DomesticDNSType' || 'DomesticDNSIP' || 'DomesticDNSDomain' => l10n.directDns,
  'DomesticDNSDomains' => l10n.domainsUsingDirectDns,
  'FakeDNS' => l10n.keepDomainIdentity,
  'DnsHosts' => l10n.staticDnsHosts,
  'DnsLookups' => l10n.routingDnsLookups,
  'DomainStrategy' => l10n.resolveDomainsForRouting,
  'UseChunkFiles' => l10n.reduceRoutingDataSize,
  'Geoipurl' || 'GeoipUrl' => l10n.geoipUrl,
  'Geositeurl' || 'GeositeUrl' => l10n.geositeUrl,
  _ => key,
};

/// The groups in the order [profile] checks them, as its RouteOrder names
/// them, else the decoder's default.
List<RuleAction> routeOrder(Map<String, dynamic> profile) {
  final names = '${profile['RouteOrder'] ?? ''}'.toLowerCase().split('-');
  if (names.length == 3 &&
      names.toSet().length == 3 &&
      names.every(RuleAction.values.map((action) => action.name).contains)) {
    return names.map(RuleAction.values.byName).toList();
  }
  return const [RuleAction.block, RuleAction.proxy, RuleAction.direct];
}

/// Default rule formatter for [describeChanges] when no labels map is supplied.
String _rawRuleName(String rule, {bool network = false}) => rule;

/// Where what no rule takes goes: true to the server; null when the decoder
/// would refuse the value.
bool? _proxyFallback(Map<String, dynamic> profile) =>
    switch (profile['GlobalProxy']) {
      null || true || 'true' => true,
      false || 'false' => false,
      _ => null,
    };

/// What saving [after] changes in [before], both as the editor saves a
/// profile, in words, each with how to undo it.
List<ChangeLine> describeChanges(
  Map<String, dynamic> before,
  Map<String, dynamic> after, [
  String Function(String rule, {bool network}) nameOf = _rawRuleName,
]) {
  final lines = <ChangeLine>[];
  // [after] with [edit] made to a copy of it.
  Map<String, dynamic> Function() undo(
    void Function(Map<String, dynamic>) edit,
  ) => () {
    final profile = Map<String, dynamic>.from(
      jsonDecode(jsonEncode(after)) as Map,
    );
    edit(profile);
    return profile;
  };
  // Puts [rule] back into [key] where [before] had it.
  void restore(Map<String, dynamic> profile, String key, String rule) {
    final rules = [...?profile[key] as List?];
    final at = (before[key] as List).indexOf(rule);
    rules.insert(at.clamp(0, rules.length), rule);
    profile[key] = rules;
  }

  void drop(Map<String, dynamic> profile, String key, String rule) {
    if (profile[key] case final List rules) {
      profile[key] = [...rules]..remove(rule);
    }
  }

  // Each rule in each list that holds it: one rule may be in several groups.
  List<({String rule, String key, RuleAction action, bool network})> placed(
    Map<String, dynamic> profile,
  ) => [
    for (final action in RuleAction.values)
      for (final network in [false, true])
        if (profile['${ruleKey(action)}${network ? 'Ip' : 'Sites'}']
            case final List rules)
          for (final rule in rules.toSet())
            if (rule is String)
              (
                rule: rule,
                key: '${ruleKey(action)}${network ? 'Ip' : 'Sites'}',
                action: action,
                network: network,
              ),
  ];
  final was = placed(before), now = placed(after);
  final wasSet = was.toSet(), nowSet = now.toSet();
  final added = [
    for (final item in now)
      if (!wasSet.contains(item)) item,
  ];
  final removed = [
    for (final item in was)
      if (!nowSet.contains(item)) item,
  ];
  // Index removed entries by rule text so move detection stays O(N) on large profiles.
  final removedByRule = <String, List<int>>{};
  for (final (index, item) in removed.indexed) {
    (removedByRule[item.rule] ??= []).add(index);
  }
  final matchedRemoved = List<bool>.filled(removed.length, false);
  for (final to in added) {
    // Taken out of one group and put into another: a move.
    int? matchIndex;
    if (removedByRule[to.rule] case final candidates?) {
      for (final index in candidates) {
        if (!matchedRemoved[index] && removed[index].action != to.action) {
          matchIndex = index;
          break;
        }
      }
    }
    if (matchIndex == null) {
      lines.add(
        ChangeLine(
          '+',
          l10n.changeAdded(
            nameOf(to.rule, network: to.network),
            actionName(to.action),
          ),
          undo((profile) => drop(profile, to.key, to.rule)),
        ),
      );
      continue;
    }
    matchedRemoved[matchIndex] = true;
    final from = removed[matchIndex];
    lines.add(
      ChangeLine(
        '→',
        l10n.changeMoved(
          nameOf(to.rule, network: to.network),
          actionName(from.action),
          actionName(to.action),
        ),
        undo((profile) {
          drop(profile, to.key, to.rule);
          restore(profile, from.key, from.rule);
        }),
      ),
    );
  }
  for (final (index, from) in removed.indexed) {
    if (matchedRemoved[index]) continue;
    lines.add(
      ChangeLine(
        '−',
        l10n.changeRemoved(
          nameOf(from.rule, network: from.network),
          actionName(from.action),
        ),
        undo((profile) => restore(profile, from.key, from.rule)),
      ),
    );
  }
  List<Map> sources(Map<String, dynamic> profile) => [
    if (profile['ManagedSources'] case final List items)
      for (final item in items)
        if (item is Map) item,
  ];
  String destination(Object? value) => switch (value) {
    'block' => actionName(RuleAction.block),
    'direct' => actionName(RuleAction.direct),
    'proxy' => actionName(RuleAction.proxy),
    _ => l10n.directDns,
  };
  final oldSources = {
    for (final item in sources(before)) '${item['id']}': item,
  };
  final newSources = {for (final item in sources(after)) '${item['id']}': item};
  // The downloaded lists of [profile] with [id]'s as [before] had it, or
  // without it when [before] had none.
  void putBack(Map<String, dynamic> profile, String id) {
    final current = sources(profile);
    final at = sources(before).indexWhere((item) => '${item['id']}' == id);
    final currentAt = current.indexWhere((item) => '${item['id']}' == id);
    final List<Map> items;
    if (at >= 0 && currentAt >= 0) {
      items = [...current];
      items[currentAt] = {...sources(before)[at]};
    } else {
      items = [
        for (final item in current)
          if ('${item['id']}' != id) item,
      ];
      if (at >= 0) {
        items.insert(at.clamp(0, items.length), {...sources(before)[at]});
      }
    }
    if (items.isEmpty && !before.containsKey('ManagedSources')) {
      profile.remove('ManagedSources');
    } else {
      profile['ManagedSources'] = items;
    }
    // Restore the reference too. Missing references are otherwise assigned
    // to the first scoped resolver when the editor reloads the profile.
    final previous = (before['DnsLookups'] as Map?)?['Resolvers'] as List?;
    final rows = (profile['DnsLookups'] as Map?)?['Resolvers'] as List?;
    if (previous == null || rows == null) return;
    final owner = previous.indexWhere((row) => (row['Lists'] as List?)?.contains(id) ?? false);
    if (owner < 0 || rows.any((row) => (row['Lists'] as List?)?.contains(id) ?? false)) return;
    final old = previous[owner] as Map;
    final others = [...?old['Lists'] as List?]..remove(id);
    // Exclude unchanged siblings first. The owner itself may have moved
    // and had its address or sites edited since the profile was opened.
    final scoped = rows.whereType<Map>().where((row) => row['Domains'] is List).toList();
    for (final sibling in previous.whereType<Map>()) {
      if (identical(sibling, old)) continue;
      final unchanged = scoped.where((row) =>
          row['Type'] == sibling['Type'] && row['IP'] == sibling['IP'] && row['Url'] == sibling['Url'] &&
          listEquals(row['Domains'] as List, sibling['Domains'] as List?) &&
          listEquals(row['Lists'] as List?, sibling['Lists'] as List?)).toList();
      if (unchanged.length == 1) scoped.remove(unchanged.single);
    }
    if (scoped.isEmpty) return;
    final matches = scoped.where((row) => row['Type'] == old['Type'] &&
        row['IP'] == old['IP'] && row['Url'] == old['Url']).toList();
    final possible = matches.isEmpty ? scoped : matches;
    final sameLists = possible.where((row) =>
        listEquals((row['Lists'] as List?) ?? const [], others)).toList();
    final candidates = sameLists.isEmpty ? possible : sameLists;
    final sameSites = candidates.where((row) =>
        listEquals(row['Domains'] as List, old['Domains'] as List)).toList();
    final owners = sameSites.isEmpty ? candidates : sameSites;
    final target = owner < rows.length && owners.contains(rows[owner]) ? rows[owner] as Map : owners.first;
    final lists = [...?target['Lists'] as List?];
    lists.insert((old['Lists'] as List).indexOf(id).clamp(0, lists.length), id);
    target['Lists'] = lists;
  }

  for (final MapEntry(key: id, value: source) in newSources.entries) {
    final old = oldSources[id];
    final host = _host('${source['url'] ?? ''}');
    final revert = undo((profile) => putBack(profile, id));
    if (old == null) {
      lines.add(
        ChangeLine(
          '+',
          l10n.changeAdded(host, destination(source['destination'])),
          revert,
        ),
      );
    } else if (old['destination'] != source['destination']) {
      lines.add(
        ChangeLine(
          '→',
          l10n.changeMoved(
            host,
            destination(old['destination']),
            destination(source['destination']),
          ),
          revert,
        ),
      );
    } else if (jsonEncode(old) != jsonEncode(source)) {
      lines.add(ChangeLine('~', l10n.changeSetting(host), revert));
    }
  }
  for (final MapEntry(key: id, value: source) in oldSources.entries) {
    if (!newSources.containsKey(id)) {
      lines.add(
        ChangeLine(
          '−',
          l10n.changeRemoved(
            _host('${source['url'] ?? ''}'),
            destination(source['destination']),
          ),
          undo((profile) => putBack(profile, id)),
        ),
      );
    }
  }
  final oldOrder = [
    for (final id in oldSources.keys)
      if (newSources.containsKey(id)) id,
  ];
  final newOrder = [
    for (final id in newSources.keys)
      if (oldSources.containsKey(id)) id,
  ];
  if ([
    for (var i = 0; i < oldOrder.length; i++) oldOrder[i] != newOrder[i],
  ].any((changed) => changed)) {
    lines.add(
      ChangeLine(
        '~',
        l10n.changeManagedOrder,
        undo((profile) {
          final current = sources(profile);
          final byId = {for (final item in current) '${item['id']}': item};
          final restored = [
            for (final id in oldOrder)
              if (byId[id] case final item?) item,
          ];
          var cursor = 0;
          final placed = <String>{};
          profile['ManagedSources'] = [
            for (final item in current)
              if (oldSources.containsKey('${item['id']}') &&
                  placed.add('${item['id']}') &&
                  cursor < restored.length)
                restored[cursor++]
              else
                item,
          ];
        }),
      ),
    );
  }
  // Sets [keys] of a copy of [after] as [before] has them.
  Map<String, dynamic> Function() reset(Iterable<String> keys) =>
      undo((profile) {
        for (final key in keys) {
          if (before.containsKey(key)) {
            profile[key] = jsonDecode(jsonEncode(before[key]));
          } else {
            profile.remove(key);
          }
        }
      });
  // All three groups, empty or not: the order is saved as it is shown.
  final to = routeOrder(after);
  if (routeOrder(before).join() != to.join()) {
    lines.add(
      ChangeLine(
        '~',
        l10n.changeOrder(to.map(actionName).join(' → ')),
        reset(['RouteOrder']),
      ),
    );
  }
  final beforeFallback = _proxyFallback(before);
  final afterFallback = _proxyFallback(after);
  if (beforeFallback != null &&
      afterFallback != null &&
      beforeFallback != afterFallback) {
    lines.add(
      ChangeLine(
        '~',
        l10n.changeFallback(
          afterFallback ? l10n.useProxy : l10n.connectDirectly,
        ),
        reset(['GlobalProxy']),
      ),
    );
  }
  // Settings changed, by their name: one name may cover several keys. With
  // DnsLookups the Remote and Domestic fields only repeat it for older
  // readers: the resolvers are one change, undone together.
  final listed =
      before.containsKey('DnsLookups') || after.containsKey('DnsLookups');
  final settings = <String, List<String>>{};
  for (final key in {...before.keys, ...after.keys}) {
    if (_ruleKeys.contains(key)) continue;
    if (jsonEncode(before[key]) != jsonEncode(after[key])) {
      final label = listed && _dnsKeys.contains(key)
          ? l10n.routingDnsLookups
          : _settingLabel(key);
      (settings[label] ??= []).add(key);
    }
  }
  if (listed && settings[l10n.routingDnsLookups] != null) {
    settings[l10n.routingDnsLookups] = _dnsKeys.toList();
  }
  for (final MapEntry(key: label, value: keys) in settings.entries) {
    lines.add(ChangeLine('~', l10n.changeSetting(label), reset(keys)));
  }
  return lines;
}

/// What Save will change, each with a button that undoes it.
class ChangesPanel extends StatelessWidget {
  const ChangesPanel({super.key, required this.changes, this.onUndo});

  final List<ChangeLine> changes;
  final ValueChanged<ChangeLine>? onUndo;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return EditorPanel(
      key: const Key('routing-changes'),
      title: l10n.routingChanges(changes.length),
      children: [
        for (final (index, change) in changes.indexed)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 1),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    '${change.sign} ${change.text}',
                    style: TextStyle(
                      color: switch (change.sign) {
                        '+' => scheme.primary,
                        '−' => scheme.error,
                        _ => scheme.onSurface,
                      },
                    ),
                  ),
                ),
                if (onUndo case final undo?)
                  IconButton(
                    key: ValueKey('routing-undo:$index'),
                    tooltip: l10n.undoChange,
                    iconSize: 15,
                    constraints: const BoxConstraints.tightFor(
                      width: 26,
                      height: 26,
                    ),
                    padding: EdgeInsets.zero,
                    style: IconButton.styleFrom(
                      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                    ),
                    onPressed: () => undo(change),
                    icon: Icon(
                      CupertinoIcons.arrow_uturn_left,
                      color: scheme.onSurfaceVariant,
                    ),
                  ),
              ],
            ),
          ),
      ],
    );
  }
}
