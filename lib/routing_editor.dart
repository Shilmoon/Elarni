import 'dart:convert';
import 'dart:math';

import 'package:flutter/cupertino.dart' show CupertinoIcons;
import 'package:flutter/material.dart';
import 'elarni_widgets.dart';
import 'latest_request.dart';
import 'routing_explain.dart';
import 'routing_overview.dart';
import 'routing_rule_text.dart';
import 'routing_rules_editor.dart';
import 'strings.dart';

/// Russian national zones and the other domains these services use (v2fly
/// domain-list-community); banks, Gosuslugi and marketplaces have no desktop apps to match.
const russianSitesPreset = <String>[
  'domain:ru',
  'domain:xn--p1ai',
  'domain:su',
  'domain:ozon.com',
  'domain:ozonusercontent.com',
  'domain:ozon.kz',
  'domain:wbstatic.net',
  'domain:wbcontent.net',
  'domain:wb.kz',
  'domain:paywb.com',
  'domain:yandex.net',
  'domain:yandex.com',
  'domain:yastatic.net',
  'domain:yastat.net',
  'domain:yandexcloud.net',
  'domain:yandex.cloud',
  'domain:ya.cc',
  'domain:yadi.sk',
  'domain:naydex.net',
  'domain:vk.com',
  'domain:vk.me',
  'domain:userapi.com',
  'domain:vkuser.net',
  'domain:vk-cdn.net',
  'domain:vkuseraudio.net',
  'domain:vkuservideo.net',
  'domain:vkuserlive.net',
  'domain:vkcache.com',
  'domain:mycdn.me',
  'domain:mvk.com',
  'domain:sberbank.com',
  'domain:tbank-online.com',
  'domain:tinkoff-group.com',
  'domain:tinkoffmobile.com',
  'domain:vtb.com',
  'domain:vtb-direct.com',
  'domain:alfa.me',
  'domain:alfabank.st',
];

/// The fields Custom DNS keeps of a profile's DNS section, as the domain's
/// `customDns` reads them (compiler.rs CUSTOM_DNS_FIELDS).
const customDnsFields = <String>[
  'RemoteDNSType',
  'RemoteDNSDomain',
  'RemoteDNSIP',
  'DomesticDNSType',
  'DomesticDNSDomain',
  'DomesticDNSIP',
  'DomesticDNSDomains',
  'DnsHosts',
  'FakeDNS',
];

/// What Custom DNS starts with: the app's default resolver.
const newCustomDns = <String, Object?>{
  'RemoteDNSType': 'DoU',
  'RemoteDNSIP': '1.1.1.1',
  'DomesticDNSType': 'DoU',
  'DomesticDNSIP': '1.1.1.1',
  'FakeDNS': 'false',
};

/// What the app asks an open editor before it leaves it.
final class RoutingEditorDraft {
  /// Whether Save would change the profile.
  bool dirty = false;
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
  });
  final String json;

  /// Settings > DNS's Custom DNS: the DNS section alone, under its own title
  /// and scope, with no geodata lists; Save gives only [customDnsFields].
  final bool customDns;

  /// App-lifetime explanation client backed by `elarni-domain`.
  final RoutingExplainClient explain;
  final Future<bool> Function(String)? onSave;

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

  @override
  State<RoutingEditor> createState() => _RoutingEditorState();
}

class _RoutingEditorState extends State<RoutingEditor> {
  late Map<String, dynamic> _profile;
  final _fields = <String, TextEditingController>{};
  late bool _explicitDNS;
  String? _error;
  bool _saving = false;
  final _pendingAdds = <void Function({bool notify})>{};
  late int _section;

  /// What the direct resolver's site field holds before it is added.
  final _dnsAdd = TextEditingController();
  late LatestRequest<RoutingOverviewData> _overview =
      LatestRequest<RoutingOverviewData>(settle: widget.overviewSettle)
        ..addListener(_onOverviewChanged);
  // Accumulated rule views from every successful overview, keyed by
  // (field, rule text) so identical text in site and IP fields stays distinct.
  final _labels = <(RuleField, String), RuleView>{};

  String _dnsName(String role) =>
      role == 'Remote' ? l10n.remoteDns : l10n.domesticDns;

  static const _lists = <String>[
    'DomesticDNSDomains',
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
    final profile = Map<String, dynamic>.from(jsonDecode(widget.json) as Map);
    for (final MapEntry(key: key, value: alias) in _geofiles.entries) {
      _geofileTexts[key] = '${profile[key] ?? profile[alias] ?? ''}';
      for (final name in [key, alias]) {
        if (profile.containsKey(name)) _geofileSaved[name] = profile[name];
      }
    }
    _load(profile);
    _baseline = _compose();
    _syncOverview(jsonEncode(_baseline), notify: false);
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
    }
    if (!identical(widget.explain, oldWidget.explain)) {
      _labels.clear();
      for (final cancel in _pendingAdds.toList()) { cancel(notify: false); }
    }
    _syncOverview(jsonEncode(_compose()), notify: false);
  }

  /// Shows [profile] in the fields: as it opened, or as an undo leaves it.
  void _load(Map<String, dynamic> profile) {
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
    for (final row in _hosts) {
      _removed.addAll([row.host, row.address]);
    }
    _hosts.clear();
    if (profile['DnsHosts'] case final Map hosts) {
      for (final MapEntry(:key, :value) in hosts.entries) {
        _hosts.add((
          host: TextEditingController(text: '$key'),
          address: TextEditingController(text: '$value'),
        ));
      }
    }
    _profile['FakeDNS'] ??= _profile['FakeDns'] ?? 'false';
    // As the native decoder does: geofiles are reduced unless the profile opts out.
    _profile['UseChunkFiles'] ??= 'true';
    _explicitDNS = _profile['DomesticDNSDomains'] is List;
    for (final key in <String>[
      'Name',
      'RemoteDNSDomain',
      'RemoteDNSIP',
      'DomesticDNSDomain',
      'DomesticDNSIP',
      ..._lists,
    ]) {
      var value = _profile[key];
      if (key == 'RemoteDNSIP' && (value == null || value == '')) {
        value = _profile['RemoteDNSIp'] ?? _profile['RemoteDns'];
      }
      if (key == 'DomesticDNSIP' && (value == null || value == '')) {
        value = _profile['DomesticDNSIp'] ?? _profile['DomesticDns'];
      }
      (_fields[key] ??= TextEditingController()).text = value is List
          ? value.join('\n')
          : value?.toString() ?? '';
    }
  }

  void _undo(ChangeLine change) => setState(() => _load(change.revert()));

  void _onOverviewChanged() {
    if (_overview.value case final value?) _rememberLabels(value);
    if (mounted) setState(() {});
  }

  void _rememberLabels(RoutingOverviewData overview) {
    for (final group in overview.groups) {
      for (final rule in group.rules) {
        _labels[(rule.field, rule.text)] = rule;
      }
    }
    for (final site in overview.dns.second?.sites ?? const <RuleView>[]) {
      _labels[(site.field, site.text)] = site;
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
  late final Map<String, dynamic> _baseline;

  @override
  void dispose() {
    _overview
      ..removeListener(_onOverviewChanged)
      ..dispose();
    _dnsAdd.dispose();
    for (final field in [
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

  /// The profile as Save writes it, before its checks.
  Map<String, dynamic> _compose() {
    final profile = Map<String, dynamic>.from(_profile);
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
    if (!_explicitDNS) profile.remove('DomesticDNSDomains');
    for (final alias in [
      'RemoteDNSIp',
      'RemoteDns',
      'DomesticDNSIp',
      'DomesticDns',
      'FakeDns',
    ]) {
      profile.remove(alias);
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
    // A profile without lists or hosts gets no empty ones.
    void edited(String key, Object value, {required bool empty}) {
      if ((!empty || profile.containsKey(key)) &&
          jsonEncode(value) != jsonEncode(profile[key]))
        profile[key] = value;
    }

    final sources = [
      for (final row in _sources) {...row.source, 'url': row.url.text.trim()},
    ];
    edited('ManagedSources', sources, empty: sources.isEmpty);
    final hosts = <String, String>{
      for (final row in _hosts) row.host.text.trim(): row.address.text.trim(),
    };
    edited('DnsHosts', hosts, empty: hosts.isEmpty);
    return profile;
  }

  Future<void> _save() async {
    if (_saving || _pendingAdds.isNotEmpty) return;
    final profile = _compose();
    for (final key in ['DirectIp', 'ProxyIp', 'BlockIp']) {
      if (!(profile[key] as List).cast<String>().every(validIpTarget)) {
        setState(() => _error = l10n.routingIpTargetsInvalid(key));
        return;
      }
    }
    for (final role in ['Remote', 'Domestic']) {
      final ip = _fields['${role}DNSIP']!.text.trim();
      final type = profile['${role}DNSType'];
      // DoH needs no bootstrap IP; any IP is a plain address, as the compiler reads it.
      final validIp = ip.isEmpty
          ? type == 'DoH'
          : RegExp(r'^[0-9A-Fa-f:.]+$').hasMatch(ip) && validIpTarget(ip);
      if (!validIp || !const ['DoH', 'DoU'].contains(type)) {
        setState(() => _error = l10n.routingDnsNeedsResolver(_dnsName(role)));
        return;
      }
      if (type == 'DoH') {
        final url = Uri.tryParse(_fields['${role}DNSDomain']!.text.trim());
        if (url == null ||
            url.scheme != 'https' ||
            url.host.isEmpty ||
            url.userInfo.isNotEmpty ||
            url.hasFragment) {
          setState(() => _error = l10n.routingDnsNeedsHttpsUrl(_dnsName(role)));
          return;
        }
      }
    }
    // As Android and iOS check them: a hostname once, ignoring case, and an
    // address the decoder reads as an IP.
    final hostnames = <String>{};
    for (final row in _hosts) {
      final host = row.host.text.trim(), address = row.address.text.trim();
      if (host.isEmpty ||
          !hostnames.add(host.toLowerCase()) ||
          !RegExp(r'^[0-9A-Fa-f:.]+$').hasMatch(address) ||
          !validIpTarget(address)) {
        setState(() => _error = l10n.dnsHostsInvalid);
        return;
      }
    }
    final content = jsonEncode(
      widget.customDns
          ? {
              for (final key in customDnsFields)
                if (profile[key] case final value?) key: value,
            }
          : profile,
    );
    final route = ModalRoute.of(context);
    setState(() => _saving = true);
    try {
      if (widget.onSave != null && !await widget.onSave!(content)) {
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

  /// The groups in the order the profile checks them.
  List<RuleAction> get _order => routeOrder(_profile);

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
    setState(() {
      final item = _sources.removeAt(index);
      _sources.insert(target, item);
    });
  }

  bool _addSource(String url, RuleAction action) {
    if (_sources.length >= _maxSources) return false;
    setState(() => _sources.add((source: {..._newSource(), 'destination': action.name}, url: TextEditingController(text: url))));
    return true;
  }

  PendingRuleAdd _submitRules(RuleAction action, List<String> items, bool Function() isInline) {
    final client = widget.explain, files = _draftFiles;
    var cancelled = false;
    late final void Function({bool notify}) cancel;
    void finish({bool notify = true}) {
      if (_pendingAdds.remove(cancel) && notify && mounted) setState(() {});
    }
    cancel = ({bool notify = true}) { cancelled = true; finish(notify: notify); };
    setState(() => _pendingAdds.add(cancel));
    final done = () async {
      try {
        final error = await classifyAndAddRules(
          explain: client, files: files, action: action, items: items, fields: _fields, onAddSource: _addSource,
          cancelled: () => cancelled || !mounted || !identical(widget.explain, client),
        );
        if (error != null && !cancelled && !isInline() && mounted) _error = error;
        return error;
      } finally { finish(); }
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
    onOrder: (order) => setState(
      () =>
          _profile['RouteOrder'] = order.map((action) => action.name).join('-'),
    ),
    // The decoder sends what no rule takes to the server unless told not to.
    proxyFallback: _profile['GlobalProxy'] == null || _enabled('GlobalProxy'),
    onFallback: (value) =>
        setState(() => _profile['GlobalProxy'] = value.toString()),
    sources: _sources,
    onAddSource: _addSource,
    onSource: (row, to) => setState(() {
      if (to == null) {
        _sources.remove(row);
        _removed.add(row.url);
      } else {
        row.source['destination'] = to.name;
      }
    }),
    explain: widget.explain,
    files: _draftFiles,
    describeSettle: widget.describeSettle ?? widget.overviewSettle,
    onSubmitRules: _submitRules,
    extras: {
      RuleAction.direct: MenuAnchor(
        menuChildren: [
          MenuItemButton(
            onPressed: () => _addSites('DirectSites', russianSitesPreset),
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

  /// The DNS tab: the resolvers in the order they are asked, each with
  /// where its own lookups go; the addresses answered without a lookup; and
  /// Fake DNS.
  Widget _dns(DnsView? dns, {required bool unreadable}) {
    final scheme = Theme.of(context).colorScheme;
    final subtle = TextStyle(color: scheme.onSurfaceVariant, fontSize: 12.5);
    RuleAction? route(ResolverRole role) {
      for (final item in dns?.resolvers ?? const <ResolverView>[]) {
        if (item.role == role) return item.route;
      }
      return null;
    }

    Widget resolver(
      int number,
      String role,
      ResolverRole resolverRole,
      String caption, {
      List<Widget> more = const [],
    }) {
      final type = _profile['${role}DNSType'];
      final doh = type == 'DoH';
      final goes = route(resolverRole);
      return Row(
        key: ValueKey('routing-dns:$role'),
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            width: 22,
            height: 22,
            margin: const EdgeInsets.only(top: 9),
            alignment: Alignment.center,
            decoration: BoxDecoration(
              color: scheme.surfaceContainerHighest,
              shape: BoxShape.circle,
            ),
            child: Text(
              '$number',
              style: const TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                ConstrainedBox(
                  constraints: const BoxConstraints(minHeight: 40),
                  child: Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: Wrap(
                      spacing: 8,
                      runSpacing: 4,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        Text(caption),
                        if (goes != null)
                          Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              Text(l10n.dnsLookupsGo, style: subtle),
                              const SizedBox(width: 6),
                              RuleOutcome(goes, compact: true),
                            ],
                          ),
                      ],
                    ),
                  ),
                ),
                Row(
                  children: [
                    SegmentSwitch<String?>(
                      keyPrefix: 'routing-dns-type:$role',
                      segments: [
                        (value: 'DoH', label: l10n.dnsTypeDoh),
                        (value: 'DoU', label: l10n.dnsTypeUdp),
                      ],
                      selected: type is String ? type : null,
                      onSelected: (value) =>
                          setState(() => _profile['${role}DNSType'] = value),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: doh
                          ? _field(
                              '${role}DNSDomain',
                              name: '$caption, ${l10n.httpsUrl}',
                              hint: l10n.httpsUrl,
                            )
                          : _field(
                              '${role}DNSIP',
                              name: '$caption, ${l10n.resolverIp}',
                              hint: l10n.resolverIp,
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
                          semanticLabel: '$caption, ${l10n.bootstrapIp}',
                          child: _field('${role}DNSIP'),
                        ),
                      ),
                    ),
                  ),
                ...more,
              ],
            ),
          ),
        ],
      );
    }

    final sites = _fields['DomesticDNSDomains']!.text
        .split(RegExp(r'[\r\n]+'))
        .map((line) => line.trim())
        .where((line) => line.isNotEmpty)
        .toSet()
        .toList();
    void writeSites(List<String> lines) =>
        _fields['DomesticDNSDomains']!.text = lines.join('\n');
    void addSites(String text) {
      final added = text.split(RegExp(r'\s+')).where((item) => item.isNotEmpty);
      writeSites([...sites, ...added.where((item) => !sites.contains(item))]);
      _dnsAdd.clear();
    }

    final explicit = [
      ElarniSwitchTile(
        key: const Key('routing-dns-explicit'),
        contentPadding: EdgeInsets.zero,
        title: ElarniHelpLabel(
          l10n.dnsOnlySomeSites,
          help: l10n.dnsOnlySomeSitesHelp,
        ),
        value: _explicitDNS,
        onChanged: (value) => setState(() => _explicitDNS = value),
      ),
      if (_explicitDNS) ...[
        if (sites.isNotEmpty)
          Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                for (final site in sites)
                  switch (_labels[(RuleField.sites, site)]) {
                    final view => RuleChip(
                      key: ValueKey('routing-dns-site:$site'),
                      label: view == null ? site : ruleViewLabel(view),
                      detail: view == null ? null : ruleViewSize(view),
                      tooltip: site,
                      onRemove: () => writeSites([...sites]..remove(site)),
                      removeKey: ValueKey('routing-dns-remove:$site'),
                    ),
                  },
              ],
            ),
          ),
        LayoutBuilder(
          builder: (context, constraints) {
            final field = _field(
              'DomesticDNSDomains:add',
              name: l10n.dnsAddSiteHint,
              controller: _dnsAdd,
              hint: l10n.dnsAddSiteHint,
              onSubmitted: addSites,
            );
            final add = ValueListenableBuilder<TextEditingValue>(
              valueListenable: _dnsAdd,
              builder: (context, value, child) => FilledButton.tonal(
                key: const Key('routing-dns-add'),
                onPressed: value.text.trim().isEmpty
                    ? null
                    : () => addSites(_dnsAdd.text),
                child: child,
              ),
              child: Text(l10n.addRule),
            );
            final list = OutlinedButton(
              key: const Key('routing-dns-add-list'),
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
            );
            // Custom DNS has no profile whose geodata files a list reads.
            if (widget.customDns) {
              return Row(
                children: [
                  Expanded(child: field),
                  const SizedBox(width: 8),
                  add,
                ],
              );
            }
            if (constraints.maxWidth >= 380) {
              return Row(
                children: [
                  Expanded(child: field),
                  const SizedBox(width: 8),
                  add,
                  const SizedBox(width: 8),
                  list,
                ],
              );
            }
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                field,
                const SizedBox(height: 8),
                Wrap(
                  alignment: WrapAlignment.end,
                  spacing: 8,
                  runSpacing: 6,
                  children: [add, list],
                ),
              ],
            );
          },
        ),
      ],
    ];
    final secondCaption = switch (dns?.second) {
      final second? => switch (second.answers) {
        SecondAnswers.fallback => l10n.routingDnsSecond,
        SecondAnswers.none => l10n.routingDnsNoSites,
        SecondAnswers.sites =>
          _explicitDNS || second.lists.isEmpty
              ? l10n.dnsAskedForSites
              : l10n.routingDnsFor(
                  second.lists.map(managedListName).join(', '),
                ),
      },
      null => l10n.directDns,
    };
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
            resolver(1, 'Remote', ResolverRole.remote, l10n.dnsAskedFirst),
            const Divider(height: 24),
            resolver(
              2,
              'Domestic',
              ResolverRole.domestic,
              secondCaption,
              more: explicit,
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
                          decoration: InputDecoration(hintText: l10n.hostname),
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
                      icon: Icon(CupertinoIcons.xmark, color: scheme.outline),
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
              value: _enabled('FakeDNS'),
              onChanged: (value) => setState(() {
                _profile.remove('FakeDns');
                _profile['FakeDNS'] = value.toString();
              }),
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
                : () => setState(
                    () => _sources.add((
                      source: _newSource(),
                      url: TextEditingController(),
                    )),
                  ),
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
                          onPressed: () => setState(() {
                            _sources.remove(row);
                            _removed.add(row.url);
                          }),
                          icon: Icon(
                            CupertinoIcons.xmark,
                            color: Theme.of(context).colorScheme.outline,
                          ),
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
                          onSelected: (value) =>
                              setState(() => row.source['destination'] = value),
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
                          onSelected: (value) =>
                              setState(() => row.source['matchMode'] = value),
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
    ]),
    builder: (context, _) => _page(context),
  );

  Widget _page(BuildContext context) {
    final draft = _compose();
    final profileJson = jsonEncode(draft);
    _syncOverview(profileJson, notify: false);
    final unreadable = _overview.error != null;
    final overview = unreadable ? null : _overview.value;
    final changes = describeChanges(_baseline, draft, _ruleNameOf);
    // What Save would write, whether or not the change list names it.
    widget.draft?.dirty = changes.isNotEmpty || !_sameJson(draft, _baseline) || _pendingAdds.isNotEmpty;
    final side = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (!widget.customDns)
          RuleCheckPanel(
          key: const Key('routing-check-panel'),
          explain: widget.explain,
          profileJson: profileJson,
          files: _draftFiles,
          overview: overview,
          labels: _labels,
          settle: widget.checkSettle ?? widget.overviewSettle,
        ),
        ChangesPanel(changes: changes, onUndo: _undo),
      ],
    );
    final content = KeyedSubtree(
      key: ValueKey('routing-section:$_section'),
      child: switch (widget.customDns ? 1 : _section) {
        0 => _rules(overview, unreadable: unreadable),
        1 => _dns(overview?.dns, unreadable: unreadable),
        _ => _advanced(),
      },
    );
    return Column(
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
                onPressed: _saving || _pendingAdds.isNotEmpty ? null : _save,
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
            onSelected: (index) => setState(() => _section = index),
          ),
        ),
        if (_error != null)
          Padding(
            padding: const EdgeInsets.only(top: 12),
            child: Semantics(
              liveRegion: true,
              child: Text(
                _error!,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            ),
          ),
        const SizedBox(height: 12),
        // The name, Save and the tabs stay in view; the section scrolls, and
        // beside a wide one the check and the changes scroll on their own.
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
