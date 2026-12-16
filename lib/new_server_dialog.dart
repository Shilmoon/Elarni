import 'package:flutter/material.dart';

import 'strings.dart';

/// What New server's Add was refused for: the [field] to fix (a form field's
/// name, "server" or "config"), or a [message] for the whole form.
typedef NewServerProblem = ({String? field, String? message});

/// New server: a server typed field by field, or under Advanced as one link
/// or Xray configuration. Nothing is downloaded. [onSubmit] answers null once
/// the server is added; otherwise the dialog keeps the draft with the reason.
class NewServerDialog extends StatefulWidget {
  const NewServerDialog({required this.onSubmit, super.key});

  final Future<NewServerProblem?> Function({
    Map<String, Object?>? fields,
    String? text,
  })
  onSubmit;

  @override
  State<NewServerDialog> createState() => _NewServerDialogState();
}

/// Ciphers as the core offers them for Shadowsocks.
const newServerCiphers = [
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
  'aes-128-gcm',
  'aes-256-gcm',
  'chacha20-ietf-poly1305',
  'xchacha20-ietf-poly1305',
];

const _protocolOptions = [
  ('vless', 'VLESS'), ('vmess', 'VMess'), ('trojan', 'Trojan'), ('shadowsocks', 'Shadowsocks'),
  ('socks', 'SOCKS5'), ('http', 'HTTP'), ('https', 'HTTPS'),
];
const _transportOptions = [('tcp', 'TCP'), ('ws', 'WebSocket'), ('grpc', 'gRPC')];

/// Protocols offered by New server, in form order.
List<String> get newServerProtocols => [for (final (id, _) in _protocolOptions) id];

/// Transports offered for stream protocols, in form order.
List<String> get newServerTransports => [for (final (id, _) in _transportOptions) id];

/// Allowed transport security modes for [protocol].
List<String> newServerSecurities(String protocol) => switch (protocol) {
  'vless' => const ['none', 'tls', 'reality'],
  'vmess' => const ['none', 'tls'],
  'trojan' => const ['tls'],
  _ => const [],
};

/// Allowed flow values for [protocol].
List<String> newServerFlows(String protocol) =>
    protocol == 'vless' ? const ['', 'xtls-rprx-vision'] : const [];

/// The form as the core reads it: only the fields of the chosen protocol.
Map<String, Object?> buildNewServerFields(Map<String, String> draft) {
  String value(String field) => draft[field] ?? '';
  final protocol = value('protocol');
  final transport = value('transport');
  final security = value('security');
  final flow = value('flow');
  final stream = newServerSecurities(protocol).isNotEmpty;
  return {
    'protocol': protocol,
    'name': value('name').trim(),
    'host': value('host').trim(),
    // An unreadable port is 0, which the core names as the field to fix.
    'port': int.tryParse(value('port').trim()) ?? 0,
    if (const {'socks', 'http', 'https'}.contains(protocol)) ...{
      'username': value('username'),
      'password': value('password'),
    },
    if (const {'trojan', 'shadowsocks'}.contains(protocol))
      'password': value('password'),
    if (protocol == 'shadowsocks') 'method': value('method'),
    if (const {'vless', 'vmess'}.contains(protocol)) 'id': value('id').trim(),
    if (protocol == 'vless' && flow.isNotEmpty) 'flow': flow,
    if (stream) ...{
      'transport': transport,
      if (transport == 'ws') ...{
        'path': value('path').trim(),
        'hostHeader': value('hostHeader').trim(),
      },
      if (transport == 'grpc') 'serviceName': value('serviceName').trim(),
      'security': security,
      if (security != 'none') ...{
        'sni': value('sni').trim(),
        'fingerprint': value('fingerprint').trim(),
      },
      if (security == 'reality') ...{
        'publicKey': value('publicKey').trim(),
        'shortId': value('shortId').trim(),
      },
    },
  };
}

class _NewServerDialogState extends State<NewServerDialog> {
  final _text = {
    for (final field in const [
      'name',
      'host',
      'port',
      'username',
      'password',
      'id',
      'path',
      'hostHeader',
      'serviceName',
      'sni',
      'fingerprint',
      'publicKey',
      'shortId',
      'config',
    ])
      field: TextEditingController(),
  };
  var _protocol = 'vless';
  var _method = newServerCiphers.first;
  var _flow = '';
  var _transport = 'tcp';
  var _security = 'tls';
  var _advanced = false;
  String? _field, _message;
  bool _pending = false;

  @override
  void dispose() {
    // A typed password or key is not kept once the dialog closes.
    for (final controller in _text.values) {
      controller
        ..clear()
        ..dispose();
    }
    super.dispose();
  }

  List<String> get _securities => newServerSecurities(_protocol);

  /// The form as the core reads it: only the fields of the chosen protocol.
  Map<String, Object?> _fields() => buildNewServerFields({
    for (final MapEntry(:key, :value) in _text.entries) key: value.text,
    'protocol': _protocol,
    'method': _method,
    'flow': _flow,
    'transport': _transport,
    'security': _security,
  });

  Future<void> _submit() async {
    if (_pending) return;
    setState(() {
      _pending = true;
      _field = _message = null;
    });
    final problem = _advanced
        ? await widget.onSubmit(text: _text['config']!.text)
        : await widget.onSubmit(fields: _fields());
    if (!mounted) return;
    if (problem == null) {
      Navigator.pop(context);
      return;
    }
    setState(() {
      _pending = false;
      _field = problem.field;
      _message = switch (problem.field) {
        'server' => l10n.serverNotUsable,
        _ => problem.message,
      };
    });
  }

  void _edited(String field) => setState(() {
    if (_field == field || _field == 'server') _field = null;
    _message = null;
  });

  String? _error(String field) {
    if (_field != field) return null;
    if (field == 'config') return l10n.serverConfigInvalid;
    if (field == 'port') return l10n.serverPortInvalid;
    final text = _text[field]?.text.trim();
    return text != null && text.isEmpty
        ? l10n.serverFieldRequired
        : l10n.serverFieldInvalid;
  }

  Widget _input(
    String field,
    String label, {
    bool secret = false,
    TextInputType? keyboard,
    int maxLines = 1,
  }) => Padding(
    padding: const EdgeInsets.only(top: 12),
    child: TextField(
      key: Key('new-server-$field'),
      controller: _text[field],
      readOnly: _pending,
      obscureText: secret,
      keyboardType: keyboard,
      minLines: maxLines == 1 ? null : 4,
      maxLines: maxLines,
      autocorrect: false,
      enableSuggestions: false,
      smartDashesType: SmartDashesType.disabled,
      smartQuotesType: SmartQuotesType.disabled,
      onChanged: (_) => _edited(field),
      decoration: InputDecoration(
        labelText: label,
        errorText: _error(field),
        errorMaxLines: 3,
      ),
    ),
  );

  Widget _choice(
    String field,
    String label,
    String value,
    List<(String, String)> options,
    ValueChanged<String> changed,
  ) => Padding(
    padding: const EdgeInsets.only(top: 12),
    child: DropdownButtonFormField<String>(
      key: Key('new-server-$field'),
      initialValue: value,
      isExpanded: true,
      decoration: InputDecoration(
        labelText: label,
        errorText: _error(field),
      ),
      items: [
        for (final (value, text) in options)
          DropdownMenuItem(value: value, child: Text(text)),
      ],
      onChanged: _pending
          ? null
          : (value) {
              if (value == null) return;
              changed(value);
              _edited(field);
            },
    ),
  );

  List<Widget> _form() => [
    _input('name', l10n.serverName),
    _choice('protocol', l10n.serverProtocol, _protocol, _protocolOptions, (
      value,
    ) {
      _protocol = value;
      if (!_securities.contains(_security)) {
        _security = _securities.firstOrNull ?? 'none';
      }
    }),
    Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Expanded(
          flex: 3,
          child: _input('host', l10n.serverHost, keyboard: TextInputType.url),
        ),
        const SizedBox(width: 12),
        Expanded(
          child: _input('port', l10n.serverPort, keyboard: TextInputType.number),
        ),
      ],
    ),
    if (const {'socks', 'http', 'https'}.contains(_protocol)) ...[
      _input('username', l10n.serverUsername),
      _input('password', l10n.serverPassword, secret: true),
    ],
    if (_protocol == 'shadowsocks')
      _choice('method', l10n.serverCipher, _method, [
        for (final cipher in newServerCiphers) (cipher, cipher),
      ], (value) => _method = value),
    if (const {'trojan', 'shadowsocks'}.contains(_protocol))
      _input('password', l10n.serverPassword, secret: true),
    if (const {'vless', 'vmess'}.contains(_protocol))
      _input('id', l10n.serverUuid, secret: true),
    if (_protocol == 'vless')
      _choice('flow', l10n.serverFlow, _flow, [
        for (final flow in newServerFlows(_protocol))
          (flow, flow.isEmpty ? l10n.serverNone : flow),
      ], (value) => _flow = value),
    if (_securities.isNotEmpty) ...[
      _choice(
        'transport',
        l10n.serverTransport,
        _transport,
        _transportOptions,
        (value) => _transport = value,
      ),
      if (_transport == 'ws') ...[
        _input('path', l10n.serverPath),
        _input('hostHeader', l10n.serverHostHeader),
      ],
      if (_transport == 'grpc') _input('serviceName', l10n.serverServiceName),
      _choice('security', l10n.serverSecurity, _security, [
        for (final security in _securities)
          (
            security,
            switch (security) {
              'tls' => 'TLS',
              'reality' => 'REALITY',
              _ => l10n.serverNone,
            },
          ),
      ], (value) => _security = value),
      if (_security != 'none') ...[
        _input('sni', l10n.serverSni),
        _input('fingerprint', l10n.serverFingerprint),
      ],
      if (_security == 'reality') ...[
        _input('publicKey', l10n.serverPublicKey, secret: true),
        _input('shortId', l10n.serverShortId),
      ],
    ],
  ];

  @override
  Widget build(BuildContext context) => PopScope(
    canPop: !_pending,
    child: AlertDialog(
      title: Text(l10n.newServer),
      content: SizedBox(
        width: 480,
        child: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(l10n.newServerHelp),
              const SizedBox(height: 12),
              SegmentedButton<bool>(
                key: const Key('new-server-mode'),
                segments: [
                  ButtonSegment(value: false, label: Text(l10n.serverFormFields)),
                  ButtonSegment(value: true, label: Text(l10n.serverFormAdvanced)),
                ],
                selected: {_advanced},
                onSelectionChanged: _pending
                    ? null
                    : (value) => setState(() {
                        _advanced = value.single;
                        _field = _message = null;
                      }),
              ),
              if (_advanced)
                _input('config', l10n.serverConfigLabel, maxLines: 8)
              else
                ..._form(),
              if (_message case final message?)
                Padding(
                  padding: const EdgeInsets.only(top: 12),
                  child: Text(
                    message,
                    key: const Key('new-server-error'),
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          key: const Key('new-server-cancel'),
          onPressed: _pending ? null : () => Navigator.pop(context),
          child: Text(l10n.cancel),
        ),
        FilledButton(
          key: const Key('new-server-add'),
          onPressed: _pending ? null : _submit,
          child: Text(
            _pending ? l10n.importingEllipsis : l10n.addSubscriptionAction,
          ),
        ),
      ],
    ),
  );
}
