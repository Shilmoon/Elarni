import 'dart:convert';

import 'desktop_catalog.dart';
import 'platform_services.dart';

/// What the user shares from the catalog: a server, its config, a
/// subscription, or the links of a local group.
final class DesktopSharing {
  const DesktopSharing(this.catalog, this.native);

  final DesktopCatalog catalog;
  final DesktopRequest native;

  Future<CatalogMap> shareClient(CatalogMap args) =>
      _client(args, nodeConfig: false);

  // Showing a server's config is subject to the same provider limits as sharing it.
  Future<CatalogMap> nodeConfig(CatalogMap args) =>
      _client(args, nodeConfig: true);

  Future<CatalogMap> _client(
    CatalogMap args, {
    required bool nodeConfig,
  }) async {
    final id = args['id']! as String;
    final subscription = !nodeConfig && args['subscription'] == true;
    final source = subscription
        ? catalog.source(id)
        : catalog.sources.firstWhere(
            (source) =>
                catalogList(source['nodes']).any((node) => node['id'] == id),
            orElse: () => throw desktopError('not_found'),
          );
    final sourceSummary = DesktopCatalog.sharingSourceSummary(source);
    String text;
    if (subscription) {
      final eligibility = catalog.sharingEligibility({
        'action': 'shareSubscription',
        'source': sourceSummary,
      });
      if (eligibility['allowed'] != true) {
        throw desktopError(eligibility['reason']! as String);
      }
      text = (source['shareLink'] ?? source['url'])! as String;
    } else {
      final node = catalog.node(id);
      final eligibility = catalog.sharingEligibility({
        'action': nodeConfig ? 'nodeConfig' : 'shareNode',
        'source': sourceSummary,
        'node': DesktopCatalog.sharingNodeSummary(node),
        if (nodeConfig) 'formatFirst': false,
      });
      if (eligibility['allowed'] != true) {
        throw desktopError(eligibility['reason']! as String);
      }
      if (nodeConfig) {
        return {'config': node['config']};
      }
      if (node['format'] == 'telegram') {
        text = catalogMap(node['config'])['url']! as String;
      } else {
        text = jsonEncode({
          ...catalogMap(node['config']),
          'remarks': node['manualName'] ?? node['name'],
        });
      }
    }
    return {
      'text': text,
      ...await native('clientQR', {'text': text}),
    };
  }

  // A local group has no subscription link; its servers are shared as
  // their links, one per line in group order, as macOS, iOS and Android do.
  Future<CatalogMap> shareLinks(CatalogMap args) async {
    final ids = args['nodeIds'];
    if (ids is! List || ids.any((id) => id is! String))
      throw desktopError('invalid_request');
    final source = catalog.source(args['subscriptionId']! as String);
    final nodes = [
      for (final node in catalogList(source['nodes']))
        if (ids.contains(node['id'])) node,
    ];
    final eligibility = catalog.sharingEligibility({
      'action': 'shareLinks',
      'source': DesktopCatalog.sharingSourceSummary(source),
      'nodes': [
        for (final node in nodes) DesktopCatalog.sharingNodeSummary(node),
      ],
      'checkLinkable': true,
    });
    final refusedNodeId = eligibility['nodeId'] as String?;
    final refusedReason = eligibility['reason'] as String?;
    if (eligibility['allowed'] != true && refusedNodeId == null) {
      throw desktopError(refusedReason!);
    }
    final links = <String>[];
    for (final node in nodes) {
      if (refusedNodeId != null && node['id'] == refusedNodeId) {
        if (refusedReason == 'no_share_link') {
          final name = eligibility['nodeName'] as String? ?? '';
          // The window words this in its language, with the name it is given.
          throw PlatformException(
            code: 'no_share_link',
            message: '$name has no share link. Share it from its own page.',
            details: name,
          );
        }
        throw desktopError(refusedReason!);
      }
      if (node['format'] == 'telegram') {
        links.add(catalogMap(node['config'])['url']! as String);
        continue;
      }
      final name = (node['manualName'] ?? node['name'])! as String;
      // The window words this in its language, with the name it is given.
      final none = PlatformException(
        code: 'no_share_link',
        message: '$name has no share link. Share it from its own page.',
        details: name,
      );
      final outbounds = catalogList(catalogMap(node['config'])['outbounds']);
      final CatalogMap converted;
      try {
        converted = await native('convertXrayJsonToShareLinks', {
          // The link takes its name from the outbound tag.
          'xrayJson': jsonEncode({
            'outbounds': [
              {...outbounds.single, 'tag': name},
            ],
          }),
        });
      } on PlatformException catch (error) {
        // The core's refusal of a protocol it writes no link for, such as
        // WireGuard or HTTP, reads as operation_failed.
        if (error.code != 'operation_failed') rethrow;
        throw none;
      }
      final text = converted['links'];
      // An outbound whose link would lose settings comes back as the JSON
      // it was given.
      if (text is! String || text.isEmpty || text.startsWith('{')) throw none;
      links.add(text);
    }
    return {'text': links.join('\n')};
  }
}
