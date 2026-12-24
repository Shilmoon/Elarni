import 'package:flutter/cupertino.dart' show CupertinoIcons;
import 'package:flutter/material.dart';

import 'elarni_widgets.dart';
import 'import_question.dart';
import 'strings.dart';

/// Asks before a link adds something; pops true for Add.
class ImportQuestionDialog extends StatelessWidget {
  const ImportQuestionDialog(this.question, {super.key});

  final ImportQuestion question;

  @override
  Widget build(BuildContext context) {
    final (
      title,
      addresses,
      more,
      detail,
      routing,
      action,
    ) = switch (question) {
      SubscriptionQuestion(:final address) => (
        l10n.addSubscriptionQuestion,
        [address],
        0,
        null,
        null,
        l10n.addSubscriptionAction,
      ),
      ServersQuestion(
        :final count,
        :final addresses,
        :final more,
        :final detail,
        :final routing,
      ) =>
        (
          count == 1 ? l10n.addServerQuestion : l10n.addServersQuestion(count),
          addresses,
          more,
          detail,
          routing == null
              ? null
              : [l10n.routingProfile, ?routing.name].join(' · '),
          l10n.addSubscriptionAction,
        ),
      RoutingQuestion(:final name) => (
        l10n.importRoutingQuestion,
        [if (name != null) (text: name, network: null, looksLike: null)],
        0,
        null,
        null,
        l10n.importAction,
      ),
      RoutingOffQuestion() => (
        l10n.turnOffRoutingQuestion,
        const <ImportAddress>[],
        0,
        null,
        null,
        l10n.turnOffAction,
      ),
    };
    final secondary = TextStyle(
      color: Theme.of(context).colorScheme.onSurfaceVariant,
    );
    final looksLike = [
      for (final address in addresses) ?address.looksLike,
    ].firstOrNull;
    return AlertDialog(
      constraints: const BoxConstraints(minWidth: 280, maxWidth: 480),
      title: Text(title),
      // Only the text scrolls; the buttons stay in view.
      scrollable: true,
      // Without a routing profile's name nothing is below the title.
      content: addresses.isEmpty
          ? null
          : Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                for (final address in addresses) ...[
                  Text(address.text, style: elarniSectionStyle(context)),
                  if (address.network case final network?) ...[
                    const SizedBox(height: 2),
                    Text(network, style: secondary),
                  ],
                ],
                for (final line in [
                  ?detail,
                  if (more > 0) l10n.overlapMore(more),
                  ?routing,
                ]) ...[const SizedBox(height: 2), Text(line, style: secondary)],
                if (looksLike != null) ...[
                  const SizedBox(height: 12),
                  DetailNotice(
                    icon: CupertinoIcons.exclamationmark_triangle,
                    title: l10n.lookalikeAddress,
                    body: l10n.looksLikeAddress(looksLike),
                    warning: true,
                  ),
                ],
              ],
            ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context, false),
          child: Text(l10n.cancel),
        ),
        FilledButton(
          onPressed: () => Navigator.pop(context, true),
          child: Text(action),
        ),
      ],
    );
  }
}
