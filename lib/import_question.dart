/// A host as elarni-domain's importQuestion names it. [text] is the line that
/// names it, always shown whole; [network] is the network form (xn--) of a
/// name in another alphabet; [looksLike] is set when the name mixes alphabets
/// and [text] is its network form.
typedef ImportAddress = ({String text, String? network, String? looksLike});

/// What a link adds and from which address, as elarni-domain's importQuestion
/// decided it for every platform. The apps only show it.
sealed class ImportQuestion {
  const ImportQuestion();

  /// The question in the domain's [reply]; anything else is refused, so that
  /// no import is asked about in words that do not fit it.
  factory ImportQuestion.decode(Map<String, Object?> reply) {
    ImportAddress address(Object? value) {
      final fields = value! as Map<Object?, Object?>;
      return (
        text: fields['text']! as String,
        network: fields['network'] as String?,
        looksLike: fields['looksLike'] as String?,
      );
    }

    List<ImportAddress> addresses() => [
      for (final value in reply['addresses']! as List<Object?>) address(value),
    ];
    return switch (reply['kind']) {
      'subscription' => SubscriptionQuestion(addresses().single),
      'servers' => ServersQuestion(
        count: reply['count']! as int,
        addresses: addresses(),
        more: reply['more']! as int,
        detail: reply['detail'] as String?,
        routing: switch (reply['routing']) {
          null => null,
          final value => RoutingQuestion(
            (value as Map<Object?, Object?>)['name'] as String?,
          ),
        },
      ),
      'routing' => RoutingQuestion(reply['name'] as String?),
      'routingOff' => const RoutingOffQuestion(),
      _ => throw const FormatException('Unknown import question.'),
    };
  }
}

final class SubscriptionQuestion extends ImportQuestion {
  const SubscriptionQuestion(this.address);
  final ImportAddress address;
}

/// [count] servers at [addresses] and [more] others; [detail] is the protocol
/// and the name of a single one, and [routing] comes with them.
final class ServersQuestion extends ImportQuestion {
  const ServersQuestion({
    required this.count,
    required this.addresses,
    required this.more,
    this.detail,
    this.routing,
  });
  final int count;
  final List<ImportAddress> addresses;
  final int more;
  final String? detail;
  final RoutingQuestion? routing;
}

final class RoutingQuestion extends ImportQuestion {
  const RoutingQuestion(this.name);
  final String? name;
}

/// The link turns the routing profile off.
final class RoutingOffQuestion extends ImportQuestion {
  const RoutingOffQuestion();
}
