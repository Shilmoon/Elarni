import 'package:country_flags/country_flags.dart';
import 'package:flutter/cupertino.dart';
import 'package:flutter/material.dart';
import 'package:l10n_countries/l10n_countries.dart';

import 'strings.dart';
import 'tunnel_channel.dart' show ParsedServerLocation, SubscriptionNode;

/// A provider's location label, not a measured or geolocated server position.
final class ServerLocation {
  const ServerLocation(this.code, this._englishName);

  final String code;
  final String _englishName;

  /// The country in the interface language.
  String get name => appLocale.languageCode == 'ru'
      ? _russianNames[code] ?? _englishName
      : _englishName;

  static final Map<String, ServerLocation> _locations = {
    for (final entry in EnCountriesL10N().map.entries)
      if (entry.key.length == 3)
        if (FlagCode.fromCountryCode(entry.key) case final String code)
          if (code.length == 2)
            code.toUpperCase(): ServerLocation(code.toUpperCase(), entry.value),
    'EU': const ServerLocation('EU', 'European Union'),
  };
  static final Map<String, String> _russianNames = {
    for (final entry in RuCountriesL10N().map.entries)
      if (entry.key.length == 3)
        if (FlagCode.fromCountryCode(entry.key) case final String code)
          if (code.length == 2) code.toUpperCase(): entry.value,
    'EU': 'Европейский союз',
  };

  /// Clears cached locations (for tests verifying fresh parses or overrides).
  @visibleForTesting
  static void clearCache() => ParsedServerLocation.clearCache();

  /// An ISO country code, such as the exit country a trace reports.
  static ServerLocation? fromCode(String code) => _locations[code];

  /// Resolves [node]'s country from its domain-parsed snapshot metadata or the
  /// cached domain parse for its name.
  static ServerLocation? of(SubscriptionNode node) {
    final code = (node.location ?? ParsedServerLocation.lookup(node.name))?.code;
    return code == null ? null : _locations[code];
  }

  /// Resolves [node]'s display name from its domain-parsed snapshot metadata or
  /// the cached domain parse for its name.
  static String displayNameOf(SubscriptionNode node) {
    final parsed = node.location ?? ParsedServerLocation.lookup(node.name);
    return parsed == null ? node.name : _formatDisplayName(node.name, parsed);
  }

  /// Whether [node] carries a Russian label (including a chain's entry hop).
  static bool isRussianEntry(SubscriptionNode node) =>
      node.location?.russianEntry ??
      ParsedServerLocation.lookup(node.name)?.russianEntry ??
      false;

  static String _formatDisplayName(String name, ParsedServerLocation parsed) {
    if (parsed.displayName case final label?) return label;
    if (parsed.code case final code?) return _locations[code]?.name ?? name;
    return name;
  }
}

class LocationFlag extends StatelessWidget {
  const LocationFlag({required this.location, super.key});
  final ServerLocation? location;

  @override
  Widget build(BuildContext context) => ExcludeSemantics(
    child: SizedBox(
      width: 30,
      height: 22,
      child: location == null
          ? Icon(
              CupertinoIcons.globe,
              size: 24,
              color: Theme.of(context).colorScheme.onSurfaceVariant,
            )
          : switch (location!.code) {
              // The flag package files the EU flag under the euro.
              'EU' => CountryFlag.fromCurrencyCode('EUR', theme: _theme),
              final code => CountryFlag.fromCountryCode(code, theme: _theme),
            },
    ),
  );

  static const _theme = ImageTheme(
    width: 30,
    height: 22,
    shape: RoundedRectangle(3),
  );
}
