import 'dart:io';

import 'package:country_flags/country_flags.dart';
import 'package:elarni/country_names.dart';
import 'package:elarni/strings.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:l10n_countries/l10n_countries.dart';

void main() {
  tearDown(() => appLocale = const Locale('en'));

  // The names are kept in Dart, beside the ARB files: a language the app
  // adds needs its own column there.
  test('country names cover every language the app speaks', () {
    expect(
      AppLocalizations.supportedLocales.map((locale) => locale.languageCode),
      unorderedEquals(['en', 'ru']),
    );
  });

  test('every country the locale data knows has a name in each language', () {
    final codes = {
      for (final key in EnCountriesL10N().map.keys)
        if (key.length == 3)
          if (FlagCode.fromCountryCode(key) case final String code
              when code.length == 2)
            code.toUpperCase(),
    };
    expect(codes.length, greaterThan(240));
    final cyrillic = RegExp('[а-яё]', caseSensitive: false);
    final missing = <String>[];
    for (final (language, written) in [('en', false), ('ru', true)]) {
      appLocale = Locale(language);
      for (final code in codes) {
        final name = countryName(code);
        if (name == null ||
            name.trim().isEmpty ||
            cyrillic.hasMatch(name) != written) {
          missing.add('$language:$code=$name');
        }
      }
    }
    expect(missing, isEmpty);
    // Codes are read whatever their case; anything else is no country.
    expect(countryName('nl'), countryName('NL'));
    expect(countryName('ZZ'), isNull);
    expect(countryName('private'), isNull);
  });

  test('every ISO country code in Rust routing_explain COUNTRIES has EN and RU names', () {
    final source = File(
      'native/elarni-domain/src/routing_explain.rs',
    ).readAsStringSync();
    final match = RegExp(
      r'const COUNTRIES:\s*\[&str;\s*(\d+)\]\s*=\s*\[(.*?)\];',
      dotAll: true,
    ).firstMatch(source);
    expect(match, isNotNull, reason: 'COUNTRIES array must exist in routing_explain.rs');

    final declaredCount = int.parse(match![1]!);
    final codes = [
      for (final code in RegExp(r'"([A-Z]{2})"').allMatches(match[2]!)) code[1]!,
    ];
    expect(codes.length, declaredCount);
    expect(codes.length, 257);
    expect(codes.toSet().length, codes.length);

    final missing = <String>[];
    for (final language in const ['en', 'ru']) {
      appLocale = Locale(language);
      for (final code in codes) {
        final name = countryName(code);
        if (name == null ||
            name.trim().isEmpty ||
            countryName(code.toLowerCase()) != name) {
          missing.add('$language:$code');
        }
      }
    }
    expect(missing, isEmpty);
  });
}
