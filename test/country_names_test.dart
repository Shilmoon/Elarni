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
}
