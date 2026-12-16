import 'dart:io';

import 'package:csv/csv.dart';
import 'package:flutter_test/flutter_test.dart';

const _languages = <String>['zh', 'en', 'ja', 'de', 'fr', 'es', 'ru'];

void main() {
  late Map<String, Map<String, String>> catalog;

  setUpAll(() async {
    final source = await File('lib/l10n/catalog/app_texts.csv').readAsString();
    final rows = csv.decode(source);
    final header = rows.first.cast<String>();
    final keyIndex = header.indexOf('key');
    catalog = <String, Map<String, String>>{
      for (final language in _languages) language: <String, String>{},
    };
    for (final row in rows.skip(1)) {
      if (row.length <= keyIndex) {
        continue;
      }
      final key = '${row[keyIndex]}'.trim();
      for (final language in _languages) {
        final languageIndex = header.indexOf(language);
        if (languageIndex >= 0 && languageIndex < row.length) {
          catalog[language]![key] = '${row[languageIndex]}';
        }
      }
    }
  });

  test('every locale distinguishes Windows write-back from mobile read-only access', () {
    const readOnlyTerms = <String, String>{
      'zh': '移动端仅支持只读',
      'en': 'Mobile browsing and export are read-only',
      'ja': 'モバイルでは読み取り専用',
      'de': 'Mobil sind Durchsuchen und Export schreibgeschützt',
      'fr': 'Sur mobile, la navigation et l’exportation sont en lecture seule',
      'es': 'En móviles, la exploración y exportación son de solo lectura',
      'ru': 'На мобильных устройствах просмотр и экспорт доступны только для чтения',
    };

    for (final entry in readOnlyTerms.entries) {
      final text =
          catalog[entry
              .key]!['toolbox.crypto.veracrypt.support_section_subtitle'];
      expect(text, contains(entry.value), reason: 'locale ${entry.key}');
      expect(text, contains('Windows'), reason: 'locale ${entry.key}');
    }
  });

  test('every locale provides an explicit read-only workspace reason', () {
    for (final language in _languages) {
      final text =
          catalog[language]!['toolbox.crypto.veracrypt.workspace.read_only_entry'];

      expect(text, isNotNull, reason: 'locale $language');
      expect(text, isNotEmpty, reason: 'locale $language');
    }
  });
}
