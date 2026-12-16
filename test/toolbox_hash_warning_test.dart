@Tags(<String>['slow'])
library;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  tearDown(AppI18nCatalog.resetForTesting);

  testWidgets('MD5 requires an explicit non-blocking collision warning', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(375, 812);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{
        'toolbox.crypto.hash.algorithm.md5': 'MD5',
        'toolbox.crypto.hash.weak_warning_title':
            'Collision-unsafe compatibility algorithm',
        'toolbox.crypto.hash.weak_warning_body':
            '{algorithm} has practical collision attacks.',
        'toolbox.crypto.hash.weak_warning_continue': 'Calculate anyway',
        'cancel': 'Cancel',
      },
    });
    await tester.pumpWidget(
      MaterialApp(home: buildHashCheckToolPageForTesting()),
    );
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const ValueKey<String>('hash_check_text_field')),
      'abc',
    );
    final md5Option = find.text('MD5');
    await tester.ensureVisible(md5Option);
    await tester.pumpAndSettle();
    await tester.tap(md5Option);
    await tester.pump();
    final calculateButton = find.byKey(
      const ValueKey<String>('hash_check_calculate_button'),
    );
    await tester.ensureVisible(calculateButton);
    await tester.pumpAndSettle();
    await tester.tap(calculateButton);
    await tester.pumpAndSettle();

    expect(
      find.text('Collision-unsafe compatibility algorithm'),
      findsOneWidget,
    );
    expect(find.textContaining('MD5 has practical collision'), findsOneWidget);
    expect(
      tester.getSize(find.widgetWithText(TextButton, 'Cancel')).height,
      greaterThanOrEqualTo(48),
    );
    expect(
      tester
          .getSize(find.widgetWithText(FilledButton, 'Calculate anyway'))
          .height,
      greaterThanOrEqualTo(48),
    );

    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(find.text('900150983cd24fb0d6963f7d28e17f72'), findsNothing);

    await tester.ensureVisible(calculateButton);
    await tester.pumpAndSettle();
    await tester.tap(calculateButton);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Calculate anyway'));
    await tester.pumpAndSettle();

    // The production path intentionally runs the digest in a background
    // isolate. Pumping alone advances fake frame time but does not guarantee
    // that the real isolate has returned on a slower test host.
    for (var attempt = 0; attempt < 100; attempt += 1) {
      if (find.text('900150983cd24fb0d6963f7d28e17f72').evaluate().isNotEmpty) {
        break;
      }
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 10)),
      );
      await tester.pump();
    }

    expect(find.text('900150983cd24fb0d6963f7d28e17f72'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}
