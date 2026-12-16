@Tags(<String>['slow'])
library;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);

  _registerFileCryptoDefaultOptionTest();
  _registerFileCryptoBusyOverlayTest();
  _registerResponsiveCryptoOptionTests();
  _registerResponsiveSteganographyOptionTests();
}

void _registerFileCryptoDefaultOptionTest() {
  testWidgets('File Crypto defaults to XChaCha20 and exposes custom material', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(320, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      MaterialApp(
        locale: const Locale('en'),
        home: buildFileCryptoToolPageForTesting(),
      ),
    );
    await tester.pumpAndSettle();
    final toggle = find.byKey(
      const ValueKey<String>('file_crypto_config_toggle'),
    );
    await tester.scrollUntilVisible(
      toggle,
      500,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    await tester.tap(toggle);
    await tester.pumpAndSettle();

    final xchacha = find.widgetWithText(ChoiceChip, 'XChaCha20-Poly1305');
    expect(xchacha, findsOneWidget);
    expect(tester.widget<ChoiceChip>(xchacha).selected, isTrue);

    final custom = find.widgetWithText(ChoiceChip, 'Custom');
    await tester.scrollUntilVisible(
      custom,
      500,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    await tester.tap(custom);
    await tester.pump();
    final customField = find.byKey(
      const ValueKey<String>('file_crypto_derived_key_material_field'),
    );
    expect(customField, findsOneWidget);
    expect(tester.widget<TextField>(customField).decoration?.helperMaxLines, 3);
    _expectHorizontalBounds(tester, customField, 320);
    expect(tester.takeException(), isNull);
  });
}

void _registerFileCryptoBusyOverlayTest() {
  testWidgets(
    'File Crypto busy overlay stays fixed and blocks page scrolling',
    (tester) async {
      tester.view.physicalSize = const Size(320, 720);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        MaterialApp(
          locale: const Locale('en'),
          home: buildFileCryptoToolPageForTesting(
            initialBusy: true,
            initialStatusMessage: 'Encrypting test payload',
          ),
        ),
      );
      await tester.pump();
      final overlay = find.byKey(
        const ValueKey<String>('file_crypto_busy_overlay'),
      );
      expect(overlay, findsOneWidget);
      final before = tester.getRect(overlay);
      final scrollable = tester.state<ScrollableState>(
        find.byType(Scrollable).first,
      );
      final offsetBefore = scrollable.position.pixels;

      await tester.drag(
        find.byType(Scrollable).first,
        const Offset(0, -600),
        warnIfMissed: false,
      );
      await tester.pump(const Duration(milliseconds: 100));
      final after = tester.getRect(overlay);

      expect(after.top, closeTo(before.top, 0.01));
      expect(after.bottom, lessThanOrEqualTo(720));
      expect(scrollable.position.pixels, offsetBefore);
      expect(
        find.descendant(
          of: overlay,
          matching: find.textContaining('leaving this page'),
        ),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerResponsiveCryptoOptionTests() {
  final scenarios =
      <({String name, Key toggleKey, Widget Function() buildPage})>[
        (
          name: 'File Crypto',
          toggleKey: const ValueKey<String>('file_crypto_config_toggle'),
          buildPage: buildFileCryptoToolPageForTesting,
        ),
        (
          name: 'Text Crypto',
          toggleKey: const ValueKey<String>('text_crypto_config_toggle'),
          buildPage: buildTextCryptoToolPageForTesting,
        ),
        (
          name: 'Content Media',
          toggleKey: const ValueKey<String>('content_media_config_toggle'),
          buildPage: buildContentMediaToolPageForTesting,
        ),
      ];

  for (final width in <double>[320, 375]) {
    for (final scenario in scenarios) {
      testWidgets(
        '${scenario.name} options fit and wrap at ${width.toInt()}dp',
        (tester) async {
          tester.view.physicalSize = Size(width, 900);
          tester.view.devicePixelRatio = 1;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);

          await tester.pumpWidget(
            MaterialApp(locale: const Locale('en'), home: scenario.buildPage()),
          );
          await tester.pumpAndSettle();

          final toggle = find.byKey(scenario.toggleKey);
          await tester.scrollUntilVisible(
            toggle,
            500,
            scrollable: find.byType(Scrollable).first,
          );
          await tester.pumpAndSettle();
          await tester.tap(toggle);
          await tester.pumpAndSettle();

          expect(find.byType(ChoiceChip), findsWidgets);
          _expectHorizontalBounds(tester, find.byType(ChoiceChip), width);
          expect(tester.takeException(), isNull);

          final customCascade = find.text('Custom cascade').first;
          await tester.scrollUntilVisible(
            customCascade,
            500,
            scrollable: find.byType(Scrollable).first,
          );
          await tester.pumpAndSettle();
          await tester.tap(customCascade);
          await tester.pumpAndSettle();

          final cascadeChips = find.byWidgetPredicate(
            (widget) => widget is ActionChip || widget is FilterChip,
          );
          expect(cascadeChips, findsWidgets);
          _expectHorizontalBounds(tester, cascadeChips, width);
          expect(tester.takeException(), isNull);
        },
      );
    }
  }
}

void _registerResponsiveSteganographyOptionTests() {
  for (final width in <double>[320, 375]) {
    testWidgets(
      'Steganography exposes full algorithm names at ${width.toInt()}dp',
      (tester) async {
        tester.view.physicalSize = Size(width, 1000);
        tester.view.devicePixelRatio = 1;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('en'),
            home: buildSteganographyToolPageForTesting(
              initialAdvancedExpanded: true,
            ),
          ),
        );
        await tester.pumpAndSettle();

        final stage = find.byKey(
          const ValueKey<String>('life_stego_stage_panel'),
        );
        final advanced = find.byKey(
          const ValueKey<String>('life_stego_advanced_crypto_panel'),
        );
        expect(stage, findsOneWidget);
        expect(advanced, findsOneWidget);
        expect(find.descendant(of: stage, matching: advanced), findsNothing);

        const longestAlgorithm =
            'AES + Twofish + Camellia + Serpent + Kuznyechik + SM4';
        final algorithmText = find.text(longestAlgorithm).first;
        await tester.scrollUntilVisible(
          algorithmText,
          500,
          scrollable: find.byType(Scrollable).first,
        );
        await tester.pumpAndSettle();
        final textWidget = tester.widget<Text>(algorithmText);
        expect(textWidget.softWrap, isTrue);
        expect(textWidget.maxLines, isNull);
        expect(textWidget.overflow, isNull);
        _expectHorizontalBounds(tester, algorithmText, width);

        final summary = find.byWidgetPredicate(
          (widget) =>
              widget is Text && (widget.data?.startsWith('256-bit ·') ?? false),
        );
        expect(summary, findsOneWidget);
        final summaryText = tester.widget<Text>(summary);
        expect(summaryText.softWrap, isTrue);
        expect(summaryText.maxLines, isNull);
        expect(summaryText.overflow, isNull);
        expect(tester.takeException(), isNull);
      },
    );
  }
}

void _expectHorizontalBounds(
  WidgetTester tester,
  Finder finder,
  double viewportWidth,
) {
  for (final element in finder.evaluate()) {
    final renderObject = element.findRenderObject();
    if (renderObject is! RenderBox || !renderObject.hasSize) {
      continue;
    }
    final origin = renderObject.localToGlobal(Offset.zero);
    final rect = origin & renderObject.size;
    expect(rect.left, greaterThanOrEqualTo(-0.01));
    expect(rect.right, lessThanOrEqualTo(viewportWidth + 0.01));
  }
}
