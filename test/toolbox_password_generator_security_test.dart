@Tags(<String>['slow'])
library;

import 'dart:math' as math;
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_extra_service.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  tearDown(AppI18nCatalog.resetForTesting);

  _registerWeakPasswordReviewIsNonDismissibleAndCancelAuthorizesNoGeneration();

  _registerHostileNumericPasteIsRejectedWithoutFallbackOrService();

  _registerOversizedCustomCharacterSetIsRetainedAndBlocksService();

  _registerLargeAllowedBatchRequiresReviewAndIsPassedUnchanged();

  _registerDeduplicatedSmallCustomPoolIsShownBeforeGeneration();

  _registerLowWordPassphrasePreservesAnExplicitlyEmptySeparator();

  _registerGeneratedResultsAreStillClearedOnLifecycleLoss();

  _registerViewFocusLossClearsResultsAndRejectsLateRiskApproval();
}

void
_registerWeakPasswordReviewIsNonDismissibleAndCancelAuthorizesNoGeneration() {
  testWidgets(
    'weak password review is non-dismissible and cancel authorizes no generation',
    (tester) async {
      final service = _RecordingPasswordGeneratorService();
      await _pumpPasswordGenerator(tester, service: service);
      final lengthField = find.byKey(
        const ValueKey<String>('password_generator_length_field'),
      );
      await tester.enterText(lengthField, '1');

      await _tapGenerate(tester);

      final dialog = find.byKey(
        const ValueKey<String>('password_generator_risk_dialog'),
      );
      expect(dialog, findsOneWidget);
      expect(find.textContaining('Entropy 6.'), findsOneWidget);
      expect(find.text('Short length 1'), findsOneWidget);
      expect(service.passwordInvocations, 0);
      expect(
        tester
            .getSize(
              find.byKey(
                const ValueKey<String>('password_generator_risk_edit'),
              ),
            )
            .height,
        greaterThanOrEqualTo(48),
      );
      expect(
        tester
            .getSize(
              find.byKey(
                const ValueKey<String>('password_generator_risk_continue'),
              ),
            )
            .height,
        greaterThanOrEqualTo(48),
      );

      await tester.tapAt(const Offset(2, 2));
      await tester.pumpAndSettle();
      expect(dialog, findsOneWidget);
      await tester.binding.handlePopRoute();
      await tester.pumpAndSettle();
      expect(dialog, findsOneWidget);
      expect(service.passwordInvocations, 0);

      await tester.tap(
        find.byKey(const ValueKey<String>('password_generator_risk_edit')),
      );
      await tester.pumpAndSettle();
      expect(dialog, findsNothing);
      expect(service.passwordInvocations, 0);
      expect(tester.widget<TextField>(lengthField).controller!.text, '1');

      await _tapGenerate(tester);
      await tester.tap(
        find.byKey(const ValueKey<String>('password_generator_risk_continue')),
      );
      await tester.pumpAndSettle();

      expect(service.passwordInvocations, 1);
      expect(service.lastLength, 1);
      expect(tester.widget<TextField>(lengthField).controller!.text, '1');
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerHostileNumericPasteIsRejectedWithoutFallbackOrService() {
  testWidgets('hostile numeric paste is rejected without fallback or service', (
    tester,
  ) async {
    final service = _RecordingPasswordGeneratorService();
    await _pumpPasswordGenerator(tester, service: service);
    final lengthField = find.byKey(
      const ValueKey<String>('password_generator_length_field'),
    );
    const oversizedDigits = '11111111111111111';
    await tester.enterText(lengthField, oversizedDigits);
    await _tapGenerate(tester);

    expect(service.passwordInvocations, 0);
    expect(
      tester.widget<TextField>(lengthField).controller!.text,
      oversizedDigits,
    );
    expect(find.textContaining('Invalid Length'), findsOneWidget);
    expect(
      find.byKey(const ValueKey<String>('password_generator_risk_dialog')),
      findsNothing,
    );

    await tester.enterText(lengthField, '\uff11\uff12');
    await _tapGenerate(tester);
    expect(service.passwordInvocations, 0);
    expect(
      tester.widget<TextField>(lengthField).controller!.text,
      '\uff11\uff12',
    );
    expect(find.textContaining('Invalid Length'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}

void _registerOversizedCustomCharacterSetIsRetainedAndBlocksService() {
  testWidgets('oversized custom character set is retained and blocks service', (
    tester,
  ) async {
    final service = _RecordingPasswordGeneratorService();
    await _pumpPasswordGenerator(tester, service: service);
    final customField = find.byKey(
      const ValueKey<String>('password_generator_custom_charset_field'),
    );
    final hostile = _ascii(
      ToolboxCryptoExtraService.maxPasswordCustomCharacterSetUtf8Bytes + 1,
    );
    await tester.enterText(customField, hostile);
    await _tapGenerate(tester);

    expect(service.passwordInvocations, 0);
    expect(tester.widget<TextField>(customField).controller!.text, hostile);
    expect(find.textContaining('Custom set exceeds 4096'), findsOneWidget);
    expect(
      find.byKey(const ValueKey<String>('password_generator_risk_dialog')),
      findsNothing,
    );
    expect(tester.takeException(), isNull);
  });
}

void _registerLargeAllowedBatchRequiresReviewAndIsPassedUnchanged() {
  testWidgets('large allowed batch requires review and is passed unchanged', (
    tester,
  ) async {
    final service = _RecordingPasswordGeneratorService();
    await _pumpPasswordGenerator(tester, service: service);
    final batchField = find.byKey(
      const ValueKey<String>('password_generator_batch_field'),
    );
    await tester.enterText(batchField, '11');
    await _tapGenerate(tester);

    expect(find.text('Large batch 11; recommended 10'), findsOneWidget);
    expect(service.passwordInvocations, 0);
    await tester.tap(
      find.byKey(const ValueKey<String>('password_generator_risk_continue')),
    );
    await tester.pumpAndSettle();

    expect(service.passwordInvocations, 1);
    expect(service.lastCount, 11);
    expect(tester.widget<TextField>(batchField).controller!.text, '11');
    expect(tester.takeException(), isNull);
  });
}

void _registerDeduplicatedSmallCustomPoolIsShownBeforeGeneration() {
  testWidgets('deduplicated small custom pool is shown before generation', (
    tester,
  ) async {
    final service = _RecordingPasswordGeneratorService();
    await _pumpPasswordGenerator(tester, service: service);
    for (final keyName in <String>[
      'toolbox.crypto.password.include_lowercase',
      'toolbox.crypto.password.include_uppercase',
      'toolbox.crypto.password.include_digits',
      'toolbox.crypto.password.include_symbols',
    ]) {
      final option = find.byKey(
        ValueKey<String>('password_generator_option_$keyName'),
      );
      await tester.ensureVisible(option);
      await tester.pumpAndSettle();
      await tester.tap(option);
      await tester.pump();
    }
    final lengthField = find.byKey(
      const ValueKey<String>('password_generator_length_field'),
    );
    final customField = find.byKey(
      const ValueKey<String>('password_generator_custom_charset_field'),
    );
    await tester.enterText(lengthField, '64');
    await tester.enterText(customField, 'AABB');
    await _tapGenerate(tester);

    expect(find.text('Small pool 2'), findsOneWidget);
    expect(service.passwordInvocations, 0);
    await tester.tap(
      find.byKey(const ValueKey<String>('password_generator_risk_edit')),
    );
    await tester.pumpAndSettle();
    expect(service.passwordInvocations, 0);
    expect(tester.widget<TextField>(customField).controller!.text, 'AABB');
    expect(tester.takeException(), isNull);
  });
}

void _registerLowWordPassphrasePreservesAnExplicitlyEmptySeparator() {
  testWidgets('low-word passphrase preserves an explicitly empty separator', (
    tester,
  ) async {
    final service = _RecordingPasswordGeneratorService();
    await _pumpPasswordGenerator(
      tester,
      service: service,
      initialMode: ToolboxCryptoPasswordMode.passphrase,
    );
    final wordCountField = find.byKey(
      const ValueKey<String>('password_generator_word_count_field'),
    );
    final separatorField = find.byKey(
      const ValueKey<String>('password_generator_separator_field'),
    );
    await tester.enterText(wordCountField, '1');
    await tester.enterText(separatorField, '');
    await _tapGenerate(tester);

    expect(find.text('Low word count 1'), findsOneWidget);
    expect(find.text('Predictable separator adds no entropy'), findsOneWidget);
    expect(service.passphraseInvocations, 0);
    await tester.tap(
      find.byKey(const ValueKey<String>('password_generator_risk_continue')),
    );
    await tester.pumpAndSettle();

    expect(service.passphraseInvocations, 1);
    expect(service.lastWordCount, 1);
    expect(service.lastSeparator, '');
    expect(tester.widget<TextField>(separatorField).controller!.text, '');
    expect(tester.takeException(), isNull);
  });
}

void _registerGeneratedResultsAreStillClearedOnLifecycleLoss() {
  testWidgets('generated results are still cleared on lifecycle loss', (
    tester,
  ) async {
    final service = _RecordingPasswordGeneratorService();
    await _pumpPasswordGenerator(tester, service: service);
    addTearDown(
      () => tester.binding.handleAppLifecycleStateChanged(
        AppLifecycleState.resumed,
      ),
    );

    await _tapGenerate(tester);
    expect(service.passwordInvocations, 1);
    expect(find.text('generated-0'), findsOneWidget);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();

    expect(find.text('generated-0'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerViewFocusLossClearsResultsAndRejectsLateRiskApproval() {
  testWidgets('view-focus loss clears results and rejects late risk approval', (
    tester,
  ) async {
    final service = _RecordingPasswordGeneratorService();
    await _pumpPasswordGenerator(tester, service: service);
    final lengthField = find.byKey(
      const ValueKey<String>('password_generator_length_field'),
    );
    await tester.enterText(lengthField, '1');
    await _tapGenerate(tester);
    expect(
      find.byKey(const ValueKey<String>('password_generator_risk_dialog')),
      findsOneWidget,
    );

    tester.binding.handleViewFocusChanged(
      ui.ViewFocusEvent(
        viewId: tester.view.viewId,
        state: ui.ViewFocusState.unfocused,
        direction: ui.ViewFocusDirection.undefined,
      ),
    );
    await tester.pump();
    await tester.tap(
      find.byKey(const ValueKey<String>('password_generator_risk_continue')),
    );
    await tester.pumpAndSettle();

    expect(service.passwordInvocations, 0);
    expect(find.text('generated-0'), findsNothing);
    tester.binding.handleViewFocusChanged(
      ui.ViewFocusEvent(
        viewId: tester.view.viewId,
        state: ui.ViewFocusState.focused,
        direction: ui.ViewFocusDirection.undefined,
      ),
    );
    await tester.pump();
    expect(tester.takeException(), isNull);
  });
}

Future<void> _pumpPasswordGenerator(
  WidgetTester tester, {
  required _RecordingPasswordGeneratorService service,
  ToolboxCryptoPasswordMode initialMode = ToolboxCryptoPasswordMode.password,
}) async {
  tester.view.physicalSize = const Size(375, 812);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
    'en': <String, String>{
      'toolbox.crypto.password.generate_failed': 'Failed: {error}',
      'toolbox.crypto.password.length_label': 'Length',
      'toolbox.crypto.password.batch_count_label': 'Batch',
      'toolbox.crypto.password.word_count_label': 'Words',
      'toolbox.crypto.password.custom_charset_label': 'Custom set',
      'toolbox.crypto.password.exclude_charset_label': 'Excluded set',
      'toolbox.crypto.password.separator_label': 'Separator',
      'toolbox.crypto.password.risk_review_title': 'Review generator risks',
      'toolbox.crypto.password.risk_review_body':
          'Review each risk. Valid settings stay unchanged.',
      'toolbox.crypto.password.risk_detail_entropy':
          'Entropy {bits}; target {target}',
      'toolbox.crypto.password.risk_detail_short_length':
          'Short length {length}',
      'toolbox.crypto.password.risk_detail_small_pool': 'Small pool {count}',
      'toolbox.crypto.password.risk_detail_low_word_count':
          'Low word count {count}',
      'toolbox.crypto.password.risk_detail_separator_predictable':
          'Predictable separator adds no entropy',
      'toolbox.crypto.password.risk_detail_large_batch':
          'Large batch {count}; recommended {recommended}',
      'toolbox.crypto.password.risk_review_edit': 'Edit settings',
      'toolbox.crypto.password.risk_review_continue': 'Generate unchanged',
      'toolbox.crypto.password.error_invalid_number': 'Invalid {field}',
      'toolbox.crypto.password.error_resource_text_too_large':
          '{field} exceeds {max} UTF-8 bytes',
      'toolbox.crypto.password.error_invalid_unicode':
          '{field} has malformed Unicode',
      'toolbox.crypto.password.error_empty_pool':
          'No characters remain after exclusions',
      'toolbox.crypto.password.low_entropy_warning':
          'Weak result {bits}; target {target}',
    },
  });
  await tester.pumpWidget(
    MaterialApp(
      home: buildPasswordGeneratorPageForTesting(
        service: service,
        initialMode: initialMode,
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _tapGenerate(WidgetTester tester) async {
  final generate = find.byKey(
    const ValueKey<String>('password_generator_generate_button'),
  );
  FocusManager.instance.primaryFocus?.unfocus();
  await tester.pump();
  await tester.ensureVisible(generate);
  await tester.pumpAndSettle();
  await tester.tap(generate);
  await tester.pumpAndSettle();
}

String _ascii(int length) =>
    List<String>.filled(length, 'A', growable: false).join();

class _RecordingPasswordGeneratorService extends ToolboxCryptoExtraService {
  int passwordInvocations = 0;
  int passphraseInvocations = 0;
  int? lastCount;
  int? lastLength;
  int? lastWordCount;
  String? lastSeparator;

  @override
  List<ToolboxCryptoPasswordResult> generatePasswords({
    required int count,
    required int length,
    required bool includeLowercase,
    required bool includeUppercase,
    required bool includeDigits,
    required bool includeSymbols,
    bool avoidAmbiguous = false,
    String customCharacterSet = '',
    String excludedCharacters = '',
    math.Random? random,
  }) {
    passwordInvocations += 1;
    lastCount = count;
    lastLength = length;
    return List<ToolboxCryptoPasswordResult>.generate(
      count,
      (index) => ToolboxCryptoPasswordResult(
        mode: ToolboxCryptoPasswordMode.password,
        value: 'generated-$index',
        entropyBits: length * 8,
        symbolSpace: 256,
      ),
      growable: false,
    );
  }

  @override
  ToolboxCryptoPasswordResult generatePassphrase({
    required int wordCount,
    required String separator,
    required bool capitalizeWords,
    required bool appendNumber,
    math.Random? random,
  }) {
    passphraseInvocations += 1;
    lastWordCount = wordCount;
    lastSeparator = separator;
    return ToolboxCryptoPasswordResult(
      mode: ToolboxCryptoPasswordMode.passphrase,
      value: 'generated-passphrase',
      entropyBits: wordCount * 6,
      symbolSpace: 70,
    );
  }
}
