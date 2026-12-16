import 'package:cipher_vault_toolbox/src/i18n/app_i18n.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_public_return_send.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_return_recovery_dialog.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_operation_status.dart';

import 'public_return_send_support.dart';

void main() {
  _localizedLayoutTests();
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);
  for (final state in PublicReturnSendRecoveryState.values) {
    testWidgets('$state exposes a retry only for a definite bound failure', (
      tester,
    ) async {
      bool? result;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: Builder(
              builder: (context) => TextButton(
                onPressed: () async {
                  result = await showPublicReturnRecoveryDialog(
                    context,
                    state: state,
                    service: returnService(),
                  );
                },
                child: const Text('Open'),
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Open'));
      await tester.pumpAndSettle();
      final retry = find.byKey(const ValueKey('public_return_retry_confirm'));
      if (state == PublicReturnSendRecoveryState.retryable) {
        expect(retry, findsOneWidget);
        expect(find.textContaining('example.test'), findsOneWidget);
        await tester.tap(retry);
        await tester.pumpAndSettle();
        expect(result, isTrue);
      } else {
        expect(retry, findsNothing);
        await tester.tap(find.text('Close'));
        await tester.pumpAndSettle();
        expect(result, isFalse);
      }
    });
  }
  test('accepted and uncertain messages preserve delivery distinction', () {
    expect(
      publicReturnRecoveryMessage(
        PublicReturnSendRecoveryState.accepted,
        i18n: AppI18n('en'),
      ),
      contains('peer reception and trust are unconfirmed'),
    );
    expect(
      publicReturnRecoveryMessage(
        PublicReturnSendRecoveryState.uncertain,
        i18n: AppI18n('zh'),
      ),
      contains('禁止重发'),
    );
    expect(
      communicationOperationError(
        const PublicReturnSendAlreadyRecorded(),
        i18n: AppI18n('zh'),
      ),
      contains('回邀发送状态与恢复'),
    );
  });
}

void _localizedLayoutTests() {
  for (final language in AppI18n.supportedLanguages) {
    testWidgets('$language recovery actions fit narrow enlarged text', (
      tester,
    ) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(360, 800);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final i18n = AppI18n(language);
      for (final state in PublicReturnSendRecoveryState.values) {
        await tester.pumpWidget(
          MaterialApp(
            locale: Locale(language),
            supportedLocales: AppI18n.supportedLanguages.map(Locale.new),
            localizationsDelegates: GlobalMaterialLocalizations.delegates,
            builder: (context, child) => MediaQuery(
              data: MediaQuery.of(context)
                  .copyWith(textScaler: const TextScaler.linear(1.5)),
              child: child!,
            ),
            home: Scaffold(
              body: Builder(
                builder: (context) => TextButton(
                  onPressed: () => showPublicReturnRecoveryDialog(
                    context,
                    state: state,
                    service: returnService(),
                  ),
                  child: const Text('Open'),
                ),
              ),
            ),
          ),
        );
        await tester.tap(find.text('Open'));
        await tester.pumpAndSettle();
        expect(
          find.text(publicReturnRecoveryMessage(state, i18n: i18n)),
          findsOneWidget,
        );
        final close = find.text(
          i18n.t(
            'toolbox.crypto.secure_communication.return_recovery_dialog.close',
          ),
        );
        await tester.ensureVisible(close);
        expect(close.hitTestable(), findsOneWidget);
        expect(tester.takeException(), isNull);
        await tester.tap(close);
        await tester.pumpAndSettle();
      }
    });
  }
}
