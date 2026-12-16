import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/authenticator/infrastructure/authenticator_v1_repository.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/sensitive_exit_authorization.dart';
import 'package:cipher_vault_toolbox/src/ui/features/authenticator_v1/authenticator_v1_account_card.dart';
import 'package:cipher_vault_toolbox/src/ui/features/authenticator_v1/authenticator_v1_display_policy.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_error_mapper.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_page_feedback.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(() async {
    await AppI18nCatalog.loadFromAssets();
  });
  tearDown(AppI18nCatalog.resetForTesting);
  test('TOTP eligibility is based on the time after authorization', () {
    Duration? lifetime(int ms, {int period = 30}) => authenticatorTotpLifetime(
      timestamp: DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true),
      periodSeconds: period,
      maximum: const Duration(seconds: 30),
    );
    expect(lifetime(27550), const Duration(seconds: 2));
    expect(lifetime(29000), isNull);
    expect(lifetime(29999), isNull);
    expect(lifetime(30000), const Duration(seconds: 30));
    expect(lifetime(30001), const Duration(seconds: 29));
    expect(lifetime(30001, period: 60), const Duration(seconds: 29));
    expect(lifetime(12000, period: 60), const Duration(seconds: 30));
    final grant = SensitiveClipboardExitAuthorizationIssuer.issue(
      const Duration(seconds: 15),
      isCurrent: () => true,
    );
    grant.limitTtl(lifetime(27550)!);
    grant.limitTtl(const Duration(seconds: 30));
    expect(grant.ttl, const Duration(seconds: 2));
    expect(grant.consume(), isTrue);
    expect(grant.consume(), isFalse);
  });
  test('search matches only the public account number', () {
    final accounts = [_account(0xab), _account(0xcd)];
    expect(filterAuthenticatorAccounts(accounts, ' AB '), [accounts.first]);
    expect(filterAuthenticatorAccounts(accounts, 'secure'), isEmpty);
    expect(filterAuthenticatorAccounts(accounts, ''), accounts);
  });
  testWidgets('TOTP starts on demand without an expired warning', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: AuthenticatorV1AccountCard(
            account: _account(1),
            busy: false,
            readOnly: false,
            onRevealIdentity: () {},
            onReveal: () {},
            onCopy: () {},
            onEdit: () {},
            onDelete: () {},
          ),
        ),
      ),
    );
    expect(find.textContaining('Generate a code when needed'), findsOneWidget);
    expect(find.textContaining('code expired'), findsNothing);
  });
  testWidgets('vault credential feedback displays an announced error', (
    tester,
  ) async {
    for (final key in ['v1_decoy_must_differ', 'v1_credential_mismatch']) {
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: PasswordVaultV1StatusCard(
              status: PasswordVaultV1UserStatus(
                messageKey: 'toolbox.crypto.password_vault.$key',
                kind: PasswordVaultV1StatusKind.failure,
              ),
              onDismiss: () {},
            ),
          ),
        ),
      );
      expect(find.byIcon(Icons.error_outline_rounded), findsOneWidget);
      expect(
        find.descendant(
          of: find.byType(PasswordVaultV1StatusCard),
          matching: find.byWidgetPredicate(
            (w) => w is Semantics && w.properties.liveRegion == true,
          ),
        ),
        findsOneWidget,
      );
    }
  });
}

AuthenticatorV1Account _account(int first) => AuthenticatorV1Account(
  id: Uint8List(16)..[0] = first,
  revision: 1,
  type: AuthenticatorV1Type.totp,
  hasIssuer: false,
  hasAccountName: true,
  algorithm: CryptoNativeHmacAlgorithm.sha1,
  digits: 6,
  periodSeconds: 30,
  counter: null,
  createdAt: DateTime.utc(2026),
  updatedAt: DateTime.utc(2026),
);
