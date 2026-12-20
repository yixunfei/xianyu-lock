import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';

import 'support/secure_input_runtime_test_support.dart';

import 'package:cipher_vault_toolbox/src/features/authenticator/infrastructure/authenticator_v1_store.dart';
import 'package:cipher_vault_toolbox/src/ui/features/authenticator_v1/authenticator_v1_persistence_coordinator.dart';
import 'package:cipher_vault_toolbox/src/services/authentication_attempt_limiter.dart';
import 'package:cipher_vault_toolbox/src/services/authentication_attempt_state_repository.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/secure_secret/secure_secret_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/authenticator_v1/authenticator_v1_page.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_authenticator.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUpAll(AppI18nCatalog.loadFromAssets);
  _retryTests();
  tearDownAll(AppI18nCatalog.resetForTesting);

  setUp(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel(toolboxSecureSecretChannelName),
          (call) async => <String, Object?>{
            'protocolVersion': toolboxSecureSecretProtocolVersion,
            'available': false,
            'maxUtf8Bytes': 64 * 1024,
          },
        );
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel(toolboxSecureSecretChannelName),
          null,
        );
  });

  testWidgets(
    'production Authenticator entry uses v1 and fails closed without native input',
    (tester) async {
      await tester.pumpWidget(
        MaterialApp(home: Scaffold(body: buildAuthenticatorRepositoryPanel())),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 100));

      expect(find.byType(AuthenticatorV1Page), findsOneWidget);
      expect(
        find.byKey(const ValueKey<String>('authenticator_v1_native_required')),
        findsOneWidget,
      );
      expect(
        find.byKey(const ValueKey<String>('authenticator_v1_create')),
        findsNothing,
      );
      expect(tester.takeException(), isNull);
    },
  );
}

void _retryTests() {
  testWidgets(
    'location failure retries to unlock, failed throttle read stays locked',
    (tester) async {
      installSecureInputModeForTesting(SecureInputMode.platformNative);
      addTearDown(resetSecureInputRuntimeForTesting);
      final dir = await tester.runAsync(
        () => Directory.systemTemp.createTemp('auth-retry-'),
      );
      addTearDown(() async {
        await dir!.delete(recursive: true);
      });
      var calls = 0;
      final store = AuthenticatorV1Store(
        directoryProvider: () async {
          if (++calls == 1) throw const FileSystemException();
          return dir!;
        },
      );
      await tester.runAsync(() async {
        final file = await AuthenticatorV1Store(
          directoryProvider: () async => dir!,
        ).resolveFile();
        await file.create();
      });
      var prompts = 0;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            const MethodChannel(toolboxSecureSecretChannelName),
            (call) async {
              if (call.method != 'capabilities') prompts++;
              return <String, Object?>{
                'protocolVersion': toolboxSecureSecretProtocolVersion,
                'available': true,
                'maxUtf8Bytes': 64 * 1024,
              };
            },
          );
      final attempts = _ReadFailure();
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: AuthenticatorV1Page(
                persistence: AuthenticatorV1PersistenceCoordinator(
                  store: store,
                ),
                attemptLimiter: AuthenticationAttemptLimiter(
                  namespace: 'test',
                  repository: attempts,
                ),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('authenticator_v1_create')),
        findsNothing,
      );
      final retry = find.byKey(const ValueKey('authenticator_v1_retry'));
      expect(retry, findsOneWidget);
      await tester.runAsync(() async {
        final callback =
            tester.widget<FilledButton>(retry).onPressed!
                as Future<void> Function();
        await callback();
      });
      await tester.pumpAndSettle();
      final unlock = find.byKey(const ValueKey('authenticator_v1_unlock'));
      expect(unlock, findsOneWidget);
      final before = prompts;
      await tester.tap(unlock);
      await tester.pumpAndSettle();
      expect(attempts.reads, 1);
      expect(prompts, before);
      expect(unlock, findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );
}

final class _ReadFailure implements AuthenticationAttemptStateStore {
  int reads = 0;
  @override
  Future<Map<String, Object?>> readNamespace(String namespace) async {
    reads++;
    throw const FileSystemException();
  }

  @override
  Future<void> writeNamespace(
    String namespace,
    Map<String, Object?> records,
  ) async {
    fail('must not reset unreadable attempt state');
  }
}
