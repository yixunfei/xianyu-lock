import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:cipher_vault_toolbox/src/features/password_derivation/domain/derivation_biometry.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_biometrics.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_native.dart';
import 'package:cipher_vault_toolbox/src/features/password_vault/infrastructure/password_vault_v1_store.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_biometric_binding.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_security_settings.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_session_factory.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_strategy.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_security_boundary.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/sensitive_exit_authorization.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_page.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_page_state.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_rollback_coordinator.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/secure_memory_consent_coordinator.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:path_provider/path_provider.dart';

import '../test/support/native_credential_test_support.dart';

const _limit = 64 * 1024;
const _locked = CryptoNativeMemoryProtection.locked;
const _noDump = CryptoNativeMemoryProtection.unlockedNoDump;
const _banner = ValueKey<String>('secure_memory_degraded_banner');
typedef _VaultPage = PasswordVaultV1PageState<PasswordVaultV1Page>;

// Exercise the actual editor and protected handles with fresh, local data.
// Simulate only the keystrokes for the master verification dialogs.
class _Editor implements SecureInputStrategy {
  _Editor()
    : _scalars = List.generate(32, (_) => 33 + Random.secure().nextInt(90));
  final List<int> _scalars;
  int prompts = 0;

  @override
  SecureInputMode get mode => SecureInputMode.flutterSecure;

  @override
  void invalidate() => _scalars.fillRange(0, _scalars.length, 0);

  CryptoNativeCredentialHandle create() {
    final input = createSecureInputSession(
      kind: SensitiveValueKind.masterPassword,
      maximumUtf8Bytes: _limit,
    );
    try {
      for (final scalar in _scalars) {
        input.insertScalar(scalar);
      }
      final credential = input.submit(allowEmpty: false);
      if (credential.protection != _locked) {
        credential.dispose();
        throw StateError('A master credential was not locked.');
      }
      return credential;
    } finally {
      input.dispose();
    }
  }

  @override
  Future<ToolboxSecureSecretResult> prompt(
    ToolboxSecureSecretPrompt prompt, {
    ToolboxNativePromptInteractionCoordinator? promptInteractionCoordinator,
  }) async {
    prompts++;
    return ToolboxSecureSecretResult.accepted(create());
  }
}

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets(
    'Android 64 KiB locked arena, standard vault and focus boundary',
    (tester) async {
      expect(Platform.isAndroid, isTrue);
      await AppI18nCatalog.loadFromAssets();
      final service = ToolboxSecureSecretService();
      final input = _Editor();
      SecureInputRuntime.install(
        mode: input.mode,
        flutterStrategy: input,
        platformStrategy: service.createPlatformNativeInputStrategy(),
      );
      addTearDown(() => SecureInputRuntime.uninstall(input));
      SecureInputRuntime.requireNativeBoundarySynchronization();
      final boundary = SecureSecurityBoundaryController(onBoundary: (_) {});
      await boundary.start(highRiskMode: true);
      addTearDown(boundary.dispose);
      final directory = await (await getApplicationSupportDirectory())
          .createTemp('cvt_memory_test_');
      addTearDown(() => directory.delete(recursive: true));
      final store = PasswordVaultV1Store(
        applicationSupportDirectory: () async => directory,
        catalogStore: ToolboxPasswordVaultCatalogStore(
          directoryProvider: () async => directory,
        ),
      );
      final consent = SecureMemoryConsentController(sessionScoped: true);
      await tester.pumpWidget(
        MaterialApp(
          home: PasswordVaultV1Page(
            store: store,
            consentController: consent,
            secureSecretService: service,
          ),
        ),
      );
      final page = tester.state<_VaultPage>(find.byType(PasswordVaultV1Page));
      for (var i = 0; i < 80 && page.passwordVaultV1Loading; i++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      expect(page.passwordVaultV1Loading, isFalse);
      final probe = CryptoNative.probeArgon2WorkspaceDetailed(_limit * 1024);
      expect(probe.workingSetMaximumBytes, _limit);
      expect(probe.protection, _noDump);
      expect(probe.osErrorCode, isNot(0));
      await _open(tester, page, store, input);
      expect(await page.passwordVaultV1EnsureCredentialProtection(), isTrue);
      expect(consent.degradedProtectionAuthorized.value, isFalse);
      await tester.pumpAndSettle();
      expect(find.byKey(_banner), findsOneWidget);
      await _bindingContracts(input);
      await _verifyAccess(page, input);
      await _useRecordActions(tester, page, input, service);
      await _editFromDetails(tester, page, input);
      await _copyAndEdit(page, service);
      await _exhaust(tester, page);
      final grants = page.passwordVaultV1AccessAuthorizationController;
      final lineage = page.passwordVaultV1Session!.lineage();
      grants.authorize(lineage);
      expect(grants.isAuthorized(lineage), isTrue);
      debugPrint('CVT_TEST_READY_FOR_BACKGROUND');
      for (
        var i = 0;
        i < 50 && page.passwordVaultV1OperationEpoch.isActive;
        i++
      ) {
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      final simulated = page.passwordVaultV1OperationEpoch.isActive;
      if (simulated) {
        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.inactive,
        );
      }
      expect(grants.isAuthorized(lineage), isFalse);
      debugPrint(
        simulated ? 'CVT_TEST_INACTIVE_INJECTED' : 'CVT_TEST_INACTIVE_OBSERVED',
      );
      // The external navigation policy gives a short grace period for pasting.
      for (var i = 0; i < 130 && page.passwordVaultV1Unlocked; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      expect(page.passwordVaultV1Unlocked, isFalse);
      expect(consent.bestEffortWorkspaceProtection.value, isFalse);
      if (simulated) {
        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.resumed,
        );
      }
      await tester.pumpAndSettle();
      expect(find.byKey(_banner), findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
      expect(CryptoNative.probeSecureMemory(_limit), _locked);
    },
    timeout: const Timeout(Duration(minutes: 6)),
  );
}

Future<void> _open(
  WidgetTester tester,
  _VaultPage page,
  PasswordVaultV1Store store,
  _Editor input,
) async {
  const standard = PasswordVaultV1KdfParameters.standard;
  expect(await page.passwordVaultV1EnsureKdfProtection(standard), isTrue);
  final master = input.create();
  final created = await ToolboxPasswordVaultV1.createAsync(
    primaryCredential: master,
    kdf: standard,
  );
  expect(created.keyProtection, _locked);
  expect(created.workspaceProtection, _noDump);
  final title = createNativeTestCredential('temporary');
  final secret = _Editor();
  final value = secret.create();
  created.session.upsertRecord(title: title, secret: value);
  value.dispose();
  title.dispose();
  final bytes = created.session.serializeEncryptedContainer();
  created.session.dispose();
  master.dispose();
  final receipt = await store.create(
    displayName: 'Temporary',
    passwordHint: '',
    encryptedContainer: bytes,
  );
  final loaded = await store.read(receipt.entry);
  final credential = input.create();
  final opened = await ToolboxPasswordVaultV1.unlockAsync(
    encryptedContainer: loaded.bytes,
    credential: credential,
  );
  credential.dispose();
  expect(opened.keyProtection, _locked);
  expect(opened.workspaceProtection, _noDump);
  expect(
    CryptoNative.probeSecureMemory(_limit),
    CryptoNativeMemoryProtection.lockUnavailable,
  );
  page.passwordVaultV1AdoptOpenedSession(
    opened: opened,
    entry: receipt.entry,
    version: loaded.version,
    kdf: standard,
    rollbackTrust: PasswordVaultV1RollbackTrust.trusted,
  );
  final revealed = opened.session.revealField(
    opened.session.records().single.id,
    PasswordVaultV1RecordField.secret,
  );
  final expected = secret.create();
  expect(revealed.equals(expected), isTrue);
  expect(revealed.protection, _locked);
  expected.dispose();
  revealed.dispose();
  secret.invalidate();
  await tester.pump();
}

Future<void> _verifyAccess(_VaultPage page, _Editor editor) async {
  expect(await page.passwordVaultV1AuthorizeSecretAccess(), isTrue);
  expect(await page.passwordVaultV1AuthorizeSecretAccess(), isTrue);
  expect(editor.prompts, 1);
  page.passwordVaultV1SecuritySettings = const PasswordVaultV1SecuritySettings(
    idleLockSeconds: 300,
    clipboardTtlSeconds: 10,
    verifyEveryTime: true,
    secretAccessMode: PasswordVaultV1SecretAccessMode.vaultPassword,
  );
  expect(await page.passwordVaultV1AuthorizeSecretAccess(), isTrue);
  expect(await page.passwordVaultV1AuthorizeSecretAccess(), isTrue);
  expect(editor.prompts, 3);
  expect(
    page.passwordVaultV1AccessAuthorizationController.isAuthorized(
      page.passwordVaultV1Session!.lineage(),
    ),
    isFalse,
  );
}

Future<void> _useRecordActions(
  WidgetTester tester,
  _VaultPage page,
  _Editor input,
  ToolboxSecureSecretService service,
) async {
  final record = page.passwordVaultV1Records.single;
  final previous = input.prompts;
  page.passwordVaultV1LastStatus = null;
  final watch = Stopwatch()..start();
  await page.passwordVaultV1RevealRecord(record);
  expect(input.prompts, previous + 1);
  expect(page.passwordVaultV1LastStatus, isNull);
  // Leave the native reveal window open until its high-risk TTL expires.
  expect(watch.elapsed, greaterThanOrEqualTo(const Duration(seconds: 9)));
  await tester.pumpAndSettle();
  final copy = page.passwordVaultV1CopyRecord(record);
  final confirm = find.byKey(const ValueKey('crypto_clipboard_risk_continue'));
  for (var i = 0; i < 100 && confirm.evaluate().isEmpty; i++) {
    await tester.pump(const Duration(milliseconds: 100));
  }
  expect(confirm, findsOneWidget);
  expect(input.prompts, previous + 2);
  await tester.pumpAndSettle();
  await tester.tap(confirm);
  await tester.pumpAndSettle();
  await copy;
  try {
    expect(
      page.passwordVaultV1LastStatus?.messageKey,
      'toolbox.crypto.password_vault.v1_copied_native',
    );
    expect(
      page.passwordVaultV1AccessAuthorizationController.isAuthorized(
        page.passwordVaultV1Session!.lineage(),
      ),
      isFalse,
    );
  } finally {
    await service.clearOwnedClipboard();
  }
}

Future<void> _editFromDetails(
  WidgetTester tester,
  _VaultPage page,
  _Editor editor,
) async {
  final original = page.passwordVaultV1Records.single;
  final previous = editor.prompts;
  final details = page.passwordVaultV1OpenRecordDetails(original);
  await tester.pumpAndSettle();
  await tester.tap(
    find.byKey(const ValueKey('password_vault_v1_detail_edit_top')),
  );
  await tester.pumpAndSettle();
  final title = find.byKey(const ValueKey('password_vault_v1_record_title'));
  expect(title, findsOneWidget);
  await tester.enterText(title, 'Updated');
  await tester.pumpAndSettle();
  final save = find.byKey(const ValueKey('password_vault_v1_record_save'));
  await tester.ensureVisible(save);
  await tester.tap(save);
  for (var i = 0; i < 160 && save.evaluate().isNotEmpty; i++) {
    await tester.pump(const Duration(milliseconds: 100));
  }
  expect(save, findsNothing);
  await details;
  await tester.pumpAndSettle();
  expect(editor.prompts, previous + 1);
  expect(
    page.passwordVaultV1Records.single.revision,
    greaterThan(original.revision),
  );
  expect(page.passwordVaultV1Records.single.title, 'Updated');
  await page.passwordVaultV1RevealRecord(original);
  expect(
    editor.prompts,
    previous + 1,
    reason: 'Reject stale revisions before prompting',
  );
  expect(await page.passwordVaultV1ReauthenticateActiveVault(), isTrue);
}

Future<void> _copyAndEdit(
  _VaultPage page,
  ToolboxSecureSecretService service,
) async {
  final session = page.passwordVaultV1Session!;
  final record = session.records().single;
  final secret = session.revealField(
    record.id,
    PasswordVaultV1RecordField.secret,
  );
  final shown = await service.revealCredential(
    secret,
    const ToolboxSecureSecretReveal(
      title: 'Temporary',
      dismissLabel: 'Close',
      maximumDuration: Duration(seconds: 2),
    ),
  );
  expect(shown.completed, isTrue);
  final grant = SensitiveClipboardExitAuthorizationIssuer.issue(
    const Duration(seconds: 5),
    isCurrent: () => page.passwordVaultV1Session == session,
  );
  try {
    final result = await service.copyCredentialToClipboardWithExitAuthorization(
      secret,
      authorization: grant,
    );
    expect(result.completed, isTrue);
    expect(grant.consume(), isFalse);
  } finally {
    await service.clearOwnedClipboard();
    secret.dispose();
  }
  final input = _Editor();
  final next = input.create();
  final title = createNativeTestCredential('edited');
  session.upsertRecord(recordId: record.id, title: title, secret: next);
  final updated = session.revealField(
    record.id,
    PasswordVaultV1RecordField.secret,
  );
  expect(updated.equals(next), isTrue);
  expect(session.records().single.revision, greaterThan(record.revision));
  updated.dispose();
  next.dispose();
  title.dispose();
  input.invalidate();
}

Future<void> _exhaust(WidgetTester tester, _VaultPage page) async {
  final input = createSecureInputSession(
    kind: SensitiveValueKind.masterPassword,
    maximumUtf8Bytes: _limit,
  );
  final held = <CryptoNativeCredentialHandle>[];
  try {
    for (final size in [4096, 64]) {
      while (held.length < 1024 &&
          CryptoNative.probeSecureMemory(size) == _locked) {
        held.add(createNativeTestCredential('x' * size));
      }
    }
    expect(
      CryptoNative.probeSecureMemory(64),
      CryptoNativeMemoryProtection.lockUnavailable,
    );
    expect(await page.passwordVaultV1EnsureCredentialProtection(), isFalse);
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('secure_memory_blocked')), findsOneWidget);
    expect(
      find.byKey(const ValueKey('secure_memory_lock_continue')),
      findsNothing,
    );
    expect(
      () => createSecureInputSession(
        kind: SensitiveValueKind.masterPassword,
        maximumUtf8Bytes: _limit,
      ),
      throwsA(
        isA<CryptoNativeException>().having(
          (e) => e.code,
          'lock unavailable',
          11,
        ),
      ),
    );
    for (var i = 0; i < 64; i++) {
      input.insertScalar(65);
    }
    expect(
      () => input.insertScalar(65),
      throwsA(
        isA<CryptoNativeException>().having((e) => e.code, 'growth denied', 11),
      ),
    );
    expect(input.isActive, isFalse);
    await tester.tap(find.byKey(const ValueKey('secure_memory_lock_cancel')));
    await tester.pumpAndSettle();
  } finally {
    input.dispose();
    for (final credential in held) {
      credential.dispose();
    }
  }
  expect(await page.passwordVaultV1EnsureCredentialProtection(), isTrue);
}

// Use a separate channel for protocol faults. No physical sensor or actual
// Keystore enrollment is simulated by this test.
Future<void> _bindingContracts(_Editor input) async {
  const channel = MethodChannel('test/android_vault_binding');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final prompts = ToolboxNativePromptInteractionCoordinator();
  final binder = PlatformPasswordVaultBiometricBindingService(
    channel: channel,
    promptInteractionCoordinator: prompts,
  );
  final credential = input.create();
  final calls = <String>[];
  var abandon = false;
  messenger.setMockMethodCallHandler(channel, (call) async {
    calls.add(call.method);
    final args = call.arguments as Map;
    final reply = {
      'protocolVersion': args['protocolVersion'],
      'requestId': args['requestId'],
    };
    if (call.method == 'getCapabilities') {
      return {
        ...reply,
        'available': true,
        'securityLevel': 'software',
        'strongDeviceBinding': false,
      };
    }
    if (abandon && call.method == 'enroll') {
      prompts.updateLifecycle(ToolboxNativePromptHostLifecycle.paused);
    }
    return {
      ...reply,
      'status': switch (call.method) {
        'enroll' => 'prepared',
        'commitEnrollment' => 'enrolled',
        _ => 'cancelled',
      },
    };
  });
  Future<PasswordVaultBiometricEnrollmentResult> enroll() => binder.enroll(
    localVaultId: 'local',
    authenticatedVaultId: 'authenticated',
    viewId: 'primary',
    credentialGeneration: 1,
    credential: credential,
    localizedReason: 'Verify',
  );
  try {
    expect((await binder.capability()).available, isFalse);
    expect(
      (await enroll()).status,
      PasswordVaultBiometricEnrollmentStatus.enrolled,
    );
    abandon = true;
    expect(
      (await enroll()).status,
      PasswordVaultBiometricEnrollmentStatus.cancelled,
    );
    expect(calls, [
      'getCapabilities',
      'enroll',
      'commitEnrollment',
      'enroll',
      'abortEnrollment',
    ]);
  } finally {
    credential.dispose();
    messenger.setMockMethodCallHandler(channel, null);
    prompts.dispose();
  }
  await _recoveryContract();
}

Future<void> _recoveryContract() async {
  final backend = NativePasswordDerivationBackend();
  final factor = backend.randomSecret();
  final salt = base64Url
      .encode(List.generate(32, (_) => Random.secure().nextInt(256)))
      .replaceAll('=', '');
  final backup = backend.exportRecovery(factor, salt);
  final restored = backend.restoreRecovery(
    recoveryKey: backup.recoveryKey,
    profileSalt: salt,
    envelope: backup.envelope,
  );
  const channel = MethodChannel('test/android_derivation_binding');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final prompts = ToolboxNativePromptInteractionCoordinator();
  final binding = PlatformPasswordDerivationBiometrics(
    prompts,
    channel: channel,
  );
  String? staged;
  final calls = <String>[];
  messenger.setMockMethodCallHandler(channel, (call) async {
    calls.add(call.method);
    final args = call.arguments as Map;
    if (call.method == 'restore') staged = args['requestId'] as String;
    return {
      'protocolVersion': 1,
      'requestId': args['requestId'],
      'profileSalt': salt,
      'status': switch (call.method) {
        'restore' => 'prepared',
        'commitEnrollment'
            when staged != null && args['operationId'] == staged =>
          'accepted',
        _ => 'unavailable',
      },
    };
  });
  try {
    expect(restored.equals(factor), isTrue);
    expect(restored.protection, _locked);
    expect(
      () => backend.restoreRecovery(
        recoveryKey: factor,
        profileSalt: salt,
        envelope: backup.envelope,
      ),
      throwsA(isA<CryptoNativeException>()),
    );
    await expectLater(
      binding.unlock(salt, 'Verify'),
      throwsA(
        isA<DerivationBiometricException>().having(
          (error) => error.issue,
          'issue',
          BiometryIssue.unavailable,
        ),
      ),
    );
    expect(await binding.restore(salt, restored, 'Restore'), isTrue);
    expect(calls, ['unlock', 'restore', 'commitEnrollment']);
  } finally {
    messenger.setMockMethodCallHandler(channel, null);
    prompts.dispose();
    factor.dispose();
    restored.dispose();
    backup.recoveryKey.dispose();
  }
}
