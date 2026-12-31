import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/app/cipher_vault_settings_controller.dart';
import 'package:cipher_vault_toolbox/src/services/authentication_attempt_limiter.dart';
import 'package:cipher_vault_toolbox/src/services/authentication_attempt_state_repository.dart';
import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_store.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_policy.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_rule_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_models.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

late Directory directory;
late CipherVaultSettingsStore store;

void main() {
  setUp(() async {
    directory = await Directory.systemTemp.createTemp(
      'cipher_vault_settings_store_',
    );
    store = CipherVaultSettingsStore(directoryProvider: () async => directory);
  });

  test(
    'a failed theme write leaves the same option available for retry',
    () async {
      var fail = true;
      final controller = CipherVaultSettingsController(
        settingsStore: CipherVaultSettingsStore(
          directoryProvider: () async {
            if (fail) throw const FileSystemException('offline');
            return directory;
          },
        ),
      );
      addTearDown(controller.dispose);
      expect(
        await controller.setTheme(CipherVaultThemePreference.dark),
        isFalse,
      );
      expect(controller.theme, CipherVaultThemePreference.system);
      fail = false;
      expect(
        await controller.setTheme(CipherVaultThemePreference.dark),
        isTrue,
      );
      expect(controller.theme, CipherVaultThemePreference.dark);
    },
  );

  tearDown(() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  });

  _registerTwoSlotGenerationsRoundTripAndRetainThePreviousCommit();

  _registerACorruptNewestSlotFallsBackToTheLastCompleteGeneration();

  _registerConcurrentSavesAreSerializedInInvocationOrder();

  _registerOversizedPayloadIsRejectedBeforeAnySlotIsCreated();

  _registerInactiveSymlinkIsReplacedWithoutModifyingItsVictim();

  _registerSettingsControllerPersistsSecurityDefaultsThroughTheStore();

  _registerDisplaySecuritySettingsAreSafeAndPersistent();

  test('content paste defaults on and the opt-out survives restart', () async {
    await store.write(<String, Object?>{'schemaVersion': 1});
    final first = CipherVaultSettingsController(
      settingsStore: store,
      secureKeyboardRuleStore: _MemorySecureKeyboardRuleStore(),
    );
    addTearDown(first.dispose);
    await first.load();
    expect(first.allowContentPaste, isTrue);
    expect(first.retainNonSensitiveStateOnBlur, isFalse);
    await first.setRetainNonSensitiveStateOnBlur(true);

    await first.setAllowContentPaste(false);
    final reopened = CipherVaultSettingsController(
      settingsStore: store,
      secureKeyboardRuleStore: _MemorySecureKeyboardRuleStore(),
    );
    addTearDown(reopened.dispose);
    await reopened.load();
    expect(reopened.allowContentPaste, isFalse);
    expect(reopened.retainNonSensitiveStateOnBlur, isTrue);

    expect(await reopened.resetAppearance(), isTrue);
    expect(reopened.allowContentPaste, isFalse);
    expect(reopened.retainNonSensitiveStateOnBlur, isTrue);
    expect((await store.read())?['allowContentPaste'], isFalse);
  });

  _registerDisplayPreferenceFailureTests();

  _registerSecureKeyboardPolicyPersistence();

  _registerSecureInputModeRequiresNextStartupCommit();

  _registerFailedPlatformMigrationPreservesVisibleAndLockoutState();
}

void _registerDisplayPreferenceFailureTests() {
  test(
    'malformed stored paste preference does not enable clipboard reads',
    () async {
      await store.write({'schemaVersion': 1, 'allowContentPaste': 'false'});
      final controller = CipherVaultSettingsController(
        settingsStore: store,
        secureKeyboardRuleStore: _MemorySecureKeyboardRuleStore(),
      );
      addTearDown(controller.dispose);
      await controller.load();
      expect(controller.allowContentPaste, isFalse);
    },
  );
  test(
    'failed writes preserve both active display security settings',
    () async {
      final controller = CipherVaultSettingsController(
        settingsStore: CipherVaultSettingsStore(
          directoryProvider: () async =>
              throw FileSystemException('unavailable'),
        ),
      );
      addTearDown(controller.dispose);
      expect(
        await controller.setConfirmNewEncryptionCredentials(true),
        isFalse,
      );
      expect(controller.confirmNewEncryptionCredentials, isFalse);
      for (var retry = 0; retry < 2; retry++) {
        expect(
          await controller.stageSecureInputMode(SecureInputMode.platformNative),
          isFalse,
        );
        expect(controller.secureInputRestartRequired, isFalse);
      }
      expect(await controller.setRetainNonSensitiveStateOnBlur(true), isFalse);
      expect(await controller.setAllowContentPaste(false), isFalse);
      expect(controller.retainNonSensitiveStateOnBlur, isFalse);
      expect(controller.allowContentPaste, isTrue);
    },
  );
}

void _registerSecureInputModeRequiresNextStartupCommit() {
  test('secure input mode is staged and committed only on next load', () async {
    final first = CipherVaultSettingsController(settingsStore: store);
    addTearDown(first.dispose);

    expect(first.secureInputMode, SecureInputMode.flutterSecure);
    expect(first.secureInputRestartRequired, isFalse);

    await first.stageSecureInputMode(SecureInputMode.platformNative);

    expect(first.secureInputMode, SecureInputMode.flutterSecure);
    expect(first.pendingSecureInputMode, SecureInputMode.platformNative);
    expect(first.secureInputRestartRequired, isTrue);

    final reopened = CipherVaultSettingsController(
      settingsStore: CipherVaultSettingsStore(
        directoryProvider: () async => directory,
      ),
    );
    addTearDown(reopened.dispose);
    await reopened.load();

    expect(reopened.secureInputMode, SecureInputMode.platformNative);
    expect(reopened.pendingSecureInputMode, isNull);
    expect(reopened.secureInputRestartRequired, isFalse);
    expect((await store.read())?['pendingSecureInputMode'], isNull);
  });
}

void _registerDisplaySecuritySettingsAreSafeAndPersistent() {
  test(
    'display security settings default safely and persist after migration',
    () async {
      FlutterSecureStorage.setMockInitialValues(<String, String>{});
      final repository = _attemptRepository(directory);
      final first = CipherVaultSettingsController(
        settingsStore: store,
        attemptStateRepository: repository,
      );
      addTearDown(first.dispose);

      expect(first.usePlatformSecureAttemptStorage, isFalse);
      expect(first.suppressComplexCascadeNotice, isFalse);
      expect(first.confirmNewEncryptionCredentials, isFalse);
      expect(first.secureKeyboardPolicy, const SecureKeyboardPolicy());

      await first.setSuppressComplexCascadeNotice(true);
      await first.setConfirmNewEncryptionCredentials(true);
      await first.setSecureKeyboardRandomization(
        SecureKeyboardPageFamily.digits,
        SecureKeyboardRandomizationMode.perCharacter,
      );
      await first.setUsePlatformSecureAttemptStorage(true);

      expect(first.suppressComplexCascadeNotice, isTrue);
      expect(first.confirmNewEncryptionCredentials, isTrue);
      expect(
        first.secureKeyboardPolicy.digits,
        SecureKeyboardRandomizationMode.perCharacter,
      );
      expect(first.usePlatformSecureAttemptStorage, isTrue);
      expect(repository.usePlatformSecureStorage, isTrue);

      final reopenedRepository = _attemptRepository(directory);
      final reopened = CipherVaultSettingsController(
        settingsStore: CipherVaultSettingsStore(
          directoryProvider: () async => directory,
        ),
        attemptStateRepository: reopenedRepository,
      );
      addTearDown(reopened.dispose);
      await reopened.load();

      expect(reopened.suppressComplexCascadeNotice, isTrue);
      expect(reopened.confirmNewEncryptionCredentials, isTrue);
      expect(
        reopened.secureKeyboardPolicy.digits,
        SecureKeyboardRandomizationMode.perCharacter,
      );
      expect(reopened.usePlatformSecureAttemptStorage, isTrue);
      expect(reopenedRepository.usePlatformSecureStorage, isTrue);
    },
  );
}

void _registerSecureKeyboardPolicyPersistence() {
  group('secure keyboard settings', () {
    _registerSecureKeyboardRoundTripTest();
    _registerSecureKeyboardLoadMergeTest();
    _registerSecureKeyboardRollbackTests();
    _registerGateChangeTests();
    _registerSecureKeyboardProtectedWriteAndSerializationTests();
    _registerSecureKeyboardQueuedResetTest();
    _registerSecureKeyboardFailedResetTest();
  });
}

void _registerSecureKeyboardRoundTripTest() {
  test(
    'schema v1 persists public profile and protected keyboard rule',
    () async {
      final ruleStore = _MemorySecureKeyboardRuleStore();
      final controller = CipherVaultSettingsController(
        settingsStore: store,
        secureKeyboardRuleStore: ruleStore,
      );
      addTearDown(controller.dispose);

      expect(
        await controller.setSecureKeyboardRandomization(
          SecureKeyboardPageFamily.letters,
          SecureKeyboardRandomizationMode.off,
        ),
        isTrue,
      );
      expect(ruleStore.writeCount, 0);
      expect(await controller.setSecureKeyboardSystemAuthGate(true), isTrue);
      expect(ruleStore.writeCount, 1);

      final persisted = await store.read();
      expect(persisted?['schemaVersion'], 1);
      expect(
        persisted?['secureKeyboardPolicy'],
        controller.secureKeyboardPolicy.toPublicJson(),
      );
      final publicSideChannel =
          (persisted?['secureKeyboardPolicy']
                  as Map<Object?, Object?>)['sideChannel']
              as Map<Object?, Object?>;
      expect(publicSideChannel, isNot(contains('ruleTemplate')));
      expect(publicSideChannel, isNot(contains('ruleOffset')));
      expect(publicSideChannel, isNot(contains('layerScope')));
      expect(
        publicSideChannel,
        isNot(contains('privateAudioRouteFingerprint')),
      );
      expect(ruleStore.systemAuthGate, isTrue);
      expect(ruleStore.layerScope, SecureKeyboardLayerScope.digitsOnly);

      final reopened = CipherVaultSettingsController(
        settingsStore: CipherVaultSettingsStore(
          directoryProvider: () async => directory,
        ),
        secureKeyboardRuleStore: ruleStore,
      );
      addTearDown(reopened.dispose);
      await reopened.load();

      expect(
        reopened.secureKeyboardPolicy.letters,
        SecureKeyboardRandomizationMode.off,
      );
      expect(reopened.secureKeyboardPolicy.sideChannel.systemAuthGate, isTrue);
    },
  );
}

void _registerSecureKeyboardLoadMergeTest() {
  test(
    'public, protected, or failed reads independently require auth',
    () async {
      await store.write(<String, Object?>{
        'schemaVersion': 1,
        'secureKeyboardPolicy': const SecureKeyboardPolicy(
          sideChannel: SecureKeyboardSideChannelConfig(systemAuthGate: false),
        ).toPublicJson(),
      });
      final protectedController = CipherVaultSettingsController(
        settingsStore: store,
        secureKeyboardRuleStore: _MemorySecureKeyboardRuleStore()
          ..systemAuthGate = true,
      );
      addTearDown(protectedController.dispose);
      await protectedController.load();
      expect(
        protectedController.secureKeyboardPolicy.sideChannel.systemAuthGate,
        isTrue,
      );

      await store.write(<String, Object?>{
        'schemaVersion': 1,
        'secureKeyboardPolicy': const SecureKeyboardPolicy(
          sideChannel: SecureKeyboardSideChannelConfig(systemAuthGate: true),
        ).toPublicJson(),
      });
      final publicController = CipherVaultSettingsController(
        settingsStore: store,
        secureKeyboardRuleStore: _MemorySecureKeyboardRuleStore()
          ..systemAuthGate = false,
      );
      addTearDown(publicController.dispose);
      await publicController.load();
      expect(
        publicController.secureKeyboardPolicy.sideChannel.systemAuthGate,
        isTrue,
      );

      final failedController = CipherVaultSettingsController(
        settingsStore: store,
        secureKeyboardRuleStore: _MemorySecureKeyboardRuleStore()
          ..readError = const FileSystemException('simulated read failure'),
      );
      addTearDown(failedController.dispose);
      await failedController.load();
      expect(
        failedController.secureKeyboardPolicy.sideChannel.systemAuthGate,
        isTrue,
      );
    },
  );
}

void _registerGateChangeTests() {
  test(
    'the active gate protects direct, stale and mode-switch downgrades',
    () async {
      final ruleStore = _MemorySecureKeyboardRuleStore();
      final controller = CipherVaultSettingsController(
        settingsStore: store,
        secureKeyboardRuleStore: ruleStore,
      );
      addTearDown(controller.dispose);
      final stale = controller.secureKeyboardPolicy.sideChannel;
      expect(
        await controller.setSecureKeyboardSystemAuthGate(
          true,
          verify: () async => false,
        ),
        isFalse,
      );
      expect(
        await controller.setSecureKeyboardSystemAuthGate(
          true,
          verify: () async => true,
        ),
        isTrue,
      );
      expect(
        await controller.setSecureKeyboardSideChannelConfig(stale),
        isFalse,
      );
      expect(
        await controller.setSecureKeyboardSystemAuthGate(
          false,
          verify: () async => false,
        ),
        isFalse,
      );
      expect(
        await controller.stageSecureInputMode(SecureInputMode.platformNative),
        isFalse,
      );
      expect(controller.pendingSecureInputMode, isNull);
      expect(ruleStore.systemAuthGate, isTrue);
      expect(
        await controller.setSecureKeyboardSystemAuthGate(
          false,
          verify: () async => true,
        ),
        isTrue,
      );
      expect(
        controller.secureKeyboardPolicy.sideChannel.systemAuthGate,
        isFalse,
      );
    },
  );
}

void _registerSecureKeyboardRollbackTests() {
  test('public save failure restores the protected gate and memory', () async {
    var storageAvailable = true;
    final failingStore = CipherVaultSettingsStore(
      directoryProvider: () async {
        if (!storageAvailable) {
          throw const FileSystemException('simulated settings failure');
        }
        return directory;
      },
    );
    final ruleStore = _MemorySecureKeyboardRuleStore();
    final controller = CipherVaultSettingsController(
      settingsStore: failingStore,
      secureKeyboardRuleStore: ruleStore,
    );
    addTearDown(controller.dispose);
    expect(await controller.setSecureKeyboardSystemAuthGate(true), isTrue);
    final previous = controller.secureKeyboardPolicy;
    storageAvailable = false;

    final saved = await controller.setSecureKeyboardSystemAuthGate(
      false,
      verify: () async => true,
    );

    expect(saved, isFalse);
    expect(controller.secureKeyboardPolicy, previous);
    expect(ruleStore.systemAuthGate, isTrue);
  });

  test('randomization changes do not depend on protected storage', () async {
    final ruleStore = _MemorySecureKeyboardRuleStore()
      ..writeError = const FileSystemException('simulated protected failure');
    final controller = CipherVaultSettingsController(
      settingsStore: store,
      secureKeyboardRuleStore: ruleStore,
    );
    addTearDown(controller.dispose);

    final saved = await controller.setSecureKeyboardRandomization(
      SecureKeyboardPageFamily.digits,
      SecureKeyboardRandomizationMode.off,
    );

    expect(saved, isTrue);
    expect(
      controller.secureKeyboardPolicy.digits,
      SecureKeyboardRandomizationMode.off,
    );
    expect(ruleStore.writeCount, 0);
  });
}

void _registerSecureKeyboardProtectedWriteAndSerializationTests() {
  test('protected write failure leaves public and memory unchanged', () async {
    final ruleStore = _MemorySecureKeyboardRuleStore()
      ..writeError = const FileSystemException('simulated protected failure');
    final controller = CipherVaultSettingsController(
      settingsStore: store,
      secureKeyboardRuleStore: ruleStore,
    );
    addTearDown(controller.dispose);

    final saved = await controller.setSecureKeyboardSystemAuthGate(true);

    expect(saved, isFalse);
    expect(controller.secureKeyboardPolicy, const SecureKeyboardPolicy());
    expect(await store.read(), isNull);
  });

  test(
    'theme waits for a keyboard commit and cannot overwrite its snapshot',
    () async {
      final firstWriteEntered = Completer<void>();
      final releaseFirstWrite = Completer<void>();
      var directoryRequests = 0;
      final serializedStore = CipherVaultSettingsStore(
        directoryProvider: () async {
          directoryRequests += 1;
          if (directoryRequests == 1) {
            firstWriteEntered.complete();
            await releaseFirstWrite.future;
          }
          return directory;
        },
      );
      final ruleStore = _MemorySecureKeyboardRuleStore();
      final controller = CipherVaultSettingsController(
        settingsStore: serializedStore,
        secureKeyboardRuleStore: ruleStore,
      );
      addTearDown(controller.dispose);

      final gateUpdate = controller.setSecureKeyboardSystemAuthGate(true);
      await firstWriteEntered.future.timeout(const Duration(seconds: 5));
      final themeUpdate = controller.setTheme(CipherVaultThemePreference.dark);

      expect(controller.theme, CipherVaultThemePreference.system);
      releaseFirstWrite.complete();
      expect(await gateUpdate, isTrue);
      await themeUpdate;

      final reopened = CipherVaultSettingsController(
        settingsStore: CipherVaultSettingsStore(
          directoryProvider: () async => directory,
        ),
        secureKeyboardRuleStore: ruleStore,
      );
      addTearDown(reopened.dispose);
      await reopened.load();
      expect(reopened.theme, CipherVaultThemePreference.dark);
      expect(reopened.secureKeyboardPolicy.sideChannel.systemAuthGate, isTrue);
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );
}

void _registerSecureKeyboardQueuedResetTest() {
  test('reset runs after a pending settings transaction', () async {
    final firstWriteEntered = Completer<void>();
    final releaseFirstWrite = Completer<void>();
    var directoryRequests = 0;
    final serializedStore = CipherVaultSettingsStore(
      directoryProvider: () async {
        directoryRequests += 1;
        if (directoryRequests == 1) {
          firstWriteEntered.complete();
          await releaseFirstWrite.future;
        }
        return directory;
      },
    );
    final ruleStore = _MemorySecureKeyboardRuleStore();
    final controller = CipherVaultSettingsController(
      settingsStore: serializedStore,
      secureKeyboardRuleStore: ruleStore,
    );
    addTearDown(controller.dispose);

    final update = controller.setSecureKeyboardRandomization(
      SecureKeyboardPageFamily.symbols,
      SecureKeyboardRandomizationMode.off,
    );
    await firstWriteEntered.future.timeout(const Duration(seconds: 5));
    final reset = controller.resetAppearance();
    releaseFirstWrite.complete();

    expect(await update, isTrue);
    expect(await reset, isTrue);
    expect(
      controller.secureKeyboardPolicy,
      const SecureKeyboardPolicy(symbols: SecureKeyboardRandomizationMode.off),
    );
    expect(ruleStore.systemAuthGate, isNull);

    final reopened = CipherVaultSettingsController(
      settingsStore: CipherVaultSettingsStore(
        directoryProvider: () async => directory,
      ),
      secureKeyboardRuleStore: ruleStore,
    );
    addTearDown(reopened.dispose);
    await reopened.load();
    expect(
      reopened.secureKeyboardPolicy,
      const SecureKeyboardPolicy(symbols: SecureKeyboardRandomizationMode.off),
    );
  }, timeout: const Timeout(Duration(seconds: 10)));
}

void _registerSecureKeyboardFailedResetTest() {
  test('appearance reset never requests protected rule deletion', () async {
    final ruleStore = _MemorySecureKeyboardRuleStore()
      ..systemAuthGate = true
      ..deleteError = const FileSystemException(
        'simulated protected deletion failure',
      );
    final controller = CipherVaultSettingsController(
      settingsStore: store,
      secureKeyboardRuleStore: ruleStore,
    );
    addTearDown(controller.dispose);
    await controller.load();

    expect(await controller.resetAppearance(), isTrue);
    expect(ruleStore.deleteCount, 0);
    expect(ruleStore.systemAuthGate, isTrue);

    expect(controller.secureKeyboardPolicy.sideChannel.systemAuthGate, isTrue);
    expect(
      (await store.read())?['secureKeyboardPolicy'],
      const SecureKeyboardPolicy(
        sideChannel: SecureKeyboardSideChannelConfig(systemAuthGate: true),
      ).toPublicJson(),
    );
  });
}

void _registerFailedPlatformMigrationPreservesVisibleAndLockoutState() {
  test(
    'failed platform migration keeps the visible setting and file lockout',
    () async {
      FlutterSecureStorage.setMockInitialValues(<String, String>{});
      var storageAvailable = true;
      Future<Directory> directoryProvider() async {
        if (!storageAvailable) {
          throw const FileSystemException('simulated app-private failure');
        }
        return directory;
      }

      final attemptStore = CipherVaultSettingsStore(
        directoryProvider: directoryProvider,
        slotNamePrefix: 'cipher_vault_auth_attempts',
      );
      final repository = AuthenticationAttemptStateRepository(
        fileStore: attemptStore,
        secureStorage: const FlutterSecureStorage(),
      );
      final limiter = AuthenticationAttemptLimiter(
        namespace: 'settings-test',
        repository: repository,
      );
      final startedAt = DateTime.utc(2026, 7, 25, 12);
      for (var index = 0; index < 5; index += 1) {
        await limiter.registerFailure(
          'vault-a',
          now: startedAt.add(Duration(seconds: index)),
        );
      }

      final controller = CipherVaultSettingsController(
        settingsStore: store,
        attemptStateRepository: repository,
      );
      addTearDown(controller.dispose);
      storageAvailable = false;

      await expectLater(
        controller.setUsePlatformSecureAttemptStorage(true),
        throwsA(isA<FileSystemException>()),
      );
      expect(controller.usePlatformSecureAttemptStorage, isFalse);
      expect(repository.usePlatformSecureStorage, isFalse);

      storageAvailable = true;
      final reopenedLimiter = AuthenticationAttemptLimiter(
        namespace: 'settings-test',
        repository: AuthenticationAttemptStateRepository(
          fileStore: CipherVaultSettingsStore(
            directoryProvider: directoryProvider,
            slotNamePrefix: 'cipher_vault_auth_attempts',
          ),
          secureStorage: const FlutterSecureStorage(),
        ),
      );
      expect(
        await reopenedLimiter.remainingForKey(
          'vault-a',
          now: startedAt.add(const Duration(minutes: 1)),
        ),
        const Duration(minutes: 4, seconds: 4),
      );
    },
  );
}

AuthenticationAttemptStateRepository _attemptRepository(Directory directory) {
  return AuthenticationAttemptStateRepository(
    fileStore: CipherVaultSettingsStore(
      directoryProvider: () async => directory,
      slotNamePrefix: 'cipher_vault_auth_attempts',
    ),
    secureStorage: const FlutterSecureStorage(),
  );
}

void _registerTwoSlotGenerationsRoundTripAndRetainThePreviousCommit() {
  test(
    'two-slot generations round-trip and retain the previous commit',
    () async {
      await store.write(<String, Object?>{
        'schemaVersion': 1,
        'defaultCryptoStrength': 'standard',
      });
      await store.write(<String, Object?>{
        'schemaVersion': 1,
        'defaultCryptoStrength': 'strong',
      });

      expect(await store.read(), <String, Object?>{
        'schemaVersion': 1,
        'defaultCryptoStrength': 'strong',
      });
      expect(
        await File(path.join(directory.path, 'cipher_vault_settings.a.cvs'))
            .exists(),
        isTrue,
      );
      expect(
        await File(path.join(directory.path, 'cipher_vault_settings.b.cvs'))
            .exists(),
        isTrue,
      );
    },
  );
}

void _registerACorruptNewestSlotFallsBackToTheLastCompleteGeneration() {
  test(
    'a corrupt newest slot falls back to the last complete generation',
    () async {
      await store.write(<String, Object?>{'value': 'previous'});
      await store.write(<String, Object?>{'value': 'newest'});
      final newest = File(
        path.join(directory.path, 'cipher_vault_settings.b.cvs'),
      );
      final bytes = await newest.readAsBytes();
      bytes[bytes.length ~/ 2] ^= 0xff;
      await newest.writeAsBytes(bytes, flush: true);

      expect(await store.read(), <String, Object?>{'value': 'previous'});
    },
  );
}

void _registerConcurrentSavesAreSerializedInInvocationOrder() {
  test('concurrent saves are serialized in invocation order', () async {
    final first = store.write(<String, Object?>{'value': 1});
    final second = store.write(<String, Object?>{'value': 2});
    final third = store.write(<String, Object?>{'value': 3});

    await Future.wait(<Future<void>>[first, second, third]);

    expect(await store.read(), <String, Object?>{'value': 3});
  });
}

void _registerOversizedPayloadIsRejectedBeforeAnySlotIsCreated() {
  test('oversized payload is rejected before any slot is created', () async {
    expect(
      () => store.write(<String, Object?>{
        'value': List<String>.filled(
          CipherVaultSettingsStore.maximumPayloadBytes,
          'x',
        ).join(),
      }),
      throwsFormatException,
    );
    expect(await directory.list().toList(), isEmpty);
  });
}

void _registerInactiveSymlinkIsReplacedWithoutModifyingItsVictim() {
  test('inactive symlink is replaced without modifying its victim', () async {
    await store.write(<String, Object?>{'value': 'previous'});
    final victim = File(path.join(directory.path, 'victim.bin'));
    final victimBytes = Uint8List.fromList(<int>[7, 11, 13, 17, 19]);
    await victim.writeAsBytes(victimBytes, flush: true);
    final inactive = Link(
      path.join(directory.path, 'cipher_vault_settings.b.cvs'),
    );
    try {
      await inactive.create(victim.path);
    } on FileSystemException {
      markTestSkipped('Symbolic links are unavailable on this host.');
      return;
    }

    await store.write(<String, Object?>{'value': 'new'});

    expect(await victim.readAsBytes(), victimBytes);
    expect(
      await FileSystemEntity.type(inactive.path, followLinks: false),
      FileSystemEntityType.file,
    );
    expect(await store.read(), <String, Object?>{'value': 'new'});
  });
}

void _registerSettingsControllerPersistsSecurityDefaultsThroughTheStore() {
  test(
    'settings controller persists security defaults through the store',
    () async {
      final first = CipherVaultSettingsController(settingsStore: store);
      addTearDown(first.dispose);
      await first.setDefaultCryptoStrength(ToolboxCryptoStrength.strong);
      await first.setDefaultPasswordVaultStrength(
        ToolboxPasswordVaultStrength.extreme,
      );

      final reopened = CipherVaultSettingsController(
        settingsStore: CipherVaultSettingsStore(
          directoryProvider: () async => directory,
        ),
      );
      addTearDown(reopened.dispose);
      await reopened.load();

      expect(reopened.defaultCryptoStrength, ToolboxCryptoStrength.strong);
      expect(
        reopened.defaultPasswordVaultStrength,
        ToolboxPasswordVaultStrength.extreme,
      );
    },
  );
}

final class _MemorySecureKeyboardRuleStore implements SecureKeyboardRuleStore {
  SecureKeyboardProtectedRule? _rule;
  SecureKeyboardProtectedLayerScope? _layerScope;
  Object? readError;
  Object? writeError;
  int deleteCount = 0;
  Object? deleteError;
  Object? deleteLayerScopeError;
  int writeCount = 0;

  bool? get systemAuthGate => _rule?.systemAuthGate;

  set systemAuthGate(bool? value) {
    if (value == null) {
      _rule = null;
      _layerScope = null;
      return;
    }
    final config = SecureKeyboardSideChannelConfig(
      ruleRevision: 1,
      systemAuthGate: value,
    );
    _rule = config.protectedRule;
    _layerScope = config.protectedLayerScope;
  }

  SecureKeyboardLayerScope? get layerScope => _layerScope?.scope;

  @override
  Future<SecureKeyboardProtectedRule?> read() async {
    final error = readError;
    if (error != null) {
      throw error;
    }
    return _rule;
  }

  @override
  Future<SecureKeyboardProtectedLayerScope?> readLayerScope() async {
    final error = readError;
    if (error != null) {
      throw error;
    }
    return _layerScope;
  }

  @override
  Future<void> write(SecureKeyboardProtectedRule rule) async {
    writeCount += 1;
    final error = writeError;
    if (error != null) {
      throw error;
    }
    _rule = rule;
  }

  @override
  Future<void> writeLayerScope(SecureKeyboardProtectedLayerScope scope) async {
    final error = writeError;
    if (error != null) {
      throw error;
    }
    _layerScope = scope;
  }

  @override
  Future<void> delete() async {
    deleteCount++;
    final error = deleteError;
    if (error != null) {
      throw error;
    }
    _rule = null;
  }

  @override
  Future<void> deleteLayerScope() async {
    final error = deleteLayerScopeError;
    if (error != null) {
      throw error;
    }
    _layerScope = null;
  }
}
