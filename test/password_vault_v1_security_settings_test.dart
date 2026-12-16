import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_store.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_security_settings.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late Directory directory;

  setUp(() async {
    directory = await Directory.systemTemp.createTemp('cvt-vault-settings-');
  });

  tearDown(() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  });

  test('uses fail-safe defaults for missing or invalid preferences', () async {
    final raw = CipherVaultSettingsStore(
      directoryProvider: () async => directory,
      slotNamePrefix: 'vault_test_security',
    );
    final store = PasswordVaultV1SecuritySettingsStore(store: raw);

    expect(
      await store.load(),
      isA<PasswordVaultV1SecuritySettings>()
          .having((value) => value.idleLockSeconds, 'idle', 300)
          .having((value) => value.clipboardTtlSeconds, 'clipboard', 15)
          .having(
            (value) => value.secretAccessMode,
            'secret access',
            PasswordVaultV1SecretAccessMode.vaultPassword,
          ),
    );
    await raw.write(<String, Object?>{
      'schema': 1,
      'idleLockSeconds': 0,
      'clipboardTtlSeconds': 600,
    });
    expect((await store.load()).idleLockSeconds, 300);
  });

  test('persists only bounded security choices', () async {
    final store = PasswordVaultV1SecuritySettingsStore(
      store: CipherVaultSettingsStore(
        directoryProvider: () async => directory,
        slotNamePrefix: 'vault_test_security',
      ),
    );
    const settings = PasswordVaultV1SecuritySettings(
      idleLockSeconds: 60,
      clipboardTtlSeconds: 5,
      secretAccessMode: PasswordVaultV1SecretAccessMode.biometricPreferred,
    );

    await store.save(settings);
    final loaded = await store.load();
    expect(loaded.idleLockSeconds, 60);
    expect(loaded.clipboardTtlSeconds, 5);
    expect(
      loaded.secretAccessMode,
      PasswordVaultV1SecretAccessMode.biometricPreferred,
    );
    expect(
      () => store.save(
        const PasswordVaultV1SecuritySettings(
          idleLockSeconds: 1,
          clipboardTtlSeconds: 5,
          secretAccessMode: PasswordVaultV1SecretAccessMode.vaultPassword,
        ),
      ),
      throwsArgumentError,
    );
  });

  _registerStrictModeTests(() => directory);
}

void _registerStrictModeTests(Directory Function() temporaryDirectory) {
  test(
    'strict mode survives storage and legacy schema 2 keeps the old window',
    () async {
      final raw = CipherVaultSettingsStore(
        directoryProvider: () async => temporaryDirectory(),
        slotNamePrefix: 'legacy',
      );
      final store = PasswordVaultV1SecuritySettingsStore(store: raw);
      final legacy = {
        'schema': 1,
        'idleLockSeconds': 300,
        'clipboardTtlSeconds': 15,
        'secretAccessMode': 'vaultPassword',
      };
      await raw.write(legacy);
      expect((await store.load()).verifyEveryTime, isFalse);
      await store.save(PasswordVaultV1SecuritySettings.strictDefaults);
      expect((await store.load()).verifyEveryTime, isTrue);
      await raw.write({...legacy, 'verifyEveryTime': 'false'});
      expect((await store.load()).verifyEveryTime, isTrue);
    },
  );

  test('loosening any access policy requires fresh vault verification', () {
    const previous = PasswordVaultV1SecuritySettings.strictDefaults;
    for (final mode in PasswordVaultV1SecretAccessMode.values) {
      final selected = PasswordVaultV1SecuritySettings(
        idleLockSeconds: 60,
        clipboardTtlSeconds: 5,
        secretAccessMode: mode,
        verifyEveryTime: mode != PasswordVaultV1SecretAccessMode.noVerification,
      );
      expect(
        selected.requiresFreshPasswordFrom(previous),
        mode != PasswordVaultV1SecretAccessMode.biometricOnly,
      );
    }
    for (final choice in [(60, 5, false), (180, 5, true), (60, 10, true)]) {
      expect(
        PasswordVaultV1SecuritySettings(
          idleLockSeconds: choice.$1,
          clipboardTtlSeconds: choice.$2,
          secretAccessMode: previous.secretAccessMode,
          verifyEveryTime: choice.$3,
        ).requiresFreshPasswordFrom(previous),
        isTrue,
      );
    }
    expect(
      const PasswordVaultV1SecuritySettings(
        idleLockSeconds: 60,
        clipboardTtlSeconds: 5,
        secretAccessMode: PasswordVaultV1SecretAccessMode.noVerification,
        verifyEveryTime: true,
      ).isValid,
      isFalse,
    );
  });
}
