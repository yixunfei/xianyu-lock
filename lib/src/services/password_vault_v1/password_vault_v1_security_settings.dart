import '../cipher_vault_settings_store.dart';

enum PasswordVaultV1SecretAccessMode {
  noVerification('none'),
  vaultPassword('vaultPassword'),
  biometricPreferred('biometricPreferred'),
  biometricOnly('biometricOnly');

  const PasswordVaultV1SecretAccessMode(this.wireValue);

  final String wireValue;

  static PasswordVaultV1SecretAccessMode? fromWireValue(Object? value) {
    for (final mode in values) {
      if (mode.wireValue == value) {
        return mode;
      }
    }
    return null;
  }
}

final class PasswordVaultV1SecuritySettings {
  const PasswordVaultV1SecuritySettings({
    required this.idleLockSeconds,
    required this.clipboardTtlSeconds,
    required this.secretAccessMode,
    this.verifyEveryTime = false,
  });

  static const defaults = PasswordVaultV1SecuritySettings(
    idleLockSeconds: 5 * 60,
    clipboardTtlSeconds: 15,
    secretAccessMode: PasswordVaultV1SecretAccessMode.vaultPassword,
  );

  static const strictDefaults = PasswordVaultV1SecuritySettings(
    idleLockSeconds: 60,
    clipboardTtlSeconds: 5,
    secretAccessMode: PasswordVaultV1SecretAccessMode.biometricOnly,
    verifyEveryTime: true,
  );

  static const allowedIdleLockSeconds = <int>[60, 3 * 60, 5 * 60, 15 * 60];
  static const allowedClipboardTtlSeconds = <int>[5, 10, 15, 30, 60];

  final int idleLockSeconds;
  final int clipboardTtlSeconds;
  final PasswordVaultV1SecretAccessMode secretAccessMode;
  final bool verifyEveryTime;

  // A different authentication method may admit a different principal.
  // A cached reveal grant never authorizes changes to this policy.
  bool requiresFreshPasswordFrom(PasswordVaultV1SecuritySettings previous) =>
      secretAccessMode != previous.secretAccessMode ||
      previous.verifyEveryTime && !verifyEveryTime ||
      idleLockSeconds > previous.idleLockSeconds ||
      clipboardTtlSeconds > previous.clipboardTtlSeconds;

  bool get isValid =>
      !(verifyEveryTime &&
          secretAccessMode == PasswordVaultV1SecretAccessMode.noVerification) &&
      allowedIdleLockSeconds.contains(idleLockSeconds) &&
      allowedClipboardTtlSeconds.contains(clipboardTtlSeconds);
}

final class PasswordVaultV1SecuritySettingsStore {
  PasswordVaultV1SecuritySettingsStore({CipherVaultSettingsStore? store})
    : _store =
          store ??
          CipherVaultSettingsStore(slotNamePrefix: 'password_vault_security');

  final CipherVaultSettingsStore _store;

  Future<PasswordVaultV1SecuritySettings> load() async {
    try {
      final payload = await _store.read();
      if (payload == null || payload['schema'] != 1) {
        return PasswordVaultV1SecuritySettings.defaults;
      }
      if (payload.containsKey('verifyEveryTime') &&
          payload['verifyEveryTime'] is! bool) {
        return PasswordVaultV1SecuritySettings.strictDefaults;
      }
      final settings = PasswordVaultV1SecuritySettings(
        verifyEveryTime: payload['verifyEveryTime'] == true,
        idleLockSeconds: _exactInt(payload['idleLockSeconds']) ?? -1,
        clipboardTtlSeconds: _exactInt(payload['clipboardTtlSeconds']) ?? -1,
        secretAccessMode:
            PasswordVaultV1SecretAccessMode.fromWireValue(
              payload['secretAccessMode'],
            ) ??
            PasswordVaultV1SecretAccessMode.vaultPassword,
      );
      return settings.isValid
          ? settings
          : PasswordVaultV1SecuritySettings.defaults;
    } on Object {
      return PasswordVaultV1SecuritySettings.defaults;
    }
  }

  Future<void> save(PasswordVaultV1SecuritySettings settings) {
    if (!settings.isValid) {
      throw ArgumentError.value(settings, 'settings');
    }
    return _store.write(<String, Object?>{
      'schema': 1,
      'idleLockSeconds': settings.idleLockSeconds,
      'clipboardTtlSeconds': settings.clipboardTtlSeconds,
      'secretAccessMode': settings.secretAccessMode.wireValue,
      'verifyEveryTime': settings.verifyEveryTime,
    });
  }

  int? _exactInt(Object? value) {
    if (value is int && value >= 0) {
      return value;
    }
    return null;
  }
}
