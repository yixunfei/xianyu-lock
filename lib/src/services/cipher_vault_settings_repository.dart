abstract interface class CipherVaultSettingsRepository {
  Future<Map<String, Object?>?> read();

  Future<void> write(Map<String, Object?> payload);
}
