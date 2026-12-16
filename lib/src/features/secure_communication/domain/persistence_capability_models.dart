/// Atomic admission facts required by every recoverable MLS session.
///
/// Encrypted storage alone is insufficient: publishing sender state without a
/// durable barrier can reuse keys after a crash, while a rollbackable database
/// can restore already-consumed protocol state.
final class SecurePersistenceCapabilities {
  const SecurePersistenceCapabilities({
    required this.encryptedStorageAvailable,
    required this.durableTransactionsAvailable,
    required this.rollbackProtectionAvailable,
  });

  static const SecurePersistenceCapabilities unavailable =
      SecurePersistenceCapabilities(
        encryptedStorageAvailable: false,
        durableTransactionsAvailable: false,
        rollbackProtectionAvailable: false,
      );

  static const SecurePersistenceCapabilities fullyAvailable =
      SecurePersistenceCapabilities(
        encryptedStorageAvailable: true,
        durableTransactionsAvailable: true,
        rollbackProtectionAvailable: true,
      );

  final bool encryptedStorageAvailable;
  final bool durableTransactionsAvailable;
  final bool rollbackProtectionAvailable;

  bool get supportsRecoverableSessionState =>
      encryptedStorageAvailable &&
      durableTransactionsAvailable &&
      rollbackProtectionAvailable;
}
