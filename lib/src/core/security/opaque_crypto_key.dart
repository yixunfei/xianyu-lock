/// Protection state reported by the native page-backed secure allocator.
enum CryptoNativeMemoryProtection {
  locked(1),
  unlockedWithSessionConsent(2),
  lockUnavailable(3),
  unsupported(4),
  unlockedNoDump(5);

  const CryptoNativeMemoryProtection(this.code);

  final int code;

  static CryptoNativeMemoryProtection fromCode(int code) {
    for (final value in values) {
      if (value.code == code) {
        return value;
      }
    }
    throw ArgumentError.value(code, 'code', 'Unknown memory protection state.');
  }
}

enum CryptoNativeMemoryLockFailureReason {
  none(0),
  platformUnsupported(1),
  lockCallFailed(2),
  workingSetQueryFailed(3),
  managedLockLimitExceeded(4),
  workingSetAdjustmentFailed(5),
  lockRetryFailed(6);

  const CryptoNativeMemoryLockFailureReason(this.code);

  final int code;

  static CryptoNativeMemoryLockFailureReason fromCode(int code) {
    for (final value in values) {
      if (value.code == code) {
        return value;
      }
    }
    throw ArgumentError.value(
      code,
      'code',
      'Unknown memory-lock failure reason.',
    );
  }
}

final class CryptoNativeSecureMemoryProbe {
  const CryptoNativeSecureMemoryProbe({
    required this.protection,
    required this.failureReason,
    required this.osErrorCode,
    required this.requestedBytes,
    required this.workingSetMinimumBytes,
    required this.workingSetMaximumBytes,
    required this.attemptedMinimumBytes,
  });

  final CryptoNativeMemoryProtection protection;
  final CryptoNativeMemoryLockFailureReason failureReason;
  final int osErrorCode;
  final int requestedBytes;
  final int workingSetMinimumBytes;
  final int workingSetMaximumBytes;
  final int attemptedMinimumBytes;
}

/// Opaque Rust-owned binary-key capability.
///
/// The interface intentionally exposes identity, public length and protection
/// metadata only. Implementations must not add a byte-copy operation.
abstract interface class CryptoNativeKeyHandle {
  int get handleForNativePlatformUse;

  int get length;

  CryptoNativeMemoryProtection get protection;

  CryptoNativeKeyHandle duplicate();

  void dispose();
}

/// Opaque Rust-owned text credential.
abstract interface class CryptoNativeCredentialHandle {
  int get handleForNativePlatformUse;

  int get utf8Length;

  int get utf16Length;

  int get unicodeScalarLength;

  CryptoNativeMemoryProtection get protection;

  CryptoNativeCredentialHandle duplicate();

  bool equals(CryptoNativeCredentialHandle other);

  void dispose();
}
