import '../crypto_native/crypto_native.dart';

enum SecureInputMode { flutterSecure, platformNative }

extension SecureInputModePolicy on SecureInputMode {
  /// The Flutter-owned surface is the high-risk path: it must not rely on
  /// system IME or accessibility semantics for credential entry.
  bool get isHighRisk => this == SecureInputMode.flutterSecure;
}

enum SensitiveValueKind {
  masterPassword,
  operationPassphrase,
  entryPassword,
  pin,
  privateKey,
  privateKeyPassphrase,
  decryptedDetail,
  clipboardText,
}

enum SecureInputSessionLifecycle { active, submitted, disposed }

final class SecureInputSnapshot {
  const SecureInputSnapshot({
    required this.utf8Length,
    required this.utf16Length,
    required this.unicodeScalarLength,
    required this.cursorScalarOffset,
    required this.epoch,
    required this.protection,
    required this.lifecycle,
  });

  final int utf8Length;
  final int utf16Length;
  final int unicodeScalarLength;
  final int cursorScalarOffset;
  final int epoch;
  final CryptoNativeMemoryProtection protection;
  final SecureInputSessionLifecycle lifecycle;

  bool get isEmpty => unicodeScalarLength == 0;
}

final class SecureInputExternalEdit {
  const SecureInputExternalEdit({
    required this.utf8Length,
    required this.utf16Length,
    required this.unicodeScalarLength,
    required this.cursorScalarOffset,
  });

  final int utf8Length;
  final int utf16Length;
  final int unicodeScalarLength;
  final int cursorScalarOffset;
}

/// Length metadata returned by a native edit that already mutated the bound
/// secure-input handle. UTF-8 length is deliberately omitted and must be read
/// back from the native credential metadata before the Dart snapshot changes.
final class SecureInputNativeEditResult {
  const SecureInputNativeEditResult({
    required this.utf16Length,
    required this.unicodeScalarLength,
    required this.cursorScalarOffset,
  });

  final int utf16Length;
  final int unicodeScalarLength;
  final int cursorScalarOffset;
}
