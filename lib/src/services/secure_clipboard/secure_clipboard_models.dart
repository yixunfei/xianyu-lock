const int toolboxSecureClipboardProtocolVersion = 1;
const int toolboxSecureClipboardMaximumTtlSeconds = 600;
const int toolboxSecureClipboardMaximumUtf8Bytes = 10 * 1024 * 1024;
const int toolboxSecureClipboardMinimumRequestIdLength = 16;
const int toolboxSecureClipboardMaximumRequestIdLength = 128;
const String toolboxSecureClipboardChannelName =
    'app.vocabulary.cipher_vault_toolbox/secure_clipboard';

enum ToolboxClipboardContentClass {
  otp,
  credential,
  privateKey,
  recoveredPlaintext,
  shamirMaterial,
  bearerLink,
  personalMetadata,
  integrityMetadata,
  encryptedEnvelope,
}

enum ToolboxClipboardWriteStatus {
  writtenWithPlatformHints,
  writtenOrdinary,
  knownNotWritten,
  indeterminate,
}

enum ToolboxSecureClipboardErrorCode {
  invalidTtl,
  emptyText,
  malformedUnicode,
  textTooLarge,
}

final class ToolboxSecureClipboardException implements Exception {
  const ToolboxSecureClipboardException(this.code);

  final ToolboxSecureClipboardErrorCode code;

  @override
  String toString() => 'ToolboxSecureClipboardException(${code.name})';
}

final class ToolboxSecureClipboardCapabilities {
  const ToolboxSecureClipboardCapabilities({
    required this.platformHintsAvailable,
    required this.nativeOrdinaryOwnedWriteAvailable,
    required this.maximumTtlSeconds,
    required this.maximumUtf8Bytes,
  });

  const ToolboxSecureClipboardCapabilities.ordinaryFallback()
    : platformHintsAvailable = false,
      nativeOrdinaryOwnedWriteAvailable = false,
      maximumTtlSeconds = toolboxSecureClipboardMaximumTtlSeconds,
      maximumUtf8Bytes = 256 * 1024;

  final bool platformHintsAvailable;
  final bool nativeOrdinaryOwnedWriteAvailable;
  final int maximumTtlSeconds;
  final int maximumUtf8Bytes;
}

final class ToolboxClipboardOwnership {
  const ToolboxClipboardOwnership.internal({
    required this.id,
    required this.native,
  });

  final String id;
  final bool native;
}

final class ToolboxClipboardWriteResult {
  const ToolboxClipboardWriteResult({
    required this.status,
    required this.cleanupScheduled,
    this.ownership,
  });

  const ToolboxClipboardWriteResult.knownNotWritten()
    : status = ToolboxClipboardWriteStatus.knownNotWritten,
      cleanupScheduled = false,
      ownership = null;

  const ToolboxClipboardWriteResult.indeterminate({
    this.cleanupScheduled = false,
    this.ownership,
  }) : status = ToolboxClipboardWriteStatus.indeterminate,
       assert(
         ownership != null || !cleanupScheduled,
         'Cleanup cannot be scheduled without an ownership capability.',
       );

  final ToolboxClipboardWriteStatus status;
  final bool cleanupScheduled;
  final ToolboxClipboardOwnership? ownership;

  bool get wasWritten =>
      status == ToolboxClipboardWriteStatus.writtenWithPlatformHints ||
      status == ToolboxClipboardWriteStatus.writtenOrdinary;
}

typedef ToolboxClipboardOrdinaryWriter = Future<void> Function(String text);
typedef ToolboxClipboardOrdinaryReader = Future<String?> Function();
