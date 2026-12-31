import '../crypto_native/crypto_native.dart';
import '../secure_input/secure_input_models.dart';

const toolboxSecureSecretChannelName =
    'app.vocabulary.cipher_vault_toolbox/secure_secret';
const toolboxSecureSecretProtocolVersion = 1;

enum ToolboxSecureInputFailureReason {
  runtimeNotInstalled,
  runtimeBlocked,
  displayProtectionPending,
  displayProtectionDenied,
  protectedDisplayUnsupported,
  nativeCoreUnavailable,
  navigatorUnavailable,
  sessionCreationFailed,
  keyboardInitializationFailed,
  hostNotForeground,
  pluginUnavailable,
  protocolRejected,
  platformRejected,
  unexpectedFailure,
}

enum ToolboxSecureInputRecoveryAction {
  retryInForeground,
  closeOtherPromptAndRetry,
  restartApplication,
  useSupportedDevice,
  reviewMemoryProtection,
  repairInstallation,
}

/// Sanitized failure context that is safe to present or log.
///
/// [operation] must be an application-owned identifier. It must never contain
/// prompt copy, credentials, paths, raw exceptions, or stack traces.
final class ToolboxSecureInputDiagnostic {
  const ToolboxSecureInputDiagnostic({
    required this.reason,
    required this.operation,
    required this.recoveryAction,
    this.nativeCode,
  }) : assert(operation.length > 0 && operation.length <= 96);

  final ToolboxSecureInputFailureReason reason;
  final String operation;
  final ToolboxSecureInputRecoveryAction recoveryAction;
  final int? nativeCode;
}

final class ToolboxSecureSecretCapabilities {
  const ToolboxSecureSecretCapabilities({
    required this.available,
    required this.maximumUtf8Bytes,
    this.diagnostic,
  });

  final bool available;
  final int maximumUtf8Bytes;
  final ToolboxSecureInputDiagnostic? diagnostic;
}

final class ToolboxSecureSecretPrompt {
  const ToolboxSecureSecretPrompt({
    required this.title,
    required this.message,
    required this.confirmLabel,
    required this.cancelLabel,
    required this.invalidLabel,
    required this.maximumUtf8Bytes,
    this.allowEmpty = false,
    this.kind = SensitiveValueKind.operationPassphrase,
    this.allowSystemIme = false,
    this.payloadPasteLabel,
  });

  final String title;
  final String message;
  final String confirmLabel;
  final String cancelLabel;
  final String invalidLabel;
  final int maximumUtf8Bytes;
  final bool allowEmpty;
  final SensitiveValueKind kind;

  /// Requests the dedicated native payload prompt so the user's platform IME
  /// can compose Unicode text without placing the real value in a Dart text
  /// buffer. This is intentionally opt-in and is validated by the service
  /// against [SensitiveValueKind.decryptedDetail].
  final bool allowSystemIme;

  /// Enables clipboard paste in the dedicated payload prompt.
  final String? payloadPasteLabel;
}

final class ToolboxSecureSecretReveal {
  const ToolboxSecureSecretReveal({
    required this.title,
    required this.dismissLabel,
    required this.maximumDuration,
  });

  final String title;
  final String dismissLabel;
  final Duration maximumDuration;
}

enum ToolboxSecureSecretStatus {
  accepted,
  cancelled,
  busy,
  unavailable,
  lockUnavailable,
  invalid,
}

final class ToolboxSecureSecretResult {
  const ToolboxSecureSecretResult._({
    required this.status,
    required this.credential,
    required this.nativeCode,
    required this.diagnostic,
  });

  factory ToolboxSecureSecretResult.accepted(
    CryptoNativeCredentialHandle credential,
  ) => ToolboxSecureSecretResult._(
    status: ToolboxSecureSecretStatus.accepted,
    credential: credential,
    nativeCode: null,
    diagnostic: null,
  );

  factory ToolboxSecureSecretResult.outcome(
    ToolboxSecureSecretStatus status, {
    int? nativeCode,
    ToolboxSecureInputDiagnostic? diagnostic,
  }) {
    if (status == ToolboxSecureSecretStatus.accepted) {
      throw ArgumentError.value(status, 'status');
    }
    return ToolboxSecureSecretResult._(
      status: status,
      credential: null,
      nativeCode: diagnostic?.nativeCode ?? nativeCode,
      diagnostic: diagnostic,
    );
  }

  final ToolboxSecureSecretStatus status;
  final CryptoNativeCredentialHandle? credential;
  final int? nativeCode;
  final ToolboxSecureInputDiagnostic? diagnostic;
}

enum ToolboxSecureSecretActionStatus {
  completed,
  clipboardUnconfirmed,
  cancelled,
  busy,
  unavailable,
  invalid,
}

final class ToolboxSecureSecretActionResult {
  const ToolboxSecureSecretActionResult({
    required this.status,
    this.nativeCode,
  });

  final ToolboxSecureSecretActionStatus status;
  final int? nativeCode;

  bool get completed => status == ToolboxSecureSecretActionStatus.completed;
}

enum ToolboxSecureSecretPasteStatus {
  completed,
  empty,
  nonText,
  tooLarge,
  malformed,
  busy,
  unavailable,
  invalid,
}

final class ToolboxSecureSecretPasteResult {
  const ToolboxSecureSecretPasteResult({
    required this.status,
    this.edit,
    this.nativeCode,
  });

  final ToolboxSecureSecretPasteStatus status;
  final SecureInputExternalEdit? edit;
  final int? nativeCode;

  bool get completed => status == ToolboxSecureSecretPasteStatus.completed;
}

enum ToolboxSecureMemoryCategory { credentialOrKey, argon2Workspace }

final class ToolboxSecureMemoryRisk {
  const ToolboxSecureMemoryRisk({
    required this.category,
    required this.protection,
    required this.requestedBytes,
    this.failureReason = CryptoNativeMemoryLockFailureReason.none,
    this.osErrorCode = 0,
    this.workingSetMinimumBytes = 0,
    this.workingSetMaximumBytes = 0,
    this.attemptedMinimumBytes = 0,
  });

  final ToolboxSecureMemoryCategory category;
  final CryptoNativeMemoryProtection protection;
  final int requestedBytes;
  final CryptoNativeMemoryLockFailureReason failureReason;
  final int osErrorCode;
  final int workingSetMinimumBytes;
  final int workingSetMaximumBytes;
  final int attemptedMinimumBytes;

  bool get requiresExplicitConsent =>
      protection == CryptoNativeMemoryProtection.lockUnavailable ||
      protection == CryptoNativeMemoryProtection.unsupported;
}
