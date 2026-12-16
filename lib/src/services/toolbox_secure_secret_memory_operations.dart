import 'crypto_native/crypto_native.dart';
import 'secure_secret/secure_secret_models.dart';
import 'toolbox_secure_secret_base.dart';

mixin MemoryOperations on ToolboxSecureSecretDelegateBase {
  ToolboxSecureMemoryRisk probeCredentialMemory({int bytes = 4096}) =>
      _probe(ToolboxSecureMemoryCategory.credentialOrKey, bytes);
  ToolboxSecureMemoryRisk probeArgon2Workspace({required int memoryKib}) {
    if (memoryKib <= 0 || memoryKib > 256 * 1024) {
      throw ArgumentError.value(memoryKib, 'memoryKib');
    }
    return _riskFromReport(
      ToolboxSecureMemoryCategory.argon2Workspace,
      CryptoNative.probeArgon2WorkspaceDetailed(memoryKib * 1024),
    );
  }

  void authorizeDegradedProtectionForCurrentSession() {
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
  }

  void revokeDegradedProtectionForCurrentSession() {
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: false);
  }

  ToolboxSecureMemoryRisk _probe(
    ToolboxSecureMemoryCategory category,
    int bytes,
  ) {
    if (bytes <= 0) {
      throw ArgumentError.value(bytes, 'bytes');
    }
    return _riskFromReport(
      category,
      CryptoNative.probeSecureMemoryDetailed(bytes),
    );
  }

  ToolboxSecureMemoryRisk _riskFromReport(
    ToolboxSecureMemoryCategory category,
    CryptoNativeSecureMemoryProbe report,
  ) {
    return ToolboxSecureMemoryRisk(
      category: category,
      protection: report.protection,
      requestedBytes: report.requestedBytes,
      failureReason: report.failureReason,
      osErrorCode: report.osErrorCode,
      workingSetMinimumBytes: report.workingSetMinimumBytes,
      workingSetMaximumBytes: report.workingSetMaximumBytes,
      attemptedMinimumBytes: report.attemptedMinimumBytes,
    );
  }
}
