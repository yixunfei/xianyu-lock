import 'steganography_service_engine.dart';
import '../../../../services/crypto_native/crypto_native.dart';

extension SteganographyPolicyOperations on SteganographyServiceEngine {
  void requireHighCostLocatorConfirmation(
    ToolboxSteganographyLocatorReadPlan plan, {
    required bool confirmed,
  }) {
    if (plan.locatorStrength != ToolboxSteganographyLocatorStrength.standard &&
        !confirmed) {
      throw const ToolboxSteganographyException(
        'High-cost locator KDF requires explicit confirmation.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  void validateMediaWriteBackend(ToolboxSteganographyMediaKind mediaKind) {
    switch (mediaKind) {
      case ToolboxSteganographyMediaKind.image:
      case ToolboxSteganographyMediaKind.audio:
      case ToolboxSteganographyMediaKind.video:
        return;
    }
  }

  void requireCarrierOverwriteConfirmation(bool confirmed) {
    if (!confirmed) {
      throw const ToolboxSteganographyException(
        'Carrier overwrite must be explicitly confirmed.',
      );
    }
  }

  void requireCapacityModeConfirmation(bool confirmed) {
    if (!confirmed) {
      throw const ToolboxSteganographyException(
        'Capacity mode requires explicit risk confirmation before writing.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  void requireCapacityFit(ToolboxSteganographyCapacityCheck check) {
    if (!check.fits) {
      final coverCapacity = check.coverCapacityBytes;
      final hiddenCapacity = check.hiddenCapacityBytes;
      if (check.dualLayer && coverCapacity != null && hiddenCapacity != null) {
        throw ToolboxSteganographyException(
          'Secret payload is too large for this carrier. Cover capacity: '
          '$coverCapacity B, cover needs: ${check.coverRequiredBytes ?? 0} B; '
          'hidden capacity: $hiddenCapacity B, hidden needs: '
          '${check.hiddenRequiredBytes ?? 0} B.',
          code: ToolboxSteganographyErrorCode.resourceLimit,
        );
      }
      throw ToolboxSteganographyException(
        'Secret payload is too large for this carrier. Capacity: '
        '${check.capacityBytes} B, need: ${check.requiredBytes} B.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  /// Performs the credential/resource portion of write preflight without
  /// entering a KDF. Callers may run this on the UI isolate before constructing
  /// a capacity request; the actual embed path repeats the same checks.
  void validateWriteCredentialPolicy({
    required ToolboxCryptoAlgorithm encryption,
    required ToolboxCryptoStrength strength,
    required CryptoNativeCredentialHandle? credential,
    required bool dualLayerEnabled,
    CryptoNativeCredentialHandle? coverCredential,
    Uint8List? keyFileBytes,
  }) {
    if (credential != null &&
        (credential.utf8Length <= 0 ||
            credential.utf8Length >
                ToolboxCryptoService.maxPassphraseUtf8Bytes)) {
      throw const ToolboxSteganographyException(
        'Protected credential is invalid.',
      );
    }
    if (keyFileBytes != null &&
        keyFileBytes.isNotEmpty &&
        (keyFileBytes.length < ToolboxCryptoService.minKeyFileBytes ||
            keyFileBytes.length > ToolboxCryptoService.maxKeyFileBytes)) {
      throw const ToolboxSteganographyException(
        'Key file length must be between 32 bytes and 1 MB.',
      );
    }
    if (dualLayerEnabled) {
      if (coverCredential == null || credential == null) {
        throw const ToolboxSteganographyException(
          'Dual-layer mode requires both passphrases.',
        );
      }
      if (coverCredential.equals(credential)) {
        throw const ToolboxSteganographyException(
          'Dual-layer passphrases must be different.',
        );
      }
    }
    if (encryption.requiresSecret &&
        credential == null &&
        (keyFileBytes == null || keyFileBytes.isEmpty)) {
      throw const ToolboxSteganographyException(
        'This encryption mode requires a passphrase or key file.',
      );
    }
    validateStegoWriteSecurity(
      encryption: encryption,
      strength: strength,
      keyFileBytes: keyFileBytes,
    );
  }

  void validateStegoWriteSecurity({
    required ToolboxCryptoAlgorithm encryption,
    required ToolboxCryptoStrength strength,
    required Uint8List? keyFileBytes,
  }) {
    if (!encryption.isAuthenticatedEncryption) {
      throw const ToolboxSteganographyException(
        'Steganography writes require authenticated encryption.',
      );
    }
    // T2: An independent key file is no longer *required* at extreme strength.
    // It is still strongly recommended; the non-blocking advisory is computed by
    // [stegoSecurityAdvisoryKeys] and surfaced in the UI. The "passphrase or key
    // file" soft check still runs at each embed entry point.
  }
}
