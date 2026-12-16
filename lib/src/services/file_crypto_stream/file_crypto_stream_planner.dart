import 'file_crypto_stream_dependencies.dart';
import 'file_crypto_stream_models.dart';
import 'file_crypto_stream_support.dart';

@internal
final class FileCryptoStreamPlanner extends FileCryptoStreamSupport {
  FileCryptoStreamPlanner(super.runtime);

  /// Returns the wire-frozen CVFILE01 KDF cost for a UI strength label.
  ///
  /// Admission and confirmation callers should use this mapping instead of
  /// the mutable application-level [ToolboxCryptoStrength] convenience
  /// getters, which are not part of the file-format contract.
  ToolboxCryptoFileKdfCost kdfCostForStrength(ToolboxCryptoStrength strength) {
    return fileCryptoKdfProfileForStrength(strength).toPublicCost();
  }

  ToolboxCryptoFileKdfCost inspectHeaderPrefix(Uint8List prefix) {
    return fileCryptoHeaderManifestCodec.inspectHeaderPrefix(prefix);
  }

  /// Returns a no-KDF upper bound for the resulting CVFILE01 container.
  ///
  /// Target-based policies return their exact target. Compact mode returns the
  /// worst case implied by [maximumRandomCoverChunks], making this suitable for
  /// storage and admission checks before encryption starts.
  int estimateMaximumEnvelopeLength({
    required int plainLength,
    ToolboxCryptoAlgorithm algorithm = ToolboxCryptoAlgorithm.xchacha20Poly1305,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    int derivedKeyMaterialBits = 256,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoFilePaddingPolicy paddingPolicy =
        ToolboxCryptoFilePaddingPolicy.compact,
    int? fixedTargetBytes,
    int maximumRandomCoverChunks = 0,
    String? recipientPublicKeyText,
  }) {
    fileCryptoValidatePlainLength(plainLength);
    validateSymmetricKeyBits(keyBits);
    fileCryptoValidateDerivedKeyMaterialBits(derivedKeyMaterialBits);
    final filePlan = fileCryptoPlanForEncryption(
      algorithm: algorithm,
      keyBits: keyBits,
      cascade: cascade,
    );
    if (maximumRandomCoverChunks < 0 ||
        maximumRandomCoverChunks > maxRandomCoverChunks) {
      throw const ToolboxCryptoException('Cover chunk limit is invalid.');
    }
    final cipherChunkBytes = fileCryptoCipherChunkBytesForStages(
      filePlan.stages,
    );
    final recipientCapsuleBytes = recipientPublicKeyText == null
        ? 0
        : fileCryptoEstimateRecipientKeyCapsuleLength(recipientPublicKeyText);
    final headerBytes = fileCryptoMinimumHeaderBytes + recipientCapsuleBytes;
    final compactChunkCount = (plainLength ~/ chunkBytes) + 1;
    final minimumBytes = fileCryptoCheckedEnvelopeLength(
      headerBytes: headerBytes,
      chunkCount: compactChunkCount,
      cipherChunkBytes: cipherChunkBytes,
      lastChunkPlainBytes: chunkBytes,
    );
    final requestedMinimumBytes = fileCryptoCheckedEnvelopeLength(
      headerBytes: headerBytes,
      chunkCount: compactChunkCount + maximumRandomCoverChunks,
      cipherChunkBytes: cipherChunkBytes,
      lastChunkPlainBytes: chunkBytes,
    );
    return switch (paddingPolicy) {
      ToolboxCryptoFilePaddingPolicy.compact => fileCryptoCheckedEnvelopeLength(
        headerBytes: headerBytes,
        chunkCount: compactChunkCount + maximumRandomCoverChunks,
        cipherChunkBytes: cipherChunkBytes,
        lastChunkPlainBytes: chunkBytes,
      ),
      ToolboxCryptoFilePaddingPolicy.sizeClass => fileCryptoNextSizeClass(
        requestedMinimumBytes,
      ),
      ToolboxCryptoFilePaddingPolicy.powerOfTwo =>
        fileCryptoNextPowerOfTwoEnvelopeLength(requestedMinimumBytes),
      ToolboxCryptoFilePaddingPolicy.fixedTarget =>
        fixedTargetBytes != null &&
                fixedTargetBytes >= minimumBytes &&
                fixedTargetBytes <= ToolboxCryptoService.maxEnvelopeBytes
            ? fileCryptoPaddingPlanForExactTarget(
                compactChunkCount: compactChunkCount,
                headerBytes: headerBytes,
                targetBytes: fixedTargetBytes,
                cipherChunkBytes: cipherChunkBytes,
              ).targetBytes
            : throw const ToolboxCryptoException(
                'Fixed target is outside the allowed range.',
              ),
    };
  }
}
