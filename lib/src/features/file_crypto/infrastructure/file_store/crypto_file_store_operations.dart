import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../../../../services/toolbox_crypto_service.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import 'crypto_file_store_contracts.dart';
import 'crypto_file_store_transaction.dart';

@internal
mixin CryptoFileStoreOperations on CryptoFileStoreTransaction {
  Future<ToolboxCryptoFileOperationResult> encryptFile({
    required String sourcePath,
    required int expectedSourceLength,
    required String targetPath,
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoStrength strength,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    String? fileName,
    String? mediaType,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    int derivedKeyMaterialBits = 256,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoFilePaddingPolicy paddingPolicy =
        ToolboxCryptoFilePaddingPolicy.compact,
    int? fixedTargetBytes,
    int maximumRandomCoverChunks = 0,
    ToolboxCryptoOperationBudget? operationBudget,
    String? recipientPublicKeyText,
  }) {
    final admittedCascade = cascade == null
        ? null
        : List<ToolboxCryptoCascadeCipher>.unmodifiable(cascade);
    final maximumEnvelopeLength = fileCryptoStreamService
        .estimateMaximumEnvelopeLength(
          plainLength: expectedSourceLength,
          algorithm: algorithm,
          keyBits: keyBits,
          derivedKeyMaterialBits: derivedKeyMaterialBits,
          cascade: admittedCascade,
          paddingPolicy: paddingPolicy,
          fixedTargetBytes: fixedTargetBytes,
          maximumRandomCoverChunks: maximumRandomCoverChunks,
          recipientPublicKeyText: recipientPublicKeyText,
        );
    final budget =
        operationBudget ??
        ToolboxCryptoOperationBudget.forDeclaredBytes(maximumEnvelopeLength);
    return fileCryptoRunTransactional(
      sourcePath: sourcePath,
      expectedSourceLength: expectedSourceLength,
      targetPath: targetPath,
      sensitivePending: false,
      operationBudget: budget,
      operation: (source, write) {
        return fileCryptoStreamService.encryptStream(
          plainStream: source,
          plainLength: expectedSourceLength,
          write: write,
          algorithm: algorithm,
          strength: strength,
          credential: credential,
          keyFileBytes: keyFileBytes,
          fileName: fileName,
          mediaType: mediaType,
          keyBits: keyBits,
          derivedKeyMaterialBits: derivedKeyMaterialBits,
          cascade: admittedCascade,
          paddingPolicy: paddingPolicy,
          fixedTargetBytes: fixedTargetBytes,
          maximumRandomCoverChunks: maximumRandomCoverChunks,
          operationBudget: budget,
          inputWaitsAreCancelable: false,
          recipientPublicKeyText: recipientPublicKeyText,
        );
      },
    );
  }

  Future<ToolboxCryptoFileOperationResult> decryptFile({
    required String sourcePath,
    required int expectedSourceLength,
    required String targetPath,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    ToolboxCryptoFileKdfCost? confirmedKdfCost,
    ToolboxCryptoOperationBudget? operationBudget,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) {
    final budget =
        operationBudget ??
        ToolboxCryptoOperationBudget.forDeclaredBytes(expectedSourceLength);
    return fileCryptoRunTransactional(
      sourcePath: sourcePath,
      expectedSourceLength: expectedSourceLength,
      targetPath: targetPath,
      sensitivePending: true,
      operationBudget: budget,
      operation: (source, write) {
        return fileCryptoStreamService.decryptStream(
          envelopeStream: source,
          envelopeLength: expectedSourceLength,
          write: write,
          credential: credential,
          keyFileBytes: keyFileBytes,
          confirmedKdfCost: confirmedKdfCost,
          operationBudget: budget,
          inputWaitsAreCancelable: false,
          recipientPrivateKey: recipientPrivateKey,
        );
      },
    );
  }
}
