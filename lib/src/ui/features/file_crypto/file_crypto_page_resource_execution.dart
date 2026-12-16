import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';
import 'file_crypto_output_export.dart';

mixin FileCryptoPageResourceExecution<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  Future<FileStreamCryptoWorkerResult> fileCryptoRunAdmittedFileCryptoEncrypt({
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
    required String? sourcePath,
    required int sourceLength,
    required int expectedResidentSourceBytes,
    required int expectedKeyFileBytes,
    required CryptoNativeCredentialHandle? credential,
    required String? sourceName,
    required String suggestedOutputName,
    required ToolboxCryptoAlgorithm algorithm,
    required List<ToolboxCryptoCascadeCipher>? cascade,
    required ToolboxCryptoStrength strength,
    required ToolboxCryptoKeyBits keyBits,
    required int derivedKeyMaterialBits,
    required ToolboxCryptoFilePaddingPolicy paddingPolicy,
    required int? fixedTargetBytes,
    required int maximumRandomCoverChunks,
    required String? recipientPublicKeyText,
  }) async {
    Uint8List? plainBytes;
    Uint8List? keyFileBytes;
    String? targetPath;
    var resultOwnsTarget = false;
    try {
      fileCryptoEnsureFileCryptoAdmissionCurrent(
        operationEpoch,
        cancellationToken,
      );
      if (fileCryptoSourcePath != sourcePath ||
          fileCryptoSourceLength != sourceLength) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      final memoryFallback = kIsWeb || sourcePath == null;
      if (memoryFallback) {
        final residentSource = fileCryptoSourceBytes;
        if (residentSource == null ||
            residentSource.length != expectedResidentSourceBytes ||
            residentSource.length != sourceLength) {
          throw const ToolboxSecurityWorkCancelledException();
        }
        plainBytes = Uint8List.fromList(residentSource);
      } else {
        targetPath = await createFileCryptoTemporaryTarget(suggestedOutputName);
        fileCryptoEnsureFileCryptoAdmissionCurrent(
          operationEpoch,
          cancellationToken,
        );
      }
      final residentKeyFile = fileCryptoCombinedKeyFile?.bytes;
      if ((residentKeyFile?.length ?? 0) != expectedKeyFileBytes) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      if (residentKeyFile != null) {
        keyFileBytes = Uint8List.fromList(residentKeyFile);
      }
      fileCryptoEnsureFileCryptoAdmissionCurrent(
        operationEpoch,
        cancellationToken,
      );
      widget.admissionHooksForTesting?.onRequestConstructed?.call();
      final request = FileStreamCryptoEncryptRequest(
        sourcePath: memoryFallback ? null : sourcePath,
        plainBytes: plainBytes,
        sourceLength: sourceLength,
        targetPath: targetPath,
        algorithm: algorithm,
        cascade: cascade,
        strength: strength,
        credential: credential,
        keyFileBytes: keyFileBytes,
        fileName: sourceName,
        keyBits: keyBits,
        derivedKeyMaterialBits: derivedKeyMaterialBits,
        paddingPolicy: paddingPolicy,
        fixedTargetBytes: fixedTargetBytes,
        maximumRandomCoverChunks: maximumRandomCoverChunks,
        recipientPublicKeyText: recipientPublicKeyText,
      );
      widget.admissionHooksForTesting?.onWorkerInvoked?.call();
      final result = await _runFileCryptoEncryptWorker(request, credential);
      if (_isStaleFileCryptoEncryptResult(operationEpoch, cancellationToken)) {
        await fileCryptoDisposeCancelledFileCryptoResult(result);
        targetPath = null;
        throw const ToolboxSecurityWorkCancelledException();
      }
      resultOwnsTarget = true;
      return result;
    } finally {
      fileCryptoWipeBytes(plainBytes);
      fileCryptoWipeBytes(keyFileBytes);
      await _cleanupUnownedTemporaryTarget(
        targetPath: targetPath,
        resultOwnsTarget: resultOwnsTarget,
        cancellationToken: cancellationToken,
      );
    }
  }

  bool _isStaleFileCryptoEncryptResult(
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellationToken,
  ) =>
      !cancellationToken.isCancelled &&
      !fileCryptoIsOperationCurrent(operationEpoch);

  /// A cancelled token returns the result to the admission controller, whose
  /// disposer wipes or unlinks it while the permit is still held.
  Future<FileStreamCryptoWorkerResult> _runFileCryptoEncryptWorker(
    FileStreamCryptoEncryptRequest request,
    CryptoNativeCredentialHandle? credential,
  ) {
    return credential == null
        ? compute(runFileStreamCryptoEncrypt, request)
        : runFileStreamCryptoEncrypt(request);
  }

  @override
  Future<FileStreamCryptoWorkerResult> fileCryptoRunAdmittedFileCryptoDecrypt({
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
    required String? sourcePath,
    required int sourceLength,
    required int expectedResidentSourceBytes,
    required int expectedKeyFileBytes,
    required CryptoNativeCredentialHandle? credential,
    required ToolboxCryptoFileKdfCost confirmedKdfCost,
    required CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) async {
    Uint8List? envelopeBytes;
    Uint8List? keyFileBytes;
    String? targetPath;
    var resultOwnsTarget = false;
    try {
      fileCryptoEnsureFileCryptoAdmissionCurrent(
        operationEpoch,
        cancellationToken,
      );
      if (fileCryptoSourcePath != sourcePath ||
          fileCryptoSourceLength != sourceLength) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      final memoryFallback = kIsWeb || sourcePath == null;
      if (memoryFallback) {
        final residentSource = fileCryptoSourceBytes;
        if (residentSource == null ||
            residentSource.length != expectedResidentSourceBytes ||
            residentSource.length != sourceLength) {
          throw const ToolboxSecurityWorkCancelledException();
        }
        envelopeBytes = Uint8List.fromList(residentSource);
      } else {
        targetPath = await createFileCryptoTemporaryTarget(
          fileCryptoDecryptedOutputName(),
        );
        fileCryptoEnsureFileCryptoAdmissionCurrent(
          operationEpoch,
          cancellationToken,
        );
      }
      final residentKeyFile = fileCryptoCombinedKeyFile?.bytes;
      if ((residentKeyFile?.length ?? 0) != expectedKeyFileBytes) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      if (residentKeyFile != null) {
        keyFileBytes = Uint8List.fromList(residentKeyFile);
      }
      fileCryptoEnsureFileCryptoAdmissionCurrent(
        operationEpoch,
        cancellationToken,
      );
      widget.admissionHooksForTesting?.onRequestConstructed?.call();
      final request = FileStreamCryptoDecryptRequest(
        sourcePath: memoryFallback ? null : sourcePath,
        envelopeBytes: envelopeBytes,
        sourceLength: sourceLength,
        targetPath: targetPath,
        credential: credential,
        keyFileBytes: keyFileBytes,
        confirmedKdfCost: confirmedKdfCost,
        recipientPrivateKey: recipientPrivateKey,
      );
      widget.admissionHooksForTesting?.onWorkerInvoked?.call();
      final result = credential == null && recipientPrivateKey == null
          ? await compute(runFileStreamCryptoDecrypt, request)
          : await runFileStreamCryptoDecrypt(request);
      if (!cancellationToken.isCancelled &&
          !fileCryptoIsOperationCurrent(operationEpoch)) {
        await fileCryptoDisposeCancelledFileCryptoResult(result);
        targetPath = null;
        throw const ToolboxSecurityWorkCancelledException();
      }
      // A cancelled token returns the completed result to the controller. Its
      // disposer wipes/unlinks it while the admission permit is still held.
      resultOwnsTarget = true;
      return result;
    } finally {
      fileCryptoWipeBytes(envelopeBytes);
      fileCryptoWipeBytes(keyFileBytes);
      await _cleanupUnownedTemporaryTarget(
        targetPath: targetPath,
        resultOwnsTarget: resultOwnsTarget,
        cancellationToken: cancellationToken,
      );
    }
  }

  Future<void> _cleanupUnownedTemporaryTarget({
    required String? targetPath,
    required bool resultOwnsTarget,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
  }) async {
    if (resultOwnsTarget) {
      return;
    }
    try {
      await deleteFileCryptoTemporaryOutputStrict(targetPath);
    } on Object {
      if (cancellationToken.isCancelled) {
        rethrow;
      }
      // Startup performs a second bounded cleanup attempt for worker failures.
    }
  }

  @override
  void fileCryptoEnsureFileCryptoAdmissionCurrent(
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellationToken,
  ) {
    if (cancellationToken.isCancelled ||
        !fileCryptoIsOperationCurrent(operationEpoch)) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  @override
  Future<void> fileCryptoDisposeCancelledFileCryptoResult(
    FileStreamCryptoWorkerResult result,
  ) async {
    fileCryptoWipeBytes(result.outputBytes);
    await deleteFileCryptoTemporaryOutputStrict(result.outputPath);
  }
}
