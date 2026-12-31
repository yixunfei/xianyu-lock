import '../../shared/crypto_picker/final_decrypt_delivery.dart';
import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';

final class _FileCryptoDecryptionPlan {
  const _FileCryptoDecryptionPlan({
    required this.sourcePath,
    required this.sourceLength,
    required this.credential,
    required this.kdfCost,
    required this.maxDecrypts,
    required this.memoryFallback,
    required this.residentSourceBytes,
    required this.residentOutputBytes,
    required this.keyFileBytes,
    required this.recipientKeyFingerprint,
    required this.recipientPrivateKey,
  });

  final String? sourcePath;
  final int sourceLength;
  final CryptoNativeCredentialHandle? credential;
  final ToolboxCryptoFileKdfCost kdfCost;
  final int maxDecrypts;
  final bool memoryFallback;
  final int residentSourceBytes;
  final int residentOutputBytes;
  final int keyFileBytes;
  final String? recipientKeyFingerprint;
  final CryptoNativeAsymmetricKey? recipientPrivateKey;

  _FileCryptoDecryptionPlan withCredentials({
    required CryptoNativeCredentialHandle? credential,
    required CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) {
    return _FileCryptoDecryptionPlan(
      sourcePath: sourcePath,
      sourceLength: sourceLength,
      credential: credential,
      kdfCost: kdfCost,
      maxDecrypts: maxDecrypts,
      memoryFallback: memoryFallback,
      residentSourceBytes: residentSourceBytes,
      residentOutputBytes: residentOutputBytes,
      keyFileBytes: keyFileBytes,
      recipientKeyFingerprint: recipientKeyFingerprint,
      recipientPrivateKey: recipientPrivateKey,
    );
  }
}

mixin FileCryptoPageDecryption<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  Future<void> fileCryptoDecryptSource() async {
    final operationEpoch = fileCryptoOperationEpoch.begin();
    if (!fileCryptoIsOperationCurrent(operationEpoch)) {
      return;
    }
    CryptoNativeCredentialHandle? recipientCredential;
    CryptoNativeAsymmetricKey? recipientPrivateKey;
    NativeCryptoCredentialResult? acquired;
    try {
      final prepared = await _prepareFileCryptoDecryption(operationEpoch);
      if (prepared == null ||
          !mounted ||
          !fileCryptoIsOperationCurrent(operationEpoch)) {
        return;
      }
      String? finalTarget;
      if (reachesDecryptionLimit(
        prepared.maxDecrypts,
        fileCryptoSuccessfulDecrypts,
      )) {
        finalTarget = await _chooseLastFileOutput(operationEpoch);
        if (finalTarget == null ||
            !mounted ||
            !fileCryptoIsOperationCurrent(operationEpoch)) {
          return;
        }
      }
      if (prepared.recipientKeyFingerprint != null) {
        recipientCredential = await _acquireRecipientCredential(
          prepared,
          operationEpoch,
        );
        if (recipientCredential == null) {
          return;
        }
      } else {
        if (fileCryptoCredentialInput.configured) {
          if (!await _ensureManagedFileCryptoMemoryProtection(prepared)) {
            return;
          }
          acquired = fileCryptoCredentialInput.duplicateSelection();
        } else {
          acquired = await fileCryptoCredential.prompt(
            context: context,
            argon2MemoryKib: prepared.kdfCost.memoryKib,
            confirmation: false,
            allowEmpty: prepared.keyFileBytes > 0,
            minimumUnicodeScalars: prepared.keyFileBytes > 0 ? 0 : 1,
            purpose: NativeCryptoCredentialPurpose.fileDecrypt,
          );
        }
        if (!acquired.accepted) {
          return;
        }
      }
      if (!mounted || !fileCryptoIsOperationCurrent(operationEpoch)) {
        return;
      }
      final plan = prepared.withCredentials(
        credential: acquired?.credential,
        recipientPrivateKey: recipientCredential == null
            ? null
            : await fileCryptoManagedKeyRepository
                  .loadEncryptedPrivateKeyHandle(
                    fingerprint: prepared.recipientKeyFingerprint!,
                    passphrase: recipientCredential,
                  ),
      );
      recipientPrivateKey = plan.recipientPrivateKey;
      if (!fileCryptoIsOperationCurrent(operationEpoch)) return;
      await _executeFileCryptoDecryption(plan, operationEpoch, finalTarget);
    } catch (error) {
      if (fileCryptoIsOperationCurrent(operationEpoch)) {
        fileCryptoSetError(
          'toolbox.crypto.file.decrypt_failed_with_count',
          error,
        );
      }
    } finally {
      acquired?.dispose();
      recipientCredential?.dispose();
      recipientPrivateKey?.dispose();
    }
  }

  Future<String?> _chooseLastFileOutput(int operationEpoch) async {
    final suggested = sanitizeCryptoFallbackFileName(
      fileCryptoDecryptedOutputName(),
    );
    try {
      return await chooseFinalDecryptTarget(
        context: context,
        coordinator: fileCryptoPickerCoordinator,
        isCurrent: () => fileCryptoIsOperationCurrent(operationEpoch),
        fileName: suggested,
        extension: fileCryptoExtensionForFileName(suggested),
        picker: widget.savePicker,
      );
    } catch (error) {
      if (fileCryptoIsOperationCurrent(operationEpoch)) {
        fileCryptoSetError('toolbox.crypto.file.export_failed', error);
      }
      return null;
    }
  }

  Future<CryptoNativeCredentialHandle?> _acquireRecipientCredential(
    _FileCryptoDecryptionPlan prepared,
    int operationEpoch,
  ) async {
    if (!await _ensureManagedFileCryptoMemoryProtection(prepared)) {
      return null;
    }
    if (!mounted || !fileCryptoIsOperationCurrent(operationEpoch)) {
      return null;
    }
    if (fileCryptoRecipientKeyCredentialInput.configured) {
      final admitted = await fileCryptoPrivateKeyCredential
          .ensureMemoryProtection(
            context: context,
            knownCredentialBytes:
                fileCryptoRecipientKeyCredentialInput.selectedBytes,
          );
      if (!admitted || !mounted) {
        return null;
      }
      return fileCryptoRecipientKeyCredentialInput
          .duplicateSelection()
          .credential;
    } else {
      return await fileCryptoPrivateKeyCredential.prompt(
        context: context,
        confirmation: false,
      );
    }
  }

  Future<bool> _ensureManagedFileCryptoMemoryProtection(
    _FileCryptoDecryptionPlan plan,
  ) {
    if (widget.credentialPromptForTesting != null) {
      return Future<bool>.value(true);
    }
    return fileCryptoCredential.memoryConsent.ensureProtection(
      context: context,
      credentialBytes: NativeCryptoCredentialCoordinator.maximumUtf8Bytes,
      knownCredentialBytes: fileCryptoCredentialInput.selectedBytes,
      argon2MemoryKib: plan.kdfCost.memoryKib,
    );
  }

  Future<_FileCryptoDecryptionPlan?> _prepareFileCryptoDecryption(
    int operationEpoch,
  ) async {
    final sourcePath = fileCryptoSourcePath;
    final sourceBytes = fileCryptoSourceBytes;
    final sourceLength = fileCryptoSourceLength;
    if ((sourcePath == null && sourceBytes == null) || sourceLength == null) {
      fileCryptoSetPlainError('toolbox.crypto.file.error_need_source');
      return null;
    }
    final recipientKey =
        fileCryptoCredentialMode == FileCryptoCredentialMode.managedKey
        ? fileCryptoRecipientKey
        : null;
    if (fileCryptoCredentialMode == FileCryptoCredentialMode.managedKey &&
        recipientKey == null) {
      fileCryptoSetPlainError('toolbox.crypto.managed_key.error_required');
      return null;
    }
    final kdfCost = await _inspectFileCryptoDecryptionKdf(
      sourcePath: sourcePath,
      sourceBytes: sourceBytes,
      operationEpoch: operationEpoch,
    );
    if (kdfCost == null ||
        !mounted ||
        !fileCryptoIsOperationCurrent(operationEpoch)) {
      return null;
    }
    if (kdfCost.requiresExplicitResourceConfirmation &&
        !await fileCryptoConfirmFileCryptoRisks(<String>[
          cryptoToolText(
            context,
            'toolbox.crypto.file.risk_untrusted_kdf',
            params: <String, Object?>{
              'memory': formatCryptoBytes(kdfCost.estimatedMemoryBytes),
            },
          ),
        ])) {
      return null;
    }
    if (!fileCryptoIsOperationCurrent(operationEpoch)) {
      return null;
    }
    final maxDecrypts = fileCryptoMaxDecryptCount;
    if (maxDecrypts > 0 && fileCryptoSuccessfulDecrypts >= maxDecrypts) {
      await fileCryptoTriggerThresholdClear(
        'toolbox.crypto.file.decrypt_limit_cleared',
      );
      return null;
    }
    return _FileCryptoDecryptionPlan(
      sourcePath: sourcePath,
      sourceLength: sourceLength,
      credential: null,
      kdfCost: kdfCost,
      maxDecrypts: maxDecrypts,
      memoryFallback: kIsWeb || sourcePath == null,
      residentSourceBytes: sourceBytes?.length ?? 0,
      residentOutputBytes: fileCryptoOutputBytes?.length ?? 0,
      keyFileBytes: recipientKey == null
          ? fileCryptoCombinedKeyFile?.bytes.length ?? 0
          : 0,
      recipientKeyFingerprint: recipientKey?.record.fingerprint,
      recipientPrivateKey: null,
    );
  }

  Future<ToolboxCryptoFileKdfCost?> _inspectFileCryptoDecryptionKdf({
    required String? sourcePath,
    required Uint8List? sourceBytes,
    required int operationEpoch,
  }) async {
    try {
      return await fileCryptoInspectSelectedFileCryptoKdf(
        sourcePath: sourcePath,
        sourceBytes: sourceBytes,
      );
    } catch (error) {
      if (fileCryptoIsOperationCurrent(operationEpoch)) {
        fileCryptoSetError(
          'toolbox.crypto.file.decrypt_failed_with_count',
          error,
        );
      }
      return null;
    }
  }

  Future<void> _executeFileCryptoDecryption(
    _FileCryptoDecryptionPlan plan,
    int operationEpoch,
    String? finalTarget,
  ) async {
    ToolboxSecurityWorkCancellationToken? admissionCancellation;
    try {
      setState(() {
        fileCryptoBusy = true;
        fileCryptoError = null;
        fileCryptoStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.file.decrypting',
        );
      });
      admissionCancellation = ToolboxSecurityWorkCancellationToken();
      fileCryptoActiveFileAdmissionCancellation?.cancel();
      fileCryptoActiveFileAdmissionCancellation = admissionCancellation;
      final result = await _scheduleFileCryptoDecryption(
        plan: plan,
        operationEpoch: operationEpoch,
        cancellationToken: admissionCancellation,
      );
      if (!fileCryptoIsOperationCurrent(operationEpoch)) {
        await fileCryptoDisposeCancelledFileCryptoResult(result);
        return;
      }
      if (finalTarget != null) {
        await _deliverFinalFile(
          result,
          finalTarget,
          operationEpoch,
          admissionCancellation,
        );
        return;
      }
      _adoptFileCryptoDecryptionResult(result);
    } catch (error) {
      await _handleFileCryptoDecryptionFailure(error, operationEpoch);
    } finally {
      if (identical(
        fileCryptoActiveFileAdmissionCancellation,
        admissionCancellation,
      )) {
        fileCryptoActiveFileAdmissionCancellation = null;
      }
    }
  }

  Future<FileStreamCryptoWorkerResult> _scheduleFileCryptoDecryption({
    required _FileCryptoDecryptionPlan plan,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
  }) {
    return fileCryptoAdmissionController.schedule(
      spec: buildFileCryptoWorkSpec(
        operationId: nextFileCryptoAdmissionOperationId('decrypt'),
        kdfMemoryBytes: plan.kdfCost.estimatedMemoryBytes,
        sourceLength: plan.sourceLength,
        residentSourceBytes: plan.residentSourceBytes,
        residentOutputBytes: plan.residentOutputBytes,
        keyFileBytes: plan.keyFileBytes,
        memoryFallback: plan.memoryFallback,
      ),
      cancellationToken: cancellationToken,
      body: () => fileCryptoRunAdmittedFileCryptoDecrypt(
        operationEpoch: operationEpoch,
        cancellationToken: cancellationToken,
        sourcePath: plan.sourcePath,
        sourceLength: plan.sourceLength,
        expectedResidentSourceBytes: plan.residentSourceBytes,
        expectedKeyFileBytes: plan.keyFileBytes,
        credential: plan.credential,
        confirmedKdfCost: plan.kdfCost,
        recipientPrivateKey: plan.recipientPrivateKey,
      ),
      disposeCancelledResult: fileCryptoDisposeCancelledFileCryptoResult,
    );
  }

  Future<void> _deliverFinalFile(
    FileStreamCryptoWorkerResult result,
    String target,
    int epoch,
    ToolboxSecurityWorkCancellationToken token,
  ) async {
    try {
      await deliverFinalDecryption(
        isCurrent: () => fileCryptoIsOperationCurrent(epoch),
        clear: fileCryptoTriggerThresholdClear,
        commit: () async {
          final source = result.outputPath;
          if (source != null) {
            await fileCryptoExportTemporaryOutputAdmitted(
              sourcePath: source,
              targetPath: target,
              allowReplacement: false,
              expectedSha256: result.sha256,
              normalizePrivateTimestamps: false,
            );
          } else {
            await ToolboxCryptoTransactionalFileWriter().writeNew(
              target: File(target),
              bytes: result.outputBytes!,
              cancellationCheckpoint: () =>
                  fileCryptoEnsureFileCryptoAdmissionCurrent(epoch, token),
            );
          }
        },
      );
    } finally {
      await fileCryptoDisposeCancelledFileCryptoResult(result);
    }
  }

  void _adoptFileCryptoDecryptionResult(FileStreamCryptoWorkerResult result) {
    fileCryptoSuccessfulDecrypts += 1;
    setState(() {
      fileCryptoBusy = false;
      fileCryptoFailedAttempts = 0;
      fileCryptoClearOutputOnly();
      fileCryptoOutputKind = ShareOutputKind.plaintext;
      if (result.workspaceProtection case final protection?) {
        fileCryptoCredential.memoryConsent.reportWorkspace(protection);
      }
      fileCryptoOutputBytes = result.outputBytes;
      fileCryptoOutputPath = result.outputPath;
      fileCryptoOutputLength = result.length;
      fileCryptoOutputSha256 = result.sha256;
      fileCryptoOutputName = result.fileName ?? fileCryptoDecryptedOutputName();
      fileCryptoOutputUsesPrivacyExport = false;
      fileCryptoSavedPath = null;
      fileCryptoStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.file.decrypt_success',
        params: <String, Object?>{'size': formatCryptoBytes(result.length)},
      );
    });
  }

  Future<void> _handleFileCryptoDecryptionFailure(
    Object error,
    int operationEpoch,
  ) async {
    if (!fileCryptoIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() => fileCryptoBusy = false);
    if (!shouldCountFileCryptoDecryptFailure(error)) {
      if (error is! ToolboxSecurityWorkCancelledException) {
        fileCryptoSetError(
          'toolbox.crypto.file.decrypt_failed_with_count',
          error,
        );
      }
      return;
    }
    fileCryptoFailedAttempts += 1;
    final maxErrors = fileCryptoMaxErrorCount;
    if (maxErrors > 0 && fileCryptoFailedAttempts >= maxErrors) {
      await fileCryptoTriggerThresholdClear(
        'toolbox.crypto.file.error_limit_cleared',
      );
    } else {
      fileCryptoSetError(
        'toolbox.crypto.file.decrypt_failed_with_count',
        error,
      );
    }
  }
}
