import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';
import 'file_crypto_security_work.dart';
import '../../shared/complex_cascade_notice_coordinator.dart';

final class _FileCryptoPaddingPlan {
  const _FileCryptoPaddingPlan({
    required this.fixedTargetBytes,
    required this.maximumRandomCoverChunks,
    required this.estimatedEnvelopeBytes,
  });

  final int? fixedTargetBytes;
  final int maximumRandomCoverChunks;
  final int estimatedEnvelopeBytes;
}

final class _FileCryptoEncryptionPlan {
  const _FileCryptoEncryptionPlan({
    required this.sourcePath,
    required this.sourceLength,
    required this.credential,
    required this.sourceName,
    required this.suggestedOutputName,
    required this.algorithm,
    required this.cascade,
    required this.strength,
    required this.keyBits,
    required this.derivedKeyMaterialBits,
    required this.paddingPolicy,
    required this.privacyExport,
    required this.padding,
    required this.memoryFallback,
    required this.residentSourceBytes,
    required this.residentOutputBytes,
    required this.keyFileBytes,
    required this.recipientPublicKeyText,
  });

  final String? sourcePath;
  final int sourceLength;
  final CryptoNativeCredentialHandle? credential;
  final String? sourceName;
  final String suggestedOutputName;
  final ToolboxCryptoAlgorithm algorithm;
  final List<ToolboxCryptoCascadeCipher>? cascade;
  final ToolboxCryptoStrength strength;
  final ToolboxCryptoKeyBits keyBits;
  final int derivedKeyMaterialBits;
  final ToolboxCryptoFilePaddingPolicy paddingPolicy;
  final bool privacyExport;
  final _FileCryptoPaddingPlan padding;
  final bool memoryFallback;
  final int residentSourceBytes;
  final int residentOutputBytes;
  final int keyFileBytes;
  final String? recipientPublicKeyText;

  _FileCryptoEncryptionPlan withCredential(
    CryptoNativeCredentialHandle? value,
  ) {
    return _FileCryptoEncryptionPlan(
      sourcePath: sourcePath,
      sourceLength: sourceLength,
      credential: value,
      sourceName: sourceName,
      suggestedOutputName: suggestedOutputName,
      algorithm: algorithm,
      cascade: cascade,
      strength: strength,
      keyBits: keyBits,
      derivedKeyMaterialBits: derivedKeyMaterialBits,
      paddingPolicy: paddingPolicy,
      privacyExport: privacyExport,
      padding: padding,
      memoryFallback: memoryFallback,
      residentSourceBytes: residentSourceBytes,
      residentOutputBytes: residentOutputBytes,
      keyFileBytes: keyFileBytes,
      recipientPublicKeyText: recipientPublicKeyText,
    );
  }
}

mixin FileCryptoPageEncryption<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  Future<void> fileCryptoEncryptSource() async {
    final operationEpoch = fileCryptoOperationEpoch.begin();
    if (!fileCryptoIsOperationCurrent(operationEpoch)) {
      return;
    }
    if (fileCryptoSourceLength != null &&
        !await ComplexCascadeNoticeCoordinator.confirmForAlgorithm(
          context,
          algorithm: fileCryptoAlgorithm,
          customCascade: fileCryptoCascade,
        )) {
      return;
    }
    if (!fileCryptoIsOperationCurrent(operationEpoch)) {
      return;
    }
    final prepared = _prepareFileCryptoEncryption(operationEpoch);
    if (prepared == null) {
      return;
    }
    if (!await _confirmFileCryptoEncryptionRisks(prepared)) {
      return;
    }
    if (!mounted || !fileCryptoIsOperationCurrent(operationEpoch)) {
      return;
    }
    NativeCryptoCredentialResult? acquired;
    try {
      if (prepared.recipientPublicKeyText == null) {
        if (fileCryptoCredentialInput.configured) {
          if (!await _ensureManagedFileCryptoMemoryProtection(prepared)) {
            return;
          }
          acquired = fileCryptoCredentialInput.duplicateSelection();
        } else {
          acquired = await fileCryptoCredential.prompt(
            context: context,
            argon2MemoryKib: prepared.strength.argon2MemoryKib,
            confirmation: fileCryptoConfirmNewCredentials,
            allowEmpty: prepared.keyFileBytes > 0,
            minimumUnicodeScalars: prepared.keyFileBytes > 0 ? 0 : 1,
            purpose: NativeCryptoCredentialPurpose.fileEncrypt,
            warnIfWeak: true,
          );
        }
        if (!acquired.accepted) {
          return;
        }
      } else if (!await _ensureManagedFileCryptoMemoryProtection(prepared)) {
        return;
      }
      if (!mounted || !fileCryptoIsOperationCurrent(operationEpoch)) {
        return;
      }
      final plan = prepared.withCredential(acquired?.credential);
      await _executeFileCryptoEncryption(plan, operationEpoch);
    } catch (error) {
      if (fileCryptoIsOperationCurrent(operationEpoch)) {
        fileCryptoSetError('toolbox.crypto.file.encrypt_failed', error);
      }
    } finally {
      acquired?.dispose();
    }
  }

  Future<bool> _ensureManagedFileCryptoMemoryProtection(
    _FileCryptoEncryptionPlan plan,
  ) {
    if (widget.credentialPromptForTesting != null) {
      return Future<bool>.value(true);
    }
    return fileCryptoCredential.memoryConsent.ensureProtection(
      context: context,
      credentialBytes: NativeCryptoCredentialCoordinator.maximumUtf8Bytes,
      knownCredentialBytes: fileCryptoCredentialInput.selectedBytes,
      argon2MemoryKib: plan.strength.argon2MemoryKib,
    );
  }

  _FileCryptoEncryptionPlan? _prepareFileCryptoEncryption(int operationEpoch) {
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
    final algorithm = fileCryptoAlgorithm;
    if (recipientKey?.record.algorithm ==
            ToolboxCryptoAsymmetricAlgorithm.sm2 &&
        algorithm != ToolboxCryptoAlgorithm.sm4Gcm) {
      fileCryptoSetError(
        'toolbox.crypto.file.encrypt_failed',
        const ToolboxCryptoException(
          'SM2 recipient encryption requires the SM4-GCM content cipher.',
        ),
      );
      return null;
    }
    final keyBits = fileCryptoKeyBits;
    final derivedKeyMaterialBits = _resolveFileCryptoDerivedKeyMaterialBits();
    if (derivedKeyMaterialBits == null) {
      return null;
    }
    final cascade = algorithm == ToolboxCryptoAlgorithm.customCascade
        ? List<ToolboxCryptoCascadeCipher>.unmodifiable(fileCryptoCascade)
        : null;
    final paddingPolicy = fileCryptoPaddingPolicy;
    final padding = _prepareFileCryptoPadding(
      operationEpoch: operationEpoch,
      sourceLength: sourceLength,
      algorithm: algorithm,
      cascade: cascade,
      keyBits: keyBits,
      derivedKeyMaterialBits: derivedKeyMaterialBits,
      paddingPolicy: paddingPolicy,
      recipientPublicKeyText: recipientKey?.publicKeyPem,
    );
    if (padding == null) {
      return null;
    }
    try {
      return _FileCryptoEncryptionPlan(
        sourcePath: sourcePath,
        sourceLength: sourceLength,
        credential: null,
        sourceName: fileCryptoSourceName,
        suggestedOutputName: fileCryptoEncryptedOutputName(
          privacyExport: fileCryptoPrivacyExport,
        ),
        algorithm: algorithm,
        cascade: cascade,
        strength: fileCryptoStrength,
        keyBits: keyBits,
        derivedKeyMaterialBits: derivedKeyMaterialBits,
        paddingPolicy: paddingPolicy,
        privacyExport: fileCryptoPrivacyExport,
        padding: padding,
        memoryFallback: kIsWeb || sourcePath == null,
        residentSourceBytes: sourceBytes?.length ?? 0,
        residentOutputBytes: fileCryptoOutputBytes?.length ?? 0,
        keyFileBytes: recipientKey == null
            ? fileCryptoCombinedKeyFile?.bytes.length ?? 0
            : 0,
        recipientPublicKeyText: recipientKey?.publicKeyPem,
      );
    } catch (error) {
      if (fileCryptoIsOperationCurrent(operationEpoch)) {
        fileCryptoSetError('toolbox.crypto.file.encrypt_failed', error);
      }
      return null;
    }
  }

  int? _resolveFileCryptoDerivedKeyMaterialBits() {
    final preset = fileCryptoDerivedKeyMaterialChoice.presetBits;
    if (preset != null) {
      return preset;
    }
    final parsed = parseFileCryptoDerivedKeyMaterialBits(
      fileCryptoDerivedKeyMaterialController.text,
    );
    if (parsed == null) {
      fileCryptoSetPlainError('toolbox.crypto.file.derived_key_material_error');
    }
    return parsed;
  }

  _FileCryptoPaddingPlan? _prepareFileCryptoPadding({
    required int operationEpoch,
    required int sourceLength,
    required ToolboxCryptoAlgorithm algorithm,
    required List<ToolboxCryptoCascadeCipher>? cascade,
    required ToolboxCryptoKeyBits keyBits,
    required int derivedKeyMaterialBits,
    required ToolboxCryptoFilePaddingPolicy paddingPolicy,
    required String? recipientPublicKeyText,
  }) {
    final fixedTargetBytes =
        paddingPolicy == ToolboxCryptoFilePaddingPolicy.fixedTarget
        ? parseFileCryptoFixedTargetMiB(fileCryptoFixedTargetMiBController.text)
        : null;
    if (paddingPolicy == ToolboxCryptoFilePaddingPolicy.fixedTarget &&
        fixedTargetBytes == null) {
      fileCryptoSetPlainError('toolbox.crypto.file.fixed_target_mib_error');
      return null;
    }
    final maximumRandomCoverChunks =
        paddingPolicy == ToolboxCryptoFilePaddingPolicy.fixedTarget
        ? 0
        : parseFileCryptoMaximumCoverChunks(
            fileCryptoMaximumCoverChunksController.text,
          );
    if (maximumRandomCoverChunks == null) {
      fileCryptoSetPlainError('toolbox.crypto.file.cover_chunks_error');
      return null;
    }
    try {
      final estimatedEnvelopeBytes = ToolboxCryptoFileStreamService()
          .estimateMaximumEnvelopeLength(
            plainLength: sourceLength,
            algorithm: algorithm,
            keyBits: keyBits,
            derivedKeyMaterialBits: derivedKeyMaterialBits,
            cascade: cascade,
            paddingPolicy: paddingPolicy,
            fixedTargetBytes: fixedTargetBytes,
            maximumRandomCoverChunks: maximumRandomCoverChunks,
            recipientPublicKeyText: recipientPublicKeyText,
          );
      return _FileCryptoPaddingPlan(
        fixedTargetBytes: fixedTargetBytes,
        maximumRandomCoverChunks: maximumRandomCoverChunks,
        estimatedEnvelopeBytes: estimatedEnvelopeBytes,
      );
    } catch (error) {
      if (fileCryptoIsOperationCurrent(operationEpoch)) {
        if (paddingPolicy == ToolboxCryptoFilePaddingPolicy.fixedTarget) {
          fileCryptoSetPlainError('toolbox.crypto.file.fixed_target_mib_error');
        } else {
          fileCryptoSetError('toolbox.crypto.file.encrypt_failed', error);
        }
      }
      return null;
    }
  }

  Future<bool> _confirmFileCryptoEncryptionRisks(
    _FileCryptoEncryptionPlan plan,
  ) async {
    final risks = <String>[];
    if (plan.strength != ToolboxCryptoStrength.standard) {
      risks.add(
        cryptoToolText(
          context,
          'toolbox.crypto.file.risk_high_kdf',
          params: <String, Object?>{
            'memory': formatCryptoBytes(
              fileCryptoKdfMemoryBytes(plan.strength),
            ),
          },
        ),
      );
    }
    return risks.isEmpty || await fileCryptoConfirmFileCryptoRisks(risks);
  }

  Future<void> _executeFileCryptoEncryption(
    _FileCryptoEncryptionPlan plan,
    int operationEpoch,
  ) async {
    ToolboxSecurityWorkCancellationToken? admissionCancellation;
    try {
      setState(() {
        fileCryptoBusy = true;
        fileCryptoError = null;
        fileCryptoStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.file.encrypting',
        );
      });
      admissionCancellation = ToolboxSecurityWorkCancellationToken();
      fileCryptoActiveFileAdmissionCancellation?.cancel();
      fileCryptoActiveFileAdmissionCancellation = admissionCancellation;
      final result = await fileCryptoAdmissionController.schedule(
        spec: buildFileCryptoWorkSpec(
          operationId: nextFileCryptoAdmissionOperationId('encrypt'),
          kdfMemoryBytes: fileCryptoKdfMemoryBytes(plan.strength),
          sourceLength: plan.sourceLength,
          residentSourceBytes: plan.residentSourceBytes,
          residentOutputBytes: plan.residentOutputBytes,
          keyFileBytes: plan.keyFileBytes,
          memoryFallback: plan.memoryFallback,
          estimatedWorkerOutputBytes: plan.padding.estimatedEnvelopeBytes,
        ),
        cancellationToken: admissionCancellation,
        body: () => fileCryptoRunAdmittedFileCryptoEncrypt(
          operationEpoch: operationEpoch,
          cancellationToken: admissionCancellation!,
          sourcePath: plan.sourcePath,
          sourceLength: plan.sourceLength,
          expectedResidentSourceBytes: plan.residentSourceBytes,
          expectedKeyFileBytes: plan.keyFileBytes,
          credential: plan.credential,
          sourceName: plan.sourceName,
          suggestedOutputName: plan.suggestedOutputName,
          algorithm: plan.algorithm,
          cascade: plan.cascade,
          strength: plan.strength,
          keyBits: plan.keyBits,
          derivedKeyMaterialBits: plan.derivedKeyMaterialBits,
          paddingPolicy: plan.paddingPolicy,
          fixedTargetBytes: plan.padding.fixedTargetBytes,
          maximumRandomCoverChunks: plan.padding.maximumRandomCoverChunks,
          recipientPublicKeyText: plan.recipientPublicKeyText,
        ),
        disposeCancelledResult: fileCryptoDisposeCancelledFileCryptoResult,
      );
      if (!fileCryptoIsOperationCurrent(operationEpoch)) {
        await fileCryptoDisposeCancelledFileCryptoResult(result);
        return;
      }
      _adoptFileCryptoEncryptionResult(result, plan);
    } catch (error) {
      if (fileCryptoIsOperationCurrent(operationEpoch)) {
        setState(() => fileCryptoBusy = false);
        fileCryptoSetError('toolbox.crypto.file.encrypt_failed', error);
      }
    } finally {
      if (identical(
        fileCryptoActiveFileAdmissionCancellation,
        admissionCancellation,
      )) {
        fileCryptoActiveFileAdmissionCancellation = null;
      }
    }
  }

  void _adoptFileCryptoEncryptionResult(
    FileStreamCryptoWorkerResult result,
    _FileCryptoEncryptionPlan plan,
  ) {
    setState(() {
      fileCryptoBusy = false;
      fileCryptoClearOutputOnly();
      fileCryptoOutputKind = ShareOutputKind.encrypted;
      if (result.workspaceProtection case final protection?) {
        fileCryptoCredential.memoryConsent.reportWorkspace(protection);
      }
      fileCryptoOutputBytes = result.outputBytes;
      fileCryptoOutputPath = result.outputPath;
      fileCryptoOutputLength = result.length;
      fileCryptoOutputSha256 = result.sha256;
      fileCryptoOutputName = plan.suggestedOutputName;
      fileCryptoOutputUsesPrivacyExport = plan.privacyExport;
      fileCryptoSavedPath = null;
      fileCryptoStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.file.encrypt_success',
        params: <String, Object?>{'size': formatCryptoBytes(result.length)},
      );
    });
  }
}
