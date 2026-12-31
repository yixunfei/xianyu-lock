import 'text_crypto_page_base.dart';
import 'text_crypto_page_dependencies.dart';
import '../../shared/complex_cascade_notice_coordinator.dart';

final class _TextCryptoEncryptPlan {
  const _TextCryptoEncryptPlan({
    required this.credential,
    required this.algorithm,
    required this.strength,
    required this.keyBits,
    required this.macAlgorithm,
    required this.signatureMode,
    required this.cascade,
    required this.inputRevision,
    required this.keyFileSha256,
    required this.keyFileLength,
    required this.plainLength,
    required this.workSpec,
    required this.recipientPublicKeyText,
    required this.signingPrivateKey,
  });

  final CryptoNativeCredentialHandle? credential;
  final ToolboxCryptoAlgorithm algorithm;
  final ToolboxCryptoStrength strength;
  final ToolboxCryptoKeyBits keyBits;
  final ToolboxCryptoMacAlgorithm macAlgorithm;
  final ToolboxCryptoSignatureMode signatureMode;
  final List<ToolboxCryptoCascadeCipher>? cascade;
  final int inputRevision;
  final String? keyFileSha256;
  final int keyFileLength;
  final int plainLength;
  final ToolboxSecurityWorkSpec workSpec;
  final String? recipientPublicKeyText;
  final CryptoNativeAsymmetricKey? signingPrivateKey;

  _TextCryptoEncryptPlan withSigningPrivateKey(
    CryptoNativeAsymmetricKey? value,
  ) => _TextCryptoEncryptPlan(
    credential: credential,
    algorithm: algorithm,
    strength: strength,
    keyBits: keyBits,
    macAlgorithm: macAlgorithm,
    signatureMode: signatureMode,
    cascade: cascade,
    inputRevision: inputRevision,
    keyFileSha256: keyFileSha256,
    keyFileLength: keyFileLength,
    plainLength: plainLength,
    workSpec: workSpec,
    recipientPublicKeyText: recipientPublicKeyText,
    signingPrivateKey: value,
  );
}

mixin TextCryptoPageEncrypt<TConfig extends TextCryptoPageConfig>
    on TextCryptoPageStateBase<TConfig> {
  Future<NativeOperationCredentials?> _acquireEncryptionCredentials(
    int operationEpoch,
  ) => NativeOperationCredentialAcquirer.acquire(
    context: context,
    isMounted: () => textCryptoIsOperationCurrent(operationEpoch),
    privateKeyRequired:
        textCryptoSigningKey != null &&
        (textCryptoSigningKeyCredentialInput.configured ||
            widget.encryptWorkerForTesting == null),
    symmetricRequired:
        textCryptoRecipientKey == null &&
        (textCryptoCredentialInput.configured ||
            widget.encryptWorkerForTesting == null ||
            widget.credentialPromptForTesting != null),
    privateKeyInput: textCryptoSigningKeyCredentialInput,
    privateKeyCoordinator: textCryptoPrivateKeyCredential,
    symmetricInput: textCryptoCredentialInput,
    symmetricCoordinator: textCryptoCredential,
    argon2MemoryKib: textCryptoStrength.argon2MemoryKib,
    symmetricConfirmation: textCryptoConfirmNewCredentials,
    allowEmptySymmetric: textCryptoCombinedKeyFile != null,
    minimumSymmetricUnicodeScalars: textCryptoCombinedKeyFile != null ? 0 : 1,
    symmetricPurpose: NativeCryptoCredentialPurpose.textEncrypt,
    warnIfWeakSymmetric: true,
  );

  @override
  Future<void> textCryptoEncryptText() async {
    final operationEpoch = textCryptoOperationEpoch.begin();
    if (!textCryptoCheckInput(operationEpoch)) return;
    NativeOperationCredentials? credentials;
    if (!await ComplexCascadeNoticeCoordinator.confirmForAlgorithm(
      context,
      algorithm: textCryptoAlgorithm,
      customCascade: textCryptoCascade,
    )) {
      return;
    }
    if (!mounted || !textCryptoIsOperationCurrent(operationEpoch)) {
      return;
    }
    late final _TextCryptoEncryptPlan plan;
    try {
      credentials = await _acquireEncryptionCredentials(operationEpoch);
      if (credentials == null) {
        return;
      }
      if (!textCryptoIsOperationCurrent(operationEpoch)) {
        credentials.dispose();
        return;
      }
      final preparedPlan = _buildTextCryptoEncryptPlan(credentials.symmetric);
      final signingSelection = textCryptoSigningKey;
      CryptoNativeAsymmetricKey? signingPrivateKey;
      if (signingSelection != null && credentials.privateKey != null) {
        signingPrivateKey = await textCryptoManagedKeyRepository
            .loadEncryptedPrivateKeyHandle(
              fingerprint: signingSelection.record.fingerprint,
              passphrase: credentials.privateKey!,
            );
      }
      plan = preparedPlan.withSigningPrivateKey(signingPrivateKey);
    } catch (error) {
      credentials?.dispose();
      textCryptoSetError(
        'toolbox.crypto.text.encrypt_failed',
        error,
        operationEpoch: operationEpoch,
      );
      return;
    }
    if (!_canContinueTextCryptoEncrypt(operationEpoch, credentials, plan)) {
      return;
    }

    ToolboxSecurityWorkCancellationToken? admissionCancellation;
    TextCryptoEncryptWorkProduct? product;
    try {
      admissionCancellation = _beginTextCryptoEncryptAdmission();
      final scheduledProduct = await _scheduleTextCryptoEncryption(
        plan,
        operationEpoch,
        admissionCancellation,
      );
      product = _acceptTextCryptoEncryptProduct(
        scheduledProduct,
        operationEpoch,
      );
    } catch (error) {
      textCryptoSetError(
        'toolbox.crypto.text.encrypt_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      plan.signingPrivateKey?.dispose();
      credentials.dispose();
      if (product != null) {
        disposeTextCryptoEncryptWorkProduct(product);
      }
      _clearTextCryptoEncryptAdmission(admissionCancellation);
    }
  }

  bool _canContinueTextCryptoEncrypt(
    int operationEpoch,
    NativeOperationCredentials credentials,
    _TextCryptoEncryptPlan plan,
  ) {
    if (mounted && textCryptoIsOperationCurrent(operationEpoch)) {
      return true;
    }
    plan.signingPrivateKey?.dispose();
    credentials.dispose();
    return false;
  }

  void _clearTextCryptoEncryptAdmission(
    ToolboxSecurityWorkCancellationToken? cancellation,
  ) {
    if (identical(textCryptoActiveTextAdmissionCancellation, cancellation)) {
      textCryptoActiveTextAdmissionCancellation = null;
    }
  }

  _TextCryptoEncryptPlan _buildTextCryptoEncryptPlan(
    CryptoNativeCredentialHandle? symmetricCredential,
  ) {
    final recipientKey = textCryptoRecipientKey;
    final algorithm = textCryptoAlgorithm;
    final strength = textCryptoStrength;
    final cascade = algorithm == ToolboxCryptoAlgorithm.customCascade
        ? List<ToolboxCryptoCascadeCipher>.unmodifiable(textCryptoCascade)
        : null;
    final plainLength = validateTextCryptoPlainResource(
      textCryptoInputController.text,
      maximumBytes: widget.plainUtf8Limit,
    );
    if (recipientKey == null) {
      if (symmetricCredential == null && textCryptoCombinedKeyFile == null) {
        throw const ToolboxCryptoException(
          'A protected credential or key file is required.',
        );
      }
    } else if (recipientKey.record.algorithm ==
            ToolboxCryptoAsymmetricAlgorithm.sm2 &&
        algorithm != ToolboxCryptoAlgorithm.sm4Gcm) {
      throw const ToolboxCryptoException(
        'SM2 recipient encryption requires SM4-GCM.',
      );
    }
    final signingKey = textCryptoSigningKey;
    final signatureMode =
        signingKey?.signatureMode ?? ToolboxCryptoSignatureMode.none;
    final envelopeEstimate = textCryptoService.estimateEnvelopeSize(
      plainBytes: plainLength,
      algorithm: algorithm,
      strength: strength,
      fileName: 'text_message.txt',
      mediaType: 'text/plain;charset=utf-8',
      cascade: cascade,
      keyBits: textCryptoKeyBits,
      macAlgorithm: textCryptoMacAlgorithm,
      signatureMode: signatureMode,
    );
    if (envelopeEstimate.recommendedBytes <= 0 ||
        envelopeEstimate.recommendedBytes > textCryptoMaxEnvelopeBytes) {
      throw const ToolboxCryptoException('Crypto envelope is too large.');
    }
    final keyFileLength = recipientKey == null
        ? textCryptoCombinedKeyFile?.bytes.length ?? 0
        : 0;
    final workSpec = buildTextCryptoWorkSpec(
      operationId: nextTextCryptoAdmissionOperationId('encrypt'),
      decrypting: false,
      kdfMemoryBytes: strength.argon2WorkingMemoryBytes,
      plainBytes: plainLength,
      // Reserve the full output boundary for Base64 materialization.
      envelopeBytes: widget.envelopeBytesLimit,
      keyFileBytes: keyFileLength,
    );
    return _TextCryptoEncryptPlan(
      credential: symmetricCredential,
      algorithm: algorithm,
      strength: strength,
      keyBits: textCryptoKeyBits,
      macAlgorithm: textCryptoMacAlgorithm,
      signatureMode: signatureMode,
      cascade: cascade,
      inputRevision: textCryptoInputRevision,
      keyFileSha256: textCryptoCombinedKeyFile?.sha256,
      keyFileLength: keyFileLength,
      plainLength: plainLength,
      workSpec: workSpec,
      recipientPublicKeyText: recipientKey?.publicKeyPem,
      signingPrivateKey: null,
    );
  }

  ToolboxSecurityWorkCancellationToken _beginTextCryptoEncryptAdmission() {
    setState(() {
      textCryptoBusy = true;
      textCryptoError = null;
      textCryptoStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.text.encrypting',
      );
    });
    final cancellation = ToolboxSecurityWorkCancellationToken();
    textCryptoActiveTextAdmissionCancellation?.cancel();
    textCryptoActiveTextAdmissionCancellation = cancellation;
    return cancellation;
  }

  Future<TextCryptoEncryptWorkProduct> _scheduleTextCryptoEncryption(
    _TextCryptoEncryptPlan plan,
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellation,
  ) {
    return textCryptoAdmissionController.schedule<TextCryptoEncryptWorkProduct>(
      spec: plan.workSpec,
      cancellationToken: cancellation,
      body: () => _runTextCryptoEncryption(plan, operationEpoch, cancellation),
      disposeCancelledResult: disposeTextCryptoEncryptWorkProduct,
    );
  }

  Future<TextCryptoEncryptWorkProduct> _runTextCryptoEncryption(
    _TextCryptoEncryptPlan plan,
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellation,
  ) async {
    Uint8List? workerPlainBytes;
    Uint8List? workerKeyFileBytes;
    ToolboxCryptoEncryptResult? workerResult;
    var handedOff = false;
    try {
      textCryptoEnsureTextAdmissionCurrent(operationEpoch, cancellation);
      if (textCryptoInputRevision != plan.inputRevision) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      final currentText = textCryptoInputController.text;
      final exactPlainLength = validateTextCryptoPlainResource(
        currentText,
        maximumBytes: widget.plainUtf8Limit,
      );
      if (exactPlainLength != plan.plainLength) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      workerPlainBytes = utf8.encode(currentText);
      widget.admissionHooksForTesting?.onPlainUtf8Encoded?.call();
      if (workerPlainBytes.length != plan.plainLength) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      workerKeyFileBytes = textCryptoCopyCurrentTextCryptoKeyFile(
        expectedSha256: plan.keyFileSha256,
        expectedLength: plan.keyFileLength,
      );
      if (workerKeyFileBytes != null) {
        widget.admissionHooksForTesting?.onKeyFileCopied?.call();
      }
      textCryptoEnsureTextAdmissionCurrent(operationEpoch, cancellation);
      final request = TextCryptoEncryptRequest(
        plainBytes: workerPlainBytes,
        algorithm: plan.algorithm,
        strength: plan.strength,
        credential: plan.credential,
        keyFileBytes: workerKeyFileBytes,
        cascade: plan.cascade,
        keyBits: plan.keyBits,
        macAlgorithm: plan.macAlgorithm,
        signatureMode: plan.signatureMode,
        recipientPublicKeyText: plan.recipientPublicKeyText,
        signingPrivateKey: plan.signingPrivateKey,
      );
      widget.admissionHooksForTesting?.onRequestConstructed?.call();
      final testingWorker = widget.encryptWorkerForTesting;
      // The admission owner keeps the native handles alive until compute
      // settles, including cancellation. The worker only borrows them.
      final completedResult = testingWorker == null
          ? await compute(runTextCryptoEncrypt, request)
          : await testingWorker();
      workerResult = completedResult;
      textCryptoEnsureTextAdmissionCurrent(operationEpoch, cancellation);
      if (completedResult.envelopeBytes.isEmpty ||
          completedResult.envelopeBytes.length > widget.envelopeBytesLimit) {
        throw const ToolboxCryptoException('Crypto envelope is too large.');
      }
      final product = TextCryptoEncryptWorkProduct(
        result: completedResult,
        outputText: base64Encode(completedResult.envelopeBytes),
      );
      textCryptoEnsureTextAdmissionCurrent(operationEpoch, cancellation);
      handedOff = true;
      return product;
    } finally {
      wipeCryptoBytes(workerPlainBytes);
      wipeCryptoBytes(workerKeyFileBytes);
      if (!handedOff && workerResult != null) {
        disposeTextCryptoEncryptResult(workerResult);
      }
    }
  }

  TextCryptoEncryptWorkProduct? _acceptTextCryptoEncryptProduct(
    TextCryptoEncryptWorkProduct product,
    int operationEpoch,
  ) {
    if (!textCryptoIsOperationCurrent(operationEpoch)) {
      disposeTextCryptoEncryptWorkProduct(product);
      return null;
    }
    setState(() {
      textCryptoCredential.memoryConsent.reportWorkspace(
        product.result.workspaceProtection,
      );
      textCryptoOutputText = product.outputText;
      textCryptoOutputSize = product.outputText.length;
      textCryptoStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.text.encrypt_success',
        params: <String, Object?>{
          'size': formatCryptoBytes(product.outputText.length),
        },
      );
      textCryptoBusy = false;
    });
    return product;
  }
}
