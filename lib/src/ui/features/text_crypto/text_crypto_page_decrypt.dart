import 'text_crypto_page_base.dart';
import 'text_crypto_page_dependencies.dart';

final class _TextCryptoDecryptPlan {
  const _TextCryptoDecryptPlan({
    required this.credential,
    required this.inputRevision,
    required this.keyFileSha256,
    required this.keyFileLength,
    required this.envelopeLength,
    required this.workSpec,
    required this.verificationPublicKeyText,
    required this.recipientPrivateKey,
  });

  final CryptoNativeCredentialHandle? credential;
  final int inputRevision;
  final String? keyFileSha256;
  final int keyFileLength;
  final int envelopeLength;
  final ToolboxSecurityWorkSpec workSpec;
  final String? verificationPublicKeyText;
  final CryptoNativeAsymmetricKey? recipientPrivateKey;

  _TextCryptoDecryptPlan withRecipientPrivateKey(
    CryptoNativeAsymmetricKey? value,
  ) => _TextCryptoDecryptPlan(
    credential: credential,
    inputRevision: inputRevision,
    keyFileSha256: keyFileSha256,
    keyFileLength: keyFileLength,
    envelopeLength: envelopeLength,
    workSpec: workSpec,
    verificationPublicKeyText: verificationPublicKeyText,
    recipientPrivateKey: value,
  );
}

mixin TextCryptoPageDecrypt<TConfig extends TextCryptoPageConfig>
    on TextCryptoPageStateBase<TConfig> {
  @override
  Future<void> textCryptoDecryptText() async {
    final operationEpoch = textCryptoOperationEpoch.begin();
    if (!textCryptoCheckInput(operationEpoch)) return;
    NativeOperationCredentials? credentials;
    late final _TextCryptoDecryptPlan plan;
    try {
      credentials = await NativeOperationCredentialAcquirer.acquire(
        context: context,
        isMounted: () => textCryptoIsOperationCurrent(operationEpoch),
        privateKeyRequired:
            textCryptoRecipientKey != null &&
            (textCryptoRecipientKeyCredentialInput.configured ||
                widget.decryptWorkerForTesting == null),
        symmetricRequired:
            textCryptoRecipientKey == null &&
            (textCryptoCredentialInput.configured ||
                widget.decryptWorkerForTesting == null ||
                widget.credentialPromptForTesting != null),
        privateKeyInput: textCryptoRecipientKeyCredentialInput,
        privateKeyCoordinator: textCryptoPrivateKeyCredential,
        symmetricInput: textCryptoCredentialInput,
        symmetricCoordinator: textCryptoCredential,
        argon2MemoryKib: ToolboxCryptoStrength.extreme.argon2MemoryKib,
        symmetricConfirmation: false,
        allowEmptySymmetric: textCryptoCombinedKeyFile != null,
        minimumSymmetricUnicodeScalars: textCryptoCombinedKeyFile != null
            ? 0
            : 1,
        symmetricPurpose: NativeCryptoCredentialPurpose.textDecrypt,
      );
      if (credentials == null) {
        return;
      }
      if (!textCryptoIsOperationCurrent(operationEpoch)) {
        credentials.dispose();
        return;
      }
      final preparedPlan = _buildTextCryptoDecryptPlan(credentials.symmetric);
      final recipientSelection = textCryptoRecipientKey;
      CryptoNativeAsymmetricKey? recipientPrivateKey;
      if (recipientSelection != null && credentials.privateKey != null) {
        recipientPrivateKey = await textCryptoManagedKeyRepository
            .loadEncryptedPrivateKeyHandle(
              fingerprint: recipientSelection.record.fingerprint,
              passphrase: credentials.privateKey!,
            );
      }
      plan = preparedPlan.withRecipientPrivateKey(recipientPrivateKey);
    } catch (error) {
      credentials?.dispose();
      textCryptoSetError(
        'toolbox.crypto.text.decrypt_failed',
        error,
        operationEpoch: operationEpoch,
      );
      return;
    }

    ToolboxSecurityWorkCancellationToken? admissionCancellation;
    TextCryptoDecryptWorkProduct? product;
    try {
      if (!textCryptoIsOperationCurrent(operationEpoch)) return;
      admissionCancellation = _beginTextCryptoDecryptAdmission();
      final scheduledProduct = await _scheduleTextCryptoDecryption(
        plan,
        operationEpoch,
        admissionCancellation,
      );
      product = _acceptTextCryptoDecryptProduct(
        scheduledProduct,
        operationEpoch,
      );
    } catch (error) {
      textCryptoSetError(
        'toolbox.crypto.text.decrypt_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      plan.recipientPrivateKey?.dispose();
      credentials.dispose();
      if (product != null) {
        disposeTextCryptoDecryptWorkProduct(product);
      }
      if (identical(
        textCryptoActiveTextAdmissionCancellation,
        admissionCancellation,
      )) {
        textCryptoActiveTextAdmissionCancellation = null;
      }
    }
  }

  _TextCryptoDecryptPlan _buildTextCryptoDecryptPlan(
    CryptoNativeCredentialHandle? symmetricCredential,
  ) {
    final recipientKey = textCryptoRecipientKey;
    final envelopeLength = validateTextCryptoEnvelopeResource(
      textCryptoInputController.text,
      maximumEnvelopeBytes: widget.envelopeBytesLimit,
    );
    if (recipientKey == null) {
      if (symmetricCredential == null && textCryptoCombinedKeyFile == null) {
        throw const ToolboxCryptoException(
          'A protected credential or key file is required.',
        );
      }
    }
    final keyFileLength = recipientKey == null
        ? textCryptoCombinedKeyFile?.bytes.length ?? 0
        : 0;
    final workSpec = buildTextCryptoWorkSpec(
      operationId: nextTextCryptoAdmissionOperationId('decrypt'),
      decrypting: true,
      // Envelope KDF data is untrusted until the permit allows decoding it.
      kdfMemoryBytes: ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes,
      plainBytes: widget.plainUtf8Limit,
      envelopeBytes: envelopeLength,
      keyFileBytes: keyFileLength,
    );
    return _TextCryptoDecryptPlan(
      credential: symmetricCredential,
      inputRevision: textCryptoInputRevision,
      keyFileSha256: textCryptoCombinedKeyFile?.sha256,
      keyFileLength: keyFileLength,
      envelopeLength: envelopeLength,
      workSpec: workSpec,
      verificationPublicKeyText: textCryptoVerificationKey?.publicKeyPem,
      recipientPrivateKey: null,
    );
  }

  ToolboxSecurityWorkCancellationToken _beginTextCryptoDecryptAdmission() {
    setState(() {
      textCryptoBusy = true;
      textCryptoError = null;
      textCryptoStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.text.decrypting',
      );
    });
    final cancellation = ToolboxSecurityWorkCancellationToken();
    textCryptoActiveTextAdmissionCancellation?.cancel();
    textCryptoActiveTextAdmissionCancellation = cancellation;
    return cancellation;
  }

  Future<TextCryptoDecryptWorkProduct> _scheduleTextCryptoDecryption(
    _TextCryptoDecryptPlan plan,
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellation,
  ) {
    return textCryptoAdmissionController.schedule<TextCryptoDecryptWorkProduct>(
      spec: plan.workSpec,
      cancellationToken: cancellation,
      body: () => _runTextCryptoDecryption(plan, operationEpoch, cancellation),
      disposeCancelledResult: disposeTextCryptoDecryptWorkProduct,
    );
  }

  Future<TextCryptoDecryptWorkProduct> _runTextCryptoDecryption(
    _TextCryptoDecryptPlan plan,
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellation,
  ) async {
    Uint8List? workerEnvelopeBytes;
    Uint8List? workerKeyFileBytes;
    ToolboxCryptoDecryptResult? workerResult;
    CryptoNativeBuffer? nativePlainBytes;
    var handedOff = false;
    try {
      textCryptoEnsureTextAdmissionCurrent(operationEpoch, cancellation);
      if (textCryptoInputRevision != plan.inputRevision) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      final currentEnvelope = textCryptoInputController.text;
      final exactEnvelopeLength = validateTextCryptoEnvelopeResource(
        currentEnvelope,
        maximumEnvelopeBytes: widget.envelopeBytesLimit,
      );
      if (exactEnvelopeLength != plan.envelopeLength) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      workerEnvelopeBytes = base64Decode(currentEnvelope);
      widget.admissionHooksForTesting?.onEnvelopeBase64Decoded?.call();
      if (workerEnvelopeBytes.length != plan.envelopeLength) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      final testingWorker = widget.decryptWorkerForTesting;
      if (testingWorker == null) {
        final inspected = textCryptoService.inspectEnvelopeKdfResource(
          workerEnvelopeBytes,
        );
        if (inspected.estimatedMemoryBytes >
            ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes) {
          throw const ToolboxCryptoException(
            'Crypto KDF parameters are invalid.',
          );
        }
      }
      workerKeyFileBytes = textCryptoCopyCurrentTextCryptoKeyFile(
        expectedSha256: plan.keyFileSha256,
        expectedLength: plan.keyFileLength,
      );
      if (workerKeyFileBytes != null) {
        widget.admissionHooksForTesting?.onKeyFileCopied?.call();
      }
      textCryptoEnsureTextAdmissionCurrent(operationEpoch, cancellation);
      final request = TextCryptoDecryptRequest(
        envelopeBytes: workerEnvelopeBytes,
        credential: plan.credential,
        keyFileBytes: workerKeyFileBytes,
        verificationPublicKeyText: plan.verificationPublicKeyText,
        recipientPrivateKey: plan.recipientPrivateKey,
      );
      widget.admissionHooksForTesting?.onRequestConstructed?.call();
      // The admission owner keeps the native handles alive until compute
      // settles, including cancellation. The worker only borrows them.
      final completedResult = testingWorker == null
          ? await compute(runTextCryptoDecrypt, request)
          : await testingWorker();
      workerResult = completedResult;
      textCryptoEnsureTextAdmissionCurrent(operationEpoch, cancellation);
      if (completedResult.plainBytes.length > widget.plainUtf8Limit) {
        throw const ToolboxCryptoException('Text input is too large.');
      }
      final plainBytesLength = completedResult.plainBytes.length;
      nativePlainBytes = CryptoNative.copyToNativeSensitiveBuffer(
        completedResult.plainBytes,
      );
      disposeTextCryptoDecryptResult(completedResult);
      workerResult = null;

      // Flutter ultimately needs a Dart String for display, and Dart Strings
      // cannot be reliably zeroized. Keep the mutable UTF-8 bytes in a native
      // allocation for the shortest practical interval and release it as soon
      // as decoding has produced that unavoidable display value.
      final product = TextCryptoDecryptWorkProduct(
        plainBytesLength: plainBytesLength,
        workspaceProtection: completedResult.workspaceProtection,
        plainText: decodeTextCryptoPlaintext(nativePlainBytes.bytes),
      );
      textCryptoEnsureTextAdmissionCurrent(operationEpoch, cancellation);
      handedOff = true;
      return product;
    } finally {
      wipeCryptoBytes(workerEnvelopeBytes);
      wipeCryptoBytes(workerKeyFileBytes);
      if (!handedOff && workerResult != null) {
        disposeTextCryptoDecryptResult(workerResult);
      }
      nativePlainBytes?.dispose();
    }
  }

  TextCryptoDecryptWorkProduct? _acceptTextCryptoDecryptProduct(
    TextCryptoDecryptWorkProduct product,
    int operationEpoch,
  ) {
    if (!textCryptoIsOperationCurrent(operationEpoch)) {
      disposeTextCryptoDecryptWorkProduct(product);
      return null;
    }
    setState(() {
      textCryptoCredential.memoryConsent.reportWorkspace(
        product.workspaceProtection,
      );
      textCryptoOutputText = product.plainText;
      textCryptoOutputSize = product.plainBytesLength;
      textCryptoStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.text.decrypt_success',
        params: <String, Object?>{
          'size': formatCryptoBytes(product.plainBytesLength),
        },
      );
      textCryptoBusy = false;
    });
    return product;
  }
}
