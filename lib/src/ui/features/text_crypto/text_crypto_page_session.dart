import 'text_crypto_page_base.dart';
import 'text_crypto_page_dependencies.dart';

mixin TextCryptoPageSession<TConfig extends TextCryptoPageConfig>
    on TextCryptoPageStateBase<TConfig> {
  @override
  void textCryptoSetError(
    String key,
    Object error, {
    required int operationEpoch,
  }) {
    if (!textCryptoIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() {
      textCryptoError = cryptoToolText(
        context,
        key,
        params: <String, Object?>{
          'error': textCryptoFriendlyCryptoError(error),
        },
      );
      textCryptoStatusMessage = null;
      textCryptoBusy = false;
    });
  }

  @override
  void textCryptoHandleInputChanged(String value) {
    textCryptoInputRevision += 1;
    var displayBytes = 0;
    var sizeExact = true;
    var exceedsLimit = false;
    if (value.isNotEmpty) {
      if (textCryptoIsEncrypt) {
        if (value.length > widget.plainUtf8Limit) {
          exceedsLimit = true;
        } else if (value.length <=
            textCryptoMaxSynchronousSizeDisplayCodeUnits) {
          try {
            displayBytes = validateTextCryptoPlainResource(
              value,
              maximumBytes: widget.plainUtf8Limit,
            );
          } on ToolboxCryptoException {
            exceedsLimit = true;
          }
        } else {
          displayBytes = value.length;
          sizeExact = false;
        }
      } else {
        displayBytes = value.length;
        exceedsLimit =
            value.length >
            textCryptoMaxBase64CharactersForEnvelopeBytes(
              widget.envelopeBytesLimit,
            );
      }
    }
    textCryptoChangeParameters(() {
      textCryptoInputDisplayBytes = displayBytes;
      textCryptoInputDisplaySizeExact = sizeExact;
      textCryptoInputExceedsLimit = exceedsLimit;
    });
  }

  @override
  void textCryptoClearInput() {
    textCryptoKeyFilePickerCoordinator.reset();
    textCryptoCancelActiveTextAdmission();
    textCryptoOperationEpoch.invalidate();
    textCryptoClipboardClearer.invalidatePendingFlows();
    textCryptoInputRevision += 1;
    setState(() {
      textCryptoInputController.clear();
      textCryptoInputDisplayBytes = 0;
      textCryptoInputDisplaySizeExact = true;
      textCryptoInputExceedsLimit = false;
      textCryptoOutputText = null;
      textCryptoStatusMessage = null;
      textCryptoError = null;
      textCryptoBusy = false;
    });
  }

  @override
  void textCryptoClearResult() {
    textCryptoCredential.memoryConsent.clearWorkspace();
    textCryptoKeyFilePickerCoordinator.reset();
    textCryptoCancelActiveTextAdmission();
    textCryptoOperationEpoch.invalidate();
    textCryptoClipboardClearer.invalidatePendingFlows();
    setState(() {
      textCryptoOutputText = null;
      textCryptoStatusMessage = null;
      textCryptoError = null;
      textCryptoBusy = false;
    });
  }

  @override
  void textCryptoClearKeyFiles() {
    textCryptoKeyFilePickerCoordinator.reset();
    textCryptoCancelActiveTextAdmission();
    textCryptoChangeParameters(() {
      textCryptoWipeKeyFile();
      textCryptoCombinedKeyFile = null;
      textCryptoStatusMessage = null;
      textCryptoError = null;
      textCryptoBusy = false;
    });
  }

  @override
  void textCryptoWipeKeyFile() {
    final bytes = textCryptoCombinedKeyFile?.bytes;
    if (bytes == null) {
      return;
    }
    for (var index = 0; index < bytes.length; index += 1) {
      bytes[index] = 0;
    }
  }

  @override
  Uint8List? textCryptoCopyCurrentTextCryptoKeyFile({
    required String? expectedSha256,
    required int expectedLength,
  }) {
    final current = textCryptoCombinedKeyFile;
    if (expectedSha256 == null) {
      if (expectedLength != 0 || current != null) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      return null;
    }
    if (current == null ||
        current.sha256 != expectedSha256 ||
        current.bytes.length != expectedLength ||
        expectedLength < ToolboxCryptoService.minKeyFileBytes ||
        expectedLength > ToolboxCryptoService.maxKeyFileBytes) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    return Uint8List.fromList(current.bytes);
  }

  @override
  void textCryptoCancelActiveTextAdmission() {
    textCryptoActiveTextAdmissionCancellation?.cancel();
    textCryptoActiveTextAdmissionCancellation = null;
  }

  @override
  void textCryptoEnsureTextAdmissionCurrent(
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellationToken,
  ) {
    if (cancellationToken.isCancelled ||
        !textCryptoIsOperationCurrent(operationEpoch)) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  @override
  bool textCryptoIsOperationCurrent(int operationEpoch) {
    return mounted && textCryptoOperationEpoch.accepts(operationEpoch);
  }

  @override
  void textCryptoClearSensitiveStateForBoundary() {
    textCryptoCredential.memoryConsent.clearWorkspace();
    if (mounted) RetainedToolCleanup.discardEditorHistory(context);
    textCryptoCancelActiveTextAdmission();
    textCryptoOperationEpoch.invalidate();
    textCryptoCredentialInput.clear();
    textCryptoRecipientKeyCredentialInput.clear();
    textCryptoSigningKeyCredentialInput.clear();
    textCryptoClipboardClearer.invalidatePendingFlows();
    textCryptoWipeKeyFile();
    textCryptoCombinedKeyFile = null;
    textCryptoInputController.clear();
    textCryptoInputRevision += 1;
    textCryptoRecipientKey = null;
    textCryptoSigningKey = null;
    textCryptoVerificationKey = null;
    textCryptoSignatureMode = ToolboxCryptoSignatureMode.none;
    textCryptoManagedKeyRevision += 1;
    textCryptoInputDisplayBytes = 0;
    textCryptoInputDisplaySizeExact = true;
    textCryptoInputExceedsLimit = false;
    FocusManager.instance.primaryFocus?.unfocus();
    if (!mounted) {
      return;
    }
    setState(() {
      textCryptoOutputText = null;
      textCryptoStatusMessage = null;
      textCryptoError = null;
      textCryptoBusy = false;
    });
  }

  @override
  String textCryptoFriendlyCryptoError(Object error) {
    if (error is CryptoNativeException && error.isMemoryLockUnavailable) {
      return cryptoToolText(
        context,
        'toolbox.crypto.secure_input.error.memory_protection',
      );
    }
    // [M-11] Never expose raw exception text (error.toString()) to the UI —
    // it can contain algorithm names, key sizes, or PointyCastle internals.
    // ToolboxCryptoException.message is already a sanitized user-facing string.
    if (error is ToolboxSecurityWorkResourceLimitException) {
      return cryptoToolText(context, 'toolbox.crypto.otp.auth_error_resource');
    }
    if (error is ToolboxCryptoException) {
      return error.message;
    }
    return 'An internal error occurred.';
  }
}
