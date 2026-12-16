import 'key_files_page_base.dart';
import 'key_files_page_dependencies.dart';

mixin KeyFilesPageSession<TConfig extends KeyFilesPageConfig>
    on KeyFilesPageStateBase<TConfig> {
  @override
  void keyFilesClearResult() {
    keyFilesCredential.memoryConsent.clearWorkspace();
    keyFilesKeyFilePickerCoordinator.reset();
    keyFilesOperationEpoch.invalidate();
    keyFilesActiveDeriveAdmissionCancellation?.cancel();
    keyFilesActiveDeriveAdmissionCancellation = null;
    setState(() {
      keyFilesWipeBytes(keyFilesKeyBytes);
      keyFilesKeyBytes = null;
      keyFilesFileName = null;
      keyFilesSha256 = null;
      keyFilesSavedPath = null;
      keyFilesEntries = const <ToolboxCryptoKeyFileEntryInfo>[];
      keyFilesStatusMessage = null;
      keyFilesError = null;
    });
  }

  @override
  void keyFilesWipeBytes(Uint8List? bytes) {
    if (bytes == null) {
      return;
    }
    for (var index = 0; index < bytes.length; index += 1) {
      bytes[index] = 0;
    }
  }

  @override
  void keyFilesSetError(
    String key,
    Object error, {
    required int operationEpoch,
  }) {
    if (!keyFilesIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() {
      keyFilesBusy = false;
      keyFilesError = cryptoToolText(
        context,
        key,
        params: <String, Object?>{'error': keyFilesFriendlyCryptoError(error)},
      );
      keyFilesStatusMessage = null;
    });
  }

  @override
  bool keyFilesIsOperationCurrent(int operationEpoch) {
    return mounted && keyFilesOperationEpoch.accepts(operationEpoch);
  }

  @override
  void keyFilesClearSensitiveStateForBoundary() {
    keyFilesCredential.memoryConsent.clearWorkspace();
    keyFilesOperationEpoch.invalidate();
    keyFilesCredentialInput.clear();
    keyFilesActiveDeriveAdmissionCancellation?.cancel();
    keyFilesActiveDeriveAdmissionCancellation = null;
    keyFilesWipeBytes(keyFilesKeyBytes);
    keyFilesKeyBytes = null;
    FocusManager.instance.primaryFocus?.unfocus();
    if (!mounted) {
      return;
    }
    setState(() {
      keyFilesFileName = null;
      keyFilesSha256 = null;
      keyFilesSavedPath = null;
      keyFilesEntries = const <ToolboxCryptoKeyFileEntryInfo>[];
      keyFilesStatusMessage = null;
      keyFilesError = null;
      keyFilesBusy = false;
    });
  }

  @override
  String keyFilesFriendlyCryptoError(Object error) {
    if (error is CryptoNativeException && error.isMemoryLockUnavailable) {
      return cryptoToolText(
        context,
        'toolbox.crypto.secure_input.error.memory_protection',
      );
    }
    // [M-11] Never expose raw exception text to the UI.
    if (error is ToolboxSecurityWorkResourceLimitException) {
      return cryptoToolText(context, 'toolbox.crypto.otp.auth_error_resource');
    }
    if (error is ToolboxCryptoException) {
      return error.message;
    }
    return 'An internal error occurred.';
  }
}
