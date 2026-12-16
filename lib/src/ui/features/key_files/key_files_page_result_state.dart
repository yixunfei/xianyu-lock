import 'key_files_page_base.dart';
import 'key_files_page_dependencies.dart';

mixin KeyFilesPageResultState<TConfig extends KeyFilesPageConfig>
    on KeyFilesPageStateBase<TConfig> {
  @override
  bool keyFilesSetKeyResult({
    required Uint8List bytes,
    required String fileName,
    required String sha256,
    required List<ToolboxCryptoKeyFileEntryInfo> entries,
    required String messageKey,
    required int operationEpoch,
  }) {
    if (!keyFilesIsOperationCurrent(operationEpoch)) {
      keyFilesWipeBytes(bytes);
      return false;
    }
    setState(() {
      keyFilesWipeBytes(keyFilesKeyBytes);
      keyFilesBusy = false;
      keyFilesKeyBytes = bytes;
      keyFilesFileName = fileName;
      keyFilesSha256 = sha256;
      keyFilesEntries = entries;
      keyFilesSavedPath = null;
      keyFilesError = null;
      keyFilesStatusMessage = cryptoToolText(
        context,
        messageKey,
        params: <String, Object?>{
          'size': formatCryptoBytes(bytes.length),
          // [L-10] Hash removed from display.
        },
      );
    });
    return true;
  }

  @override
  void keyFilesDropDerivedResultForInputChange() {
    keyFilesKeyFilePickerCoordinator.reset();
    if (keyFilesBusy) return;
    keyFilesOperationEpoch.invalidate();
    if (keyFilesKeyBytes == null &&
        keyFilesStatusMessage == null &&
        keyFilesError == null &&
        keyFilesSavedPath == null) {
      return;
    }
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
  void keyFilesRegenerateDerivationSalt() {
    if (keyFilesBusy) {
      return;
    }
    keyFilesDropDerivedResultForInputChange();
    keyFilesSaltController.text =
        ToolboxCryptoService.generateDerivationSaltText();
  }
}
