import 'hash_check_page_base.dart';
import 'hash_check_page_dependencies.dart';
import 'hash_check_picker_support.dart';

mixin HashCheckPagePicker<TConfig extends HashCheckPageConfig>
    on HashCheckPageStateBase<TConfig> {
  @override
  Future<void> hashCheckPickFile() async {
    try {
      final file = await runPurposeBoundCryptoOpenPicker<HashPickedFile>(
        interactionCoordinator: hashCheckFilePickerCoordinator,
        purpose: 'hash-check-source-file',
        picker: () async {
          final picked =
              await (widget.filePicker ?? pickHashCheckPlatformFile)();
          return picked == null ? null : <PlatformFile>[picked];
        },
        pickerTimeout: widget.pickerTimeoutForTesting,
        adoptionTimeout: widget.pickerAdoptionTimeoutForTesting,
        materialize: (files, _) {
          if (files.isEmpty) {
            return null;
          }
          if (files.length != 1) {
            throw const ToolboxCryptoHashStreamException(
              ToolboxCryptoHashStreamErrorCode.sourceUnavailable,
            );
          }
          return HashPickedFile.fromPlatformFile(files.single);
        },
        disposeMaterialized: (value) => value.dispose(),
      );
      if (file == null) {
        return;
      }
      final operationEpoch = hashCheckOperationEpoch.begin();
      if (!hashCheckIsOperationCurrent(operationEpoch)) {
        file.dispose();
        return;
      }
      setState(() {
        hashCheckPickedFile?.dispose();
        hashCheckPickedFile = file;
        hashCheckResult = null;
        hashCheckStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.hash.file_selected',
          params: <String, Object?>{
            'name': file.name,
            'size': formatCryptoBytes(file.size),
          },
        );
        hashCheckError = null;
      });
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      if (!mounted) {
        return;
      }
      final operationEpoch = hashCheckOperationEpoch.begin();
      hashCheckSetError(
        'toolbox.crypto.hash.pick_failed',
        error,
        operationEpoch: operationEpoch,
      );
    }
  }
}
