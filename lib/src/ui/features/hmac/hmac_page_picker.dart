import 'hmac_page_base.dart';
import 'hmac_page_dependencies.dart';

mixin HmacPagePicker<TConfig extends HmacPageConfig>
    on HmacPageStateBase<TConfig> {
  @override
  Future<void> hmacPickFile() async {
    if (hmacBusy) return;
    final operationEpoch = hmacOperationEpoch.begin();
    setState(() => hmacBusy = true);
    try {
      final file = await pickCryptoFilePurposeBound(
        interactionCoordinator: hmacFilePickerCoordinator,
        purpose: 'hmac-source-file',
        maxBytes: ToolboxCryptoExtraService.maxHmacInputBytes,
        pickerForTesting: widget.filePickerForTesting,
        pickerTimeout: widget.filePickerTimeoutForTesting,
        adoptionTimeout: widget.filePickerAdoptionTimeoutForTesting,
      );
      if (!mounted) {
        wipeCryptoBytes(file?.bytes);
        return;
      }
      if (file == null) {
        return;
      }
      if (!hmacIsOperationCurrent(operationEpoch)) {
        wipeCryptoBytes(file.bytes);
        return;
      }
      setState(() {
        wipeCryptoBytes(hmacPickedFile?.bytes);
        hmacPickedFile = file;
        hmacResult = null;
        hmacStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.hmac.file_selected',
          params: <String, Object?>{
            'name': file.name,
            'size': formatCryptoBytes(file.bytes.length),
          },
        );
        hmacError = null;
      });
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      if (!mounted) {
        return;
      }
      hmacSetError(
        'toolbox.crypto.hmac.pick_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      if (hmacIsOperationCurrent(operationEpoch) && hmacBusy) {
        setState(() => hmacBusy = false);
      }
    }
  }
}
