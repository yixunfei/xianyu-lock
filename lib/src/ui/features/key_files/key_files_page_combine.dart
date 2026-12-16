import 'key_files_page_base.dart';
import 'key_files_page_dependencies.dart';

mixin KeyFilesPageCombine<TConfig extends KeyFilesPageConfig>
    on KeyFilesPageStateBase<TConfig> {
  @override
  Future<void> keyFilesCombineImported() async {
    late final ToolboxPickerInteraction interaction;
    try {
      interaction = keyFilesKeyFilePickerCoordinator.begin(
        purpose: 'key-file-manager-combine',
      );
    } on StateError {
      return;
    }
    late final List<ToolboxCryptoKeyFileInput> entries;
    try {
      entries = await pickCryptoKeyFileInputs(
        interactionCoordinator: keyFilesKeyFilePickerCoordinator,
        interaction: interaction,
        pickerForTesting: widget.keyFilePickerForTesting,
      );
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      if (!mounted) {
        return;
      }
      final operationEpoch = keyFilesOperationEpoch.begin();
      keyFilesSetError(
        'toolbox.crypto.keyfile.combine_failed',
        error,
        operationEpoch: operationEpoch,
      );
      return;
    }
    if (!mounted) {
      wipeCryptoKeyFileInputs(entries);
      return;
    }
    final operationEpoch = keyFilesOperationEpoch.begin();
    if (!keyFilesIsOperationCurrent(operationEpoch)) {
      wipeCryptoKeyFileInputs(entries);
      return;
    }
    if (entries.isEmpty) {
      return;
    }
    ToolboxSecurityWorkCancellationToken? combineCancellation;
    try {
      setState(() {
        keyFilesBusy = true;
        keyFilesError = null;
        keyFilesStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.keyfile.combining',
        );
      });
      final cancellation = ToolboxSecurityWorkCancellationToken();
      combineCancellation = cancellation;
      keyFilesActiveDeriveAdmissionCancellation?.cancel();
      keyFilesActiveDeriveAdmissionCancellation = cancellation;
      final result = await keyFilesAdmissionController
          .schedule<ToolboxCryptoCombinedKeyFileResult>(
            spec: buildCryptoKeyFileCombineWorkSpec(
              operationId:
                  'key-manager-combine-${identityHashCode(this)}-$operationEpoch',
              entries: entries,
            ),
            cancellationToken: cancellation,
            body: () => compute(
              runCryptoKeyFileCombine,
              List<ToolboxCryptoKeyFileInput>.of(entries),
            ),
            disposeCancelledResult: (cancelled) {
              keyFilesWipeBytes(cancelled.bytes);
            },
          );
      keyFilesSetKeyResult(
        bytes: result.bytes,
        fileName: result.fileName,
        sha256: result.sha256,
        entries: result.entries,
        messageKey: 'toolbox.crypto.keyfile.combine_success',
        operationEpoch: operationEpoch,
      );
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      keyFilesSetError(
        'toolbox.crypto.keyfile.combine_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      if (identical(
        keyFilesActiveDeriveAdmissionCancellation,
        combineCancellation,
      )) {
        keyFilesActiveDeriveAdmissionCancellation = null;
      }
      wipeCryptoKeyFileInputs(entries);
    }
  }
}
