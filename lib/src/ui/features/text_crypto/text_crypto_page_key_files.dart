import 'text_crypto_page_base.dart';
import 'text_crypto_page_dependencies.dart';

mixin TextCryptoPageKeyFiles<TConfig extends TextCryptoPageConfig>
    on TextCryptoPageStateBase<TConfig> {
  @override
  Future<void> textCryptoPickKeyFiles() async {
    final interaction = _textCryptoBeginKeyFilePicker();
    if (interaction == null) {
      return;
    }
    late final List<ToolboxCryptoKeyFileInput> entries;
    try {
      entries = await pickCryptoKeyFileInputs(
        interactionCoordinator: textCryptoKeyFilePickerCoordinator,
        interaction: interaction,
        pickerForTesting: widget.keyFilePickerForTesting,
      );
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      _textCryptoPresentKeyFileError(error);
      return;
    }
    if (!mounted) {
      wipeCryptoKeyFileInputs(entries);
      return;
    }
    final operationEpoch = textCryptoOperationEpoch.begin();
    if (!textCryptoIsOperationCurrent(operationEpoch)) {
      wipeCryptoKeyFileInputs(entries);
      return;
    }
    if (entries.isEmpty) {
      return;
    }
    await _textCryptoCombineKeyFiles(entries, operationEpoch);
  }

  ToolboxPickerInteraction? _textCryptoBeginKeyFilePicker() {
    try {
      return textCryptoKeyFilePickerCoordinator.begin(
        purpose: 'text-crypto-key-files',
      );
    } on StateError {
      return null;
    }
  }

  void _textCryptoPresentKeyFileError(Object error) {
    if (!mounted) {
      return;
    }
    final operationEpoch = textCryptoOperationEpoch.begin();
    textCryptoSetError(
      'toolbox.crypto.file.key_files_failed',
      error,
      operationEpoch: operationEpoch,
    );
  }

  Future<void> _textCryptoCombineKeyFiles(
    List<ToolboxCryptoKeyFileInput> entries,
    int operationEpoch,
  ) async {
    ToolboxSecurityWorkCancellationToken? combineCancellation;
    try {
      setState(() {
        textCryptoBusy = true;
        textCryptoError = null;
        textCryptoStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.text.key_files_loading',
        );
      });
      final cancellation = ToolboxSecurityWorkCancellationToken();
      combineCancellation = cancellation;
      textCryptoActiveTextAdmissionCancellation?.cancel();
      textCryptoActiveTextAdmissionCancellation = cancellation;
      final combined = await textCryptoAdmissionController
          .schedule<ToolboxCryptoCombinedKeyFileResult>(
            spec: buildCryptoKeyFileCombineWorkSpec(
              operationId:
                  'text-keyfile-combine-${identityHashCode(this)}-$operationEpoch',
              entries: entries,
            ),
            cancellationToken: cancellation,
            body: () => compute(
              runCryptoKeyFileCombine,
              List<ToolboxCryptoKeyFileInput>.of(entries),
            ),
            disposeCancelledResult: (cancelled) {
              wipeCryptoBytes(cancelled.bytes);
            },
          );
      if (!textCryptoIsOperationCurrent(operationEpoch)) {
        wipeCryptoBytes(combined.bytes);
        return;
      }
      _textCryptoAdoptCombinedKeyFiles(combined);
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      textCryptoSetError(
        'toolbox.crypto.file.key_files_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      if (identical(
        textCryptoActiveTextAdmissionCancellation,
        combineCancellation,
      )) {
        textCryptoActiveTextAdmissionCancellation = null;
      }
      wipeCryptoKeyFileInputs(entries);
    }
  }

  void _textCryptoAdoptCombinedKeyFiles(
    ToolboxCryptoCombinedKeyFileResult combined,
  ) {
    textCryptoChangeParameters(() {
      textCryptoWipeKeyFile();
      textCryptoCombinedKeyFile = combined;
      textCryptoStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.file.key_files_ready',
        params: <String, Object?>{
          'count': combined.entries.length,
          'size': formatCryptoBytes(combined.length),
        },
      );
      textCryptoBusy = false;
    });
  }
}
