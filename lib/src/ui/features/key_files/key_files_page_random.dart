import 'key_files_page_base.dart';
import 'key_files_page_dependencies.dart';

mixin KeyFilesPageRandom<TConfig extends KeyFilesPageConfig>
    on KeyFilesPageStateBase<TConfig> {
  @override
  Future<void> keyFilesGenerateRandom() async {
    final length = keyFilesReadLength();
    if (length == null) {
      return;
    }
    if (!mounted) {
      return;
    }
    final riskEpoch = keyFilesOperationEpoch.capture();
    if (!await confirmKeyFileLengthRisk(context, length) ||
        !mounted ||
        !keyFilesOperationEpoch.accepts(riskEpoch)) {
      return;
    }
    final operationEpoch = keyFilesOperationEpoch.begin();
    if (!keyFilesIsOperationCurrent(operationEpoch)) {
      return;
    }
    ToolboxSecurityWorkCancellationToken? admissionCancellation;
    try {
      setState(() {
        keyFilesBusy = true;
        keyFilesError = null;
        keyFilesStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.keyfile.generating',
        );
      });
      final cancellation = ToolboxSecurityWorkCancellationToken();
      admissionCancellation = cancellation;
      keyFilesActiveDeriveAdmissionCancellation?.cancel();
      keyFilesActiveDeriveAdmissionCancellation = cancellation;
      final result = await keyFilesAdmissionController
          .schedule<ToolboxCryptoKeyFileResult>(
            spec: buildKeyFileGenerationWorkSpec(
              operationId:
                  'keyfile-random-${identityHashCode(this)}-$operationEpoch',
              length: length,
            ),
            cancellationToken: cancellation,
            body: () => compute(
              runGenerateRandomKeyFile,
              CryptoRandomKeyFileRequest(
                length: length,
                fileName: 'cipher_vault_random_keyfile.bin',
              ),
            ),
            disposeCancelledResult: (cancelledResult) {
              keyFilesWipeBytes(cancelledResult.bytes);
            },
          );
      if (!keyFilesSetKeyResult(
        bytes: result.bytes,
        fileName: result.fileName,
        sha256: result.sha256,
        entries: const <ToolboxCryptoKeyFileEntryInfo>[],
        messageKey: 'toolbox.crypto.keyfile.random_success',
        operationEpoch: operationEpoch,
      )) {
        return;
      }
      if (keyFilesIsOperationCurrent(operationEpoch) &&
          !widget.skipExportForTesting) {
        await keyFilesExportCurrent();
      }
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      keyFilesSetError(
        'toolbox.crypto.keyfile.generate_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      if (identical(
        keyFilesActiveDeriveAdmissionCancellation,
        admissionCancellation,
      )) {
        keyFilesActiveDeriveAdmissionCancellation = null;
      }
    }
  }
}
