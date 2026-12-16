import '../../../core/security/sensitive_bytes.dart';

import 'shamir_page_base.dart';
import 'shamir_page_dependencies.dart';

mixin ShamirPageRecover<TConfig extends ShamirPageConfig>
    on ShamirPageStateBase<TConfig> {
  @override
  Future<void> shamirRecover() async {
    if (shamirBusy || shamirActiveShamirAdmissionCancellation != null) {
      return;
    }
    int? operationToken;
    ToolboxSecurityWorkCancellationToken? cancellationToken;
    try {
      final descriptor = inspectShamirRecoveryInputResource(
        shamirSharesController.text,
        maximumLineCharacters: widget.shareTextCharacterLimit,
        maximumLines: widget.shareLineLimit,
      );
      final workSpec = buildShamirRecoverWorkSpec(
        operationId: nextShamirSecurityOperationId('recover'),
        inputCharacters: descriptor.characters,
        lineCount: descriptor.lineCount,
      );
      operationToken = ++shamirOperationToken;
      final inputRevision = shamirRecoverInputRevision;
      final activeCancellation = ToolboxSecurityWorkCancellationToken();
      cancellationToken = activeCancellation;
      shamirActiveShamirAdmissionCancellation = activeCancellation;
      setState(() {
        shamirBusy = true;
        shamirError = null;
      });
      await scheduleShamirSecurityWork<void>(
        controller: shamirAdmissionController,
        spec: workSpec,
        cancellationToken: activeCancellation,
        body: () => _executeShamirRecovery(
          descriptor: descriptor,
          operationToken: operationToken!,
          inputRevision: inputRevision,
          cancellationToken: activeCancellation,
        ),
      );
    } on ToolboxSecurityWorkCancelledException {
      // Lifecycle, focus, input revision, and dispose cancellation are silent.
    } catch (error) {
      if (mounted &&
          (operationToken == null || operationToken == shamirOperationToken)) {
        shamirSetError('toolbox.crypto.shamir.recover_failed', error);
      }
    } finally {
      if (identical(
        shamirActiveShamirAdmissionCancellation,
        cancellationToken,
      )) {
        shamirActiveShamirAdmissionCancellation = null;
      }
      if (mounted &&
          operationToken != null &&
          operationToken == shamirOperationToken) {
        setState(() => shamirBusy = false);
      }
    }
  }

  Future<void> _executeShamirRecovery({
    required ShamirRecoveryInputDescriptor descriptor,
    required int operationToken,
    required int inputRevision,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
  }) async {
    shamirRequireShamirWorkCurrent(
      operationToken: operationToken,
      inputRevision: inputRevision,
      recovering: true,
      cancellationToken: cancellationToken,
    );
    final shares = _materializeShamirRecoveryShares(descriptor);
    ToolboxCryptoShamirRecoverResult? completed;
    var adopted = false;
    try {
      widget.onRecoverMaterializedForTesting?.call();
      completed = await _runShamirRecoverWorker(shares);
      _validateShamirRecoverResult(completed);
      shamirRequireShamirWorkCurrent(
        operationToken: operationToken,
        inputRevision: inputRevision,
        recovering: true,
        cancellationToken: cancellationToken,
      );
      _adoptShamirRecoverResult(completed);
      adopted = true;
    } finally {
      shares.clear();
      if (!adopted && completed != null) {
        wipeSensitiveListBestEffort(completed.secretBytes);
      }
    }
  }

  List<String> _materializeShamirRecoveryShares(
    ShamirRecoveryInputDescriptor descriptor,
  ) {
    final currentDescriptor = inspectShamirRecoveryInputResource(
      shamirSharesController.text,
      maximumLineCharacters: widget.shareTextCharacterLimit,
      maximumLines: widget.shareLineLimit,
    );
    if (currentDescriptor.characters != descriptor.characters ||
        currentDescriptor.lineCount != descriptor.lineCount) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    final shares = parseShamirRecoveryInputResource(
      shamirSharesController.text,
      maximumLineCharacters: widget.shareTextCharacterLimit,
      maximumLines: widget.shareLineLimit,
    );
    if (shares.length != descriptor.lineCount) {
      shares.clear();
      throw const ToolboxSecurityWorkCancelledException();
    }
    return shares;
  }

  Future<ToolboxCryptoShamirRecoverResult> _runShamirRecoverWorker(
    List<String> shares,
  ) {
    final testingWorker = widget.recoverWorkerForTesting;
    return testingWorker == null
        ? compute(runShamirRecover, shares)
        : testingWorker(shares: shares);
  }

  void _validateShamirRecoverResult(ToolboxCryptoShamirRecoverResult result) {
    if (result.secretBytes.isEmpty ||
        result.secretBytes.length >
            ToolboxCryptoExtraService.maxShamirSecretBytes) {
      throw const ToolboxCryptoExtraException(
        'Recovered share payload failed integrity verification.',
      );
    }
  }

  void _adoptShamirRecoverResult(ToolboxCryptoShamirRecoverResult result) {
    final recoveredDisplay = result.utf8Text ?? result.base64;
    shamirWipeResultBuffers();
    shamirSharesController.clear();
    setState(() {
      shamirRecoverResult = result;
      shamirRecoverDisplay = recoveredDisplay;
      shamirShowRecoveredSecret = false;
      shamirSplitResult = null;
      shamirSaltedDefinitionFingerprint = null;
      shamirStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.shamir.recover_success',
      );
      shamirError = null;
    });
  }
}
