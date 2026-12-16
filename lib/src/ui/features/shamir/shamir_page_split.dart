import 'shamir_page_base.dart';
import 'shamir_page_dependencies.dart';

final class _ShamirSplitPlan {
  const _ShamirSplitPlan({
    required this.source,
    required this.threshold,
    required this.shareCount,
    required this.primaryUtf8Bytes,
    required this.saltUtf8Bytes,
    required this.preflightOperationToken,
    required this.preflightInputRevision,
  });

  final ShamirSplitSource source;
  final int threshold;
  final int shareCount;
  final int primaryUtf8Bytes;
  final int saltUtf8Bytes;
  final int preflightOperationToken;
  final int preflightInputRevision;

  _ShamirSplitPlan withPrimaryUtf8Bytes(int value) {
    if (value <= 0) {
      throw ArgumentError.value(value, 'value');
    }
    return _ShamirSplitPlan(
      source: source,
      threshold: threshold,
      shareCount: shareCount,
      primaryUtf8Bytes: value,
      saltUtf8Bytes: saltUtf8Bytes,
      preflightOperationToken: preflightOperationToken,
      preflightInputRevision: preflightInputRevision,
    );
  }
}

mixin ShamirPageSplit<TConfig extends ShamirPageConfig>
    on ShamirPageStateBase<TConfig> {
  @override
  void shamirCancelActiveShamirAdmission() {
    shamirActiveShamirAdmissionCancellation?.cancel();
  }

  @override
  void shamirRequireShamirWorkCurrent({
    required int operationToken,
    required int inputRevision,
    required bool recovering,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
  }) {
    final currentRevision = recovering
        ? shamirRecoverInputRevision
        : shamirSplitInputRevision;
    if (!mounted ||
        cancellationToken.isCancelled ||
        !identical(
          shamirActiveShamirAdmissionCancellation,
          cancellationToken,
        ) ||
        operationToken != shamirOperationToken ||
        inputRevision != currentRevision) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  @override
  Future<void> shamirSplit() async {
    if (shamirBusy || shamirActiveShamirAdmissionCancellation != null) {
      return;
    }
    int? operationToken;
    ToolboxSecurityWorkCancellationToken? cancellationToken;
    NativeCryptoCredentialResult? acquiredCredential;
    try {
      var plan = await _prepareShamirSplit();
      if (plan == null) {
        return;
      }
      if (plan.source == ShamirSplitSource.saltedPassword) {
        acquiredCredential = await _acquireShamirSplitCredential();
        if (acquiredCredential == null) {
          return;
        }
        final credential = acquiredCredential.credential;
        if (!acquiredCredential.accepted || credential == null) {
          return;
        }
        if (!_isShamirSplitPlanCurrent(plan)) {
          return;
        }
        if (credential.utf8Length <= 0 ||
            credential.utf8Length > widget.passwordUtf8Limit) {
          throw const ToolboxCryptoExtraException(
            'Protected credential is invalid.',
          );
        }
        plan = plan.withPrimaryUtf8Bytes(credential.utf8Length);
      }
      final _ShamirSplitPlan admittedPlan = plan;
      final workSpec = buildShamirSplitWorkSpec(
        operationId: nextShamirSecurityOperationId('split'),
        saltedPassword: admittedPlan.source == ShamirSplitSource.saltedPassword,
        primaryUtf8Bytes: admittedPlan.primaryUtf8Bytes,
        saltUtf8Bytes: admittedPlan.saltUtf8Bytes,
        shareCount: admittedPlan.shareCount,
      );
      operationToken = ++shamirOperationToken;
      final admittedInputRevision = shamirSplitInputRevision;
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
        body: () => _executeShamirSplit(
          plan: admittedPlan,
          operationToken: operationToken!,
          inputRevision: admittedInputRevision,
          cancellationToken: activeCancellation,
          credential: acquiredCredential?.credential,
        ),
      );
    } on ToolboxSecurityWorkCancelledException {
      // Lifecycle, focus, input revision, and dispose cancellation are silent.
    } catch (error) {
      if (mounted &&
          (operationToken == null || operationToken == shamirOperationToken)) {
        shamirSetError('toolbox.crypto.shamir.split_failed', error);
      }
    } finally {
      acquiredCredential?.dispose();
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

  Future<NativeCryptoCredentialResult?> _acquireShamirSplitCredential() async {
    if (!mounted) {
      return null;
    }
    if (!shamirCredentialInput.configured) {
      return shamirCredential.prompt(
        context: context,
        argon2MemoryKib: ToolboxCryptoExtraService.saltedPasswordMemoryKib,
        confirmation: shamirConfirmNewCredentials,
        allowEmpty: false,
        minimumUnicodeScalars: 1,
        purpose: NativeCryptoCredentialPurpose.secretSharingDefinition,
        warnIfWeak: true,
      );
    }
    final admitted = await shamirCredential.ensureMemoryProtection(
      context: context,
      knownCredentialBytes: shamirCredentialInput.selectedBytes,
      argon2MemoryKib: ToolboxCryptoExtraService.saltedPasswordMemoryKib,
    );
    if (!admitted || !mounted) {
      return null;
    }
    return shamirCredentialInput.duplicateSelection();
  }

  Future<_ShamirSplitPlan?> _prepareShamirSplit() async {
    final plan = _inspectShamirSplitInput();
    final weakSecret =
        plan.source == ShamirSplitSource.text &&
        isWeakShamirText(shamirSecretController.text, plan.primaryUtf8Bytes);
    final needsConfirmation =
        weakSecret ||
        plan.threshold == ToolboxCryptoExtraService.minShamirThreshold ||
        plan.shareCount == plan.threshold;
    if (needsConfirmation &&
        !await shamirConfirmShamirRisks(
          weakSecret: weakSecret,
          threshold: plan.threshold,
          shareCount: plan.shareCount,
        )) {
      return null;
    }
    if (!_isShamirSplitPlanCurrent(plan)) {
      return null;
    }
    return plan;
  }

  bool _isShamirSplitPlanCurrent(_ShamirSplitPlan plan) {
    return mounted &&
        plan.preflightOperationToken == shamirOperationToken &&
        plan.preflightInputRevision == shamirSplitInputRevision &&
        !shamirBusy &&
        shamirActiveShamirAdmissionCancellation == null;
  }

  _ShamirSplitPlan _inspectShamirSplitInput() {
    final source = shamirSplitSource;
    final threshold = parseShamirNumericResource(
      shamirThresholdController.text,
      threshold: true,
    );
    final shareCount = parseShamirNumericResource(
      shamirShareCountController.text,
      threshold: false,
    );
    if (shareCount < threshold) {
      throw const ToolboxCryptoExtraException(
        'Share count must be between threshold and 16.',
      );
    }
    final service = ToolboxCryptoExtraService();
    final primaryUtf8Bytes = source == ShamirSplitSource.text
        ? service.validateShamirSecretTextResource(
            shamirSecretController.text,
            maximumBytes: widget.secretUtf8Limit,
          )
        : 0;
    final saltUtf8Bytes = source == ShamirSplitSource.saltedPassword
        ? service.validateShamirSaltTextResource(
            shamirSaltController.text,
            maximumBytes: widget.saltUtf8Limit,
          )
        : 0;
    if (source == ShamirSplitSource.saltedPassword &&
        saltUtf8Bytes <
            ToolboxCryptoExtraService.saltedPasswordMinimumSaltBytes) {
      throw const ToolboxCryptoExtraException(
        'Salt must contain at least 16 UTF-8 bytes for Argon2id.',
      );
    }
    return _ShamirSplitPlan(
      source: source,
      threshold: threshold,
      shareCount: shareCount,
      primaryUtf8Bytes: primaryUtf8Bytes,
      saltUtf8Bytes: saltUtf8Bytes,
      preflightOperationToken: shamirOperationToken,
      preflightInputRevision: shamirSplitInputRevision,
    );
  }

  Future<void> _executeShamirSplit({
    required _ShamirSplitPlan plan,
    required int operationToken,
    required int inputRevision,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
    required CryptoNativeCredentialHandle? credential,
  }) async {
    shamirRequireShamirWorkCurrent(
      operationToken: operationToken,
      inputRevision: inputRevision,
      recovering: false,
      cancellationToken: cancellationToken,
    );
    final request = _materializeShamirSplitRequest(plan, credential);
    widget.onSplitMaterializedForTesting?.call();
    ShamirSplitWorkerResult? completed;
    var adopted = false;
    try {
      completed = await _runShamirSplitWorker(request, credential);
      shamirValidateSplitWorkerResult(completed);
      shamirRequireShamirWorkCurrent(
        operationToken: operationToken,
        inputRevision: inputRevision,
        recovering: false,
        cancellationToken: cancellationToken,
      );
      _adoptShamirSplitResult(completed);
      adopted = true;
    } finally {
      if (!adopted && completed != null) {
        shamirWipeSplitWorkerResult(completed);
      }
    }
  }

  ShamirSplitRequest _materializeShamirSplitRequest(
    _ShamirSplitPlan plan,
    CryptoNativeCredentialHandle? credential,
  ) {
    if (shamirSplitSource != plan.source) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    final currentSecret = plan.source == ShamirSplitSource.text
        ? shamirSecretController.text
        : '';
    final currentSalt = plan.source == ShamirSplitSource.saltedPassword
        ? shamirSaltController.text
        : '';
    final service = ToolboxCryptoExtraService();
    final currentPrimaryBytes = plan.source == ShamirSplitSource.text
        ? service.validateShamirSecretTextResource(
            currentSecret,
            maximumBytes: widget.secretUtf8Limit,
          )
        : credential?.utf8Length ?? 0;
    final currentSaltBytes = plan.source == ShamirSplitSource.saltedPassword
        ? service.validateShamirSaltTextResource(
            currentSalt,
            maximumBytes: widget.saltUtf8Limit,
          )
        : 0;
    if (currentPrimaryBytes != plan.primaryUtf8Bytes ||
        currentSaltBytes != plan.saltUtf8Bytes) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    return ShamirSplitRequest(
      source: plan.source,
      secret: currentSecret,
      salt: currentSalt,
      threshold: plan.threshold,
      shareCount: plan.shareCount,
    );
  }

  Future<ShamirSplitWorkerResult> _runShamirSplitWorker(
    ShamirSplitRequest request,
    CryptoNativeCredentialHandle? credential,
  ) async {
    final testingWorker = widget.splitWorkerForTesting;
    if (testingWorker == null) {
      if (request.source == ShamirSplitSource.text) {
        return compute(runShamirTextSplit, request);
      }
      if (credential == null) {
        throw const ToolboxCryptoExtraException(
          'Protected credential is required.',
        );
      }
      return runShamirSaltedPasswordSplit(request, credential);
    }
    return ShamirSplitWorkerResult(
      result: shamirSplitResultForUi(
        await testingWorker(
          saltedPassword: request.source == ShamirSplitSource.saltedPassword,
          secret: request.secret,
          credential: credential,
          salt: request.salt,
          threshold: request.threshold,
          shareCount: request.shareCount,
        ),
      ),
      definitionFingerprint: null,
    );
  }

  void _adoptShamirSplitResult(ShamirSplitWorkerResult workerResult) {
    shamirWipeResultBuffers();
    shamirSecretController.clear();
    setState(() {
      shamirSplitResult = workerResult.result;
      shamirRecoverResult = null;
      shamirSaltedDefinitionFingerprint = workerResult.definitionFingerprint;
      shamirStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.shamir.split_success',
      );
      shamirError = null;
    });
  }
}
