import 'hash_check_page_base.dart';
import 'hash_check_page_dependencies.dart';

final class _HashCheckCalculationPlan {
  const _HashCheckCalculationPlan({
    required this.inputMode,
    required this.inputText,
    required this.selectedFile,
    required this.expectedDigest,
  });

  final HashInputMode inputMode;
  final String? inputText;
  final HashPickedFile? selectedFile;
  final String expectedDigest;
}

mixin HashCheckPageCalculation<TConfig extends HashCheckPageConfig>
    on HashCheckPageStateBase<TConfig> {
  @override
  Future<void> hashCheckCalculateHash() async {
    final preflightEpoch = hashCheckOperationEpoch.begin();
    late final _HashCheckCalculationPlan plan;
    try {
      plan = _buildHashCheckCalculationPlan();
    } catch (error) {
      hashCheckSetError(
        'toolbox.crypto.hash.calculate_failed',
        error,
        operationEpoch: preflightEpoch,
      );
      return;
    }
    if (!await _confirmHashCheckAlgorithmWhenNeeded()) {
      return;
    }

    final operationEpoch = hashCheckOperationEpoch.begin();
    final cancellation = ToolboxCryptoHashCancellationToken();
    final admissionCancellation = ToolboxSecurityWorkCancellationToken();
    hashCheckCancelActiveOperation();
    hashCheckActiveCancellation = cancellation;
    hashCheckActiveHashAdmission = admissionCancellation;
    final algorithm = hashCheckAlgorithm;
    try {
      _beginHashCheckCalculation();
      final result = await _scheduleHashCheckCalculation(
        plan: plan,
        algorithm: algorithm,
        cancellation: cancellation,
        admissionCancellation: admissionCancellation,
      );
      _acceptHashCheckResult(result, operationEpoch);
    } catch (error) {
      hashCheckSetError(
        'toolbox.crypto.hash.calculate_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      if (identical(hashCheckActiveCancellation, cancellation)) {
        hashCheckActiveCancellation = null;
      }
      if (identical(hashCheckActiveHashAdmission, admissionCancellation)) {
        hashCheckActiveHashAdmission = null;
      }
    }
  }

  _HashCheckCalculationPlan _buildHashCheckCalculationPlan() {
    final inputMode = hashCheckMode;
    final expectedDigest = hashCheckExpectedController.text;
    if (expectedDigest.length > widget.expectedDigestUtf8Limit) {
      throw HashCheckResourceException(widget.expectedDigestUtf8Limit);
    }
    if (inputMode == HashInputMode.text) {
      final inputText = hashCheckTextController.text;
      if (inputText.isEmpty) {
        throw const ToolboxCryptoHashStreamException(
          ToolboxCryptoHashStreamErrorCode.empty,
        );
      }
      if (inputText.length > widget.textUtf8Limit) {
        throw HashCheckResourceException(widget.textUtf8Limit);
      }
      return _HashCheckCalculationPlan(
        inputMode: inputMode,
        inputText: inputText,
        selectedFile: null,
        expectedDigest: expectedDigest,
      );
    }
    final selectedFile = hashCheckPickedFile;
    if (selectedFile == null || selectedFile.requiresReselection) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.sourceUnavailable,
      );
    }
    return _HashCheckCalculationPlan(
      inputMode: inputMode,
      inputText: null,
      selectedFile: selectedFile,
      expectedDigest: expectedDigest,
    );
  }

  Future<bool> _confirmHashCheckAlgorithmWhenNeeded() async {
    if (!hashCheckUsesCollisionUnsafeHash) {
      return true;
    }
    final confirmationEpoch = hashCheckOperationEpoch.begin();
    final confirmed = await hashCheckConfirmCollisionUnsafeHash();
    return hashCheckIsOperationCurrent(confirmationEpoch) && confirmed;
  }

  void _beginHashCheckCalculation() {
    setState(() {
      hashCheckBusy = true;
      hashCheckResult = null;
      hashCheckError = null;
      hashCheckStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.hash.calculating',
      );
    });
  }

  Future<ToolboxCryptoStreamHashResult> _scheduleHashCheckCalculation({
    required _HashCheckCalculationPlan plan,
    required ToolboxCryptoStreamHashAlgorithm algorithm,
    required ToolboxCryptoHashCancellationToken cancellation,
    required ToolboxSecurityWorkCancellationToken admissionCancellation,
  }) {
    final admissionHooks = widget.admissionHooksForTesting;
    return hashCheckAdmissionController.schedule(
      spec: buildHashCheckWorkSpec(
        operationId: nextHashCheckAdmissionOperationId(),
        maximumTextUtf8Bytes: plan.inputMode == HashInputMode.text
            ? widget.textUtf8Limit
            : null,
      ),
      cancellationToken: admissionCancellation,
      body: () => _runAdmittedHashCheckCalculation(
        plan: plan,
        algorithm: algorithm,
        cancellation: cancellation,
        admissionHooks: admissionHooks,
      ),
    );
  }

  Future<ToolboxCryptoStreamHashResult> _runAdmittedHashCheckCalculation({
    required _HashCheckCalculationPlan plan,
    required ToolboxCryptoStreamHashAlgorithm algorithm,
    required ToolboxCryptoHashCancellationToken cancellation,
    required HashCheckAdmissionHooksForTesting? admissionHooks,
  }) async {
    Uint8List? textBytes;
    HashPickedFile? consumedFile;
    try {
      validateHashCheckUtf8Resource(
        plan.expectedDigest,
        maximumBytes: widget.expectedDigestUtf8Limit,
        allowEmpty: true,
      );
      if (plan.inputMode == HashInputMode.text) {
        final expectedTextBytes = validateHashCheckUtf8Resource(
          plan.inputText!,
          maximumBytes: widget.textUtf8Limit,
          allowEmpty: false,
        );
        admissionHooks?.onExactTextValidated?.call();
        textBytes = utf8.encode(plan.inputText!);
        if (textBytes.length != expectedTextBytes ||
            textBytes.length > widget.textUtf8Limit) {
          throw HashCheckResourceException(widget.textUtf8Limit);
        }
        admissionHooks?.onInputEncoded?.call();
        admissionHooks?.onServiceInvoked?.call();
        return await hashCheckService.hashBytes(
          bytes: textBytes,
          algorithm: algorithm,
          cancellationToken: cancellation,
          maxBytes: widget.textUtf8Limit,
        );
      }
      final file = plan.selectedFile;
      if (file == null || file.requiresReselection) {
        throw const ToolboxCryptoHashStreamException(
          ToolboxCryptoHashStreamErrorCode.sourceUnavailable,
        );
      }
      admissionHooks?.onServiceInvoked?.call();
      if (file.path != null) {
        return await hashCheckService.hashFile(
          filePath: file.path!,
          expectedLength: file.size,
          algorithm: algorithm,
          cancellationToken: cancellation,
        );
      }
      consumedFile = file;
      return await hashCheckService.hashStream(
        file.takeStream(),
        expectedLength: file.size,
        algorithm: algorithm,
        cancellationToken: cancellation,
        maxBytes: kIsWeb
            ? ToolboxCryptoHashStreamService.maxWebStreamBytes
            : ToolboxCryptoHashStreamService.maxNativeFileBytes,
      );
    } finally {
      wipeCryptoBytes(textBytes);
      consumedFile?.releaseConsumedBytes();
      admissionHooks?.onInputDisposed?.call();
    }
  }

  void _acceptHashCheckResult(
    ToolboxCryptoStreamHashResult result,
    int operationEpoch,
  ) {
    if (!hashCheckIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() {
      hashCheckResult = result;
      hashCheckStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.hash.calculate_success',
      );
      hashCheckBusy = false;
    });
  }
}
