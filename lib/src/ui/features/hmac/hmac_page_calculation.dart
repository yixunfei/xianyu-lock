import 'hmac_page_base.dart';
import 'hmac_page_dependencies.dart';

final class _HmacCalculationPlan {
  const _HmacCalculationPlan({
    required this.inputMode,
    required this.sourceBytes,
    required this.inputText,
    required this.secret,
    required this.algorithm,
    required this.testingWorker,
    required this.admissionHooks,
    required this.admissionInputBytes,
  });

  final HmacInputMode inputMode;
  final Uint8List? sourceBytes;
  final String? inputText;
  final String secret;
  final ToolboxCryptoHmacAlgorithm algorithm;
  final ToolboxHmacWorkerForTesting? testingWorker;
  final HmacAdmissionHooksForTesting? admissionHooks;
  final int admissionInputBytes;
}

mixin HmacPageCalculation<TConfig extends HmacPageConfig>
    on HmacPageStateBase<TConfig> {
  @override
  Future<void> hmacCalculate() async {
    if (hmacBusy) return;
    final operationEpoch = hmacOperationEpoch.begin();
    ToolboxSecurityWorkCancellationToken? cancellationToken;
    try {
      final plan = _buildHmacCalculationPlan();
      cancellationToken = ToolboxSecurityWorkCancellationToken();
      hmacActiveHmacAdmission = cancellationToken;
      _beginHmacCalculation();
      final result = await _scheduleHmacCalculation(plan, cancellationToken);
      if (!hmacIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        hmacResult = result;
        hmacStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.hmac.calculate_success',
        );
        hmacBusy = false;
      });
    } catch (error) {
      hmacSetError(
        'toolbox.crypto.hmac.calculate_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      if (identical(hmacActiveHmacAdmission, cancellationToken)) {
        hmacActiveHmacAdmission = null;
      }
    }
  }

  _HmacCalculationPlan _buildHmacCalculationPlan() {
    final inputMode = hmacMode;
    final sourceBytes = inputMode == HmacInputMode.file
        ? hmacPickedFile?.bytes
        : null;
    final inputText = inputMode == HmacInputMode.text
        ? hmacTextController.text
        : null;
    if (inputMode == HmacInputMode.text) {
      if (inputText == null || inputText.isEmpty) {
        throw const ToolboxCryptoExtraException('Input bytes are empty.');
      }
      if (inputText.length > ToolboxCryptoExtraService.maxHmacInputBytes) {
        throw const ToolboxCryptoExtraException('Input is too large for HMAC.');
      }
    } else if (sourceBytes == null || sourceBytes.isEmpty) {
      throw const ToolboxCryptoExtraException('Input bytes are empty.');
    } else if (sourceBytes.length >
        ToolboxCryptoExtraService.maxHmacInputBytes) {
      throw const ToolboxCryptoExtraException('Input is too large for HMAC.');
    }
    final secret = hmacSecretController.text;
    if (secret.isEmpty) {
      throw const ToolboxCryptoExtraException('HMAC key is required.');
    }
    if (secret.length > ToolboxCryptoExtraService.maxHmacKeyBytes) {
      throw const ToolboxCryptoExtraException('HMAC key is too large.');
    }
    return _HmacCalculationPlan(
      inputMode: inputMode,
      sourceBytes: sourceBytes,
      inputText: inputText,
      secret: secret,
      algorithm: hmacAlgorithm,
      testingWorker: widget.workerForTesting,
      admissionHooks: widget.admissionHooksForTesting,
      admissionInputBytes: inputMode == HmacInputMode.text
          ? ToolboxCryptoExtraService.maxHmacInputBytes
          : sourceBytes!.length,
    );
  }

  void _beginHmacCalculation() {
    setState(() {
      hmacBusy = true;
      hmacError = null;
      hmacStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.hmac.calculating',
      );
    });
  }

  Future<ToolboxCryptoHmacResult> _scheduleHmacCalculation(
    _HmacCalculationPlan plan,
    ToolboxSecurityWorkCancellationToken cancellationToken,
  ) {
    return hmacAdmissionController.schedule(
      spec: buildHmacWorkSpec(
        operationId: nextHmacAdmissionOperationId(),
        inputBytes: plan.admissionInputBytes,
        keyBytes: ToolboxCryptoExtraService.maxHmacKeyBytes,
      ),
      cancellationToken: cancellationToken,
      body: () => _runAdmittedHmacCalculation(plan),
    );
  }

  Future<ToolboxCryptoHmacResult> _runAdmittedHmacCalculation(
    _HmacCalculationPlan plan,
  ) async {
    Uint8List? workerBytes;
    HmacBytesRequest? request;
    try {
      final expectedKeyBytes = hmacService.validateHmacKeyTextResource(
        plan.secret,
      );
      if (expectedKeyBytes > ToolboxCryptoExtraService.maxHmacKeyBytes) {
        throw const ToolboxCryptoExtraException('HMAC key is too large.');
      }
      if (plan.inputMode == HmacInputMode.text) {
        final textInput = plan.inputText!;
        final expectedTextBytes = hmacService.validateHmacInputTextResource(
          textInput,
        );
        final encoded = utf8.encode(textInput);
        if (encoded.length != expectedTextBytes ||
            encoded.length > ToolboxCryptoExtraService.maxHmacInputBytes) {
          throw const ToolboxCryptoExtraException(
            'Input is too large for HMAC.',
          );
        }
        workerBytes = encoded;
      } else {
        workerBytes = Uint8List.fromList(plan.sourceBytes!);
      }
      plan.admissionHooks?.onInputCopied?.call();
      final readyBytes = workerBytes;
      if (readyBytes.isEmpty) {
        throw const ToolboxCryptoExtraException('Input bytes are empty.');
      }
      request = HmacBytesRequest(
        inputBytes: readyBytes,
        secret: plan.secret,
        algorithm: plan.algorithm,
      );
      workerBytes = null;
      plan.admissionHooks?.onRequestConstructed?.call();
      final testingWorker = plan.testingWorker;
      if (testingWorker == null) {
        return await compute(runHmacBytes, request);
      }
      return await testingWorker(
        inputBytes: request.inputBytes,
        secret: request.secret,
        algorithm: request.algorithm,
      );
    } finally {
      wipeCryptoBytes(workerBytes);
      wipeCryptoBytes(request?.inputBytes);
    }
  }
}
