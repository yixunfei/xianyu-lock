import 'hash_check_page_base.dart';
import 'hash_check_page_dependencies.dart';

mixin HashCheckPageSession<TConfig extends HashCheckPageConfig>
    on HashCheckPageStateBase<TConfig> {
  @override
  void hashCheckSetError(
    String key,
    Object error, {
    required int operationEpoch,
  }) {
    if (!hashCheckIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() {
      hashCheckError = cryptoToolText(
        context,
        key,
        params: <String, Object?>{'error': hashCheckHashErrorText(error)},
      );
      hashCheckStatusMessage = null;
      hashCheckBusy = false;
    });
  }

  @override
  void hashCheckClearFile() {
    hashCheckFilePickerCoordinator.reset();
    hashCheckInvalidateActiveOperation();
    setState(() {
      hashCheckPickedFile?.dispose();
      hashCheckPickedFile = null;
      hashCheckResult = null;
      hashCheckStatusMessage = null;
      hashCheckError = null;
    });
  }

  @override
  void hashCheckClearResult() {
    hashCheckFilePickerCoordinator.reset();
    hashCheckInvalidateActiveOperation();
    hashCheckClipboardClearer.clear();
    setState(() {
      hashCheckResult = null;
      hashCheckStatusMessage = null;
      hashCheckError = null;
    });
  }

  @override
  void hashCheckCancelHash() {
    if (!hashCheckBusy) {
      return;
    }
    hashCheckInvalidateActiveOperation();
    setState(() {
      hashCheckBusy = false;
      hashCheckResult = null;
      hashCheckError = null;
      hashCheckStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.hash.cancelled',
      );
    });
  }

  @override
  void hashCheckCancelActiveOperation() {
    hashCheckActiveCancellation?.cancel();
    hashCheckActiveCancellation = null;
    hashCheckActiveHashAdmission?.cancel();
    hashCheckActiveHashAdmission = null;
  }

  @override
  void hashCheckInvalidateActiveOperation() {
    hashCheckCancelActiveOperation();
    hashCheckOperationEpoch.invalidate();
  }

  @override
  void hashCheckHandleTextChanged(String value) {
    hashCheckInvalidateActiveOperation();
    var exactBytes = 0;
    var exceedsLimit = false;
    var sizeExact = true;
    if (value.isNotEmpty) {
      if (value.length > widget.textUtf8Limit) {
        exceedsLimit = true;
      } else if (value.length <= hashCheckMaxSynchronousSizeDisplayCodeUnits) {
        try {
          exactBytes = validateHashCheckUtf8Resource(
            value,
            maximumBytes: widget.textUtf8Limit,
            allowEmpty: false,
          );
        } on HashCheckResourceException {
          exceedsLimit = true;
        } on HashCheckMalformedUnicodeException {
          exceedsLimit = true;
        }
      } else {
        // Do not synchronously walk up to 16 MiB on every edit. A UTF-16
        // code-unit count is an O(1) lower bound; Calculate still performs the
        // mandatory bounded exact UTF-8 scan before encoding.
        exactBytes = value.length;
        sizeExact = false;
      }
    }
    setState(() {
      hashCheckTextUtf8Bytes = exactBytes;
      hashCheckTextUtf8ExceedsLimit = exceedsLimit;
      hashCheckTextUtf8SizeExact = sizeExact;
      hashCheckResult = null;
      hashCheckStatusMessage = null;
      hashCheckError = null;
    });
  }

  @override
  bool hashCheckIsOperationCurrent(int operationEpoch) {
    return mounted && hashCheckOperationEpoch.accepts(operationEpoch);
  }

  @override
  void hashCheckClearSensitiveStateForBoundary() {
    if (mounted) RetainedToolCleanup.discardEditorHistory(context);
    hashCheckInvalidateActiveOperation();
    hashCheckClipboardClearer.invalidatePendingFlows();
    hashCheckPickedFile?.dispose();
    hashCheckPickedFile = null;
    hashCheckTextController.clear();
    hashCheckExpectedController.clear();
    hashCheckTextUtf8Bytes = 0;
    hashCheckTextUtf8ExceedsLimit = false;
    hashCheckTextUtf8SizeExact = true;
    FocusManager.instance.primaryFocus?.unfocus();
    if (!mounted) {
      return;
    }
    setState(() {
      // Dart strings and digest state cannot be proven to be zeroized. Drop
      // every managed reference at the lifecycle/view-focus boundary.
      hashCheckResult = null;
      hashCheckStatusMessage = null;
      hashCheckError = null;
      hashCheckBusy = false;
    });
  }

  @override
  String hashCheckHashErrorText(Object error) {
    if (error is HashCheckMalformedUnicodeException) {
      return cryptoToolText(
        context,
        'toolbox.crypto.hash.error_invalid_unicode',
      );
    }
    if (error is ToolboxSecurityWorkResourceLimitException) {
      return cryptoToolText(
        context,
        'toolbox.crypto.hash.error_resource_budget',
      );
    }
    if (error is ToolboxSecurityWorkCancelledException) {
      return cryptoToolText(context, 'toolbox.crypto.hash.cancelled');
    }
    if (error case HashCheckResourceException(:final limitBytes)) {
      return cryptoToolText(
        context,
        'toolbox.crypto.hash.error_too_large',
        params: <String, Object?>{'limit': formatCryptoBytes(limitBytes)},
      );
    }
    final code = error is ToolboxCryptoHashStreamException
        ? error.code
        : ToolboxCryptoHashStreamErrorCode.sourceUnavailable;
    return switch (code) {
      ToolboxCryptoHashStreamErrorCode.empty => cryptoToolText(
        context,
        'toolbox.crypto.hash.error_empty',
      ),
      ToolboxCryptoHashStreamErrorCode.tooLarge => cryptoToolText(
        context,
        'toolbox.crypto.hash.error_too_large',
        params: <String, Object?>{
          'limit': formatCryptoBytes(
            hashCheckMode == HashInputMode.text
                ? widget.textUtf8Limit
                : kIsWeb
                ? ToolboxCryptoHashStreamService.maxWebStreamBytes
                : ToolboxCryptoHashStreamService.maxNativeFileBytes,
          ),
        },
      ),
      ToolboxCryptoHashStreamErrorCode.eventTooLarge ||
      ToolboxCryptoHashStreamErrorCode.tooManyEvents => cryptoToolText(
        context,
        'toolbox.crypto.hash.error_resource_budget',
      ),
      ToolboxCryptoHashStreamErrorCode.timedOut => cryptoToolText(
        context,
        'toolbox.crypto.hash.error_timeout',
      ),
      ToolboxCryptoHashStreamErrorCode.cancelled => cryptoToolText(
        context,
        'toolbox.crypto.hash.cancelled',
      ),
      ToolboxCryptoHashStreamErrorCode.sourceChanged => cryptoToolText(
        context,
        'toolbox.crypto.hash.error_source_changed',
      ),
      ToolboxCryptoHashStreamErrorCode.sourceUnavailable => cryptoToolText(
        context,
        'toolbox.crypto.hash.error_source_unavailable',
      ),
    };
  }
}
