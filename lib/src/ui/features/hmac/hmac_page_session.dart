import 'hmac_page_base.dart';
import 'hmac_page_dependencies.dart';

mixin HmacPageSession<TConfig extends HmacPageConfig>
    on HmacPageStateBase<TConfig> {
  @override
  void hmacClearFile() {
    hmacFilePickerCoordinator.reset();
    hmacCancelActiveHmacAdmission();
    hmacOperationEpoch.invalidate();
    setState(() {
      wipeCryptoBytes(hmacPickedFile?.bytes);
      hmacPickedFile = null;
      hmacResult = null;
      hmacStatusMessage = null;
      hmacError = null;
    });
  }

  @override
  void hmacClearResult() {
    hmacFilePickerCoordinator.reset();
    hmacCancelActiveHmacAdmission();
    hmacOperationEpoch.invalidate();
    setState(() {
      hmacResult = null;
      hmacStatusMessage = null;
      hmacError = null;
    });
  }

  @override
  void hmacSetError(String key, Object error, {required int operationEpoch}) {
    if (!hmacIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() {
      hmacBusy = false;
      hmacError = cryptoToolText(
        context,
        key,
        params: <String, Object?>{'error': hmacFriendlyHmacError(error)},
      );
      hmacStatusMessage = null;
    });
  }

  @override
  bool hmacIsOperationCurrent(int operationEpoch) {
    return mounted && hmacOperationEpoch.accepts(operationEpoch);
  }

  @override
  String hmacFriendlyHmacError(Object error) {
    if (error is ToolboxSecurityWorkResourceLimitException) {
      return cryptoToolText(context, 'toolbox.crypto.otp.auth_error_resource');
    }
    return friendlyHmacCryptoExtraError(context, error);
  }

  @override
  void hmacHandleTextChanged(String value) {
    var exactBytes = 0;
    var exceedsLimit = false;
    var sizeExact = true;
    if (value.isNotEmpty) {
      if (value.length > ToolboxCryptoExtraService.maxHmacInputBytes) {
        exceedsLimit = true;
      } else if (value.length <= hmacMaxSynchronousSizeDisplayCodeUnits) {
        try {
          exactBytes = hmacService.validateHmacInputTextResource(value);
        } on ToolboxCryptoExtraException {
          exceedsLimit = true;
        }
      } else {
        // For a large but not certainly oversized field, display the O(1)
        // UTF-16 code-unit lower bound. Exact bounded UTF-8 validation remains
        // mandatory when Calculate is pressed. Scanning up to 8 MiB on every
        // edit would itself be a hostile-paste UI denial of service.
        exactBytes = value.length;
        sizeExact = false;
      }
    }
    setState(() {
      hmacTextUtf8Bytes = exactBytes;
      hmacTextUtf8ExceedsLimit = exceedsLimit;
      hmacTextUtf8SizeExact = sizeExact;
      hmacStatusMessage = null;
      hmacError = null;
      hmacResult = null;
    });
  }

  @override
  void hmacClearSensitiveStateForBoundary() {
    if (mounted) RetainedToolCleanup.discardEditorHistory(context);
    hmacCancelActiveHmacAdmission();
    hmacOperationEpoch.invalidate();
    hmacClipboardClearer.invalidatePendingFlows();
    wipeCryptoBytes(hmacPickedFile?.bytes);
    hmacPickedFile = null;
    hmacTextController.clear();
    hmacSecretController.clear();
    hmacExpectedController.clear();
    hmacTextUtf8Bytes = 0;
    hmacTextUtf8ExceedsLimit = false;
    hmacTextUtf8SizeExact = true;
    FocusManager.instance.primaryFocus?.unfocus();
    if (!mounted) {
      return;
    }
    setState(() {
      // Managed strings cannot be proven zeroed; dropping these references is
      // a best-effort lifecycle boundary only.
      hmacResult = null;
      hmacStatusMessage = null;
      hmacError = null;
      hmacBusy = false;
    });
  }

  @override
  void hmacCancelActiveHmacAdmission() {
    hmacActiveHmacAdmission?.cancel();
    hmacActiveHmacAdmission = null;
  }
}
