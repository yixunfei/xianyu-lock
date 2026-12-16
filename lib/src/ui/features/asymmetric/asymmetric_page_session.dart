import '../../../core/io/document_source_failure.dart';
import '../../shared/crypto_picker/document_source_access.dart';
import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageSession<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  void asymmetricSetError(
    String key,
    Object error, {
    required int operationEpoch,
  }) {
    if (!asymmetricIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() {
      asymmetricError = cryptoToolText(
        context,
        key,
        params: <String, Object?>{
          'error': asymmetricFriendlyCryptoError(error),
        },
      );
      asymmetricStatusMessage = null;
      asymmetricBusy = false;
    });
  }

  @override
  bool asymmetricIsOperationCurrent(int operationEpoch) {
    return mounted && asymmetricOperationEpoch.accepts(operationEpoch);
  }

  @override
  void asymmetricClearSensitiveStateForBoundary() {
    if (mounted) RetainedToolCleanup.discardEditorHistory(context);
    asymmetricCancelActiveAsymmetricAdmission();
    asymmetricOperationEpoch.invalidate();
    asymmetricClipboardClearer.invalidatePendingFlows();
    asymmetricPublicKeyController.clear();
    asymmetricMessageController.clear();
    asymmetricSignatureController.clear();
    asymmetricCipherController.clear();
    asymmetricImportKeyController.clear();
    replaceAsymmetricPrivateKeyHandle(null);
    FocusManager.instance.primaryFocus?.unfocus();
    if (!mounted) {
      return;
    }
    setState(() {
      // Private keys and text controllers are backed by managed strings. This
      // removes reachable references but cannot guarantee physical zeroing.
      asymmetricKeyPair = null;
      asymmetricPlainOutput = null;
      asymmetricVerifyStatusKey = null;
      asymmetricStatusMessage = null;
      asymmetricError = null;
      asymmetricPrivateKeyVisible = false;
      asymmetricBusy = false;
    });
  }

  @override
  void asymmetricCancelActiveAsymmetricAdmission() {
    asymmetricActiveAsymmetricAdmission?.cancel();
    asymmetricActiveAsymmetricAdmission = null;
  }

  @override
  String asymmetricFriendlyCryptoError(Object error) {
    if (error is CryptoNativeException && error.isMemoryLockUnavailable) {
      return cryptoToolText(
        context,
        'toolbox.crypto.secure_input.error.memory_protection',
      );
    }
    // [M-11] Never expose raw exception text to the UI.
    if (error is DocumentSourceFailure) {
      return cryptoToolText(context, documentSourceFailureTextKey(error));
    }
    if (error is ToolboxSecurityWorkResourceLimitException) {
      return cryptoToolText(context, 'toolbox.crypto.otp.auth_error_resource');
    }
    if (error is ToolboxCryptoException) {
      return error.message;
    }
    if (error is ToolboxAsymmetricKeyRepositoryException) {
      return error.message;
    }
    return 'An internal error occurred.';
  }
}
