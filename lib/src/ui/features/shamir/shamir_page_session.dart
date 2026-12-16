import '../../../core/security/sensitive_bytes.dart';

import 'shamir_page_base.dart';
import 'shamir_page_dependencies.dart';

mixin ShamirPageSession<TConfig extends ShamirPageConfig>
    on ShamirPageStateBase<TConfig> {
  @override
  void shamirSetError(String key, Object error) {
    setState(() {
      shamirError = cryptoToolText(
        context,
        key,
        params: <String, Object?>{'error': shamirFriendlyShamirError(error)},
      );
      shamirStatusMessage = null;
    });
  }

  @override
  String shamirFriendlyShamirError(Object error) {
    final securityWorkKey = shamirSecurityWorkErrorKey(error);
    if (securityWorkKey != null) {
      return cryptoToolText(context, securityWorkKey);
    }
    return shamirFriendlyCryptoExtraError(context, error);
  }

  @override
  void shamirRefreshSalt() {
    if (shamirBusy) {
      return;
    }
    shamirCancelActiveShamirAdmission();
    shamirOperationToken += 1;
    shamirSplitInputRevision += 1;
    setState(() {
      shamirSaltController.text = ToolboxCryptoExtraService.generateSaltText();
      shamirResetSplitState();
    });
  }

  @override
  void shamirHandleSplitInputChanged(String _) {
    shamirCancelActiveShamirAdmission();
    shamirSplitInputRevision += 1;
    if (shamirSplitResult == null &&
        shamirRecoverResult == null &&
        shamirSaltedDefinitionFingerprint == null &&
        shamirStatusMessage == null &&
        shamirError == null) {
      return;
    }
    shamirOperationToken += 1;
    setState(shamirResetSplitState);
  }

  @override
  void shamirHandleRecoverInputChanged(String _) {
    shamirCancelActiveShamirAdmission();
    shamirRecoverInputRevision += 1;
    if (shamirRecoverResult == null &&
        shamirStatusMessage == null &&
        shamirError == null) {
      return;
    }
    shamirOperationToken += 1;
    final recovered = shamirRecoverResult?.secretBytes;
    wipeSensitiveListBestEffort(recovered);
    setState(() {
      shamirRecoverResult = null;
      shamirRecoverDisplay = null;
      shamirShowRecoveredSecret = false;
      shamirStatusMessage = null;
      shamirError = null;
    });
  }

  @override
  void shamirResetSplitState() {
    shamirWipeResultBuffers();
    shamirSplitResult = null;
    shamirRecoverResult = null;
    shamirSaltedDefinitionFingerprint = null;
    shamirStatusMessage = null;
    shamirError = null;
  }
}
