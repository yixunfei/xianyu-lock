import 'hash_check_page_base.dart';
import 'hash_check_page_dependencies.dart';

mixin HashCheckPageWarning<TConfig extends HashCheckPageConfig>
    on HashCheckPageStateBase<TConfig> {
  @override
  bool get hashCheckUsesCollisionUnsafeHash =>
      hashCheckAlgorithm == ToolboxCryptoStreamHashAlgorithm.md5 ||
      hashCheckAlgorithm == ToolboxCryptoStreamHashAlgorithm.sha1;

  @override
  Future<bool> hashCheckConfirmCollisionUnsafeHash() async {
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(
            dialogContext,
            'toolbox.crypto.hash.weak_warning_title',
          ),
        ),
        content: Text(
          cryptoToolText(
            dialogContext,
            'toolbox.crypto.hash.weak_warning_body',
            params: <String, Object?>{'algorithm': hashCheckAlgorithm.label},
          ),
        ),
        actions: <Widget>[
          TextButton(
            style: TextButton.styleFrom(
              minimumSize: const Size(0, ToolboxUiTokens.editActionSize),
            ),
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(cryptoToolText(dialogContext, 'cancel')),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              minimumSize: const Size(0, ToolboxUiTokens.editActionSize),
            ),
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(
              cryptoToolText(
                dialogContext,
                'toolbox.crypto.hash.weak_warning_continue',
              ),
            ),
          ),
        ],
      ),
    );
    return confirmed == true;
  }

  @override
  bool? hashCheckCompareResult(ToolboxCryptoStreamHashResult result) {
    return cryptoHashDigestStringsMatch(
      expected: hashCheckExpectedController.text,
      resultHex: result.hex,
      resultBase64: result.base64,
      maximumExpectedUtf8Bytes: widget.expectedDigestUtf8Limit,
    );
  }
}
