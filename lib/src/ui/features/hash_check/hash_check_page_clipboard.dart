import 'hash_check_page_base.dart';
import 'hash_check_page_dependencies.dart';

mixin HashCheckPageClipboard<TConfig extends HashCheckPageConfig>
    on HashCheckPageStateBase<TConfig> {
  @override
  Future<void> hashCheckCopyText(String text) async {
    final operationEpoch = hashCheckOperationEpoch.begin();
    final copied = await hashCheckClipboardClearer.copyWithConsent(
      context: context,
      text: text,
      contentClass: ToolboxClipboardContentClass.integrityMetadata,
      isCurrent: () => hashCheckIsOperationCurrent(operationEpoch),
    );
    if (!copied) {
      return;
    }
    if (!mounted || !hashCheckIsOperationCurrent(operationEpoch)) {
      hashCheckClipboardClearer.clear();
      return;
    }
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(cryptoToolText(context, 'toolbox.crypto.hash.copied')),
      ),
    );
  }
}
