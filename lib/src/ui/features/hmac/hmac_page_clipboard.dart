import 'hmac_page_base.dart';
import 'hmac_page_dependencies.dart';

mixin HmacPageClipboard<TConfig extends HmacPageConfig>
    on HmacPageStateBase<TConfig> {
  @override
  Future<void> hmacCopyText(String text) async {
    final operationEpoch = hmacOperationEpoch.begin();
    final copied = await hmacClipboardClearer.copyWithConsent(
      context: context,
      text: text,
      contentClass: ToolboxClipboardContentClass.integrityMetadata,
      isCurrent: () => hmacIsOperationCurrent(operationEpoch),
    );
    if (!copied) {
      return;
    }
    if (!mounted || !hmacIsOperationCurrent(operationEpoch)) {
      hmacClipboardClearer.clear();
      return;
    }
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(cryptoToolText(context, 'toolbox.crypto.hmac.copied')),
      ),
    );
  }
}
