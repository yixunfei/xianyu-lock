import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageClipboard<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  Future<void> asymmetricCopyText(String text, {bool sensitive = false}) async {
    final operationEpoch = asymmetricOperationEpoch.begin();
    final copied = await asymmetricClipboardClearer.copyWithConsent(
      context: context,
      text: text,
      contentClass: sensitive
          ? ToolboxClipboardContentClass.privateKey
          : ToolboxClipboardContentClass.integrityMetadata,
      isCurrent: () => asymmetricIsOperationCurrent(operationEpoch),
    );
    if (!copied) {
      return;
    }
    if (!mounted || !asymmetricIsOperationCurrent(operationEpoch)) {
      if (sensitive) {
        asymmetricClipboardClearer.clear();
      }
      return;
    }
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          sensitive
              ? cryptoToolText(
                  context,
                  'toolbox.crypto.common.sensitive_clipboard_copied',
                  params: <String, Object?>{
                    'seconds': asymmetricClipboardClearer.lastCopySeconds
                        .toString(),
                  },
                )
              : cryptoToolText(context, 'toolbox.crypto.asymmetric.copied'),
        ),
      ),
    );
  }
}
