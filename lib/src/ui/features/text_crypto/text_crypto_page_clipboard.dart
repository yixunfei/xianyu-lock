import 'text_crypto_page_base.dart';
import 'text_crypto_page_dependencies.dart';

mixin TextCryptoPageClipboard<TConfig extends TextCryptoPageConfig>
    on TextCryptoPageStateBase<TConfig> {
  @override
  Future<void> textCryptoCopyText(String text) async {
    if (textCryptoBusy || !identical(text, textCryptoOutputText)) return;
    final operationEpoch = textCryptoOperationEpoch.begin();
    final capabilities = await toolboxSecureClipboardClient.probeCapabilities();
    if (!mounted ||
        !textCryptoIsOperationCurrent(operationEpoch) ||
        !identical(text, textCryptoOutputText)) {
      return;
    }
    if (textCryptoOutputSize > capabilities.maximumUtf8Bytes) {
      setState(() {
        textCryptoStatusMessage = null;
        textCryptoError = cryptoToolText(
          context,
          'toolbox.crypto.clipboard.too_large',
          params: {'limit': capabilities.maximumUtf8Bytes ~/ 1024},
        );
      });
      return;
    }
    final copied = await textCryptoClipboardClearer.copyWithConsent(
      context: context,
      text: text,
      contentClass: textCryptoMode == TextCryptoMode.encrypt
          ? ToolboxClipboardContentClass.encryptedEnvelope
          : ToolboxClipboardContentClass.recoveredPlaintext,
      isCurrent: () => textCryptoIsOperationCurrent(operationEpoch),
    );
    if (!copied) {
      return;
    }
    if (!mounted || !textCryptoIsOperationCurrent(operationEpoch)) {
      textCryptoClipboardClearer.clear();
      return;
    }
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(cryptoToolText(context, 'toolbox.crypto.text.copied')),
      ),
    );
  }
}
