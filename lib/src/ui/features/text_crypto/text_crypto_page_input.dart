import '../../shared/content_paste_boundary.dart';
import 'text_crypto_page_base.dart';
import 'text_crypto_page_dependencies.dart';

mixin TextCryptoPageInput<TConfig extends TextCryptoPageConfig>
    on TextCryptoPageStateBase<TConfig> {
  @override
  Widget textCryptoBuildInputPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.text.input_section'),
      subtitle: cryptoToolText(
        context,
        textCryptoIsEncrypt
            ? 'toolbox.crypto.text.input_encrypt_subtitle'
            : 'toolbox.crypto.text.input_decrypt_subtitle',
      ),
      children: <Widget>[
        ContentPasteBoundary(
          child: TextField(
            key: const ValueKey<String>('crypto_text_input_field'),
            controller: textCryptoInputController,
            enabled: !textCryptoBusy,
            minLines: 6,
            maxLines: 10,
            enableIMEPersonalizedLearning: false,
            selectionControls: ContentPasteBoundary.controlsOf(context),
            contextMenuBuilder: ContentPasteBoundary.menu,
            autocorrect: false,
            enableSuggestions: false,
            onChanged: textCryptoHandleInputChanged,
            decoration: InputDecoration(
              labelText: cryptoToolText(
                context,
                textCryptoIsEncrypt
                    ? 'toolbox.crypto.text.plain_label'
                    : 'toolbox.crypto.text.cipher_label',
              ),
            ),
          ),
        ),
        const SizedBox(height: 10),
        Wrap(
          spacing: 12,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            OutlinedButton.icon(
              key: const ValueKey('crypto_text_import_txt'),
              icon: const Icon(Icons.file_open_outlined),
              label: Text(
                cryptoToolText(context, 'toolbox.crypto.dense_text.import'),
              ),
              onPressed: textCryptoBusy ? null : _importText,
            ),
            IconButton.filledTonal(
              tooltip: cryptoToolText(context, 'toolbox.crypto.common.clear'),
              onPressed: textCryptoBusy ? null : textCryptoClearInput,
              icon: const Icon(Icons.delete_sweep_rounded),
            ),
          ],
        ),
      ],
    );
  }

  Future<void> _importText() async {
    if (textCryptoBusy) return;
    final epoch = textCryptoOperationEpoch.begin();
    setState(() => textCryptoBusy = true);
    CryptoPickedFile? file;
    try {
      file = await pickCryptoFilePurposeBound(
        interactionCoordinator: textCryptoKeyFilePickerCoordinator,
        purpose: 'text-crypto-import',
        maxBytes: textCryptoIsEncrypt
            ? widget.plainUtf8Limit
            : textCryptoMaxBase64CharactersForEnvelopeBytes(
                widget.envelopeBytesLimit,
              ),
        allowedExtensions: const ['txt'],
      );
      if (file == null || !textCryptoIsOperationCurrent(epoch)) return;
      textCryptoInputController.text = textCryptoIsEncrypt
          ? decodeTextCryptoPlaintext(file.bytes)
          : utf8.decode(file.bytes);
      textCryptoHandleInputChanged(textCryptoInputController.text);
    } on Object {
      if (textCryptoIsOperationCurrent(epoch)) {
        setState(() {
          textCryptoError = cryptoToolText(
            context,
            'toolbox.crypto.text.import_error',
          );
          textCryptoStatusMessage = null;
        });
      }
    } finally {
      wipeCryptoBytes(file?.bytes);
      if (textCryptoIsOperationCurrent(epoch)) {
        setState(() => textCryptoBusy = false);
      }
    }
  }
}
