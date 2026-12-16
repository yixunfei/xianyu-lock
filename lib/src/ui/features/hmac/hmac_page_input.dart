import '../../shared/content_paste_boundary.dart';
import 'hmac_page_base.dart';
import 'hmac_page_dependencies.dart';

mixin HmacPageInput<TConfig extends HmacPageConfig>
    on HmacPageStateBase<TConfig> {
  @override
  Widget hmacBuildInputPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.hmac.input_section'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.hmac.input_subtitle'),
      children: <Widget>[
        CryptoToolSegmentedField<HmacInputMode>(
          label: cryptoToolText(context, 'toolbox.crypto.hmac.mode_label'),
          value: hmacMode,
          options: const <CryptoToolOption<HmacInputMode>>[
            CryptoToolOption<HmacInputMode>(
              value: HmacInputMode.text,
              labelKey: 'toolbox.crypto.hmac.mode_text',
            ),
            CryptoToolOption<HmacInputMode>(
              value: HmacInputMode.file,
              labelKey: 'toolbox.crypto.hmac.mode_file',
            ),
          ],
          onChanged: hmacBusy
              ? (_) {}
              : (value) {
                  hmacFilePickerCoordinator.reset();
                  setState(() {
                    hmacMode = value;
                    hmacResult = null;
                    hmacStatusMessage = null;
                    hmacError = null;
                  });
                },
        ),
        const SizedBox(height: 12),
        if (hmacMode == HmacInputMode.text)
          ContentPasteBoundary(
            child: TextField(
              key: const ValueKey<String>('crypto_hmac_text_field'),
              controller: hmacTextController,
              minLines: 5,
              maxLines: 8,
              enabled: !hmacBusy,
              enableIMEPersonalizedLearning: false,
              selectionControls: ContentPasteBoundary.controlsOf(context),
              contextMenuBuilder: ContentPasteBoundary.menu,
              autocorrect: false,
              enableSuggestions: false,
              onChanged: hmacHandleTextChanged,
              decoration: InputDecoration(
                labelText: cryptoToolText(
                  context,
                  'toolbox.crypto.hmac.text_label',
                ),
              ),
            ),
          )
        else
          hmacBuildFilePicker(context),
      ],
    );
  }

  @override
  Widget hmacBuildFilePicker(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Row(
          children: <Widget>[
            Expanded(
              child: FilledButton.tonalIcon(
                key: const ValueKey<String>('crypto_hmac_pick_file_button'),
                onPressed: hmacBusy ? null : hmacPickFile,
                style: FilledButton.styleFrom(
                  minimumSize: const Size(0, ToolboxUiTokens.editActionSize),
                ),
                icon: const Icon(Icons.attach_file_rounded),
                label: Text(
                  cryptoToolText(context, 'toolbox.crypto.hmac.pick_file'),
                ),
              ),
            ),
            const SizedBox(width: 10),
            IconButton.filledTonal(
              tooltip: cryptoToolText(context, 'toolbox.crypto.common.clear'),
              onPressed: hmacBusy || hmacPickedFile == null
                  ? null
                  : hmacClearFile,
              icon: const Icon(Icons.close_rounded),
            ),
          ],
        ),
        const SizedBox(height: 12),
        CryptoToolPreviewFrame(
          child: Text(
            hmacPickedFile == null
                ? cryptoToolText(context, 'toolbox.crypto.hmac.no_file')
                : cryptoToolText(
                    context,
                    'toolbox.crypto.hmac.file_ready',
                    params: <String, Object?>{
                      'name': hmacPickedFile!.name,
                      'size': formatCryptoBytes(hmacPickedFile!.bytes.length),
                    },
                  ),
          ),
        ),
      ],
    );
  }
}
