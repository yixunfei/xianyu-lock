import '../../shared/content_paste_boundary.dart';
import 'hash_check_page_base.dart';
import 'hash_check_page_dependencies.dart';

mixin HashCheckPageInput<TConfig extends HashCheckPageConfig>
    on HashCheckPageStateBase<TConfig> {
  @override
  Widget hashCheckBuildInputPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.hash.input_section'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.hash.input_subtitle'),
      children: <Widget>[
        CryptoToolSegmentedField<HashInputMode>(
          label: cryptoToolText(context, 'toolbox.crypto.hash.mode_label'),
          value: hashCheckMode,
          options: const <CryptoToolOption<HashInputMode>>[
            CryptoToolOption<HashInputMode>(
              value: HashInputMode.text,
              labelKey: 'toolbox.crypto.hash.mode_text',
            ),
            CryptoToolOption<HashInputMode>(
              value: HashInputMode.file,
              labelKey: 'toolbox.crypto.hash.mode_file',
            ),
          ],
          onChanged: hashCheckBusy
              ? (_) {}
              : (value) {
                  hashCheckFilePickerCoordinator.reset();
                  hashCheckInvalidateActiveOperation();
                  setState(() {
                    hashCheckMode = value;
                    hashCheckResult = null;
                    hashCheckStatusMessage = null;
                    hashCheckError = null;
                  });
                },
        ),
        const SizedBox(height: 12),
        if (hashCheckMode == HashInputMode.text)
          ContentPasteBoundary(
            child: TextField(
              key: const ValueKey<String>('hash_check_text_field'),
              controller: hashCheckTextController,
              minLines: 5,
              maxLines: 8,
              enabled: !hashCheckBusy,
              autocorrect: false,
              enableSuggestions: false,
              enableIMEPersonalizedLearning: false,
              selectionControls: ContentPasteBoundary.controlsOf(context),
              contextMenuBuilder: ContentPasteBoundary.menu,
              smartDashesType: SmartDashesType.disabled,
              smartQuotesType: SmartQuotesType.disabled,
              onChanged: hashCheckHandleTextChanged,
              decoration: InputDecoration(
                labelText: cryptoToolText(
                  context,
                  'toolbox.crypto.hash.text_label',
                ),
              ),
            ),
          )
        else
          hashCheckBuildFilePicker(context),
      ],
    );
  }

  @override
  Widget hashCheckBuildFilePicker(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Row(
          children: <Widget>[
            Expanded(
              child: FilledButton.tonalIcon(
                key: const ValueKey<String>('hash_check_pick_file_button'),
                onPressed: hashCheckBusy ? null : hashCheckPickFile,
                style: FilledButton.styleFrom(
                  minimumSize: const Size(0, ToolboxUiTokens.editActionSize),
                ),
                icon: const Icon(Icons.attach_file_rounded),
                label: Text(
                  cryptoToolText(context, 'toolbox.crypto.hash.pick_file'),
                ),
              ),
            ),
            const SizedBox(width: 10),
            IconButton.filledTonal(
              key: const ValueKey<String>('hash_check_clear_file_button'),
              tooltip: cryptoToolText(context, 'toolbox.crypto.common.clear'),
              onPressed: hashCheckBusy || hashCheckPickedFile == null
                  ? null
                  : hashCheckClearFile,
              icon: const Icon(Icons.close_rounded),
            ),
          ],
        ),
        const SizedBox(height: 12),
        CryptoToolPreviewFrame(
          child: Text(
            hashCheckPickedFile == null
                ? cryptoToolText(context, 'toolbox.crypto.hash.no_file')
                : cryptoToolText(
                    context,
                    hashCheckPickedFile!.requiresReselection
                        ? 'toolbox.crypto.hash.file_reselect_required'
                        : 'toolbox.crypto.hash.file_ready',
                    params: <String, Object?>{
                      'name': hashCheckPickedFile!.name,
                      'size': formatCryptoBytes(hashCheckPickedFile!.size),
                    },
                  ),
          ),
        ),
      ],
    );
  }
}
