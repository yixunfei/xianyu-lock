import '../../shared/content_paste_boundary.dart';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../../features/dense_text/domain/dense_text_models.dart';
import '../../../features/dense_text/infrastructure/dense_text_codec.dart';
import '../../shared/crypto_tool_widgets.dart';

String _t(
  BuildContext context,
  String key, [
  Map<String, Object?> params = const {},
]) => cryptoToolText(context, 'toolbox.crypto.dense_text.$key', params: params);

class DenseTextNotice extends StatelessWidget {
  const DenseTextNotice({super.key, required this.text});
  final String text;

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.all(16),
    decoration: BoxDecoration(
      color: Theme.of(context).colorScheme.tertiaryContainer
          .withValues(alpha: .35),
      borderRadius: BorderRadius.circular(12),
    ),
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Icon(Icons.info_outline),
        const SizedBox(width: 12),
        Expanded(child: Text(text)),
      ],
    ),
  );
}

class DenseTextInput extends StatelessWidget {
  const DenseTextInput({
    super.key,
    required this.controller,
    required this.label,
    required this.enabled,
    required this.maximumBytes,
    required this.onChanged,
    required this.onImport,
  });
  final TextEditingController controller;
  final String label;
  final bool enabled;
  final int maximumBytes;
  final VoidCallback onChanged;
  final VoidCallback onImport;

  @override
  Widget build(BuildContext context) {
    final large = controller.text.length > 16384;
    final bytes = DenseTextLimits.textBytes(
      controller.text,
      maximumBytes,
      allowEmpty: true,
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Wrap(
          spacing: 12,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text(label, style: Theme.of(context).textTheme.titleSmall),
            TextButton.icon(
              onPressed: enabled ? onImport : null,
              icon: const Icon(Icons.file_open_outlined),
              label: Text(_t(context, 'import')),
            ),
            if (large)
              TextButton(
                onPressed: enabled
                    ? () {
                        controller.clear();
                        onChanged();
                      }
                    : null,
                child: Text(_t(context, 'clear')),
              ),
          ],
        ),
        if (large)
          DenseTextNotice(text: _t(context, 'large_input'))
        else
          ContentPasteBoundary(
            restrictDisclosure: false,
            child: TextField(
              controller: controller,
              contextMenuBuilder: ContentPasteBoundary.menu,
              enabled: enabled,
              minLines: 3,
              maxLines: 7,
              autocorrect: false,
              enableSuggestions: false,
              enableIMEPersonalizedLearning: false,
              selectionControls: ContentPasteBoundary.controlsOf(context),
              decoration: InputDecoration(
                border: const OutlineInputBorder(),
                labelText: label,
              ),
              inputFormatters: [
                TextInputFormatter.withFunction((oldValue, newValue) {
                  // Keep IME composition intact; validate its committed UTF-8 bytes.
                  try {
                    DenseTextLimits.textBytes(
                      newValue.text,
                      maximumBytes,
                      allowEmpty: true,
                    );
                    return newValue;
                  } on DenseTextException {
                    return oldValue;
                  }
                }),
              ],
              onChanged: (_) => onChanged(),
            ),
          ),
        const SizedBox(height: 6),
        Text(
          _t(context, 'input_bytes', {'bytes': bytes, 'limit': maximumBytes}),
          style: Theme.of(context).textTheme.bodySmall,
        ),
      ],
    );
  }
}

class DenseTextOutput extends StatelessWidget {
  const DenseTextOutput({
    super.key,
    required this.result,
    required this.decoded,
    required this.busy,
    required this.onCopy,
    required this.onSave,
  });
  final DenseTextResult result;
  final bool decoded;
  final bool busy;
  final VoidCallback onCopy;
  final VoidCallback onSave;

  String _preview() {
    var text = result.text;
    if (!result.operation.extracts &&
        result.encoding == DenseTextEncoding.invisible) {
      final start = text.indexOf(DenseTextCodec.invisibleStart);
      final end = text.indexOf(DenseTextCodec.invisibleEnd);
      if (start >= 0 && end > start) {
        text =
            text.substring(0, start) +
            text.substring(end + DenseTextCodec.invisibleEnd.length);
      }
    }
    return String.fromCharCodes(text.runes.take(2000));
  }

  @override
  Widget build(BuildContext context) => Card(
    child: Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            _t(context, 'result'),
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: 8),
          Text(
            _t(context, 'statistics', {
              'payload': result.payloadBytes,
              'output': result.outputBytes,
            }),
          ),
          const SizedBox(height: 8),
          Text(_t(context, 'cipher_bytes', {'bytes': result.cipherBytes})),
          Text(
            _t(
              context,
              decoded
                  ? 'plaintext_notice'
                  : result.operation == DenseTextOperation.extractCiphertext
                  ? 'cipher_extract_notice'
                  : 'preview_notice',
            ),
          ),
          const SizedBox(height: 12),
          // Bounded rendering avoids laying out millions of invisible glyphs.
          Text(_preview(), key: const ValueKey('dense_text_preview')),
          const SizedBox(height: 12),
          Wrap(
            spacing: 12,
            runSpacing: 8,
            children: [
              OutlinedButton.icon(
                onPressed: busy ? null : onCopy,
                icon: const Icon(Icons.copy_outlined),
                label: Text(_t(context, 'copy')),
              ),
              OutlinedButton.icon(
                onPressed: busy ? null : onSave,
                icon: const Icon(Icons.save_alt_outlined),
                label: Text(_t(context, 'export')),
              ),
            ],
          ),
        ],
      ),
    ),
  );
}
