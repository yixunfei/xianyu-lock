import 'package:flutter/material.dart';

import '../../../services/toolbox_secure_clipboard.dart';
import '../../shared/sensitive_clipboard_coordinator.dart';
import '../../shared/crypto_tool_widgets.dart';

String derivationText(BuildContext context, String key) =>
    cryptoToolText(context, 'toolbox.crypto.derivation.$key');

Future<String?> showDerivationPublicDataDialog(
  BuildContext context, {
  String? value,
  Widget? protectedKeyActions,
}) => showDialog<String>(
  context: context,
  barrierDismissible: false,
  builder: (_) =>
      _PublicDataDialog(value: value, protectedKeyActions: protectedKeyActions),
);

class _PublicDataDialog extends StatefulWidget {
  const _PublicDataDialog({this.value, this.protectedKeyActions});
  final String? value;
  final Widget? protectedKeyActions;
  @override
  State<_PublicDataDialog> createState() => _PublicDataDialogState();
}

class _PublicDataDialogState extends State<_PublicDataDialog> {
  final _clipboard = SensitiveClipboardCoordinator();
  late final TextEditingController _text = TextEditingController(
    text: widget.value,
  );
  bool _saved = false;
  @override
  void dispose() {
    _text.dispose();
    _clipboard.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final exporting = widget.value != null;
    return AlertDialog(
      title: Text(derivationText(context, exporting ? 'export' : 'import')),
      content: SizedBox(
        width: 600,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                derivationText(
                  context,
                  widget.protectedKeyActions == null
                      ? 'public_backup'
                      : 'recovery_warning',
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _text,
                readOnly: exporting,
                enableInteractiveSelection: !exporting,
                maxLines: 9,
                maxLength: 16384,
                key: const ValueKey('derivation_public_data'),
                decoration: const InputDecoration(border: OutlineInputBorder()),
              ),
              if (exporting)
                TextButton.icon(
                  onPressed: () => _clipboard.copyWithConsent(
                    context: context,
                    text: _text.text,
                    contentClass: ToolboxClipboardContentClass.personalMetadata,
                    isCurrent: () => mounted,
                  ),
                  icon: const Icon(Icons.copy),
                  label: Text(derivationText(context, 'copy_backup')),
                ),
              if (widget.protectedKeyActions != null) ...[
                widget.protectedKeyActions!,
                CheckboxListTile(
                  value: _saved,
                  onChanged: (v) => setState(() => _saved = v ?? false),
                  title: Text(derivationText(context, 'saved_recovery')),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(derivationText(context, 'cancel')),
        ),
        FilledButton(
          onPressed: widget.protectedKeyActions != null && !_saved
              ? null
              : () => Navigator.pop(context, _text.text),
          child: Text(
            derivationText(
              context,
              exporting && widget.protectedKeyActions == null
                  ? 'profile_saved'
                  : 'confirm',
            ),
          ),
        ),
      ],
    );
  }
}
