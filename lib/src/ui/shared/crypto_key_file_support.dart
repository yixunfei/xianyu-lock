import 'package:flutter/material.dart';

import '../../services/toolbox_crypto_service.dart';
import '../../services/toolbox_security_work_admission_controller.dart';
import '../pages/toolbox/toolbox_ui_tokens.dart';
import 'crypto_tool_widgets.dart';

const int cryptoKeyFileRecommendedBytes = 4096;
const int cryptoKeyFileCombineFixedPeakBytes = 16 * 1024 * 1024;
const int cryptoKeyFileCombineCopyMultiplier = 3;

class CryptoRandomKeyFileRequest {
  const CryptoRandomKeyFileRequest({
    required this.length,
    required this.fileName,
  });

  final int length;
  final String fileName;
}

ToolboxCryptoKeyFileResult runGenerateRandomKeyFile(
  CryptoRandomKeyFileRequest request,
) {
  return ToolboxCryptoService().generateKeyFile(
    length: request.length,
    fileName: request.fileName,
  );
}

ToolboxSecurityWorkSpec buildKeyFileGenerationWorkSpec({
  required String operationId,
  required int length,
  int memoryHardBytes = 0,
}) {
  if (length < ToolboxCryptoService.minKeyFileBytes ||
      length > ToolboxCryptoService.maxKeyFileBytes ||
      memoryHardBytes < 0) {
    throw ArgumentError('Invalid key-file generation resource request.');
  }
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        memoryHardBytes +
        cryptoKeyFileCombineFixedPeakBytes +
        length * cryptoKeyFileCombineCopyMultiplier,
    memoryHardBytes: memoryHardBytes,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildCryptoKeyFileCombineWorkSpec({
  required String operationId,
  required List<ToolboxCryptoKeyFileInput> entries,
}) {
  if (entries.isEmpty ||
      entries.length > ToolboxCryptoService.maxCombinedKeyFileCount) {
    throw const ToolboxCryptoException('Invalid key file selection.');
  }
  var inputBytes = 0;
  for (final entry in entries) {
    final length = entry.bytes.length;
    if (length < ToolboxCryptoService.minKeyFileBytes ||
        length > ToolboxCryptoService.maxKeyFileBytes ||
        length > ToolboxCryptoService.maxCombinedKeyFileBytes - inputBytes) {
      throw const ToolboxCryptoException('Combined key files are too large.');
    }
    inputBytes += length;
  }
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        cryptoKeyFileCombineFixedPeakBytes +
        inputBytes * cryptoKeyFileCombineCopyMultiplier,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

ToolboxCryptoCombinedKeyFileResult runCryptoKeyFileCombine(
  List<ToolboxCryptoKeyFileInput> entries,
) {
  return ToolboxCryptoService().combineKeyFiles(entries);
}

Future<bool> confirmKeyFileLengthRisk(BuildContext context, int length) async {
  if (length >= cryptoKeyFileRecommendedBytes) {
    return true;
  }
  return await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (dialogContext) => PopScope(
          canPop: false,
          child: AlertDialog(
            key: const ValueKey<String>('crypto_keyfile_length_risk_dialog'),
            title: Text(
              cryptoToolText(
                dialogContext,
                'toolbox.crypto.keyfile.length_risk_title',
              ),
            ),
            content: Text(
              cryptoToolText(
                dialogContext,
                'toolbox.crypto.keyfile.length_risk_body',
                params: <String, Object?>{
                  'length': length.toString(),
                  'recommended': cryptoKeyFileRecommendedBytes.toString(),
                },
              ),
            ),
            actions: <Widget>[
              SizedBox(
                height: ToolboxUiTokens.editActionSize,
                child: TextButton(
                  key: const ValueKey<String>(
                    'crypto_keyfile_length_risk_cancel',
                  ),
                  onPressed: () => Navigator.of(dialogContext).pop(false),
                  child: Text(
                    MaterialLocalizations.of(dialogContext).cancelButtonLabel,
                  ),
                ),
              ),
              SizedBox(
                height: ToolboxUiTokens.editActionSize,
                child: FilledButton(
                  key: const ValueKey<String>(
                    'crypto_keyfile_length_risk_continue',
                  ),
                  onPressed: () => Navigator.of(dialogContext).pop(true),
                  child: Text(
                    cryptoToolText(
                      dialogContext,
                      'toolbox.crypto.keyfile.length_risk_continue',
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
      ) ??
      false;
}

class CryptoKeyFileLengthDialog extends StatefulWidget {
  const CryptoKeyFileLengthDialog({
    required this.initialText,
    required this.titleKey,
    required this.helperKey,
    required this.actionKey,
    super.key,
  });

  final String initialText;
  final String titleKey;
  final String helperKey;
  final String actionKey;

  @override
  State<CryptoKeyFileLengthDialog> createState() =>
      _CryptoKeyFileLengthDialogState();
}

class _CryptoKeyFileLengthDialogState extends State<CryptoKeyFileLengthDialog> {
  late final TextEditingController _controller;

  @override
  void initState() {
    super.initState();
    _controller = TextEditingController(
      text: widget.initialText.length <= 16 ? widget.initialText : '',
    );
  }

  @override
  void dispose() {
    _controller.clear();
    _controller.dispose();
    super.dispose();
  }

  int? get _parsedLength {
    final value = _controller.text;
    if (value.isEmpty || value.length > 16) {
      return null;
    }
    final normalized = value.trim();
    if (normalized.isEmpty ||
        normalized.codeUnits.any((code) => code < 0x30 || code > 0x39)) {
      return null;
    }
    final parsed = int.tryParse(normalized);
    if (parsed == null ||
        parsed < ToolboxCryptoService.minKeyFileBytes ||
        parsed > ToolboxCryptoService.maxKeyFileBytes) {
      return null;
    }
    return parsed;
  }

  @override
  Widget build(BuildContext context) {
    final parsed = _parsedLength;
    return AlertDialog(
      key: const ValueKey<String>('crypto_keyfile_length_dialog'),
      title: Text(cryptoToolText(context, widget.titleKey)),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Text(cryptoToolText(context, widget.helperKey)),
            const SizedBox(height: 12),
            TextField(
              key: const ValueKey<String>('crypto_keyfile_length_dialog_field'),
              controller: _controller,
              autofocus: true,
              keyboardType: TextInputType.number,
              decoration: InputDecoration(
                labelText: cryptoToolText(
                  context,
                  'toolbox.crypto.keyfile.length_label',
                ),
                helperText: cryptoToolText(
                  context,
                  'toolbox.crypto.keyfile.save_after_generate_hint',
                ),
              ),
              onChanged: (_) => setState(() {}),
              onSubmitted: (_) {
                final submitted = _parsedLength;
                if (submitted != null) {
                  Navigator.of(context).pop(submitted);
                }
              },
            ),
          ],
        ),
      ),
      actions: <Widget>[
        TextButton(
          key: const ValueKey<String>('crypto_keyfile_length_dialog_cancel'),
          style: TextButton.styleFrom(minimumSize: const Size(48, 48)),
          onPressed: () => Navigator.of(context).pop(),
          child: Text(cryptoToolText(context, 'cancel')),
        ),
        FilledButton.icon(
          key: const ValueKey<String>('crypto_keyfile_length_dialog_confirm'),
          style: FilledButton.styleFrom(minimumSize: const Size(48, 48)),
          onPressed: parsed == null
              ? null
              : () => Navigator.of(context).pop(parsed),
          icon: const Icon(Icons.save_as_rounded),
          label: Text(cryptoToolText(context, widget.actionKey)),
        ),
      ],
    );
  }
}
