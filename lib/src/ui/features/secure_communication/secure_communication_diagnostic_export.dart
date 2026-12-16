import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

import '../../../features/secure_communication/infrastructure/platform/secure_communication_diagnostics.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../shared/crypto_picker/crypto_save_support.dart';

final class SecureCommunicationDiagnosticExport extends StatefulWidget {
  const SecureCommunicationDiagnosticExport({
    required this.coordinator,
    required this.enabled,
    super.key,
  });
  final ToolboxPickerInteractionCoordinator coordinator;
  final bool enabled;
  @override
  State<SecureCommunicationDiagnosticExport> createState() => _ExportState();
}

class _ExportState extends State<SecureCommunicationDiagnosticExport> {
  bool _busy = false;
  @override
  Widget build(BuildContext context) {
    if (!SecureCommunicationDiagnostics.enabled) return const SizedBox.shrink();
    return IconButton.outlined(
      tooltip: AppI18n(Localizations.localeOf(context).languageCode).t(
        'toolbox.crypto.secure_communication.diagnostic_export.export_sanitized_diagnostics',
      ),
      icon: const Icon(Icons.bug_report_outlined),
      onPressed: widget.enabled && !_busy ? () => _export() : null,
    );
  }

  Future<void> _export() async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      final bytes = await SecureCommunicationDiagnostics.exportSanitized();
      if (!mounted || !widget.enabled) return;
      final result = await saveCryptoBytesPurposeBound(
        interactionCoordinator: widget.coordinator,
        purpose: 'communication-diagnostic-export',
        dialogTitle: AppI18n(Localizations.localeOf(context).languageCode).t(
          'toolbox.crypto.secure_communication.diagnostic_export.export_sanitized_diagnostics',
        ),
        fileName: 'communication-diagnostics.json',
        extension: 'json',
        bytes: bytes,
        fallbackSegments: const ['secure-communication', 'diagnostics'],
        fallbackFileName: 'communication-diagnostics.json',
        isCurrent: () => mounted && widget.enabled,
      );
      if (!mounted) return;
      final message = switch (result.outcome) {
        ToolboxPickerSaveOutcome.committed =>
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.diagnostic_export.sanitized_diagnostics_exported',
          ),
        ToolboxPickerSaveOutcome.cancelledBeforeCommit => AppI18n(
          Localizations.localeOf(context).languageCode,
        ).t('toolbox.crypto.secure_communication.status.export_cancelled'),
        ToolboxPickerSaveOutcome.indeterminate =>
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.diagnostic_export.export_outcome_unknown',
          ),
      };
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text(message)));
    } on Object {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              AppI18n(Localizations.localeOf(context).languageCode).t(
                'toolbox.crypto.secure_communication.diagnostic_export.diagnostic_export_failed',
              ),
            ),
          ),
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }
}
