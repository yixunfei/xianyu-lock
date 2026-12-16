import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

import '../../../features/secure_communication/infrastructure/platform/android_readiness_report.dart';
import '../../../services/toolbox_secure_clipboard.dart';
import '../../shared/sensitive_clipboard_coordinator.dart';

class SecureCommunicationDiagnosticButton extends StatefulWidget {
  const SecureCommunicationDiagnosticButton({super.key});
  @override
  State<SecureCommunicationDiagnosticButton> createState() =>
      _DiagnosticState();
}

class _DiagnosticState extends State<SecureCommunicationDiagnosticButton> {
  final _clipboard = SensitiveClipboardCoordinator();
  bool _loading = false;

  Future<void> _copyReport(BuildContext context, String report) async {
    await _clipboard.copyWithConsent(
      context: context,
      text: report,
      contentClass: ToolboxClipboardContentClass.integrityMetadata,
      isCurrent: () => mounted,
    );
  }

  @override
  Widget build(BuildContext context) {
    if (Theme.of(context).platform != TargetPlatform.android) {
      return const SizedBox.shrink();
    }
    return TextButton.icon(
      key: const ValueKey('secure_communication_diagnostics'),
      onPressed: _loading ? null : _showReport,
      icon: const Icon(Icons.fact_check_outlined),
      label: Text(
        AppI18n(Localizations.localeOf(context).languageCode).t(
          'toolbox.crypto.secure_communication.diagnostic_button.view_local_diagnostics',
        ),
      ),
    );
  }

  Future<void> _showReport() async {
    setState(() => _loading = true);
    String? report;
    try {
      report = await readAndroidCommunicationReport();
    } on Object {
      // Never expose an arbitrary platform exception or a malformed report.
    }
    if (!mounted) return;
    setState(() => _loading = false);
    final safeReport = report;
    await showDialog<void>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.diagnostic_button.local_communication_diagnostics',
          ),
        ),
        content: SizedBox(
          width: 600,
          child: SingleChildScrollView(
            child: SelectableText(
              safeReport == null
                  ? (AppI18n(Localizations.localeOf(context).languageCode).t(
                      'toolbox.crypto.secure_communication.diagnostic_button.unable_to_read_diagnostics_reopen_communication_and',
                    ))
                  : '${AppI18n(Localizations.localeOf(context).languageCode).t('toolbox.crypto.secure_communication.diagnostic_button.these_are_the_last_probe_facts_not')}\n\n$safeReport',
            ),
          ),
        ),
        actions: [
          if (safeReport != null)
            TextButton(
              key: const ValueKey('secure_communication_copy_diagnostics'),
              onPressed: () => _copyReport(dialogContext, safeReport),
              child: Text(
                AppI18n(Localizations.localeOf(context).languageCode).t(
                  'toolbox.crypto.secure_communication.diagnostic_button.copy_diagnostic_text',
                ),
              ),
            ),
          TextButton(
            key: const ValueKey('secure_communication_close_diagnostics'),
            onPressed: () => Navigator.of(dialogContext).pop(),
            child: Text(
              AppI18n(Localizations.localeOf(context).languageCode)
                  .t('toolbox.crypto.common.close'),
            ),
          ),
        ],
      ),
    );
  }

  @override
  void dispose() {
    _clipboard.dispose();
    super.dispose();
  }
}
