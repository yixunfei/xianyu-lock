import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

enum SecureCommunicationOperationStatusKind { success, error }

/// Presents the operation state in one stable, assistive-technology-friendly
/// region. The banner describes the local result only; it never implies peer
/// delivery or protocol commitment.
final class SecureCommunicationStatusBanner extends StatelessWidget {
  const SecureCommunicationStatusBanner({
    required this.busy,
    this.message,
    this.kind,
    super.key,
  });

  final bool busy;
  final String? message;
  final SecureCommunicationOperationStatusKind? kind;

  @override
  Widget build(BuildContext context) {
    final visibleMessage = busy
        ? (AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.status_banner.running_a_secure_communication_operation_keep_this',
          ))
        : message;
    if (visibleMessage == null) return const SizedBox.shrink();

    final theme = Theme.of(context);
    final isError =
        !busy && kind == SecureCommunicationOperationStatusKind.error;
    final color = isError ? theme.colorScheme.error : theme.colorScheme.primary;
    final icon = busy
        ? Icons.sync_outlined
        : isError
        ? Icons.error_outline
        : Icons.check_circle_outline;
    return Semantics(
      container: true,
      liveRegion: true,
      label: visibleMessage,
      child: Container(
        key: const ValueKey('secure_communication_operation_status'),
        width: double.infinity,
        margin: const EdgeInsets.symmetric(vertical: 8),
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        decoration: BoxDecoration(
          color: color.withValues(alpha: 0.08),
          border: Border.all(color: color.withValues(alpha: 0.32)),
          borderRadius: BorderRadius.circular(6),
        ),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (busy)
              SizedBox(
                width: 18,
                height: 18,
                child: CircularProgressIndicator(strokeWidth: 2, color: color),
              )
            else
              Icon(icon, size: 20, color: color),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                visibleMessage,
                style: theme.textTheme.bodyMedium?.copyWith(color: color),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
