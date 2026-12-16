import '../../../i18n/app_i18n.dart';
import 'secure_communication_context_bar.dart';
import 'secure_communication_artifact_labels.dart';

import 'package:flutter/material.dart';

import '../../../features/secure_communication/domain/communication_artifact.dart';
import '../../../features/secure_communication/domain/transport_capability_models.dart';
import '../../../services/secure_communication_channel_session.dart';
import '../../../services/secure_communication_send_record.dart';

/// Explicit recovery actions. Opening history never probes or sends a channel.
final class SecureCommunicationSendHistory extends StatelessWidget {
  const SecureCommunicationSendHistory({
    required this.session,
    required this.enabled,
    required this.selection,
    required this.run,
    required this.export,
    required this.onAccepted,
    this.retryFile,
    this.verifyFile,
    super.key,
  });
  final SecureCommunicationChannelSession session;
  final bool enabled;
  final SecureTransportSelection selection;
  final Future<void> Function(Future<void> Function()) run;
  final Future<void> Function(SecureCommunicationSendRecord) export;
  final VoidCallback onAccepted;
  final Future<void> Function(SecureCommunicationSendRecord)? retryFile;
  final Future<bool> Function(SecureCommunicationSendRecord)? verifyFile;

  @override
  Widget build(BuildContext context) => OutlinedButton.icon(
    key: const ValueKey('communication_send_history'),
    onPressed: enabled ? () => run(() => _open(context)) : null,
    icon: const Icon(Icons.history),
    label: Text(
      AppI18n(Localizations.localeOf(context).languageCode).t(
        'toolbox.crypto.secure_communication.send_history.send_history_and_recovery',
      ),
    ),
  );

  Future<void> _open(BuildContext context) async {
    final records = await session.listSendRecords();
    if (!context.mounted) return;
    final choice =
        await showDialog<
          ({SecureCommunicationSendRecord record, _RecordAction action})
        >(
          context: context,
          builder: (_) => _RecordDialog(
            records: records.reversed.toList(),
            canRetry:
                !session.requiresReopen &&
                (selection.kind != SecureTransportKind.airGap ||
                    retryFile != null) &&
                selection.kind != SecureTransportKind.publicCarrier,
            file: selection.kind == SecureTransportKind.airGap,
            canVerify: verifyFile != null && !session.requiresReopen,
          ),
        );
    if (choice == null || !context.mounted) return;
    if (choice.action == _RecordAction.verify) {
      final matches = await verifyFile!(choice.record);
      if (!context.mounted) return;
      await showDialog<void>(
        context: context,
        builder: (_) => AlertDialog(
          title: Text(
            AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.send_history.file_verification',
            ),
          ),
          content: Text(
            matches
                ? (AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.send_history.the_selected_file_matches_the_original_ciphertext',
                  ))
                : (AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.send_history.the_selected_file_differs_from_the_original',
                  )),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context),
              child: Text(
                AppI18n(Localizations.localeOf(context).languageCode)
                    .t('toolbox.crypto.common.close'),
              ),
            ),
          ],
        ),
      );
    } else if (choice.action == _RecordAction.retry) {
      if (selection.kind == SecureTransportKind.airGap) {
        await retryFile!(choice.record);
        return;
      }
      await session.resumeSend(
        choice.record.logicalOperationId,
        selection: selection,
      );
      onAccepted();
    } else {
      await export(choice.record);
    }
  }
}

enum _RecordAction { export, retry, verify }

final class _RecordDialog extends StatelessWidget {
  _RecordDialog({
    required this.records,
    required this.canRetry,
    required this.file,
    required this.canVerify,
  });
  final List<SecureCommunicationSendRecord> records;
  late final Map<String, String> _kinds = {
    for (final record in records)
      record.attemptId: SecureCommunicationArtifact.decode(record.capsule).kind,
  };
  final bool canRetry;
  final bool file;
  final bool canVerify;

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text(
        AppI18n(Localizations.localeOf(context).languageCode)
            .t('toolbox.crypto.secure_communication.send_history.send_history'),
      ),
      content: SizedBox(
        width: 560,
        height: 420,
        child: records.isEmpty
            ? Text(
                AppI18n(Localizations.localeOf(context).languageCode).t(
                  'toolbox.crypto.secure_communication.send_history.no_send_records',
                ),
              )
            : ListView.separated(
                itemCount: records.length,
                separatorBuilder: (_, _) => const Divider(height: 24),
                itemBuilder: (context, index) =>
                    _entry(context, records[index]),
              ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(
            AppI18n(Localizations.localeOf(context).languageCode)
                .t('toolbox.crypto.common.close'),
          ),
        ),
      ],
    );
  }

  Widget _entry(BuildContext context, SecureCommunicationSendRecord record) {
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    final kind = _kinds[record.attemptId]!;
    final route = record.receipt?.transport ?? record.selection.kind;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          i18n.t(
            'toolbox.crypto.secure_communication.send_history.record_summary',
            params: {
              'kind': communicationArtifactLabel(kind, i18n: i18n),
              'bytes': record.capsuleLength,
              'transport': secureCommunicationTransportLabel(i18n, route),
            },
          ),
        ),
        Text(
          record.updatedAt.toLocal().toString(),
          style: Theme.of(context).textTheme.bodySmall,
        ),
        Text(_status(record, context)),
        if (record.publicCarrier case final reference?) ...[
          const SizedBox(height: 8),
          if (!reference.verified)
            Text(
              AppI18n(Localizations.localeOf(context).languageCode).t(
                'toolbox.crypto.secure_communication.send_history.upload_confirmed_but_read_back_failed_the',
              ),
              key: ValueKey('send_record_public_recovery_${record.attemptId}'),
              style: Theme.of(context).textTheme.bodySmall,
            ),
          SelectableText(
            reference.uri.toString(),
            maxLines: 3,
            key: ValueKey('send_record_public_url_${record.attemptId}'),
          ),
          const SizedBox(height: 4),
          SelectableText(
            'SHA-256: ${reference.fingerprint.map((b) => b.toRadixString(16).padLeft(2, '0')).join()}',
            maxLines: 3,
            style: Theme.of(context).textTheme.bodySmall,
          ),
        ],
        const SizedBox(height: 8),
        _actions(context, record, kind),
      ],
    );
  }

  Widget _actions(
    BuildContext context,
    SecureCommunicationSendRecord record,
    String kind,
  ) => Wrap(
    spacing: 8,
    runSpacing: 8,
    children: [
      OutlinedButton.icon(
        key: ValueKey('send_record_export_${record.attemptId}'),
        onPressed: kind == 'updateRequest'
            ? null
            : () => Navigator.pop(context, (
                record: record,
                action: _RecordAction.export,
              )),
        icon: const Icon(Icons.download_outlined),
        label: Text(
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.send_history.export_original_ciphertext',
          ),
        ),
      ),
      OutlinedButton.icon(
        key: ValueKey('send_record_retry_${record.attemptId}'),
        onPressed:
            canRetry &&
                kind != 'updateRequest' &&
                record.canRetry &&
                (file || kind != 'snapshot')
            ? () => Navigator.pop(context, (
                record: record,
                action: _RecordAction.retry,
              ))
            : null,
        icon: Icon(file ? Icons.save_alt : Icons.refresh),
        label: Text(
          file
              ? (AppI18n(Localizations.localeOf(context).languageCode).t(
                  'toolbox.crypto.secure_communication.send_history.save_original_ciphertext_again',
                ))
              : (AppI18n(Localizations.localeOf(context).languageCode).t(
                  'toolbox.crypto.secure_communication.send_history.retry_via_current_channel',
                )),
        ),
      ),
      if (canVerify && record.selection.kind == SecureTransportKind.airGap)
        OutlinedButton.icon(
          key: ValueKey('send_record_verify_${record.attemptId}'),
          onPressed: () => Navigator.pop(context, (
            record: record,
            action: _RecordAction.verify,
          )),
          icon: const Icon(Icons.fact_check_outlined),
          label: Text(
            AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.send_history.verify_saved_file',
            ),
          ),
        ),
    ],
  );

  String _status(SecureCommunicationSendRecord record, BuildContext context) =>
      switch (record.status) {
        SecureCommunicationSendRecordStatus.pending ||
        SecureCommunicationSendRecordStatus.indeterminate =>
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.send_history.outcome_unconfirmed_check_the_peer_before_retrying',
          ),
        SecureCommunicationSendRecordStatus.accepted =>
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.send_history.transport_accepted_peer_protocol_reception_unconfirmed',
          ),
        SecureCommunicationSendRecordStatus.failed =>
          record.selection.kind == SecureTransportKind.airGap
              ? (AppI18n(Localizations.localeOf(context).languageCode).t(
                  'toolbox.crypto.secure_communication.send_history.file_was_not_committed_manual_retry_available',
                ))
              : (AppI18n(Localizations.localeOf(context).languageCode).t(
                  'toolbox.crypto.secure_communication.send_history.transfer_did_not_start_manual_retry_available',
                )),
      };
}
