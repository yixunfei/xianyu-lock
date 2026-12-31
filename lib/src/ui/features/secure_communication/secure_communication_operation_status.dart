import '../../../i18n/app_i18n.dart';

import 'dart:async';

import '../../../services/secure_communication_recorded_file_save.dart';

import '../../../core/io/document_source_failure.dart';
import '../../shared/crypto_picker/document_source_access.dart';
import '../../../services/secure_communication_public_return_send.dart';
import '../../../features/secure_communication/application/public_card_invitation_reception.dart';
import '../../../features/public_space/public_space.dart';
import '../../../features/secure_communication/application/public_contact_card_rate_limit_outcome.dart';
import '../../../features/secure_communication/infrastructure/stego/secure_communication_stego_adapter.dart';

import '../../../features/secure_communication/communication_artifacts.dart';
import '../../../features/secure_communication/application/durable_job_runner.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_native_models.dart';
import 'secure_communication_artifact_io.dart';
import 'secure_communication_attachment_workspace.dart';
import 'secure_communication_attachment_export.dart';
import 'secure_communication_channel_status.dart';

String communicationOperationError(Object error, {required AppI18n i18n}) =>
    communicationChannelError(error, i18n: i18n) ??
    _publicCarrierError(error, i18n: i18n) ??
    _rateLimitError(error, i18n: i18n) ??
    _communicationOperationError(error, i18n: i18n);

String? _rateLimitError(Object error, {required AppI18n i18n}) {
  if (error is! PublicContactCardRateLimitedException) return null;
  final seconds = error.retryAfter.inSeconds;
  return i18n.t(
    'toolbox.crypto.secure_communication.status.rate_limited',
    params: {'value1': seconds},
  );
}

String? _publicCarrierError(Object error, {required AppI18n i18n}) {
  if (error is DocumentSelectionFailure) {
    return switch (error) {
      DocumentSelectionFailure.busy => i18n.t(
        'toolbox.crypto.secure_communication.status.document_busy',
      ),
      DocumentSelectionFailure.invalid => i18n.t(
        'toolbox.crypto.secure_communication.status.document_invalid',
      ),
      DocumentSelectionFailure.unavailable => i18n.t(
        'toolbox.crypto.secure_communication.status.document_unavailable',
      ),
      DocumentSelectionFailure.timeout => i18n.t(
        'toolbox.crypto.file.error.source_picker_timeout',
      ),
    };
  }
  if (error is ToolboxPublicShareCancelledException) {
    return i18n.t(
      'toolbox.crypto.secure_communication.status.public_carrier_cancelled',
    );
  }
  if (error is ToolboxPublicSpaceDownloadException) {
    return i18n.t(
      'toolbox.crypto.secure_communication.status.public_carrier_download_failed',
    );
  }
  if (error is SecureCommunicationStegoException) {
    return i18n.t(
      'toolbox.crypto.secure_communication.status.carrier_mismatch',
    );
  }
  return null;
}

String? _domainIssue(CommunicationOperationIssue error, AppI18n i18n) =>
    switch (error) {
      CommunicationOperationIssue.noPendingPairing => i18n.t(
        'toolbox.crypto.secure_communication.status.no_pending_pairing',
      ),
      CommunicationOperationIssue.inboxAlreadyProcessed => i18n.t(
        'toolbox.crypto.secure_communication.status.processed',
      ),
      CommunicationOperationIssue.pickerTimeout => i18n.t(
        'toolbox.crypto.file.error.source_picker_timeout',
      ),
      CommunicationOperationIssue.multiplePendingInbox => i18n.t(
        'toolbox.crypto.secure_communication.status.multiple_pending_inbox',
      ),
      CommunicationOperationIssue.importedCardRequired => i18n.t(
        'toolbox.crypto.secure_communication.status.imported_card_required',
      ),
      CommunicationOperationIssue.returnCardMismatch => i18n.t(
        'toolbox.crypto.secure_communication.status.return_card_mismatch',
      ),
      CommunicationOperationIssue.noOutgoingArtifact => i18n.t(
        'toolbox.crypto.secure_communication.status.no_outgoing_artifact',
      ),
      CommunicationOperationIssue.publicEntryExpired => i18n.t(
        'toolbox.crypto.secure_communication.status.public_entry_expired',
      ),
      CommunicationOperationIssue.publicEntryRetirementFailed => i18n.t(
        'toolbox.crypto.secure_communication.status.entry_retirement_failed',
      ),
      CommunicationOperationIssue.transportUnavailable => i18n.t(
        'toolbox.crypto.secure_communication.status.transport_unavailable',
      ),
      CommunicationOperationIssue.transportAmbiguous => i18n.t(
        'toolbox.crypto.secure_communication.status.transport_ambiguous',
      ),
      CommunicationOperationIssue.automaticTransportUnavailable => i18n.t(
        'toolbox.crypto.secure_communication.status.automatic_transport_unavailable',
      ),
      _ => null,
    };

String _operationIssue(CommunicationOperationIssue error, AppI18n i18n) {
  final domainIssue = _domainIssue(error, i18n);
  if (domainIssue != null) return domainIssue;
  return switch (error) {
    CommunicationOperationIssue.cancelled => i18n.t(
      'toolbox.crypto.secure_communication.status.cancelled',
    ),
    CommunicationOperationIssue.sessionMismatch => i18n.t(
      'toolbox.crypto.secure_communication.status.session_mismatch',
    ),
    CommunicationOperationIssue.recoveryRequired => i18n.t(
      'toolbox.crypto.secure_communication.status.recovery_required',
    ),
    CommunicationOperationIssue.inboxCapacity => i18n.t(
      'toolbox.crypto.secure_communication.status.inbox_capacity',
    ),
    CommunicationOperationIssue.pendingPairingExists => i18n.t(
      'toolbox.crypto.secure_communication.status.pending_pairing_exists',
    ),
    CommunicationOperationIssue.copyFailed => i18n.t(
      'toolbox.crypto.secure_communication.status.copy_failed',
    ),
    CommunicationOperationIssue.copyIndeterminate => i18n.t(
      'toolbox.crypto.secure_communication.status.copy_indeterminate',
    ),
    CommunicationOperationIssue.clipboardCapacity => i18n.t(
      'toolbox.crypto.secure_communication.status.clipboard_capacity',
    ),
    CommunicationOperationIssue.handoffExpired => i18n.t(
      'toolbox.crypto.secure_communication.status.handoff_expired',
    ),
    CommunicationOperationIssue.epochUpdatePending => i18n.t(
      'toolbox.crypto.secure_communication.status.epoch_update_pending',
    ),
    _ => throw StateError('Unmapped operation issue: $error'),
  };
}

String _communicationOperationError(Object error, {required AppI18n i18n}) {
  if (error is AttachmentCapacityReached) {
    return i18n.t('toolbox.crypto.secure_communication.attachment_panel.full');
  }
  if (error is AttachmentStillActive) {
    return i18n.t(
      'toolbox.crypto.secure_communication.attachment_panel.still_active',
    );
  }
  if (error is AttachmentExportVerificationFailed) {
    return i18n.t(
      'toolbox.crypto.secure_communication.attachment_panel.verify_failed',
    );
  }
  if (error is DocumentSourceFailure) {
    return i18n.t(documentSourceFailureTextKey(error));
  }
  if (error is PublicReturnSendAlreadyRecorded) {
    return i18n.t(
      'toolbox.crypto.secure_communication.status.return_send_recorded',
    );
  }
  if (error is PublicCardInvitationPending) {
    return i18n.t(
      'toolbox.crypto.secure_communication.status.return_invitation_pending',
    );
  }
  if (error is CommunicationLanException) {
    return switch (error.code) {
      12 => i18n.t(
        'toolbox.crypto.secure_communication.status.${switch (error.reason) {
          CommunicationLanFailureReason.unsupportedPlatform => 'platform_unsupported',
          CommunicationLanFailureReason.addressTooLong => 'lan_address_too_long',
          _ => 'lan_not_ready',
        }}',
      ),
      2 || 4 => i18n.t(
        'toolbox.crypto.secure_communication.status.lan_invalid_input',
      ),
      13 => i18n.t('toolbox.crypto.secure_communication.status.lan_busy'),
      14 => i18n.t('toolbox.crypto.secure_communication.status.lan_empty'),
      18 => i18n.t(
        'toolbox.crypto.secure_communication.status.connection_expired',
      ),
      _ => i18n.t('toolbox.crypto.secure_communication.status.lan_unconfirmed'),
    };
  }
  if (error is FormatException) {
    return i18n.t('toolbox.crypto.secure_communication.status.invalid_format');
  }
  if (error is CommunicationOperationIssue) {
    return _operationIssue(error, i18n);
  }
  if (error is SecureCommunicationArtifactSaveFailure) {
    return error == SecureCommunicationArtifactSaveFailure.cancelled
        ? i18n.t('toolbox.crypto.secure_communication.status.export_cancelled')
        : i18n.t(
            'toolbox.crypto.secure_communication.status.export_indeterminate',
          );
  }
  if (error is SecureCommunicationDurableJobTimeout) {
    return i18n.t('toolbox.crypto.secure_communication.status.command_timeout');
  }
  final code = switch (error) {
    SecureCommunicationNativeException e => e.code,
    SecureCommunicationDurableJobFailure e => e.errorCode,
    _ => null,
  };
  if (error is SecureCommunicationDurableJobFailure && error.requiresRecovery) {
    return i18n.t(
      'toolbox.crypto.secure_communication.status.command_may_be_committed',
    );
  }
  return switch (code) {
    7 => i18n.t('toolbox.crypto.secure_communication.status.key_mismatch'),
    13 => i18n.t('toolbox.crypto.secure_communication.status.state_conflict'),
    14 => i18n.t('toolbox.crypto.secure_communication.status.record_not_found'),
    15 ||
    16 ||
    17 => i18n.t('toolbox.crypto.secure_communication.status.storage_recovery'),
    18 => i18n.t('toolbox.crypto.secure_communication.status.object_expired'),
    19 => i18n.t('toolbox.crypto.secure_communication.status.replay_rejected'),
    _ when error is TimeoutException => i18n.t(
      'toolbox.crypto.secure_communication.status.timeout_unconfirmed',
    ),
    _ => i18n.t(
      'toolbox.crypto.secure_communication.status.operation_incomplete',
    ),
  };
}

String communicationOperationSuccess(
  CommunicationOperationCompletion result, {
  required AppI18n i18n,
}) {
  return switch (result) {
    CommunicationOperationCompletion.completed => i18n.t(
      'toolbox.crypto.secure_communication.status.completed',
    ),
    CommunicationOperationCompletion.generated => i18n.t(
      'toolbox.crypto.secure_communication.status.generated',
    ),
    CommunicationOperationCompletion.exported => i18n.t(
      'toolbox.crypto.secure_communication.status.exported',
    ),
    CommunicationOperationCompletion.copied => i18n.t(
      'toolbox.crypto.secure_communication.status.copied',
    ),
    CommunicationOperationCompletion.returned => i18n.t(
      'toolbox.crypto.secure_communication.status.returned',
    ),
    CommunicationOperationCompletion.transportQueued => i18n.t(
      'toolbox.crypto.secure_communication.status.transport_queued',
    ),
  };
}
