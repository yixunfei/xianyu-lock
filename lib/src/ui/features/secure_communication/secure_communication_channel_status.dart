import '../../../i18n/app_i18n.dart';
import '../../../features/secure_communication/application/transport_ports.dart';
import '../../../features/secure_communication/domain/transport_capability_models.dart';
import '../../../features/secure_communication/infrastructure/transport/secure_mailbox_models.dart';
import '../../../services/secure_communication_send_record.dart';

String? communicationChannelSetupDetail(
  SecureTransportCapability capability, {
  required AppI18n i18n,
}) {
  if (!capability.structurallyValid ||
      capability.state != SecureCapabilityState.unavailable) {
    return null;
  }
  final expectedReason = switch (capability.kind) {
    SecureTransportKind.direct => 'direct_backend_not_selected',
    SecureTransportKind.relay => 'relay_backend_not_selected',
    SecureTransportKind.lan => 'lan_endpoint_not_selected',
    SecureTransportKind.ble => 'ble_backend_not_selected',
    SecureTransportKind.mailbox => 'mailbox_deployment_not_verified',
    SecureTransportKind.publicCarrier => 'public_carrier_not_selected',
    SecureTransportKind.airGap => 'file_target_not_selected',
    SecureTransportKind.automatic => '',
  };
  if (capability.reasonCode != 'channel_not_configured' &&
      capability.reasonCode != expectedReason) {
    return null;
  }
  return i18n.t(
    'toolbox.crypto.secure_communication.channel_status.setup_${capability.kind.name}',
  );
}

String? communicationChannelError(Object error, {required AppI18n i18n}) {
  if (error is SecureCommunicationDuplicateSendException) {
    return i18n.t(
      'toolbox.crypto.secure_communication.channel_status.this_ciphertext_already_has_a_send_record_check',
    );
  }
  if (error is SecureTransportCancelledException) {
    return i18n.t(
      'toolbox.crypto.secure_communication.channel_status.local_transfer_cancelled_remote_receipt_remains_possible',
    );
  }
  if (error is SecureTransportIndeterminateException) {
    return i18n.t(
      'toolbox.crypto.secure_communication.channel_status.transfer_or_cleanup_unconfirmed_retain_original_ciphertext_and',
    );
  }
  if (error is SecureTransportLengthMismatch) {
    return switch (error.kind) {
      SecureTransportKind.relay => i18n.t(
        'toolbox.crypto.secure_communication.channel_status.relay_length_mismatch',
      ),
      SecureTransportKind.mailbox => i18n.t(
        'toolbox.crypto.secure_communication.channel_status.mailbox_length_mismatch',
      ),
      _ => null,
    };
  }
  if (error is SecureMailboxException) {
    return switch (error.code) {
      SecureMailboxFailureCode.notFound => i18n.t(
        'toolbox.crypto.secure_communication.channel_status.mailbox_object_not_found',
      ),
      SecureMailboxFailureCode.cancelled => i18n.t(
        'toolbox.crypto.secure_communication.channel_status.mailbox_request_cancelled',
      ),
      SecureMailboxFailureCode.timeout => i18n.t(
        'toolbox.crypto.secure_communication.channel_status.mailbox_request_timed_out_outcome_unconfirmed',
      ),
      SecureMailboxFailureCode.unavailable => i18n.t(
        'toolbox.crypto.secure_communication.channel_status.mailbox_disconnected_or_verification_expired',
      ),
      SecureMailboxFailureCode.rejected when error.statusCode == 412 => i18n.t(
        'toolbox.crypto.secure_communication.channel_status.mailbox_route_already_contains_an_object_existing_object',
      ),
      _ => i18n.t(
        'toolbox.crypto.secure_communication.channel_status.mailbox_request_failed_check_configuration_object_length_and',
      ),
    };
  }
  return null;
}
