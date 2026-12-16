import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/send_origin.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';

const recordSelection = SecureTransportSelection(
  kind: SecureTransportKind.mailbox,
  explicitUserChoice: true,
);

SecureCommunicationSendRecord recordFixture({
  String logicalId = 'logical-1',
  String attemptId = 'attempt-1',
  int attemptNumber = 1,
  int slot = 12,
  Uint8List? payload,
  OpaqueDeliveryCapsule? capsule,
  SecureCommunicationSendOrigin? origin,
  SecureTransportSelection selection = recordSelection,
}) {
  final updatedAt = DateTime.utc(2026, 9, 12);
  return SecureCommunicationSendRecord(
    logicalOperationId: logicalId,
    attemptId: attemptId,
    attemptNumber: attemptNumber,
    nativeOrigin: origin,
    selection: selection,
    capsule:
        capsule ??
        OpaqueDeliveryCapsule(
          SecureCommunicationArtifact(
            kind: 'message',
            generation: Uint8List.fromList(List.filled(16, 7)),
            senderRole: 1,
            slot: slot,
            bytes: payload ?? Uint8List.fromList([1, 4, 9, 16]),
          ).encode(),
        ),
    status: SecureCommunicationSendRecordStatus.pending,
    updatedAt: updatedAt,
    // The record constructor requires a complete attempt chain ending at the
    // record's own identity, exactly like `beginRetry` produces in production.
    attempts: [
      for (var number = 1; number <= attemptNumber; number++)
        SecureCommunicationSendAttempt(
          attemptId: number == attemptNumber ? attemptId : 'attempt-$number',
          attemptNumber: number,
          selection: selection,
          status: SecureCommunicationSendRecordStatus.pending,
          updatedAt: updatedAt,
        ),
    ],
  );
}

TransportDispatchReceipt recordReceipt(
  SecureCommunicationSendRecord record, {
  String? operationId,
}) => TransportDispatchReceipt(
  operationId: operationId ?? record.transportOperationId!,
  transport: record.selection.kind,
  accepted: true,
  capsuleDigest: record.capsuleDigest,
  capsuleLength: record.capsuleLength,
);
