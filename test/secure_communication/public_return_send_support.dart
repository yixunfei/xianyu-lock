import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_ingress.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/online_card_service.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_public_return_send.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';

import 'channel_session_support.dart';
import 'send_record_support.dart';

Uint8List returnBytes(int count, int value) =>
    Uint8List.fromList(List.filled(count, value));
Uint8List returnCard([int suffix = 1]) => Uint8List.fromList([
  ...ascii.encode('CVTONC01'),
  ...returnBytes(64, suffix),
]);
PublicContactCardIngressEntry returnEntry({
  int created = 10,
  int expires = 20,
}) => PublicContactCardIngressEntry(
  entryId: returnBytes(16, 1),
  routeTag: returnBytes(16, 2),
  keyPackageReference: returnBytes(32, 3),
  createdAtSlot: created,
  expiresAtSlot: expires,
);
OnlineCardService returnService() => OnlineCardService(
  endpoint: 'https://example.test/public-card/v1',
  certificate:
      '-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n',
);
SecureCommunicationArtifact returnArtifact({int slot = 11}) {
  final wire = Uint8List.fromList([
    ...ascii.encode('CVTORI01'),
    ...returnBytes(52, 7),
  ]);
  ByteData.sublistView(wire).setUint32(40, 16, Endian.big);
  return SecureCommunicationArtifact(
    kind: 'invitation',
    generation: returnEntry().entryId,
    senderRole: 1,
    slot: slot,
    bytes: wire,
  );
}

Future<SecureCommunicationSendRecord> seedReturnRecord(
  InMemorySecureCommunicationSendRecordStore store, {
  SecureCommunicationSendRecordStatus status =
      SecureCommunicationSendRecordStatus.failed,
  Uint8List? raw,
  String? logicalId,
}) async {
  var record = recordFixture(
    logicalId:
        logicalId ??
        SecureCommunicationPublicReturnSend.newLogicalOperationId(returnCard()),
    capsule: OpaqueDeliveryCapsule(raw ?? returnArtifact().encode()),
    selection: channelMailboxSelection,
  );
  await store.write(record);
  if (status == SecureCommunicationSendRecordStatus.accepted) {
    record = record.bindTransport('original-operation');
    await store.write(record);
    record = record.settle(status, receipt: recordReceipt(record));
  } else if (status != SecureCommunicationSendRecordStatus.pending) {
    record = record.settle(status);
  }
  if (status != SecureCommunicationSendRecordStatus.pending) {
    await store.write(record);
  }
  return record;
}
