import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_public_card_codec.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_card_invitation_dispatch.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_card_invitation_reception.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_catalog.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_ingress.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/inbox_record.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/online_card_service.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/online_card_client.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/online_return_transport.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_mailbox_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_task.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_native_send_record_store.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_native_inbox_store.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_recorded_send.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'online_bridge.dart';
import 'online_mailbox.dart';

const selection = SecureTransportSelection(
  kind: SecureTransportKind.mailbox,
  explicitUserChoice: true,
);
int slot() => DateTime.now().millisecondsSinceEpoch ~/ 60000;

Future<void> main(List<String> arguments) async {
  require(
    arguments.length == 1,
    'Expected private, fresh prepared run directory',
  );
  final bridge = OnlineBridge(Directory(arguments.single).absolute);
  final service = OnlineCardService.fromJson(
    jsonDecode(await bridge.file('service.json').readAsString())
        as Map<String, dynamic>,
  );
  final probe = OnlineCardClient(service);
  try {
    await probe.verifyService();
  } finally {
    await probe.close();
  }
  await bridge.run(2, 'online_publish');
  final card = await bridge.card();
  await bridge.file('public-card').writeAsBytes(card.signedBytes, flush: true);
  require(
    ascii.decode(card.signedBytes.sublist(0, 8)) == 'CVTONC01',
    'Wrong online card protocol',
  );
  require(
    !containsBytes(
      card.signedBytes,
      decodeNativeCardBase64(card.receiverToken),
    ),
    'Receiver token leaked into export',
  );
  await bridge.file('card-id').writeAsBytes(card.cardId, flush: true);
  await bridge
      .file('generation')
      .writeAsBytes(card.entries.single.binding.entryId, flush: true);
  final receiver = OnlineCardClient(service, receiverToken: card.receiverToken);
  try {
    await receiver.provision(card);
  } finally {
    await receiver.close();
  }
  await bridge.run(1, 'online_setup');
  await bridge.run(1, 'online_seal');
  final artifact = SecureCommunicationArtifact(
    kind: 'invitation',
    generation: card.entries.single.binding.entryId,
    senderRole: 1,
    slot: slot(),
    bytes: await bridge.file('1-return').readAsBytes(),
  );
  require(
    ascii.decode(artifact.bytes.sublist(0, 8)) == 'CVTORI01',
    'Return is not HPKE',
  );
  await dispatch(bridge, card, artifact);
  await receiveAndRecover(bridge, card, artifact);
  await bridge.run(1, 'online_admit');
  await bridge.run(2, 'online_admit');
  await messages(bridge, service);
  await tombstone(card, artifact);
  final files = await bridge.directory.list().toList();
  require(
    !files.any((file) => file.path.endsWith('key.dpapi')),
    'Unexpected independent unlock-key exchange',
  );
  await finish(bridge);
}

Future<void> finish(OnlineBridge bridge) async {
  final result = {
    'scope': 'Dart product services + genuine Windows ABI + Docker pinned TLS',
    'nativeProcessStages': bridge.stages,
    'signedOnlineCard': true,
    'hpkeReturn': true,
    'recordedSendBeforeUpload': true,
    'inboxBeforeRemoteDelete': true,
    'nativeSafetyWindows': 2,
    'welcomeAck': true,
    'bidirectionalMessages': 3,
    'forcedProcessExits': 1,
    'committedMessageRecoveredAfterKill': true,
    'exactCommandAndOutboxRecovery': true,
    'replayRejected': true,
    'remoteTombstone': true,
    'consumedNativeReturnRejected': true,
    'independentUnlockKey': false,
    'flutterWidgetCoverage': false,
    'humanSafetyComparison': false,
  };
  await bridge
      .file('result.json')
      .writeAsString(
        '${const JsonEncoder.withIndent('  ').convert(result)}\n',
        flush: true,
      );
  stdout.writeln(jsonEncode(result));
}

Future<void> dispatch(
  OnlineBridge bridge,
  DurablePublicContactCard card,
  SecureCommunicationArtifact artifact,
) async {
  final store = NativeSecureCommunicationSendRecordStore(
    bridge.file('1-send-store').path,
    catalog: BridgeCatalog(bridge, 1, 'send'),
  );
  final recorded = SecureCommunicationRecordedSend(store);
  final capsule = OpaqueDeliveryCapsule.ofEncodedArtifact(artifact);
  final entry = card.entries.single.binding;
  final adapter = OnlineReturnTransport(
    OnlineCardClient(card.service!),
    entry.routeTag,
    capsule,
  );
  final id = SecureCommunicationRecordedSend.newLogicalOperationId();
  try {
    await const PublicCardInvitationDispatch().send(
      entry: entry,
      artifact: artifact,
      configuredRoute: entry.routeTag,
      configuredBytes: capsule.byteLength,
      currentSlot: slot,
      revalidate: () async {},
      configure: () async {},
      sendRecorded: (_) async {
        await recorded.run(
          logicalOperationId: id,
          capsule: capsule,
          selection: selection,
          task: SecureCommunicationChannelTask(),
          isCurrent: () => true,
          dispatch: (bind, started) async {
            await bind(adapter.operationIdFor(capsule));
            final barrier = await store.read(id);
            require(
              barrier?.status == SecureCommunicationSendRecordStatus.pending &&
                  barrier?.transportOperationId != null,
              'No durable barrier before upload',
            );
            started();
            return adapter.sendExact(
              capsule: capsule,
              selection: selection,
              totalTimeout: const Duration(seconds: 10),
              idleTimeout: const Duration(seconds: 5),
            );
          },
        );
      },
    );
  } finally {
    await adapter.close();
  }
  final restored = (await store.list()).single;
  require(
    restored.status == SecureCommunicationSendRecordStatus.accepted &&
        !restored.canRetry,
    'Restart allowed invitation resend',
  );
  require(
    base64Url.encode(restored.capsule) == base64Url.encode(capsule.bytes),
    'Recovered send ciphertext changed',
  );
}

Future<void> receiveAndRecover(
  OnlineBridge bridge,
  DurablePublicContactCard card,
  SecureCommunicationArtifact artifact,
) async {
  final inbox = NativeSecureCommunicationInboxStore(
    bridge.file('2-inbox-store').path,
    catalog: BridgeCatalog(bridge, 2, 'inbox'),
  );
  final reception = PublicCardInvitationReception(
    catalog: BridgeCardCatalog(bridge),
    revalidate: () async {},
    preparePairing: (_, _) => bridge.run(2, 'online_setup'),
    connect: (_) async =>
        OnlineCardClient(card.service!, receiverToken: card.receiverToken),
    retain: (bytes) async {
      await inbox.write(SecureCommunicationInboxRecord.pending(bytes));
      require(
        base64Url.encode((await inbox.list()).single.capsule!) ==
            base64Url.encode(bytes),
        'Inbox not committed before DELETE',
      );
    },
  );
  await reception.receive(
    card: card,
    entry: card.entries.single.binding,
    currentSlot: slot(),
  );
  // Drop live reception; the next native process opens only authenticated inbox data.
  final pending = (await inbox.list()).single;
  final recovered = SecureCommunicationArtifact.decode(pending.capsule!);
  require(
    base64Url.encode(recovered.bytes) == base64Url.encode(artifact.bytes),
    'Recovered invitation differs',
  );
  await bridge.file('2-return').writeAsBytes(recovered.bytes, flush: true);
  final processing = pending.settle(SecureCommunicationInboxStatus.processing);
  await inbox.write(processing);
  await bridge.run(2, 'online_open');
  await inbox.write(
    processing.settle(SecureCommunicationInboxStatus.completed),
  );
  require(
    (await inbox.list()).single.capsule == null,
    'Completed inbox retained replayable invitation',
  );
}

Future<void> messages(OnlineBridge bridge, OnlineCardService service) async {
  final mailbox = OnlineFlowMailbox(bridge, service);
  await bridge.run(1, 'bootstrap');
  await mailbox.transfer(1, 'bootstrap');
  await bridge.run(2, 'join');
  await mailbox.transfer(2, 'join');
  await bridge.run(1, 'ack');
  await bridge.run(1, 'send');
  await bridge.run(1, 'recover_send');
  await bridge.run(1, 'outbox');
  await mailbox.transfer(1, 'send');
  await bridge.run(2, 'receive');
  await bridge.run(2, 'duplicate_receive');
  await bridge.run(2, 'send');
  await bridge.run(2, 'recover_send');
  await bridge.run(2, 'outbox');
  await mailbox.transfer(2, 'send');
  await bridge.run(1, 'receive');
  await bridge.run(1, 'duplicate_receive');
  await bridge.run(1, 'before_fault_snapshot');
  await bridge.run(1, 'crash_send_committed');
  await bridge.run(1, 'recover_killed_send');
  await bridge.run(1, 'recover_killed_send_again');
  await mailbox.transfer(1, 'recovered_killed_send');
  await bridge.run(2, 'receive_killed_send');
  await bridge.run(2, 'duplicate_receive_killed_send');
  await bridge.run(2, 'online_read');
  require(
    (await bridge.card()).entries.single.reason ==
        PublicContactCardBurnReason.accepted,
    'Public entry consumption did not commit with MLS join',
  );
  await bridge.run(2, 'online_reopen_rejected');
}

bool containsBytes(Uint8List bytes, Uint8List needle) {
  for (var start = 0; start <= bytes.length - needle.length; start++) {
    var same = true;
    for (var index = 0; same && index < needle.length; index++) {
      same = bytes[start + index] == needle[index];
    }
    if (same) return true;
  }
  return false;
}

Future<void> tombstone(
  DurablePublicContactCard card,
  SecureCommunicationArtifact artifact,
) async {
  final receiver = OnlineCardClient(
    card.service!,
    receiverToken: card.receiverToken,
  );
  final sender = OnlineCardClient(card.service!);
  try {
    await receiver.provision(card);
    try {
      await sender.put(
        card.entries.single.binding.routeTag,
        artifact.encode(),
        const Duration(seconds: 5),
      );
      throw StateError('Consumed online entry revived');
    } on SecureMailboxException catch (error) {
      require(error.statusCode == 410, 'Expected tombstone rejection');
    }
  } finally {
    await receiver.close();
    await sender.close();
  }
}
