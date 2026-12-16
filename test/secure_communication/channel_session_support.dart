import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/inbox_store.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/inbox_command_port.dart';

import 'inbox_support.dart';

import 'package:http/http.dart' as http;
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_rate_limiter.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_file_transport.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_mailbox_settings.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';

SecureCommunicationArtifact channelArtifact({String kind = 'message'}) =>
    SecureCommunicationArtifact(
      kind: kind,
      generation: Uint8List.fromList(List.filled(16, 7)),
      senderRole: 1,
      slot: 12,
      bytes: Uint8List.fromList([1, 4, 9, 16]),
    );

const channelMailboxSelection = SecureTransportSelection(
  kind: SecureTransportKind.mailbox,
  explicitUserChoice: true,
);
const channelFileSelection = SecureTransportSelection(
  kind: SecureTransportKind.airGap,
  explicitUserChoice: true,
);

final class ChannelMailboxClient extends http.BaseClient {
  Uint8List? stored;
  int gets = 0;
  int puts = 0;
  int deletes = 0;
  int handshakes = 0;
  Completer<void>? holdStatus;
  Completer<void>? holdRead;
  bool readCancelled = false;
  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    if (request.url.path == '/v1/status') {
      handshakes++;
      await holdStatus?.future;
      return http.StreamedResponse(
        const Stream.empty(),
        204,
        headers: {
          'cache-control': 'no-store',
          'x-cvt-mailbox-protocol': '1',
          'x-cvt-mailbox-max-object-bytes': '786432',
        },
      );
    }
    switch (request.method) {
      case 'PUT':
        puts++;
        stored = await request.finalize().toBytes();
        return http.StreamedResponse(const Stream.empty(), 201);
      case 'GET':
        gets++;
        if (holdRead != null) {
          await Future.any([
            holdRead!.future,
            (request as http.Abortable).abortTrigger!.then((_) {
              readCancelled = true;
              throw http.RequestAbortedException();
            }),
          ]);
        }
        return http.StreamedResponse(
          Stream.value(stored ?? []),
          stored == null ? 404 : 200,
          headers: {
            'content-type': 'application/octet-stream',
            'content-length': '${stored?.length ?? 0}',
          },
        );
      case 'DELETE':
        deletes++;
        stored = null;
        return http.StreamedResponse(const Stream.empty(), 204);
      default:
        throw StateError('Unexpected test request.');
    }
  }
}

SecureCommunicationMailboxSettings channelSettings({
  SecureCommunicationArtifact? artifact,
  int? objectBytes,
}) => SecureCommunicationMailboxSettings(
  capability: BlindMailboxCapability(
    endpoint: Uri.parse('https://mailbox.example/v1/objects'),
    routeTag: Uint8List.fromList(List.filled(16, 8)),
    bucketBytes: objectBytes ?? (artifact ?? channelArtifact()).encode().length,
  ),
  certificatePem: Uint8List.fromList([1]),
);

SecureCommunicationChannelSession channelSession({
  ChannelMailboxClient? client,
  Future<void> Function()? revalidate,
  Future<void> Function(SecureCommunicationArtifact)? receive,
  bool Function()? isCurrent,
  SecureCommunicationSendRecordStore? sendRecordStore,
  SecureCommunicationInboxStore? inbox,
  SecureCommunicationInboxStore? publicInbox,
  SecureCommunicationInboxCommandPort? inboxCommands,
  Future<void> Function(SecureCommunicationArtifact)? prepareDurableReceive,
  PublicContactCardRateLimiter? publicCardRateLimiter,
}) => SecureCommunicationChannelSession.withMailboxVerifier(
  revalidate: revalidate ?? () async {},
  receive: receive ?? (_) async {},
  isCurrent: isCurrent ?? () => true,
  sendRecordStore: sendRecordStore,
  inboxStore: inbox ?? inboxStore(),
  publicReceptionStore: publicInbox ?? inboxStore(),
  inboxCommands: inboxCommands ?? InboxCommandsFixture(onReceive: receive),
  prepareDurableReceive: prepareDurableReceive,
  publicCardRateLimiter: publicCardRateLimiter,
  mailboxVerifier: (_) => BlindMailboxDeploymentVerifier.withClient(
    client ?? ChannelMailboxClient(),
  ),
);

final class WaitingChannelFile implements SecureFileDeliveryTarget {
  final started = Completer<void>();
  final stopped = Completer<void>();
  int writes = 0;
  int cancels = 0;
  @override
  Future<void> writeExact(
    Uint8List bytes,
    String id, {
    required void Function(int) onProgress,
  }) async {
    writes++;
    onProgress(1);
    started.complete();
    await stopped.future;
  }

  @override
  Future<void> cancelWrite(String id) async {
    cancels++;
    if (!stopped.isCompleted) stopped.complete();
  }
}
