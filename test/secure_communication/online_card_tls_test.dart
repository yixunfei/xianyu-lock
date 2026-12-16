import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/secure_communication_public_return_send.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';

import 'channel_session_support.dart';
import 'public_return_send_support.dart';

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_card_invitation_reception.dart';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_catalog.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_ingress.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/online_card_service.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/online_card_client.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_mailbox_models.dart';

import 'loopback_tls.dart';

Uint8List _bytes(int count, int value) =>
    Uint8List.fromList(List.filled(count, value));

void main() {
  _sendRecoveryTest();
  test(
    'real TLS empty wait, reopen, late upload, private fetch and tombstone',
    () async {
      final service = await _launchService();
      final now = DateTime.now().millisecondsSinceEpoch ~/ 60000;
      final route = _bytes(16, 1);
      final token = base64Url.encode(_bytes(32, 2)).replaceAll('=', '');
      final card = DurablePublicContactCard(
        cardId: _bytes(16, 3),
        signedBytes: _bytes(64, 4),
        createdAtSlot: now,
        expiresAtSlot: now + 2,
        generation: 1,
        checkpointGeneration: 1,
        service: service,
        receiverToken: token,
        entries: [
          DurablePublicContactCardEntry(
            reason: null,
            binding: PublicContactCardIngressEntry(
              entryId: _bytes(16, 5),
              routeTag: route,
              keyPackageReference: _bytes(32, 6),
              createdAtSlot: now,
              expiresAtSlot: now + 2,
            ),
          ),
        ],
      );
      final receiver = OnlineCardClient(
        service,
        receiverToken: token,
        expiresAtSlot: now + 2,
      );
      final sender = OnlineCardClient(service, expiresAtSlot: now + 2);
      final stranger = OnlineCardClient(
        service,
        expiresAtSlot: now + 2,
        receiverToken: base64Url.encode(_bytes(32, 7)).replaceAll('=', ''),
      );
      addTearDown(receiver.close);
      addTearDown(sender.close);
      addTearDown(stranger.close);
      await receiver.verifyService();
      await receiver.provision(card);
      // No sender yet: the bounded wait must leave the remote entry usable.
      await expectLater(
        receiver.read(routeTag: route, maximumBytes: 4096),
        throwsA(isA<PublicCardInvitationPending>()),
      );
      await receiver.close();
      final resumed = OnlineCardClient(
        service,
        receiverToken: token,
        expiresAtSlot: now + 2,
      );
      addTearDown(resumed.close);
      final bytes = _bytes(4096, 8);
      await sender.put(route, bytes, const Duration(seconds: 3));
      await expectLater(
        stranger.read(routeTag: route, maximumBytes: 4096),
        throwsA(
          isA<SecureMailboxException>().having(
            (e) => e.statusCode,
            'status',
            403,
          ),
        ),
      );
      expect(await resumed.read(routeTag: route, maximumBytes: 4096), bytes);
      await resumed.delete(routeTag: route);
      await resumed.provision(card);
      await expectLater(
        sender.put(route, bytes, const Duration(seconds: 3)),
        throwsA(
          isA<SecureMailboxException>().having(
            (e) => e.statusCode,
            'status',
            410,
          ),
        ),
      );
      await expectLater(
        resumed.read(routeTag: route, maximumBytes: 4096),
        throwsA(
          isA<SecureMailboxException>().having(
            (e) => e.statusCode,
            'status',
            410,
          ),
        ),
      );
    },
    timeout: const Timeout(Duration(seconds: 45)),
  );
}

void _sendRecoveryTest() {
  test(
    'reopened failed send retries original bytes over real pinned TLS once',
    () async {
      final service = await _launchService();
      final now = DateTime.now().millisecondsSinceEpoch ~/ 60000;
      final entry = returnEntry(created: now, expires: now + 2);
      final token = base64Url.encode(_bytes(32, 3)).replaceAll('=', '');
      final receiver = OnlineCardClient(
        service,
        receiverToken: token,
        expiresAtSlot: now + 2,
      );
      addTearDown(receiver.close);
      await receiver.provision(
        DurablePublicContactCard(
          cardId: _bytes(16, 3),
          signedBytes: returnCard(),
          createdAtSlot: now,
          expiresAtSlot: now + 2,
          generation: 1,
          checkpointGeneration: 1,
          service: service,
          receiverToken: token,
          entries: [
            DurablePublicContactCardEntry(binding: entry, reason: null),
          ],
        ),
      );
      final store = InMemorySecureCommunicationSendRecordStore();
      final raw = returnArtifact(slot: now).encode();
      final selected = await seedReturnRecord(store, raw: raw);
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final recovery = SecureCommunicationPublicReturnSend(session);
      await recovery.retry(
        selected: selected,
        signedCard: returnCard(),
        service: service,
        entry: entry,
        currentSlot: () => now,
        revalidate: () async {},
      );
      expect(
        await receiver.read(routeTag: entry.routeTag, maximumBytes: 4096),
        raw,
      );
      final accepted = (await store.list()).single;
      expect(accepted.logicalOperationId, selected.logicalOperationId);
      expect(accepted.status, SecureCommunicationSendRecordStatus.accepted);
      expect(accepted.attemptNumber, 2);
      await receiver.delete(routeTag: entry.routeTag);
      final reopened = channelSession(sendRecordStore: store);
      addTearDown(reopened.dispose);
      await expectLater(
        SecureCommunicationPublicReturnSend(reopened).retry(
          selected: accepted,
          signedCard: returnCard(),
          service: service,
          entry: entry,
          currentSlot: () => now,
          revalidate: () async {},
        ),
        throwsStateError,
      );
      expect((await store.list()).single.attemptNumber, 2);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

Future<OnlineCardService> _launchService() async {
  final process = await Process.start('python', [
    '-u',
    'test/secure_communication/fixtures/online_card_service.py',
  ]);
  unawaited(process.stderr.drain<void>());
  addTearDown(() => _stop(process));
  final line = await process.stdout
      .transform(utf8.decoder)
      .transform(const LineSplitter())
      .first
      .timeout(const Duration(seconds: 8));
  final port = (jsonDecode(line) as Map<String, dynamic>)['port'];
  final certificate = await File('$loopbackTlsRoot/localhost_certificate.pem')
      .readAsString();
  final service = OnlineCardService(
    endpoint: 'https://localhost:$port/public-card/v1',
    certificate: certificate,
  );
  return service;
}

Future<void> _stop(Process process) async {
  await process.stdin.close();
  try {
    await process.exitCode.timeout(const Duration(seconds: 3));
  } on TimeoutException {
    process.kill();
    await process.exitCode.timeout(const Duration(seconds: 3));
  }
}
