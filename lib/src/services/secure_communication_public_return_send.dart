import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import '../features/secure_communication/application/public_contact_card_ingress.dart';
import '../features/secure_communication/application/transport_ports.dart';
import '../features/secure_communication/domain/communication_artifact.dart';
import '../features/secure_communication/domain/online_card_service.dart';
import '../features/secure_communication/domain/transport_capability_models.dart';
import '../features/secure_communication/infrastructure/transport/online_card_client.dart';
import '../features/secure_communication/infrastructure/transport/online_return_transport.dart';
import 'secure_communication_channel_session.dart';
import 'secure_communication_recorded_send.dart';
import 'secure_communication_send_record.dart';

enum PublicReturnSendRecoveryState {
  notSent,
  retryable,
  accepted,
  uncertain,
  cardMismatch,
  expired,
  exhausted,
}

final class PublicReturnSendAlreadyRecorded implements Exception {
  const PublicReturnSendAlreadyRecorded();
}

/// Restores only an explicitly failed send. The authenticated local logical ID
/// binds the full native-verified signed card, including its endpoint and pin.
/// Neither the ID nor this digest is a peer identity or a delivery receipt.
final class SecureCommunicationPublicReturnSend {
  SecureCommunicationPublicReturnSend(
    this.session, {
    this.createTransport = _create,
  });

  final SecureCommunicationChannelSession session;
  final OnlineReturnTransport Function(
    OnlineCardService,
    int,
    Uint8List,
    OpaqueDeliveryCapsule,
    Future<void> Function(),
  )
  createTransport;

  static OnlineReturnTransport _create(
    OnlineCardService service,
    int expiresAtSlot,
    Uint8List route,
    OpaqueDeliveryCapsule capsule,
    Future<void> Function() beforeSend,
  ) => OnlineReturnTransport(
    OnlineCardClient(service, expiresAtSlot: expiresAtSlot),
    route,
    capsule,
    beforeSend: beforeSend,
  );

  static String newLogicalOperationId(Uint8List signedCard) =>
      '${_cardPrefix(signedCard)}${SecureCommunicationRecordedSend.newLogicalOperationId()}';

  static String _cardPrefix(Uint8List card) {
    if (card.length < 8 ||
        card.length > 128 * 1024 ||
        ascii.decode(card.take(8).toList(), allowInvalid: true) != 'CVTONC01') {
      throw const FormatException(
        'A verified online contact card is required.',
      );
    }
    final digest = sha256.convert([
      ...utf8.encode('cvt.local/online-return-send/v1\u0000'),
      ...card,
    ]);
    return 'return-${base64Url.encode(digest.bytes).replaceAll('=', '')}-';
  }

  Future<SecureCommunicationSendRecord?> find(
    PublicContactCardIngressEntry entry,
  ) async {
    final records = await session.listSendRecords().timeout(
      const Duration(seconds: 5),
    );
    final matches = records.where((record) {
      final artifact = SecureCommunicationArtifact.decode(record.capsule);
      return artifact.kind == 'invitation' &&
          _same(artifact.generation, entry.entryId);
    }).toList();
    if (matches.length > 1) {
      throw StateError('Conflicting return send records.');
    }
    return matches.singleOrNull;
  }

  PublicReturnSendRecoveryState state({
    required SecureCommunicationSendRecord? record,
    required Uint8List signedCard,
    required PublicContactCardIngressEntry entry,
    required int currentSlot,
  }) {
    if (record == null) return PublicReturnSendRecoveryState.notSent;
    if (record.uncertain) return PublicReturnSendRecoveryState.uncertain;
    if (record.status == SecureCommunicationSendRecordStatus.accepted) {
      return PublicReturnSendRecoveryState.accepted;
    }
    final artifact = SecureCommunicationArtifact.decode(record.capsule);
    final prefix = _cardPrefix(signedCard);
    if (!record.logicalOperationId.startsWith(prefix) ||
        !RegExp(r'^send-[A-Za-z0-9_-]{32}$')
            .hasMatch(record.logicalOperationId.substring(prefix.length)) ||
        record.selection.kind != SecureTransportKind.mailbox ||
        !record.selection.explicitUserChoice ||
        artifact.kind != 'invitation' ||
        artifact.senderRole != 1 ||
        !_same(artifact.generation, entry.entryId) ||
        !_isSealedReturn(artifact.bytes) ||
        record.capsuleLength > 256 * 1024) {
      return PublicReturnSendRecoveryState.cardMismatch;
    }
    if (currentSlot < entry.createdAtSlot ||
        currentSlot >= entry.expiresAtSlot ||
        artifact.slot < entry.createdAtSlot ||
        artifact.slot > currentSlot) {
      return PublicReturnSendRecoveryState.expired;
    }
    return record.canRetry
        ? PublicReturnSendRecoveryState.retryable
        : PublicReturnSendRecoveryState.exhausted;
  }

  Future<void> retry({
    required SecureCommunicationSendRecord selected,
    required Uint8List signedCard,
    required OnlineCardService service,
    required PublicContactCardIngressEntry entry,
    required int Function() currentSlot,
    required Future<void> Function() revalidate,
  }) async {
    // The UI passes service/entry from one native-verified preview. Revalidate
    // that preview and original pairing across all asynchronous boundaries.
    Future<void> validate() async {
      await revalidate().timeout(const Duration(seconds: 5));
      final latest = await find(entry);
      await revalidate().timeout(const Duration(seconds: 5));
      if (latest == null ||
          latest.logicalOperationId != selected.logicalOperationId ||
          latest.attemptId != selected.attemptId ||
          !_same(latest.capsule, selected.capsule) ||
          state(
                record: latest,
                signedCard: signedCard,
                entry: entry,
                currentSlot: currentSlot(),
              ) !=
              PublicReturnSendRecoveryState.retryable) {
        throw StateError('The original return send is not retryable.');
      }
    }

    await validate();
    Future<void> validateContext() async {
      await revalidate().timeout(const Duration(seconds: 5));
      if (state(
            record: selected,
            signedCard: signedCard,
            entry: entry,
            currentSlot: currentSlot(),
          ) !=
          PublicReturnSendRecoveryState.retryable) {
        throw StateError('Return invitation context is no longer current.');
      }
    }

    final adapter = createTransport(
      service,
      entry.expiresAtSlot,
      entry.routeTag,
      OpaqueDeliveryCapsule(selected.capsule),
      validateContext,
    );
    try {
      await session.configureOnlineReturn(adapter);
      await validate();
      await session.resumeSend(
        selected.logicalOperationId,
        expectedAttemptId: selected.attemptId,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.mailbox,
          explicitUserChoice: true,
        ),
      );
      await revalidate().timeout(const Duration(seconds: 5));
    } finally {
      await adapter.close().timeout(const Duration(seconds: 5));
    }
  }

  static bool _isSealedReturn(Uint8List bytes) =>
      bytes.length >= 60 &&
      bytes.length <= 128 * 1024 &&
      ascii.decode(bytes.take(8).toList(), allowInvalid: true) == 'CVTORI01' &&
      ByteData.sublistView(bytes).getUint32(40, Endian.big) ==
          bytes.length - 44;

  static bool _same(List<int> a, List<int> b) =>
      base64Url.encode(a) == base64Url.encode(b);
}
