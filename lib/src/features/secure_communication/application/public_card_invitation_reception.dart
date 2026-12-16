import 'communication_operation_result.dart';

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';

import '../domain/communication_artifact.dart';
import 'public_contact_card_catalog.dart';
import 'public_contact_card_ingress.dart';

abstract interface class PublicCardInvitationConnection
    implements PublicContactCardObjectPort {
  Future<void> close();
}

/// The online entry remains reserved for the same pairing; no object was
/// retained or deleted. A new explicit read may continue after revalidation.
final class PublicCardInvitationPending implements Exception {
  const PublicCardInvitationPending();
}

/// A single explicit public-entry read. Reservation is durable before network
/// I/O; an authenticated inbox owns the exact ciphertext before remote delete.
/// This only stages an encrypted invitation, never authenticates a stranger.
final class PublicCardInvitationReception {
  PublicCardInvitationReception({
    required this.catalog,
    required this.connect,
    required this.preparePairing,
    required this.retain,
    required this.revalidate,
    this.storageTimeout = const Duration(seconds: 15),
    this.networkTimeout = const Duration(seconds: 30),
  });

  final PublicContactCardCatalogGateway catalog;
  final Future<PublicCardInvitationConnection> Function(
    PublicContactCardIngressEntry,
  )
  connect;
  final Future<void> Function(
    DurablePublicContactCard,
    PublicContactCardIngressEntry,
  )
  preparePairing;
  final Future<void> Function(Uint8List) retain;
  final Future<void> Function() revalidate;
  final Duration storageTimeout, networkTimeout;
  PublicCardInvitationConnection? _connection;
  bool _started = false;
  bool _closed = false;

  Future<void> receive({
    required DurablePublicContactCard card,
    required PublicContactCardIngressEntry entry,
    required int currentSlot,
    bool resumeReserved = false,
    int Function()? readCurrentSlot,
  }) async {
    if (_started || _closed) throw StateError('Public entry read is consumed.');
    _started = true;
    try {
      await _check();
      final reservation = await _reservation(
        card,
        entry,
        currentSlot,
        resumeReserved,
      );
      await _check();
      final reserved = _validateReservation(card, entry, reservation);
      await preparePairing(reservation.card, reserved).timeout(storageTimeout);
      await _check();
      _validateTime(reserved, readCurrentSlot?.call() ?? currentSlot);
      await _open(reserved);
      final bytes = await _read(reservation.card, reserved);
      try {
        await _check();
        _validateTime(reserved, readCurrentSlot?.call() ?? currentSlot);
        try {
          final artifact = SecureCommunicationArtifact.decode(bytes);
          if (artifact.kind != 'invitation' ||
              artifact.senderRole != 1 ||
              !_same(artifact.generation, reserved.entryId)) {
            throw const FormatException('Public entry invitation mismatch.');
          }
        } on FormatException {
          await _reject(
            reservation.card,
            reserved,
            PublicContactCardBurnReason.malformed,
          );
          rethrow;
        }
        await retain(bytes).timeout(storageTimeout);
        await _check();
        await _delete(reserved);
      } finally {
        wipeSensitiveListBestEffort(bytes);
      }
    } finally {
      await close();
    }
  }

  Future<DurablePublicContactCardReservation> _reservation(
    DurablePublicContactCard card,
    PublicContactCardIngressEntry entry,
    int currentSlot,
    bool resumeReserved,
  ) async {
    _validateTime(entry, currentSlot);
    if (!resumeReserved) {
      return catalog
          .reserve(
            cardId: card.cardId,
            entryId: entry.entryId,
            currentSlot: currentSlot,
          )
          .timeout(storageTimeout);
    }
    // A caller must also recover and validate the original pairing in
    // preparePairing. Reading the native catalog never reserves a second time.
    final restored = await catalog.read().timeout(storageTimeout);
    if (card.service == null ||
        restored == null ||
        !_same(restored.signedBytes, card.signedBytes)) {
      throw StateError('The original online card cannot be resumed.');
    }
    return DurablePublicContactCardReservation(
      card: restored,
      result: PublicContactCardReservationResult.reserved,
    );
  }

  void _validateTime(PublicContactCardIngressEntry entry, int slot) {
    if (slot < entry.createdAtSlot || slot >= entry.expiresAtSlot) {
      throw CommunicationOperationIssue.publicEntryExpired;
    }
  }

  Future<void> _open(PublicContactCardIngressEntry entry) async {
    final pending = connect(entry).then((connection) async {
      if (_closed) {
        await connection.close();
        throw StateError('Public entry connection was abandoned.');
      }
      _connection = connection;
    });
    await pending.timeout(networkTimeout);
    await _check();
  }

  Future<Uint8List> _read(
    DurablePublicContactCard card,
    PublicContactCardIngressEntry entry,
  ) async {
    Uint8List? bytes;
    try {
      bytes = await _connection!
          .read(routeTag: entry.routeTag, maximumBytes: 256 * 1024)
          .timeout(networkTimeout);
    } on PublicCardInvitationPending {
      await _check();
      if (card.service != null) rethrow;
      await _reject(card, entry, PublicContactCardBurnReason.readFailed);
      rethrow;
    } on TimeoutException {
      await _check();
      if (card.service != null) throw const PublicCardInvitationPending();
      await _reject(card, entry, PublicContactCardBurnReason.readFailed);
      rethrow;
    } on Object {
      await _check();
      await _reject(card, entry, PublicContactCardBurnReason.readFailed);
      rethrow;
    }
    if (bytes == null || bytes.isEmpty || bytes.length > 256 * 1024) {
      final reason = bytes == null
          ? PublicContactCardBurnReason.notFound
          : PublicContactCardBurnReason.malformed;
      wipeSensitiveListBestEffort(bytes);
      await _reject(card, entry, reason);
      throw StateError('The public entry contains no valid invitation.');
    }
    return bytes;
  }

  PublicContactCardIngressEntry _validateReservation(
    DurablePublicContactCard original,
    PublicContactCardIngressEntry entry,
    DurablePublicContactCardReservation reservation,
  ) {
    final matches = reservation.card.entries
        .where((value) => _same(value.binding.entryId, entry.entryId))
        .toList();
    if (reservation.result != PublicContactCardReservationResult.reserved ||
        !_same(reservation.card.cardId, original.cardId) ||
        matches.length != 1 ||
        matches.single.reason != PublicContactCardBurnReason.reserved ||
        !_same(matches.single.binding.routeTag, entry.routeTag) ||
        !_same(
          matches.single.binding.keyPackageReference,
          entry.keyPackageReference,
        )) {
      throw StateError('Public entry reservation changed or was consumed.');
    }
    return matches.single.binding;
  }

  Future<void> _reject(
    DurablePublicContactCard card,
    PublicContactCardIngressEntry entry,
    PublicContactCardBurnReason reason,
  ) async {
    await _check();
    await catalog
        .reject(cardId: card.cardId, entryId: entry.entryId, reason: reason)
        .timeout(storageTimeout);
    await _check();
    await _delete(entry);
  }

  Future<void> _delete(PublicContactCardIngressEntry entry) async {
    try {
      await _connection
          ?.delete(routeTag: entry.routeTag)
          .timeout(networkTimeout);
    } on Object {
      // The local reservation/inbox is authoritative even if DELETE is lost.
    }
  }

  Future<void> _check() async {
    if (_closed) throw StateError('Public entry reception is closed.');
    await revalidate().timeout(storageTimeout);
    if (_closed) throw StateError('Public entry reception is closed.');
  }

  Future<void> close() async {
    _closed = true;
    final connection = _connection;
    _connection = null;
    await connection?.close().timeout(const Duration(seconds: 5));
  }

  static bool _same(List<int> a, List<int> b) =>
      base64Url.encode(a) == base64Url.encode(b);
}
