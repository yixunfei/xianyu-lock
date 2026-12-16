import 'dart:typed_data';

import 'identity_use_cases.dart';
import '../domain/online_card_service.dart';
import 'public_contact_card_ingress.dart';

/// Only signed public card bytes and routing metadata cross the native port.
/// One-time package private keys and the authenticated ledger remain native.
final class DurablePublicContactCard {
  DurablePublicContactCard({
    required Uint8List cardId,
    required Uint8List signedBytes,
    required this.createdAtSlot,
    required this.expiresAtSlot,
    required this.generation,
    required this.checkpointGeneration,
    required List<DurablePublicContactCardEntry> entries,
    this.service,
    this.receiverToken,
  }) : _cardId = Uint8List.fromList(cardId),
       _signedBytes = Uint8List.fromList(signedBytes),
       entries = List.unmodifiable(entries) {
    if (cardId.length != 16 ||
        cardId.every((value) => value == 0) ||
        signedBytes.isEmpty ||
        signedBytes.length > 128 * 1024 ||
        createdAtSlot < 0 ||
        expiresAtSlot <= createdAtSlot ||
        generation < 1 ||
        checkpointGeneration < 1 ||
        entries.isEmpty ||
        entries.length > 8) {
      throw ArgumentError('Invalid native public card.');
    }
    final identifiers = <String>{};
    final references = <String>{};
    final routes = <String>{};
    for (final entry in entries) {
      final binding = entry.binding;
      if (binding.createdAtSlot != createdAtSlot ||
          binding.expiresAtSlot != expiresAtSlot ||
          !identifiers.add(binding.entryId.join(',')) ||
          !references.add(binding.keyPackageReference.join(',')) ||
          !routes.add(binding.routeTag.join(','))) {
        throw ArgumentError(
          'Public card entries must have unique exact bindings.',
        );
      }
    }
  }

  final OnlineCardService? service;
  final String? receiverToken;
  final Uint8List _cardId;
  final Uint8List _signedBytes;
  final int createdAtSlot;
  final int expiresAtSlot;
  final int generation;
  final int checkpointGeneration;
  final List<DurablePublicContactCardEntry> entries;
  Uint8List get cardId => Uint8List.fromList(_cardId);
  Uint8List get signedBytes => Uint8List.fromList(_signedBytes);
  int get availableEntries =>
      entries.where((entry) => entry.reason == null).length;
}

final class DurablePublicContactCardEntry {
  const DurablePublicContactCardEntry({
    required this.binding,
    required this.reason,
  });
  final PublicContactCardIngressEntry binding;
  final PublicContactCardBurnReason? reason;
  bool get available => reason == null;
}

final class DurablePublicContactCardReservation {
  const DurablePublicContactCardReservation({
    required this.card,
    required this.result,
  });
  final DurablePublicContactCard card;
  final PublicContactCardReservationResult result;
}

abstract interface class PublicContactCardCatalogGateway {
  Future<DurablePublicContactCard?> read();
  Future<DurablePublicContactCard> publish({
    required int currentSlot,
    required int expiresAtSlot,
    int entryCount = 4,
    bool rotate = false,
    OnlineCardService? service,
  });
  Future<DurablePublicContactCardReservation> reserve({
    required Uint8List cardId,
    required Uint8List entryId,
    required int currentSlot,
  });
  Future<DurablePublicContactCard> reject({
    required Uint8List cardId,
    required Uint8List entryId,
    required PublicContactCardBurnReason reason,
  });
}

typedef PublicContactCardCatalogFactory =
    PublicContactCardCatalogGateway Function({
      required CommunicationIdentityHandle identity,
      required String databasePath,
    });
