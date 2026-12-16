import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../../../services/crypto_native/native_background_call.dart';

import '../../application/identity_use_cases.dart';
import '../../domain/online_card_service.dart';
import '../../application/public_contact_card_catalog.dart';
import '../../application/public_contact_card_ingress.dart';
import 'secure_communication_native_models.dart';
import 'secure_communication_public_card_codec.dart';
import 'secure_communication_native_public_card_bindings.dart';

const _capacity = 256 * 1024;

/// Native calls execute in Rust, with a single outstanding operation per
/// catalog. A caller timeout does not release ownership of unfinished I/O.
final class NativePublicContactCardCatalog
    implements PublicContactCardCatalogGateway {
  NativePublicContactCardCatalog({
    required CommunicationIdentityHandle identity,
    required this.databasePath,
  }) : _identity = identity is NativeCommunicationIdentityHandle
           ? identity
           : throw ArgumentError(
               'Public cards require a native durable identity.',
             ) {
    if (databasePath.isEmpty ||
        databasePath.contains('\u0000') ||
        utf8.encode(databasePath).length > 4096) {
      throw ArgumentError.value(databasePath, 'databasePath');
    }
  }

  final String databasePath;
  final NativeCommunicationIdentityHandle _identity;
  bool _busy = false;

  @override
  Future<DurablePublicContactCard?> read() async => (await _execute(2)).card;

  @override
  Future<DurablePublicContactCard> publish({
    required int currentSlot,
    required int expiresAtSlot,
    int entryCount = 4,
    bool rotate = false,
    OnlineCardService? service,
  }) async {
    if (service == null ||
        entryCount < 1 ||
        entryCount > 8 ||
        currentSlot < 0 ||
        expiresAtSlot <= currentSlot) {
      throw ArgumentError('Invalid public card validity or entry count.');
    }
    return (await _execute(
          rotate ? 5 : 1,
          currentSlot: currentSlot,
          expiresSlot: expiresAtSlot,
          entryCount: entryCount,
          service: service,
        )).card ??
        (throw StateError('Native publication returned no card.'));
  }

  @override
  Future<DurablePublicContactCardReservation> reserve({
    required Uint8List cardId,
    required Uint8List entryId,
    required int currentSlot,
  }) async {
    final result = await _execute(
      3,
      cardId: cardId,
      entryId: entryId,
      currentSlot: currentSlot,
    );
    return DurablePublicContactCardReservation(
      card:
          result.card ??
          (throw StateError('Native reservation returned no card.')),
      result: switch (result.reservation) {
        1 => PublicContactCardReservationResult.reserved,
        2 => PublicContactCardReservationResult.alreadyBurned,
        3 => PublicContactCardReservationResult.capacityExhausted,
        _ => throw StateError('Invalid native reservation result.'),
      },
    );
  }

  @override
  Future<DurablePublicContactCard> reject({
    required Uint8List cardId,
    required Uint8List entryId,
    required PublicContactCardBurnReason reason,
  }) async {
    if (reason == PublicContactCardBurnReason.reserved ||
        reason == PublicContactCardBurnReason.accepted) {
      throw ArgumentError('Acceptance must share the native MLS transaction.');
    }
    return (await _execute(
          4,
          cardId: cardId,
          entryId: entryId,
          reason: reason.index + 1,
        )).card ??
        (throw StateError('Native rejection returned no card.'));
  }

  Future<_Result> _execute(
    int operation, {
    int currentSlot = 0,
    int expiresSlot = 0,
    int entryCount = 0,
    int reason = 0,
    Uint8List? cardId,
    Uint8List? entryId,
    OnlineCardService? service,
  }) async {
    if (_busy) throw StateError('Public card I/O is still active.');
    if (cardId != null && cardId.length != 16 ||
        entryId != null && entryId.length != 16 ||
        currentSlot < 0) {
      throw ArgumentError('Invalid public card binding.');
    }
    final input = _Input(
      _identity.nativeReference.handleForNativePlatformUse,
      databasePath,
      operation,
      currentSlot,
      expiresSlot,
      entryCount,
      reason,
      cardId == null ? Uint8List(16) : Uint8List.fromList(cardId),
      entryId == null ? Uint8List(16) : Uint8List.fromList(entryId),
      service == null ? null : encodeCardService(service),
    );
    _busy = true;
    try {
      return await _call(input);
    } finally {
      _busy = false;
    }
  }
}

final class _Input {
  const _Input(
    this.identity,
    this.path,
    this.operation,
    this.slot,
    this.expires,
    this.count,
    this.reason,
    this.cardId,
    this.entryId,
    this.service,
  );
  final int identity, operation, slot, expires, count, reason;
  final String path;
  final String? service;
  final Uint8List cardId, entryId;
}

final class _Result {
  const _Result(this.card, this.reservation);
  final DurablePublicContactCard? card;
  final int reservation;
}

Future<_Result> _call(_Input input) async {
  final request = calloc<CvtPublicCardRequest>();
  final result = calloc<CvtPublicCardResult>();
  final pathBytes = utf8.encode(input.path);
  final path = calloc<Uint8>(pathBytes.length);
  final output = calloc<Uint8>(_capacity);
  final serviceBytes = utf8.encode(input.service ?? "");
  final service = serviceBytes.isEmpty
      ? nullptr.cast<Uint8>()
      : calloc<Uint8>(serviceBytes.length);
  try {
    path.asTypedList(pathBytes.length).setAll(0, pathBytes);
    if (serviceBytes.isNotEmpty) {
      service.asTypedList(serviceBytes.length).setAll(0, serviceBytes);
    }
    final value = request.ref;
    value
      ..size = sizeOf<CvtPublicCardRequest>()
      ..version = 1
      ..service = service
      ..serviceLength = serviceBytes.length
      ..identity = input.identity
      ..operation = input.operation
      ..currentSlot = input.slot
      ..expiresSlot = input.expires
      ..entryCount = input.count
      ..reason = input.reason
      ..path = path
      ..pathLength = pathBytes.length
      ..output = output
      ..outputCapacity = _capacity;
    for (var index = 0; index < 16; index++) {
      value.cardId[index] = input.cardId[index];
      value.entryId[index] = input.entryId[index];
    }
    result.ref
      ..size = sizeOf<CvtPublicCardResult>()
      ..version = 1;
    final code = await runNativeBackgroundCall(
      (status) => cvtPublicCard(request, result, status),
    );
    if (code != 0) {
      throw SecureCommunicationNativeException(
        operation: 'public_card',
        code: code,
      );
    }
    final response = result.ref;
    if (response.outputLength <= 0 ||
        response.outputLength > _capacity ||
        response.reserved != 0) {
      throw StateError('Invalid public card native output.');
    }
    return _Result(
      decodeNativePublicCard(
        output.asTypedList(response.outputLength),
        response.generation,
      ),
      response.reservation,
    );
  } finally {
    output.asTypedList(_capacity).fillRange(0, _capacity, 0);
    if (serviceBytes.isNotEmpty) calloc.free(service);
    calloc.free(output);
    calloc.free(path);
    calloc.free(result);
    calloc.free(request);
  }
}
