import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/online_card_service.dart';

import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_public_contact_card_ingress.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_catalog.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_ingress.dart';

void main() {
  _registerReservationTests();
  _registerAcceptanceTests();
  _registerTimeoutTests();
  _recoveryTests();
  _pendingRecoveryTest();
}

void _registerReservationTests() {
  test(
    'native reservation completes before remote GET and false 404 burns once',
    () async {
      final catalog = _Catalog()..reservationGate = Completer<void>();
      final objects = _Objects();
      final ingress = DurablePublicContactCardIngress(
        catalog: catalog,
        recoverOperations: () async =>
            throw StateError('Recovery not confirmed.'),
        objects: objects,
        admission: _Admission(),
      );
      final pending = ingress.process(
        card: catalog.card,
        entryId: _id(3),
        currentSlot: 2,
      );
      await Future<void>.delayed(Duration.zero);
      expect(objects.reads, 0);
      catalog.reservationGate!.complete();
      final result = await pending;
      expect(result.kind, PublicContactCardIngressOutcomeKind.notFound);
      expect(catalog.reason, PublicContactCardBurnReason.notFound);
      expect(objects.deletes, 1);
      final repeated = await ingress.process(
        card: catalog.card,
        entryId: _id(3),
        currentSlot: 2,
      );
      expect(repeated.kind, PublicContactCardIngressOutcomeKind.alreadyBurned);
      expect(objects.reads, 1);
    },
  );
}

void _registerAcceptanceTests() {
  test(
    'admission success without native aggregate acceptance remains uncertain',
    () async {
      final catalog = _Catalog();
      final objects = _Objects()..bytes = Uint8List.fromList([1, 2]);
      final ingress = DurablePublicContactCardIngress(
        catalog: catalog,
        recoverOperations: () async =>
            throw StateError('Recovery not confirmed.'),
        objects: objects,
        admission: _Admission(),
      );
      final result = await ingress.process(
        card: catalog.card,
        entryId: _id(3),
        currentSlot: 2,
      );
      expect(result.commitIndeterminate, isTrue);
      expect(catalog.reason, PublicContactCardBurnReason.reserved);
      expect(objects.deletes, 0);
    },
  );

  test(
    'committed native acceptance requires a newer checkpoint then deletes',
    () async {
      final catalog = _Catalog();
      final objects = _Objects()..bytes = Uint8List.fromList([1, 2]);
      final admission = _Admission()
        ..onAdmit = () {
          catalog.reason = PublicContactCardBurnReason.accepted;
          catalog.generation++;
        };
      final ingress = DurablePublicContactCardIngress(
        catalog: catalog,
        recoverOperations: () async =>
            throw StateError('Recovery not confirmed.'),
        objects: objects,
        admission: admission,
      );
      final result = await ingress.process(
        card: catalog.card,
        entryId: _id(3),
        currentSlot: 2,
      );
      expect(result.kind, PublicContactCardIngressOutcomeKind.accepted);
      expect(result.commitIndeterminate, isFalse);
      expect(objects.deletes, 1);
    },
  );
}

void _registerTimeoutTests() {
  test(
    'timed-out read retains ownership and cannot reopen the reserved route',
    () async {
      final catalog = _Catalog();
      final objects = _Objects()..readGate = Completer<Uint8List?>();
      final ingress = DurablePublicContactCardIngress(
        catalog: catalog,
        recoverOperations: () async =>
            throw StateError('Recovery not confirmed.'),
        objects: objects,
        admission: _Admission(),
        networkTimeout: const Duration(milliseconds: 10),
      );
      final result = await ingress.process(
        card: catalog.card,
        entryId: _id(3),
        currentSlot: 2,
      );
      expect(result.commitIndeterminate, isTrue);
      await expectLater(
        ingress.process(card: catalog.card, entryId: _id(3), currentSlot: 2),
        throwsStateError,
      );
      objects.readGate!.complete(null);
      await Future<void>.delayed(Duration.zero);
      final repeated = await ingress.process(
        card: catalog.card,
        entryId: _id(3),
        currentSlot: 2,
      );
      expect(repeated.kind, PublicContactCardIngressOutcomeKind.alreadyBurned);
      expect(objects.reads, 1);
      expect(objects.deletes, 0);
    },
  );
}

Uint8List _id(int byte, [int length = 16]) =>
    Uint8List.fromList(List.filled(length, byte));

final class _Catalog implements PublicContactCardCatalogGateway {
  int generation = 1;
  PublicContactCardBurnReason? reason;
  Completer<void>? reservationGate;
  DurablePublicContactCard get card => DurablePublicContactCard(
    cardId: _id(1),
    signedBytes: _id(2),
    createdAtSlot: 1,
    expiresAtSlot: 10,
    generation: 1,
    checkpointGeneration: generation,
    entries: [
      DurablePublicContactCardEntry(
        binding: PublicContactCardIngressEntry(
          entryId: _id(3),
          routeTag: _id(4),
          keyPackageReference: _id(5, 32),
          createdAtSlot: 1,
          expiresAtSlot: 10,
        ),
        reason: reason,
      ),
    ],
  );
  @override
  Future<DurablePublicContactCard?> read() async => card;
  @override
  Future<DurablePublicContactCard> publish({
    required int currentSlot,
    required int expiresAtSlot,
    int entryCount = 4,
    bool rotate = false,
    OnlineCardService? service,
  }) async => throw UnimplementedError();
  @override
  Future<DurablePublicContactCardReservation> reserve({
    required Uint8List cardId,
    required Uint8List entryId,
    required int currentSlot,
  }) async {
    if (reason != null) {
      return DurablePublicContactCardReservation(
        card: card,
        result: PublicContactCardReservationResult.alreadyBurned,
      );
    }
    await reservationGate?.future;
    reason = PublicContactCardBurnReason.reserved;
    generation++;
    return DurablePublicContactCardReservation(
      card: card,
      result: PublicContactCardReservationResult.reserved,
    );
  }

  @override
  Future<DurablePublicContactCard> reject({
    required Uint8List cardId,
    required Uint8List entryId,
    required PublicContactCardBurnReason reason,
  }) async {
    this.reason = reason;
    generation++;
    return card;
  }
}

final class _Objects implements PublicContactCardObjectPort {
  int reads = 0, deletes = 0;
  Uint8List? bytes;
  Completer<Uint8List?>? readGate;
  @override
  Future<Uint8List?> read({
    required Uint8List routeTag,
    required int maximumBytes,
  }) async {
    reads++;
    return readGate == null ? bytes : readGate!.future;
  }

  @override
  Future<void> delete({required Uint8List routeTag}) async {
    deletes++;
  }
}

final class _Admission implements PublicContactCardSessionAdmission {
  void Function()? onAdmit;
  @override
  Future<PublicContactCardSessionAdmissionResult> admit({
    required Uint8List objectBytes,
    required PublicContactCardIngressEntry entry,
  }) async {
    onAdmit?.call();
    return PublicContactCardSessionAdmissionResult.committed;
  }
}

void _recoveryTests() {
  test('hung reservation recovers without a late reply unlocking another operation', () async {
    final catalog = _Catalog()..reservationGate = Completer<void>();
    final old = catalog.reservationGate!;
    var recovered = 0;
    final objects = _Objects()..readGate = Completer<Uint8List?>();
    final ingress = DurablePublicContactCardIngress(
      catalog: catalog,
      objects: objects,
      admission: _Admission(),
      storageTimeout: const Duration(milliseconds: 20),
      networkTimeout: const Duration(seconds: 1),
      recoverOperations: () async {
        // The real owner must quiesce native work before resetting this boundary.
        recovered++;
        catalog.reservationGate = null;
      },
    );
    Future<PublicContactCardIngressOutcome> run() =>
        ingress.process(card: catalog.card, entryId: _id(3), currentSlot: 2);
    await expectLater(run(), throwsA(isA<TimeoutException>()));
    expect(ingress.recoveryRequired, isTrue);
    final second = run();
    await Future<void>.delayed(const Duration(milliseconds: 10));
    expect(recovered, 1);
    old.complete();
    await Future<void>.delayed(Duration.zero);
    await expectLater(run(), throwsStateError);
    objects.readGate!.complete(null);
    await second;
    expect(ingress.recoveryRequired, isFalse);
  }, timeout: const Timeout(Duration(seconds: 5)));

  test(
    'failed recovery is bounded and can be retried with confirmed cleanup',
    () async {
      final catalog = _Catalog();
      final objects = _Objects()..readGate = Completer<Uint8List?>();
      var recoveries = 0;
      final ingress = DurablePublicContactCardIngress(
        catalog: catalog,
        objects: objects,
        admission: _Admission(),
        storageTimeout: const Duration(milliseconds: 20),
        networkTimeout: const Duration(milliseconds: 20),
        recoverOperations: () async {
          if (++recoveries == 1) throw StateError('Not quiesced');
          objects.readGate = null;
        },
      );
      Future<PublicContactCardIngressOutcome> run() =>
          ingress.process(card: catalog.card, entryId: _id(3), currentSlot: 2);
      expect((await run()).commitIndeterminate, isTrue);
      await expectLater(run(), throwsStateError);
      expect(ingress.recoveryRequired, isTrue);
      expect(
        (await run()).kind,
        PublicContactCardIngressOutcomeKind.alreadyBurned,
      );
      expect(recoveries, 2);
      expect(objects.reads, 1);
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
}

void _pendingRecoveryTest() {
  test(
    'timed-out recovery is shared until quiescence is actually confirmed',
    () async {
      final catalog = _Catalog();
      final objects = _Objects()..readGate = Completer<Uint8List?>();
      final recovery = Completer<void>();
      var calls = 0;
      final ingress = DurablePublicContactCardIngress(
        catalog: catalog,
        objects: objects,
        admission: _Admission(),
        storageTimeout: const Duration(milliseconds: 20),
        networkTimeout: const Duration(milliseconds: 20),
        recoverOperations: () {
          calls++;
          return recovery.future;
        },
      );
      Future<PublicContactCardIngressOutcome> run() =>
          ingress.process(card: catalog.card, entryId: _id(3), currentSlot: 2);
      await run();
      await expectLater(run(), throwsA(isA<TimeoutException>()));
      objects.readGate!.complete(null);
      await Future<void>.delayed(Duration.zero);
      expect(ingress.recoveryRequired, isTrue);
      await expectLater(run(), throwsA(isA<TimeoutException>()));
      expect(calls, 1);
      recovery.complete();
      await Future<void>.delayed(Duration.zero);
      expect(
        (await run()).kind,
        PublicContactCardIngressOutcomeKind.alreadyBurned,
      );
      expect(calls, 1);
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
}
