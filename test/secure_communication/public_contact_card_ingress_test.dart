import 'dart:typed_data';
import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_ingress.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerTestsPart1();
  _registerTestsPart2();
  _registerTestsPart3();
  _registerTestsPart4();
  _registerTestsPart5();
  _registerTestsPart6();
  _registerTestsPart7();
}

void _registerTestsPart1() {
  test(
    'provider read and transactional admission exceptions stay terminal',
    () async {
      final readPort = _ThrowingObjectPort();
      final readStore = MemoryPublicContactCardLifecycleStore();
      final readExecutor = PublicContactCardIngressExecutor(
        objectPort: readPort,
        lifecycleStore: readStore,
        authenticate: (bytes, entry) async => true,
        consume: (bytes, entry) async => true,
        lowWaterMark: 0,
      );
      final readOutcome = await readExecutor.process(_entry(), currentSlot: 2);
      expect(readOutcome.kind, PublicContactCardIngressOutcomeKind.readFailed);
      expect(readStore.isBurned(_entry().entryId), isTrue);
      expect(readPort.deleteCalls, 1);

      final entry = _entry(id: 3);
      final admission = _RecordingThrowingAdmission();
      final store = MemoryPublicContactCardLifecycleStore.forRegisteredCard(
        entryIds: <Uint8List>[entry.entryId],
      );
      store.registerEntryBindings(<PublicContactCardIngressEntry>[entry]);
      final executor = PublicContactCardIngressExecutor(
        objectPort: _FakeObjectPort(Uint8List.fromList(<int>[1])),
        lifecycleStore: store,
        authenticate: (bytes, value) async => true,
        consume: (bytes, value) async => false,
        lowWaterMark: 0,
        transactionalAdmission: admission,
        requireTransactionalAdmission: true,
        requireAtomicConsumption: true,
        requireExactBinding: true,
      );
      final outcome = await executor.process(entry, currentSlot: 2);
      expect(outcome.commitIndeterminate, isTrue);
      expect(store.isBurned(entry.entryId), isTrue);
      expect(admission.calls, 1);
    },
  );
  test('accepted ingress burns the entry, deletes the object, and rotates low water', () async {
    final port = _FakeObjectPort(Uint8List.fromList(<int>[1, 2, 3]));
    final store = MemoryPublicContactCardLifecycleStore();
    var rotations = 0;
    final executor = PublicContactCardIngressExecutor(
      objectPort: port,
      lifecycleStore: store,
      authenticate: (bytes, entry) async => bytes.length == 3,
      consume: (bytes, entry) async => true,
      lowWaterMark: 7,
      rotateCard: () async => rotations += 1,
    );

    final outcome = await executor.process(_entry(), currentSlot: 2);

    expect(outcome.kind, PublicContactCardIngressOutcomeKind.accepted);
    expect(outcome.deleteAttempted, isTrue);
    expect(outcome.deleteSucceeded, isTrue);
    expect(outcome.rotationRequested, isTrue);
    expect(port.deleteCalls, 1);
    expect(store.isBurned(_entry().entryId), isTrue);
    expect(rotations, 1);
  });
}

void _registerTestsPart2() {
  test(
    'authentication rejection burns the slot and never calls consume',
    () async {
      final port = _FakeObjectPort(Uint8List.fromList(<int>[4]));
      final store = MemoryPublicContactCardLifecycleStore();
      var consumeCalls = 0;
      final executor = PublicContactCardIngressExecutor(
        objectPort: port,
        lifecycleStore: store,
        authenticate: (bytes, entry) async => false,
        consume: (bytes, entry) async {
          consumeCalls += 1;
          return true;
        },
        lowWaterMark: 0,
      );

      final outcome = await executor.process(_entry(), currentSlot: 2);

      expect(
        outcome.kind,
        PublicContactCardIngressOutcomeKind.authenticationRejected,
      );
      expect(consumeCalls, 0);
      expect(port.deleteCalls, 1);
      expect(store.isBurned(_entry().entryId), isTrue);
    },
  );

  test(
    'not-found and expired slots are burned and delete remains best effort',
    () async {
      final port = _FakeObjectPort(null)..throwOnDelete = true;
      final store = MemoryPublicContactCardLifecycleStore();
      final executor = PublicContactCardIngressExecutor(
        objectPort: port,
        lifecycleStore: store,
        authenticate: (bytes, entry) async => true,
        consume: (bytes, entry) async => true,
        lowWaterMark: 0,
      );

      final missing = await executor.process(_entry(), currentSlot: 2);
      final expired = await executor.process(_entry(id: 9), currentSlot: 20);

      expect(missing.kind, PublicContactCardIngressOutcomeKind.notFound);
      expect(expired.kind, PublicContactCardIngressOutcomeKind.expired);
      expect(missing.deleteAttempted, isTrue);
      expect(missing.deleteSucceeded, isFalse);
      expect(port.deleteCalls, 2);
      expect(store.isBurned(_entry().entryId), isTrue);
      expect(store.isBurned(_entry(id: 9).entryId), isTrue);
    },
  );

  test('a burned entry cannot be retried through the object port', () async {
    final port = _FakeObjectPort(Uint8List.fromList(<int>[1]));
    final store = MemoryPublicContactCardLifecycleStore();
    final executor = PublicContactCardIngressExecutor(
      objectPort: port,
      lifecycleStore: store,
      authenticate: (bytes, entry) async => true,
      consume: (bytes, entry) async => true,
      lowWaterMark: 0,
    );

    await executor.process(_entry(), currentSlot: 2);
    final retry = await executor.process(_entry(), currentSlot: 2);

    expect(retry.kind, PublicContactCardIngressOutcomeKind.alreadyBurned);
    expect(port.readCalls, 1);
  });
}

void _registerTestsPart3() {
  test('reservation closes the concurrent read and consume window', () async {
    final port = _FakeObjectPort(Uint8List.fromList(<int>[7]));
    final store = MemoryPublicContactCardLifecycleStore(capacity: 2);
    final releaseConsume = Completer<void>();
    var consumeCalls = 0;
    final executor = PublicContactCardIngressExecutor(
      objectPort: port,
      lifecycleStore: store,
      authenticate: (bytes, entry) async => true,
      consume: (bytes, entry) async {
        consumeCalls += 1;
        await releaseConsume.future;
        return true;
      },
      lowWaterMark: 0,
    );

    final first = executor.process(_entry(), currentSlot: 2);
    // The first call has synchronously reserved the entry before its first
    // await, so a second caller must never reach the object provider.
    final second = await executor.process(_entry(), currentSlot: 2);
    expect(second.kind, PublicContactCardIngressOutcomeKind.alreadyBurned);
    expect(port.readCalls, 1);
    // The first read completes on the next microtask after the second call's
    // synchronous reservation check.
    await Future<void>.delayed(Duration.zero);
    expect(consumeCalls, 1);
    releaseConsume.complete();
    final firstOutcome = await first;
    expect(firstOutcome.kind, PublicContactCardIngressOutcomeKind.accepted);
  });

  test(
    'configured capacity reports exhaustion without reading a new route',
    () async {
      final port = _FakeObjectPort(Uint8List.fromList(<int>[1]));
      final store = MemoryPublicContactCardLifecycleStore(capacity: 1);
      final executor = PublicContactCardIngressExecutor(
        objectPort: port,
        lifecycleStore: store,
        authenticate: (bytes, entry) async => true,
        consume: (bytes, entry) async => true,
        lowWaterMark: 0,
      );

      await executor.process(_entry(), currentSlot: 2);
      final exhausted = await executor.process(_entry(id: 9), currentSlot: 2);

      expect(
        exhausted.kind,
        PublicContactCardIngressOutcomeKind.capacityExhausted,
      );
      expect(port.readCalls, 1);
      expect(store.activeEntryCount(), 0);
    },
  );

  test('burning an unknown entry does not consume a lifecycle slot', () {
    final store = MemoryPublicContactCardLifecycleStore(capacity: 2);
    final unknown = Uint8List.fromList(List<int>.filled(16, 9));

    store.burn(unknown, PublicContactCardBurnReason.readFailed);

    expect(store.activeEntryCount(), 2);
    expect(store.isBurned(unknown), isFalse);
    expect(store.acceptedEntryCount, 0);
  });
}

void _registerTestsPart4() {
  test(
    'registered-card mode rejects unknown ids before touching the provider',
    () async {
      final registered = _entry(id: 1).entryId;
      final unknown = _entry(id: 9);
      final store = MemoryPublicContactCardLifecycleStore.forRegisteredCard(
        entryIds: <Uint8List>[registered],
      );
      final port = _FakeObjectPort(Uint8List.fromList(<int>[1]));
      final executor = PublicContactCardIngressExecutor(
        objectPort: port,
        lifecycleStore: store,
        authenticate: (bytes, entry) async => true,
        consume: (bytes, entry) async => true,
        lowWaterMark: 0,
      );

      final outcome = await executor.process(unknown, currentSlot: 2);

      expect(outcome.kind, PublicContactCardIngressOutcomeKind.unknownEntry);
      expect(outcome.deleteAttempted, isFalse);
      expect(port.readCalls, 0);
      expect(store.activeEntryCount(), 1);
    },
  );

  test(
    'registered-card mode requires reservation before terminal refinement',
    () {
      final entry = _entry();
      final store = MemoryPublicContactCardLifecycleStore.forRegisteredCard(
        entryIds: <Uint8List>[entry.entryId],
      );

      store.markAccepted(entry.entryId);
      store.burn(entry.entryId, PublicContactCardBurnReason.readFailed);

      expect(store.isBurned(entry.entryId), isFalse);
      expect(store.acceptedEntryCount, 0);
      expect(
        store.reserve(entry.entryId),
        PublicContactCardReservationResult.reserved,
      );
      store.burn(entry.entryId, PublicContactCardBurnReason.readFailed);
      store.markAccepted(entry.entryId);
      expect(store.acceptedEntryCount, 0);
    },
  );

  test('entry validity starts at the signed creation slot', () async {
    final entry = _entry(createdAtSlot: 5);
    final port = _FakeObjectPort(Uint8List.fromList(<int>[1]));
    final store = MemoryPublicContactCardLifecycleStore();
    final executor = PublicContactCardIngressExecutor(
      objectPort: port,
      lifecycleStore: store,
      authenticate: (bytes, value) async => true,
      consume: (bytes, value) async => true,
      lowWaterMark: 0,
    );

    final outcome = await executor.process(entry, currentSlot: 4);

    expect(outcome.kind, PublicContactCardIngressOutcomeKind.expired);
    expect(port.readCalls, 0);
    expect(port.deleteCalls, 1);
    expect(store.isBurned(entry.entryId), isTrue);
  });
}

void _registerTestsPart5() {
  test(
    'registered binding rejects a substituted KeyPackage reference',
    () async {
      final registered = _entry(id: 1);
      final substituted = _entry(id: 1, keyPackageId: 99);
      final store = MemoryPublicContactCardLifecycleStore();
      store.registerEntryBindings(<PublicContactCardIngressEntry>[registered]);
      final port = _FakeObjectPort(Uint8List.fromList(<int>[1]));
      final executor = PublicContactCardIngressExecutor(
        objectPort: port,
        lifecycleStore: store,
        authenticate: (bytes, value) async => true,
        consume: (bytes, value) async => true,
        lowWaterMark: 0,
      );

      final outcome = await executor.process(substituted, currentSlot: 2);

      expect(
        outcome.kind,
        PublicContactCardIngressOutcomeKind.authenticationRejected,
      );
      expect(port.readCalls, 0);
      expect(store.activeEntryCount(), 1);
    },
  );

  test('accepted ingress requires the exact atomic binding', () async {
    final entry = _entry();
    final store = MemoryPublicContactCardLifecycleStore();
    store.registerEntryBindings(<PublicContactCardIngressEntry>[entry]);
    final port = _FakeObjectPort(Uint8List.fromList(<int>[1]));
    final executor = PublicContactCardIngressExecutor(
      objectPort: port,
      lifecycleStore: store,
      authenticate: (bytes, value) async => true,
      consume: (bytes, value) async => true,
      lowWaterMark: 0,
    );

    final outcome = await executor.process(entry, currentSlot: 2);

    expect(outcome.kind, PublicContactCardIngressOutcomeKind.accepted);
    expect(store.acceptedEntryCount, 1);
    expect(store.isBurned(entry.entryId), isTrue);
  });

  test(
    'id-only registration cannot admit an arbitrary KeyPackage reference',
    () async {
      final entry = _entry();
      final substituted = _entry(keyPackageId: 99);
      final store = MemoryPublicContactCardLifecycleStore.forRegisteredCard(
        entryIds: <Uint8List>[entry.entryId],
      );
      final port = _FakeObjectPort(Uint8List.fromList(<int>[1]));
      final executor = PublicContactCardIngressExecutor(
        objectPort: port,
        lifecycleStore: store,
        authenticate: (bytes, value) async => true,
        consume: (bytes, value) async => true,
        lowWaterMark: 0,
      );

      final outcome = await executor.process(substituted, currentSlot: 2);

      expect(
        outcome.kind,
        PublicContactCardIngressOutcomeKind.authenticationRejected,
      );
      expect(outcome.deleteAttempted, isFalse);
      expect(port.readCalls, 0);
      expect(store.activeEntryCount(), 1);
    },
  );
}

void _registerTestsPart6() {
  test('production factory rejects a non-atomic lifecycle store', () {
    final store = _LifecycleOnlyStore();

    expect(
      () => PublicContactCardIngressExecutor.production(
        objectPort: _FakeObjectPort(Uint8List.fromList(<int>[1])),
        lifecycleStore: store,
        authenticate: (bytes, entry) async => true,
        consume: (bytes, entry) async => true,
        lowWaterMark: 0,
      ),
      throwsArgumentError,
    );
  });

  test('production factory rejects an id-only binding registry', () {
    final entry = _entry();
    final store = MemoryPublicContactCardLifecycleStore.forRegisteredCard(
      entryIds: <Uint8List>[entry.entryId],
    );

    expect(
      () => PublicContactCardIngressExecutor.production(
        objectPort: _FakeObjectPort(Uint8List.fromList(<int>[1])),
        lifecycleStore: store,
        authenticate: (bytes, value) async => true,
        consume: (bytes, value) async => true,
        lowWaterMark: 0,
      ),
      throwsArgumentError,
    );
  });

  test(
    'production path commits the atomic binding without legacy acceptance',
    () async {
      final entry = _entry();
      final store = _StrictAtomicStore(entry);
      final executor = PublicContactCardIngressExecutor.production(
        objectPort: _FakeObjectPort(Uint8List.fromList(<int>[1])),
        lifecycleStore: store,
        authenticate: (bytes, value) async => true,
        consume: (bytes, value) async => true,
        lowWaterMark: 0,
      );

      final outcome = await executor.process(entry, currentSlot: 2);

      expect(outcome.kind, PublicContactCardIngressOutcomeKind.accepted);
      expect(store.atomicConsumeCalls, 1);
      expect(store.legacyMarkAcceptedCalls, 0);
    },
  );

  test(
    'transactional production path delegates the one durable MLS admission',
    () async {
      final entry = _entry();
      final store = _StrictAtomicStore(entry);
      final coordinator = _RecordingSessionAdmission(
        PublicContactCardSessionAdmissionResult.committed,
      );
      final executor = PublicContactCardIngressExecutor.productionTransactional(
        objectPort: _FakeObjectPort(Uint8List.fromList(<int>[1])),
        lifecycleStore: store,
        authenticate: (bytes, value) async => true,
        admission: coordinator,
        lowWaterMark: 0,
      );

      final outcome = await executor.process(entry, currentSlot: 2);

      expect(outcome.kind, PublicContactCardIngressOutcomeKind.accepted);
      expect(outcome.commitIndeterminate, isFalse);
      expect(coordinator.calls, 1);
      // The coordinator owns the aggregate transition; the executor must not
      // invoke the legacy second-step atomic ledger method.
      expect(store.atomicConsumeCalls, 0);
      expect(store.legacyMarkAcceptedCalls, 0);
    },
  );
}

void _registerTestsPart7() {
  test(
    'an indeterminate session commit burns the route and forbids replay',
    () async {
      final entry = _entry();
      final store = _StrictAtomicStore(entry);
      final executor = PublicContactCardIngressExecutor.productionTransactional(
        objectPort: _FakeObjectPort(Uint8List.fromList(<int>[1])),
        lifecycleStore: store,
        authenticate: (bytes, value) async => true,
        admission: _RecordingSessionAdmission(
          PublicContactCardSessionAdmissionResult.indeterminate,
        ),
        lowWaterMark: 0,
      );

      final outcome = await executor.process(entry, currentSlot: 2);

      expect(
        outcome.kind,
        PublicContactCardIngressOutcomeKind.consumptionRejected,
      );
      expect(outcome.commitIndeterminate, isTrue);
      expect(store.isBurned(entry.entryId), isTrue);
    },
  );
}

PublicContactCardIngressEntry _entry({
  int id = 1,
  int? keyPackageId,
  int createdAtSlot = 0,
}) => PublicContactCardIngressEntry(
  entryId: Uint8List.fromList(List<int>.filled(16, id)),
  routeTag: Uint8List.fromList(List<int>.filled(16, id + 1)),
  keyPackageReference: Uint8List.fromList(
    List<int>.filled(32, keyPackageId ?? id + 2),
  ),
  createdAtSlot: createdAtSlot,
  expiresAtSlot: 10,
);

final class _ThrowingObjectPort implements PublicContactCardObjectPort {
  int deleteCalls = 0;

  @override
  Future<Uint8List?> read({
    required Uint8List routeTag,
    required int maximumBytes,
  }) async => throw StateError('read failed');

  @override
  Future<void> delete({required Uint8List routeTag}) async {
    deleteCalls += 1;
  }
}

final class _RecordingThrowingAdmission
    implements PublicContactCardSessionAdmission {
  int calls = 0;

  @override
  Future<PublicContactCardSessionAdmissionResult> admit({
    required Uint8List objectBytes,
    required PublicContactCardIngressEntry entry,
  }) async {
    calls += 1;
    throw StateError('commit visibility lost');
  }
}

final class _FakeObjectPort implements PublicContactCardObjectPort {
  _FakeObjectPort(this.value);

  final Uint8List? value;
  int readCalls = 0;
  int deleteCalls = 0;
  bool throwOnDelete = false;

  @override
  Future<Uint8List?> read({
    required Uint8List routeTag,
    required int maximumBytes,
  }) async {
    readCalls += 1;
    return value == null ? null : Uint8List.fromList(value!);
  }

  @override
  Future<void> delete({required Uint8List routeTag}) async {
    deleteCalls += 1;
    if (throwOnDelete) {
      throw StateError('delete failed');
    }
  }
}

final class _LifecycleOnlyStore implements PublicContactCardLifecycleStore {
  @override
  int get capacity => 1;

  bool burned = false;

  @override
  int activeEntryCount() => burned ? 0 : 1;

  @override
  bool isBurned(Uint8List entryId) => burned;

  @override
  void burn(Uint8List entryId, PublicContactCardBurnReason reason) {
    burned = true;
  }

  @override
  void markAccepted(Uint8List entryId) {
    burned = true;
  }

  @override
  PublicContactCardReservationResult reserve(Uint8List entryId) {
    if (burned) {
      return PublicContactCardReservationResult.alreadyBurned;
    }
    burned = true;
    return PublicContactCardReservationResult.reserved;
  }
}

final class _StrictAtomicStore
    implements
        PublicContactCardLifecycleStore,
        PublicContactCardBindingRegistration,
        PublicContactCardBindingReadiness,
        PublicContactCardAtomicConsumption {
  _StrictAtomicStore(PublicContactCardIngressEntry entry)
    : _entryId = entry.entryId,
      _keyPackageReference = entry.keyPackageReference;

  final Uint8List _entryId;
  final Uint8List _keyPackageReference;
  bool _burned = false;
  int atomicConsumeCalls = 0;
  int legacyMarkAcceptedCalls = 0;

  @override
  int get capacity => 1;

  @override
  bool get hasExactEntryBindings => true;

  @override
  int activeEntryCount() => _burned ? 0 : 1;

  @override
  bool isBurned(Uint8List entryId) => _burned;

  @override
  PublicContactCardReservationResult reserve(Uint8List entryId) {
    if (_burned) {
      return PublicContactCardReservationResult.alreadyBurned;
    }
    _burned = true;
    return PublicContactCardReservationResult.reserved;
  }

  @override
  void burn(Uint8List entryId, PublicContactCardBurnReason reason) {}

  @override
  void markAccepted(Uint8List entryId) {
    legacyMarkAcceptedCalls += 1;
  }

  @override
  void registerEntryBindings(Iterable<PublicContactCardIngressEntry> entries) {}

  @override
  bool containsEntry(Uint8List entryId) => _same(entryId, _entryId);

  @override
  bool matchesKeyPackageReference(
    Uint8List entryId,
    Uint8List keyPackageReference,
  ) =>
      containsEntry(entryId) &&
      _same(keyPackageReference, _keyPackageReference);

  @override
  bool consumeReserved(Uint8List entryId, Uint8List keyPackageReference) {
    if (!matchesKeyPackageReference(entryId, keyPackageReference)) {
      return false;
    }
    atomicConsumeCalls += 1;
    return true;
  }

  static bool _same(Uint8List left, Uint8List right) {
    if (left.length != right.length) {
      return false;
    }
    for (var index = 0; index < left.length; index += 1) {
      if (left[index] != right[index]) {
        return false;
      }
    }
    return true;
  }
}

final class _RecordingSessionAdmission
    implements PublicContactCardSessionAdmission {
  _RecordingSessionAdmission(this.result);

  final PublicContactCardSessionAdmissionResult result;
  int calls = 0;

  @override
  Future<PublicContactCardSessionAdmissionResult> admit({
    required Uint8List objectBytes,
    required PublicContactCardIngressEntry entry,
  }) async {
    calls += 1;
    return result;
  }
}
