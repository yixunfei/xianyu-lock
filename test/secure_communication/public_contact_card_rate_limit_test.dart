import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_ingress.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_rate_limiter.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerLimiterUnitTests();
  _registerExecutorGateTests();
  _registerProductionDefaultTests();
}

PublicContactCardRateLimitPolicy _policy(int attempts, {int minutes = 10}) =>
    PublicContactCardRateLimitPolicy(
      window: Duration(minutes: minutes),
      maximumAttempts: attempts,
    );

void _registerLimiterUnitTests() {
  test(
    'the N+1-th attempt inside one window is limited and consumes nothing',
    () {
      var now = DateTime.utc(2026, 10, 6, 12);
      final limiter = PublicContactCardRateLimiter(
        clock: () => now,
        policies: {PublicContactCardRateLimitOperation.reserve: _policy(3)},
      );

      for (var attempt = 0; attempt < 3; attempt += 1) {
        expect(
          limiter.check(PublicContactCardRateLimitOperation.reserve).limited,
          isFalse,
        );
      }
      final rejected = limiter.check(
        PublicContactCardRateLimitOperation.reserve,
      );
      expect(rejected.limited, isTrue);
      expect(rejected.retryAfter, const Duration(minutes: 10));
      // A limited check must not deepen the window usage.
      final stillRejected = limiter.check(
        PublicContactCardRateLimitOperation.reserve,
      );
      expect(stillRejected.limited, isTrue);
      expect(stillRejected.retryAfter, const Duration(minutes: 10));
    },
  );

  test('advancing the injected clock past the window resets the bucket', () {
    var now = DateTime.utc(2026, 10, 6, 12);
    final limiter = PublicContactCardRateLimiter(
      clock: () => now,
      policies: {PublicContactCardRateLimitOperation.pull: _policy(2)},
    );

    limiter.check(PublicContactCardRateLimitOperation.pull);
    limiter.check(PublicContactCardRateLimitOperation.pull);
    expect(
      limiter.check(PublicContactCardRateLimitOperation.pull).limited,
      isTrue,
    );

    now = now.add(const Duration(minutes: 10, seconds: 1));
    expect(
      limiter.check(PublicContactCardRateLimitOperation.pull).limited,
      isFalse,
    );
  });

  test('operation buckets are independent and operator keys are isolated', () {
    var now = DateTime.utc(2026, 10, 6, 12);
    final limiter = PublicContactCardRateLimiter(
      clock: () => now,
      policies: {
        PublicContactCardRateLimitOperation.reserve: _policy(1),
        PublicContactCardRateLimitOperation.pull: _policy(1),
      },
    );

    limiter.check(PublicContactCardRateLimitOperation.reserve);
    expect(
      limiter.check(PublicContactCardRateLimitOperation.reserve).limited,
      isTrue,
    );
    // A different operation must not inherit the reserve bucket pressure.
    expect(
      limiter.check(PublicContactCardRateLimitOperation.pull).limited,
      isFalse,
    );
    // A different operator key must not inherit the global bucket pressure.
    expect(
      limiter
          .check(
            PublicContactCardRateLimitOperation.reserve,
            operatorKey: 'operator-b',
          )
          .limited,
      isFalse,
    );
  });

  test('construction rejects zero, negative and over-hard-bound values', () {
    expect(() => _policy(1, minutes: 0), throwsArgumentError);
    expect(
      () => PublicContactCardRateLimitPolicy(
        window: const Duration(seconds: -1),
        maximumAttempts: 1,
      ),
      throwsArgumentError,
    );
    expect(
      () => PublicContactCardRateLimitPolicy(
        window: const Duration(seconds: 3601),
        maximumAttempts: 1,
      ),
      throwsArgumentError,
    );
    expect(() => _policy(0), throwsArgumentError);
    expect(() => _policy(-5), throwsArgumentError);
    expect(() => _policy(10001), throwsArgumentError);
    expect(
      () => PublicContactCardRateLimiter(policies: const {}),
      throwsArgumentError,
    );
  });

  test(
    'an operation without a configured policy and a broken clock fail closed',
    () {
      final missingPolicy = PublicContactCardRateLimiter(
        policies: {
          PublicContactCardRateLimitOperation.reserve: _policy(5, minutes: 1),
        },
      );
      expect(
        missingPolicy.check(PublicContactCardRateLimitOperation.pull).limited,
        isTrue,
      );

      final brokenClock = PublicContactCardRateLimiter(
        clock: () => throw StateError('clock broken'),
        policies: {
          PublicContactCardRateLimitOperation.reserve: _policy(5, minutes: 1),
        },
      );
      expect(
        brokenClock.check(PublicContactCardRateLimitOperation.reserve).limited,
        isTrue,
      );
    },
  );
}

void _registerExecutorGateTests() {
  test(
    'an over-limit reserve is rejected before any store state changes',
    () async {
      var now = DateTime.utc(2026, 10, 6, 12);
      final limiter = PublicContactCardRateLimiter(
        clock: () => now,
        policies: {
          PublicContactCardRateLimitOperation.reserve: _policy(2),
          PublicContactCardRateLimitOperation.pull: _policy(100),
          PublicContactCardRateLimitOperation.consume: _policy(100),
        },
      );
      final port = _FakeObjectPort(Uint8List.fromList(<int>[1]));
      final store = MemoryPublicContactCardLifecycleStore();
      final executor = PublicContactCardIngressExecutor(
        objectPort: port,
        lifecycleStore: store,
        authenticate: (bytes, entry) async => true,
        consume: (bytes, entry) async => true,
        lowWaterMark: 0,
        rateLimiter: limiter,
      );

      final first = await executor.process(_entry(id: 1), currentSlot: 2);
      final second = await executor.process(_entry(id: 2), currentSlot: 2);
      expect(first.kind, PublicContactCardIngressOutcomeKind.accepted);
      expect(second.kind, PublicContactCardIngressOutcomeKind.accepted);

      final rejected = await executor.process(_entry(id: 3), currentSlot: 2);
      expect(rejected.kind, PublicContactCardIngressOutcomeKind.rateLimited);
      expect(rejected.deleteAttempted, isFalse);
      // The limited attempt must not burn, reserve or read anything.
      expect(store.isBurned(_entry(id: 3).entryId), isFalse);
      expect(store.activeEntryCount(), 8 - 2);
      expect(port.readCalls, 2);

      // Advancing the clock past the window re-admits the same entry.
      now = now.add(const Duration(minutes: 11));
      final recovered = await executor.process(_entry(id: 3), currentSlot: 2);
      expect(recovered.kind, PublicContactCardIngressOutcomeKind.accepted);
      expect(store.isBurned(_entry(id: 3).entryId), isTrue);
    },
  );

  test('operation buckets stay independent through the executor', () async {
    var now = DateTime.utc(2026, 10, 6, 12);
    final limiter = PublicContactCardRateLimiter(
      clock: () => now,
      policies: {
        PublicContactCardRateLimitOperation.reserve: _policy(100),
        PublicContactCardRateLimitOperation.pull: _policy(1),
        PublicContactCardRateLimitOperation.consume: _policy(100),
      },
    );
    final port = _FakeObjectPort(Uint8List.fromList(<int>[1]));
    final store = MemoryPublicContactCardLifecycleStore();
    final executor = PublicContactCardIngressExecutor(
      objectPort: port,
      lifecycleStore: store,
      authenticate: (bytes, entry) async => true,
      consume: (bytes, entry) async => true,
      lowWaterMark: 0,
      rateLimiter: limiter,
    );

    final admitted = await executor.process(_entry(id: 1), currentSlot: 2);
    expect(admitted.kind, PublicContactCardIngressOutcomeKind.accepted);
    // The second entry reserves fine (reserve bucket has headroom) but the
    // pull bucket is exhausted. The entry is already reserved by design of
    // the reserve-first protocol, yet no provider read may happen.
    final limited = await executor.process(_entry(id: 2), currentSlot: 2);
    expect(limited.kind, PublicContactCardIngressOutcomeKind.rateLimited);
    expect(port.readCalls, 1);
  });

  test('a throwing limiter fails closed without consuming the entry', () async {
    final limiter = _ThrowingRateLimiter();
    final port = _FakeObjectPort(Uint8List.fromList(<int>[1]));
    final store = MemoryPublicContactCardLifecycleStore();
    final executor = PublicContactCardIngressExecutor(
      objectPort: port,
      lifecycleStore: store,
      authenticate: (bytes, entry) async => true,
      consume: (bytes, entry) async => true,
      lowWaterMark: 0,
      rateLimiter: limiter,
    );

    final outcome = await executor.process(_entry(), currentSlot: 2);

    expect(outcome.kind, PublicContactCardIngressOutcomeKind.rateLimited);
    expect(store.isBurned(_entry().entryId), isFalse);
    expect(store.activeEntryCount(), 8);
    expect(port.readCalls, 0);
  });
}

void _registerProductionDefaultTests() {
  test(
    'the production factory carries a default limiter that rate-limits',
    () async {
      var now = DateTime.utc(2026, 10, 6, 12);
      final store = _StrictAtomicStore();
      final executor = PublicContactCardIngressExecutor.production(
        objectPort: _FakeObjectPort(Uint8List.fromList(<int>[1])),
        lifecycleStore: store,
        authenticate: (bytes, value) async => true,
        consume: (bytes, value) async => true,
        lowWaterMark: 0,
        rateLimiter: PublicContactCardRateLimiter.productionDefaults(
          clock: () => now,
        ),
      );

      final admitted = await executor.process(_entry(), currentSlot: 2);
      expect(admitted.kind, PublicContactCardIngressOutcomeKind.accepted);

      // Default reserve budget is 10 attempts per 10 minutes on the shared
      // process bucket: burn through the remaining 9 admissions, then the
      // 11th attempt must surface the rateLimited outcome kind.
      for (var attempt = 0; attempt < 9; attempt += 1) {
        final burned = await executor.process(
          _entry(id: 40 + attempt),
          currentSlot: 2,
        );
        expect(
          burned.kind,
          isNot(PublicContactCardIngressOutcomeKind.rateLimited),
        );
      }
      final limited = await executor.process(_entry(id: 99), currentSlot: 2);
      expect(limited.kind, PublicContactCardIngressOutcomeKind.rateLimited);

      now = now.add(const Duration(minutes: 11));
      final recovered = await executor.process(_entry(id: 99), currentSlot: 2);
      expect(
        recovered.kind,
        isNot(PublicContactCardIngressOutcomeKind.rateLimited),
      );
    },
  );

  test(
    'the transactional production factory also carries the default limiter',
    () async {
      var now = DateTime.utc(2026, 10, 6, 12);
      final store = _StrictAtomicStore();
      final executor = PublicContactCardIngressExecutor.productionTransactional(
        objectPort: _FakeObjectPort(Uint8List.fromList(<int>[1])),
        lifecycleStore: store,
        authenticate: (bytes, value) async => true,
        admission: _RecordingSessionAdmission(
          PublicContactCardSessionAdmissionResult.committed,
        ),
        lowWaterMark: 0,
        rateLimiter: PublicContactCardRateLimiter.productionDefaults(
          clock: () => now,
        ),
      );

      await executor.process(_entry(), currentSlot: 2);
      for (var attempt = 0; attempt < 9; attempt += 1) {
        await executor.process(_entry(id: 40 + attempt), currentSlot: 2);
      }
      final limited = await executor.process(_entry(id: 99), currentSlot: 2);
      expect(limited.kind, PublicContactCardIngressOutcomeKind.rateLimited);
      now = now.add(const Duration(minutes: 11));
      final recovered = await executor.process(_entry(id: 99), currentSlot: 2);
      expect(
        recovered.kind,
        isNot(PublicContactCardIngressOutcomeKind.rateLimited),
      );
    },
  );
}

PublicContactCardIngressEntry _entry({int id = 1}) =>
    PublicContactCardIngressEntry(
      entryId: Uint8List.fromList(List<int>.filled(16, id)),
      routeTag: Uint8List.fromList(List<int>.filled(16, id + 1)),
      keyPackageReference: Uint8List.fromList(List<int>.filled(32, id + 2)),
      createdAtSlot: 0,
      expiresAtSlot: 10,
    );

final class _ThrowingRateLimiter implements PublicContactCardRateLimiter {
  @override
  PublicContactCardRateLimitDecision check(
    PublicContactCardRateLimitOperation operation, {
    String operatorKey = PublicContactCardRateLimiter.globalOperatorKey,
  }) => throw StateError('limiter exploded');
}

final class _FakeObjectPort implements PublicContactCardObjectPort {
  _FakeObjectPort(this.value);

  final Uint8List? value;
  int readCalls = 0;
  int deleteCalls = 0;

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
  }
}

final class _StrictAtomicStore
    implements
        PublicContactCardLifecycleStore,
        PublicContactCardBindingRegistration,
        PublicContactCardBindingReadiness,
        PublicContactCardAtomicConsumption {
  final Set<String> _burned = <String>{};
  int atomicConsumeCalls = 0;

  @override
  int get capacity => 100;

  @override
  bool get hasExactEntryBindings => true;

  @override
  int activeEntryCount() => capacity - _burned.length;

  @override
  bool isBurned(Uint8List entryId) => _burned.contains(_keyOf(entryId));

  @override
  PublicContactCardReservationResult reserve(Uint8List entryId) {
    final key = _keyOf(entryId);
    if (_burned.contains(key)) {
      return PublicContactCardReservationResult.alreadyBurned;
    }
    _burned.add(key);
    return PublicContactCardReservationResult.reserved;
  }

  @override
  void burn(Uint8List entryId, PublicContactCardBurnReason reason) {}

  @override
  void markAccepted(Uint8List entryId) {}

  @override
  void registerEntryBindings(Iterable<PublicContactCardIngressEntry> entries) {}

  @override
  bool containsEntry(Uint8List entryId) => true;

  @override
  bool matchesKeyPackageReference(
    Uint8List entryId,
    Uint8List keyPackageReference,
  ) => true;

  @override
  bool consumeReserved(Uint8List entryId, Uint8List keyPackageReference) {
    atomicConsumeCalls += 1;
    return true;
  }

  static String _keyOf(Uint8List value) =>
      value.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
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
