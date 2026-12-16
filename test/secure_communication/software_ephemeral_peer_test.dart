import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_peer.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_session.dart';
import 'package:flutter_test/flutter_test.dart';

import 'software_ephemeral_peer_support.dart';

void main() {
  _localUsageTests();
  _lifecycleTests();
  _updateSchedulingTests();
  _updateCancellationTests();
  test('simulation pairs, crosses ACK barriers, receives both ways and rotates twice', () async {
    final pair = await _pair();
    await _confirm(pair);
    for (var epoch = 1; epoch <= 3; epoch++) {
      expect(pair.a.epoch, epoch);
      expect(pair.b.epoch, epoch);
      await pair.a.send('A $epoch');
      await pair.b.send('B $epoch');
      await _until(
        () =>
            pair.a.messages.contains('B $epoch') &&
            pair.b.messages.contains('A $epoch'),
      );
      expect(pair.a.messages.last, 'B $epoch');
      expect(pair.b.messages.last, 'A $epoch');
      if (epoch < 3) {
        await (pair.a.coordinator ? pair.a : pair.b).updateEpoch();
        await _until(() => pair.a.active && pair.b.active);
      }
    }
    pair.a.close();
    expect(pair.a.messages, isEmpty);
    expect(pair.a.safetyCode, isEmpty);
    expect(pair.a.lifecycle.riskAcknowledged, isFalse);
  }, timeout: const Timeout(Duration(seconds: 10)));

  test('wrong safety code revokes the endpoint and acknowledgement', () async {
    final pair = await _pair();
    await pair.a.confirm('00' * 16);
    expect(pair.a.started, isFalse);
    expect(pair.a.failure, isNotNull);
    expect(pair.a.lifecycle.riskAcknowledged, isFalse);
  }, timeout: const Timeout(Duration(seconds: 10)));
}

void _updateSchedulingTests() {
  test(
    'follower threshold requests an automatic epoch update before sending',
    () async {
      final pair = await _pair();
      await _confirm(pair);
      final follower = pair.a.coordinator ? pair.b : pair.a;
      final coordinator = pair.a.coordinator ? pair.a : pair.b;
      (follower.factory as SimulatedEndpointFactory).last!.due = true;

      await follower.send('after automatic update');
      await _until(
        () =>
            follower.epoch == 2 &&
            coordinator.epoch == 2 &&
            coordinator.messages.contains('after automatic update'),
      );
      expect(follower.updateDue, isFalse);
      expect(coordinator.updateDue, isFalse);
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );

  test(
    'receiving the threshold message schedules an update without a later send',
    () async {
      final pair = await _pair();
      await _confirm(pair);
      (pair.b.factory as SimulatedEndpointFactory).last!.dueAfterReceive = true;

      await pair.a.send('receive-side threshold');
      await _until(() => pair.a.epoch == 2 && pair.b.epoch == 2);
      expect(pair.a.active, isTrue);
      expect(pair.b.active, isTrue);
      expect(pair.b.messages, contains('receive-side threshold'));
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );

  test(
    'coordinator automatically rotates before sending a due message',
    () async {
      final pair = await _pair();
      await _confirm(pair);
      final coordinator = pair.a.coordinator ? pair.a : pair.b;
      final follower = pair.a.coordinator ? pair.b : pair.a;
      (coordinator.factory as SimulatedEndpointFactory).last!.due = true;

      await coordinator.send('coordinator fresh epoch');
      await _until(() => follower.messages.contains('coordinator fresh epoch'));
      expect(coordinator.epoch, 2);
      expect(follower.epoch, 2);
      expect(coordinator.failure, isNull);
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );

  test(
    'simultaneous due requests cross a pending commit without a second update',
    () async {
      final pair = await _pair();
      await _confirm(pair);
      final oldCoordinator = pair.a.coordinator ? pair.a : pair.b;
      (pair.a.factory as SimulatedEndpointFactory).last!.due = true;
      (pair.b.factory as SimulatedEndpointFactory).last!.due = true;

      await Future.wait([
        pair.a.send('after A update'),
        pair.b.send('after B update'),
      ]);
      await _until(
        () =>
            pair.a.messages.contains('after B update') &&
            pair.b.messages.contains('after A update'),
      );
      expect(pair.a.epoch, 2);
      expect(pair.b.epoch, 2);
      expect(pair.a.failure, isNull);
      expect(pair.b.failure, isNull);
      expect(
        (oldCoordinator.factory as SimulatedEndpointFactory)
            .last!
            .requestReceiveCalls,
        0,
      );
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );
}

void _updateCancellationTests() {
  test('missing update response expires without sending plaintext', () async {
    final pair = await _pair(
      transitionTimeout: const Duration(milliseconds: 40),
    );
    await _confirm(pair);
    final follower = pair.a.coordinator ? pair.b : pair.a;
    final channel = pair.a.coordinator
        ? pair.transport.right
        : pair.transport.left;
    (follower.factory as SimulatedEndpointFactory).last!.due = true;
    channel.droppedFrames.add(EphemeralFrameKind.updateRequest);

    await follower.send('must stay unsent').timeout(const Duration(seconds: 1));
    expect(follower.started, isFalse);
    expect(follower.failure, SoftwareEphemeralSessionFailure.timeout);
    expect(pair.a.messages, isEmpty);
    expect(pair.b.messages, isEmpty);
  }, timeout: const Timeout(Duration(seconds: 5)));

  test('revoking a pending update promptly releases the sender', () async {
    final pair = await _pair();
    await _confirm(pair);
    final follower = pair.a.coordinator ? pair.b : pair.a;
    final channel = pair.a.coordinator
        ? pair.transport.right
        : pair.transport.left;
    (follower.factory as SimulatedEndpointFactory).last!.due = true;
    channel.droppedFrames.add(EphemeralFrameKind.updateRequest);

    final pending = follower.send('discard after close');
    await _until(() => !follower.active);
    follower.close();
    await pending.timeout(const Duration(milliseconds: 300));
    expect(follower.started, isFalse);
    expect(pair.a.messages, isEmpty);
    expect(pair.b.messages, isEmpty);
  }, timeout: const Timeout(Duration(seconds: 5)));
}

void _lifecycleTests() {
  test('transport initialization failures reach the caller', () async {
    final transport = SimulatedTransport()..failListen = true;
    final peer = _peer(1, transport);

    await expectLater(peer.listen(43131), throwsStateError);
    expect(peer.started, isFalse);
    expect(peer.lifecycle.riskAcknowledged, isFalse);
  });

  test('unexpected send failures reach the caller', () async {
    final pair = await _pair();
    await _confirm(pair);
    pair.transport.left.failNextWrite = true;

    await expectLater(pair.a.send('failed send'), throwsStateError);
    expect(pair.a.started, isFalse);
    expect(pair.a.lifecycle.riskAcknowledged, isFalse);
  });

  test('late connection after focus revocation is destroyed', () async {
    final transport = SimulatedTransport();
    final peer = _peer(1, transport);
    final pending = peer.connect(
      'local',
      43131,
      token: '11111111111111111111111111111111',
    );
    peer.lifecycle.onViewFocusChanged(false);
    transport.establish();
    await pending;
    await _until(() => transport.right.disposed);
    expect(transport.right.disposed, isTrue);
    expect(peer.started, isFalse);
    expect(peer.safetyCode, isEmpty);
  }, timeout: const Timeout(Duration(seconds: 10)));

  test(
    'revocation during an in-flight write cannot reactivate or retain bodies',
    () async {
      final pair = await _pair();
      await _confirm(pair);
      pair.transport.left.pendingWrite = Completer<void>();
      final pending = pair.a.send('discard me');
      await Future<void>.delayed(Duration.zero);
      pair.a.lifecycle.onLifecycle(SoftwareEphemeralHostLifecycle.paused);
      pair.transport.left.pendingWrite!.complete();
      await pending;
      expect(pair.a.active, isFalse);
      expect(pair.a.messages, isEmpty);
      expect(pair.a.stage, SoftwareEphemeralStage.destroyed);
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );

  test(
    'pairing deadline destroys waiting listener and native endpoint',
    () async {
      final transport = SimulatedTransport();
      final peer = _peer(
        1,
        transport,
        timeout: const Duration(milliseconds: 20),
      );
      final pending = peer.listen(43131);
      await _until(() => !peer.lifecycle.riskAcknowledged);
      expect(peer.failure, SoftwareEphemeralSessionFailure.timeout);
      expect(transport.listenerDisposed, isTrue);
      transport.establish();
      await pending;
      await _until(() => transport.left.disposed);
      expect(transport.left.disposed, isTrue);
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );

  test(
    'old risk dialog generation remains invalid after returning to foreground',
    () {
      final lifecycle = SoftwareEphemeralSessionController();
      final generation = lifecycle.generation;
      lifecycle.onLifecycle(SoftwareEphemeralHostLifecycle.paused);
      lifecycle.onLifecycle(SoftwareEphemeralHostLifecycle.resumed);
      expect(
        lifecycle.acknowledgeRisk(expectedGeneration: generation),
        isFalse,
      );
      expect(lifecycle.riskAcknowledged, isFalse);
      expect(
        lifecycle.acknowledgeRisk(expectedGeneration: lifecycle.generation),
        isTrue,
      );
      lifecycle.dispose();
    },
  );
}

SoftwareEphemeralPeer _peer(
  int id,
  SimulatedTransport transport, {
  Duration? timeout,
  Duration? transitionTimeout,
}) {
  final lifecycle = SoftwareEphemeralSessionController()..acknowledgeRisk();
  final peer = SoftwareEphemeralPeer(
    lifecycle: lifecycle,
    factory: SimulatedEndpointFactory(id),
    transport: transport,
    currentSlot: () => 10,
    pairingTimeout: timeout ?? const Duration(seconds: 2),
    transitionTimeout: transitionTimeout ?? const Duration(seconds: 2),
  );
  addTearDown(() {
    peer.dispose();
    lifecycle.dispose();
  });
  return peer;
}

Future<
  ({
    SoftwareEphemeralPeer a,
    SoftwareEphemeralPeer b,
    SimulatedTransport transport,
  })
>
_pair({Duration? transitionTimeout}) async {
  final transport = SimulatedTransport();
  final a = _peer(1, transport, transitionTimeout: transitionTimeout);
  final b = _peer(2, transport, transitionTimeout: transitionTimeout);
  final started = [
    a.listen(43131),
    b.connect('local', 43131, token: '11111111111111111111111111111111'),
  ];
  transport.establish();
  await Future.wait(started);
  await _until(() => a.awaitingConfirmation && b.awaitingConfirmation);
  return (a: a, b: b, transport: transport);
}

Future<void> _confirm(
  ({
    SoftwareEphemeralPeer a,
    SoftwareEphemeralPeer b,
    SimulatedTransport transport,
  })
  pair,
) async {
  final ac = pair.a.safetyCode;
  final bc = pair.b.safetyCode;
  await pair.a.confirm(bc);
  expect(pair.a.active, isFalse);
  await pair.b.confirm(ac);
  await _until(() => pair.a.active && pair.b.active);
}

Future<void> _until(bool Function() ready) async {
  final end = DateTime.now().add(const Duration(seconds: 3));
  while (!ready()) {
    if (DateTime.now().isAfter(end)) {
      throw TimeoutException('Expected product state.');
    }
    await Future<void>.delayed(const Duration(milliseconds: 2));
  }
}

void _localUsageTests() {
  test(
    'duplicate queued confirmation preserves pairing and subsequent messages',
    () async {
      final pair = await _pair();
      final ac = pair.a.safetyCode;
      final bc = pair.b.safetyCode;
      pair.transport.left.pendingWrite = Completer<void>();
      final first = pair.a.confirm(bc);
      await Future<void>.delayed(Duration.zero);
      expect(pair.a.safetyCode, isEmpty);
      final duplicate = expectLater(
        pair.a.confirm(bc),
        throwsA(isA<SoftwareEphemeralUsageException>()),
      );
      await Future<void>.delayed(Duration.zero);
      pair.transport.left.pendingWrite!.complete();
      await first;
      await duplicate;
      expect(pair.a.lifecycle.riskAcknowledged, isTrue);
      await pair.b.confirm(ac);
      await _until(() => pair.a.active && pair.b.active);
      await pair.a.send('still alive');
      await _until(() => pair.b.messages.contains('still alive'));
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );

  test(
    'local guards and malformed inputs do not poison the serial queue',
    () async {
      final pair = await _pair();
      for (final action in [
        () => pair.a.send('early'),
        () => pair.a.updateEpoch(),
        () => pair.a.confirm('invalid'),
      ]) {
        await expectLater(
          action(),
          throwsA(isA<SoftwareEphemeralUsageException>()),
        );
        expect(pair.a.started, isTrue);
        expect(pair.a.failure, isNull);
      }
      await _confirm(pair);
      final other = pair.a.coordinator ? pair.b : pair.a;
      await expectLater(
        other.updateEpoch(),
        throwsA(isA<SoftwareEphemeralUsageException>()),
      );
      await expectLater(
        other.send(''),
        throwsA(isA<SoftwareEphemeralUsageException>()),
      );
      expect(other.active, isTrue);
      await other.send('valid');
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );
}
