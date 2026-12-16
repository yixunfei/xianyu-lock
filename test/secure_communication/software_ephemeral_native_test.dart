import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/secure_time_slot.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_peer.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_session.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/software_ephemeral_native.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/software_ephemeral_tcp.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _automaticRotationTest();
  test('native product controllers exchange signed invitations, real MLS messages and epochs over TCP', () async {
    final a = _peer();
    final b = _peer();
    final pending = a.listen(0);
    await _until(() => a.listeningPort != null);
    await b.connect('127.0.0.1', a.listeningPort!, token: a.connectionToken);
    await pending;
    await _until(() => a.awaitingConfirmation && b.awaitingConfirmation);
    final ac = a.safetyCode;
    final bc = b.safetyCode;
    await a.confirm(bc);
    await b.confirm(ac);
    await _until(() => a.active && b.active);
    for (var epoch = 1; epoch <= 3; epoch++) {
      expect(a.epoch, epoch);
      expect(b.epoch, epoch);
      await a.send('native A $epoch');
      await b.send('native B $epoch');
      await _until(
        () =>
            a.messages.contains('native B $epoch') &&
            b.messages.contains('native A $epoch'),
      );
      expect(a.messages.last, 'native B $epoch');
      expect(b.messages.last, 'native A $epoch');
      if (epoch < 3) {
        await (a.coordinator ? a : b).updateEpoch();
        await _until(() => a.active && b.active);
      }
    }
    a.close();
    await _until(() => !b.started);
    expect(a.messages, isEmpty);
    expect(b.messages, isEmpty);
  }, timeout: const Timeout(Duration(seconds: 30)));

  test('native ABI tombstones a failed pairing and destroyed endpoint cannot resume', () {
    const factory = NativeEphemeralEndpointFactory();
    final slot = SecureTimeSlot.now();
    final a = factory.create(slot);
    final b = factory.create(slot);
    addTearDown(a.dispose);
    addTearDown(b.dispose);
    final invitation = b.execute(EphemeralOperation.invitation, slot);
    a.execute(EphemeralOperation.inspectPeer, slot, invitation);
    expect(
      () => a.execute(EphemeralOperation.inspectPeer, slot, invitation),
      throwsStateError,
    );
    expect(() => a.execute(EphemeralOperation.status, slot), throwsStateError);
    a.dispose();
    expect(
      () => a.execute(EphemeralOperation.invitation, slot),
      throwsStateError,
    );
  }, timeout: const Timeout(Duration(seconds: 10)));
}

void _automaticRotationTest() {
  test(
    'native product updates automatically at 100 messages before message 101',
    () async {
      final a = _peer();
      final b = _peer();
      final pending = a.listen(0);
      await _until(() => a.listeningPort != null);
      await b.connect('127.0.0.1', a.listeningPort!, token: a.connectionToken);
      await pending;
      await _until(() => a.awaitingConfirmation && b.awaitingConfirmation);
      final ac = a.safetyCode;
      final bc = b.safetyCode;
      await a.confirm(bc);
      await b.confirm(ac);
      await _until(() => a.active && b.active);
      final follower = a.coordinator ? b : a;
      final receiver = a.coordinator ? a : b;
      for (var i = 1; i <= 101; i++) {
        await follower.send('threshold message $i');
      }
      await _until(() => receiver.messages.contains('threshold message 101'));
      expect(a.epoch, 2);
      expect(b.epoch, 2);
      expect(a.active, isTrue);
      expect(b.active, isTrue);
      expect(a.failure, isNull);
      expect(b.failure, isNull);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

SoftwareEphemeralPeer _peer() {
  final lifecycle = SoftwareEphemeralSessionController()..acknowledgeRisk();
  final peer = SoftwareEphemeralPeer(
    lifecycle: lifecycle,
    factory: const NativeEphemeralEndpointFactory(),
    transport: const EphemeralTcpTransport(),
  );
  addTearDown(() {
    peer.dispose();
    lifecycle.dispose();
  });
  return peer;
}

Future<void> _until(bool Function() ready) async {
  final end = DateTime.now().add(const Duration(seconds: 5));
  while (!ready()) {
    if (DateTime.now().isAfter(end)) {
      throw TimeoutException('Native product state did not arrive.');
    }
    await Future<void>.delayed(const Duration(milliseconds: 5));
  }
}
