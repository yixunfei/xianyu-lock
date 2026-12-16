import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_peer.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_session.dart';
import 'package:flutter_test/flutter_test.dart';

import 'software_ephemeral_peer_support.dart';

void main() {
  test(
    'close completes pending connect and disposes its late socket',
    () async {
      final transport = SimulatedTransport();
      final peer = _peer(transport);
      final pending = peer.connect(
        'local',
        43131,
        token: '11111111111111111111111111111111',
      );
      peer.close();
      await pending.timeout(const Duration(milliseconds: 300));
      expect(peer.started, isFalse);
      transport.establish();
      await Future<void>.delayed(Duration.zero);
      expect(transport.right.disposed, isTrue);
    },
  );

  test('pairing deadline completes an unresponsive listener', () async {
    final transport = SimulatedTransport();
    final peer = _peer(
      transport,
      pairingTimeout: const Duration(milliseconds: 20),
    );
    await peer.listen(43131).timeout(const Duration(milliseconds: 300));
    expect(peer.failure, SoftwareEphemeralSessionFailure.timeout);
    expect(transport.listenerDisposed, isTrue);
    expect(peer.lifecycle.riskAcknowledged, isFalse);
    transport.establish();
    await Future<void>.delayed(Duration.zero);
    expect(transport.left.disposed, isTrue);
  });

  test(
    'dispose completes pending listener creation and owns late result',
    () async {
      final transport = _DelayedListenerTransport();
      final peer = _peer(transport);
      final pending = peer.listen(43131);
      peer.dispose();
      await pending.timeout(const Duration(milliseconds: 300));
      final listener = _DelayedListener();
      transport.created.complete(listener);
      await Future<void>.delayed(Duration.zero);
      expect(listener.disposed, isTrue);
      expect(listener.accepted, isFalse);
    },
  );

  test('fresh pairing does not wait for a revoked write', () async {
    final transport = _RestartableTransport();
    final peer = _peer(transport);
    final oldChannel = SimulatedChannel()..peer = SimulatedChannel();
    oldChannel.pendingWrite = Completer<void>();
    final oldStart = peer.connect(
      'local',
      43131,
      token: '11111111111111111111111111111111',
    );
    transport.connections.removeAt(0).complete(oldChannel);
    await Future<void>.delayed(Duration.zero);
    peer.close();
    await oldStart.timeout(const Duration(milliseconds: 300));
    expect(peer.lifecycle.acknowledgeRisk(), isTrue);
    final newChannel = SimulatedChannel()..peer = SimulatedChannel();
    final newStart = peer.connect(
      'local',
      43131,
      token: '11111111111111111111111111111111',
    );
    transport.connections.removeAt(0).complete(newChannel);
    await newStart.timeout(const Duration(milliseconds: 300));
    oldChannel.pendingWrite!.completeError(StateError('old write failed'));
    await Future<void>.delayed(Duration.zero);
    expect(peer.started, isTrue);
    expect(peer.failure, isNull);
    expect(newChannel.disposed, isFalse);
  });
}

SoftwareEphemeralPeer _peer(
  EphemeralTransport transport, {
  Duration pairingTimeout = const Duration(seconds: 2),
}) {
  final lifecycle = SoftwareEphemeralSessionController()..acknowledgeRisk();
  final peer = SoftwareEphemeralPeer(
    lifecycle: lifecycle,
    factory: SimulatedEndpointFactory(1),
    transport: transport,
    currentSlot: () => 10,
    pairingTimeout: pairingTimeout,
  );
  addTearDown(() {
    peer.dispose();
    lifecycle.dispose();
  });
  return peer;
}

final class _DelayedListenerTransport implements EphemeralTransport {
  final created = Completer<EphemeralListener>();

  @override
  Future<EphemeralListener> listen(int port) => created.future;

  @override
  Future<EphemeralChannel> connect(
    String host,
    int port, {
    required String token,
  }) => throw UnimplementedError();
}

final class _DelayedListener implements EphemeralListener {
  @override
  String get connectionToken => '11111111111111111111111111111111';
  bool disposed = false;
  bool accepted = false;

  @override
  int get port => 43131;

  @override
  Future<EphemeralChannel> accept() {
    accepted = true;
    return Completer<EphemeralChannel>().future;
  }

  @override
  void dispose() => disposed = true;
}

final class _RestartableTransport implements EphemeralTransport {
  final connections = <Completer<EphemeralChannel>>[];

  @override
  Future<EphemeralChannel> connect(
    String host,
    int port, {
    required String token,
  }) {
    final result = Completer<EphemeralChannel>();
    connections.add(result);
    return result.future;
  }

  @override
  Future<EphemeralListener> listen(int port) => throw UnimplementedError();
}
