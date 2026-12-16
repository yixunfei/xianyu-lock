import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_ble_transport.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_framing.dart';

void main() {
  test('BLE receive coordinator reassembles out-of-order frames', () async {
    final capsule = Uint8List.fromList(
      List<int>.generate(900, (index) => index & 0xff),
    );
    final fragments = SecureCapsuleFragmenter.fragment(
      streamId: 91,
      capsule: capsule,
      maximumPayload: 240,
    );
    final frames = fragments.reversed
        .map((fragment) => fragment.encode())
        .toList(growable: false);
    final received = await SecureBleReceiveCoordinator(
      _FakeBidirectionalBle(frames),
    ).receive();

    expect(received.bytes, orderedEquals(capsule));
  });

  test('BLE receive coordinator rejects a conflicting duplicate', () async {
    final capsule = Uint8List.fromList(List<int>.filled(20, 4));
    final fragment = SecureCapsuleFragmenter.fragment(
      streamId: 92,
      capsule: capsule,
      maximumPayload: 20,
    ).single;
    final replacement = SecureCapsuleFragment(
      streamId: fragment.streamId,
      capsuleLength: fragment.capsuleLength,
      fragmentIndex: fragment.fragmentIndex,
      fragmentCount: fragment.fragmentCount,
      payload: Uint8List.fromList(List<int>.filled(20, 5)),
    ).encode();

    await expectLater(
      SecureBleReceiveCoordinator(
        _FakeBidirectionalBle(<Uint8List>[fragment.encode(), replacement]),
      ).receive(),
      throwsA(isA<SecureTransportFrameException>()),
    );
  });
}

final class _FakeBidirectionalBle
    implements SecureBleBidirectionalPlatformAdapter {
  _FakeBidirectionalBle(this.frames);

  final List<Uint8List> frames;

  @override
  Future<SecureTransportCapability> probeCapability() async =>
      const SecureTransportCapability(
        kind: SecureTransportKind.ble,
        state: SecureCapabilityState.supported,
        reasonCode: 'test',
        maxBytes: 1024,
      );

  @override
  Future<void> sendFrames({
    required String operationId,
    required List<Uint8List> frames,
    required Duration timeout,
    required void Function(int) onProgress,
  }) async {}

  @override
  Future<List<Uint8List>> receiveFrames({required Duration timeout}) async =>
      frames;

  @override
  Future<void> cancel(String operationId) async {}
}
