import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_ble_platform_channel.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_ble_receipt.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_ble_transport.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_framing.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  for (final length in [478, 479, 480, 481]) {
    test(
      'BLE default fragmentation for $length bytes stays within GATT bounds',
      () {
        final capsule = Uint8List(length);
        final session = SecureBleFragmentSession.sender(
          streamId: 1,
          capsuleLength: length,
          fragmentCount: length <= 478 ? 1 : 2,
        );
        final frames = session.encodeCapsule(capsule);
        expect(frames.first.length, 512);
        expect(frames.every((frame) => frame.length <= 512), isTrue);
        expect(secureBleReceiptForFrames(frames), hasLength(48));
      },
    );
  }
  _vectorsAndReassembly();
  _receiptChannel();
}

List<Uint8List> _frames() => SecureCapsuleFragmenter.fragment(
  streamId: 0x10203040,
  capsule: Uint8List.fromList([97, 98, 99]),
  maximumPayload: 2,
).map((frame) => frame.encode()).toList();

String _hex(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

void _vectorsAndReassembly() {
  test(
    'BLE receipt matches the Kotlin oracle and canonical SHA-256 abc vector',
    () {
      final frames = _frames();
      expect(
        _hex(secureBleReceiptForFrames(frames)),
        '435654424c4530311020304000000003'
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      );
      expect(
        secureBleReceiptForFrames(frames.reversed.toList()),
        orderedEquals(secureBleReceiptForFrames(frames)),
      );
      expect(
        _hex(frames.first),
        '43565446524d303100011020304000000003000000000000000200000002616226e89d04',
      );
    },
  );

  test(
    'incomplete, duplicate and corrupt frames cannot produce a send receipt',
    () {
      final frames = _frames();
      expect(
        () => secureBleReceiptForFrames([frames.first]),
        throwsFormatException,
      );
      expect(
        () => secureBleReceiptForFrames([frames.first, frames.first]),
        throwsFormatException,
      );
      final corrupt = Uint8List.fromList(frames.last)..[30] ^= 1;
      expect(
        () => secureBleReceiptForFrames([frames.first, corrupt]),
        throwsFormatException,
      );
    },
  );

  test('single-frame reception completes without a second fragment', () {
    final first = SecureCapsuleFragment(
      streamId: 1,
      capsuleLength: 3,
      fragmentIndex: 0,
      fragmentCount: 1,
      payload: Uint8List.fromList([97, 98, 99]),
    );
    final session = SecureBleFragmentSession.receiver(first);
    expect(session.state, SecureBleSessionState.complete);
    expect(session.finish().bytes, orderedEquals([97, 98, 99]));
  });
}

void _receiptChannel() {
  const channel = MethodChannel('test/secure_ble_receipt');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  for (final scenario in [
    'valid',
    'missing',
    'operation',
    'stream',
    'length',
    'digest',
  ]) {
    test(
      'BLE MethodChannel validates $scenario receipt before send completes',
      () async {
        final receipt = secureBleReceiptForFrames(_frames());
        if (scenario == 'stream') receipt[8] ^= 1;
        if (scenario == 'length') receipt[15] ^= 1;
        if (scenario == 'digest') receipt[16] ^= 1;
        messenger.setMockMethodCallHandler(channel, (call) async {
          expect(call.method, 'sendFrames');
          if (scenario == 'missing') return null;
          return {
            'operationId': scenario == 'operation' ? 'wrong' : 'send-1',
            'receipt': receipt,
          };
        });
        addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
        final backend = MethodChannelSecureBlePlatformAdapter(
          channel: channel,
          peerAddress: '01:02:03:04:05:06',
        );
        final progress = <int>[];
        final result = backend.sendFrames(
          operationId: 'send-1',
          frames: _frames(),
          timeout: const Duration(seconds: 1),
          onProgress: progress.add,
        );
        if (scenario == 'valid') {
          await result;
          expect(progress.last, 3);
        } else {
          await expectLater(result, throwsStateError);
          expect(progress, isEmpty);
        }
      },
    );
  }
}
