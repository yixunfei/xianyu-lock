import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_ble_platform_channel.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_framing.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_ble_receipt.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test('native receive budget reserves time for delivery', () async {
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      expect(call.method, 'receiveFrames');
      expect((call.arguments as Map)['timeoutMillis'], lessThan(2000));
      return _frames();
    });
    addTearDown(() => _messenger.setMockMethodCallHandler(_channel, null));
    expect(
      await _adapter().receiveFrames(timeout: const Duration(seconds: 2)),
      _frames(),
    );
  });
  _progressChannel();
  _cancellationChannel();
  _cancelStopsPolling();
}

const _channel = MethodChannel('test/secure_ble_lifecycle');
final _messenger =
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
MethodChannelSecureBlePlatformAdapter _adapter() =>
    MethodChannelSecureBlePlatformAdapter(
      channel: _channel,
      peerAddress: '01:02:03:04:05:06',
    );

List<Uint8List> _frames() => SecureCapsuleFragmenter.fragment(
  streamId: 1,
  capsule: Uint8List(20),
  maximumPayload: 478,
).map((frame) => frame.encode()).toList();

void _progressChannel() {
  test('BLE platform publishes operation id and payload progress before completion', () async {
    final completed = Completer<void>();
    final observed = Completer<void>();
    Map<Object?, Object?>? request;
    final progress = <int>[];
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      final arguments = call.arguments as Map<Object?, Object?>;
      if (call.method == 'sendFrames') {
        request = arguments;
        await completed.future;
        return {
          'operationId': 'operation-1',
          'receipt': secureBleReceiptForFrames(_frames()),
        };
      }
      expect(call.method, 'sendProgress');
      expect(arguments['operationId'], 'operation-1');
      return {'operationId': 'operation-1', 'bytesTransferred': 8};
    });
    addTearDown(() => _messenger.setMockMethodCallHandler(_channel, null));
    final pending = _adapter().sendFrames(
      operationId: 'operation-1',
      frames: _frames(),
      timeout: const Duration(seconds: 2),
      onProgress: (bytes) {
        progress.add(bytes);
        if (!observed.isCompleted) observed.complete();
      },
    );
    await observed.future.timeout(const Duration(seconds: 1));
    expect(completed.isCompleted, isFalse);
    expect(request!['protocolVersion'], 1);
    expect(request!['operationId'], 'operation-1');
    completed.complete();
    await pending;
    expect(progress.first, 8);
    expect(progress.last, 20);
  });

  test('wrong operation progress rejects the send and stops polling', () async {
    final platform = Completer<void>();
    var polls = 0;
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      if (call.method == 'sendFrames') {
        await platform.future;
        return null;
      }
      polls++;
      return {'operationId': 'wrong', 'bytesTransferred': 10};
    });
    addTearDown(() => _messenger.setMockMethodCallHandler(_channel, null));
    await expectLater(
      _adapter().sendFrames(
        operationId: 'operation-1',
        frames: _frames(),
        timeout: const Duration(seconds: 2),
        onProgress: (_) {},
      ),
      throwsStateError,
    );
    await Future<void>.delayed(const Duration(milliseconds: 100));
    expect(polls, 1);
    platform.completeError(PlatformException(code: 'late_platform_error'));
  });
}

void _cancellationChannel() {
  test('BLE cancellation is operation bound and missing backend cannot confirm abort', () async {
    final ids = <String>[];
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      expect(call.method, 'cancel');
      final arguments = call.arguments as Map<Object?, Object?>;
      expect(arguments['protocolVersion'], 1);
      ids.add(arguments['operationId'] as String);
      return null;
    });
    addTearDown(() => _messenger.setMockMethodCallHandler(_channel, null));
    await _adapter().cancel('operation-1');
    expect(ids, ['operation-1']);
    _messenger.setMockMethodCallHandler(_channel, null);
    await expectLater(
      _adapter().cancel('operation-1'),
      throwsA(isA<PlatformException>()),
    );
  });
}

void _cancelStopsPolling() {
  test('cancel stops channel polling even if the original platform result is delayed', () async {
    final native = Completer<void>();
    var polls = 0;
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      if (call.method == 'sendFrames') {
        await native.future;
        return null;
      }
      if (call.method == 'cancel') return null;
      polls++;
      return {'operationId': 'operation-1', 'bytesTransferred': 0};
    });
    addTearDown(() => _messenger.setMockMethodCallHandler(_channel, null));
    final backend = _adapter();
    final pending = backend.sendFrames(
      operationId: 'operation-1',
      frames: _frames(),
      timeout: const Duration(seconds: 2),
      onProgress: (_) {},
    );
    final failure = expectLater(pending, throwsA(isA<PlatformException>()));
    await backend.cancel('operation-1');
    await failure;
    await Future<void>.delayed(const Duration(milliseconds: 120));
    expect(polls, 0);
    native.completeError(PlatformException(code: 'late_send_error'));
  });
}
