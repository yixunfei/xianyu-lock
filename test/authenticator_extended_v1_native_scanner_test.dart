import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/authenticator/infrastructure/qr/authenticator_extended_v1_native_scanner.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const _channel = MethodChannel('authenticator_extended_v1_native_scanner_test');
late final TestDefaultBinaryMessenger _messenger;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  _messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  setUp(() => debugDefaultTargetPlatformOverride = TargetPlatform.android);
  tearDown(() {
    debugDefaultTargetPlatformOverride = null;
    _messenger.setMockMethodCallHandler(_channel, null);
  });

  _registerRejectsMismatchedProtocol();
  _registerDisposesCredentialsForRejectedReplies();
  _registerDisposesCredentialsForMalformedSuccessfulReplies();
  _registerQuarantinesSuccessfulReplyAfterStop();
  _registerSerializesStopWithNextScan();
  _registerDisposeContinuesAfterStopFailure();
}

void _registerRejectsMismatchedProtocol() {
  test('rejects a mismatched native protocol', () async {
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      if (call.method == 'capabilities') {
        return <String, Object?>{
          'protocolVersion': 99,
          'supported': true,
          'returnsOpaqueHandle': true,
        };
      }
      return null;
    });
    final scanner = AuthenticatorExtendedV1NativeQrScanner(channel: _channel);

    await expectLater(
      scanner.refreshCapability(),
      throwsA(isA<FormatException>()),
    );
    expect(scanner.isSupported, isFalse);
    await scanner.dispose();
  });
}

void _registerDisposesCredentialsForRejectedReplies() {
  final cases =
      <({String name, Map<String, Object?> response, bool returnsNull})>[
        (
          name: 'mismatched protocol',
          response: <String, Object?>{
            'protocolVersion': 99,
            'status': 'cancelled',
            'seedHandle': 41,
          },
          returnsNull: false,
        ),
        (
          name: 'cancelled status',
          response: <String, Object?>{
            'protocolVersion': 1,
            'status': 'cancelled',
            'seedHandle': 41,
          },
          returnsNull: true,
        ),
        (
          name: 'raw payload on failed status',
          response: <String, Object?>{
            'protocolVersion': 1,
            'status': 'failed',
            'seedHandle': 41,
            'rawPayload': 'otpauth://totp/account?secret=raw',
          },
          returnsNull: false,
        ),
      ];
  for (final testCase in cases) {
    test('disposes credential for ${testCase.name}', () async {
      final credential = _FakeCredential();
      _messenger.setMockMethodCallHandler(_channel, (call) async {
        if (call.method == 'capabilities') return _supportedCapabilities;
        if (call.method == 'scan') return testCase.response;
        return null;
      });
      final scanner = AuthenticatorExtendedV1NativeQrScanner(
        channel: _channel,
        credentialAdopter: (_) => credential,
      );
      expect(await scanner.refreshCapability(), isTrue);

      if (testCase.returnsNull) {
        expect(await scanner.scan(), isNull);
      } else {
        await expectLater(scanner.scan(), throwsFormatException);
      }
      expect(credential.disposeCount, 1);
      await scanner.dispose();
    });
  }
}

void _registerDisposesCredentialsForMalformedSuccessfulReplies() {
  final cases =
      <({String name, Object? metadata, Object? importId, String? rawPayload})>[
        (
          name: 'non-byte metadata',
          metadata: 'invalid',
          importId: 'malformed_reply',
          rawPayload: null,
        ),
        (
          name: 'truncated metadata',
          metadata: Uint8List.fromList(<int>[0]),
          importId: 'malformed_reply',
          rawPayload: null,
        ),
        (
          name: 'raw payload field',
          metadata: Uint8List(0),
          importId: 'malformed_reply',
          rawPayload: 'otpauth://totp/account?secret=raw',
        ),
        (
          name: 'invalid import id',
          metadata: _validMetadata(),
          importId: 'invalid import id',
          rawPayload: null,
        ),
      ];
  for (final testCase in cases) {
    test('disposes credential for ${testCase.name}', () async {
      final credential = _FakeCredential();
      _messenger.setMockMethodCallHandler(_channel, (call) async {
        if (call.method == 'capabilities') return _supportedCapabilities;
        if (call.method == 'scan') {
          return <String, Object?>{
            'protocolVersion': 1,
            'status': 'ok',
            'seedHandle': 41,
            'metadata': testCase.metadata,
            'importId': testCase.importId,
            if (testCase.rawPayload != null) 'rawPayload': testCase.rawPayload,
          };
        }
        return null;
      });
      final scanner = AuthenticatorExtendedV1NativeQrScanner(
        channel: _channel,
        credentialAdopter: (_) => credential,
      );
      expect(await scanner.refreshCapability(), isTrue);

      await expectLater(scanner.scan(), throwsFormatException);
      expect(credential.disposeCount, 1);
      await scanner.dispose();
    });
  }
}

void _registerQuarantinesSuccessfulReplyAfterStop() {
  test('quarantines a successful scan reply after stop', () async {
    final scanReply = Completer<Object?>();
    final scanStarted = Completer<void>();
    var stopCalls = 0;
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      switch (call.method) {
        case 'capabilities':
          return _supportedCapabilities;
        case 'scan':
          scanStarted.complete();
          return scanReply.future;
        case 'stop':
          stopCalls += 1;
          return null;
        case 'dispose':
          return null;
      }
      return null;
    });
    final credential = _FakeCredential();
    final scanner = AuthenticatorExtendedV1NativeQrScanner(
      channel: _channel,
      credentialAdopter: (handle) {
        expect(handle, 41);
        return credential;
      },
    );
    expect(await scanner.refreshCapability(), isTrue);

    final scan = scanner.scan();
    await scanStarted.future.timeout(const Duration(seconds: 2));
    await expectLater(scanner.scan(), throwsStateError);
    await scanner.stop();
    scanReply.complete(<String, Object?>{
      'protocolVersion': 1,
      'status': 'ok',
      'metadata': Uint8List.fromList(<int>[0]),
      'seedHandle': 41,
      'importId': 'late_scan',
    });

    expect(await scan.timeout(const Duration(seconds: 2)), isNull);
    expect(credential.disposeCount, 1);
    expect(stopCalls, 1);
    await scanner.dispose();
  });
}

void _registerSerializesStopWithNextScan() {
  test('waits for an old stop before starting the next scan', () async {
    final firstReply = Completer<Object?>();
    final secondReply = Completer<Object?>();
    final firstStarted = Completer<void>();
    final secondStarted = Completer<void>();
    final firstStopReply = Completer<void>();
    var scanCalls = 0;
    var stopCalls = 0;
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      switch (call.method) {
        case 'capabilities':
          return _supportedCapabilities;
        case 'scan':
          scanCalls += 1;
          if (scanCalls == 1) {
            firstStarted.complete();
            return firstReply.future;
          }
          secondStarted.complete();
          return secondReply.future;
        case 'stop':
          stopCalls += 1;
          if (stopCalls == 1) await firstStopReply.future;
          return null;
        case 'dispose':
          return null;
      }
      return null;
    });
    final scanner = AuthenticatorExtendedV1NativeQrScanner(channel: _channel);
    expect(await scanner.refreshCapability(), isTrue);

    final firstScan = scanner.scan();
    await firstStarted.future.timeout(const Duration(seconds: 2));
    final firstStop = scanner.stop();
    firstReply.complete(<String, Object?>{
      'protocolVersion': 1,
      'status': 'cancelled',
    });
    expect(await firstScan.timeout(const Duration(seconds: 2)), isNull);

    final secondScan = scanner.scan();
    await Future<void>.delayed(Duration.zero);
    expect(scanCalls, 1);
    firstStopReply.complete();
    await firstStop.timeout(const Duration(seconds: 2));
    await secondStarted.future.timeout(const Duration(seconds: 2));
    await scanner.stop();
    expect(stopCalls, 2);
    secondReply.complete(<String, Object?>{
      'protocolVersion': 1,
      'status': 'cancelled',
    });
    expect(await secondScan.timeout(const Duration(seconds: 2)), isNull);
    await scanner.dispose();
  });
}

void _registerDisposeContinuesAfterStopFailure() {
  test('dispose reaches native cleanup when stop fails', () async {
    final scanReply = Completer<Object?>();
    final scanStarted = Completer<void>();
    var disposeCalls = 0;
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      switch (call.method) {
        case 'capabilities':
          return _supportedCapabilities;
        case 'scan':
          scanStarted.complete();
          return scanReply.future;
        case 'stop':
          throw PlatformException(code: 'stop_failed');
        case 'dispose':
          disposeCalls += 1;
          return null;
      }
      return null;
    });
    final scanner = AuthenticatorExtendedV1NativeQrScanner(channel: _channel);
    expect(await scanner.refreshCapability(), isTrue);
    final scan = scanner.scan();
    await scanStarted.future.timeout(const Duration(seconds: 2));

    await expectLater(
      scanner.dispose(),
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'stop_failed',
        ),
      ),
    );
    expect(disposeCalls, 1);
    expect(scanner.isSupported, isFalse);
    scanReply.complete(<String, Object?>{
      'protocolVersion': 1,
      'status': 'cancelled',
    });
    expect(await scan.timeout(const Duration(seconds: 2)), isNull);
  });
}

const _supportedCapabilities = <String, Object?>{
  'protocolVersion': 1,
  'supported': true,
  'returnsOpaqueHandle': true,
};

Uint8List _validMetadata() => Uint8List.fromList(const <int>[
  0x4f,
  0x41,
  0x54,
  0x35,
  1,
  0,
  0,
  6,
  30,
  0,
  0,
  0,
  0,
  0,
  0,
  0,
  20,
  0,
  0,
  0,
  0,
  0,
  1,
  0,
  0x61,
  0,
]);

final class _FakeCredential implements CryptoNativeCredentialHandle {
  int disposeCount = 0;

  @override
  int get handleForNativePlatformUse =>
      disposeCount > 0 ? (throw StateError('disposed')) : 41;

  @override
  int get unicodeScalarLength => 1;

  @override
  int get utf16Length => 1;

  @override
  int get utf8Length => 1;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  void dispose() {
    disposeCount += 1;
  }

  @override
  CryptoNativeCredentialHandle duplicate() => throw UnsupportedError('test');

  @override
  bool equals(CryptoNativeCredentialHandle other) => identical(this, other);
}
