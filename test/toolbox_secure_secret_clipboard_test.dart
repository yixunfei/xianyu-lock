import 'package:cipher_vault_toolbox/src/services/secure_secret/secure_secret_protocol_codec.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_session.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/secure_input_runtime_test_support.dart';

const _channel = MethodChannel('test/secure-secret-owned-clipboard');
final _messenger =
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() => installSecureInputModeForTesting(SecureInputMode.platformNative));
  tearDown(() {
    resetSecureInputRuntimeForTesting();
    _messenger.setMockMethodCallHandler(_channel, null);
  });
  _registerMainPart1();
  _registerMainPart2();
}

Map<String, Object?> _actionResponse(String status) => <String, Object?>{
  'protocolVersion': toolboxSecureSecretProtocolVersion,
  'status': status,
  'nativeCode': null,
};

Map<String, Object?> _pasteResponse(
  String status, {
  int? utf8Length,
  int? utf16Length,
  int? scalarLength,
  int? cursorScalarOffset,
  int? nativeCode,
}) => <String, Object?>{
  'protocolVersion': toolboxSecureSecretProtocolVersion,
  'status': status,
  'utf8Length': utf8Length,
  'utf16Length': utf16Length,
  'scalarLength': scalarLength,
  'cursorScalarOffset': cursorScalarOffset,
  'nativeCode': nativeCode,
};

final class _PasteSession implements SecureInputSession {
  SecureInputSnapshot _snapshot = const SecureInputSnapshot(
    utf8Length: 3,
    utf16Length: 3,
    unicodeScalarLength: 3,
    cursorScalarOffset: 2,
    epoch: 3,
    protection: CryptoNativeMemoryProtection.locked,
    lifecycle: SecureInputSessionLifecycle.active,
  );

  @override
  bool get isActive => true;

  @override
  SensitiveValueKind get kind => SensitiveValueKind.entryPassword;

  @override
  int get maximumUtf8Bytes => 64;

  @override
  int get opaqueHandleForPlatformUse => 41;

  @override
  SecureInputSnapshot get snapshot => _snapshot;

  @override
  void synchronizeExternalEdit(SecureInputExternalEdit edit) {
    _snapshot = SecureInputSnapshot(
      utf8Length: edit.utf8Length,
      utf16Length: edit.utf16Length,
      unicodeScalarLength: edit.unicodeScalarLength,
      cursorScalarOffset: edit.cursorScalarOffset,
      epoch: _snapshot.epoch + 1,
      protection: _snapshot.protection,
      lifecycle: SecureInputSessionLifecycle.active,
    );
  }

  @override
  void synchronizeNativeEditResult(SecureInputNativeEditResult edit) {
    throw UnsupportedError('Native edit synchronization is not used here.');
  }

  @override
  void backspace() => throw UnsupportedError('Not used by this test.');

  @override
  void cancel() => throw UnsupportedError('Not used by this test.');

  @override
  void clear() => throw UnsupportedError('Not used by this test.');

  @override
  void deleteRange(int startScalarOffset, int endScalarOffset) =>
      throw UnsupportedError('Not used by this test.');

  @override
  void dispose() => throw UnsupportedError('Not used by this test.');

  @override
  void insertScalar(int scalar) =>
      throw UnsupportedError('Not used by this test.');

  @override
  void moveCursor(int scalarOffset) =>
      throw UnsupportedError('Not used by this test.');

  @override
  CryptoNativeCredentialHandle submit({required bool allowEmpty}) =>
      throw UnsupportedError('Not used by this test.');
}

void _registerMainPart1() {
  test('a credential copy without confirmed expiry never reports success', () {
    final result = decodeSecureSecretActionResult(
      _actionResponse('clipboardUnconfirmed'),
    );
    expect(result.status, ToolboxSecureSecretActionStatus.clipboardUnconfirmed);
    expect(result.completed, isFalse);
  });

  test('clearOwnedClipboard sends the strict version-only request', () async {
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      expect(call.method, 'clearOwnedClipboard');
      expect(
        Map<Object?, Object?>.from(call.arguments! as Map),
        <String, Object?>{
          'protocolVersion': toolboxSecureSecretProtocolVersion,
        },
      );
      return _actionResponse('completed');
    });

    final result = await ToolboxSecureSecretService(channel: _channel)
        .clearOwnedClipboard();

    expect(result.status, ToolboxSecureSecretActionStatus.completed);
    expect(result.completed, isTrue);
  });

  test('clearOwnedClipboard reports an unavailable native plugin', () async {
    _messenger.setMockMethodCallHandler(_channel, (_) async {
      throw MissingPluginException();
    });

    final result = await ToolboxSecureSecretService(channel: _channel)
        .clearOwnedClipboard();

    expect(result.status, ToolboxSecureSecretActionStatus.unavailable);
  });

  test('clearOwnedClipboard rejects a malformed action response', () async {
    _messenger.setMockMethodCallHandler(_channel, (_) async {
      return _actionResponse('completed')..['unexpected'] = true;
    });

    final operation = ToolboxSecureSecretService(channel: _channel)
        .clearOwnedClipboard();

    await expectLater(operation, throwsA(isA<SecureSecretProtocolException>()));
  });

  test(
    'accepted result with invalid protection rejects and discards handle',
    () {
      expect(
        () => decodeSecureSecretResult(<String, Object?>{
          'protocolVersion': toolboxSecureSecretProtocolVersion,
          'status': 'accepted',
          'handle': 1,
          'utf16Length': 1,
          'protection': 0x7f,
          'nativeCode': null,
        }),
        throwsA(isA<SecureSecretProtocolException>()),
      );
    },
  );
}

void _registerMainPart2() {
  test(
    'paste sends only handle metadata and synchronizes the session',
    () async {
      final session = _PasteSession();
      _messenger.setMockMethodCallHandler(_channel, (call) async {
        expect(call.method, 'pasteCredential');
        expect(
          Map<Object?, Object?>.from(call.arguments! as Map),
          <String, Object?>{
            'protocolVersion': toolboxSecureSecretProtocolVersion,
            'handle': 41,
            'startScalarOffset': 2,
            'endScalarOffset': 2,
            'maxUtf8Bytes': 64,
          },
        );
        return _pasteResponse(
          'completed',
          utf8Length: 7,
          utf16Length: 5,
          scalarLength: 4,
          cursorScalarOffset: 4,
        );
      });

      final result = await ToolboxSecureSecretService(channel: _channel)
          .pasteClipboardIntoSession(session);

      expect(result.status, ToolboxSecureSecretPasteStatus.completed);
      expect(session.snapshot.utf8Length, 7);
      expect(session.snapshot.utf16Length, 5);
      expect(session.snapshot.unicodeScalarLength, 4);
      expect(session.snapshot.cursorScalarOffset, 4);
      expect(session.snapshot.epoch, 4);
    },
  );

  test('paste failure does not mutate secure input metadata', () async {
    final session = _PasteSession();
    _messenger.setMockMethodCallHandler(
      _channel,
      (_) async => _pasteResponse('tooLarge'),
    );

    final result = await ToolboxSecureSecretService(channel: _channel)
        .pasteClipboardIntoSession(session);

    expect(result.status, ToolboxSecureSecretPasteStatus.tooLarge);
    expect(session.snapshot.epoch, 3);
    expect(session.snapshot.unicodeScalarLength, 3);
  });

  test('paste rejects metadata on a non-completed response', () async {
    final malformed = _pasteResponse(
      'empty',
      utf8Length: 1,
      utf16Length: 1,
      scalarLength: 1,
      cursorScalarOffset: 1,
    );

    expect(
      () => decodeSecureSecretPasteResult(malformed),
      throwsA(isA<SecureSecretProtocolException>()),
    );
  });
}
