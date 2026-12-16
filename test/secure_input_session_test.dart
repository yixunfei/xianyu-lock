import 'dart:ffi';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_session_factory.dart';
import 'package:ffi/ffi.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/secure_input_native_view_test_support.dart';

void main() {
  setUp(() {
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
  });
  tearDown(() {
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: false);
  });
  _registerMainPart1();
  _registerMainPart2();
}

void _registerMainPart1() {
  test('session edits Unicode by scalar and submits one opaque handle', () {
    final session = createSecureInputSession(
      kind: SensitiveValueKind.masterPassword,
      maximumUtf8Bytes: 16,
    );
    addTearDown(session.dispose);

    session.insertScalar('A'.codeUnitAt(0));
    session.insertScalar(0x1f512);
    expect(session.snapshot.unicodeScalarLength, 2);
    expect(session.snapshot.utf16Length, 3);
    expect(session.snapshot.utf8Length, 5);
    session.moveCursor(1);
    session.backspace();
    expect(session.snapshot.unicodeScalarLength, 1);

    final credential = session.submit(allowEmpty: false);
    addTearDown(credential.dispose);
    expect(session.isActive, isFalse);
    expect(session.snapshot.utf8Length, 0);
    expect(session.snapshot.utf16Length, 0);
    expect(session.snapshot.unicodeScalarLength, 0);
    expect(session.snapshot.cursorScalarOffset, 0);
    expect(credential.unicodeScalarLength, 1);
    expect(() => session.insertScalar(0x42), throwsStateError);
  });

  test('capacity, range, empty submit, and disposal fail closed', () {
    final session = createSecureInputSession(
      kind: SensitiveValueKind.pin,
      maximumUtf8Bytes: 4,
    );
    expect(() => session.submit(allowEmpty: false), throwsStateError);
    session.insertScalar(0x1f512);
    expect(
      () => session.insertScalar(0x41),
      throwsA(isA<CryptoNativeException>()),
    );
    expect(() => session.deleteRange(0, 2), throwsRangeError);
    session.clear();
    session.dispose();
    expect(session.snapshot.lifecycle, SecureInputSessionLifecycle.disposed);
    expect(session.snapshot.utf8Length, 0);
    expect(session.snapshot.utf16Length, 0);
    expect(session.snapshot.unicodeScalarLength, 0);
    expect(session.snapshot.cursorScalarOffset, 0);
    expect(() => session.backspace(), throwsStateError);
  });
}

void _registerMainPart2() {
  test('native edit synchronization reads the actual UTF-8 length', () {
    final session = createSecureInputSession(
      kind: SensitiveValueKind.masterPassword,
      maximumUtf8Bytes: 16,
    );
    addTearDown(session.dispose);
    final replacement = calloc<Uint16>()..value = 0x00e9;
    final outputUtf16Length = calloc<IntPtr>();
    final outputScalarLength = calloc<IntPtr>();
    final outputCursor = calloc<IntPtr>();
    try {
      expect(
        cvtCryptoProtectedCredentialEditScalarRange(
          session.opaqueHandleForPlatformUse,
          0,
          0,
          replacement,
          1,
          outputUtf16Length,
          outputScalarLength,
          outputCursor,
        ),
        0,
      );

      session.synchronizeNativeEditResult(
        SecureInputNativeEditResult(
          utf16Length: outputUtf16Length.value,
          unicodeScalarLength: outputScalarLength.value,
          cursorScalarOffset: outputCursor.value,
        ),
      );

      expect(session.snapshot.utf8Length, 2);
      expect(session.snapshot.utf16Length, 1);
      expect(session.snapshot.unicodeScalarLength, 1);
      expect(session.snapshot.cursorScalarOffset, 1);
    } finally {
      replacement.value = 0;
      outputUtf16Length.value = 0;
      outputScalarLength.value = 0;
      outputCursor.value = 0;
      calloc.free(replacement);
      calloc.free(outputUtf16Length);
      calloc.free(outputScalarLength);
      calloc.free(outputCursor);
    }
  });

  test('native-backed Uint8List remains a test-only non-owning view', () {
    expect(verifySecureInputNativeBackedViewTestSeam(), isTrue);
  });
}
