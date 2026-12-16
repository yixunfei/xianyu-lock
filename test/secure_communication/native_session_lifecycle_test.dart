import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_session_lifecycle.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('failed destruction permits retry but never handle use', () {
    final lifecycle = SecureCommunicationNativeSessionLifecycle();
    expect(lifecycle.beginDispose(), isTrue);
    lifecycle.cancelDispose();
    expect(lifecycle.isDisposed, isTrue);
    expect(
      lifecycle.requireUsable,
      throwsA(isA<SecureCommunicationNativeException>()),
    );
    expect(lifecycle.beginDispose(), isTrue);
    expect(lifecycle.beginDispose(), isFalse);
  });
  test('frozen native MLS lifecycle rejects use but remains disposable', () {
    final lifecycle = SecureCommunicationNativeSessionLifecycle();

    lifecycle.requireUsable();
    lifecycle.markFrozen();

    expect(lifecycle.isFrozen, isTrue);
    expect(
      lifecycle.requireUsable,
      throwsA(
        isA<SecureCommunicationNativeException>()
            .having((error) => error.isInvalidHandle, 'invalid handle', isTrue)
            .having(
              (error) => error.operation,
              'operation',
              'session_handle_frozen',
            ),
      ),
    );
    expect(lifecycle.beginDispose(), isTrue);
    expect(lifecycle.isDisposed, isTrue);
    expect(lifecycle.beginDispose(), isFalse);
  });

  test('disposed lifecycle cannot be revived or frozen', () {
    final lifecycle = SecureCommunicationNativeSessionLifecycle();

    expect(lifecycle.beginDispose(), isTrue);
    lifecycle.markFrozen();

    expect(lifecycle.isFrozen, isFalse);
    expect(
      lifecycle.requireUsable,
      throwsA(
        isA<SecureCommunicationNativeException>()
            .having((error) => error.isInvalidHandle, 'invalid handle', isTrue)
            .having((error) => error.operation, 'operation', 'session_handle'),
      ),
    );
  });
}
