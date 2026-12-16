import 'package:cipher_vault_toolbox/src/core/security/communication_native_reference.dart';

import '../../../../services/crypto_native/crypto_native.dart';
import '../../application/protected_message_ports.dart';
import '../../domain/message_models.dart';
import '../../domain/secure_communication_limits.dart';

/// Owns one Rust protected-credential handle used as a message plaintext.
///
/// The wrapper implements both the draft-source and received-message ports so
/// the same native allocation can travel through send, receive, and protected
/// display code without a plaintext conversion in Dart.
final class SecureCommunicationNativeProtectedMessage
    implements NativeProtectedPlaintextSourceHandle, ProtectedMessageHandle {
  factory SecureCommunicationNativeProtectedMessage.fromCredential(
    CryptoNativeCredentialHandle source,
  ) => SecureCommunicationNativeProtectedMessage._adopt(source.duplicate());

  /// Takes ownership of [credential]. Callers must not use or dispose it after
  /// this call, including when validation throws.
  factory SecureCommunicationNativeProtectedMessage.adoptOwnedCredential(
    CryptoNativeCredentialHandle credential,
  ) => SecureCommunicationNativeProtectedMessage._adopt(credential);

  SecureCommunicationNativeProtectedMessage._(
    this._credential,
    this._byteLength,
  );

  CryptoNativeCredentialHandle? _credential;
  final int _byteLength;

  static SecureCommunicationNativeProtectedMessage _adopt(
    CryptoNativeCredentialHandle credential,
  ) {
    try {
      final length = credential.utf8Length;
      if (length <= 0 ||
          length > SecureCommunicationLimits.maxApplicationBytes) {
        throw ArgumentError.value(length, 'credential.utf8Length');
      }
      return SecureCommunicationNativeProtectedMessage._(credential, length);
    } catch (_) {
      credential.dispose();
      rethrow;
    }
  }

  @override
  int get byteLength {
    _requireActive();
    return _byteLength;
  }

  /// Borrows the opaque credential only for an immediate native operation.
  CryptoNativeCredentialHandle get credentialForNativeUse {
    _requireActive();
    return _credential!;
  }

  @override
  CommunicationNativeReference get nativeReference =>
      CommunicationNativeReference(
        () => credentialForNativeUse.handleForNativePlatformUse,
      );

  @override
  void dispose() {
    final credential = _credential;
    _credential = null;
    credential?.dispose();
  }

  void _requireActive() {
    if (_credential == null) {
      throw StateError('Protected message handle is disposed.');
    }
  }
}
