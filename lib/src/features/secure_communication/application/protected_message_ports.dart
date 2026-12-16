import 'dart:typed_data';

import '../domain/conversation_models.dart';
import '../domain/message_models.dart';
import '../domain/secure_communication_limits.dart';
import 'mls_session_ports.dart';

abstract interface class ProtectedMessageHandle {
  int get byteLength;

  void dispose();
}

enum ProtectedSurfaceCloseReason {
  user,
  timeout,
  background,
  focusLost,
  captureStateChanged,
  error,
}

abstract interface class ProtectedMessageSurfacePort {
  bool supports(SecureCommunicationProfile profile);

  /// Borrows [message] only for the duration of this future. The caller keeps
  /// ownership and disposes the handle after success or failure.
  Future<void> show({
    required ProtectedMessageHandle message,
    required Duration maximumDuration,
  });

  Future<void> close(ProtectedSurfaceCloseReason reason);
}

/// Native-only application-message boundary used by profiles that prohibit
/// plaintext projection into the Dart heap.
///
/// Sending borrows [plaintext] for the synchronous native call. Receiving
/// transfers ownership of a new [ProtectedMessageHandle] to the caller.
abstract interface class ProtectedMlsMessageGateway {
  bool get protectedMessageIoSupported;

  Uint8List sendProtected({
    required MlsSessionHandle session,
    required NativePlaintextSourceHandle plaintext,
  });

  ProtectedMessageHandle receiveProtected({
    required MlsSessionHandle session,
    required Uint8List wire,
  });
}

/// Validates the protected MLS boundary without ever asking the handle for
/// plaintext bytes. The concrete gateway remains responsible for proving
/// that both handles belong to its native runtime.
final class ProtectedMlsMessageUseCases {
  const ProtectedMlsMessageUseCases(this.gateway);

  final ProtectedMlsMessageGateway gateway;

  Uint8List send({
    required MlsSessionHandle session,
    required NativePlaintextSourceHandle plaintext,
  }) {
    _requireProvider();
    _requireLength(plaintext.byteLength, 'plaintext');
    final wire = gateway.sendProtected(session: session, plaintext: plaintext);
    _requireLength(
      wire.length,
      'wire',
      maximum: SecureCommunicationLimits.maxMlsWireBytes,
    );
    return Uint8List.fromList(wire);
  }

  ProtectedMessageHandle receive({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) {
    _requireProvider();
    _requireLength(
      wire.length,
      'wire',
      maximum: SecureCommunicationLimits.maxMlsWireBytes,
    );
    final message = gateway.receiveProtected(
      session: session,
      wire: Uint8List.fromList(wire),
    );
    try {
      _requireLength(message.byteLength, 'plaintext');
      return message;
    } catch (_) {
      message.dispose();
      rethrow;
    }
  }

  void _requireProvider() {
    if (!gateway.protectedMessageIoSupported) {
      throw StateError('Protected MLS message I/O is unavailable.');
    }
  }

  static void _requireLength(
    int length,
    String name, {
    int maximum = SecureCommunicationLimits.maxApplicationBytes,
  }) {
    if (length <= 0 || length > maximum) {
      throw ArgumentError.value(length, name);
    }
  }
}

abstract interface class PlatformSecretWrappingPort {
  bool get deviceBoundKeyAvailable;

  Future<Object> wrap(Object nativeSecretHandle);

  Future<Object> unwrap(Object wrappedEnvelope);
}
