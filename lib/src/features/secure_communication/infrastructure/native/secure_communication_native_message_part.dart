part of 'secure_communication_native_ffi.dart';

mixin _SecureCommunicationNativeMessageMixin
    on _SecureCommunicationNativeSupportMixin {
  Uint8List send({
    required MlsSessionHandle session,
    required Uint8List plaintext,
  }) {
    _requireMlsProvider('session_send');
    final handle = _requireSession(session);
    _validateBoundedNonempty(
      plaintext,
      SecureCommunicationLimits.maxApplicationBytes,
      'plaintext',
    );
    final input = _NativeBuffer.fromBytes(plaintext);
    final output = _NativeBuffer(SecureCommunicationLimits.maxMlsWireBytes);
    final outputLength = calloc<IntPtr>();
    final request = calloc<CvtSecureCommunicationMlsSessionSendRequestV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionSendRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..currentSlot = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 60000
        ..plaintext = input.pointer
        ..plaintextLength = input.length
        ..output = output.pointer
        ..outputCapacity = output.length
        ..outputLength = outputLength;
      _check(cvtSecureCommunicationMlsSessionSend(request), 'session_send');
      final wire = _readNativeOutput(
        output,
        outputLength,
        SecureCommunicationLimits.maxMlsWireBytes,
        'session_send_output',
      );
      // Sending is a ratchet operation. Refresh the Rust-owned metadata
      // before returning so a caller that immediately persists a session
      // cannot accidentally checkpoint stale epoch/phase values. The send
      // request has no result header; status() is the sole authority.
      _refreshSessionHandle(session);
      return wire;
    } finally {
      input.dispose();
      output.dispose();
      calloc.free(outputLength);
      calloc.free(request);
    }
  }

  Uint8List receive({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) {
    _requireMlsProvider('session_receive');
    final handle = _requireSession(session);
    _validateBoundedNonempty(
      wire,
      SecureCommunicationLimits.maxMlsWireBytes,
      'wire',
    );
    final input = _NativeBuffer.fromBytes(wire);
    final output = _NativeBuffer(SecureCommunicationLimits.maxApplicationBytes);
    final outputLength = calloc<IntPtr>();
    final request = calloc<CvtSecureCommunicationMlsSessionReceiveRequestV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionReceiveRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..wire = input.pointer
        ..wireLength = input.length
        ..output = output.pointer
        ..outputCapacity = output.length
        ..outputLength = outputLength;
      _check(
        cvtSecureCommunicationMlsSessionReceive(request),
        'session_receive',
      );
      final plaintext = _readNativeOutput(
        output,
        outputLength,
        SecureCommunicationLimits.maxApplicationBytes,
        'session_receive_output',
      );
      // A receive advances the peer ratchet and may change lifecycle phase
      // (for example after a post-commit message). Never leave the handle's
      // cached metadata behind the native session lock.
      _refreshSessionHandle(session);
      return plaintext;
    } finally {
      input.dispose();
      output.dispose();
      calloc.free(outputLength);
      calloc.free(request);
    }
  }

  Uint8List sendProtected({
    required MlsSessionHandle session,
    required NativePlaintextSourceHandle plaintext,
  }) {
    _requireProtectedMlsProvider('session_send_protected');
    final sessionHandle = _requireSession(session);
    if (plaintext is! SecureCommunicationNativeProtectedMessage) {
      throw ArgumentError.value(plaintext, 'plaintext');
    }
    final credential = plaintext.credentialForNativeUse;
    final plaintextLength = credential.utf8Length;
    if (plaintextLength != plaintext.byteLength ||
        plaintextLength <= 0 ||
        plaintextLength > SecureCommunicationLimits.maxApplicationBytes) {
      throw ArgumentError.value(plaintextLength, 'plaintext.byteLength');
    }
    final output = _NativeBuffer(SecureCommunicationLimits.maxMlsWireBytes);
    final outputLength = calloc<IntPtr>();
    final request =
        calloc<CvtSecureCommunicationMlsSessionSendProtectedRequestV1>();
    var nativeSucceeded = false;
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionSendProtectedRequestV1>(),
      );
      request.ref
        ..sessionHandle = sessionHandle
        ..currentSlot = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 60000
        ..plaintextHandle = credential.handleForNativePlatformUse
        ..output = output.pointer
        ..outputCapacity = output.length
        ..outputLength = outputLength;
      _check(
        cvtSecureCommunicationMlsSessionSendProtected(request),
        'session_send_protected',
      );
      nativeSucceeded = true;
      final wire = _readNativeOutput(
        output,
        outputLength,
        SecureCommunicationLimits.maxMlsWireBytes,
        'session_send_protected_output',
      );
      _refreshSessionHandle(session);
      return wire;
    } catch (_) {
      if (nativeSucceeded) {
        _freezeSessionHandle(session);
      }
      rethrow;
    } finally {
      output.dispose();
      calloc.free(outputLength);
      calloc.free(request);
    }
  }

  ProtectedMessageHandle receiveProtected({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) {
    _requireProtectedMlsProvider('session_receive_protected');
    final sessionHandle = _requireSession(session);
    _validateBoundedNonempty(
      wire,
      SecureCommunicationLimits.maxMlsWireBytes,
      'wire',
    );
    final input = _NativeBuffer.fromBytes(wire);
    final request =
        calloc<CvtSecureCommunicationMlsSessionReceiveProtectedRequestV1>();
    final result =
        calloc<CvtSecureCommunicationMlsSessionReceiveProtectedResultV1>();
    CryptoNativeCredentialHandle? credential;
    SecureCommunicationNativeProtectedMessage? message;
    var nativeSucceeded = false;
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionReceiveProtectedRequestV1>(),
      );
      request.ref
        ..sessionHandle = sessionHandle
        ..wire = input.pointer
        ..wireLength = input.length;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionReceiveProtectedResultV1>(),
      );
      _check(
        cvtSecureCommunicationMlsSessionReceiveProtected(request, result),
        'session_receive_protected',
      );
      nativeSucceeded = true;
      _validateProtectedReceiveResult(result.ref);
      final transferredHandle = result.ref.plaintextHandle;
      result.ref.plaintextHandle = 0;
      credential = CryptoNative.adoptNativeCredentialHandle(transferredHandle);
      if (credential.utf8Length != result.ref.plaintextLength ||
          credential.protection.code != result.ref.protection) {
        throw const SecureCommunicationNativeException(
          operation: 'session_receive_protected_metadata',
          code: 4,
        );
      }
      message = SecureCommunicationNativeProtectedMessage.adoptOwnedCredential(
        credential,
      );
      credential = null;
      _refreshSessionHandle(session);
      final transferred = message;
      message = null;
      return transferred;
    } catch (_) {
      if (nativeSucceeded) {
        _freezeSessionHandle(session);
      }
      rethrow;
    } finally {
      input.dispose();
      message?.dispose();
      credential?.dispose();
      if (result.ref.plaintextHandle != 0) {
        cvtCryptoProtectedSecretDestroy(result.ref.plaintextHandle);
      }
      calloc.free(request);
      calloc.free(result);
    }
  }
}
