part of 'secure_communication_native_ffi.dart';

const int secureCommunicationExpectedAbiVersion = 1;
const int _secureCommunicationCertificateCapacity = 512;
const int _secureCommunicationRootPublicKeyBytes = 32;
const int _secureCommunicationInvitationIdBytes = 16;
const int _secureCommunicationKeyPackageReferenceBytes =
    SecureCommunicationLimits.keyPackageReferenceBytes;
const int _secureCommunicationHashBytes = 32;
const int _secureCommunicationKnownVerificationFlags =
    SecureCommunicationInvitationVerificationFlag.envelopeSignatureVerified |
    SecureCommunicationInvitationVerificationFlag.certificateSignatureVerified |
    SecureCommunicationInvitationVerificationFlag.validityWindowVerified |
    SecureCommunicationInvitationVerificationFlag.certificateLineageComplete |
    SecureCommunicationInvitationVerificationFlag.mlsLeafKeyBound |
    SecureCommunicationInvitationVerificationFlag.trustAnchorVerified;

mixin _SecureCommunicationNativeSupportMixin {
  bool get softwareEphemeralMode;

  bool get softwareEphemeralSessionSupported;
  SecureCommunicationNativeCapabilities get capabilitySnapshot;
  bool get mlsSessionSupported;
  bool get protectedMessageIoSupported;
  MlsSessionStatus readSessionStatus({required MlsSessionHandle session});
  int _providerSnapshotCapacity() {
    final nativeMaximum = cvtSecureCommunicationMlsProviderSnapshotMaxBytes();
    if (nativeMaximum != SecureCommunicationLimits.maxProviderSnapshotBytes ||
        nativeMaximum <= 0) {
      throw const SecureCommunicationNativeException(
        operation: 'provider_snapshot_capacity',
        code: 4,
      );
    }
    return nativeMaximum;
  }

  void _requireMlsProvider(String operation) {
    if (softwareEphemeralMode) {
      if (!softwareEphemeralSessionSupported) {
        throw SecureCommunicationNativeException(
          operation: operation,
          code: SecureCommunicationNativeException.unavailableCode,
        );
      }
      return;
    }
    _requireCapability(
      SecureCommunicationNativeCapability.mlsSession,
      operation,
    );
    if (!mlsSessionSupported) {
      throw SecureCommunicationNativeException(
        operation: operation,
        code: SecureCommunicationNativeException.unavailableCode,
      );
    }
  }

  void _requireDurableMlsProvider(String operation) {
    if (softwareEphemeralMode) {
      throw SecureCommunicationNativeException(
        operation: operation,
        code: SecureCommunicationNativeException.unavailableCode,
      );
    }
    _requireMlsProvider(operation);
  }

  void _requireProtectedMlsProvider(String operation) {
    _requireMlsProvider(operation);
    _requireCapability(
      SecureCommunicationNativeCapability.protectedMessageIo,
      operation,
    );
    if (!protectedMessageIoSupported) {
      throw SecureCommunicationNativeException(
        operation: operation,
        code: SecureCommunicationNativeException.unavailableCode,
      );
    }
  }

  NativeCommunicationIdentityHandle _requireIdentity(
    CommunicationIdentityHandle identity,
  ) {
    if (identity is! NativeCommunicationIdentityHandle) {
      throw ArgumentError.value(identity, 'localIdentity');
    }
    identity.nativeReference.handleForNativePlatformUse;
    return identity;
  }

  int _requireSession(MlsSessionHandle session) {
    if (session is! _FfiMlsSessionHandle) {
      throw ArgumentError.value(session, 'session');
    }
    if (session.ephemeral != softwareEphemeralMode) {
      throw const SecureCommunicationNativeException(
        operation: 'session_profile_mismatch',
        code: SecureCommunicationNativeException.unavailableCode,
      );
    }
    session._requireActive();
    return session.handle;
  }

  int _roleValue(MlsSessionRole role) => switch (role) {
    MlsSessionRole.initiator => 1,
    MlsSessionRole.recipient => 2,
  };

  /// Refreshes the metadata cached on a native handle after a successful
  /// transition.  If the readback itself is indeterminate, mark the handle
  /// frozen locally before rethrowing so callers cannot continue on stale
  /// epoch/phase facts.
  void _refreshSessionHandle(MlsSessionHandle session) {
    if (session is! _FfiMlsSessionHandle) {
      throw ArgumentError.value(session, 'session');
    }
    try {
      session._updateStatus(readSessionStatus(session: session));
    } on Object {
      session._markFrozen();
      rethrow;
    }
  }

  void _freezeSessionHandle(MlsSessionHandle session) {
    if (session is _FfiMlsSessionHandle) {
      session._markFrozen();
    }
  }

  void _validateProtectedReceiveResult(
    CvtSecureCommunicationMlsSessionReceiveProtectedResultV1 result,
  ) {
    _validateResultHeader(
      result.header,
      sizeOf<CvtSecureCommunicationMlsSessionReceiveProtectedResultV1>(),
    );
    if (result.plaintextHandle == 0 ||
        !SecureCommunicationLimits.isValidUint64(result.plaintextHandle) ||
        result.plaintextLength <= 0 ||
        result.plaintextLength >
            SecureCommunicationLimits.maxApplicationBytes ||
        _arrayHasNonzero(result.reservedBytes, 7)) {
      throw const SecureCommunicationNativeException(
        operation: 'session_receive_protected_result',
        code: 4,
      );
    }
    try {
      CryptoNativeMemoryProtection.fromCode(result.protection);
    } on ArgumentError {
      throw const SecureCommunicationNativeException(
        operation: 'session_receive_protected_result',
        code: 4,
      );
    }
  }

  void _validateCertificate(Uint8List bytes, String name) {
    _validateBoundedNonempty(
      bytes,
      _secureCommunicationCertificateCapacity,
      name,
    );
  }

  void _validateFixedNonzero(Uint8List bytes, int expectedLength, String name) {
    if (bytes.length != expectedLength || bytes.every((byte) => byte == 0)) {
      throw ArgumentError.value(bytes.length, name);
    }
  }

  void _validateBoundedNonempty(Uint8List bytes, int maximum, String name) {
    if (bytes.isEmpty || bytes.length > maximum) {
      throw ArgumentError.value(bytes.length, name);
    }
  }

  int _validateEpoch(int epoch) {
    SecureCommunicationLimits.requireUint64(epoch, 'epoch');
    return epoch;
  }

  void _validateSessionResult(int handle, int epoch, int phase) {
    if (handle == 0 || !SecureCommunicationLimits.isValidUint64(handle)) {
      throw const SecureCommunicationNativeException(
        operation: 'session_handle',
        code: 4,
      );
    }
    _validateEpoch(epoch);
    if (phase < 1 || phase > 6) {
      throw const SecureCommunicationNativeException(
        operation: 'session_phase',
        code: 4,
      );
    }
  }

  Uint8List _readNativeOutput(
    _NativeBuffer output,
    Pointer<IntPtr> outputLength,
    int maximum,
    String operation,
  ) {
    final length = outputLength.value;
    if (length <= 0 || length > maximum || length > output.length) {
      throw SecureCommunicationNativeException(operation: operation, code: 2);
    }
    return output.bytes.sublist(0, length);
  }

  void _validateInvitationInput(
    Uint8List reference,
    Uint8List package,
    Uint8List offer,
  ) {
    if (reference.length != _secureCommunicationKeyPackageReferenceBytes ||
        reference.every((byte) => byte == 0) ||
        package.isEmpty ||
        package.length > SecureCommunicationLimits.maxKeyPackageBytes ||
        offer.length > SecureCommunicationLimits.maxTransportOfferBytes) {
      throw ArgumentError('Key package input is invalid.');
    }
  }

  AuthenticatedInvitationMetadata _toAuthenticatedInvitation(
    CvtSecureCommunicationInvitationVerificationResultV1 result,
  ) {
    final flags = result.verificationFlags;
    return AuthenticatedInvitationMetadata.fromNative(
      invitationId: _copyArray(
        result.invitationId,
        _secureCommunicationInvitationIdBytes,
      ),
      keyPackageReference: _copyArray(
        result.keyPackageReference,
        _secureCommunicationKeyPackageReferenceBytes,
      ),
      rootPublicKey: _copyArray(
        result.rootPublicKey,
        _secureCommunicationRootPublicKeyBytes,
      ),
      certificateHash: _copyArray(
        result.certificateHash,
        _secureCommunicationHashBytes,
      ),
      predecessorHash: _copyArray(
        result.predecessorHash,
        _secureCommunicationHashBytes,
      ),
      mlsLeafSignaturePublicKey: _copyArray(
        result.mlsLeafSignaturePublicKey,
        _secureCommunicationRootPublicKeyBytes,
      ),
      keyPackageHash: _copyArray(
        result.keyPackageHash,
        _secureCommunicationHashBytes,
      ),
      certificateSerial: result.certificateSerial,
      suiteId: result.suiteId,
      verificationFlags: flags,
    );
  }

  void _validateVerificationResult(
    CvtSecureCommunicationInvitationVerificationResultV1 result,
  ) {
    _validateResultHeader(
      result.header,
      sizeOf<CvtSecureCommunicationInvitationVerificationResultV1>(),
    );
    if (result.reservedUint16 != 0 ||
        result.verificationFlags &
                ~_secureCommunicationKnownVerificationFlags !=
            0) {
      throw const SecureCommunicationNativeException(
        operation: 'invitation_verification_result',
        code: 4,
      );
    }
  }

  void _requireCapability(int capability, String operation) {
    if (!capabilitySnapshot.has(capability)) {
      throw SecureCommunicationNativeException(
        operation: operation,
        code: SecureCommunicationNativeException.unavailableCode,
      );
    }
  }

  void _check(int code, String operation) {
    if (code != 0) {
      throw SecureCommunicationNativeException(
        operation: operation,
        code: code,
      );
    }
  }
}

void secureCommunicationCheck(int code, String operation) {
  if (code != 0) {
    throw SecureCommunicationNativeException(operation: operation, code: code);
  }
}

void secureCommunicationValidateLength(int actual, int capacity) {
  if (actual <= 0 || actual > capacity) {
    throw const SecureCommunicationNativeException(
      operation: 'output_length',
      code: 2,
    );
  }
}

final class _FfiPrivateInvitationHandle
    implements NativePrivateInvitationHandle {
  _FfiPrivateInvitationHandle(this._handle) {
    if (_handle == 0) {
      throw const SecureCommunicationNativeException(
        operation: 'invitation_handle',
        code: 9,
      );
    }
    _finalizer.attach(this, _handle, detach: this);
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    _destroyInvitationHandle(handle, throwOnError: false);
  });

  int _handle;
  bool _disposed = false;

  @override
  CommunicationNativeReference get nativeReference =>
      CommunicationNativeReference(() {
        _requireActive();
        return _handle;
      });

  void _requireActive() {
    if (_disposed || _handle == 0) {
      throw const SecureCommunicationNativeException(
        operation: 'invitation_handle',
        code: 9,
      );
    }
  }

  @override
  void dispose() {
    if (_handle == 0) {
      return;
    }
    _disposed = true;
    _finalizer.detach(this);
    final handle = _handle;
    _handle = 0;
    try {
      _destroyInvitationHandle(handle, throwOnError: true);
    } on Object {
      _handle = handle;
      _finalizer.attach(this, handle, detach: this);
      rethrow;
    }
  }

  @override
  String toString() => 'PrivateInvitationHandle(<opaque>)';
}

final class _FfiMlsSessionHandle implements MlsSessionHandle {
  _FfiMlsSessionHandle(
    this.handle,
    this._epoch,
    this._phase, {
    this.ephemeral = false,
  }) {
    if (handle == 0 || !SecureCommunicationLimits.isValidUint64(handle)) {
      throw const SecureCommunicationNativeException(
        operation: 'session_handle',
        code: 4,
      );
    }
    _finalizer.attach(this, handle, detach: this);
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    _destroyMlsSessionHandle(handle, throwOnError: false);
  });

  final int handle;
  final bool ephemeral;
  int _epoch;
  int _phase;
  final _lifecycle = SecureCommunicationNativeSessionLifecycle();

  @override
  int get epoch => _epoch;

  @override
  int get phase => _phase;

  void _updateStatus(MlsSessionStatus status) {
    _epoch = status.epoch;
    _phase = status.phase;
  }

  void _markFrozen() {
    _phase = 6;
    _lifecycle.markFrozen();
  }

  void _requireActive() => _lifecycle.requireUsable();

  @override
  void dispose() {
    if (!_lifecycle.beginDispose()) {
      return;
    }
    _finalizer.detach(this);
    try {
      _destroyMlsSessionHandle(handle, throwOnError: true);
    } on Object {
      _lifecycle.cancelDispose();
      _finalizer.attach(this, handle, detach: this);
      rethrow;
    }
  }

  @override
  String toString() => 'MlsSessionHandle(<opaque>)';
}

final class _FfiCommunicationIdentityHandle
    implements NativeCommunicationIdentityHandle {
  _FfiCommunicationIdentityHandle(this._handle) {
    if (_handle == 0) {
      throw const SecureCommunicationNativeException(
        operation: 'identity_handle',
        code: 9,
      );
    }
    _finalizer.attach(this, _handle, detach: this);
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    _destroyIdentityHandle(handle, throwOnError: false);
  });

  int _handle;
  bool _disposed = false;

  @override
  Uint8List exportCertificate() => _exportBytes(
    capacity: SecureCommunicationNativeGateway
        ._secureCommunicationCertificateCapacity,
    operationName: 'identity_export_certificate',
    operation: cvtSecureCommunicationIdentityExportCertificate,
  );

  @override
  Uint8List exportRootPublicKey() {
    final bytes = _exportBytes(
      capacity: SecureCommunicationNativeGateway
          ._secureCommunicationRootPublicKeyBytes,
      operationName: 'identity_export_root_public_key',
      operation: cvtSecureCommunicationIdentityExportRootPublicKey,
    );
    if (bytes.length !=
        SecureCommunicationNativeGateway
            ._secureCommunicationRootPublicKeyBytes) {
      throw const SecureCommunicationNativeException(
        operation: 'identity_root_key_length',
        code: 2,
      );
    }
    return bytes;
  }

  Uint8List _exportBytes({
    required int capacity,
    required String operationName,
    required int Function(
      Pointer<CvtSecureCommunicationIdentityExportRequestV1>,
    )
    operation,
  }) {
    _requireActive();
    final output = _NativeBuffer(capacity);
    final outputLength = calloc<IntPtr>();
    final request = calloc<CvtSecureCommunicationIdentityExportRequestV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationIdentityExportRequestV1>(),
      );
      request.ref
        ..handle = _handle
        ..output = output.pointer
        ..outputCapacity = output.length
        ..outputLength = outputLength;
      secureCommunicationCheck(operation(request), operationName);
      secureCommunicationValidateLength(outputLength.value, output.length);
      return output.bytes.sublist(0, outputLength.value);
    } finally {
      output.dispose();
      calloc.free(outputLength);
      calloc.free(request);
    }
  }

  void _requireActive() {
    if (_disposed || _handle == 0) {
      throw const SecureCommunicationNativeException(
        operation: 'identity_handle',
        code: 9,
      );
    }
  }

  @override
  CommunicationNativeReference get nativeReference =>
      CommunicationNativeReference(() {
        _requireActive();
        return _handle;
      });

  @override
  void dispose() {
    if (_handle == 0) {
      return;
    }
    _disposed = true;
    _finalizer.detach(this);
    final handle = _handle;
    _handle = 0;
    try {
      _destroyIdentityHandle(handle, throwOnError: true);
    } on Object {
      _handle = handle;
      _finalizer.attach(this, handle, detach: this);
      rethrow;
    }
  }

  @override
  String toString() => 'CommunicationIdentityHandle(<opaque>)';
}

void _destroyIdentityHandle(int handle, {required bool throwOnError}) {
  final request = calloc<CvtSecureCommunicationIdentityDestroyRequestV1>();
  try {
    _initializeHeader(
      request.ref.header,
      sizeOf<CvtSecureCommunicationIdentityDestroyRequestV1>(),
    );
    request.ref.handle = handle;
    final code = cvtSecureCommunicationIdentityDestroy(request);
    if (throwOnError) {
      secureCommunicationCheck(code, 'identity_destroy');
    }
  } finally {
    calloc.free(request);
  }
}

void _destroyInvitationHandle(int handle, {required bool throwOnError}) {
  final request = calloc<CvtSecureCommunicationInvitationDestroyRequestV1>();
  try {
    _initializeHeader(
      request.ref.header,
      sizeOf<CvtSecureCommunicationInvitationDestroyRequestV1>(),
    );
    request.ref.handle = handle;
    final code = cvtSecureCommunicationInvitationDestroy(request);
    if (throwOnError) {
      secureCommunicationCheck(code, 'invitation_destroy');
    }
  } finally {
    calloc.free(request);
  }
}

void _destroyMlsSessionHandle(int handle, {required bool throwOnError}) {
  final request = calloc<CvtSecureCommunicationMlsSessionDestroyRequestV1>();
  try {
    _initializeHeader(
      request.ref.header,
      sizeOf<CvtSecureCommunicationMlsSessionDestroyRequestV1>(),
    );
    request.ref.handle = handle;
    final code = cvtSecureCommunicationMlsSessionDestroy(request);
    if (throwOnError) {
      secureCommunicationCheck(code, 'session_destroy');
    }
  } finally {
    calloc.free(request);
  }
}

void _initializeHeader(CvtSecureCommunicationAbiHeader header, int size) {
  header
    ..structSize = size
    ..abiVersion = secureCommunicationExpectedAbiVersion
    ..reserved = 0;
}

void _validateResultHeader(
  CvtSecureCommunicationAbiHeader header,
  int expectedSize,
) {
  if (header.structSize != expectedSize ||
      header.abiVersion != secureCommunicationExpectedAbiVersion ||
      header.reserved != 0) {
    throw const SecureCommunicationNativeException(
      operation: 'abi_result_header',
      code: 4,
    );
  }
}

Uint8List _copyArray(Array<Uint8> source, int length) {
  final output = Uint8List(length);
  for (var index = 0; index < length; index += 1) {
    output[index] = source[index];
  }
  return output;
}

bool _arrayHasNonzero(Array<Uint8> source, int length) {
  for (var index = 0; index < length; index += 1) {
    if (source[index] != 0) {
      return true;
    }
  }
  return false;
}

final class _NativeBuffer {
  factory _NativeBuffer(int length) {
    if (length < 0) {
      throw ArgumentError.value(length, 'length');
    }
    return _NativeBuffer._(length, calloc<Uint8>(math.max(1, length)));
  }

  _NativeBuffer._(this.length, this.pointer);

  factory _NativeBuffer.fromBytes(Uint8List bytes) {
    final buffer = _NativeBuffer(bytes.length);
    buffer.bytes.setAll(0, bytes);
    return buffer;
  }

  final int length;
  final Pointer<Uint8> pointer;
  bool _disposed = false;

  Uint8List get bytes {
    if (_disposed) {
      throw StateError('Native buffer is disposed.');
    }
    return pointer.asTypedList(length);
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    try {
      cvtSecureCommunicationZero(pointer, length);
    } finally {
      calloc.free(pointer);
    }
  }
}
