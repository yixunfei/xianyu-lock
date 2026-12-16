part of 'secure_communication_native_ffi.dart';

mixin _SecureCommunicationNativeSessionMixin
    on _SecureCommunicationNativeSupportMixin {
  MlsSessionHandle createSession({
    required CommunicationIdentityHandle localIdentity,
    required Uint8List peerCertificate,
    required Uint8List peerLeafSignaturePublicKey,
    required Uint8List trustedRootPublicKey,
    Uint8List? predecessorCertificate,
    required Uint8List conversationGeneration,
    required int currentSlot,
    required int initialEpoch,
    required MlsSessionRole role,
  }) {
    _requireMlsProvider('session_create');
    final identity = _requireIdentity(localIdentity);
    _validateCertificate(peerCertificate, 'peerCertificate');
    _validateFixedNonzero(
      peerLeafSignaturePublicKey,
      _secureCommunicationRootPublicKeyBytes,
      'peerLeafSignaturePublicKey',
    );
    _validateFixedNonzero(
      trustedRootPublicKey,
      _secureCommunicationRootPublicKeyBytes,
      'trustedRootPublicKey',
    );
    if (predecessorCertificate != null) {
      _validateCertificate(predecessorCertificate, 'predecessorCertificate');
    }
    _validateFixedNonzero(conversationGeneration, 16, 'conversationGeneration');
    SecureCommunicationLimits.requireUint64(currentSlot, 'currentSlot');
    SecureCommunicationLimits.requireUint64(initialEpoch, 'initialEpoch');
    final peer = _NativeBuffer.fromBytes(peerCertificate);
    final leaf = _NativeBuffer.fromBytes(peerLeafSignaturePublicKey);
    final root = _NativeBuffer.fromBytes(trustedRootPublicKey);
    final predecessor = predecessorCertificate == null
        ? null
        : _NativeBuffer.fromBytes(predecessorCertificate);
    final generation = _NativeBuffer.fromBytes(conversationGeneration);
    final request = calloc<CvtSecureCommunicationMlsSessionCreateRequestV1>();
    final result = calloc<CvtSecureCommunicationMlsSessionCreateResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCreateRequestV1>(),
      );
      request.ref
        ..localIdentityHandle =
            identity.nativeReference.handleForNativePlatformUse
        ..peerCertificate = peer.pointer
        ..peerCertificateLength = peer.length
        ..peerLeafSignaturePublicKey = leaf.pointer
        ..trustedRootPublicKey = root.pointer
        ..predecessorCertificate = predecessor?.pointer ?? nullptr
        ..predecessorCertificateLength = predecessor?.length ?? 0
        ..conversationGeneration = generation.pointer
        ..currentSlot = currentSlot
        ..initialEpoch = initialEpoch
        ..role = _roleValue(role);
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCreateResultV1>(),
      );
      _check(
        softwareEphemeralMode
            ? cvtSecureCommunicationMlsEphemeralSessionCreate(request, result)
            : cvtSecureCommunicationMlsSessionCreate(request, result),
        'session_create',
      );
      _validateResultHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCreateResultV1>(),
      );
      _validateSessionResult(
        result.ref.handle,
        result.ref.epoch,
        result.ref.phase,
      );
      return _FfiMlsSessionHandle(
        result.ref.handle,
        result.ref.epoch,
        result.ref.phase,
        ephemeral: softwareEphemeralMode,
      );
    } finally {
      peer.dispose();
      leaf.dispose();
      root.dispose();
      predecessor?.dispose();
      generation.dispose();
      calloc.free(request);
      calloc.free(result);
    }
  }

  @override
  MlsSessionStatus readSessionStatus({required MlsSessionHandle session}) {
    _requireMlsProvider('session_status');
    final handle = _requireSession(session);
    final request = calloc<CvtSecureCommunicationMlsSessionStatusRequestV1>();
    final result = calloc<CvtSecureCommunicationMlsSessionStatusResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionStatusRequestV1>(),
      );
      request.ref.sessionHandle = handle;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionStatusResultV1>(),
      );
      _check(
        cvtSecureCommunicationMlsSessionStatus(request, result),
        'session_status',
      );
      _validateResultHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionStatusResultV1>(),
      );
      if (_arrayHasNonzero(result.ref.reservedBytes, 7)) {
        throw const SecureCommunicationNativeException(
          operation: 'session_status_result',
          code: 4,
        );
      }
      return MlsSessionStatus(
        epoch: _validateEpoch(result.ref.epoch),
        phase: result.ref.phase,
      );
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  }

  MlsKeyPackageArtifact exportKeyPackage({required MlsSessionHandle session}) {
    _requireMlsProvider('key_package_export');
    final handle = _requireSession(session);
    final output = _NativeBuffer(SecureCommunicationLimits.maxKeyPackageBytes);
    final outputLength = calloc<IntPtr>();
    final request =
        calloc<CvtSecureCommunicationMlsSessionKeyPackageExportRequestV1>();
    final result =
        calloc<CvtSecureCommunicationMlsSessionKeyPackageExportResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionKeyPackageExportRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..output = output.pointer
        ..outputCapacity = output.length
        ..outputLength = outputLength;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionKeyPackageExportResultV1>(),
      );
      _check(
        cvtSecureCommunicationMlsSessionKeyPackageExport(request, result),
        'key_package_export',
      );
      _validateResultHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionKeyPackageExportResultV1>(),
      );
      final bytes = _readNativeOutput(
        output,
        outputLength,
        SecureCommunicationLimits.maxKeyPackageBytes,
        'key_package_output',
      );
      final reference = _copyArray(
        result.ref.keyPackageReference,
        _secureCommunicationKeyPackageReferenceBytes,
      );
      if (reference.every((byte) => byte == 0)) {
        throw const SecureCommunicationNativeException(
          operation: 'key_package_reference',
          code: 4,
        );
      }
      return MlsKeyPackageArtifact(bytes: bytes, reference: reference);
    } finally {
      output.dispose();
      calloc.free(outputLength);
      calloc.free(request);
      calloc.free(result);
    }
  }
}
