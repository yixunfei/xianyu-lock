part of 'secure_communication_native_ffi.dart';

mixin _SecureCommunicationNativeBootstrapMixin
    on _SecureCommunicationNativeSupportMixin {
  MlsBootstrapPreparation prepareBootstrap({
    required MlsSessionHandle session,
    required Uint8List peerKeyPackage,
    required Uint8List invitationId,
    required Uint8List keyPackageReference,
  }) {
    _requireMlsProvider('bootstrap_prepare');
    final handle = _requireSession(session);
    _validateBoundedNonempty(
      peerKeyPackage,
      SecureCommunicationLimits.maxKeyPackageBytes,
      'peerKeyPackage',
    );
    _validateFixedNonzero(
      invitationId,
      _secureCommunicationInvitationIdBytes,
      'invitationId',
    );
    _validateFixedNonzero(
      keyPackageReference,
      _secureCommunicationKeyPackageReferenceBytes,
      'keyPackageReference',
    );
    final package = _NativeBuffer.fromBytes(peerKeyPackage);
    final invitation = _NativeBuffer.fromBytes(invitationId);
    final reference = _NativeBuffer.fromBytes(keyPackageReference);
    final output = _NativeBuffer(
      SecureCommunicationLimits.maxBootstrapBundleBytes,
    );
    final outputLength = calloc<IntPtr>();
    final request =
        calloc<CvtSecureCommunicationMlsSessionBootstrapPrepareRequestV1>();
    final result =
        calloc<CvtSecureCommunicationMlsSessionBootstrapPrepareResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionBootstrapPrepareRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..peerKeyPackage = package.pointer
        ..peerKeyPackageLength = package.length
        ..invitationId = invitation.pointer
        ..keyPackageReference = reference.pointer;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionBootstrapPrepareResultV1>(),
      );
      result.ref
        ..output = output.pointer
        ..outputCapacity = output.length
        ..outputLength = outputLength;
      _check(
        cvtSecureCommunicationMlsSessionBootstrapPrepare(request, result),
        'bootstrap_prepare',
      );
      _validateResultHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionBootstrapPrepareResultV1>(),
      );
      final bytes = _readNativeOutput(
        output,
        outputLength,
        SecureCommunicationLimits.maxBootstrapBundleBytes,
        'bootstrap_bundle',
      );
      final preparation = MlsBootstrapPreparation(
        bundle: bytes,
        digest: _copyArray(result.ref.bundleDigest, 32),
        epoch: _validateEpoch(result.ref.epoch),
      );
      _refreshSessionHandle(session);
      return preparation;
    } finally {
      package.dispose();
      invitation.dispose();
      reference.dispose();
      output.dispose();
      calloc.free(outputLength);
      calloc.free(request);
      calloc.free(result);
    }
  }

  void joinBootstrap({
    required MlsSessionHandle session,
    required Uint8List bundle,
  }) {
    _requireMlsProvider('bootstrap_join');
    final handle = _requireSession(session);
    _validateBoundedNonempty(
      bundle,
      SecureCommunicationLimits.maxBootstrapBundleBytes,
      'bundle',
    );
    final input = _NativeBuffer.fromBytes(bundle);
    final request =
        calloc<CvtSecureCommunicationMlsSessionBootstrapJoinRequestV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionBootstrapJoinRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..bundle = input.pointer
        ..bundleLength = input.length;
      _check(
        cvtSecureCommunicationMlsSessionBootstrapJoin(request),
        'bootstrap_join',
      );
      _refreshSessionHandle(session);
    } finally {
      input.dispose();
      calloc.free(request);
    }
  }

  MlsBootstrapAckPreparation prepareBootstrapAck({
    required MlsSessionHandle session,
  }) {
    _requireMlsProvider('bootstrap_ack_prepare');
    final handle = _requireSession(session);
    final output = _NativeBuffer(SecureCommunicationLimits.maxMlsWireBytes);
    final outputLength = calloc<IntPtr>();
    final request =
        calloc<CvtSecureCommunicationMlsSessionBootstrapAckPrepareRequestV1>();
    final result =
        calloc<CvtSecureCommunicationMlsSessionBootstrapAckPrepareResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionBootstrapAckPrepareRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..output = output.pointer
        ..outputCapacity = output.length
        ..outputLength = outputLength;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionBootstrapAckPrepareResultV1>(),
      );
      _check(
        cvtSecureCommunicationMlsSessionBootstrapAckPrepare(request, result),
        'bootstrap_ack_prepare',
      );
      _validateResultHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionBootstrapAckPrepareResultV1>(),
      );
      return MlsBootstrapAckPreparation(
        wire: _readNativeOutput(
          output,
          outputLength,
          SecureCommunicationLimits.maxMlsWireBytes,
          'bootstrap_ack_output',
        ),
        digest: _copyArray(result.ref.digest, 32),
        epoch: _validateEpoch(result.ref.epoch),
      );
    } finally {
      output.dispose();
      calloc.free(outputLength);
      calloc.free(request);
      calloc.free(result);
    }
  }

  void confirmBootstrapAckEnqueued({
    required MlsSessionHandle session,
    required Uint8List wireDigest,
    required int updateSlot,
  }) {
    _requireMlsProvider('bootstrap_ack_confirm');
    final handle = _requireSession(session);
    _validateFixedNonzero(wireDigest, 32, 'bootstrapAckDigest');
    SecureCommunicationLimits.requireUint64(updateSlot, 'updateSlot');
    final digest = _NativeBuffer.fromBytes(wireDigest);
    final request =
        calloc<CvtSecureCommunicationMlsSessionBootstrapAckConfirmRequestV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionBootstrapAckConfirmRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..wireDigest = digest.pointer
        ..updateSlot = updateSlot;
      _check(
        cvtSecureCommunicationMlsSessionBootstrapAckConfirm(request),
        'bootstrap_ack_confirm',
      );
      _refreshSessionHandle(session);
    } finally {
      digest.dispose();
      calloc.free(request);
    }
  }

  void receiveBootstrapAck({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) {
    _requireMlsProvider('bootstrap_ack_receive');
    final handle = _requireSession(session);
    _validateBoundedNonempty(
      wire,
      SecureCommunicationLimits.maxMlsWireBytes,
      'bootstrapAckWire',
    );
    final input = _NativeBuffer.fromBytes(wire);
    final request =
        calloc<CvtSecureCommunicationMlsSessionBootstrapAckReceiveRequestV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionBootstrapAckReceiveRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..wire = input.pointer
        ..wireLength = input.length;
      _check(
        cvtSecureCommunicationMlsSessionBootstrapAckReceive(request),
        'bootstrap_ack_receive',
      );
      _refreshSessionHandle(session);
    } finally {
      input.dispose();
      calloc.free(request);
    }
  }
}
