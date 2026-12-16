part of 'secure_communication_native_ffi.dart';

mixin _SecureCommunicationNativeCommitMixin
    on _SecureCommunicationNativeSupportMixin {
  MlsCommitPreparation prepareCommit({required MlsSessionHandle session}) {
    _requireMlsProvider('commit_prepare');
    final handle = _requireSession(session);
    final output = _NativeBuffer(SecureCommunicationLimits.maxMlsWireBytes);
    final outputLength = calloc<IntPtr>();
    final request =
        calloc<CvtSecureCommunicationMlsSessionCommitPrepareRequestV1>();
    final result =
        calloc<CvtSecureCommunicationMlsSessionCommitPrepareResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCommitPrepareRequestV1>(),
      );
      request.ref.sessionHandle = handle;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCommitPrepareResultV1>(),
      );
      result.ref
        ..output = output.pointer
        ..outputCapacity = output.length
        ..outputLength = outputLength;
      _check(
        cvtSecureCommunicationMlsSessionCommitPrepare(request, result),
        'commit_prepare',
      );
      _validateResultHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCommitPrepareResultV1>(),
      );
      final preparation = MlsCommitPreparation(
        commit: _readNativeOutput(
          output,
          outputLength,
          SecureCommunicationLimits.maxMlsWireBytes,
          'commit_output',
        ),
        digest: _copyArray(result.ref.digest, 32),
        epoch: _validateEpoch(result.ref.epoch),
      );
      _refreshSessionHandle(session);
      return preparation;
    } finally {
      output.dispose();
      calloc.free(outputLength);
      calloc.free(request);
      calloc.free(result);
    }
  }

  void confirmCommitEnqueued({
    required MlsSessionHandle session,
    required Uint8List commitDigest,
    required int updateSlot,
  }) {
    _requireMlsProvider('commit_confirm');
    final handle = _requireSession(session);
    _validateFixedNonzero(commitDigest, 32, 'commitDigest');
    SecureCommunicationLimits.requireUint64(updateSlot, 'updateSlot');
    final digest = _NativeBuffer.fromBytes(commitDigest);
    final request =
        calloc<CvtSecureCommunicationMlsSessionCommitConfirmRequestV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCommitConfirmRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..commitDigest = digest.pointer
        ..updateSlot = updateSlot;
      _check(
        cvtSecureCommunicationMlsSessionCommitConfirm(request),
        'commit_confirm',
      );
      _refreshSessionHandle(session);
    } finally {
      digest.dispose();
      calloc.free(request);
    }
  }

  MlsCommitDisposition receiveCommit({
    required MlsSessionHandle session,
    required Uint8List commit,
  }) {
    _requireMlsProvider('commit_receive');
    final handle = _requireSession(session);
    _validateBoundedNonempty(
      commit,
      SecureCommunicationLimits.maxMlsWireBytes,
      'commit',
    );
    final input = _NativeBuffer.fromBytes(commit);
    final request =
        calloc<CvtSecureCommunicationMlsSessionCommitReceiveRequestV1>();
    final result =
        calloc<CvtSecureCommunicationMlsSessionCommitReceiveResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCommitReceiveRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..commit = input.pointer
        ..commitLength = input.length;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCommitReceiveResultV1>(),
      );
      _check(
        cvtSecureCommunicationMlsSessionCommitReceive(request, result),
        'commit_receive',
      );
      _validateResultHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCommitReceiveResultV1>(),
      );
      if (_arrayHasNonzero(result.ref.reservedBytes, 7)) {
        throw const SecureCommunicationNativeException(
          operation: 'commit_receive_result',
          code: 4,
        );
      }
      _validateEpoch(result.ref.epoch);
      final disposition = switch (result.ref.disposition) {
        1 => MlsCommitDisposition.applied,
        2 => MlsCommitDisposition.duplicate,
        _ => throw const SecureCommunicationNativeException(
          operation: 'commit_disposition',
          code: 4,
        ),
      };
      _refreshSessionHandle(session);
      return disposition;
    } finally {
      input.dispose();
      calloc.free(request);
      calloc.free(result);
    }
  }

  void acknowledgeCommit({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) {
    _requireMlsProvider('commit_ack');
    final handle = _requireSession(session);
    _validateBoundedNonempty(
      wire,
      SecureCommunicationLimits.maxMlsWireBytes,
      'wire',
    );
    final input = _NativeBuffer.fromBytes(wire);
    final request =
        calloc<CvtSecureCommunicationMlsSessionCommitAckRequestV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCommitAckRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..wire = input.pointer
        ..wireLength = input.length;
      _check(cvtSecureCommunicationMlsSessionCommitAck(request), 'commit_ack');
      _refreshSessionHandle(session);
    } finally {
      input.dispose();
      calloc.free(request);
    }
  }

  MlsCommitAckPreparation prepareCommitAck({
    required MlsSessionHandle session,
  }) {
    _requireMlsProvider('commit_ack_prepare');
    final handle = _requireSession(session);
    final output = _NativeBuffer(SecureCommunicationLimits.maxMlsWireBytes);
    final outputLength = calloc<IntPtr>();
    final request =
        calloc<CvtSecureCommunicationMlsSessionCommitAckPrepareRequestV1>();
    final result =
        calloc<CvtSecureCommunicationMlsSessionCommitAckPrepareResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCommitAckPrepareRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..output = output.pointer
        ..outputCapacity = output.length
        ..outputLength = outputLength;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCommitAckPrepareResultV1>(),
      );
      _check(
        cvtSecureCommunicationMlsSessionCommitAckPrepare(request, result),
        'commit_ack_prepare',
      );
      _validateResultHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCommitAckPrepareResultV1>(),
      );
      return MlsCommitAckPreparation(
        wire: _readNativeOutput(
          output,
          outputLength,
          SecureCommunicationLimits.maxMlsWireBytes,
          'commit_ack_output',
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

  void confirmCommitAckEnqueued({
    required MlsSessionHandle session,
    required Uint8List wireDigest,
    required int updateSlot,
  }) {
    _requireMlsProvider('commit_ack_confirm');
    final handle = _requireSession(session);
    _validateFixedNonzero(wireDigest, 32, 'commitAckDigest');
    SecureCommunicationLimits.requireUint64(updateSlot, 'updateSlot');
    final digest = _NativeBuffer.fromBytes(wireDigest);
    final request =
        calloc<CvtSecureCommunicationMlsSessionCommitAckConfirmRequestV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionCommitAckConfirmRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..wireDigest = digest.pointer
        ..updateSlot = updateSlot;
      _check(
        cvtSecureCommunicationMlsSessionCommitAckConfirm(request),
        'commit_ack_confirm',
      );
      _refreshSessionHandle(session);
    } finally {
      digest.dispose();
      calloc.free(request);
    }
  }
}
