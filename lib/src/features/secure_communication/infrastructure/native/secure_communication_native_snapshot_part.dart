part of 'secure_communication_native_ffi.dart';

mixin _SecureCommunicationNativeSnapshotMixin
    on _SecureCommunicationNativeSupportMixin {
  Uint8List exportSnapshot({required MlsSessionHandle session}) {
    _requireDurableMlsProvider('snapshot_export');
    final handle = _requireSession(session);
    final output = _NativeBuffer(
      SecureCommunicationLimits.maxSessionSnapshotBytes,
    );
    final outputLength = calloc<IntPtr>();
    final request =
        calloc<CvtSecureCommunicationMlsSessionSnapshotExportRequestV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionSnapshotExportRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..output = output.pointer
        ..outputCapacity = output.length
        ..outputLength = outputLength;
      _check(
        cvtSecureCommunicationMlsSessionSnapshotExport(request),
        'snapshot_export',
      );
      _validateResultHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionSnapshotExportRequestV1>(),
      );
      return _readNativeOutput(
        output,
        outputLength,
        SecureCommunicationLimits.maxSessionSnapshotBytes,
        'snapshot_output',
      );
    } finally {
      output.dispose();
      calloc.free(outputLength);
      calloc.free(request);
    }
  }

  MlsSessionHandle restoreSession({
    required CommunicationIdentityHandle localIdentity,
    required MlsSessionSnapshot snapshot,
  }) {
    _requireDurableMlsProvider('session_restore');
    final identity = _requireIdentity(localIdentity);
    final snapshotBuffer = _NativeBuffer.fromBytes(snapshot.bytes);
    final receiptBuffer = _NativeBuffer.fromBytes(snapshot.receipt);
    final request = calloc<CvtSecureCommunicationMlsSessionRestoreRequestV1>();
    final result = calloc<CvtSecureCommunicationMlsSessionRestoreResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionRestoreRequestV1>(),
      );
      request.ref
        ..localIdentityHandle =
            identity.nativeReference.handleForNativePlatformUse
        ..snapshot = snapshotBuffer.pointer
        ..snapshotLength = snapshotBuffer.length
        ..trustedReceipt = receiptBuffer.pointer
        ..trustedReceiptLength = receiptBuffer.length;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionRestoreResultV1>(),
      );
      _check(
        cvtSecureCommunicationMlsSessionRestore(request, result),
        'session_restore',
      );
      _validateResultHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsSessionRestoreResultV1>(),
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
      );
    } finally {
      snapshotBuffer.dispose();
      receiptBuffer.dispose();
      calloc.free(request);
      calloc.free(result);
    }
  }

  MlsProviderSnapshot exportProviderSnapshot({
    required MlsSessionHandle session,
    required Uint8List trustedReceipt,
  }) {
    _requireDurableMlsProvider('provider_snapshot_export');
    final handle = _requireSession(session);
    _validateBoundedNonempty(
      trustedReceipt,
      SecureCommunicationLimits.maxControlBytes,
      'trustedReceipt',
    );
    final receipt = _NativeBuffer.fromBytes(trustedReceipt);
    final output = _NativeBuffer(_providerSnapshotCapacity());
    final outputLength = calloc<IntPtr>();
    final request =
        calloc<CvtSecureCommunicationMlsProviderSnapshotExportRequestV1>();
    final result =
        calloc<CvtSecureCommunicationMlsProviderSnapshotExportResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsProviderSnapshotExportRequestV1>(),
      );
      request.ref
        ..sessionHandle = handle
        ..trustedReceipt = receipt.pointer
        ..trustedReceiptLength = receipt.length
        ..output = output.pointer
        ..outputCapacity = output.length
        ..outputLength = outputLength;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsProviderSnapshotExportResultV1>(),
      );
      _check(
        cvtSecureCommunicationMlsProviderSnapshotExport(request, result),
        'provider_snapshot_export',
      );
      _validateResultHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsProviderSnapshotExportResultV1>(),
      );
      if (_arrayHasNonzero(result.ref.reservedBytes, 7)) {
        throw const SecureCommunicationNativeException(
          operation: 'provider_snapshot_export_result',
          code: 4,
        );
      }
      final bytes = _readNativeOutput(
        output,
        outputLength,
        SecureCommunicationLimits.maxProviderSnapshotBytes,
        'provider_snapshot_output',
      );
      final digest = _copyArray(result.ref.snapshotDigest, 32);
      _validateFixedNonzero(digest, 32, 'providerSnapshotDigest');
      return MlsProviderSnapshot(
        bytes: bytes,
        digest: digest,
        trustedReceipt: Uint8List.fromList(trustedReceipt),
        epoch: _validateEpoch(result.ref.epoch),
        phase: result.ref.phase,
      );
    } finally {
      receipt.dispose();
      output.dispose();
      calloc.free(outputLength);
      calloc.free(request);
      calloc.free(result);
    }
  }

  MlsSessionHandle restoreProviderSnapshot({
    required CommunicationIdentityHandle localIdentity,
    required Uint8List peerCertificate,
    required Uint8List peerLeafSignaturePublicKey,
    required Uint8List trustedRootPublicKey,
    Uint8List? predecessorCertificate,
    required int currentSlot,
    required MlsSessionRole role,
    required MlsSessionSnapshot expectedMetadata,
    required MlsProviderSnapshot snapshot,
  }) {
    _requireDurableMlsProvider('provider_snapshot_restore');
    final identity = _requireIdentity(localIdentity);
    _validateProviderSnapshotRestoreInputs(
      peerCertificate: peerCertificate,
      peerLeafSignaturePublicKey: peerLeafSignaturePublicKey,
      trustedRootPublicKey: trustedRootPublicKey,
      predecessorCertificate: predecessorCertificate,
      currentSlot: currentSlot,
    );
    final peer = _NativeBuffer.fromBytes(peerCertificate);
    final leaf = _NativeBuffer.fromBytes(peerLeafSignaturePublicKey);
    final root = _NativeBuffer.fromBytes(trustedRootPublicKey);
    final predecessor = predecessorCertificate == null
        ? null
        : _NativeBuffer.fromBytes(predecessorCertificate);
    final metadata = _NativeBuffer.fromBytes(expectedMetadata.bytes);
    final receipt = _NativeBuffer.fromBytes(snapshot.trustedReceipt);
    final providerSnapshot = _NativeBuffer.fromBytes(snapshot.bytes);
    final request =
        calloc<CvtSecureCommunicationMlsProviderSnapshotRestoreRequestV1>();
    final result =
        calloc<CvtSecureCommunicationMlsProviderSnapshotRestoreResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationMlsProviderSnapshotRestoreRequestV1>(),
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
        ..currentSlot = currentSlot
        ..role = _roleValue(role)
        ..expectedMetadata = metadata.pointer
        ..expectedMetadataLength = metadata.length
        ..trustedReceipt = receipt.pointer
        ..trustedReceiptLength = receipt.length
        ..snapshot = providerSnapshot.pointer
        ..snapshotLength = providerSnapshot.length;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsProviderSnapshotRestoreResultV1>(),
      );
      _check(
        cvtSecureCommunicationMlsProviderSnapshotRestore(request, result),
        'provider_snapshot_restore',
      );
      _validateResultHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationMlsProviderSnapshotRestoreResultV1>(),
      );
      if (_arrayHasNonzero(result.ref.reservedBytes, 7)) {
        throw const SecureCommunicationNativeException(
          operation: 'provider_snapshot_restore_result',
          code: 4,
        );
      }
      _validateSessionResult(
        result.ref.handle,
        result.ref.epoch,
        result.ref.phase,
      );
      return _FfiMlsSessionHandle(
        result.ref.handle,
        result.ref.epoch,
        result.ref.phase,
      );
    } finally {
      peer.dispose();
      leaf.dispose();
      root.dispose();
      predecessor?.dispose();
      metadata.dispose();
      receipt.dispose();
      providerSnapshot.dispose();
      calloc.free(request);
      calloc.free(result);
    }
  }

  void _validateProviderSnapshotRestoreInputs({
    required Uint8List peerCertificate,
    required Uint8List peerLeafSignaturePublicKey,
    required Uint8List trustedRootPublicKey,
    required Uint8List? predecessorCertificate,
    required int currentSlot,
  }) {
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
    SecureCommunicationLimits.requireUint64(currentSlot, 'currentSlot');
  }
}
