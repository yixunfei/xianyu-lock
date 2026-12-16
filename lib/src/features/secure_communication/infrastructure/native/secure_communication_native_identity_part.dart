part of 'secure_communication_native_ffi.dart';

mixin _SecureCommunicationNativeIdentityMixin
    on _SecureCommunicationNativeSupportMixin {
  CommunicationIdentityHandle createIdentity({
    required int notBeforeSlot,
    required int notAfterSlot,
  }) {
    _requireCapability(
      SecureCommunicationNativeCapability.identity,
      'identity_create',
    );
    SecureCommunicationLimits.requireUint64(notBeforeSlot, 'notBeforeSlot');
    SecureCommunicationLimits.requireUint64(notAfterSlot, 'notAfterSlot');
    if (notAfterSlot <= notBeforeSlot) {
      throw ArgumentError('Identity validity window is invalid.');
    }
    final request = calloc<CvtSecureCommunicationIdentityCreateRequestV1>();
    final result = calloc<CvtSecureCommunicationIdentityCreateResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationIdentityCreateRequestV1>(),
      );
      request.ref
        ..notBeforeSlot = notBeforeSlot
        ..notAfterSlot = notAfterSlot;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationIdentityCreateResultV1>(),
      );
      _check(
        cvtSecureCommunicationIdentityCreate(request, result),
        'identity_create',
      );
      _validateResultHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationIdentityCreateResultV1>(),
      );
      return _FfiCommunicationIdentityHandle(result.ref.handle);
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  }

  PrivateInvitationHandle createInvitation({
    required CommunicationIdentityHandle identity,
    required Uint8List keyPackageReference,
    required Uint8List keyPackage,
    required int createdSlot,
    required int expiresSlot,
    required int capabilities,
    required Uint8List transportOffer,
  }) {
    _requireCapability(
      SecureCommunicationNativeCapability.invitation,
      'invitation_create',
    );
    if (identity is! NativeCommunicationIdentityHandle) {
      throw ArgumentError.value(identity, 'identity');
    }
    final identityHandle = identity.nativeReference.handleForNativePlatformUse;
    SecureCommunicationLimits.requireUint64(createdSlot, 'createdSlot');
    SecureCommunicationLimits.requireUint64(expiresSlot, 'expiresSlot');
    SecureCommunicationLimits.requireUint64(capabilities, 'capabilities');
    _validateInvitationInput(keyPackageReference, keyPackage, transportOffer);
    final reference = _NativeBuffer.fromBytes(keyPackageReference);
    final package = _NativeBuffer.fromBytes(keyPackage);
    final offer = _NativeBuffer.fromBytes(transportOffer);
    final request = calloc<CvtSecureCommunicationInvitationCreateRequestV1>();
    final result = calloc<CvtSecureCommunicationInvitationCreateResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationInvitationCreateRequestV1>(),
      );
      request.ref
        ..identityHandle = identityHandle
        ..keyPackageReference = reference.pointer
        ..keyPackage = package.pointer
        ..keyPackageLength = package.length
        ..createdSlot = createdSlot
        ..expiresSlot = expiresSlot
        ..capabilities = capabilities
        ..transportOffer = offer.pointer
        ..transportOfferLength = offer.length;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationInvitationCreateResultV1>(),
      );
      _check(
        cvtSecureCommunicationInvitationCreate(request, result),
        'invitation_create',
      );
      _validateResultHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationInvitationCreateResultV1>(),
      );
      return _FfiPrivateInvitationHandle(result.ref.handle);
    } finally {
      reference.dispose();
      package.dispose();
      offer.dispose();
      calloc.free(request);
      calloc.free(result);
    }
  }

  AuthenticatedInvitationMetadata authenticateInvitation(
    PrivateInvitationHandle invitation, {
    required int currentSlot,
  }) {
    _requireCapability(
      SecureCommunicationNativeCapability.invitation,
      'invitation_verify',
    );
    SecureCommunicationLimits.requireUint64(currentSlot, 'currentSlot');
    if (invitation is! _FfiPrivateInvitationHandle) {
      throw ArgumentError.value(invitation, 'invitation');
    }
    invitation._requireActive();
    final request = calloc<CvtSecureCommunicationInvitationVerifyRequestV1>();
    final result =
        calloc<CvtSecureCommunicationInvitationVerificationResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationInvitationVerifyRequestV1>(),
      );
      request.ref
        ..invitationHandle = invitation._handle
        ..currentSlot = currentSlot;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationInvitationVerificationResultV1>(),
      );
      _check(
        cvtSecureCommunicationInvitationVerify(request, result),
        'invitation_verify',
      );
      _validateVerificationResult(result.ref);
      return _toAuthenticatedInvitation(result.ref);
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  }

  AuthenticatedInvitationMetadata authenticateInvitationTrusted(
    PrivateInvitationHandle invitation, {
    required int currentSlot,
    required Uint8List trustedRootPublicKey,
    Uint8List? predecessorCertificate,
    required Uint8List expectedMlsLeafSignaturePublicKey,
  }) {
    _requireCapability(
      SecureCommunicationNativeCapability.invitation,
      'invitation_verify_trusted',
    );
    SecureCommunicationLimits.requireUint64(currentSlot, 'currentSlot');
    if (invitation is! _FfiPrivateInvitationHandle) {
      throw ArgumentError.value(invitation, 'invitation');
    }
    invitation._requireActive();
    _validateFixedNonzero(
      trustedRootPublicKey,
      _secureCommunicationRootPublicKeyBytes,
      'trustedRootPublicKey',
    );
    _validateFixedNonzero(
      expectedMlsLeafSignaturePublicKey,
      _secureCommunicationRootPublicKeyBytes,
      'expectedMlsLeafSignaturePublicKey',
    );
    if (predecessorCertificate != null) {
      _validateCertificate(predecessorCertificate, 'predecessorCertificate');
    }
    final root = _NativeBuffer.fromBytes(trustedRootPublicKey);
    final predecessor = predecessorCertificate == null
        ? null
        : _NativeBuffer.fromBytes(predecessorCertificate);
    final leaf = _NativeBuffer.fromBytes(expectedMlsLeafSignaturePublicKey);
    final request =
        calloc<CvtSecureCommunicationInvitationTrustedVerifyRequestV1>();
    final result =
        calloc<CvtSecureCommunicationInvitationVerificationResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationInvitationTrustedVerifyRequestV1>(),
      );
      request.ref
        ..invitationHandle = invitation._handle
        ..currentSlot = currentSlot
        ..trustedRootPublicKey = root.pointer
        ..predecessorCertificate = predecessor?.pointer ?? nullptr
        ..predecessorCertificateLength = predecessor?.length ?? 0
        ..expectedMlsLeafSignaturePublicKey = leaf.pointer;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationInvitationVerificationResultV1>(),
      );
      _check(
        cvtSecureCommunicationInvitationVerifyTrusted(request, result),
        'invitation_verify_trusted',
      );
      _validateVerificationResult(result.ref);
      final metadata = _toAuthenticatedInvitation(result.ref);
      if (!metadata.readyForMlsAdmission) {
        throw const SecureCommunicationNativeException(
          operation: 'invitation_trusted_facts',
          code: 4,
        );
      }
      return metadata;
    } finally {
      root.dispose();
      predecessor?.dispose();
      leaf.dispose();
      calloc.free(request);
      calloc.free(result);
    }
  }

  SecureCommunicationCapsuleFacts inspectCapsule(Uint8List bytes) {
    _requireCapability(
      SecureCommunicationNativeCapability.capsuleInspection,
      'capsule_inspect',
    );
    if (bytes.isEmpty ||
        bytes.length > SecureCommunicationLimits.maxCapsuleBytes) {
      throw ArgumentError.value(bytes.length, 'bytes.length');
    }
    final input = _NativeBuffer.fromBytes(bytes);
    final request = calloc<CvtSecureCommunicationCapsuleInspectRequestV1>();
    final result = calloc<CvtSecureCommunicationCapsuleInspectionResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationCapsuleInspectRequestV1>(),
      );
      request.ref
        ..input = input.pointer
        ..inputLength = input.length;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationCapsuleInspectionResultV1>(),
      );
      _check(
        cvtSecureCommunicationCapsuleInspect(request, result),
        'capsule_inspect',
      );
      _validateResultHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationCapsuleInspectionResultV1>(),
      );
      if (result.ref.encodedBytes != bytes.length) {
        throw const SecureCommunicationNativeException(
          operation: 'capsule_length',
          code: 2,
        );
      }
      return SecureCommunicationCapsuleFacts(
        bucketId: result.ref.bucketId,
        encodedBytes: result.ref.encodedBytes,
      );
    } finally {
      input.dispose();
      calloc.free(request);
      calloc.free(result);
    }
  }
}
