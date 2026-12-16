import 'package:cipher_vault_toolbox/src/core/security/communication_native_reference.dart';

import 'dart:typed_data';

import '../domain/secure_communication_limits.dart';

abstract interface class CommunicationIdentityHandle {
  Uint8List exportCertificate();

  Uint8List exportRootPublicKey();

  void dispose();
}

/// Refinement implemented only by the native identity wrapper. The integer is
/// intentionally unavailable on the base handle interface so callers cannot
/// persist or exchange a raw native identity value by accident.
abstract interface class NativeCommunicationIdentityHandle
    implements CommunicationIdentityHandle {
  CommunicationNativeReference get nativeReference;
}

abstract interface class PrivateInvitationHandle {
  void dispose();
}

/// Native-only refinement used when a private invitation is copied into the
/// durable Rust registry. The integer is borrowed for one FFI call and is not
/// a portable or persistable invitation identity.
abstract interface class NativePrivateInvitationHandle
    implements PrivateInvitationHandle {
  CommunicationNativeReference get nativeReference;
}

abstract final class SecureInvitationVerificationFlags {
  static const int envelopeSignatureVerified = 1 << 0;
  static const int certificateSignatureVerified = 1 << 1;
  static const int validityWindowVerified = 1 << 2;
  static const int certificateLineageComplete = 1 << 3;
  static const int mlsLeafKeyBound = 1 << 4;
  static const int trustAnchorVerified = 1 << 5;
}

final class AuthenticatedInvitationMetadata {
  /// Builds metadata from the bitfield returned by the native verifier.
  ///
  /// Security facts are derived from one result instead of being supplied as
  /// independent booleans. This prevents callers from combining facts from
  /// different invitations or claiming a native check that did not run.
  factory AuthenticatedInvitationMetadata.fromNative({
    required Uint8List invitationId,
    required Uint8List keyPackageReference,
    required Uint8List rootPublicKey,
    required Uint8List certificateHash,
    required Uint8List predecessorHash,
    required Uint8List mlsLeafSignaturePublicKey,
    required Uint8List keyPackageHash,
    required int certificateSerial,
    required int suiteId,
    required int verificationFlags,
  }) {
    const knownFlags =
        SecureInvitationVerificationFlags.envelopeSignatureVerified |
        SecureInvitationVerificationFlags.certificateSignatureVerified |
        SecureInvitationVerificationFlags.validityWindowVerified |
        SecureInvitationVerificationFlags.certificateLineageComplete |
        SecureInvitationVerificationFlags.mlsLeafKeyBound |
        SecureInvitationVerificationFlags.trustAnchorVerified;
    bool has(int flag) => (verificationFlags & flag) == flag;
    bool isZero(Uint8List value) => value.every((byte) => byte == 0);
    final predecessorIsZero = isZero(predecessorHash);
    if (invitationId.length != 16 ||
        keyPackageReference.length !=
            SecureCommunicationLimits.keyPackageReferenceBytes ||
        rootPublicKey.length != 32 ||
        certificateHash.length != 32 ||
        predecessorHash.length != 32 ||
        mlsLeafSignaturePublicKey.length != 32 ||
        keyPackageHash.length != 32 ||
        certificateSerial <= 0 ||
        !SecureCommunicationLimits.isValidUint64(certificateSerial) ||
        suiteId != 0x0003 ||
        verificationFlags < 0 ||
        verificationFlags > 0xffffffff ||
        verificationFlags & ~knownFlags != 0 ||
        isZero(invitationId) ||
        isZero(keyPackageReference) ||
        isZero(rootPublicKey) ||
        isZero(certificateHash) ||
        isZero(mlsLeafSignaturePublicKey) ||
        isZero(keyPackageHash) ||
        // Certificate serial 1 is the root of the device lineage and must
        // carry the zero predecessor sentinel. Rotated certificates must
        // carry a real predecessor hash even when lineage admission is not
        // complete yet.
        (certificateSerial == 1 ? !predecessorIsZero : predecessorIsZero) ||
        !has(SecureInvitationVerificationFlags.envelopeSignatureVerified) ||
        !has(SecureInvitationVerificationFlags.certificateSignatureVerified) ||
        !has(SecureInvitationVerificationFlags.validityWindowVerified)) {
      throw ArgumentError(
        'Authenticated invitation metadata is incomplete or invalid.',
      );
    }
    return AuthenticatedInvitationMetadata._(
      Uint8List.fromList(invitationId),
      Uint8List.fromList(keyPackageReference),
      Uint8List.fromList(rootPublicKey),
      Uint8List.fromList(certificateHash),
      Uint8List.fromList(predecessorHash),
      Uint8List.fromList(mlsLeafSignaturePublicKey),
      Uint8List.fromList(keyPackageHash),
      certificateSerial,
      suiteId,
      verificationFlags,
    );
  }

  /// Test seam for pure-Dart use-case tests. Production adapters must use
  /// [fromNative], which is fed by the native verifier result.
  factory AuthenticatedInvitationMetadata.forTesting({
    required Uint8List invitationId,
    required Uint8List keyPackageReference,
    required Uint8List rootPublicKey,
    required Uint8List certificateHash,
    required Uint8List predecessorHash,
    required Uint8List mlsLeafSignaturePublicKey,
    required Uint8List keyPackageHash,
    required int certificateSerial,
    required int suiteId,
    required int verificationFlags,
  }) => AuthenticatedInvitationMetadata.fromNative(
    invitationId: invitationId,
    keyPackageReference: keyPackageReference,
    rootPublicKey: rootPublicKey,
    certificateHash: certificateHash,
    predecessorHash: predecessorHash,
    mlsLeafSignaturePublicKey: mlsLeafSignaturePublicKey,
    keyPackageHash: keyPackageHash,
    certificateSerial: certificateSerial,
    suiteId: suiteId,
    verificationFlags: verificationFlags,
  );

  const AuthenticatedInvitationMetadata._(
    this._invitationId,
    this._keyPackageReference,
    this._rootPublicKey,
    this._certificateHash,
    this._predecessorHash,
    this._mlsLeafSignaturePublicKey,
    this._keyPackageHash,
    this.certificateSerial,
    this.suiteId,
    this._verificationFlags,
  );

  final Uint8List _invitationId;
  final Uint8List _keyPackageReference;
  final Uint8List _rootPublicKey;
  final Uint8List _certificateHash;
  final Uint8List _predecessorHash;
  final Uint8List _mlsLeafSignaturePublicKey;
  final Uint8List _keyPackageHash;
  final int certificateSerial;
  final int suiteId;
  final int _verificationFlags;

  Uint8List get invitationId => Uint8List.fromList(_invitationId);

  Uint8List get keyPackageReference => Uint8List.fromList(_keyPackageReference);

  Uint8List get rootPublicKey => Uint8List.fromList(_rootPublicKey);

  Uint8List get certificateHash => Uint8List.fromList(_certificateHash);

  Uint8List get predecessorHash => Uint8List.fromList(_predecessorHash);

  Uint8List get mlsLeafSignaturePublicKey =>
      Uint8List.fromList(_mlsLeafSignaturePublicKey);

  Uint8List get keyPackageHash => Uint8List.fromList(_keyPackageHash);

  int get verificationFlags => _verificationFlags;

  bool _hasFlag(int flag) => (_verificationFlags & flag) == flag;

  bool get envelopeSignatureVerified =>
      _hasFlag(SecureInvitationVerificationFlags.envelopeSignatureVerified);

  bool get certificateSignatureVerified =>
      _hasFlag(SecureInvitationVerificationFlags.certificateSignatureVerified);

  bool get validityWindowVerified =>
      _hasFlag(SecureInvitationVerificationFlags.validityWindowVerified);

  bool get certificateLineageComplete =>
      _hasFlag(SecureInvitationVerificationFlags.certificateLineageComplete);

  bool get mlsLeafKeyBound =>
      _hasFlag(SecureInvitationVerificationFlags.mlsLeafKeyBound);

  bool get trustedRootVerified =>
      _hasFlag(SecureInvitationVerificationFlags.trustAnchorVerified);

  bool get readyForMlsAdmission =>
      envelopeSignatureVerified &&
      certificateSignatureVerified &&
      validityWindowVerified &&
      certificateLineageComplete &&
      mlsLeafKeyBound &&
      trustedRootVerified;
}

abstract interface class SecureCommunicationIdentityGateway {
  bool get supported;

  CommunicationIdentityHandle createIdentity({
    required int notBeforeSlot,
    required int notAfterSlot,
  });

  PrivateInvitationHandle createInvitation({
    required CommunicationIdentityHandle identity,
    required Uint8List keyPackageReference,
    required Uint8List keyPackage,
    required int createdSlot,
    required int expiresSlot,
    required int capabilities,
    required Uint8List transportOffer,
  });

  AuthenticatedInvitationMetadata authenticateInvitation(
    PrivateInvitationHandle invitation, {
    required int currentSlot,
  });
}

/// Optional capability refinement implemented by native gateways. Keeping it
/// separate preserves the small identity port for test doubles while allowing
/// platforms to expose identity and invitation codecs independently.
abstract interface class SecureCommunicationIdentityCapabilityPort {
  bool get identitySupported;

  bool get invitationSupported;
}

/// Optional refinement for the admission path that can prove the two facts
/// required by MLS activation. The root key must come from a local trust store
/// and the leaf key must come from the provider; neither may be copied from a
/// peer invitation result.
abstract interface class SecureCommunicationTrustedInvitationGateway {
  AuthenticatedInvitationMetadata authenticateInvitationTrusted(
    PrivateInvitationHandle invitation, {
    required int currentSlot,
    required Uint8List trustedRootPublicKey,
    Uint8List? predecessorCertificate,
    required Uint8List expectedMlsLeafSignaturePublicKey,
  });
}

bool _identityCapabilityAvailable(SecureCommunicationIdentityGateway gateway) =>
    (gateway is SecureCommunicationIdentityCapabilityPort
            ? gateway as SecureCommunicationIdentityCapabilityPort
            : null)
        ?.identitySupported ??
    gateway.supported;

bool _invitationCapabilityAvailable(
  SecureCommunicationIdentityGateway gateway,
) => gateway is SecureCommunicationIdentityCapabilityPort
    ? (gateway as SecureCommunicationIdentityCapabilityPort).invitationSupported
    : gateway.supported;

final class CreateIdentityUseCase {
  const CreateIdentityUseCase(this.gateway);

  final SecureCommunicationIdentityGateway gateway;

  CommunicationIdentityHandle call({
    required int notBeforeSlot,
    required int notAfterSlot,
  }) {
    if (!_identityCapabilityAvailable(gateway)) {
      throw StateError(
        'Secure communication identity capability is unavailable.',
      );
    }
    SecureCommunicationLimits.requireUint64(notBeforeSlot, 'notBeforeSlot');
    SecureCommunicationLimits.requireUint64(notAfterSlot, 'notAfterSlot');
    if (notAfterSlot <= notBeforeSlot) {
      throw ArgumentError('Identity validity window is invalid.');
    }
    return gateway.createIdentity(
      notBeforeSlot: notBeforeSlot,
      notAfterSlot: notAfterSlot,
    );
  }
}

final class CreateInvitationUseCase {
  const CreateInvitationUseCase(this.gateway);

  final SecureCommunicationIdentityGateway gateway;

  PrivateInvitationHandle call({
    required CommunicationIdentityHandle identity,
    required Uint8List keyPackageReference,
    required Uint8List keyPackage,
    required int createdSlot,
    required int expiresSlot,
    required int capabilities,
    Uint8List? transportOffer,
  }) {
    if (!_invitationCapabilityAvailable(gateway)) {
      throw StateError(
        'Secure communication invitation capability is unavailable.',
      );
    }
    SecureCommunicationLimits.requireUint64(createdSlot, 'createdSlot');
    SecureCommunicationLimits.requireUint64(expiresSlot, 'expiresSlot');
    SecureCommunicationLimits.requireUint64(capabilities, 'capabilities');
    if (!SecureCommunicationLimits.isSupportedInvitationCapabilities(
      capabilities,
    )) {
      throw ArgumentError('Invitation capabilities are not supported.');
    }
    final admittedTransportOffer = transportOffer ?? Uint8List(0);
    if (keyPackageReference.length !=
            SecureCommunicationLimits.keyPackageReferenceBytes ||
        keyPackageReference.every((byte) => byte == 0) ||
        keyPackage.isEmpty ||
        keyPackage.length > SecureCommunicationLimits.maxKeyPackageBytes ||
        admittedTransportOffer.length >
            SecureCommunicationLimits.maxTransportOfferBytes ||
        expiresSlot <= createdSlot) {
      throw ArgumentError('Invitation input is outside the admitted bounds.');
    }
    return gateway.createInvitation(
      identity: identity,
      keyPackageReference: keyPackageReference,
      keyPackage: keyPackage,
      createdSlot: createdSlot,
      expiresSlot: expiresSlot,
      capabilities: capabilities,
      transportOffer: admittedTransportOffer,
    );
  }
}

final class AuthenticateInvitationUseCase {
  const AuthenticateInvitationUseCase(this.gateway);

  final SecureCommunicationIdentityGateway gateway;

  AuthenticatedInvitationMetadata call(
    PrivateInvitationHandle invitation, {
    required int currentSlot,
  }) {
    if (!_invitationCapabilityAvailable(gateway)) {
      throw StateError(
        'Secure communication verification capability is unavailable.',
      );
    }
    SecureCommunicationLimits.requireUint64(currentSlot, 'currentSlot');
    return gateway.authenticateInvitation(invitation, currentSlot: currentSlot);
  }
}

/// Runs the explicit trusted verifier. The ordinary verifier remains a
/// structural preview and deliberately cannot activate an MLS pairing.
final class AuthenticateTrustedInvitationUseCase {
  const AuthenticateTrustedInvitationUseCase(this.gateway);

  final SecureCommunicationTrustedInvitationGateway gateway;

  AuthenticatedInvitationMetadata call(
    PrivateInvitationHandle invitation, {
    required int currentSlot,
    required Uint8List trustedRootPublicKey,
    Uint8List? predecessorCertificate,
    required Uint8List expectedMlsLeafSignaturePublicKey,
  }) {
    SecureCommunicationLimits.requireUint64(currentSlot, 'currentSlot');
    _requireFixedNonzero(trustedRootPublicKey, 32, 'trustedRootPublicKey');
    _requireFixedNonzero(
      expectedMlsLeafSignaturePublicKey,
      32,
      'expectedMlsLeafSignaturePublicKey',
    );
    if (predecessorCertificate != null &&
        (predecessorCertificate.isEmpty ||
            predecessorCertificate.length > 512)) {
      throw ArgumentError.value(
        predecessorCertificate.length,
        'predecessorCertificate',
      );
    }
    final metadata = gateway.authenticateInvitationTrusted(
      invitation,
      currentSlot: currentSlot,
      trustedRootPublicKey: Uint8List.fromList(trustedRootPublicKey),
      predecessorCertificate: predecessorCertificate == null
          ? null
          : Uint8List.fromList(predecessorCertificate),
      expectedMlsLeafSignaturePublicKey: Uint8List.fromList(
        expectedMlsLeafSignaturePublicKey,
      ),
    );
    // A trusted adapter must return all facts required for MLS admission. A
    // structurally valid preview, or a result bound to a different root/leaf,
    // is never sufficient and must fail closed before pairing state changes.
    if (!metadata.readyForMlsAdmission ||
        !_sameBytes(metadata.rootPublicKey, trustedRootPublicKey) ||
        !_sameBytes(
          metadata.mlsLeafSignaturePublicKey,
          expectedMlsLeafSignaturePublicKey,
        )) {
      throw StateError('Trusted invitation admission facts are incomplete.');
    }
    return metadata;
  }
}

void _requireFixedNonzero(Uint8List value, int length, String name) {
  if (value.length != length || value.every((byte) => byte == 0)) {
    throw ArgumentError.value(value.length, name);
  }
}

bool _sameBytes(List<int> left, List<int> right) {
  if (left.length != right.length) {
    return false;
  }
  var difference = 0;
  for (var index = 0; index < left.length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0;
}
