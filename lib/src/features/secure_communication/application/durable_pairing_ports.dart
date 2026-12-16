import 'package:cipher_vault_toolbox/src/core/security/communication_native_reference.dart';

import 'dart:typed_data';

import '../domain/secure_communication_limits.dart';
import 'identity_use_cases.dart';
import 'pairing_confirmation.dart';
export 'pairing_confirmation.dart';

/// Direction of an invitation in the durable pairing registry.
enum SecureCommunicationDurableInvitationDirection {
  local(1),
  peer(2);

  const SecureCommunicationDurableInvitationDirection(this.nativeId);

  final int nativeId;
}

/// User-visible method that authorizes a persisted peer admission.
enum SecureCommunicationPairingTrustMethod {
  qrFullMatch(1),
  safetyCodeConfirmed(2);

  const SecureCommunicationPairingTrustMethod(this.nativeId);

  final int nativeId;
}

/// Which durable object is represented by an opaque pairing handle.
enum SecureCommunicationDurablePairingKind {
  invitation(1),
  admission(2);

  const SecureCommunicationDurablePairingKind(this.nativeId);

  final int nativeId;

  static SecureCommunicationDurablePairingKind fromNative(int value) {
    for (final kind in values) {
      if (kind.nativeId == value) {
        return kind;
      }
    }
    throw ArgumentError.value(value, 'handleKind');
  }
}

/// Public, bounded facts returned after native durable pairing operations.
///
/// Invitation bytes, certificates and MLS credentials are intentionally absent
/// from this value. The native admission handle is the only input accepted by
/// durable session jobs.
final class SecureCommunicationDurablePairingFacts {
  SecureCommunicationDurablePairingFacts._({
    required this.identityGeneration,
    required this.certificateSerial,
    required Uint8List invitationId,
    required Uint8List invitationDigest,
    required Uint8List admissionId,
    required Uint8List keyPackageReference,
    required Uint8List keyPackageHash,
    required Uint8List rootPublicKey,
    required Uint8List certificateHash,
    required Uint8List mlsLeafSignaturePublicKey,
    required Uint8List bindingDigest,
    required this.suiteId,
    required this.trustMethod,
    required this.kind,
    required this.verificationFlags,
  }) : _invitationId = Uint8List.fromList(invitationId),
       _invitationDigest = Uint8List.fromList(invitationDigest),
       _admissionId = Uint8List.fromList(admissionId),
       _keyPackageReference = Uint8List.fromList(keyPackageReference),
       _keyPackageHash = Uint8List.fromList(keyPackageHash),
       _rootPublicKey = Uint8List.fromList(rootPublicKey),
       _certificateHash = Uint8List.fromList(certificateHash),
       _mlsLeafSignaturePublicKey = Uint8List.fromList(
         mlsLeafSignaturePublicKey,
       ),
       _bindingDigest = Uint8List.fromList(bindingDigest) {
    if (!SecureCommunicationLimits.isValidUint64(identityGeneration) ||
        identityGeneration == 0 ||
        !SecureCommunicationLimits.isValidUint64(certificateSerial) ||
        certificateSerial == 0 ||
        suiteId != 0x0003 ||
        _invitationId.length != 16 ||
        _invitationDigest.length != 32 ||
        _admissionId.length != 16 ||
        _keyPackageReference.length !=
            SecureCommunicationLimits.keyPackageReferenceBytes ||
        _keyPackageHash.length != 32 ||
        _rootPublicKey.length != 32 ||
        _certificateHash.length != 32 ||
        _mlsLeafSignaturePublicKey.length != 32 ||
        _allZero(_invitationId) ||
        _allZero(_keyPackageReference) ||
        _allZero(_keyPackageHash) ||
        _allZero(_rootPublicKey) ||
        _allZero(_certificateHash) ||
        _allZero(_mlsLeafSignaturePublicKey) ||
        _bindingDigest.length != 32 ||
        verificationFlags < 0 ||
        verificationFlags > 0xffffffff ||
        verificationFlags & ~_knownVerificationFlags != 0) {
      throw ArgumentError('Durable pairing facts are invalid.');
    }
    if (kind == SecureCommunicationDurablePairingKind.invitation) {
      if (_allZero(_invitationDigest) ||
          !_allZero(_bindingDigest) ||
          !_allZero(_admissionId) ||
          trustMethod != 0 ||
          verificationFlags & _admissionOnlyVerificationFlags != 0) {
        throw ArgumentError('Invitation facts contain admission-only fields.');
      }
    } else if (_allZero(_admissionId) ||
        _allZero(_bindingDigest) ||
        trustMethod < 1 ||
        trustMethod > 2 ||
        verificationFlags & _trustedAdmissionVerificationFlags !=
            _trustedAdmissionVerificationFlags) {
      throw ArgumentError('Admission facts are not trusted.');
    }
  }

  static const int _knownVerificationFlags =
      SecureInvitationVerificationFlags.envelopeSignatureVerified |
      SecureInvitationVerificationFlags.certificateSignatureVerified |
      SecureInvitationVerificationFlags.validityWindowVerified |
      SecureInvitationVerificationFlags.certificateLineageComplete |
      SecureInvitationVerificationFlags.mlsLeafKeyBound |
      SecureInvitationVerificationFlags.trustAnchorVerified;

  static const int _admissionOnlyVerificationFlags =
      SecureInvitationVerificationFlags.mlsLeafKeyBound |
      SecureInvitationVerificationFlags.trustAnchorVerified;

  static const int _trustedAdmissionVerificationFlags =
      SecureInvitationVerificationFlags.envelopeSignatureVerified |
      SecureInvitationVerificationFlags.certificateSignatureVerified |
      SecureInvitationVerificationFlags.validityWindowVerified |
      SecureInvitationVerificationFlags.certificateLineageComplete |
      _admissionOnlyVerificationFlags;

  final int identityGeneration;
  final int certificateSerial;
  final Uint8List _invitationId;
  final Uint8List _invitationDigest;
  final Uint8List _admissionId;
  final Uint8List _keyPackageReference;
  final Uint8List _keyPackageHash;
  final Uint8List _rootPublicKey;
  final Uint8List _certificateHash;
  final Uint8List _mlsLeafSignaturePublicKey;
  final Uint8List _bindingDigest;
  final int suiteId;
  final int trustMethod;
  final SecureCommunicationDurablePairingKind kind;
  final int verificationFlags;

  Uint8List get invitationId => Uint8List.fromList(_invitationId);
  Uint8List get invitationDigest => Uint8List.fromList(_invitationDigest);

  Uint8List get admissionId => Uint8List.fromList(_admissionId);

  Uint8List get keyPackageReference => Uint8List.fromList(_keyPackageReference);

  Uint8List get keyPackageHash => Uint8List.fromList(_keyPackageHash);

  Uint8List get rootPublicKey => Uint8List.fromList(_rootPublicKey);

  Uint8List get certificateHash => Uint8List.fromList(_certificateHash);

  Uint8List get mlsLeafSignaturePublicKey =>
      Uint8List.fromList(_mlsLeafSignaturePublicKey);

  /// Native digest of the local authenticated admission. This is directional;
  /// it must not be compared with the other endpoint's admission digest.
  Uint8List get bindingDigest => Uint8List.fromList(_bindingDigest);

  bool hasVerificationFlag(int flag) =>
      flag > 0 && (verificationFlags & flag) == flag;

  static SecureCommunicationDurablePairingFacts fromNative({
    required int identityGeneration,
    required int certificateSerial,
    required Uint8List invitationId,
    required Uint8List invitationDigest,
    required Uint8List admissionId,
    required Uint8List keyPackageReference,
    required Uint8List keyPackageHash,
    required Uint8List rootPublicKey,
    required Uint8List certificateHash,
    required Uint8List mlsLeafSignaturePublicKey,
    required Uint8List bindingDigest,
    required int suiteId,
    required int trustMethod,
    required int handleKind,
    required int verificationFlags,
  }) => SecureCommunicationDurablePairingFacts._(
    identityGeneration: identityGeneration,
    certificateSerial: certificateSerial,
    invitationId: invitationId,
    invitationDigest: invitationDigest,
    admissionId: admissionId,
    keyPackageReference: keyPackageReference,
    keyPackageHash: keyPackageHash,
    rootPublicKey: rootPublicKey,
    certificateHash: certificateHash,
    mlsLeafSignaturePublicKey: mlsLeafSignaturePublicKey,
    bindingDigest: bindingDigest,
    suiteId: suiteId,
    trustMethod: trustMethod,
    kind: SecureCommunicationDurablePairingKind.fromNative(handleKind),
    verificationFlags: verificationFlags,
  );

  static bool _allZero(Uint8List value) => value.every((byte) => byte == 0);
}

/// Opaque process handle for one durable invitation or admission.
abstract interface class SecureCommunicationDurablePairingHandle {
  SecureCommunicationDurablePairingFacts get facts;

  void dispose();
}

/// Native-only refinement. The integer is never persisted or exposed through
/// application models; it is borrowed only while constructing another native
/// request.
abstract interface class NativeSecureCommunicationDurablePairingHandle
    implements SecureCommunicationDurablePairingHandle {
  CommunicationNativeReference get nativeReference;
}

abstract interface class SecureCommunicationDurableInvitationHandle
    implements SecureCommunicationDurablePairingHandle {}

abstract interface class SecureCommunicationDurableAdmissionHandle
    implements SecureCommunicationDurablePairingHandle {}

abstract interface class SecureCommunicationDurablePairingGateway {
  bool get durablePairingSupported;

  SecureCommunicationDurableInvitationHandle bindInvitation({
    required CommunicationIdentityHandle identity,
    required PrivateInvitationHandle invitation,
    required SecureCommunicationDurableInvitationDirection direction,
    required int currentSlot,
  });

  SecureCommunicationDurableInvitationHandle recoverInvitation({
    required CommunicationIdentityHandle identity,
    required Uint8List invitationId,
    required int currentSlot,
  });

  SecureCommunicationDurableAdmissionHandle admitPeer({
    required SecureCommunicationDurableInvitationHandle invitation,
    required SecureCommunicationPairingTrustMethod trustMethod,
    required SecureCommunicationPairingConfirmation confirmation,
    required int currentSlot,
  });

  SecureCommunicationDurableAdmissionHandle recoverAdmission({
    required CommunicationIdentityHandle identity,
    required Uint8List admissionId,
    required int currentSlot,
  });

  SecureCommunicationDurablePairingFacts inspectPairing({
    required SecureCommunicationDurablePairingHandle pairing,
    required int currentSlot,
  });
}

final class SecureCommunicationDurablePairingUseCases {
  const SecureCommunicationDurablePairingUseCases(this.gateway);

  final SecureCommunicationDurablePairingGateway gateway;

  SecureCommunicationDurableInvitationHandle bindInvitation({
    required CommunicationIdentityHandle identity,
    required PrivateInvitationHandle invitation,
    required SecureCommunicationDurableInvitationDirection direction,
    required int currentSlot,
  }) {
    _requireSupported();
    SecureCommunicationLimits.requireUint64(currentSlot, 'currentSlot');
    return gateway.bindInvitation(
      identity: identity,
      invitation: invitation,
      direction: direction,
      currentSlot: currentSlot,
    );
  }

  SecureCommunicationDurableAdmissionHandle admitPeer({
    required SecureCommunicationDurableInvitationHandle invitation,
    required SecureCommunicationPairingTrustMethod trustMethod,
    required SecureCommunicationPairingConfirmation confirmation,
    required int currentSlot,
  }) {
    _requireSupported();
    SecureCommunicationLimits.requireUint64(currentSlot, 'currentSlot');
    return gateway.admitPeer(
      invitation: invitation,
      trustMethod: trustMethod,
      confirmation: confirmation,
      currentSlot: currentSlot,
    );
  }

  SecureCommunicationDurableInvitationHandle recoverInvitation({
    required CommunicationIdentityHandle identity,
    required Uint8List invitationId,
    required int currentSlot,
  }) {
    _requireSupported();
    _validateId(invitationId, 'invitationId');
    SecureCommunicationLimits.requireUint64(currentSlot, 'currentSlot');
    return gateway.recoverInvitation(
      identity: identity,
      invitationId: Uint8List.fromList(invitationId),
      currentSlot: currentSlot,
    );
  }

  SecureCommunicationDurableAdmissionHandle recoverAdmission({
    required CommunicationIdentityHandle identity,
    required Uint8List admissionId,
    required int currentSlot,
  }) {
    _requireSupported();
    _validateId(admissionId, 'admissionId');
    SecureCommunicationLimits.requireUint64(currentSlot, 'currentSlot');
    return gateway.recoverAdmission(
      identity: identity,
      admissionId: Uint8List.fromList(admissionId),
      currentSlot: currentSlot,
    );
  }

  SecureCommunicationDurablePairingFacts inspectPairing({
    required SecureCommunicationDurablePairingHandle pairing,
    required int currentSlot,
  }) {
    _requireSupported();
    SecureCommunicationLimits.requireUint64(currentSlot, 'currentSlot');
    return gateway.inspectPairing(pairing: pairing, currentSlot: currentSlot);
  }

  void _requireSupported() {
    if (!gateway.durablePairingSupported) {
      throw StateError('Durable pairing capability is unavailable.');
    }
  }

  static void _validateId(Uint8List value, String name) {
    if (value.length != 16 || value.every((byte) => byte == 0)) {
      throw ArgumentError.value(value.length, name);
    }
  }
}
