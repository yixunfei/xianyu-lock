import 'dart:ffi';

import '../../../../core/security/communication_native_reference.dart';

import 'dart:math' as math;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../application/identity_use_cases.dart';
import '../../application/mls_session_ports.dart';
import '../../application/protected_message_ports.dart';
import '../../application/durable_job_ports.dart';
import '../../application/durable_identity_ports.dart';
import '../../application/durable_pairing_ports.dart';
import '../../domain/message_models.dart';
import '../../domain/secure_communication_limits.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import '../../../../services/crypto_native/crypto_native_bindings.dart'
    show cvtCryptoProtectedSecretDestroy;
import 'secure_communication_native_bindings.dart';
import 'secure_communication_native_durable_identity.dart';
import 'secure_communication_native_durable_job.dart';
import 'secure_communication_native_durable_pairing.dart';
import 'secure_communication_native_durable_workflow.dart';
import 'secure_communication_native_models.dart';
import 'secure_communication_native_protected_message.dart';
import 'secure_communication_native_session_lifecycle.dart';

export 'secure_communication_native_models.dart';

part 'secure_communication_native_ffi_support.dart';
part 'secure_communication_native_identity_part.dart';
part 'secure_communication_native_session_part.dart';
part 'secure_communication_native_bootstrap_part.dart';
part 'secure_communication_native_message_part.dart';
part 'secure_communication_native_commit_part.dart';
part 'secure_communication_native_snapshot_part.dart';

final class SecureCommunicationNativeGateway
    with
        _SecureCommunicationNativeSupportMixin,
        _SecureCommunicationNativeIdentityMixin,
        _SecureCommunicationNativeSessionMixin,
        _SecureCommunicationNativeBootstrapMixin,
        _SecureCommunicationNativeMessageMixin,
        _SecureCommunicationNativeCommitMixin,
        _SecureCommunicationNativeSnapshotMixin,
        SecureCommunicationNativeDurableIdentityMixin,
        SecureCommunicationNativeDurableJobMixin,
        SecureCommunicationNativeDurablePairingMixin,
        SecureCommunicationNativeDurableWorkflowMixin
    implements
        SecureCommunicationIdentityGateway,
        SecureCommunicationIdentityCapabilityPort,
        SecureCommunicationDurableIdentityGateway,
        SecureCommunicationTrustedInvitationGateway,
        MlsSessionGateway,
        MlsSessionStatusGateway,
        MlsBootstrapAckGateway,
        MlsCommitLifecycleGateway,
        MlsSessionCapabilityPort,
        MlsProviderSnapshotGateway,
        ProtectedMlsMessageGateway,
        SecureCommunicationDurableJobGateway,
        SecureCommunicationDurablePairingGateway {
  const SecureCommunicationNativeGateway({this.softwareEphemeralMode = false});

  /// This gateway is dedicated to an explicitly acknowledged
  /// software_ephemeral_v1 session. The default gateway remains strict-only.
  @override
  final bool softwareEphemeralMode;

  static const int expectedAbiVersion = secureCommunicationExpectedAbiVersion;
  static const int requiredCapabilities =
      SecureCommunicationNativeCapability.all;
  static const int _secureCommunicationCertificateCapacity = 512;
  static const int _secureCommunicationRootPublicKeyBytes = 32;
  static const int _secureCommunicationKnownVerificationFlags =
      SecureCommunicationInvitationVerificationFlag.envelopeSignatureVerified |
      SecureCommunicationInvitationVerificationFlag
          .certificateSignatureVerified |
      SecureCommunicationInvitationVerificationFlag.validityWindowVerified |
      SecureCommunicationInvitationVerificationFlag.certificateLineageComplete |
      SecureCommunicationInvitationVerificationFlag.mlsLeafKeyBound |
      SecureCommunicationInvitationVerificationFlag.trustAnchorVerified;

  int get abiVersion => cvtSecureCommunicationAbiVersion();

  int get capabilities => cvtSecureCommunicationCapabilities();

  @override
  SecureCommunicationNativeCapabilities get capabilitySnapshot {
    try {
      final reportedAbiVersion = abiVersion;
      final reportedCapabilities = capabilities;
      // These two masks are part of the ABI contract, not advisory metadata.
      // If the native library and Dart bindings disagree, reject the whole
      // snapshot instead of interpreting a shifted bit as a usable feature.
      if (cvtSecureCommunicationKnownCapabilities() !=
              SecureCommunicationNativeCapability.known ||
          cvtSecureCommunicationKnownInvitationVerificationFlags() !=
              _secureCommunicationKnownVerificationFlags ||
          !SecureCommunicationLimits.isValidUint64(reportedCapabilities)) {
        return SecureCommunicationNativeCapabilities.unavailable;
      }
      return SecureCommunicationNativeCapabilities(
        abiVersion: reportedAbiVersion,
        bits: reportedCapabilities,
        probeSucceeded: true,
      );
    } on Object {
      return SecureCommunicationNativeCapabilities.unavailable;
    }
  }

  @override
  bool get supported => capabilitySnapshot.has(requiredCapabilities);

  @override
  bool get identitySupported => capabilitySnapshot.identity;

  @override
  bool get invitationSupported => capabilitySnapshot.invitation;

  @override
  bool get mlsSessionSupported {
    try {
      if (softwareEphemeralMode) {
        return softwareEphemeralSessionSupported;
      }
      return capabilitySnapshot.mlsSession &&
          cvtSecureCommunicationMlsProviderAvailable() == 1;
    } on Object {
      return false;
    }
  }

  @override
  bool get softwareEphemeralSessionSupported {
    try {
      return cvtSecureCommunicationSoftwareEphemeralAvailable() == 1 &&
          cvtSecureCommunicationEphemeralAbiVersion() == 1;
    } on Object {
      return false;
    }
  }

  @override
  bool get protectedMessageIoSupported =>
      mlsSessionSupported && capabilitySnapshot.protectedMessageIo;
}
