import 'dart:typed_data';

import '../../application/durable_job_ports.dart';
import '../../application/durable_identity_ports.dart';
import '../../application/durable_pairing_ports.dart';
import '../../application/identity_use_cases.dart';
import '../../application/mls_session_ports.dart';
import '../../application/protected_message_ports.dart';
import '../../domain/message_models.dart';
import 'secure_communication_native_models.dart';
import '../../application/durable_workflow_ports.dart';

export 'secure_communication_native_models.dart';

final class SecureCommunicationNativeGateway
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
        SecureCommunicationDurablePairingGateway,
        SecureCommunicationDurableWorkflowGateway {
  const SecureCommunicationNativeGateway({this.softwareEphemeralMode = false});

  final bool softwareEphemeralMode;

  @override
  bool get durableWorkflowSupported => false;
  @override
  Future<List<SecureCommunicationDurableWorkflowEntry>> readWorkflows({
    required CommunicationIdentityHandle identity,
  }) async => throw StateError('Durable workflow is unavailable.');

  static const int expectedAbiVersion = 1;
  static const int requiredCapabilities =
      SecureCommunicationNativeCapability.all;

  SecureCommunicationNativeCapabilities get capabilitySnapshot =>
      SecureCommunicationNativeCapabilities.unavailable;

  @override
  bool get identitySupported => false;

  @override
  bool get invitationSupported => false;

  @override
  bool get durableIdentitySupported => false;

  @override
  bool get supported => false;

  @override
  bool get mlsSessionSupported => false;

  bool get softwareEphemeralSessionSupported => false;

  @override
  bool get protectedMessageIoSupported => false;

  @override
  bool get durableJobsSupported => false;

  @override
  bool get durablePairingSupported => false;

  @override
  SecureCommunicationDurableInvitationHandle bindInvitation({
    required CommunicationIdentityHandle identity,
    required PrivateInvitationHandle invitation,
    required SecureCommunicationDurableInvitationDirection direction,
    required int currentSlot,
  }) => _unsupported();

  @override
  SecureCommunicationDurableInvitationHandle recoverInvitation({
    required CommunicationIdentityHandle identity,
    required Uint8List invitationId,
    required int currentSlot,
  }) => _unsupported();

  @override
  SecureCommunicationDurableAdmissionHandle admitPeer({
    required SecureCommunicationDurableInvitationHandle invitation,
    required SecureCommunicationPairingTrustMethod trustMethod,
    required SecureCommunicationPairingConfirmation confirmation,
    required int currentSlot,
  }) => _unsupported();

  @override
  SecureCommunicationDurableAdmissionHandle recoverAdmission({
    required CommunicationIdentityHandle identity,
    required Uint8List admissionId,
    required int currentSlot,
  }) => _unsupported();

  @override
  SecureCommunicationDurablePairingFacts inspectPairing({
    required SecureCommunicationDurablePairingHandle pairing,
    required int currentSlot,
  }) => _unsupported();

  @override
  SecureCommunicationDurableIdentityHandle createDurableIdentity({
    required String directoryPath,
    required int notBeforeSlot,
    required int notAfterSlot,
  }) => _unsupported();

  @override
  SecureCommunicationDurableIdentityHandle recoverDurableIdentity({
    required String directoryPath,
  }) => _unsupported();

  @override
  SecureCommunicationDurableIdentityFacts inspectDurableIdentity({
    required SecureCommunicationDurableIdentityHandle identity,
  }) => _unsupported();

  @override
  SecureCommunicationDurableIdentityFacts rotateDurableIdentity({
    required SecureCommunicationDurableIdentityHandle identity,
    required int notBeforeSlot,
    required int notAfterSlot,
  }) => _unsupported();

  @override
  SecureCommunicationDurableJob start(
    SecureCommunicationDurableJobRequest request,
  ) => _unsupported();

  @override
  CommunicationIdentityHandle createIdentity({
    required int notBeforeSlot,
    required int notAfterSlot,
  }) => _unsupported();

  @override
  PrivateInvitationHandle createInvitation({
    required CommunicationIdentityHandle identity,
    required Uint8List keyPackageReference,
    required Uint8List keyPackage,
    required int createdSlot,
    required int expiresSlot,
    required int capabilities,
    required Uint8List transportOffer,
  }) => _unsupported();

  @override
  AuthenticatedInvitationMetadata authenticateInvitation(
    PrivateInvitationHandle invitation, {
    required int currentSlot,
  }) => _unsupported();

  @override
  AuthenticatedInvitationMetadata authenticateInvitationTrusted(
    PrivateInvitationHandle invitation, {
    required int currentSlot,
    required Uint8List trustedRootPublicKey,
    Uint8List? predecessorCertificate,
    required Uint8List expectedMlsLeafSignaturePublicKey,
  }) => _unsupported();

  SecureCommunicationCapsuleFacts inspectCapsule(Uint8List bytes) =>
      _unsupported();

  @override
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
  }) => _unsupported();

  @override
  MlsSessionStatus readSessionStatus({required MlsSessionHandle session}) =>
      _unsupported();

  @override
  MlsKeyPackageArtifact exportKeyPackage({required MlsSessionHandle session}) =>
      _unsupported();

  @override
  MlsBootstrapPreparation prepareBootstrap({
    required MlsSessionHandle session,
    required Uint8List peerKeyPackage,
    required Uint8List invitationId,
    required Uint8List keyPackageReference,
  }) => _unsupported();

  @override
  void joinBootstrap({
    required MlsSessionHandle session,
    required Uint8List bundle,
  }) => _unsupported();

  @override
  MlsBootstrapAckPreparation prepareBootstrapAck({
    required MlsSessionHandle session,
  }) => _unsupported();

  @override
  void confirmBootstrapAckEnqueued({
    required MlsSessionHandle session,
    required Uint8List wireDigest,
    required int updateSlot,
  }) => _unsupported();

  @override
  void receiveBootstrapAck({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) => _unsupported();

  @override
  void confirmCommitEnqueued({
    required MlsSessionHandle session,
    required Uint8List commitDigest,
    required int updateSlot,
  }) => _unsupported();

  @override
  Uint8List send({
    required MlsSessionHandle session,
    required Uint8List plaintext,
  }) => _unsupported();

  @override
  Uint8List receive({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) => _unsupported();

  @override
  Uint8List sendProtected({
    required MlsSessionHandle session,
    required NativePlaintextSourceHandle plaintext,
  }) => _unsupported();

  @override
  ProtectedMessageHandle receiveProtected({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) => _unsupported();

  @override
  MlsCommitPreparation prepareCommit({required MlsSessionHandle session}) =>
      _unsupported();

  @override
  MlsCommitDisposition receiveCommit({
    required MlsSessionHandle session,
    required Uint8List commit,
  }) => _unsupported();

  @override
  void acknowledgeCommit({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) => _unsupported();

  @override
  MlsCommitAckPreparation prepareCommitAck({
    required MlsSessionHandle session,
  }) => _unsupported();

  @override
  void confirmCommitAckEnqueued({
    required MlsSessionHandle session,
    required Uint8List wireDigest,
    required int updateSlot,
  }) => _unsupported();

  @override
  Uint8List exportSnapshot({required MlsSessionHandle session}) =>
      _unsupported();

  @override
  MlsSessionHandle restoreSession({
    required CommunicationIdentityHandle localIdentity,
    required MlsSessionSnapshot snapshot,
  }) => _unsupported();

  @override
  MlsProviderSnapshot exportProviderSnapshot({
    required MlsSessionHandle session,
    required Uint8List trustedReceipt,
  }) => _unsupported();

  @override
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
  }) => _unsupported();

  Never _unsupported() {
    throw UnsupportedError('Secure communication native core is unavailable.');
  }
}
