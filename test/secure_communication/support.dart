import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/conversation_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/pairing_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/protected_message_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/conversation_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/message_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/persistence_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';

final class TestIdentity implements CommunicationIdentityHandle {
  @override
  void dispose() {}

  @override
  Uint8List exportCertificate() => Uint8List.fromList(<int>[1]);

  @override
  Uint8List exportRootPublicKey() => Uint8List(32);
}

final class TestPrivateInvitation implements PrivateInvitationHandle {
  bool disposed = false;

  @override
  void dispose() {
    disposed = true;
  }

  @override
  String toString() => 'PrivateInvitationHandle(<opaque>)';
}

final class TestIdentityGateway
    implements
        SecureCommunicationIdentityGateway,
        SecureCommunicationIdentityCapabilityPort {
  TestIdentityGateway({
    this.identitySupported = true,
    this.invitationSupported = true,
  });

  @override
  final bool identitySupported;

  @override
  final bool invitationSupported;

  int createInvitationCalls = 0;

  @override
  bool get supported => identitySupported && invitationSupported;

  @override
  CommunicationIdentityHandle createIdentity({
    required int notBeforeSlot,
    required int notAfterSlot,
  }) => TestIdentity();

  @override
  PrivateInvitationHandle createInvitation({
    required CommunicationIdentityHandle identity,
    required Uint8List keyPackageReference,
    required Uint8List keyPackage,
    required int createdSlot,
    required int expiresSlot,
    required int capabilities,
    required Uint8List transportOffer,
  }) {
    createInvitationCalls += 1;
    return TestPrivateInvitation();
  }

  @override
  AuthenticatedInvitationMetadata authenticateInvitation(
    PrivateInvitationHandle invitation, {
    required int currentSlot,
  }) => AuthenticatedInvitationMetadata.forTesting(
    invitationId: Uint8List.fromList(List<int>.filled(16, 3)),
    keyPackageReference: Uint8List.fromList(List<int>.filled(32, 4)),
    rootPublicKey: Uint8List.fromList(List<int>.filled(32, 5)),
    certificateHash: Uint8List.fromList(List<int>.filled(32, 6)),
    predecessorHash: Uint8List(32),
    mlsLeafSignaturePublicKey: Uint8List.fromList(List<int>.filled(32, 7)),
    keyPackageHash: Uint8List.fromList(List<int>.filled(32, 8)),
    certificateSerial: 1,
    suiteId: 0x0003,
    verificationFlags:
        SecureInvitationVerificationFlags.envelopeSignatureVerified |
        SecureInvitationVerificationFlags.certificateSignatureVerified |
        SecureInvitationVerificationFlags.validityWindowVerified |
        SecureInvitationVerificationFlags.certificateLineageComplete,
  );
}

final class TestPairingRepository implements PairingRepository {
  TestPairingRepository({required this.consumed});

  final bool consumed;
  PairingCandidate? staged;
  PairingCandidate? activated;
  int consumeCalls = 0;

  @override
  void consumeAndActivate({required PairingCandidate candidate}) {
    consumeCalls += 1;
    activated = candidate;
  }

  @override
  bool hasConsumedInvitation(Uint8List invitationId) => consumed;

  @override
  void stage(PairingCandidate candidate) {
    staged = candidate;
  }
}

final class TestNativePlaintextSource implements NativePlaintextSourceHandle {
  TestNativePlaintextSource(this.byteLength);

  @override
  final int byteLength;

  bool disposed = false;

  @override
  void dispose() {
    disposed = true;
  }
}

final class TestConversationCore implements SecureConversationCorePort {
  @override
  bool mlsProviderAvailable = true;

  @override
  SecurePersistenceCapabilities persistenceCapabilities =
      SecurePersistenceCapabilities.fullyAvailable;

  @override
  bool protectedSurfaceAvailable = true;

  final Uint8List committedBytes = Uint8List.fromList(<int>[7, 8, 9]);
  int prepareCalls = 0;
  bool transportAccepted = false;
  bool throwDuringPrepare = false;
  String preparedLocalMessageId = 'local-message';
  bool nativeSourceWasActive = false;
  int discardCalls = 0;
  final List<String> discardedMessageIds = <String>[];
  SecureCommunicationProfile? preparedProfile;

  @override
  void acknowledge(String localMessageId) {}

  @override
  void discardPrepared(String localMessageId) {
    discardCalls += 1;
    discardedMessageIds.add(localMessageId);
  }

  @override
  void markTransportAccepted(String localMessageId) {
    transportAccepted = true;
  }

  @override
  PreparedSecureSend prepareSend(
    SecureMessageDraft draft,
    SecureCommunicationProfile profile,
  ) {
    if (!mlsProviderAvailable ||
        !isProfileAdmissible(
          profile: profile,
          protectedSurfaceAvailable: protectedSurfaceAvailable,
          persistence: persistenceCapabilities,
        )) {
      throw StateError('Secure communication profile is unavailable.');
    }
    prepareCalls += 1;
    preparedProfile = profile;
    if (draft.usesNativePlaintextSource) {
      nativeSourceWasActive = draft.nativePlaintextSource.byteLength > 0;
    }
    if (throwDuringPrepare) {
      throw StateError('prepare failed');
    }
    return PreparedSecureSend(
      localMessageId: preparedLocalMessageId,
      capsule: OpaqueDeliveryCapsule(committedBytes),
    );
  }
}

final class TestTransport implements SecureTransportPort {
  TestTransport({List<SecureTransportCapability>? capabilities})
    : capabilityValues =
          capabilities ??
          const <SecureTransportCapability>[
            SecureTransportCapability(
              kind: SecureTransportKind.relay,
              state: SecureCapabilityState.supported,
              reasonCode: 'test',
              maxBytes: 2 * 1024 * 1024,
            ),
            SecureTransportCapability(
              kind: SecureTransportKind.direct,
              state: SecureCapabilityState.supported,
              reasonCode: 'test',
              maxBytes: 2 * 1024 * 1024,
            ),
            SecureTransportCapability(
              kind: SecureTransportKind.publicCarrier,
              state: SecureCapabilityState.supported,
              reasonCode: 'test',
              maxBytes: 2 * 1024 * 1024,
            ),
          ];

  final List<SecureTransportCapability> capabilityValues;
  void Function()? onCapabilities;
  Uint8List? lastBytes;
  bool receiptAccepted = true;
  SecureTransportReceiptStatus receiptStatus =
      SecureTransportReceiptStatus.transportAccepted;
  String receiptOperationId = 'operation';
  SecureTransportKind? receiptTransportOverride;
  Uint8List? receiptDigestOverride;
  int? receiptLengthOverride;

  @override
  Future<void> cancel(String operationId) async {}

  @override
  Future<List<SecureTransportCapability>> capabilities() async {
    onCapabilities?.call();
    return List<SecureTransportCapability>.unmodifiable(capabilityValues);
  }

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    lastBytes = Uint8List.fromList(capsule.bytes);
    final transport =
        receiptTransportOverride ??
        (selection.kind == SecureTransportKind.automatic
            ? SecureTransportKind.relay
            : selection.kind);
    return TransportDispatchReceipt(
      operationId: receiptOperationId,
      transport: transport,
      accepted: receiptAccepted,
      status: receiptStatus,
      capsuleDigest: receiptDigestOverride ?? capsule.sha256Digest,
      capsuleLength: receiptLengthOverride ?? capsule.bytes.length,
    );
  }

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      const Stream<SecureTransportProgress>.empty();
}

final class TestProtectedMessageHandle implements ProtectedMessageHandle {
  @override
  int get byteLength => 12;

  bool disposed = false;

  @override
  void dispose() {
    disposed = true;
  }
}

final class TestProtectedSurface implements ProtectedMessageSurfacePort {
  TestProtectedSurface({this.supported = true, this.throwDuringShow = false});

  final bool supported;
  final bool throwDuringShow;
  int showCalls = 0;

  @override
  Future<void> close(ProtectedSurfaceCloseReason reason) async {}

  @override
  Future<void> show({
    required ProtectedMessageHandle message,
    required Duration maximumDuration,
  }) async {
    showCalls += 1;
    if (throwDuringShow) {
      throw StateError('surface failed');
    }
  }

  @override
  bool supports(SecureCommunicationProfile profile) => supported;
}
