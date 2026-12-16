import 'dart:ffi';

import 'secure_communication_native_abi_identity.dart';

final class CvtSecureCommunicationCapsuleInspectRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  external Pointer<Uint8> input;

  @IntPtr()
  external int inputLength;
}

final class CvtSecureCommunicationCapsuleInspectionResultV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int encodedBytes;

  @Uint8()
  external int bucketId;

  @Array<Uint8>(7)
  external Array<Uint8> reservedBytes;
}

final class CvtSecureCommunicationMlsSessionCreateRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int localIdentityHandle;

  external Pointer<Uint8> peerCertificate;

  @IntPtr()
  external int peerCertificateLength;

  external Pointer<Uint8> peerLeafSignaturePublicKey;
  external Pointer<Uint8> trustedRootPublicKey;
  external Pointer<Uint8> predecessorCertificate;

  @IntPtr()
  external int predecessorCertificateLength;

  external Pointer<Uint8> conversationGeneration;

  @Uint64()
  external int currentSlot;

  @Uint64()
  external int initialEpoch;

  @Uint8()
  external int role;

  @Array<Uint8>(7)
  external Array<Uint8> reservedBytes;
}

final class CvtSecureCommunicationMlsSessionCreateResultV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int handle;

  @Uint64()
  external int epoch;

  @Uint8()
  external int phase;

  @Array<Uint8>(7)
  external Array<Uint8> reservedBytes;
}

final class CvtSecureCommunicationMlsSessionDestroyRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int handle;
}

final class CvtSecureCommunicationMlsSessionStatusRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;
}

final class CvtSecureCommunicationMlsSessionStatusResultV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int epoch;

  @Uint8()
  external int phase;

  @Array<Uint8>(7)
  external Array<Uint8> reservedBytes;
}

final class CvtSecureCommunicationMlsSessionKeyPackageExportRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> output;

  @IntPtr()
  external int outputCapacity;

  external Pointer<IntPtr> outputLength;
}

final class CvtSecureCommunicationMlsSessionKeyPackageExportResultV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Array<Uint8>(32)
  external Array<Uint8> keyPackageReference;
}

final class CvtSecureCommunicationMlsSessionBootstrapPrepareRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> peerKeyPackage;

  @IntPtr()
  external int peerKeyPackageLength;

  external Pointer<Uint8> invitationId;
  external Pointer<Uint8> keyPackageReference;
}

final class CvtSecureCommunicationMlsSessionBootstrapPrepareResultV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  external Pointer<Uint8> output;

  @IntPtr()
  external int outputCapacity;

  external Pointer<IntPtr> outputLength;

  @Array<Uint8>(32)
  external Array<Uint8> bundleDigest;

  @Uint64()
  external int epoch;
}

final class CvtSecureCommunicationMlsSessionBootstrapJoinRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> bundle;

  @IntPtr()
  external int bundleLength;
}

final class CvtSecureCommunicationMlsSessionBootstrapAckPrepareRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> output;

  @IntPtr()
  external int outputCapacity;

  external Pointer<IntPtr> outputLength;
}

final class CvtSecureCommunicationMlsSessionBootstrapAckPrepareResultV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int epoch;

  @Array<Uint8>(32)
  external Array<Uint8> digest;
}

final class CvtSecureCommunicationMlsSessionBootstrapAckConfirmRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> wireDigest;

  @Uint64()
  external int updateSlot;
}

final class CvtSecureCommunicationMlsSessionBootstrapAckReceiveRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> wire;

  @IntPtr()
  external int wireLength;
}

final class CvtSecureCommunicationMlsSessionSendRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;
  @Uint64()
  external int currentSlot;

  external Pointer<Uint8> plaintext;

  @IntPtr()
  external int plaintextLength;

  external Pointer<Uint8> output;

  @IntPtr()
  external int outputCapacity;

  external Pointer<IntPtr> outputLength;
}

final class CvtSecureCommunicationMlsSessionReceiveRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> wire;

  @IntPtr()
  external int wireLength;

  external Pointer<Uint8> output;

  @IntPtr()
  external int outputCapacity;

  external Pointer<IntPtr> outputLength;
}

final class CvtSecureCommunicationMlsSessionSendProtectedRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;
  @Uint64()
  external int currentSlot;

  @Uint64()
  external int plaintextHandle;

  external Pointer<Uint8> output;

  @IntPtr()
  external int outputCapacity;

  external Pointer<IntPtr> outputLength;
}

final class CvtSecureCommunicationMlsSessionReceiveProtectedRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> wire;

  @IntPtr()
  external int wireLength;
}

final class CvtSecureCommunicationMlsSessionReceiveProtectedResultV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int plaintextHandle;

  @IntPtr()
  external int plaintextLength;

  @Uint8()
  external int protection;

  @Array<Uint8>(7)
  external Array<Uint8> reservedBytes;
}

final class CvtSecureCommunicationMlsSessionCommitPrepareRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;
}

final class CvtSecureCommunicationMlsSessionCommitPrepareResultV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  external Pointer<Uint8> output;

  @IntPtr()
  external int outputCapacity;

  external Pointer<IntPtr> outputLength;

  @Uint64()
  external int epoch;

  @Array<Uint8>(32)
  external Array<Uint8> digest;
}

final class CvtSecureCommunicationMlsSessionCommitConfirmRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> commitDigest;

  @Uint64()
  external int updateSlot;
}

final class CvtSecureCommunicationMlsSessionCommitReceiveRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> commit;

  @IntPtr()
  external int commitLength;
}

final class CvtSecureCommunicationMlsSessionCommitReceiveResultV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint8()
  external int disposition;

  @Array<Uint8>(7)
  external Array<Uint8> reservedBytes;

  @Uint64()
  external int epoch;
}

final class CvtSecureCommunicationMlsSessionCommitAckRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> wire;

  @IntPtr()
  external int wireLength;
}

final class CvtSecureCommunicationMlsSessionCommitAckPrepareRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> output;

  @IntPtr()
  external int outputCapacity;

  external Pointer<IntPtr> outputLength;
}

final class CvtSecureCommunicationMlsSessionCommitAckPrepareResultV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int epoch;

  @Array<Uint8>(32)
  external Array<Uint8> digest;
}

final class CvtSecureCommunicationMlsSessionCommitAckConfirmRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> wireDigest;

  @Uint64()
  external int updateSlot;
}

final class CvtSecureCommunicationMlsSessionSnapshotExportRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> output;

  @IntPtr()
  external int outputCapacity;

  external Pointer<IntPtr> outputLength;
}

final class CvtSecureCommunicationMlsSessionRestoreRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int localIdentityHandle;

  external Pointer<Uint8> snapshot;

  @IntPtr()
  external int snapshotLength;

  external Pointer<Uint8> trustedReceipt;

  @IntPtr()
  external int trustedReceiptLength;
}

final class CvtSecureCommunicationMlsSessionRestoreResultV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int handle;

  @Uint64()
  external int epoch;

  @Uint8()
  external int phase;

  @Array<Uint8>(7)
  external Array<Uint8> reservedBytes;
}

/// Complete encrypted OpenMLS provider snapshot boundary. This is distinct
/// from the 256-byte metadata-only session snapshot above and remains a
/// candidate-only capability until durable platform storage is approved.
final class CvtSecureCommunicationMlsProviderSnapshotExportRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int sessionHandle;

  external Pointer<Uint8> trustedReceipt;

  @IntPtr()
  external int trustedReceiptLength;

  external Pointer<Uint8> output;

  @IntPtr()
  external int outputCapacity;

  external Pointer<IntPtr> outputLength;
}

final class CvtSecureCommunicationMlsProviderSnapshotExportResultV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int epoch;

  @Uint8()
  external int phase;

  @Array<Uint8>(7)
  external Array<Uint8> reservedBytes;

  @Array<Uint8>(32)
  external Array<Uint8> snapshotDigest;
}

final class CvtSecureCommunicationMlsProviderSnapshotRestoreRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int localIdentityHandle;

  external Pointer<Uint8> peerCertificate;

  @IntPtr()
  external int peerCertificateLength;

  external Pointer<Uint8> peerLeafSignaturePublicKey;
  external Pointer<Uint8> trustedRootPublicKey;
  external Pointer<Uint8> predecessorCertificate;

  @IntPtr()
  external int predecessorCertificateLength;

  @Uint64()
  external int currentSlot;

  @Uint8()
  external int role;

  @Array<Uint8>(7)
  external Array<Uint8> reservedBytes;

  external Pointer<Uint8> expectedMetadata;

  @IntPtr()
  external int expectedMetadataLength;

  external Pointer<Uint8> trustedReceipt;

  @IntPtr()
  external int trustedReceiptLength;

  external Pointer<Uint8> snapshot;

  @IntPtr()
  external int snapshotLength;
}

final class CvtSecureCommunicationMlsProviderSnapshotRestoreResultV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int handle;

  @Uint64()
  external int epoch;

  @Uint8()
  external int phase;

  @Array<Uint8>(7)
  external Array<Uint8> reservedBytes;
}
