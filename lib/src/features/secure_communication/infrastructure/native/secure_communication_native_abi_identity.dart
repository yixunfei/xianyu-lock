import 'dart:ffi';

final class CvtSecureCommunicationAbiHeader extends Struct {
  @Uint32()
  external int structSize;

  @Uint32()
  external int abiVersion;

  @Uint64()
  external int reserved;
}

final class CvtSecureCommunicationIdentityCreateRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int notBeforeSlot;

  @Uint64()
  external int notAfterSlot;
}

final class CvtSecureCommunicationIdentityCreateResultV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int handle;
}

final class CvtSecureCommunicationIdentityDestroyRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int handle;
}

final class CvtSecureCommunicationIdentityExportRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int handle;

  external Pointer<Uint8> output;

  @IntPtr()
  external int outputCapacity;

  external Pointer<IntPtr> outputLength;
}

final class CvtSecureCommunicationDurableIdentityCreateRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  external Pointer<Uint8> directoryPath;

  @IntPtr()
  external int directoryPathLength;

  @Uint64()
  external int notBeforeSlot;

  @Uint64()
  external int notAfterSlot;
}

final class CvtSecureCommunicationDurableIdentityRecoverRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  external Pointer<Uint8> directoryPath;

  @IntPtr()
  external int directoryPathLength;
}

final class CvtSecureCommunicationDurableIdentityRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int identityHandle;
}

final class CvtSecureCommunicationDurableIdentityRotateRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int identityHandle;

  @Uint64()
  external int notBeforeSlot;

  @Uint64()
  external int notAfterSlot;
}

final class CvtSecureCommunicationDurableIdentityResultV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int identityHandle;

  @Uint64()
  external int recoveryGeneration;

  @Uint64()
  external int certificateSerial;

  @Array<Uint8>(32)
  external Array<Uint8> rootPublicKey;

  @Array<Uint8>(32)
  external Array<Uint8> mlsLeafSignaturePublicKey;

  @Array<Uint8>(32)
  external Array<Uint8> certificateHash;
}

final class CvtSecureCommunicationInvitationCreateRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int identityHandle;

  external Pointer<Uint8> keyPackageReference;

  external Pointer<Uint8> keyPackage;

  @IntPtr()
  external int keyPackageLength;

  @Uint64()
  external int createdSlot;

  @Uint64()
  external int expiresSlot;

  @Uint64()
  external int capabilities;

  external Pointer<Uint8> transportOffer;

  @IntPtr()
  external int transportOfferLength;
}

final class CvtSecureCommunicationInvitationCreateResultV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int handle;
}

final class CvtSecureCommunicationInvitationVerifyRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int invitationHandle;

  @Uint64()
  external int currentSlot;
}

final class CvtSecureCommunicationInvitationTrustedVerifyRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int invitationHandle;

  @Uint64()
  external int currentSlot;

  external Pointer<Uint8> trustedRootPublicKey;
  external Pointer<Uint8> predecessorCertificate;

  @IntPtr()
  external int predecessorCertificateLength;

  external Pointer<Uint8> expectedMlsLeafSignaturePublicKey;
}

final class CvtSecureCommunicationInvitationVerificationResultV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int certificateSerial;

  @Array<Uint8>(16)
  external Array<Uint8> invitationId;

  @Array<Uint8>(32)
  external Array<Uint8> keyPackageReference;

  @Array<Uint8>(32)
  external Array<Uint8> rootPublicKey;

  @Array<Uint8>(32)
  external Array<Uint8> certificateHash;

  @Array<Uint8>(32)
  external Array<Uint8> predecessorHash;

  @Array<Uint8>(32)
  external Array<Uint8> mlsLeafSignaturePublicKey;

  @Array<Uint8>(32)
  external Array<Uint8> keyPackageHash;

  @Uint16()
  external int suiteId;

  @Uint16()
  external int reservedUint16;

  @Uint32()
  external int verificationFlags;
}

final class CvtSecureCommunicationInvitationDestroyRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int handle;
}

final class CvtSecureCommunicationDurableInvitationBindRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int identityHandle;

  @Uint64()
  external int invitationHandle;

  @Uint64()
  external int currentSlot;

  @Uint8()
  external int direction;

  @Array<Uint8>(7)
  external Array<Uint8> reservedBytes;
}

final class CvtSecureCommunicationDurableInvitationRecoverRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int identityHandle;

  @Uint64()
  external int currentSlot;

  @Array<Uint8>(16)
  external Array<Uint8> invitationId;
}

final class CvtSecureCommunicationDurablePeerAdmitRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int invitationHandle;

  @Uint64()
  external int currentSlot;

  @Uint8()
  external int trustMethod;

  @Array<Uint8>(7)
  external Array<Uint8> reservedBytes;

  @Uint64()
  external int expectedIdentityGeneration;

  @Array<Uint8>(32)
  external Array<Uint8> confirmedPeerRoot;

  @Array<Uint8>(32)
  external Array<Uint8> confirmedInvitationDigest;

  @Uint64()
  external int confirmationHandle;
}

final class CvtSecureCommunicationDurableAdmissionRecoverRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int identityHandle;

  @Uint64()
  external int currentSlot;

  @Array<Uint8>(16)
  external Array<Uint8> admissionId;
}

final class CvtSecureCommunicationDurablePairingInspectRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int pairingHandle;

  @Uint64()
  external int currentSlot;
}

final class CvtSecureCommunicationDurablePairingDestroyRequestV1
    extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int pairingHandle;
}

final class CvtSecureCommunicationDurablePairingResultV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int pairingHandle;

  @Uint64()
  external int identityGeneration;

  @Uint64()
  external int certificateSerial;

  @Array<Uint8>(16)
  external Array<Uint8> invitationId;

  @Array<Uint8>(16)
  external Array<Uint8> admissionId;

  @Array<Uint8>(32)
  external Array<Uint8> keyPackageReference;

  @Array<Uint8>(32)
  external Array<Uint8> keyPackageHash;

  @Array<Uint8>(32)
  external Array<Uint8> rootPublicKey;

  @Array<Uint8>(32)
  external Array<Uint8> certificateHash;

  @Array<Uint8>(32)
  external Array<Uint8> mlsLeafSignaturePublicKey;

  @Uint16()
  external int suiteId;

  @Uint8()
  external int trustMethod;

  @Uint8()
  external int handleKind;

  @Uint32()
  external int verificationFlags;

  @Array<Uint8>(32)
  external Array<Uint8> invitationDigest;

  @Array<Uint8>(32)
  external Array<Uint8> bindingDigest;
}
