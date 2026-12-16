import 'dart:ffi';

import 'secure_communication_native_abi_identity.dart';

/// Durable session job ABI. The request owns no caller memory after the
/// synchronous start call; the job registry copies all byte inputs natively.
final class CvtSecureCommunicationDurableJobStartRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint32()
  external int operation;

  @Uint8()
  external int role;

  @Array<Uint8>(3)
  external Array<Uint8> reservedBytes;

  @Uint64()
  external int localIdentityHandle;

  @Uint64()
  external int admissionHandle;

  external Pointer<Uint8> databasePath;

  @IntPtr()
  external int databasePathLength;

  external Pointer<Uint8> conversationGeneration;

  @Uint64()
  external int currentSlot;

  @Uint64()
  external int updateSlot;

  @Uint64()
  external int initialEpoch;

  external Pointer<Uint8> input;

  @IntPtr()
  external int inputLength;

  @Uint64()
  external int plaintextHandle;

  @Array(16)
  external Array<Uint8> commandId;
}

final class CvtSecureCommunicationDurableJobStartResultV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int jobHandle;
}

final class CvtSecureCommunicationDurableJobRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int jobHandle;
}

final class CvtSecureCommunicationDurableJobPollResultV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint32()
  external int operation;

  @Uint32()
  external int status;

  @Uint32()
  external int phase;

  @Int32()
  external int errorCode;

  @Uint32()
  external int resultFlags;

  @Uint32()
  external int commitOutcome;

  @Uint64()
  external int resultBytes;
}

final class CvtSecureCommunicationDurableJobCancelResultV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint32()
  external int disposition;

  @Uint32()
  external int reservedU32;
}

final class CvtSecureCommunicationDurableJobTakeResultRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint64()
  external int jobHandle;

  external Pointer<Uint8> output;

  @IntPtr()
  external int outputCapacity;

  external Pointer<IntPtr> outputLength;
}

final class CvtSecureCommunicationDurableJobTakeResultV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;

  @Uint32()
  external int operation;

  @Uint32()
  external int resultFlags;

  @Array<Uint8>(48)
  external Array<Uint8> receipt;

  @Array<Uint8>(32)
  external Array<Uint8> primaryObjectId;

  @Array<Uint8>(32)
  external Array<Uint8> secondaryObjectId;

  @Array<Uint8>(32)
  external Array<Uint8> protocolDigest;

  @Array<Uint8>(32)
  external Array<Uint8> keyPackageReference;

  @Uint64()
  external int epoch;

  @Uint64()
  external int protectedMessageHandle;

  @Uint64()
  external int protectedMessageLength;

  @Uint8()
  external int protectedMessageProtection;

  @Uint8()
  external int sessionPhase;

  @Array<Uint8>(6)
  external Array<Uint8> reservedBytes;
}
