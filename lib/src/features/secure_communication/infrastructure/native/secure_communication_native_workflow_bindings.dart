import 'dart:ffi';

import 'secure_communication_native_bindings.dart';

final class CvtDurableWorkflowReadRequestV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;
  @Uint64()
  external int identityHandle;
  @Uint64()
  external int expectedGeneration;
  @Uint32()
  external int index;
  @Uint32()
  external int reservedTail;
}

final class CvtDurableWorkflowReadResultV1 extends Struct {
  external CvtSecureCommunicationAbiHeader header;
  @Uint64()
  external int identityGeneration;
  @Array<Uint8>(16)
  external Array<Uint8> conversationGeneration;
  @Array<Uint8>(16)
  external Array<Uint8> admissionId;
  @Array<Uint8>(16)
  external Array<Uint8> commandId;
  @Uint32()
  external int operation;
  @Uint8()
  external int role;
  @Uint8()
  external int completed;
  @Uint8()
  external int found;
  @Uint8()
  external int aborted;
  @Uint32()
  external int databasePathLength;
  @Array<Uint8>(4096)
  external Array<Uint8> databasePath;
}

@Native<
  Int32 Function(
    Pointer<CvtDurableWorkflowReadRequestV1>,
    Pointer<CvtDurableWorkflowReadResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_durable_workflow_read',
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
)
external int cvtDurableWorkflowRead(
  Pointer<CvtDurableWorkflowReadRequestV1> request,
  Pointer<CvtDurableWorkflowReadResultV1> result,
);
