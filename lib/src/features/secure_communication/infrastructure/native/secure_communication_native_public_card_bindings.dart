import 'dart:ffi';

final class CvtPublicCardRequest extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int version;
  @Uint64()
  external int identity;
  @Uint64()
  external int currentSlot;
  @Uint64()
  external int expiresSlot;
  @Uint32()
  external int operation;
  @Uint32()
  external int entryCount;
  @Uint32()
  external int reason;
  @Uint32()
  external int reserved;
  @Array<Uint8>(16)
  external Array<Uint8> cardId;
  @Array<Uint8>(16)
  external Array<Uint8> entryId;
  external Pointer<Uint8> path;
  @Size()
  external int pathLength;
  external Pointer<Uint8> output;
  @Size()
  external int outputCapacity;
  external Pointer<Uint8> service;
  @Size()
  external int serviceLength;
}

final class CvtPublicCardResult extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int version;
  @Size()
  external int outputLength;
  @Uint64()
  external int generation;
  @Uint32()
  external int reservation;
  @Uint32()
  external int reserved;
}

@Native<
  Int32 Function(
    Pointer<CvtPublicCardRequest>,
    Pointer<CvtPublicCardResult>,
    Pointer<Int32>,
  )
>(
  symbol: 'cvt_communication_card_start',
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
)
external int cvtPublicCard(
  Pointer<CvtPublicCardRequest> request,
  Pointer<CvtPublicCardResult> result,
  Pointer<Int32> status,
);
