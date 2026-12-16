import 'dart:ffi';

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_stego_text_public_identity',
)
external int cvtStegoTextPublicIdentity(
  int payload,
  Pointer<Uint8> output,
  int capacity,
);

final class TextStegoEncodeStatsNative extends Struct {
  @Uint32()
  external int bucket;

  @Uint32()
  external int reserved;

  @Uint64()
  external int requiredCarriers;

  @Uint64()
  external int eligibleCarriers;
}

final class TextStegoDecodeNativeOutput extends Struct {
  @Uint64()
  external int payloadHandle;

  @Uint64()
  external int requiredCarriers;

  @Uint32()
  external int bucket;

  @Uint8()
  external int payloadProtection;

  @Array(3)
  external Array<Uint8> reserved;
}

final class TextStegoJobPollNativeOutput extends Struct {
  @Uint32()
  external int operation;

  @Uint32()
  external int status;

  @Uint32()
  external int phase;

  @Int32()
  external int errorCode;

  @Uint64()
  external int completed;

  @Uint64()
  external int total;

  @Uint64()
  external int resultBytes;

  @Uint64()
  external int requiredCarriers;

  @Uint64()
  external int eligibleCarriers;

  @Uint32()
  external int bucket;

  @Uint8()
  external int payloadProtection;

  @Array(3)
  external Array<Uint8> reserved;
}

@Native<Int32 Function(Uint64, Pointer<Uint64>)>(
  symbol: 'cvt_stego_text_session_create',
)
external int cvtStegoTextSessionCreate(
  int keyHandle,
  Pointer<Uint64> outputHandle,
);

@Native<Int32 Function(Uint64, Uint32, Pointer<Uint64>)>(
  symbol: 'cvt_stego_text_session_create_profile',
)
external int cvtStegoTextSessionCreateProfile(
  int keyHandle,
  int profileId,
  Pointer<Uint64> outputHandle,
);

@Native<Int32 Function(Uint64, Uint32, Uint32, Pointer<Uint64>)>(
  symbol: 'cvt_stego_text_session_create_format',
)
external int cvtStegoTextSessionCreateFormat(
  int keyHandle,
  int profileId,
  int formatId,
  Pointer<Uint64> outputHandle,
);

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Uint32,
    Pointer<Uint64>,
    IntPtr,
    Pointer<IntPtr>,
  )
>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_stego_text_inspect_carriers',
)
external int cvtStegoTextInspectCarriers(
  Pointer<Uint8> input,
  int inputLength,
  int profileId,
  Pointer<Uint64> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<Int32 Function(Pointer<Uint8>, IntPtr, Pointer<IntPtr>)>(
  symbol: 'cvt_stego_text_encoded_batch_bound',
)
external int cvtStegoTextEncodedBatchBound(
  Pointer<Uint8> input,
  int inputLength,
  Pointer<IntPtr> outputBound,
);

@Native<
  Int32 Function(
    Uint64,
    Uint64,
    Uint32,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
    Pointer<TextStegoEncodeStatsNative>,
  )
>(symbol: 'cvt_stego_text_encode')
external int cvtStegoTextEncode(
  int sessionHandle,
  int payloadHandle,
  int bucketId,
  Pointer<Uint8> input,
  int inputLength,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
  Pointer<TextStegoEncodeStatsNative> outputStats,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Pointer<TextStegoDecodeNativeOutput>,
  )
>(symbol: 'cvt_stego_text_decode')
external int cvtStegoTextDecode(
  int sessionHandle,
  Pointer<Uint8> input,
  int inputLength,
  Pointer<TextStegoDecodeNativeOutput> output,
);

@Native<
  Int32 Function(
    Uint64,
    Uint64,
    Uint32,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint64>,
  )
>(symbol: 'cvt_stego_text_encode_job_start')
external int cvtStegoTextEncodeJobStart(
  int sessionHandle,
  int payloadHandle,
  int bucketId,
  Pointer<Uint8> input,
  int inputLength,
  Pointer<Uint64> outputJobHandle,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr, Pointer<Uint64>)>(
  symbol: 'cvt_stego_text_decode_job_start',
)
external int cvtStegoTextDecodeJobStart(
  int sessionHandle,
  Pointer<Uint8> input,
  int inputLength,
  Pointer<Uint64> outputJobHandle,
);

@Native<Int32 Function(Uint64, Pointer<TextStegoJobPollNativeOutput>)>(
  symbol: 'cvt_stego_text_job_poll',
)
external int cvtStegoTextJobPoll(
  int jobHandle,
  Pointer<TextStegoJobPollNativeOutput> output,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>)>(
  symbol: 'cvt_stego_text_job_cancel',
)
external int cvtStegoTextJobCancel(
  int jobHandle,
  Pointer<Uint8> outputAccepted,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr, Pointer<IntPtr>)>(
  symbol: 'cvt_stego_text_encode_job_consume',
)
external int cvtStegoTextEncodeJobConsume(
  int jobHandle,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<Int32 Function(Uint64, Pointer<TextStegoDecodeNativeOutput>)>(
  symbol: 'cvt_stego_text_decode_job_consume',
)
external int cvtStegoTextDecodeJobConsume(
  int jobHandle,
  Pointer<TextStegoDecodeNativeOutput> output,
);

@Native<Int32 Function(Uint64)>(symbol: 'cvt_stego_text_job_destroy')
external int cvtStegoTextJobDestroy(int handle);

@Native<Int32 Function(Uint64)>(symbol: 'cvt_stego_text_session_destroy')
external int cvtStegoTextSessionDestroy(int handle);
