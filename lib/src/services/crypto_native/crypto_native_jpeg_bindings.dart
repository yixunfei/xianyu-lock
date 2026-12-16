import 'dart:ffi';

final class CryptoNativeJpegProbeOutput extends Struct {
  @Uint32()
  external int width;

  @Uint32()
  external int height;

  @Uint32()
  external int componentCount;

  @Uint32()
  external int processId;

  @Uint32()
  external int subsamplingId;

  @Uint32()
  external int markerCount;

  @Uint32()
  external int scanCount;

  @Uint32()
  external int quantizationTableCount;

  @Uint32()
  external int metadataMarkerCount;

  @Uint32()
  external int hasJfif;

  @Uint64()
  external int estimatedBlockCount;

  @Uint64()
  external int estimatedCoefficientBytes;
}

final class CryptoNativeJpegCapacityOutput extends Struct {
  @Uint64()
  external int totalBlockCount;

  @Uint64()
  external int lumaBlockCount;

  @Uint64()
  external int nonzeroAcCount;

  @Uint64()
  external int lumaNonzeroAcCount;

  @Uint64()
  external int lumaShrinkageSafeAcCount;
}

final class CryptoNativeJpegCandidateFactsOutput extends Struct {
  @Uint32()
  external int rawPairStableCount;

  @Uint32()
  external int texturedCandidateCount;

  @Uint32()
  external int texturedBlockCount;

  @Uint32()
  external int textureThresholdBucket;

  @Uint32()
  external int maximumOccupancyBasisPoints;

  @Uint32()
  external int orderedCandidateLimit;
}

final class CryptoNativeJpegProtocolFactsOutput extends Struct {
  @Uint32()
  external int texturedCandidateCount;

  @Uint32()
  external int orderedCandidateLimit;

  @Uint32()
  external int locatorSupported;

  @Uint32()
  external int locatorPositionCount;

  @Uint32()
  external int payloadCandidateLimit;

  @Uint64()
  external int payloadCapacityBits;

  @Uint64()
  external int payloadCapacityBytes;
}

final class CryptoNativeJpegEmbedStatsOutput extends Struct {
  @Uint32()
  external int locatorBits;

  @Uint64()
  external int payloadBits;

  @Uint32()
  external int locatorModifiedCoefficients;

  @Uint32()
  external int payloadModifiedCoefficients;

  @Uint64()
  external int outputBytes;

  @Uint8()
  external int secureMemoryProtection;
}

@Native<
  Int32 Function(Pointer<Uint8>, IntPtr, Pointer<CryptoNativeJpegProbeOutput>)
>(symbol: 'cvt_stego_jpeg_probe')
external int cvtStegoJpegProbe(
  Pointer<Uint8> input,
  int inputLength,
  Pointer<CryptoNativeJpegProbeOutput> output,
);

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Pointer<CryptoNativeJpegCapacityOutput>,
  )
>(symbol: 'cvt_stego_jpeg_coefficient_capacity_scan')
external int cvtStegoJpegCoefficientCapacityScan(
  Pointer<Uint8> input,
  int inputLength,
  Pointer<CryptoNativeJpegCapacityOutput> output,
);

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Uint64,
    Pointer<Uint64>,
    Pointer<CryptoNativeJpegCandidateFactsOutput>,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_stego_jpeg_candidate_session_create')
external int cvtStegoJpegCandidateSessionCreate(
  Pointer<Uint8> input,
  int inputLength,
  int keyHandle,
  Pointer<Uint64> outputHandle,
  Pointer<CryptoNativeJpegCandidateFactsOutput> outputFacts,
  Pointer<Uint8> outputProtection,
);

@Native<
  Int32 Function(Uint64, IntPtr, Pointer<Uint32>, IntPtr, Pointer<IntPtr>)
>(symbol: 'cvt_stego_jpeg_candidate_session_next')
external int cvtStegoJpegCandidateSessionNext(
  int handle,
  int start,
  Pointer<Uint32> output,
  int outputCapacity,
  Pointer<IntPtr> outputCount,
);

@Native<Int32 Function(Uint64)>(
  symbol: 'cvt_stego_jpeg_candidate_session_destroy',
)
external int cvtStegoJpegCandidateSessionDestroy(int handle);

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Pointer<CryptoNativeJpegProtocolFactsOutput>,
  )
>(symbol: 'cvt_stego_jpeg_protocol_capacity_scan')
external int cvtStegoJpegProtocolCapacityScan(
  Pointer<Uint8> input,
  int inputLength,
  Pointer<CryptoNativeJpegProtocolFactsOutput> output,
);

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
    Pointer<CryptoNativeJpegEmbedStatsOutput>,
  )
>(symbol: 'cvt_stego_jpeg_embed')
external int cvtStegoJpegEmbed(
  Pointer<Uint8> input,
  int inputLength,
  int keyHandle,
  Pointer<Uint8> locator,
  int locatorLength,
  Pointer<Uint8> payload,
  int payloadLength,
  int maximumOutputBytes,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
  Pointer<CryptoNativeJpegEmbedStatsOutput> outputStats,
);

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
  )
>(symbol: 'cvt_stego_jpeg_locator_extract')
external int cvtStegoJpegLocatorExtract(
  Pointer<Uint8> input,
  int inputLength,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Uint64,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_stego_jpeg_payload_extract')
external int cvtStegoJpegPayloadExtract(
  Pointer<Uint8> input,
  int inputLength,
  int keyHandle,
  int maximumOutputBytes,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
  Pointer<Uint8> outputProtection,
);
