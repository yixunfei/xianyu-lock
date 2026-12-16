import 'dart:ffi';

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Uint32,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint64>,
    Pointer<Uint64>,
  )
>(symbol: 'cvt_stego_wav_float_to_pcm16')
external int cvtStegoWavFloatToPcm16(
  Pointer<Uint8> input,
  int inputLength,
  int bitsPerSample,
  Pointer<Uint8> output,
  int outputLength,
  Pointer<Uint64> outputNonFiniteSamples,
  Pointer<Uint64> outputClippedSamples,
);
