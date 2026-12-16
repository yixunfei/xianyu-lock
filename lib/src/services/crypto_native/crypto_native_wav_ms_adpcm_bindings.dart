import 'dart:ffi';

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Uint32,
    Uint32,
    Uint32,
    IntPtr,
    Pointer<Int16>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
  )
>(symbol: 'cvt_stego_wav_ms_adpcm_to_pcm16')
external int cvtStegoWavMsAdpcmToPcm16(
  Pointer<Uint8> input,
  int inputLength,
  int channels,
  int blockAlign,
  int samplesPerBlock,
  int outputFrames,
  Pointer<Int16> coefficients,
  int coefficientCount,
  Pointer<Uint8> output,
  int outputLength,
);
