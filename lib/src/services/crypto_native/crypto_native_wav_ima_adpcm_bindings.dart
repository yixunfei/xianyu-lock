import 'dart:ffi';

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Uint32,
    Uint32,
    Uint32,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
  )
>(symbol: 'cvt_stego_wav_ima_adpcm_to_pcm16')
external int cvtStegoWavImaAdpcmToPcm16(
  Pointer<Uint8> input,
  int inputLength,
  int channels,
  int blockAlign,
  int samplesPerBlock,
  int outputFrames,
  Pointer<Uint8> output,
  int outputLength,
);
