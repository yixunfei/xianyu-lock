import 'dart:ffi';

@Native<Int32 Function(Pointer<Uint8>, IntPtr, Uint32, Pointer<Uint8>, IntPtr)>(
  symbol: 'cvt_stego_wav_g711_to_pcm16',
)
external int cvtStegoWavG711ToPcm16(
  Pointer<Uint8> input,
  int inputLength,
  int codecId,
  Pointer<Uint8> output,
  int outputLength,
);
