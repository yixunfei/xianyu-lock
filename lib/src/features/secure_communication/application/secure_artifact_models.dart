import 'dart:typed_data';

/// Opaque locator capability owned by the steganography domain.  A caller can
/// pass the native handle through this marker without exposing key material or
/// allowing a delivery/MLS handle to be used as a carrier locator.
final class P2pStegoLocatorHandle {
  P2pStegoLocatorHandle({
    required Object nativeHandle,
    required Uint8List binding,
  }) : nativeHandle = nativeHandle,
       _binding = Uint8List.fromList(binding) {
    if (nativeHandle is Uint8List ||
        nativeHandle is List<int> ||
        _binding.length != 32 ||
        _binding.every((byte) => byte == 0)) {
      throw ArgumentError('P2P stego locator handle is not an opaque binding.');
    }
  }

  static const String domain = 'cvt.p2p.stego-locator/v1';

  final Object nativeHandle;
  final Uint8List _binding;

  Uint8List get binding => Uint8List.fromList(_binding);

  @override
  String toString() => 'P2pStegoLocatorHandle(<opaque>)';
}
