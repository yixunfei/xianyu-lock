import 'dart:typed_data';

import '../../core/security/sensitive_bytes.dart';

final class VeraCryptNativeCrypto {
  const VeraCryptNativeCrypto._();

  static bool get isSupported => false;

  static int get abiVersion => 0;

  static Uint8List randomBytes(int length) => _unsupported();

  static void fillRandom(VeraCryptNativeBuffer buffer) => _unsupported();

  static T _unsupported<T>() {
    throw UnsupportedError(
      'Native VeraCrypt crypto is unavailable on this target.',
    );
  }
}

final class VeraCryptNativeBuffer {
  VeraCryptNativeBuffer(this.length) : _bytes = Uint8List(length);

  final int length;
  final Uint8List _bytes;

  Uint8List get bytes => _bytes;

  void dispose() => wipeSensitiveListBestEffort(_bytes);
}
