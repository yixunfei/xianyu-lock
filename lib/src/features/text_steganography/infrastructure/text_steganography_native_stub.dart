import 'dart:typed_data';

import '../../../services/crypto_native/crypto_native.dart';
import '../domain/text_steganography_models.dart';
import 'text_steganography_native_session.dart';

abstract final class CryptoNativeTextSteganography {
  static Uint8List? readPublicIdentityKeys(
    TextSteganographyPayloadHandle payload,
  ) => throw UnsupportedError('Native text steganography is unavailable.');
  static Uint64List inspectCarriers(
    List<String> carriers,
    TextSteganographyProfileId profile,
  ) => throw UnsupportedError('Native text steganography is unavailable.');

  static const int capability = 1 << 46;

  static bool get isSupported => false;

  static TextSteganographySession createSession(
    CryptoNativeKeyHandle key, {
    TextSteganographyProfileId profile =
        TextSteganographyProfileId.technicalStatus,
  }) => throw UnsupportedError('Native text steganography is unavailable.');
}
