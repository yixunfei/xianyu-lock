import 'dart:typed_data';

import 'package:meta/meta.dart';

@internal
abstract class CryptoExtraBase {
  Uint8List cryptoExtraEncodeValidatedUtf8Owned(
    String value,
    int expectedBytes,
  );
}
