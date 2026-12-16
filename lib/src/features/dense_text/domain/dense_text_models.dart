import '../../../core/crypto/strict_utf8_validation.dart';

enum DenseTextEncoding { invisible, visible }

enum DenseTextOperation {
  encryptAndHide,
  hideCiphertext,
  extractAndDecrypt,
  extractCiphertext;

  bool get extracts => this == extractAndDecrypt || this == extractCiphertext;
  bool get needsCredential =>
      this == encryptAndHide || this == extractAndDecrypt;
  int get maximumInputBytes => extracts
      ? DenseTextLimits.inputBytes
      : this == hideCiphertext
      ? DenseTextLimits.cipherTextBytes
      : DenseTextLimits.payloadBytes;
}

enum DenseTextFailure {
  empty,
  tooLarge,
  malformed,
  cover,
  authentication,
  unavailable,
}

final class DenseTextException implements Exception {
  const DenseTextException(this.failure);
  final DenseTextFailure failure;
}

abstract final class DenseTextLimits {
  static const payloadBytes = 1024 * 1024;
  static const coverBytes = 1024 * 1024;
  // Match the general text-encryption module's binary envelope budget.
  static const envelopeBytes = 2 * 1024 * 1024;
  static const inputBytes = 10 * 1024 * 1024;
  static const cipherTextBytes = ((envelopeBytes + 2) ~/ 3) * 4;

  static int textBytes(String text, int maximum, {bool allowEmpty = false}) {
    if (!allowEmpty && text.isEmpty) {
      throw const DenseTextException(DenseTextFailure.empty);
    }
    try {
      return StrictUtf8Validation.encodedLength(text, maximumBytes: maximum);
    } on StrictUtf8ResourceLimitException {
      throw const DenseTextException(DenseTextFailure.tooLarge);
    } on MalformedUtf16Exception {
      throw const DenseTextException(DenseTextFailure.malformed);
    }
  }
}

final class DenseTextResult {
  const DenseTextResult({
    required this.text,
    required this.payloadBytes,
    required this.outputBytes,
    required this.encoding,
    this.operation = DenseTextOperation.encryptAndHide,
    this.cipherBytes = 0,
  });
  final String text;
  final int payloadBytes;
  final int outputBytes;
  final DenseTextEncoding encoding;
  final DenseTextOperation operation;
  final int cipherBytes;
}
