import 'text_crypto_page_dependencies.dart';

enum TextCryptoMode { encrypt, decrypt }

const int textCryptoMaxPlainUtf8Bytes = 1024 * 1024;
const int textCryptoMaxEnvelopeBytes = 2 * 1024 * 1024;
const int textCryptoMaxBase64Characters =
    ((textCryptoMaxEnvelopeBytes + 2) ~/ 3) * 4;
const int textCryptoAdmissionReserveBytes = 16 * 1024 * 1024;
const int textCryptoPlainCopies = 4;
const int textCryptoEnvelopeCopies = 4;
const int textCryptoKeyFileCopies = 3;
int textCryptoAdmissionSequence = 0;

int textCryptoMaxBase64CharactersForEnvelopeBytes(int envelopeBytes) =>
    ((envelopeBytes + 2) ~/ 3) * 4;

typedef TextCryptoEncryptWorkerForTesting =
    Future<ToolboxCryptoEncryptResult> Function();
typedef TextCryptoDecryptWorkerForTesting =
    Future<ToolboxCryptoDecryptResult> Function();

class TextCryptoAdmissionHooksForTesting {
  const TextCryptoAdmissionHooksForTesting({
    this.onPlainUtf8Encoded,
    this.onEnvelopeBase64Decoded,
    this.onKeyFileCopied,
    this.onRequestConstructed,
  });

  final VoidCallback? onPlainUtf8Encoded;
  final VoidCallback? onEnvelopeBase64Decoded;
  final VoidCallback? onKeyFileCopied;
  final VoidCallback? onRequestConstructed;
}

String nextTextCryptoAdmissionOperationId(String action) {
  textCryptoAdmissionSequence += 1;
  return 'text-crypto-$action-$textCryptoAdmissionSequence';
}

@visibleForTesting
ToolboxSecurityWorkSpec buildTextCryptoWorkSpecForTesting({
  required String operationId,
  required bool decrypting,
  required int kdfMemoryBytes,
  required int plainBytes,
  required int envelopeBytes,
  int keyFileBytes = 0,
}) => buildTextCryptoWorkSpec(
  operationId: operationId,
  decrypting: decrypting,
  kdfMemoryBytes: kdfMemoryBytes,
  plainBytes: plainBytes,
  envelopeBytes: envelopeBytes,
  keyFileBytes: keyFileBytes,
);

ToolboxSecurityWorkSpec buildTextCryptoWorkSpec({
  required String operationId,
  required bool decrypting,
  required int kdfMemoryBytes,
  required int plainBytes,
  required int envelopeBytes,
  required int keyFileBytes,
}) {
  if (kdfMemoryBytes <= 0 ||
      kdfMemoryBytes > ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes ||
      plainBytes <= 0 ||
      plainBytes > textCryptoMaxPlainUtf8Bytes ||
      envelopeBytes <= 0 ||
      envelopeBytes > textCryptoMaxEnvelopeBytes ||
      keyFileBytes < 0 ||
      keyFileBytes > ToolboxCryptoService.maxKeyFileBytes ||
      (keyFileBytes > 0 &&
          keyFileBytes < ToolboxCryptoService.minKeyFileBytes)) {
    throw const ToolboxCryptoException(
      'Text crypto resource estimate is invalid.',
    );
  }
  final sourceBytes = decrypting ? envelopeBytes : plainBytes;
  final sourceCopies = decrypting
      ? textCryptoEnvelopeCopies
      : textCryptoPlainCopies;
  final outputBytes = decrypting ? plainBytes : envelopeBytes;
  final outputCopies = decrypting
      ? textCryptoPlainCopies
      : textCryptoEnvelopeCopies;
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        kdfMemoryBytes +
        textCryptoAdmissionReserveBytes +
        sourceBytes * sourceCopies +
        outputBytes * outputCopies +
        keyFileBytes * textCryptoKeyFileCopies,
    memoryHardBytes: kdfMemoryBytes,
    cpuSlots: 1,
  );
}

int validateTextCryptoPlainResource(
  String value, {
  int maximumBytes = textCryptoMaxPlainUtf8Bytes,
}) {
  if (maximumBytes <= 0 || maximumBytes > textCryptoMaxPlainUtf8Bytes) {
    throw ArgumentError.value(maximumBytes, 'maximumBytes');
  }
  if (value.isEmpty) {
    throw const ToolboxCryptoException('Input bytes are empty.');
  }
  if (value.length > maximumBytes) {
    throw const ToolboxCryptoException('Text input is too large.');
  }
  var utf8Bytes = 0;
  for (var index = 0; index < value.length; index += 1) {
    final codeUnit = value.codeUnitAt(index);
    var encodedBytes = 3;
    if (codeUnit <= 0x7f) {
      encodedBytes = 1;
    } else if (codeUnit <= 0x7ff) {
      encodedBytes = 2;
    } else if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      if (index + 1 >= value.length) {
        throw const ToolboxCryptoException(
          'Text input contains invalid Unicode.',
        );
      }
      final next = value.codeUnitAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw const ToolboxCryptoException(
          'Text input contains invalid Unicode.',
        );
      }
      encodedBytes = 4;
      index += 1;
    } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      throw const ToolboxCryptoException(
        'Text input contains invalid Unicode.',
      );
    }
    if (utf8Bytes > maximumBytes - encodedBytes) {
      throw const ToolboxCryptoException('Text input is too large.');
    }
    utf8Bytes += encodedBytes;
  }
  return utf8Bytes;
}

int validateTextCryptoEnvelopeResource(
  String value, {
  int maximumEnvelopeBytes = textCryptoMaxEnvelopeBytes,
}) {
  if (maximumEnvelopeBytes <= 0 ||
      maximumEnvelopeBytes > textCryptoMaxEnvelopeBytes) {
    throw ArgumentError.value(maximumEnvelopeBytes, 'maximumEnvelopeBytes');
  }
  try {
    return canonicalBase64DecodedLength(
      value,
      maximumDecodedBytes: maximumEnvelopeBytes,
    );
  } on CanonicalBase64Exception catch (error) {
    if (error.failure == CanonicalBase64Failure.decodedLengthExceeded) {
      throw const ToolboxCryptoException('Crypto envelope is too large.');
    }
    throw const ToolboxCryptoException('Crypto envelope is invalid.');
  }
}

@visibleForTesting
int validateTextCryptoPlainResourceForTesting(String value) =>
    validateTextCryptoPlainResource(value);

@visibleForTesting
int validateTextCryptoEnvelopeResourceForTesting(String value) =>
    validateTextCryptoEnvelopeResource(value);

class TextCryptoEncryptRequest {
  const TextCryptoEncryptRequest({
    required this.plainBytes,
    required this.algorithm,
    required this.strength,
    required this.credential,
    required this.keyFileBytes,
    required this.cascade,
    required this.keyBits,
    required this.macAlgorithm,
    required this.signatureMode,
    required this.recipientPublicKeyText,
    required this.signingPrivateKey,
  });

  final Uint8List plainBytes;
  final ToolboxCryptoAlgorithm algorithm;
  final ToolboxCryptoStrength strength;
  final CryptoNativeCredentialHandle? credential;
  final Uint8List? keyFileBytes;
  final List<ToolboxCryptoCascadeCipher>? cascade;
  final ToolboxCryptoKeyBits keyBits;
  final ToolboxCryptoMacAlgorithm macAlgorithm;
  final ToolboxCryptoSignatureMode signatureMode;
  final String? recipientPublicKeyText;
  final CryptoNativeAsymmetricKey? signingPrivateKey;
}

ToolboxCryptoEncryptResult runTextCryptoEncrypt(
  TextCryptoEncryptRequest request,
) {
  try {
    final result = ToolboxCryptoService().encryptBytes(
      plainBytes: request.plainBytes,
      algorithm: request.algorithm,
      strength: request.strength,
      credential: request.credential,
      keyFileBytes: request.keyFileBytes,
      fileName: 'text_message.txt',
      mediaType: 'text/plain;charset=utf-8',
      cascade: request.cascade,
      keyBits: request.keyBits,
      macAlgorithm: request.macAlgorithm,
      signatureMode: request.signatureMode,
      recipientPublicKeyText: request.recipientPublicKeyText,
      signingPrivateKey: request.signingPrivateKey,
    );
    if (result.envelopeBytes.isEmpty ||
        result.envelopeBytes.length > textCryptoMaxEnvelopeBytes) {
      wipeCryptoBytes(result.envelopeBytes);
      wipeCryptoBytes(result.cipherBytes);
      throw const ToolboxCryptoException('Crypto envelope is too large.');
    }
    return result;
  } finally {
    wipeCryptoBytes(request.plainBytes);
    wipeCryptoBytes(request.keyFileBytes);
  }
}

class TextCryptoDecryptRequest {
  const TextCryptoDecryptRequest({
    required this.envelopeBytes,
    required this.credential,
    required this.keyFileBytes,
    required this.verificationPublicKeyText,
    required this.recipientPrivateKey,
  });

  final Uint8List envelopeBytes;
  final CryptoNativeCredentialHandle? credential;
  final Uint8List? keyFileBytes;
  final String? verificationPublicKeyText;
  final CryptoNativeAsymmetricKey? recipientPrivateKey;
}

ToolboxCryptoDecryptResult runTextCryptoDecrypt(
  TextCryptoDecryptRequest request,
) {
  try {
    final service = ToolboxCryptoService();
    final confirmedKdfCost = service.inspectEnvelopeKdfResource(
      request.envelopeBytes,
    );
    final result = service.decryptBytes(
      envelopeBytes: request.envelopeBytes,
      credential: request.credential,
      keyFileBytes: request.keyFileBytes,
      confirmedKdfCost: confirmedKdfCost,
      verificationPublicKeyText: request.verificationPublicKeyText,
      recipientPrivateKey: request.recipientPrivateKey,
    );
    if (result.plainBytes.length > textCryptoMaxPlainUtf8Bytes) {
      wipeCryptoBytes(result.plainBytes);
      throw const ToolboxCryptoException('Text input is too large.');
    }
    return result;
  } finally {
    wipeCryptoBytes(request.envelopeBytes);
    wipeCryptoBytes(request.keyFileBytes);
  }
}

class TextCryptoEncryptWorkProduct {
  const TextCryptoEncryptWorkProduct({
    required this.result,
    required this.outputText,
  });

  final ToolboxCryptoEncryptResult result;
  final String outputText;
}

class TextCryptoDecryptWorkProduct {
  const TextCryptoDecryptWorkProduct({
    required this.plainBytesLength,
    required this.workspaceProtection,
    required this.plainText,
  });

  final int plainBytesLength;
  final CryptoNativeMemoryProtection workspaceProtection;
  final String plainText;
}

void disposeTextCryptoEncryptResult(ToolboxCryptoEncryptResult result) {
  wipeCryptoBytes(result.envelopeBytes);
  if (!identical(result.cipherBytes, result.envelopeBytes)) {
    wipeCryptoBytes(result.cipherBytes);
  }
}

void disposeTextCryptoEncryptWorkProduct(TextCryptoEncryptWorkProduct product) {
  disposeTextCryptoEncryptResult(product.result);
}

void disposeTextCryptoDecryptResult(ToolboxCryptoDecryptResult result) {
  wipeCryptoBytes(result.plainBytes);
}

void disposeTextCryptoDecryptWorkProduct(TextCryptoDecryptWorkProduct product) {
  // The work product intentionally retains only the final Dart String needed
  // by Flutter. Its transient plaintext bytes were already secure-zeroed.
}
