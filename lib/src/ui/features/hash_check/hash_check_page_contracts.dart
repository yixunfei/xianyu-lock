import '../../../services/picker_cache_copy.dart';
import 'hash_check_page_dependencies.dart';

enum HashInputMode { text, file }

typedef HashCheckFilePickerForTesting = Future<PlatformFile?> Function();

const int hashCheckMaxTextUtf8Bytes = 16 * 1024 * 1024;
const int hashCheckMaxExpectedDigestUtf8Bytes = 4 * 1024;
const int hashCheckMaxSynchronousSizeDisplayCodeUnits = 64 * 1024;
const int hashCheckAdmissionReserveBytes = 64 * 1024 * 1024;
const int hashCheckTextCopies = 2;
int hashCheckAdmissionSequence = 0;

String nextHashCheckAdmissionOperationId() {
  hashCheckAdmissionSequence += 1;
  return 'hash-check-calculate-$hashCheckAdmissionSequence';
}

ToolboxSecurityWorkSpec buildHashCheckWorkSpec({
  required String operationId,
  int? maximumTextUtf8Bytes,
}) {
  if (maximumTextUtf8Bytes != null &&
      (maximumTextUtf8Bytes <= 0 ||
          maximumTextUtf8Bytes > hashCheckMaxTextUtf8Bytes)) {
    throw ArgumentError.value(maximumTextUtf8Bytes, 'maximumTextUtf8Bytes');
  }
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        hashCheckAdmissionReserveBytes +
        (maximumTextUtf8Bytes ?? 0) * hashCheckTextCopies,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

@visibleForTesting
ToolboxSecurityWorkSpec buildHashCheckWorkSpecForTesting({
  required String operationId,
  int? maximumTextUtf8Bytes,
}) => buildHashCheckWorkSpec(
  operationId: operationId,
  maximumTextUtf8Bytes: maximumTextUtf8Bytes,
);

class HashCheckAdmissionHooksForTesting {
  const HashCheckAdmissionHooksForTesting({
    this.onExactTextValidated,
    this.onInputEncoded,
    this.onServiceInvoked,
    this.onInputDisposed,
  });

  final VoidCallback? onExactTextValidated;
  final VoidCallback? onInputEncoded;
  final VoidCallback? onServiceInvoked;
  final VoidCallback? onInputDisposed;
}

class HashCheckResourceException implements Exception {
  const HashCheckResourceException(this.limitBytes);

  final int limitBytes;
}

class HashCheckMalformedUnicodeException implements Exception {
  const HashCheckMalformedUnicodeException();
}

int validateHashCheckUtf8Resource(
  String value, {
  required int maximumBytes,
  required bool allowEmpty,
}) {
  if (value.isEmpty) {
    if (allowEmpty) {
      return 0;
    }
    throw const ToolboxCryptoHashStreamException(
      ToolboxCryptoHashStreamErrorCode.empty,
    );
  }
  // Every UTF-16 code unit requires at least one UTF-8 byte. Reject a
  // definitely oversized paste without walking it or allocating an encoding.
  if (value.length > maximumBytes) {
    throw HashCheckResourceException(maximumBytes);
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
        throw const HashCheckMalformedUnicodeException();
      }
      final next = value.codeUnitAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw const HashCheckMalformedUnicodeException();
      }
      encodedBytes = 4;
      index += 1;
    } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      throw const HashCheckMalformedUnicodeException();
    }
    // Stop at cap + 1 instead of scanning the remainder of a hostile paste.
    if (utf8Bytes > maximumBytes - encodedBytes) {
      throw HashCheckResourceException(maximumBytes);
    }
    utf8Bytes += encodedBytes;
  }
  return utf8Bytes;
}

@visibleForTesting
int validateHashCheckUtf8ResourceForTesting(
  String value, {
  required int maximumBytes,
  bool allowEmpty = false,
}) => validateHashCheckUtf8Resource(
  value,
  maximumBytes: maximumBytes,
  allowEmpty: allowEmpty,
);

class HashPickedFile {
  HashPickedFile._({
    required this.name,
    required this.size,
    required this.path,
    required this._stream,
    required this._fallbackBytes,
    required this._pickerCopy,
  });

  factory HashPickedFile.fromPlatformFile(PlatformFile file) {
    try {
      // Bound hostile metadata before trim, display sanitization, path access,
      // stream retention, or any provider-controlled allocation.
      ToolboxCryptoService.validateKeyFileNameResource(file.name);
      validateCryptoProviderPathResource(file.path);
      final maxBytes = kIsWeb
          ? ToolboxCryptoHashStreamService.maxWebStreamBytes
          : ToolboxCryptoHashStreamService.maxNativeFileBytes;
      if (file.size <= 0) {
        throw const ToolboxCryptoHashStreamException(
          ToolboxCryptoHashStreamErrorCode.empty,
        );
      }
      if (file.size > maxBytes) {
        throw const ToolboxCryptoHashStreamException(
          ToolboxCryptoHashStreamErrorCode.tooLarge,
        );
      }

      final rawPath = file.path;
      final nativePath = !kIsWeb && rawPath != null && rawPath.isNotEmpty
          ? rawPath
          : null;
      Stream<List<int>>? stream;
      Uint8List? fallbackBytes;
      if (nativePath == null && file.readStream != null) {
        // Hashing is intentionally stream-first to avoid a second whole-file
        // mobile copy. Any redundant resident provider bytes are discarded by
        // the ownership guard below without ever being retained.
        stream = file.readStream;
      } else if (nativePath == null && kIsWeb && file.bytes != null) {
        final providerBytes = file.bytes!;
        if (providerBytes.length >
            ToolboxCryptoHashStreamService.maxWebBytesFallback) {
          throw const ToolboxCryptoHashStreamException(
            ToolboxCryptoHashStreamErrorCode.tooLarge,
          );
        }
        fallbackBytes = Uint8List.fromList(providerBytes);
      }
      if (nativePath == null && stream == null && fallbackBytes == null) {
        throw const ToolboxCryptoHashStreamException(
          ToolboxCryptoHashStreamErrorCode.sourceUnavailable,
        );
      }
      return HashPickedFile._(
        name: safeHashDisplayName(file.name),
        size: file.size,
        path: nativePath,
        stream: stream,
        fallbackBytes: fallbackBytes,
        pickerCopy: takePickerCacheCopy(file),
      );
    } finally {
      // The returned descriptor owns either a path/stream capability or a
      // defensive copy. Provider-owned resident bytes are never retained.
      wipeCryptoPlatformFileBytes(file);
    }
  }

  final String name;
  final int size;
  final String? path;
  Stream<List<int>>? _stream;
  Uint8List? _fallbackBytes;
  final PickerCacheCopy? _pickerCopy;
  bool _streamConsumed = false;

  bool get requiresReselection => path == null && _streamConsumed;

  Stream<List<int>> takeStream() {
    if (path != null || _streamConsumed) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.sourceUnavailable,
      );
    }
    _streamConsumed = true;
    final stream = _stream;
    _stream = null;
    if (stream != null) {
      return stream;
    }
    final bytes = _fallbackBytes;
    if (bytes != null) {
      return Stream<List<int>>.value(bytes);
    }
    throw const ToolboxCryptoHashStreamException(
      ToolboxCryptoHashStreamErrorCode.sourceUnavailable,
    );
  }

  void releaseConsumedBytes() {
    wipeCryptoBytes(_fallbackBytes);
    _fallbackBytes = null;
  }

  void dispose() {
    _streamConsumed = true;
    _stream = null;
    releaseConsumedBytes();
    unawaited(_pickerCopy?.dispose());
  }
}

String safeHashDisplayName(String value) {
  const maxLength = 160;
  // Raw resource and control/Bidi validation has already bounded [value].
  final cleaned = value.trim();
  if (cleaned.isEmpty) {
    return 'selected-file';
  }
  if (cleaned.length <= maxLength) {
    return cleaned;
  }
  return '${cleaned.substring(0, maxLength - 1)}…';
}

final RegExp cryptoHashHexDigestPattern = RegExp(r'^[0-9a-fA-F]+$');
final RegExp cryptoHashBase64DigestPattern = RegExp(
  r'^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$',
);

@visibleForTesting
bool? toolboxCryptoHashDigestMatchesForTesting({
  required String expected,
  required ToolboxCryptoHashResult result,
}) {
  return cryptoHashDigestStringsMatch(
    expected: expected,
    resultHex: result.hex,
    resultBase64: result.base64,
  );
}

bool? cryptoHashDigestStringsMatch({
  required String expected,
  required String resultHex,
  required String resultBase64,
  int maximumExpectedUtf8Bytes = hashCheckMaxExpectedDigestUtf8Bytes,
}) {
  final normalizedExpected = compactCryptoHashDigest(
    expected,
    maximumUtf8Bytes: maximumExpectedUtf8Bytes,
  );
  if (normalizedExpected == null) {
    return false;
  }
  if (normalizedExpected.isEmpty) {
    return null;
  }

  final normalizedResultHex = compactCryptoHashDigest(resultHex);
  if (normalizedResultHex == null) {
    return false;
  }
  final digestBytes = cryptoHashDigestByteLength(normalizedResultHex);
  if (digestBytes == null) {
    return false;
  }

  if (isCryptoHashHexDigest(normalizedExpected, digestBytes)) {
    return normalizedExpected.toLowerCase() ==
        normalizedResultHex.toLowerCase();
  }

  if (isCryptoHashBase64Digest(normalizedExpected, digestBytes)) {
    final normalizedResultBase64 = compactCryptoHashDigest(resultBase64);
    return normalizedResultBase64 != null &&
        isCryptoHashBase64Digest(normalizedResultBase64, digestBytes) &&
        normalizedExpected == normalizedResultBase64;
  }

  return false;
}

String? compactCryptoHashDigest(
  String value, {
  int maximumUtf8Bytes = hashCheckMaxExpectedDigestUtf8Bytes,
}) {
  try {
    validateHashCheckUtf8Resource(
      value,
      maximumBytes: maximumUtf8Bytes,
      allowEmpty: true,
    );
  } on HashCheckResourceException {
    return null;
  } on HashCheckMalformedUnicodeException {
    return null;
  }
  // The regular expression and replacement allocation are now bounded to a
  // small digest budget; an attacker-controlled giant field never reaches it.
  return value.replaceAll(RegExp(r'\s+'), '');
}

int? cryptoHashDigestByteLength(String hex) {
  if (hex.isEmpty || hex.length.isOdd) {
    return null;
  }
  if (!cryptoHashHexDigestPattern.hasMatch(hex)) {
    return null;
  }
  return hex.length ~/ 2;
}

bool isCryptoHashHexDigest(String value, int digestBytes) {
  return digestBytes > 0 &&
      value.length == digestBytes * 2 &&
      cryptoHashHexDigestPattern.hasMatch(value);
}

bool isCryptoHashBase64Digest(String value, int digestBytes) {
  if (digestBytes <= 0 ||
      value.length != cryptoHashBase64Length(digestBytes) ||
      !cryptoHashBase64DigestPattern.hasMatch(value)) {
    return false;
  }
  try {
    return base64Decode(value).length == digestBytes;
  } on FormatException {
    return false;
  }
}

int cryptoHashBase64Length(int byteLength) {
  return ((byteLength + 2) ~/ 3) * 4;
}

String hashStreamAlgorithmKey(ToolboxCryptoStreamHashAlgorithm algorithm) {
  return switch (algorithm) {
    ToolboxCryptoStreamHashAlgorithm.md5 => 'toolbox.crypto.hash.algorithm.md5',
    ToolboxCryptoStreamHashAlgorithm.sha1 =>
      'toolbox.crypto.hash.algorithm.sha1',
    ToolboxCryptoStreamHashAlgorithm.sha256 =>
      'toolbox.crypto.hash.algorithm.sha256',
    ToolboxCryptoStreamHashAlgorithm.sha384 =>
      'toolbox.crypto.hash.algorithm.sha384',
    ToolboxCryptoStreamHashAlgorithm.sha512 =>
      'toolbox.crypto.hash.algorithm.sha512',
    ToolboxCryptoStreamHashAlgorithm.sha3_256 =>
      'toolbox.crypto.hash.algorithm.sha3_256',
    ToolboxCryptoStreamHashAlgorithm.sha3_512 =>
      'toolbox.crypto.hash.algorithm.sha3_512',
    ToolboxCryptoStreamHashAlgorithm.blake2b256 =>
      'toolbox.crypto.hash.algorithm.blake2b_256',
    ToolboxCryptoStreamHashAlgorithm.blake2b512 =>
      'toolbox.crypto.hash.algorithm.blake2b_512',
    ToolboxCryptoStreamHashAlgorithm.whirlpool =>
      'toolbox.crypto.hash.algorithm.whirlpool',
    ToolboxCryptoStreamHashAlgorithm.sm3 => 'toolbox.crypto.hash.algorithm.sm3',
  };
}
