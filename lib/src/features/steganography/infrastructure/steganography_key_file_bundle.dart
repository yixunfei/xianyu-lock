import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';
import 'package:meta/meta.dart';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../../../services/toolbox_steganography_service.dart';

const String _stegoKeyFileBundleDomain =
    'cipher-vault/steganography/keyfile-bundle/v1';
const int _stegoKeyFileCombineFixedPeakBytes = 16 * 1024 * 1024;
const int _stegoKeyFileCombineCopyMultiplier = 3;

final class SteganographyKeyFileEntry {
  factory SteganographyKeyFileEntry({
    required String name,
    required Uint8List bytes,
  }) {
    final input = ToolboxCryptoKeyFileInput(name: name, bytes: bytes);
    try {
      final entry = SteganographyKeyFileEntry.adopt(input);
      input.wipeDigestBytes();
      return entry;
    } catch (_) {
      input.wipe();
      rethrow;
    }
  }

  SteganographyKeyFileEntry.adopt(ToolboxCryptoKeyFileInput input)
    : name = input.name,
      nameUtf8Bytes = ToolboxCryptoService.validateKeyFileNameResource(
        input.name,
      ),
      sortName = input.name.toLowerCase(),
      bytes = input.bytes,
      digestBytes = input.copySha256Bytes();

  final String name;
  final String sortName;
  final int nameUtf8Bytes;
  final Uint8List bytes;
  final Uint8List digestBytes;
}

final class SteganographyPreparedKeyFileBundle {
  const SteganographyPreparedKeyFileBundle({
    required this.bytes,
    required this.fileName,
  });

  final Uint8List bytes;
  final String fileName;
}

ToolboxCryptoKeyFileBundleResourceEstimate inspectStegoKeyFileBundleResource(
  List<SteganographyKeyFileEntry> entries,
) {
  if (entries.isEmpty) {
    throw const ToolboxSteganographyException('Key file is required.');
  }
  if (entries.length > ToolboxCryptoService.maxCombinedKeyFileCount) {
    throw const ToolboxSteganographyException(
      'Too many key files were selected.',
    );
  }
  final bundled = entries.length > 1;
  var rawBytes = 0;
  var metadataBytes = bundled ? _stegoKeyFileBundleDomain.length + 1 : 0;
  for (final entry in entries) {
    final nameUtf8Bytes = ToolboxCryptoService.validateKeyFileNameResource(
      entry.name,
    );
    if (entry.bytes.length < ToolboxCryptoService.minKeyFileBytes ||
        entry.bytes.length > ToolboxCryptoService.maxKeyFileBytes ||
        nameUtf8Bytes != entry.nameUtf8Bytes ||
        entry.digestBytes.length != 32 ||
        !_matchesStegoKeyFileDigest(entry)) {
      throw const ToolboxSteganographyException(
        'Key file metadata is invalid.',
      );
    }
    rawBytes = _checkedAddStegoKeyFileResource(
      rawBytes,
      entry.bytes.length,
      maximum: ToolboxCryptoService.maxCombinedKeyFileBytes,
      message: 'Selected key files are too large.',
    );
    if (bundled) {
      metadataBytes = _checkedAddStegoKeyFileResource(
        metadataBytes,
        8 + nameUtf8Bytes + entry.digestBytes.length,
        maximum: ToolboxCryptoService.maxCombinedKeyFileMetadataBytes,
        message: 'Selected key file metadata is too large.',
      );
    }
  }
  final canonicalBytes = _checkedAddStegoKeyFileResource(
    rawBytes,
    metadataBytes,
    maximum: ToolboxCryptoService.maxCombinedKeyFileCanonicalBytes,
    message: 'Selected key files are too large.',
  );
  return ToolboxCryptoKeyFileBundleResourceEstimate(
    entryCount: entries.length,
    rawBytes: rawBytes,
    metadataBytes: metadataBytes,
    canonicalBytes: canonicalBytes,
    outputBytes: bundled
        ? ToolboxCryptoService.combinedKeyFileDigestBytes
        : rawBytes,
  );
}

bool _matchesStegoKeyFileDigest(SteganographyKeyFileEntry entry) {
  final computed = Uint8List.fromList(sha256.convert(entry.bytes).bytes);
  try {
    if (computed.length != entry.digestBytes.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < computed.length; index += 1) {
      difference |= computed[index] ^ entry.digestBytes[index];
    }
    return difference == 0;
  } finally {
    wipeSensitiveBytes(computed);
  }
}

int _checkedAddStegoKeyFileResource(
  int current,
  int additional, {
  required int maximum,
  required String message,
}) {
  if (current < 0 ||
      additional < 0 ||
      current > maximum ||
      additional > maximum - current) {
    throw ToolboxSteganographyException(message);
  }
  return current + additional;
}

Uint8List combineStegoKeyFileEntries(
  List<SteganographyKeyFileEntry> entries, {
  void Function(int bytes)? onAllocation,
}) {
  final resource = inspectStegoKeyFileBundleResource(entries);
  Uint8List? output;
  try {
    if (entries.length == 1) {
      output = Uint8List.fromList(entries.first.bytes);
    } else {
      final digestSink = _StegoKeyFileDigestSink();
      final digestInput = sha256.startChunkedConversion(digestSink);
      final lengthWords = Uint8List(8);
      final lengthData = ByteData.sublistView(lengthWords);
      var canonicalLength = 0;
      final domainBytes = utf8.encode(_stegoKeyFileBundleDomain);
      digestInput.add(domainBytes);
      digestInput.add(const <int>[0]);
      canonicalLength += domainBytes.length + 1;
      for (final entry in entries) {
        final nameBytes = utf8.encode(entry.name);
        lengthData.setUint32(0, nameBytes.length, Endian.big);
        lengthData.setUint32(4, entry.bytes.length, Endian.big);
        digestInput.add(lengthWords);
        digestInput.add(nameBytes);
        digestInput.add(entry.digestBytes);
        digestInput.add(entry.bytes);
        canonicalLength +=
            lengthWords.length +
            nameBytes.length +
            entry.digestBytes.length +
            entry.bytes.length;
      }
      digestInput.close();
      wipeSensitiveListBestEffort(lengthWords);
      if (canonicalLength != resource.canonicalBytes) {
        throw const ToolboxSteganographyException(
          'Key file metadata is invalid.',
        );
      }
      output = Uint8List.fromList(digestSink.value.bytes);
      if (output.length != ToolboxCryptoService.combinedKeyFileDigestBytes) {
        throw const ToolboxSteganographyException(
          'Key file derivation failed.',
        );
      }
    }
    onAllocation?.call(output.length);
    return output;
  } catch (_) {
    wipeSensitiveBytes(output);
    rethrow;
  }
}

final class _StegoKeyFileDigestSink implements Sink<Digest> {
  Digest? _value;

  Digest get value {
    final value = _value;
    if (value == null) {
      throw StateError('Steganography key-file digest is not available.');
    }
    return value;
  }

  @override
  void add(Digest data) {
    if (_value != null) {
      throw StateError(
        'Steganography key-file digest was emitted more than once.',
      );
    }
    _value = data;
  }

  @override
  void close() {}
}

ToolboxSecurityWorkSpec buildStegoKeyFileCombineWorkSpec({
  required String operationId,
  required List<int> entryLengths,
}) {
  if (entryLengths.isEmpty ||
      entryLengths.length > ToolboxCryptoService.maxCombinedKeyFileCount) {
    throw const ToolboxSteganographyException('Invalid key file selection.');
  }
  var inputBytes = 0;
  for (final length in entryLengths) {
    if (length < ToolboxCryptoService.minKeyFileBytes ||
        length > ToolboxCryptoService.maxKeyFileBytes ||
        length > ToolboxCryptoService.maxCombinedKeyFileBytes - inputBytes) {
      throw const ToolboxSteganographyException(
        'Selected key files are too large.',
      );
    }
    inputBytes += length;
  }
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        _stegoKeyFileCombineFixedPeakBytes +
        inputBytes * _stegoKeyFileCombineCopyMultiplier,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

@visibleForTesting
ToolboxSecurityWorkSpec buildStegoKeyFileCombineWorkSpecForTesting({
  required String operationId,
  required List<int> entryLengths,
}) => buildStegoKeyFileCombineWorkSpec(
  operationId: operationId,
  entryLengths: entryLengths,
);

SteganographyPreparedKeyFileBundle runStegoKeyFileCombine(
  List<SteganographyKeyFileEntry> entries,
) {
  try {
    final sorted = entries.toList(growable: false)
      ..sort(compareStegoKeyFileEntries);
    final bytes = combineStegoKeyFileEntries(sorted);
    return SteganographyPreparedKeyFileBundle(
      bytes: bytes,
      fileName: sorted.length == 1
          ? sorted.first.name
          : 'cipher_vault_key_bundle_${sorted.length}.bin',
    );
  } finally {
    for (final entry in entries) {
      wipeStegoKeyFileEntry(entry);
    }
  }
}

@visibleForTesting
Uint8List combineStegoKeyFilesForTesting(
  List<ToolboxCryptoKeyFileInput> inputs, {
  void Function(int bytes)? onAllocation,
}) {
  final entries = <SteganographyKeyFileEntry>[
    for (final input in inputs) SteganographyKeyFileEntry.adopt(input),
  ]..sort(compareStegoKeyFileEntries);
  return combineStegoKeyFileEntries(entries, onAllocation: onAllocation);
}

int compareStegoKeyFileEntries(
  SteganographyKeyFileEntry left,
  SteganographyKeyFileEntry right,
) {
  final nameCompare = left.sortName.compareTo(right.sortName);
  if (nameCompare != 0) {
    return nameCompare;
  }
  final exactNameCompare = left.name.compareTo(right.name);
  if (exactNameCompare != 0) {
    return exactNameCompare;
  }
  final hashCompare = _compareStegoDigestBytes(
    left.digestBytes,
    right.digestBytes,
  );
  if (hashCompare != 0) {
    return hashCompare;
  }
  return left.bytes.length.compareTo(right.bytes.length);
}

int _compareStegoDigestBytes(Uint8List left, Uint8List right) {
  final commonLength = math.min(left.length, right.length);
  for (var index = 0; index < commonLength; index += 1) {
    final comparison = left[index].compareTo(right[index]);
    if (comparison != 0) {
      return comparison;
    }
  }
  return left.length.compareTo(right.length);
}

void wipeStegoKeyFileEntry(SteganographyKeyFileEntry entry) {
  wipeSensitiveBytes(entry.bytes);
  wipeSensitiveBytes(entry.digestBytes);
}
