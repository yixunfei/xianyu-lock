import 'dart:math' as math;

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';

import 'file_crypto_stream_dependencies.dart';

const int formatVersion = FileCryptoFormat.version;
const int chunkBytes = FileCryptoFormat.chunkBytes;
const int manifestBytes = FileCryptoFormat.manifestBytes;
const int transcriptMacBytes = FileCryptoFormat.transcriptMacBytes;
const int maxStreamEventBytes = StreamLimits.eventBytes;
const int maxStreamEvents = StreamLimits.events;
const int maxConsecutiveEmptyStreamEvents = StreamLimits.emptyEvents;
const int maxRandomCoverChunks = FileCryptoFormat.maxRandomCoverChunks;
const int maxFileNameBytes = FileCryptoFormat.maxFileNameBytes;
const int maxMediaTypeBytes = FileCryptoFormat.maxMediaTypeBytes;
const int fileCryptoMetadataNonceBytes = FileCryptoFormat.metadataNonceBytes;
const int fileCryptoNonceSeedBytes = FileCryptoFormat.nonceSeedBytes;
const int fileCryptoAeadTagBytes = FileCryptoFormat.aeadTagBytes;
const int fileCryptoMaxStages = FileCryptoFormat.maxStages;
const int fileCryptoSaltBytes = FileCryptoFormat.saltBytes;
const int fileCryptoMinimumHeaderBytes = FileCryptoFormat.minimumHeaderBytes;
final Uint8List fileCryptoTranscriptDomain = Uint8List.fromList(
  utf8.encode('cipher-vault-file-transcript-hmac-sha256-v1\u0000'),
);
const List<int> fileCryptoSizeClasses = FileCryptoFormat.sizeClasses;

class FileCryptoEncryptionPlan {
  const FileCryptoEncryptionPlan({required this.stages});

  final List<CryptoStage> stages;
}

class FileCryptoPaddingPlan {
  const FileCryptoPaddingPlan({
    required this.chunkCount,
    required this.coverChunkCount,
    required this.lastChunkPlainBytes,
    required this.targetBytes,
  });

  final int chunkCount;
  final int coverChunkCount;
  final int lastChunkPlainBytes;
  final int targetBytes;
}

class FileCryptoIncrementalMac {
  FileCryptoIncrementalMac(this._session);

  final CryptoNativeFileSession _session;
  bool _finished = false;

  void update(Uint8List bytes) {
    if (_finished) {
      throw StateError('MAC is already finalized.');
    }
    _session.updateTranscript(bytes);
  }

  Uint8List finish() {
    if (_finished) {
      throw StateError('MAC is already finalized.');
    }
    _finished = true;
    return _session.finishTranscript();
  }
}

class FileCryptoIncrementalDigest {
  FileCryptoIncrementalDigest({CryptoNativeHashSession? session})
    : _session =
          session ??
          CryptoNative.createHashSession(CryptoNativeHashAlgorithm.sha256);

  final CryptoNativeHashSession _session;
  bool _closed = false;

  void update(Uint8List bytes) {
    if (_closed) {
      throw StateError('Digest is already finalized.');
    }
    _session.update(bytes);
  }

  Uint8List finish() {
    if (_closed) {
      throw StateError('Digest is already finalized.');
    }
    try {
      final result = _session.finish();
      _closed = true;
      return result;
    } catch (error, stackTrace) {
      try {
        dispose();
      } on Object {
        // Preserve the primary native finalization failure.
      }
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  void dispose() {
    if (_closed) {
      return;
    }
    _closed = true;
    _session.dispose();
  }
}

final math.Random fileCryptoSecureRandom = CryptoNativeRandom();

Uint8List fileCryptoRandomBytes(int length) {
  final bytes = Uint8List(length);
  for (var index = 0; index < bytes.length; index += 1) {
    bytes[index] = fileCryptoSecureRandom.nextInt(256);
  }
  return bytes;
}

void validateFileCryptoAlgorithmAndSecret({
  required ToolboxCryptoAlgorithm algorithm,
  required CryptoNativeCredentialHandle? credential,
  required Uint8List? keyFileBytes,
}) {
  if (keyFileBytes != null &&
      keyFileBytes.isNotEmpty &&
      (keyFileBytes.length < ToolboxCryptoService.minKeyFileBytes ||
          keyFileBytes.length > ToolboxCryptoService.maxKeyFileBytes)) {
    throw const ToolboxCryptoException(
      'Key file length must be between 32 bytes and 1 MB.',
    );
  }
  final hasKeyFile = keyFileBytes != null && keyFileBytes.isNotEmpty;
  if (credential == null && !hasKeyFile) {
    throw const ToolboxCryptoException(
      'A protected credential or key file is required.',
    );
  }
  if (credential != null &&
      (credential.utf8Length <= 0 ||
          credential.utf8Length >
              ToolboxCryptoService.maxPassphraseUtf8Bytes)) {
    throw const ToolboxCryptoException('Protected credential is invalid.');
  }
  if (!algorithm.isAvailable) {
    throw ToolboxCryptoException('${algorithm.label} is not available yet.');
  }
}

@pragma('vm:never-inline')
bool constantTimeFileCryptoBytesEqual(List<int> left, List<int> right) {
  if (left.length != right.length) {
    return false;
  }
  var difference = 0;
  for (var index = 0; index < left.length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0;
}

String fileCryptoHexDigest(List<int> bytes) {
  final buffer = StringBuffer();
  for (final byte in bytes) {
    buffer.write(byte.toRadixString(16).padLeft(2, '0'));
  }
  return buffer.toString();
}

Uint8List fileCryptoUint64Bytes(int value) {
  return Uint8List.fromList(
    List<int>.generate(8, (index) => (value >> ((7 - index) * 8)) & 255),
  );
}

Uint8List fileCryptoUint32Bytes(int value) {
  return Uint8List.fromList(
    List<int>.generate(4, (index) => (value >> ((3 - index) * 8)) & 255),
  );
}
