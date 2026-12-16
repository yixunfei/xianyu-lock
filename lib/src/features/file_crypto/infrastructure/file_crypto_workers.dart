import 'dart:math' as math;
import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/toolbox_crypto_file_store.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../../services/crypto_native/crypto_native.dart';

final class FileStreamCryptoEncryptRequest {
  const FileStreamCryptoEncryptRequest({
    required this.sourcePath,
    required this.plainBytes,
    required this.sourceLength,
    required this.targetPath,
    required this.algorithm,
    required this.cascade,
    required this.strength,
    required this.credential,
    required this.keyFileBytes,
    required this.fileName,
    required this.keyBits,
    required this.derivedKeyMaterialBits,
    required this.paddingPolicy,
    required this.fixedTargetBytes,
    required this.maximumRandomCoverChunks,
    this.recipientPublicKeyText,
  });

  final String? sourcePath;
  final Uint8List? plainBytes;
  final int sourceLength;
  final String? targetPath;
  final ToolboxCryptoAlgorithm algorithm;
  final List<ToolboxCryptoCascadeCipher>? cascade;
  final ToolboxCryptoStrength strength;
  final CryptoNativeCredentialHandle? credential;
  final Uint8List? keyFileBytes;
  final String? fileName;
  final ToolboxCryptoKeyBits keyBits;
  final int derivedKeyMaterialBits;
  final ToolboxCryptoFilePaddingPolicy paddingPolicy;
  final int? fixedTargetBytes;
  final int maximumRandomCoverChunks;
  final String? recipientPublicKeyText;
}

final class FileStreamCryptoDecryptRequest {
  const FileStreamCryptoDecryptRequest({
    required this.sourcePath,
    required this.envelopeBytes,
    required this.sourceLength,
    required this.targetPath,
    required this.credential,
    required this.keyFileBytes,
    required this.confirmedKdfCost,
    this.recipientPrivateKey,
  });

  final String? sourcePath;
  final Uint8List? envelopeBytes;
  final int sourceLength;
  final String? targetPath;
  final CryptoNativeCredentialHandle? credential;
  final Uint8List? keyFileBytes;
  final ToolboxCryptoFileKdfCost confirmedKdfCost;
  final CryptoNativeAsymmetricKey? recipientPrivateKey;
}

final class FileStreamCryptoWorkerResult {
  const FileStreamCryptoWorkerResult({
    required this.outputBytes,
    required this.outputPath,
    required this.length,
    required this.sha256,
    required this.fileName,
    this.workspaceProtection,
  });

  factory FileStreamCryptoWorkerResult.fromOperation(
    ToolboxCryptoFileOperationResult operation,
  ) {
    return FileStreamCryptoWorkerResult(
      outputBytes: null,
      outputPath: operation.outputPath,
      length: operation.crypto.outputBytes,
      sha256: operation.crypto.outputSha256,
      fileName: operation.crypto.fileName,
      workspaceProtection: operation.crypto.workspaceProtection,
    );
  }

  final Uint8List? outputBytes;
  final String? outputPath;
  final int length;
  final String sha256;
  final String? fileName;
  final CryptoNativeMemoryProtection? workspaceProtection;
}

bool fileCryptoEncryptCredentialsMatch(
  CryptoNativeCredentialHandle credential,
  CryptoNativeCredentialHandle confirmation,
) => credential.equals(confirmation);

bool shouldCountFileCryptoDecryptFailure(Object error) {
  return error is ToolboxCryptoAuthenticationException;
}

Future<FileStreamCryptoWorkerResult> runFileStreamCryptoEncrypt(
  FileStreamCryptoEncryptRequest request,
) async {
  try {
    final sourcePath = request.sourcePath;
    final targetPath = request.targetPath;
    if (sourcePath != null && targetPath != null) {
      final operation = await ToolboxCryptoFileStore().encryptFile(
        sourcePath: sourcePath,
        expectedSourceLength: request.sourceLength,
        targetPath: targetPath,
        algorithm: request.algorithm,
        cascade: request.cascade,
        strength: request.strength,
        credential: request.credential,
        keyFileBytes: request.keyFileBytes,
        fileName: request.fileName,
        mediaType: null,
        keyBits: request.keyBits,
        derivedKeyMaterialBits: request.derivedKeyMaterialBits,
        paddingPolicy: request.paddingPolicy,
        fixedTargetBytes: request.fixedTargetBytes,
        maximumRandomCoverChunks: request.maximumRandomCoverChunks,
        recipientPublicKeyText: request.recipientPublicKeyText,
      );
      return FileStreamCryptoWorkerResult.fromOperation(operation);
    }
    final plainBytes = request.plainBytes;
    if (plainBytes == null || plainBytes.length != request.sourceLength) {
      throw const ToolboxCryptoException('Selected file cannot be read.');
    }
    final output = _FileCryptoMemoryAccumulator();
    try {
      final crypto = await ToolboxCryptoFileStreamService().encryptStream(
        plainStream: _memoryStream(plainBytes),
        plainLength: plainBytes.length,
        write: (bytes) async => output.add(bytes),
        algorithm: request.algorithm,
        cascade: request.cascade,
        strength: request.strength,
        credential: request.credential,
        keyFileBytes: request.keyFileBytes,
        fileName: request.fileName,
        mediaType: null,
        keyBits: request.keyBits,
        derivedKeyMaterialBits: request.derivedKeyMaterialBits,
        paddingPolicy: request.paddingPolicy,
        fixedTargetBytes: request.fixedTargetBytes,
        maximumRandomCoverChunks: request.maximumRandomCoverChunks,
        inputWaitsAreCancelable: true,
        recipientPublicKeyText: request.recipientPublicKeyText,
      );
      return FileStreamCryptoWorkerResult(
        outputBytes: output.takeBytes(),
        outputPath: null,
        length: crypto.outputBytes,
        sha256: crypto.outputSha256,
        fileName: crypto.fileName,
        workspaceProtection: crypto.workspaceProtection,
      );
    } finally {
      output.wipe();
    }
  } finally {
    wipeSensitiveBytes(request.keyFileBytes);
    wipeSensitiveBytes(request.plainBytes);
  }
}

Future<FileStreamCryptoWorkerResult> runFileStreamCryptoDecrypt(
  FileStreamCryptoDecryptRequest request,
) async {
  try {
    final sourcePath = request.sourcePath;
    final targetPath = request.targetPath;
    if (sourcePath != null && targetPath != null) {
      final operation = await ToolboxCryptoFileStore().decryptFile(
        sourcePath: sourcePath,
        expectedSourceLength: request.sourceLength,
        targetPath: targetPath,
        credential: request.credential,
        keyFileBytes: request.keyFileBytes,
        confirmedKdfCost: request.confirmedKdfCost,
        recipientPrivateKey: request.recipientPrivateKey,
      );
      return FileStreamCryptoWorkerResult.fromOperation(operation);
    }
    final envelopeBytes = request.envelopeBytes;
    if (envelopeBytes == null || envelopeBytes.length != request.sourceLength) {
      throw const ToolboxCryptoException('Selected file cannot be read.');
    }
    final output = _FileCryptoMemoryAccumulator();
    try {
      final crypto = await ToolboxCryptoFileStreamService().decryptStream(
        envelopeStream: _memoryStream(envelopeBytes),
        envelopeLength: envelopeBytes.length,
        write: (bytes) async => output.add(bytes),
        credential: request.credential,
        keyFileBytes: request.keyFileBytes,
        confirmedKdfCost: request.confirmedKdfCost,
        inputWaitsAreCancelable: true,
        recipientPrivateKey: request.recipientPrivateKey,
      );
      return FileStreamCryptoWorkerResult(
        outputBytes: output.takeBytes(),
        outputPath: null,
        length: crypto.outputBytes,
        sha256: crypto.outputSha256,
        fileName: crypto.fileName,
        workspaceProtection: crypto.workspaceProtection,
      );
    } finally {
      output.wipe();
    }
  } finally {
    wipeSensitiveBytes(request.keyFileBytes);
    wipeSensitiveBytes(request.envelopeBytes);
  }
}

Stream<List<int>> _memoryStream(Uint8List bytes) async* {
  var offset = 0;
  while (offset < bytes.length) {
    final end = math.min(
      offset + ToolboxCryptoFileStore.readChunkBytes,
      bytes.length,
    );
    yield Uint8List.sublistView(bytes, offset, end);
    offset = end;
  }
}

final class _FileCryptoMemoryAccumulator {
  final List<Uint8List> _chunks = <Uint8List>[];
  int _length = 0;

  void add(Uint8List bytes) {
    final owned = Uint8List.fromList(bytes);
    _chunks.add(owned);
    _length += owned.length;
  }

  Uint8List takeBytes() {
    final output = Uint8List(_length);
    var offset = 0;
    try {
      for (final chunk in _chunks) {
        output.setRange(offset, offset + chunk.length, chunk);
        offset += chunk.length;
      }
      return output;
    } catch (_) {
      wipeSensitiveBytes(output);
      rethrow;
    } finally {
      wipe();
    }
  }

  void wipe() {
    for (final chunk in _chunks) {
      wipeSensitiveBytes(chunk);
    }
    _chunks.clear();
    _length = 0;
  }
}
