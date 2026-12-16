import 'dart:typed_data';

import '../../../../services/crypto_native/crypto_native.dart';
import '../../../../services/toolbox_veracrypt_crypto.dart';
import '../fat32/veracrypt_fat32_types.dart';
import 'veracrypt_contracts.dart';

enum ToolboxVeraCryptCreateFormat { full, quick }

enum ToolboxVeraCryptCreateStage {
  validating,
  derivingPrimaryHeader,
  derivingBackupHeader,
  formattingFilesystem,
  importingFiles,
  randomizingFreeSpace,
  verifying,
  committing,
  completed,
}

final class ToolboxVeraCryptCreateProgress {
  const ToolboxVeraCryptCreateProgress({
    required this.stage,
    required this.processedBytes,
    required this.totalBytes,
    required this.fraction,
  });

  final ToolboxVeraCryptCreateStage stage;
  final int processedBytes;
  final int totalBytes;
  final double fraction;
}

typedef ToolboxVeraCryptCreateProgressCallback = void Function(
  ToolboxVeraCryptCreateProgress progress,
);

final class ToolboxVeraCryptCreateCancellationToken {
  bool _cancelled = false;

  bool get isCancelled => _cancelled;

  void cancel() => _cancelled = true;

  void throwIfCancelled() {
    if (_cancelled) {
      throw const ToolboxVeraCryptCreateCancelledException();
    }
  }
}

final class ToolboxVeraCryptCreateCancelledException implements Exception {
  const ToolboxVeraCryptCreateCancelledException();

  @override
  String toString() => 'VeraCrypt container creation was cancelled.';
}

final class ToolboxVeraCryptCreateFileSource {
  const ToolboxVeraCryptCreateFileSource({
    required this.path,
    required this.name,
    required this.size,
    required this.expectedSha256,
  });

  final String path;
  final String name;
  final int size;
  final Uint8List expectedSha256;
}

final class ToolboxVeraCryptCreateFileRequest {
  const ToolboxVeraCryptCreateFileRequest({
    required this.destinationPath,
    required this.totalSize,
    required this.credential,
    required this.files,
    this.pim = 0,
    this.keyFile,
    this.kdf = ToolboxVeraCryptKdf.pbkdf2Sha512,
    this.cipherChain = ToolboxVeraCryptCipherChain.aes,
    this.format = ToolboxVeraCryptCreateFormat.full,
    this.hiddenVolume,
    this.iterationOverrideForTesting,
    this.argon2MemoryKiBOverrideForTesting,
  });

  final String destinationPath;
  final int totalSize;

  /// Borrowed native credential. The creator never disposes this handle.
  final CryptoNativeCredentialHandle credential;
  final int pim;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  final List<ToolboxVeraCryptCreateFileSource> files;
  final ToolboxVeraCryptKdf kdf;
  final ToolboxVeraCryptCipherChain cipherChain;
  final ToolboxVeraCryptCreateFormat format;
  final ToolboxVeraCryptHiddenVolumeCreateRequest? hiddenVolume;
  final int? iterationOverrideForTesting;
  final int? argon2MemoryKiBOverrideForTesting;
}

final class ToolboxVeraCryptHiddenVolumeCreateRequest {
  const ToolboxVeraCryptHiddenVolumeCreateRequest({
    required this.size,
    required this.credential,
    required this.files,
    this.pim = 0,
    this.keyFile,
    this.kdf = ToolboxVeraCryptKdf.pbkdf2Sha512,
    this.cipherChain = ToolboxVeraCryptCipherChain.aes,
    this.iterationOverrideForTesting,
    this.argon2MemoryKiBOverrideForTesting,
  });

  /// Hidden-volume host span selected by the user. VeraCrypt reserves an end
  /// area inside this span, so the encrypted filesystem is slightly smaller.
  final int size;

  /// Borrowed native credential, independent from the outer credential.
  final CryptoNativeCredentialHandle credential;
  final int pim;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  final List<ToolboxVeraCryptCreateFileSource> files;
  final ToolboxVeraCryptKdf kdf;
  final ToolboxVeraCryptCipherChain cipherChain;
  final int? iterationOverrideForTesting;
  final int? argon2MemoryKiBOverrideForTesting;
}

final class ToolboxVeraCryptCreateFileResult {
  const ToolboxVeraCryptCreateFileResult({
    required this.path,
    required this.containerSize,
    required this.encryptedAreaLength,
    required this.usableBytes,
    required this.fatType,
    required this.files,
    required this.format,
    this.hiddenVolume,
  });

  final String path;
  final int containerSize;
  final int encryptedAreaLength;
  final int usableBytes;
  final ToolboxVeraCryptFatType fatType;
  final List<ToolboxVeraCryptCreatedFileInfo> files;
  final ToolboxVeraCryptCreateFormat format;
  final ToolboxVeraCryptHiddenVolumeCreateResult? hiddenVolume;
}

final class ToolboxVeraCryptHiddenVolumeCreateResult {
  const ToolboxVeraCryptHiddenVolumeCreateResult({
    required this.requestedSize,
    required this.encryptedAreaStart,
    required this.encryptedAreaLength,
    required this.usableBytes,
    required this.fatType,
    required this.files,
  });

  final int requestedSize;
  final int encryptedAreaStart;
  final int encryptedAreaLength;
  final int usableBytes;
  final ToolboxVeraCryptFatType fatType;
  final List<ToolboxVeraCryptCreatedFileInfo> files;
}

class ToolboxVeraCryptCreateFileInput {
  const ToolboxVeraCryptCreateFileInput({
    required this.name,
    required this.bytes,
  });

  final String name;
  final Uint8List bytes;
}

class ToolboxVeraCryptCreatedFileInfo {
  const ToolboxVeraCryptCreatedFileInfo({
    required this.originalName,
    required this.storedName,
    required this.size,
    required this.firstCluster,
    required this.clusterCount,
  });

  final String originalName;
  final String storedName;
  final int size;
  final int firstCluster;
  final int clusterCount;
}

/// Legacy in-memory result retained only for deterministic unit fixtures.
/// App production creation uses [ToolboxVeraCryptCreateFileResult].
class ToolboxVeraCryptCreateContainerResult {
  const ToolboxVeraCryptCreateContainerResult({
    required this.containerBytes,
    required this.containerSize,
    required this.encryptedAreaLength,
    required this.fatType,
    required this.files,
  });

  final Uint8List containerBytes;
  final int containerSize;
  final int encryptedAreaLength;
  final ToolboxVeraCryptFatType fatType;
  final List<ToolboxVeraCryptCreatedFileInfo> files;
}
