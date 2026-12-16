import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';

typedef ToolboxAuthenticatorRepositoryFileAuthenticator =
    FutureOr<void> Function(Uint8List bytes);
typedef ToolboxAuthenticatorRepositoryBeforeTargetRename =
    FutureOr<void> Function(File target);
typedef ToolboxAuthenticatorRepositoryAfterTargetRename =
    FutureOr<void> Function(File target);
typedef ToolboxAuthenticatorRepositoryIoChunkObserver = void Function(
  int length,
);
typedef ToolboxAuthenticatorRepositoryBeforeSidecarDelete =
    FutureOr<void> Function(File sidecar, int index);
typedef ToolboxAuthenticatorRepositoryAfterSidecarDelete =
    FutureOr<void> Function(File sidecar, int index);

enum ToolboxAuthenticatorRepositoryFileStoreError {
  invalidInput,
  resourceLimit,
  conflict,
  authenticationFailed,
  corrupt,
  unavailable,
  writeFailed,
}

class ToolboxAuthenticatorRepositoryFileStoreException implements Exception {
  const ToolboxAuthenticatorRepositoryFileStoreException(
    this.code,
    this.message,
  );

  final ToolboxAuthenticatorRepositoryFileStoreError code;
  final String message;

  @override
  String toString() =>
      'ToolboxAuthenticatorRepositoryFileStoreException: $message';
}

class ToolboxAuthenticatorRepositoryFileVersion {
  ToolboxAuthenticatorRepositoryFileVersion({
    required this.length,
    required String sha256Hex,
  }) : sha256Hex = _normalizeDigest(sha256Hex) {
    if (length <= 0) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.invalidInput,
        'Authenticator file version length is invalid.',
      );
    }
  }

  factory ToolboxAuthenticatorRepositoryFileVersion.fromBytes(Uint8List bytes) {
    if (bytes.isEmpty) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.invalidInput,
        'Authenticator file version bytes are empty.',
      );
    }
    return ToolboxAuthenticatorRepositoryFileVersion(
      length: bytes.length,
      sha256Hex: sha256.convert(bytes).toString(),
    );
  }

  final int length;
  final String sha256Hex;

  bool matches(ToolboxAuthenticatorRepositoryFileVersion other) {
    return length == other.length && sha256Hex == other.sha256Hex;
  }

  static String _normalizeDigest(String value) {
    final normalized = value.trim().toLowerCase();
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(normalized)) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.invalidInput,
        'Authenticator file version digest is invalid.',
      );
    }
    return normalized;
  }
}

enum ToolboxAuthenticatorRepositoryDirectorySyncStatus { unavailableInDartIo }

class ToolboxAuthenticatorRepositoryFileWriteResult {
  const ToolboxAuthenticatorRepositoryFileWriteResult({
    required this.version,
    required this.previousVersion,
    required this.recoveryPath,
    required this.fileContentFlushed,
    required this.directorySyncStatus,
  });

  final ToolboxAuthenticatorRepositoryFileVersion version;
  final ToolboxAuthenticatorRepositoryFileVersion? previousVersion;
  final String? recoveryPath;
  final bool fileContentFlushed;
  final ToolboxAuthenticatorRepositoryDirectorySyncStatus directorySyncStatus;

  static const String directorySyncLimitationCode =
      'directory_fsync_unavailable_in_dart_io';
}

enum ToolboxAuthenticatorRepositoryRecoveryCandidateKind {
  pending,
  recovery,
  failedCommit,
}

enum ToolboxAuthenticatorRepositoryCandidateAuthentication {
  notAttempted,
  authenticated,
  rejected,
  resourceRejected,
}

class ToolboxAuthenticatorRepositoryRecoveryCandidate {
  const ToolboxAuthenticatorRepositoryRecoveryCandidate({
    required this.path,
    required this.kind,
    required this.authentication,
    required this.version,
  });

  final String path;
  final ToolboxAuthenticatorRepositoryRecoveryCandidateKind kind;
  final ToolboxAuthenticatorRepositoryCandidateAuthentication authentication;
  final ToolboxAuthenticatorRepositoryFileVersion? version;
}

class ToolboxAuthenticatorRepositoryRecoverySidecarPurgeScope {
  ToolboxAuthenticatorRepositoryRecoverySidecarPurgeScope({
    required this.targetVersion,
    required this.canonicalSidecarCount,
    required this.canonicalSidecarBytes,
    required String canonicalInventorySha256,
  }) : canonicalInventorySha256 =
           ToolboxAuthenticatorRepositoryFileVersion._normalizeDigest(
             canonicalInventorySha256,
           ) {
    if (canonicalSidecarCount < 0 || canonicalSidecarBytes < 0) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.invalidInput,
        'Authenticator recovery purge scope metadata is invalid.',
      );
    }
  }

  final ToolboxAuthenticatorRepositoryFileVersion targetVersion;
  final int canonicalSidecarCount;
  final int canonicalSidecarBytes;
  final String canonicalInventorySha256;

  int get totalCiphertextBytes => targetVersion.length + canonicalSidecarBytes;

  bool matches(ToolboxAuthenticatorRepositoryRecoverySidecarPurgeScope other) {
    return targetVersion.matches(other.targetVersion) &&
        canonicalSidecarCount == other.canonicalSidecarCount &&
        canonicalSidecarBytes == other.canonicalSidecarBytes &&
        canonicalInventorySha256 == other.canonicalInventorySha256;
  }
}

class ToolboxAuthenticatorRepositoryRecoverySidecarsPurgeResult {
  const ToolboxAuthenticatorRepositoryRecoverySidecarsPurgeResult({
    required this.targetVersion,
    required this.deletedCanonicalSidecarCount,
    required this.deletedCanonicalSidecarBytes,
    required this.residualCanonicalSidecarCount,
    required this.residualCanonicalSidecarBytes,
  });

  final ToolboxAuthenticatorRepositoryFileVersion targetVersion;
  final int deletedCanonicalSidecarCount;
  final int deletedCanonicalSidecarBytes;
  final int residualCanonicalSidecarCount;
  final int residualCanonicalSidecarBytes;

  bool get complete =>
      residualCanonicalSidecarCount == 0 && residualCanonicalSidecarBytes == 0;
}

class ToolboxAuthenticatorRepositoryAuthenticatedFile {
  const ToolboxAuthenticatorRepositoryAuthenticatedFile({
    required this.bytes,
    required this.version,
  });

  final Uint8List bytes;
  final ToolboxAuthenticatorRepositoryFileVersion version;

  void wipe() {
    wipeSensitiveListBestEffort(bytes);
  }
}
