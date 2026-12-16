import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';

typedef ToolboxPasswordVaultBytesValidator = FutureOr<void> Function(
  Uint8List bytes,
);
typedef ToolboxPasswordVaultBeforeTargetRename = FutureOr<void> Function(
  File file,
);
typedef ToolboxPasswordVaultIoChunkObserver = void Function(int length);
typedef ToolboxPasswordVaultCancellationProbe = bool Function();
typedef ToolboxPasswordVaultSidecarTokenGenerator = String Function();
typedef ToolboxPasswordVaultBeforeSidecarDelete = FutureOr<void> Function(
  File sidecar,
  int index,
);
typedef ToolboxPasswordVaultAfterSidecarDelete = FutureOr<void> Function(
  File sidecar,
  int index,
);

Duration passwordVaultPositiveDuration(
  Duration? value,
  Duration fallback,
  String parameterName,
) {
  final resolved = value ?? fallback;
  if (resolved <= Duration.zero) {
    throw ArgumentError.value(value, parameterName, 'must be positive');
  }
  return resolved;
}

enum ToolboxPasswordVaultFileStoreError {
  invalidInput,
  resourceLimit,
  conflict,
  corrupt,
  unavailable,
  writeFailed,
}

class ToolboxPasswordVaultFileStoreException implements Exception {
  const ToolboxPasswordVaultFileStoreException(this.code, this.message);

  final ToolboxPasswordVaultFileStoreError code;
  final String message;

  @override
  String toString() => 'ToolboxPasswordVaultFileStoreException: $message';
}

enum ToolboxPasswordVaultRecoveryAction {
  none,
  keptTarget,
  restoredRecovery,
  restoredPending,
}

class ToolboxPasswordVaultRecoveryResult {
  const ToolboxPasswordVaultRecoveryResult({
    required this.action,
    this.sha256Hex,
  });

  final ToolboxPasswordVaultRecoveryAction action;
  final String? sha256Hex;
}

class ToolboxPasswordVaultFileWriteResult {
  const ToolboxPasswordVaultFileWriteResult({
    required this.length,
    required this.sha256Hex,
    required this.previousLength,
    required this.previousSha256Hex,
    this.transactionRecoveryCleanupFailed = false,
  });

  final int length;
  final String sha256Hex;
  final int? previousLength;
  final String? previousSha256Hex;

  /// True when the post-commit cleanup of the exact authenticated recovery
  /// sidecar failed. The new vault bytes are already durable; callers should
  /// surface a non-blocking cleanup warning and offer an explicit purge.
  final bool transactionRecoveryCleanupFailed;
}

class ToolboxPasswordVaultDeleteScope {
  ToolboxPasswordVaultDeleteScope({
    required this.targetVersion,
    required this.canonicalSidecarCount,
    required this.canonicalSidecarBytes,
    required String canonicalInventorySha256,
  }) : canonicalInventorySha256 =
           ToolboxPasswordVaultFileVersion._normalizeDigest(
             canonicalInventorySha256,
           ) {
    if (canonicalSidecarCount < 0 || canonicalSidecarBytes < 0) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Vault deletion scope metadata is invalid.',
      );
    }
  }

  final ToolboxPasswordVaultFileVersion targetVersion;
  final int canonicalSidecarCount;
  final int canonicalSidecarBytes;
  final String canonicalInventorySha256;

  int get totalCiphertextBytes => targetVersion.length + canonicalSidecarBytes;

  bool matches(ToolboxPasswordVaultDeleteScope other) {
    return targetVersion.matches(other.targetVersion) &&
        canonicalSidecarCount == other.canonicalSidecarCount &&
        canonicalSidecarBytes == other.canonicalSidecarBytes &&
        canonicalInventorySha256 == other.canonicalInventorySha256;
  }
}

class ToolboxPasswordVaultDeleteResult {
  const ToolboxPasswordVaultDeleteResult({
    required this.deletedTargetVersion,
    required this.deletedCanonicalSidecarCount,
    required this.deletedCanonicalSidecarBytes,
  });

  final ToolboxPasswordVaultFileVersion deletedTargetVersion;
  final int deletedCanonicalSidecarCount;
  final int deletedCanonicalSidecarBytes;
}

class ToolboxPasswordVaultRecoveryPurgeResult {
  const ToolboxPasswordVaultRecoveryPurgeResult({
    required this.kind,
    required this.deletedVersion,
  });

  final ToolboxPasswordVaultRecoveryCandidateKind kind;
  final ToolboxPasswordVaultFileVersion deletedVersion;
}

class ToolboxPasswordVaultRecoverySidecarsPurgeResult {
  const ToolboxPasswordVaultRecoverySidecarsPurgeResult({
    required this.targetVersion,
    required this.deletedCanonicalSidecarCount,
    required this.deletedCanonicalSidecarBytes,
    required this.residualCanonicalSidecarCount,
    required this.residualCanonicalSidecarBytes,
  });

  final ToolboxPasswordVaultFileVersion targetVersion;
  final int deletedCanonicalSidecarCount;
  final int deletedCanonicalSidecarBytes;
  final int residualCanonicalSidecarCount;
  final int residualCanonicalSidecarBytes;

  bool get complete =>
      residualCanonicalSidecarCount == 0 && residualCanonicalSidecarBytes == 0;
}

class ToolboxPasswordVaultFileVersion {
  ToolboxPasswordVaultFileVersion({
    required this.length,
    required String sha256Hex,
  }) : sha256Hex = _normalizeDigest(sha256Hex) {
    if (length < 0) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Vault file version length is invalid.',
      );
    }
  }

  factory ToolboxPasswordVaultFileVersion.fromBytes(Uint8List bytes) {
    return ToolboxPasswordVaultFileVersion(
      length: bytes.length,
      sha256Hex: sha256.convert(bytes).toString(),
    );
  }

  final int length;
  final String sha256Hex;

  bool matches(ToolboxPasswordVaultFileVersion other) =>
      length == other.length && sha256Hex == other.sha256Hex;

  static String _normalizeDigest(String digest) {
    final normalized = digest.trim().toLowerCase();
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(normalized)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Vault file version digest is invalid.',
      );
    }
    return normalized;
  }
}

enum ToolboxPasswordVaultRecoveryCandidateKind {
  recovery,
  pending,
  failedCommit,
}

enum ToolboxPasswordVaultCandidateAuthentication {
  notAttempted,
  authenticated,
  rejected,
  resourceRejected,
}

class ToolboxPasswordVaultRecoveryCandidate {
  const ToolboxPasswordVaultRecoveryCandidate({
    required this.path,
    required this.kind,
    required this.authentication,
    required this.version,
  });

  final String path;
  final ToolboxPasswordVaultRecoveryCandidateKind kind;
  final ToolboxPasswordVaultCandidateAuthentication authentication;
  final ToolboxPasswordVaultFileVersion? version;
}

class ToolboxPasswordVaultRecoveryGroup {
  const ToolboxPasswordVaultRecoveryGroup({
    required this.targetPath,
    required this.candidates,
  });

  final String targetPath;
  final List<ToolboxPasswordVaultRecoveryCandidate> candidates;
}

enum ToolboxPasswordVaultRecoveryInventoryIssue {
  scanByteLimit,
  candidateCountLimit,
  directoryEntryLimit,
}

class ToolboxPasswordVaultRecoveryInventory {
  const ToolboxPasswordVaultRecoveryInventory({
    required this.groups,
    required this.issues,
    required this.discoveredCandidateCount,
    required this.skippedTargetCount,
    required this.scanByteLimit,
  });

  final List<ToolboxPasswordVaultRecoveryGroup> groups;
  final Set<ToolboxPasswordVaultRecoveryInventoryIssue> issues;
  final int discoveredCandidateCount;
  final int skippedTargetCount;
  final int scanByteLimit;

  bool get isDegraded => issues.isNotEmpty;
}

class ToolboxPasswordVaultRecoveryPresenceInventory {
  ToolboxPasswordVaultRecoveryPresenceInventory({
    required Set<String> targetPaths,
    required Set<ToolboxPasswordVaultRecoveryInventoryIssue> issues,
    required this.discoveredCandidateCount,
  }) : targetPaths = Set<String>.unmodifiable(targetPaths),
       issues = Set<ToolboxPasswordVaultRecoveryInventoryIssue>.unmodifiable(
         issues,
       );

  final Set<String> targetPaths;
  final Set<ToolboxPasswordVaultRecoveryInventoryIssue> issues;
  final int discoveredCandidateCount;

  bool get observationComplete => issues.isEmpty;
}

/// Too many retained recovery candidates, rather than a large vault payload.
final class ToolboxPasswordVaultRecoveryLimitException
    extends ToolboxPasswordVaultFileStoreException {
  const ToolboxPasswordVaultRecoveryLimitException()
    : super(
        ToolboxPasswordVaultFileStoreError.resourceLimit,
        'Vault recovery candidate count exceeds the safety limit.',
      );
}
