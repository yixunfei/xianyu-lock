import 'dart:io';
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import 'authenticator_file_store_contracts.dart';
import 'authenticator_file_store_locking.dart';

@internal
mixin AuthenticatorFileStoreSidecars on AuthenticatorFileStoreLocking {
  ToolboxAuthenticatorRepositoryRecoveryCandidateKind? authFileSidecarKind(
    File target,
    File candidate,
  ) {
    if (!path.equals(target.parent.path, candidate.parent.path)) {
      return null;
    }
    final targetName = path.basename(target.path);
    final candidateName = path.basename(candidate.path);
    final prefix = '$targetName.';
    if (!candidateName.startsWith(prefix)) {
      return null;
    }
    final parts = candidateName.substring(prefix.length).split('.');
    if (parts.length != 2 || !authFileIsValidSidecarToken(parts.first)) {
      return null;
    }
    return authFileSidecarKindForSuffix(parts.last);
  }

  ToolboxAuthenticatorRepositoryRecoveryCandidateKind?
  authFileSidecarKindForSuffix(String suffix) {
    return switch (suffix) {
      'pending' => ToolboxAuthenticatorRepositoryRecoveryCandidateKind.pending,
      'recovery' =>
        ToolboxAuthenticatorRepositoryRecoveryCandidateKind.recovery,
      'failed' =>
        ToolboxAuthenticatorRepositoryRecoveryCandidateKind.failedCommit,
      _ => null,
    };
  }

  bool authFileIsValidSidecarToken(String token) {
    return RegExp(r'^[0-9a-f]{32}$').hasMatch(token);
  }

  String? authFileTargetPathForSidecar(String candidatePath) {
    final name = path.basename(candidatePath);
    for (final suffix in const <String>['pending', 'recovery', 'failed']) {
      final suffixMarker = '.$suffix';
      if (!name.endsWith(suffixMarker)) {
        continue;
      }
      final stem = name.substring(0, name.length - suffixMarker.length);
      final tokenSeparator = stem.lastIndexOf('.');
      if (tokenSeparator <= 0) {
        return null;
      }
      final targetName = stem.substring(0, tokenSeparator);
      final token = stem.substring(tokenSeparator + 1);
      if (!authFileIsValidSidecarToken(token) ||
          !targetName.endsWith(authenticatorRepositoryExtension) ||
          path.basename(targetName) != targetName) {
        return null;
      }
      return path.join(path.dirname(candidatePath), targetName);
    }
    return null;
  }

  Future<List<File>> authFileSidecarFiles(File target) async {
    final output = <File>[];
    if (!await target.parent.exists()) {
      return output;
    }
    var directoryEntries = 0;
    await for (final entity in target.parent.list(followLinks: false)) {
      directoryEntries += 1;
      if (directoryEntries > maxRecoveryDirectoryEntries) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
          'Authenticator recovery directory entry count exceeds the limit.',
        );
      }
      final candidate = File(entity.path);
      if (authFileSidecarKind(target, candidate) == null) {
        continue;
      }
      output.add(candidate);
      if (output.length > maxRecoveryCandidates) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
          'Authenticator recovery candidate count exceeds the limit.',
        );
      }
      if (await FileSystemEntity.type(entity.path, followLinks: false) !=
          FileSystemEntityType.file) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
          'Authenticator recovery sidecar is not a regular file.',
        );
      }
    }
    return output;
  }

  Future<int> authFileRecoveryCandidateCount(File file) async {
    return (await authFileSidecarFiles(file)).length;
  }

  Future<void> authFileRequireSidecarCapacity({
    required File target,
    required List<int> reservedLengths,
  }) async {
    var remainingBytes = maxRecoveryScanBytes;
    var remainingCandidates = maxRecoveryCandidates;

    void reserveBytes(int bytes) {
      if (bytes < 0 || bytes > remainingBytes) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
          'Authenticator recovery sidecar byte capacity is exhausted.',
        );
      }
      remainingBytes -= bytes;
    }

    void reserveCandidate() {
      if (remainingCandidates <= 0) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
          'Authenticator recovery candidate count exceeds the limit.',
        );
      }
      remainingCandidates -= 1;
    }

    for (final length in reservedLengths) {
      reserveBytes(length);
      reserveCandidate();
    }
    var directoryEntries = 0;
    await for (final entity in target.parent.list(followLinks: false)) {
      directoryEntries += 1;
      if (directoryEntries > maxRecoveryDirectoryEntries) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
          'Authenticator recovery directory entry count exceeds the limit.',
        );
      }
      if (authFileTargetPathForSidecar(entity.path) == null) {
        continue;
      }
      reserveCandidate();
      final initialType = await FileSystemEntity.type(
        entity.path,
        followLinks: false,
      );
      if (initialType != FileSystemEntityType.file) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
          'Authenticator recovery sidecar is not a regular file.',
        );
      }
      final length = await File(entity.path).length();
      if (await FileSystemEntity.type(entity.path, followLinks: false) !=
          FileSystemEntityType.file) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
          'Authenticator recovery sidecar changed during capacity inspection.',
        );
      }
      reserveBytes(length);
    }
  }

  Future<File> authFileCreatePendingSidecar(File target) async {
    if (await authFileRecoveryCandidateCount(target) >= maxRecoveryCandidates) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
        'Authenticator recovery candidate count exceeds the limit.',
      );
    }
    for (var attempt = 0; attempt < 8; attempt += 1) {
      final candidate = File('${target.path}.${authFileRandomToken()}.pending');
      if (await FileSystemEntity.type(candidate.path, followLinks: false) !=
          FileSystemEntityType.notFound) {
        continue;
      }
      try {
        await candidate.create(exclusive: true);
      } on FileSystemException {
        continue;
      }
      if (await FileSystemEntity.type(candidate.path, followLinks: false) !=
          FileSystemEntityType.file) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
          'Authenticator pending file could not be created safely.',
        );
      }
      return candidate;
    }
    throw const ToolboxAuthenticatorRepositoryFileStoreException(
      ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
      'Authenticator transaction pending path is unavailable.',
    );
  }

  Future<File> authFileNewSidecar(File target, String suffix) async {
    if (authFileSidecarKindForSuffix(suffix) == null) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.invalidInput,
        'Authenticator sidecar suffix is invalid.',
      );
    }
    if (await authFileRecoveryCandidateCount(target) >= maxRecoveryCandidates) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
        'Authenticator recovery candidate count exceeds the limit.',
      );
    }
    for (var attempt = 0; attempt < 8; attempt += 1) {
      final candidate = File('${target.path}.${authFileRandomToken()}.$suffix');
      if (await FileSystemEntity.type(candidate.path, followLinks: false) ==
          FileSystemEntityType.notFound) {
        return candidate;
      }
    }
    throw const ToolboxAuthenticatorRepositoryFileStoreException(
      ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
      'Authenticator transaction sidecar name is unavailable.',
    );
  }

  String authFileRandomToken() {
    final bytes = Uint8List(16);
    try {
      for (var index = 0; index < bytes.length; index += 1) {
        bytes[index] = authenticatorFileSecureRandom.nextInt(256);
      }
      return bytes
          .map((value) => value.toRadixString(16).padLeft(2, '0'))
          .join();
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }
}
