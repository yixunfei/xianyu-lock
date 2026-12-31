import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

import '../../../services/toolbox_authenticator_repository_file_store.dart';

final class AuthenticatorV1LoadedRepository {
  const AuthenticatorV1LoadedRepository({
    required this.file,
    required this.bytes,
    required this.version,
  });

  final File file;
  final Uint8List bytes;
  final ToolboxAuthenticatorRepositoryFileVersion version;
}

final class AuthenticatorV1Store {
  AuthenticatorV1Store({
    Future<Directory> Function()? directoryProvider,
    ToolboxAuthenticatorRepositoryFileStore? fileStore,
  }) : _directoryProvider = directoryProvider ?? getApplicationSupportDirectory,
       _fileStore =
           fileStore ??
           ToolboxAuthenticatorRepositoryFileStore(
             maxBytes: maximumRepositoryBytes,
             // Reserve a candidate and source plus two retained recovery copies.
             maxRecoveryScanBytes: 4 * maximumRepositoryBytes,
           );

  static const int maximumRepositoryBytes = 16 * 1024 * 1024;
  static const String _directoryName = 'cipher_vault';
  static const String _featureDirectoryName = 'authenticator';
  static const String _fileName = 'accounts_v1.cvtauth';

  final Future<Directory> Function() _directoryProvider;
  final ToolboxAuthenticatorRepositoryFileStore _fileStore;

  Future<File> resolveFile() async {
    _requireSupportedPlatform();
    final root = await _directoryProvider();
    final rootType = await FileSystemEntity.type(root.path, followLinks: false);
    if (rootType != FileSystemEntityType.directory) {
      throw const FileSystemException(
        'Authenticator application support directory is invalid.',
      );
    }
    final directory = Directory(
      path.join(root.path, _directoryName, _featureDirectoryName),
    );
    await directory.create(recursive: true);
    if (await FileSystemEntity.type(directory.path, followLinks: false) !=
        FileSystemEntityType.directory) {
      throw const FileSystemException(
        'Authenticator repository directory is invalid.',
      );
    }
    return File(path.join(directory.path, _fileName));
  }

  Future<bool> exists(File file) async {
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      return false;
    }
    if (type != FileSystemEntityType.file) {
      throw const FileSystemException(
        'Authenticator repository path is not a regular file.',
      );
    }
    return true;
  }

  Future<AuthenticatorV1LoadedRepository> read(File file) async {
    final loaded = await _fileStore.authFileReadSnapshot(file);
    return AuthenticatorV1LoadedRepository(
      file: file,
      bytes: loaded.bytes,
      version: loaded.version,
    );
  }

  Future<({bool exists, int count, bool canClean, int unfinished})> inventory(
    File file,
  ) => _fileStore.authFileWithLock(file, () async {
    final files = await _fileStore.authFileSidecarFiles(file);
    final backups = files.where(
      (item) =>
          _fileStore.authFileSidecarKind(file, item) ==
          ToolboxAuthenticatorRepositoryRecoveryCandidateKind.recovery,
    );
    return (
      exists: await exists(file),
      count: files.length,
      canClean: backups.length > 1,
      unfinished: files.length - backups.length,
    );
  });

  /// Move reviewed pending/failed ciphertext out of the active quota.
  /// A missing primary permits only empty staging files to be isolated.
  Future<void> archiveUnfinished({
    required File file,
    required List<ToolboxAuthenticatorRepositoryRecoveryCandidate> reviewed,
    required ToolboxAuthenticatorRepositoryFileVersion? authenticatedTarget,
    required bool userAuthorized,
    required bool Function() isCurrent,
  }) async {
    if (!userAuthorized || !isCurrent() || reviewed.isEmpty) {
      throw const FileSystemException();
    }
    final directoryLock = await _fileStore.authFileOpenDirectoryLock(
      file.parent,
    );
    try {
      await _fileStore.authFileAcquireLock(directoryLock);
      await _fileStore.authFileWithLock(file, () async {
        if (authenticatedTarget == null
            ? await exists(file)
            : !(await _fileStore.authFileReadVersion(file))
                  .matches(authenticatedTarget)) {
          throw const FileSystemException();
        }
        final archive = Directory(
          path.join(file.parent.path, 'unfinished-archive'),
        );
        await archive.create();
        if (await FileSystemEntity.type(archive.path, followLinks: false) !=
            FileSystemEntityType.directory) {
          throw const FileSystemException();
        }
        for (final item in reviewed) {
          final source = File(item.path);
          final kind = _fileStore.authFileSidecarKind(file, source);
          if (kind == null ||
              kind != item.kind ||
              kind ==
                  ToolboxAuthenticatorRepositoryRecoveryCandidateKind
                      .recovery ||
              !isCurrent() ||
              (authenticatedTarget == null && item.version != null)) {
            throw const FileSystemException();
          }
          final destination = File(
            path.join(archive.path, path.basename(source.path)),
          );
          _fileStore.authFileMoveToVacantPath(source, destination);
          try {
            final version = item.version;
            if (version == null
                ? await destination.length() != 0
                : !(await _fileStore.authFileReadVersion(destination))
                      .matches(version)) {
              throw const FileSystemException();
            }
          } on Object {
            _fileStore.authFileMoveToVacantPath(destination, source);
            rethrow;
          }
        }
      });
    } finally {
      await _fileStore.authFileReleaseLock(directoryLock);
    }
  }

  Future<List<ToolboxAuthenticatorRepositoryRecoveryCandidate>> candidates(
    File file,
  ) => _fileStore.inspectRecoveryCandidates(file: file);

  Future<ToolboxAuthenticatorRepositoryRecoverySidecarPurgeScope> cleanupScope(
    File file,
  ) => _fileStore.inspectRecoverySidecarPurgeScope(
    file: file,
    historyOnly: true,
  );

  Future<void> cleanHistory({
    required File file,
    required ToolboxAuthenticatorRepositoryRecoverySidecarPurgeScope reviewed,
    required ToolboxAuthenticatorRepositoryFileAuthenticator authenticate,
    required bool userAuthorized,
    required bool Function() isCurrent,
  }) async {
    await _fileStore.purgeRecoverySidecarsWithCas(
      file: file,
      expectedScope: reviewed,
      authenticator: authenticate,
      userAuthorized: userAuthorized,
      historyOnly: true,
      isCurrent: isCurrent,
    );
  }

  Future<void> restoreMissing({
    required File file,
    required ToolboxAuthenticatorRepositoryRecoveryCandidate reviewed,
    required ToolboxAuthenticatorRepositoryFileAuthenticator authenticate,
    required bool userAuthorized,
    required bool Function() isCurrent,
  }) async {
    await _fileStore.promoteAuthenticatedRecoveryCandidate(
      target: file,
      candidate: File(reviewed.path),
      expectedCandidate: reviewed.version!,
      authenticator: authenticate,
      userAuthorized: userAuthorized,
      requireMissingTarget: true,
      isCurrent: isCurrent,
    );
  }

  Future<ToolboxAuthenticatorRepositoryFileWriteResult> create({
    required File file,
    required Uint8List encryptedContainer,
  }) => _write(
    file: file,
    encryptedContainer: encryptedContainer,
    expectedSource: null,
  );

  Future<ToolboxAuthenticatorRepositoryFileWriteResult> update({
    required File file,
    required Uint8List encryptedContainer,
    required ToolboxAuthenticatorRepositoryFileVersion expectedSource,
  }) => _write(
    file: file,
    encryptedContainer: encryptedContainer,
    expectedSource: expectedSource,
  );

  Future<ToolboxAuthenticatorRepositoryFileWriteResult> _write({
    required File file,
    required Uint8List encryptedContainer,
    required ToolboxAuthenticatorRepositoryFileVersion? expectedSource,
  }) {
    if (encryptedContainer.isEmpty ||
        encryptedContainer.length > maximumRepositoryBytes) {
      throw ArgumentError.value(
        encryptedContainer.length,
        'encryptedContainer.length',
      );
    }
    return _fileStore.writeAtomically(
      file: file,
      bytes: encryptedContainer,
      expectedSource: expectedSource,
      rotateVerifiedRecovery: true,
      candidateAuthenticator: (persisted) {
        if (!_constantTimeBytesEqual(persisted, encryptedContainer)) {
          throw const FileSystemException(
            'Authenticator persisted candidate changed.',
          );
        }
      },
    );
  }

  void _requireSupportedPlatform() {
    if (kIsWeb) {
      throw UnsupportedError('Authenticator v1 is unavailable on Web.');
    }
  }
}

@pragma('vm:never-inline')
bool _constantTimeBytesEqual(Uint8List left, Uint8List right) {
  if (left.length != right.length) {
    return false;
  }
  var difference = 0;
  for (var index = 0; index < left.length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0;
}
