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
