import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/toolbox_authenticator_repository_file_store.dart';
import '../domain/authenticator_extended_v1_policy.dart';

final class AuthenticatorExtendedV1LoadedRepository {
  const AuthenticatorExtendedV1LoadedRepository({
    required this.file,
    required this.bytes,
    required this.version,
  });

  final File file;
  final Uint8List bytes;
  final ToolboxAuthenticatorRepositoryFileVersion version;
}

/// File boundary for the extended v1 repository. It deliberately never opens or
/// decodes the standard v1 file; callers can surface it as incompatible and ask
/// the user to create a new extended v1 repository.
final class AuthenticatorExtendedV1Store {
  AuthenticatorExtendedV1Store({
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

  static const int maximumContainerBytes = 16 * 1024 * 1024;
  static const int maximumRepositoryBytes = maximumContainerBytes + 8;
  static const List<int> fileMagic = <int>[
    0x43,
    0x56,
    0x54,
    0x41,
    0x55,
    0x54,
    0x48,
    0x31,
  ];
  static const String _directoryName = 'cipher_vault';
  static const String _featureDirectoryName = 'authenticator';
  static const String _legacyFileName = 'accounts_v1.cvtauth';

  final Future<Directory> Function() _directoryProvider;
  final ToolboxAuthenticatorRepositoryFileStore _fileStore;

  Future<File> resolveFile() async {
    _requireSupportedPlatform();
    return _resolveNamedFile(authenticatorExtendedV1FileName);
  }

  Future<File> resolveLegacyFile() async {
    _requireSupportedPlatform();
    return _resolveNamedFile(_legacyFileName);
  }

  Future<bool> hasIncompatibleLegacyFile() async {
    final file = await resolveLegacyFile();
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      return false;
    }
    if (type != FileSystemEntityType.file) {
      throw const FileSystemException(
        'Legacy Authenticator repository path is not a regular file.',
      );
    }
    return true;
  }

  Future<bool> exists(File file) async {
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      return false;
    }
    if (type != FileSystemEntityType.file) {
      throw const FileSystemException(
        'Extended Authenticator v1 repository path is not a regular file.',
      );
    }
    return true;
  }

  Future<AuthenticatorExtendedV1LoadedRepository> read(File file) async {
    final loaded = await _fileStore.authFileReadSnapshot(file);
    if (!_hasFileMagic(loaded.bytes)) {
      loaded.wipe();
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.corrupt,
        'Authenticator repository is incompatible with extended v1.',
      );
    }
    final container = Uint8List.fromList(
      loaded.bytes.sublist(fileMagic.length),
    );
    loaded.wipe();
    return AuthenticatorExtendedV1LoadedRepository(
      file: file,
      bytes: container,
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
    final wrapped = _withFileMagic(encryptedContainer);
    if (wrapped.length > maximumRepositoryBytes) {
      wipeSensitiveListBestEffort(wrapped);
      throw ArgumentError.value(
        encryptedContainer.length,
        'encryptedContainer.length',
      );
    }
    return _writeWrapped(
      file: file,
      wrapped: wrapped,
      expectedSource: expectedSource,
    );
  }

  Future<ToolboxAuthenticatorRepositoryFileWriteResult> _writeWrapped({
    required File file,
    required Uint8List wrapped,
    required ToolboxAuthenticatorRepositoryFileVersion? expectedSource,
  }) async {
    try {
      return await _fileStore.writeAtomically(
        file: file,
        bytes: wrapped,
        expectedSource: expectedSource,
        rotateVerifiedRecovery: true,
        candidateAuthenticator: (persisted) {
          if (!_constantTimeBytesEqual(persisted, wrapped)) {
            throw const FileSystemException(
              'Extended Authenticator v1 persisted candidate changed.',
            );
          }
        },
      );
    } finally {
      wipeSensitiveListBestEffort(wrapped);
    }
  }

  Uint8List _withFileMagic(Uint8List container) {
    if (container.isEmpty) {
      throw ArgumentError.value(container.length, 'encryptedContainer.length');
    }
    final output = Uint8List(fileMagic.length + container.length);
    output.setAll(0, fileMagic);
    output.setAll(fileMagic.length, container);
    return output;
  }

  bool _hasFileMagic(Uint8List bytes) {
    if (bytes.length <= fileMagic.length) {
      return false;
    }
    for (var index = 0; index < fileMagic.length; index += 1) {
      if (bytes[index] != fileMagic[index]) {
        return false;
      }
    }
    return true;
  }

  Future<File> _resolveNamedFile(String fileName) async {
    final root = await _directoryProvider();
    if (await FileSystemEntity.type(root.path, followLinks: false) !=
        FileSystemEntityType.directory) {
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
    return File(path.join(directory.path, fileName));
  }

  void _requireSupportedPlatform() {
    if (kIsWeb) {
      throw UnsupportedError(
        'Extended Authenticator v1 is unavailable on Web.',
      );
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
