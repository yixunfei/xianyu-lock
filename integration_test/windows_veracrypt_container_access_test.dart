import 'dart:convert';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/access/veracrypt_container_access_channel.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_management_models.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_management_service.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_management_source.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_management_transaction.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_mutation_journal_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_service.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:path/path.dart' as path;

import '../test/support/native_credential_test_support.dart';

const String _containerEnvironmentKey = 'VERACRYPT_TEST_CONTAINER';
const String _passphraseEnvironmentKey = 'VERACRYPT_TEST_PASSPHRASE';
const String _temporaryDirectoryPrefix = 'cvt_veracrypt_mutation_smoke_';
const String _createdFileName = 'SMOKE.TXT';
const String _renamedFileName = 'RENAMED.TXT';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final configuredPath = Platform.environment[_containerEnvironmentKey];
  final passphrase = Platform.environment[_passphraseEnvironmentKey];
  final pathConfigured = configuredPath != null && configuredPath.isNotEmpty;
  final managementConfigured =
      pathConfigured && passphrase != null && passphrase.isNotEmpty;

  _registerPlatformCapabilityTest();
  _registerStableLeaseTest(configuredPath, pathConfigured);
  _registerManagementIdentityTest(configuredPath, pathConfigured);
  _registerManagementSessionTest(
    configuredPath,
    passphrase,
    managementConfigured,
  );
  _registerTemporaryCopyMutationSmoke(
    configuredPath,
    passphrase,
    managementConfigured,
  );
}

void _registerPlatformCapabilityTest() {
  testWidgets('Windows native container access capability is available', (
    tester,
  ) async {
    expect(Platform.isWindows, isTrue);
    final capabilities = await MethodChannelVeraCryptContainerAccess()
        .negotiate();

    expect(capabilities.supported, isTrue);
    expect(capabilities.platform, 'windows');
    expect(capabilities.identityKind, 'windows-volume-file-id-128');
  });
}

void _registerStableLeaseTest(String? configuredPath, bool configured) {
  testWidgets(
    'Windows stable lease captures the configured container identity',
    (tester) async {
      expect(Platform.isWindows, isTrue);
      final access = MethodChannelVeraCryptContainerAccess();
      final lease = await access.openExistingWritable(configuredPath!);
      try {
        final state = await lease.captureState();
        expect(state.length, await File(configuredPath).length());
        expect(state.identity.volumeSerial, matches(r'^[0-9a-f]{16}$'));
        expect(state.identity.fileIndex, matches(r'^[0-9a-f]{32}$'));
      } finally {
        await lease.close();
      }
    },
    skip: !configured,
  );
}

void _registerManagementIdentityTest(String? configuredPath, bool configured) {
  testWidgets(
    'management identity preserves the configured native volume serial',
    (tester) async {
      expect(Platform.isWindows, isTrue);
      final access = MethodChannelVeraCryptContainerAccess();
      final service = ToolboxVeraCryptManagementService(
        leaseOpener: access.openExistingWritable,
        sessionOpener: (_) async => throw StateError('Session not expected.'),
      );
      final nativeLease = await access.openExistingWritable(configuredPath!);
      late final String nativeVolumeSerial;
      try {
        nativeVolumeSerial = nativeLease.identity.volumeSerial;
      } finally {
        await nativeLease.close();
      }

      final identity = await service.captureIdentity(configuredPath);

      expect(identity.volumeSerial, nativeVolumeSerial);
      expect(identity.fileId, matches(r'^[0-9a-f]{32}$'));
      expect(identity.originalLength, await File(configuredPath).length());
    },
    skip: !configured,
  );
}

void _registerManagementSessionTest(
  String? configuredPath,
  String? passphrase,
  bool configured,
) {
  testWidgets(
    'management session opens and lists the configured FAT container',
    (tester) async {
      expect(Platform.isWindows, isTrue);
      final journalRoot = await Directory.systemTemp.createTemp(
        'cvt_veracrypt_management_it_',
      );
      addTearDown(() => journalRoot.delete(recursive: true));
      final access = MethodChannelVeraCryptContainerAccess();
      final cryptoService = ToolboxVeraCryptService();
      final service = ToolboxVeraCryptManagementService(
        leaseOpener: access.openExistingWritable,
        sessionOpener: (request) => cryptoService.openWritableSessionFromLease(
          lease: request.lease,
          credential: request.credential,
          pim: request.pim,
          keyFile: request.keyFile,
          volumeTarget: request.volumeTarget,
          cancellationToken: request.cancellationToken,
        ),
        journalStore: ToolboxVeraCryptMutationJournalStore(
          rootDirectoryProvider: () async => journalRoot,
        ),
      );
      final credential = createAutoDisposedNativeTestCredential(passphrase!);

      final rootEntries = await service.run<List<String>>(
        request: ToolboxVeraCryptManagementRequest(
          containerPath: configuredPath!,
          credential: credential,
          pim: 0,
          keyFile: null,
          volumeTarget: ToolboxVeraCryptVolumeTarget.normal,
        ),
        operation: (transaction) async {
          final listing = await transaction.listDirectory(
            transaction.volume.rootCluster,
          );
          return listing.entries
              .map((entry) => entry.displayName)
              .toList(growable: false);
        },
      );

      expect(rootEntries, isA<List<String>>());
    },
    skip: !configured,
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

void _registerTemporaryCopyMutationSmoke(
  String? configuredPath,
  String? passphrase,
  bool configured,
) {
  testWidgets(
    'management mutates only a temporary copy in one stable session',
    (tester) async {
      expect(Platform.isWindows, isTrue);
      final fixture = await _TemporaryContainerCopy.create(configuredPath!);
      try {
        await _runTemporaryCopyMutationSmoke(fixture, passphrase!);
      } finally {
        await fixture.dispose();
      }
    },
    skip: !configured,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}

Future<void> _runTemporaryCopyMutationSmoke(
  _TemporaryContainerCopy fixture,
  String passphrase,
) async {
  final access = MethodChannelVeraCryptContainerAccess();
  final cryptoService = ToolboxVeraCryptService();
  final journalStore = ToolboxVeraCryptMutationJournalStore(
    rootDirectoryProvider: () async => fixture.journalRoot,
  );
  var leaseOpenCount = 0;
  var sessionOpenCount = 0;
  final service = ToolboxVeraCryptManagementService(
    leaseOpener: (containerPath) async {
      leaseOpenCount += 1;
      expect(_sameWindowsPath(containerPath, fixture.container.path), isTrue);
      expect(
        _sameWindowsPath(containerPath, fixture.sourceCanonicalPath),
        isFalse,
      );
      return access.openExistingWritable(containerPath);
    },
    sessionOpener: (request) {
      sessionOpenCount += 1;
      return cryptoService.openWritableSessionFromLease(
        lease: request.lease,
        credential: request.credential,
        pim: request.pim,
        keyFile: request.keyFile,
        volumeTarget: request.volumeTarget,
        cancellationToken: request.cancellationToken,
      );
    },
    journalStore: journalStore,
  );
  final credential = createAutoDisposedNativeTestCredential(passphrase);
  final sources = await _bindMutationSources(fixture);
  try {
    await service.run<void>(
      request: ToolboxVeraCryptManagementRequest(
        containerPath: fixture.container.path,
        credential: credential,
        pim: 0,
        keyFile: null,
        volumeTarget: ToolboxVeraCryptVolumeTarget.normal,
      ),
      operation: (transaction) =>
          _exerciseMutationTransaction(transaction, sources.$1, sources.$2),
    );
  } finally {
    try {
      await sources.$1.close();
    } finally {
      await sources.$2.close();
    }
  }
  expect(leaseOpenCount, 1);
  expect(sessionOpenCount, 1);
  expect(await journalStore.list(), isEmpty);
}

Future<(ToolboxVeraCryptImportSource, ToolboxVeraCryptImportSource)>
_bindMutationSources(_TemporaryContainerCopy fixture) async {
  final initial = await ToolboxVeraCryptImportSource.bind(
    file: fixture.createSourceFile,
    name: _createdFileName,
  );
  try {
    final replacement = await ToolboxVeraCryptImportSource.bind(
      file: fixture.replacementSourceFile,
      name: _renamedFileName,
    );
    return (initial, replacement);
  } on Object {
    await initial.close();
    rethrow;
  }
}

Future<void> _exerciseMutationTransaction(
  ToolboxVeraCryptManagementTransaction transaction,
  ToolboxVeraCryptImportSource initialSource,
  ToolboxVeraCryptImportSource replacementSource,
) async {
  final rootCluster = transaction.volume.rootCluster;
  final initialRoot = await transaction.listDirectory(rootCluster);
  final initialSnapshot = _directorySnapshot(initialRoot);
  final directoryName = _allocateSmokeDirectoryName(
    initialRoot.entries.expand(
      (entry) => <String>[entry.displayName, entry.name],
    ),
  );
  final directory = (await transaction.createDirectory(
    parentDirectoryCluster: rootCluster,
    name: directoryName,
  )).entry!;
  expect(
    (await transaction.listDirectory(rootCluster)).entries
        .where((entry) => entry.displayName == directoryName),
    hasLength(1),
  );

  var file = (await transaction.createFile(
    parentDirectoryCluster: directory.firstCluster,
    name: _createdFileName,
    source: initialSource,
  )).entry!;
  await _expectOnlyFile(transaction, directory.firstCluster, _createdFileName);
  expect(
    (await transaction.volume.readFile(entry: file)).bytes,
    orderedEquals(_initialContents),
  );

  file = (await transaction.renameEntry(
    entry: file,
    newName: _renamedFileName,
  )).entry!;
  await _expectOnlyFile(transaction, directory.firstCluster, _renamedFileName);
  expect(
    (await transaction.volume.readFile(entry: file)).bytes,
    orderedEquals(_initialContents),
  );

  file = (await transaction.replaceFile(
    entry: file,
    source: replacementSource,
  )).entry!;
  expect(
    (await transaction.volume.readFile(entry: file)).bytes,
    orderedEquals(_replacementContents),
  );
  await transaction.deleteEntry(entry: file);
  expect(
    (await transaction.listDirectory(directory.firstCluster)).entries,
    isEmpty,
  );
  await transaction.deleteEntry(entry: directory);
  final finalRoot = await transaction.listDirectory(rootCluster);
  expect(_directorySnapshot(finalRoot), initialSnapshot);
  expect(await transaction.journalStore.list(), isEmpty);
}

Future<void> _expectOnlyFile(
  ToolboxVeraCryptManagementTransaction transaction,
  int directoryCluster,
  String expectedName,
) async {
  final entries = (await transaction.listDirectory(directoryCluster)).entries;
  expect(entries, hasLength(1));
  expect(entries.single.isDirectory, isFalse);
  expect(entries.single.displayName, expectedName);
}

List<String> _directorySnapshot(ToolboxVeraCryptFat32DirectoryResult listing) {
  final snapshot = listing.entries
      .map(
        (entry) => <Object>[
          entry.displayName,
          entry.isDirectory,
          entry.size,
          entry.firstCluster,
          entry.attributes,
        ].join('\u0000'),
      )
      .toList(growable: false);
  snapshot.sort();
  return snapshot;
}

String _allocateSmokeDirectoryName(Iterable<String> existingNames) {
  final folded = existingNames.map((name) => name.toUpperCase()).toSet();
  final seed = DateTime.now().microsecondsSinceEpoch;
  for (var attempt = 0; attempt < 1296; attempt += 1) {
    final encoded = (seed + attempt).toRadixString(36).toUpperCase();
    final suffix = encoded
        .padLeft(6, '0')
        .substring(encoded.length < 6 ? 0 : encoded.length - 6);
    final candidate = 'CV$suffix';
    if (!folded.contains(candidate)) {
      return candidate;
    }
  }
  throw StateError('Could not allocate a unique FAT smoke-test directory.');
}

final List<int> _initialContents = utf8.encode('cipher-vault-smoke-initial');
final List<int> _replacementContents = utf8.encode(
  'cipher-vault-smoke-replacement',
);

final class _TemporaryContainerCopy {
  const _TemporaryContainerCopy({
    required this.directory,
    required this.container,
    required this.journalRoot,
    required this.createSourceFile,
    required this.replacementSourceFile,
    required this.sourceCanonicalPath,
    required this.systemTempCanonicalPath,
    required this.directoryCanonicalPath,
  });

  final Directory directory;
  final File container;
  final Directory journalRoot;
  final File createSourceFile;
  final File replacementSourceFile;
  final String sourceCanonicalPath;
  final String systemTempCanonicalPath;
  final String directoryCanonicalPath;

  static Future<_TemporaryContainerCopy> create(String configuredPath) async {
    final source = await _verifiedSourceFile(configuredPath);
    final sourceCanonicalPath = await source.resolveSymbolicLinks();
    final systemTempCanonicalPath = await Directory.systemTemp
        .resolveSymbolicLinks();
    final directory = await Directory.systemTemp.createTemp(
      _temporaryDirectoryPrefix,
    );
    try {
      final directoryCanonicalPath = await _verifyOwnedTempDirectory(
        directory,
        systemTempCanonicalPath,
        sourceCanonicalPath,
      );
      final container = File(path.join(directory.path, 'container-copy.hc'));
      expect(_sameWindowsPath(container.path, sourceCanonicalPath), isFalse);
      await _copyIntoExclusiveFile(File(sourceCanonicalPath), container);
      final journalRoot = Directory(path.join(directory.path, 'journals'));
      await _createVerifiedDirectory(journalRoot);
      final createSource = File(
        path.join(directory.path, 'initial-source.bin'),
      );
      final replacementSource = File(
        path.join(directory.path, 'replacement-source.bin'),
      );
      await _writeExclusiveFile(createSource, _initialContents);
      await _writeExclusiveFile(replacementSource, _replacementContents);
      return _TemporaryContainerCopy(
        directory: directory,
        container: container,
        journalRoot: journalRoot,
        createSourceFile: createSource,
        replacementSourceFile: replacementSource,
        sourceCanonicalPath: sourceCanonicalPath,
        systemTempCanonicalPath: systemTempCanonicalPath,
        directoryCanonicalPath: directoryCanonicalPath,
      );
    } on Object {
      await _deleteOwnedTempDirectory(
        directory,
        systemTempCanonicalPath,
        sourceCanonicalPath,
      );
      rethrow;
    }
  }

  Future<void> dispose() async {
    final currentCanonicalPath = await _verifyOwnedTempDirectory(
      directory,
      systemTempCanonicalPath,
      sourceCanonicalPath,
    );
    if (!_sameWindowsPath(currentCanonicalPath, directoryCanonicalPath)) {
      throw const FileSystemException(
        'Owned VeraCrypt smoke-test directory identity changed.',
      );
    }
    await directory.delete(recursive: true);
  }
}

Future<File> _verifiedSourceFile(String configuredPath) async {
  if (!Platform.isWindows) {
    throw UnsupportedError('This integration fixture requires Windows.');
  }
  final source = File(configuredPath).absolute;
  if (await FileSystemEntity.type(source.path, followLinks: false) !=
      FileSystemEntityType.file) {
    throw FileSystemException(
      'The configured VeraCrypt source is not a regular file.',
      source.path,
    );
  }
  final canonicalPath = await source.resolveSymbolicLinks();
  if (await FileSystemEntity.type(canonicalPath, followLinks: false) !=
      FileSystemEntityType.file) {
    throw FileSystemException(
      'The resolved VeraCrypt source is not a regular file.',
      canonicalPath,
    );
  }
  return File(canonicalPath);
}

Future<String> _verifyOwnedTempDirectory(
  Directory directory,
  String systemTempCanonicalPath,
  String sourceCanonicalPath,
) async {
  if (await FileSystemEntity.type(directory.path, followLinks: false) !=
      FileSystemEntityType.directory) {
    throw FileSystemException(
      'VeraCrypt smoke-test temporary path is not a directory.',
      directory.path,
    );
  }
  final canonicalPath = await directory.resolveSymbolicLinks();
  final directParent = path.dirname(canonicalPath);
  final safe =
      path.basename(canonicalPath).startsWith(_temporaryDirectoryPrefix) &&
      _sameWindowsPath(directParent, systemTempCanonicalPath) &&
      !_sameWindowsPath(canonicalPath, systemTempCanonicalPath) &&
      !_sameWindowsPath(canonicalPath, sourceCanonicalPath) &&
      !_sameWindowsPath(canonicalPath, path.dirname(sourceCanonicalPath));
  if (!safe) {
    throw FileSystemException(
      'VeraCrypt smoke-test temporary directory failed ownership validation.',
      canonicalPath,
    );
  }
  return canonicalPath;
}

Future<void> _deleteOwnedTempDirectory(
  Directory directory,
  String systemTempCanonicalPath,
  String sourceCanonicalPath,
) async {
  await _verifyOwnedTempDirectory(
    directory,
    systemTempCanonicalPath,
    sourceCanonicalPath,
  );
  await directory.delete(recursive: true);
}

Future<void> _copyIntoExclusiveFile(File source, File target) async {
  await target.create(exclusive: true);
  if (await FileSystemEntity.type(target.path, followLinks: false) !=
      FileSystemEntityType.file) {
    throw FileSystemException(
      'Copy target is not a regular file.',
      target.path,
    );
  }
  final writer = await target.open(mode: FileMode.write);
  try {
    await for (final chunk in source.openRead()) {
      await writer.writeFrom(chunk);
    }
    await writer.flush();
  } finally {
    await writer.close();
  }
  if (await FileSystemEntity.type(target.path, followLinks: false) !=
          FileSystemEntityType.file ||
      await target.length() != await source.length()) {
    throw FileSystemException(
      'Container copy verification failed.',
      target.path,
    );
  }
  if (await FileSystemEntity.identical(source.path, target.path)) {
    throw FileSystemException(
      'Container copy unexpectedly aliases its source.',
      target.path,
    );
  }
}

Future<void> _createVerifiedDirectory(Directory directory) async {
  if (await FileSystemEntity.type(directory.path, followLinks: false) !=
      FileSystemEntityType.notFound) {
    throw FileSystemException('Temporary path already exists.', directory.path);
  }
  await directory.create();
  if (await FileSystemEntity.type(directory.path, followLinks: false) !=
      FileSystemEntityType.directory) {
    throw FileSystemException(
      'Temporary path is not a directory.',
      directory.path,
    );
  }
}

Future<void> _writeExclusiveFile(File file, List<int> bytes) async {
  await file.create(exclusive: true);
  if (await FileSystemEntity.type(file.path, followLinks: false) !=
      FileSystemEntityType.file) {
    throw FileSystemException('Temporary source is not a file.', file.path);
  }
  final writer = await file.open(mode: FileMode.write);
  try {
    await writer.writeFrom(bytes);
    await writer.flush();
  } finally {
    await writer.close();
  }
}

bool _sameWindowsPath(String left, String right) {
  return path.normalize(path.absolute(left)).toLowerCase() ==
      path.normalize(path.absolute(right)).toLowerCase();
}
