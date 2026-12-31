import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

import '../../../core/crypto/crypto_types.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../domain/asymmetric_key_name_policy.dart';
import '../domain/asymmetric_key_repository_models.dart';
import 'asymmetric_crypto_engine.dart';
import 'asymmetric_key_material.dart';
import 'asymmetric_key_repository_file_io.dart';

export '../domain/asymmetric_key_name_policy.dart';
export '../domain/asymmetric_key_repository_models.dart';

const int _maximumRepositoryEntries = 128;
const int _maximumCatalogBytes = 128 * 1024;
const int _maximumPemBytes = 96 * 1024;
const String _catalogFileName = 'catalog_v1.json';
const String _repositoryDirectoryName = 'asymmetric_keys_v1';

final class ToolboxAsymmetricKeyRepository
    extends _AsymmetricKeyRepositoryStorage {
  ToolboxAsymmetricKeyRepository({
    Future<Directory> Function()? directoryProvider,
    AsymmetricCryptoEngine? engine,
    FutureOr<void> Function(File pending)? beforePendingOpenForTesting,
    Future<void> Function(File target)? afterBackupForTesting,
  }) : _engine = engine ?? AsymmetricCryptoEngine(),
       super(
         AsymmetricKeyRepositoryFileIo(
           directoryProvider:
               directoryProvider ?? getApplicationSupportDirectory,
           repositoryDirectoryName: _repositoryDirectoryName,
           beforePendingOpenForTesting: beforePendingOpenForTesting,
           afterBackupForTesting: afterBackupForTesting,
         ),
       );

  static final Map<String, Future<void>> _globalWriteTails =
      <String, Future<void>>{};
  static final StreamController<int> _changeEvents =
      StreamController<int>.broadcast(sync: true);
  static int _changeRevision = 0;

  final AsymmetricCryptoEngine _engine;
  Future<void> _writeTail = Future<void>.value();

  Stream<int> get changes => _changeEvents.stream;

  Future<List<ToolboxAsymmetricKeyRecord>> list() => _serialized(() async {
    final entries = await _readCatalog();
    final records = entries.values.map((entry) => entry.record).toList()
      ..sort((left, right) {
        final byName = left.displayName.toLowerCase().compareTo(
          right.displayName.toLowerCase(),
        );
        return byName != 0
            ? byName
            : left.fingerprint.compareTo(right.fingerprint);
      });
    return List<ToolboxAsymmetricKeyRecord>.unmodifiable(records);
  });

  Future<ToolboxAsymmetricKeyRecord> importPublicKey({
    required String displayName,
    required String publicKeyPem,
  }) {
    return _mutate(() async {
      final name = _validateDisplayName(displayName);
      final info = _engine.inspectAsymmetricKey(publicKeyPem);
      if (info.isPrivate) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'A public key file is required.',
        );
      }
      final catalog = await _readCatalog();
      final existing = catalog[info.publicKeyFingerprint];
      if (existing != null) {
        return existing.record;
      }
      _requireNameAvailable(catalog, name, info.publicKeyFingerprint);
      final publicBytes = _pemBytes(publicKeyPem);
      try {
        final publicDigest = _digest(publicBytes);
        final entry = _RepositoryEntry(
          record: ToolboxAsymmetricKeyRecord(
            fingerprint: info.publicKeyFingerprint,
            displayName: name,
            algorithm: info.algorithm,
            bits: info.bits,
            curve: info.curve,
            hasPrivateKey: existing?.record.hasPrivateKey ?? false,
          ),
          publicDigest: publicDigest,
          privateDigest: existing?.privateDigest,
        );
        final publicFile = await _files.publicFile(
          info.publicKeyFingerprint,
          createDirectory: true,
        );
        final created = await _files.writePemIfAbsent(
          publicFile,
          publicBytes,
          expectedDigest: publicDigest,
          maximumBytes: _maximumPemBytes,
        );
        catalog[info.publicKeyFingerprint] = entry;
        try {
          await _writeCatalog(catalog);
        } on Object {
          if (created) {
            await _files.deleteRegularFile(publicFile, bestEffort: true);
          }
          rethrow;
        }
        return entry.record;
      } finally {
        _wipe(publicBytes);
      }
    });
  }

  /// Imports a native-owned private key without accepting PEM text from the
  /// UI. The key remains owned by the caller; this method only borrows it while
  /// producing the protected repository files.
  Future<ToolboxAsymmetricKeyRecord> importPrivateKeyHandle({
    required String displayName,
    required CryptoNativeAsymmetricKey privateKey,
    required CryptoNativeCredentialHandle repositoryPassphrase,
  }) {
    return _mutate(() async {
      final name = _validateDisplayName(displayName);
      _validateRepositoryPassphrase(repositoryPassphrase);
      final material = AsymmetricKeyMaterial(privateKey);
      material.requirePrivate();
      final fingerprint = _fingerprint(privateKey);
      final algorithm = _toolboxAlgorithm(material.nativeInfo.algorithm);
      final curve = _toolboxCurve(material.nativeInfo.algorithm);
      final catalog = await _readCatalog();
      final existing = catalog[fingerprint];
      if (existing?.record.hasPrivateKey ?? false) {
        return existing!.record;
      }
      final storedName = existing?.record.displayName ?? name;
      _requireNameAvailable(catalog, storedName, fingerprint);
      final publicBytes = material.nativeKey.exportPublicKeyPem();
      final privateFile = await _files.privateFile(
        fingerprint,
        createDirectory: true,
      );
      final publicFile = await _files.publicFile(
        fingerprint,
        createDirectory: true,
      );
      var publicFileNeedsCleanup = false;
      var privateFileNeedsCleanup = false;
      try {
        final publicDigest = _digest(publicBytes);
        publicFileNeedsCleanup = await _files.writePemIfAbsent(
          publicFile,
          publicBytes,
          expectedDigest: publicDigest,
          maximumBytes: _maximumPemBytes,
        );
        final nativeDigest = await _writeNativePrivateFile(
          privateFile,
          privateKey,
          repositoryPassphrase,
        );
        privateFileNeedsCleanup = true;
        final privateDigest = _hexDigest(nativeDigest);
        final entry = _RepositoryEntry(
          record: ToolboxAsymmetricKeyRecord(
            fingerprint: fingerprint,
            displayName: storedName,
            algorithm: algorithm,
            bits: material.nativeInfo.bits,
            curve: curve,
            hasPrivateKey: true,
          ),
          publicDigest: publicDigest,
          privateDigest: privateDigest,
        );
        catalog[fingerprint] = entry;
        await _writeCatalog(catalog);
        publicFileNeedsCleanup = false;
        privateFileNeedsCleanup = false;
        return entry.record;
      } finally {
        if (publicFileNeedsCleanup && existing == null) {
          await _files.deleteRegularFile(publicFile, bestEffort: true);
        }
        if (privateFileNeedsCleanup) {
          await _files.deleteRegularFile(privateFile, bestEffort: true);
        }
        _wipe(publicBytes);
      }
    });
  }

  Future<ToolboxAsymmetricKeyRecord> rename({
    required String fingerprint,
    required String displayName,
  }) {
    return _mutate(() async {
      _validateFingerprint(fingerprint);
      final name = _validateDisplayName(displayName);
      final catalog = await _readCatalog();
      final existing = catalog[fingerprint];
      if (existing == null) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed key was not found.',
        );
      }
      _requireNameAvailable(catalog, name, fingerprint);
      final updated = _RepositoryEntry(
        record: ToolboxAsymmetricKeyRecord(
          fingerprint: existing.record.fingerprint,
          displayName: name,
          algorithm: existing.record.algorithm,
          bits: existing.record.bits,
          curve: existing.record.curve,
          hasPrivateKey: existing.record.hasPrivateKey,
        ),
        publicDigest: existing.publicDigest,
        privateDigest: existing.privateDigest,
      );
      catalog[fingerprint] = updated;
      await _writeCatalog(catalog);
      return updated.record;
    });
  }

  Future<String> loadPublicKey(String fingerprint) => _serialized(() async {
    _validateFingerprint(fingerprint);
    final catalog = await _readCatalog();
    final entry = catalog[fingerprint];
    if (entry == null) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key was not found.',
      );
    }
    final pem = await _readPem(
      await _files.publicFile(fingerprint, createDirectory: false),
      entry.publicDigest,
    );
    final info = _engine.inspectAsymmetricKey(pem);
    if (info.publicKeyFingerprint != fingerprint ||
        info.algorithm != entry.record.algorithm ||
        info.curve != entry.record.curve ||
        info.bits != entry.record.bits) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed public key does not match its catalog entry.',
      );
    }
    return pem;
  });

  Future<CryptoNativeAsymmetricKey> loadEncryptedPrivateKeyHandle({
    required String fingerprint,
    required CryptoNativeCredentialHandle passphrase,
  }) => _serialized(() async {
    _validateFingerprint(fingerprint);
    final catalog = await _readCatalog();
    final entry = catalog[fingerprint];
    if (entry == null ||
        !entry.record.hasPrivateKey ||
        entry.privateDigest == null) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed private key was not found.',
      );
    }
    final expectedDigest = _digestBytes(entry.privateDigest!);
    try {
      final key = CryptoNative.parseAsymmetricKeyFile(
        path: (await _files.privateFile(
          fingerprint,
          createDirectory: false,
        )).path,
        expectedSha256: expectedDigest,
        passphrase: passphrase,
      );
      try {
        final info = key.info;
        if (!info.isPrivate ||
            !info.sourceWasEncrypted ||
            _fingerprint(key) != fingerprint ||
            _toolboxAlgorithm(info.algorithm) != entry.record.algorithm ||
            _toolboxCurve(info.algorithm) != entry.record.curve ||
            info.bits != entry.record.bits) {
          throw const ToolboxAsymmetricKeyRepositoryException(
            'Managed private key does not match its catalog entry.',
          );
        }
        return key;
      } catch (_) {
        key.dispose();
        rethrow;
      }
    } on CryptoNativeException catch (error) {
      if (error.isAuthenticationFailure) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed private key passphrase is incorrect.',
        );
      }
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed private key is invalid.',
      );
    } finally {
      _wipe(expectedDigest);
    }
  });

  Uint8List _digestBytes(String value) {
    if (!_validDigest(value)) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key digest is invalid.',
      );
    }
    final bytes = Uint8List(32);
    for (var index = 0; index < bytes.length; index += 1) {
      bytes[index] = int.parse(
        value.substring(index * 2, index * 2 + 2),
        radix: 16,
      );
    }
    return bytes;
  }

  String _hexDigest(Uint8List bytes) {
    try {
      final buffer = StringBuffer();
      for (final byte in bytes) {
        buffer.write(byte.toRadixString(16).padLeft(2, '0'));
      }
      return buffer.toString();
    } finally {
      _wipe(bytes);
    }
  }

  Future<Uint8List> _writeNativePrivateFile(
    File file,
    CryptoNativeAsymmetricKey privateKey,
    CryptoNativeCredentialHandle passphrase,
  ) async {
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.file) {
      // A valid private file is always catalogued. A file without a matching
      // private catalog entry is residue from an interrupted import.
      await _files.deleteRegularFile(file);
    } else if (type != FileSystemEntityType.notFound) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed private key path is unsafe.',
      );
    }
    final pending = _files.newPendingFile(file);
    Uint8List? digest;
    var finalFileCreated = false;
    var completed = false;
    try {
      if (await FileSystemEntity.type(pending.path, followLinks: false) !=
          FileSystemEntityType.notFound) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed private key staging path is unavailable.',
        );
      }
      digest = privateKey.exportPrivateKeyToFile(
        path: pending.path,
        passphrase: passphrase,
      );
      await _files.requirePersistedDigest(
        pending,
        digest,
        maximumBytes: _maximumPemBytes,
      );
      if (await FileSystemEntity.type(file.path, followLinks: false) !=
          FileSystemEntityType.notFound) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed private key path changed before commit.',
        );
      }
      await pending.rename(file.path);
      finalFileCreated = true;
      await _files.requirePersistedDigest(
        file,
        digest,
        maximumBytes: _maximumPemBytes,
      );
      final result = digest;
      digest = null;
      completed = true;
      return result;
    } on ToolboxAsymmetricKeyRepositoryException {
      rethrow;
    } on CryptoNativeException {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed private key export failed.',
      );
    } finally {
      _wipe(digest);
      await _files.deleteRegularFile(pending, bestEffort: true);
      if (finalFileCreated && !completed) {
        await _files.deleteRegularFile(file, bestEffort: true);
      }
    }
  }

  Future<void> remove(String fingerprint) {
    return _mutate(() async {
      _validateFingerprint(fingerprint);
      final catalog = await _readCatalog();
      if (catalog.remove(fingerprint) != null) {
        await _writeCatalog(catalog);
      }
      await _files.deleteRegularFile(
        await _files.publicFile(fingerprint, createDirectory: false),
      );
      await _files.deleteRegularFile(
        await _files.privateFile(fingerprint, createDirectory: false),
      );
    });
  }

  Future<T> _mutate<T>(Future<T> Function() operation) =>
      _serialized(operation, notify: true);

  Future<T> _serialized<T>(
    Future<T> Function() operation, {
    bool notify = false,
  }) {
    final queued = _writeTail.then<T>((_) async {
      final directory = await _files.repositoryDirectory(create: true);
      final key = path.normalize(directory.absolute.path);
      final previous = _globalWriteTails[key] ?? Future<void>.value();
      final serialized = previous.then<T>(
        (_) => _files.runWithRepositoryLock(() async {
          final result = await operation();
          if (notify) _changeEvents.add(++_changeRevision);
          return result;
        }),
      );
      final tail = serialized.then<void>(
        (_) {},
        onError: (Object _, StackTrace _) {},
      );
      _globalWriteTails[key] = tail;
      tail.whenComplete(() {
        if (identical(_globalWriteTails[key], tail)) {
          _globalWriteTails.remove(key);
        }
      });
      return serialized;
    });
    _writeTail = queued.then<void>(
      (_) {},
      onError: (Object _, StackTrace _) {},
    );
    return queued;
  }
}

abstract base class _AsymmetricKeyRepositoryStorage {
  _AsymmetricKeyRepositoryStorage(this._files);

  final AsymmetricKeyRepositoryFileIo _files;

  Future<Map<String, _RepositoryEntry>> _readCatalog() async {
    final directory = await _files.repositoryDirectory(create: false);
    final file = File(path.join(directory.path, _catalogFileName));
    await _files.restoreBackupIfTargetMissing(file);
    if (await FileSystemEntity.type(file.path, followLinks: false) ==
        FileSystemEntityType.notFound) {
      return <String, _RepositoryEntry>{};
    }
    final bytes = await _files.readBounded(file, _maximumCatalogBytes);
    try {
      final decoded = jsonDecode(utf8.decode(bytes, allowMalformed: false));
      if (decoded is! Map<String, Object?> || decoded['version'] != 1) {
        throw const FormatException();
      }
      final rawEntries = decoded['entries'];
      if (rawEntries is! List ||
          rawEntries.length > _maximumRepositoryEntries) {
        throw const FormatException();
      }
      final result = <String, _RepositoryEntry>{};
      for (final raw in rawEntries) {
        final entry = _parseEntry(raw);
        if (result.containsKey(entry.record.fingerprint)) {
          throw const FormatException();
        }
        _requireNameAvailable(
          result,
          entry.record.displayName,
          entry.record.fingerprint,
        );
        result[entry.record.fingerprint] = entry;
      }
      return result;
    } on ToolboxAsymmetricKeyRepositoryException {
      rethrow;
    } on Object {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key catalog is invalid.',
      );
    } finally {
      _wipe(bytes);
    }
  }

  _RepositoryEntry _parseEntry(Object? raw) {
    if (raw is! Map<String, Object?>) {
      throw const FormatException();
    }
    final fingerprint = raw['fingerprint'];
    final displayName = raw['displayName'];
    final algorithmId = raw['algorithm'];
    final bits = raw['bits'];
    final curveId = raw['curve'];
    final hasPrivate = raw['hasPrivateKey'];
    final publicDigest = raw['publicDigest'];
    final privateDigest = raw['privateDigest'];
    if (fingerprint is! String ||
        displayName is! String ||
        algorithmId is! String ||
        bits is! int ||
        hasPrivate is! bool ||
        publicDigest is! String ||
        (curveId != null && curveId is! String) ||
        (privateDigest != null && privateDigest is! String)) {
      throw const FormatException();
    }
    final typedCurveId = curveId as String?;
    final typedPrivateDigest = privateDigest as String?;
    _validateFingerprint(fingerprint);
    final algorithm = _algorithmFromId(algorithmId);
    final curve = typedCurveId == null ? null : _curveFromId(typedCurveId);
    if ((algorithm == ToolboxCryptoAsymmetricAlgorithm.mlDsa65
            ? bits != 0 || curve != null
            : curve == null || bits != curve.bits) ||
        !_validDigest(publicDigest) ||
        (typedPrivateDigest != null && !_validDigest(typedPrivateDigest)) ||
        hasPrivate != (typedPrivateDigest != null)) {
      throw const FormatException();
    }
    return _RepositoryEntry(
      record: ToolboxAsymmetricKeyRecord(
        fingerprint: fingerprint,
        displayName: _validateDisplayName(displayName),
        algorithm: algorithm,
        bits: bits,
        curve: curve,
        hasPrivateKey: hasPrivate,
      ),
      publicDigest: publicDigest,
      privateDigest: typedPrivateDigest,
    );
  }

  Future<void> _writeCatalog(Map<String, _RepositoryEntry> entries) async {
    if (entries.length > _maximumRepositoryEntries) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Too many managed keys.',
      );
    }
    final ordered = entries.values.toList()
      ..sort(
        (left, right) =>
            left.record.fingerprint.compareTo(right.record.fingerprint),
      );
    final bytes = Uint8List.fromList(
      utf8.encode(
        jsonEncode(<String, Object?>{
          'version': 1,
          'entries': <Map<String, Object?>>[
            for (final entry in ordered)
              <String, Object?>{
                'fingerprint': entry.record.fingerprint,
                'displayName': entry.record.displayName,
                'algorithm': entry.record.algorithm.id,
                'bits': entry.record.bits,
                'curve': entry.record.curve?.id,
                'hasPrivateKey': entry.record.hasPrivateKey,
                'publicDigest': entry.publicDigest,
                'privateDigest': entry.privateDigest,
              },
          ],
        }),
      ),
    );
    try {
      if (bytes.isEmpty || bytes.length > _maximumCatalogBytes) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed key catalog is too large.',
        );
      }
      final directory = await _files.repositoryDirectory(create: true);
      await _files.replaceFile(
        File(path.join(directory.path, _catalogFileName)),
        bytes,
      );
    } finally {
      _wipe(bytes);
    }
  }

  Future<String> _readPem(File file, String expectedDigest) async {
    final bytes = await _files.readBounded(file, _maximumPemBytes);
    try {
      if (_digest(bytes) != expectedDigest) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed key file is damaged.',
        );
      }
      return utf8.decode(bytes, allowMalformed: false);
    } on ToolboxAsymmetricKeyRepositoryException {
      rethrow;
    } on Object {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key file is invalid.',
      );
    } finally {
      _wipe(bytes);
    }
  }

  Uint8List _pemBytes(String pem) {
    final bytes = Uint8List.fromList(utf8.encode(pem));
    if (bytes.isEmpty || bytes.length > _maximumPemBytes) {
      _wipe(bytes);
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key file is too large.',
      );
    }
    return bytes;
  }

  String _validateDisplayName(String value) {
    final normalized = ToolboxAsymmetricKeyNamePolicy.normalize(value);
    if (!ToolboxAsymmetricKeyNamePolicy.isValid(normalized)) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key name is invalid.',
      );
    }
    return normalized;
  }

  void _validateRepositoryPassphrase(CryptoNativeCredentialHandle value) {
    if (value.unicodeScalarLength < 1 || value.utf8Length > 1024) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Private key passphrase is empty or exceeds the storage limit.',
      );
    }
  }

  void _validateFingerprint(String value) {
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(value)) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key fingerprint is invalid.',
      );
    }
  }

  void _requireNameAvailable(
    Map<String, _RepositoryEntry> catalog,
    String displayName,
    String fingerprint,
  ) {
    for (final entry in catalog.values) {
      if (entry.record.fingerprint != fingerprint &&
          ToolboxAsymmetricKeyNamePolicy.namesEqual(
            entry.record.displayName,
            displayName,
          )) {
        throw ToolboxAsymmetricKeyRepositoryException.nameConflict(
          fingerprint: entry.record.fingerprint,
          displayName: entry.record.displayName,
        );
      }
    }
  }

  ToolboxCryptoAsymmetricAlgorithm _algorithmFromId(String value) {
    for (final algorithm in ToolboxCryptoAsymmetricAlgorithm.values) {
      if (algorithm.id == value) {
        return algorithm;
      }
    }
    throw const FormatException();
  }

  ToolboxCryptoEcCurve _curveFromId(String value) {
    for (final curve in ToolboxCryptoEcCurve.values) {
      if (curve.id == value) {
        return curve;
      }
    }
    throw const FormatException();
  }

  String _digest(Uint8List bytes) => crypto.sha256.convert(bytes).toString();

  String _fingerprint(CryptoNativeAsymmetricKey key) {
    final bytes = key.fingerprint();
    try {
      final buffer = StringBuffer();
      for (final byte in bytes) {
        buffer.write(byte.toRadixString(16).padLeft(2, '0'));
      }
      return buffer.toString();
    } finally {
      _wipe(bytes);
    }
  }

  ToolboxCryptoAsymmetricAlgorithm _toolboxAlgorithm(
    CryptoNativeAsymmetricAlgorithm value,
  ) => switch (value) {
    CryptoNativeAsymmetricAlgorithm.mlDsa65 =>
      ToolboxCryptoAsymmetricAlgorithm.mlDsa65,
    CryptoNativeAsymmetricAlgorithm.p256 ||
    CryptoNativeAsymmetricAlgorithm.p384 ||
    CryptoNativeAsymmetricAlgorithm.p521 => ToolboxCryptoAsymmetricAlgorithm.ec,
    CryptoNativeAsymmetricAlgorithm.sm2 => ToolboxCryptoAsymmetricAlgorithm.sm2,
  };

  ToolboxCryptoEcCurve? _toolboxCurve(CryptoNativeAsymmetricAlgorithm value) =>
      switch (value) {
        CryptoNativeAsymmetricAlgorithm.mlDsa65 => null,
        CryptoNativeAsymmetricAlgorithm.p256 => ToolboxCryptoEcCurve.p256,
        CryptoNativeAsymmetricAlgorithm.p384 => ToolboxCryptoEcCurve.p384,
        CryptoNativeAsymmetricAlgorithm.p521 => ToolboxCryptoEcCurve.p521,
        CryptoNativeAsymmetricAlgorithm.sm2 => ToolboxCryptoEcCurve.sm2p256v1,
      };

  bool _validDigest(String value) => RegExp(r'^[0-9a-f]{64}$').hasMatch(value);

  void _wipe(Uint8List? bytes) {
    wipeSensitiveListBestEffort(bytes);
  }
}

final class _RepositoryEntry {
  const _RepositoryEntry({
    required this.record,
    required this.publicDigest,
    required this.privateDigest,
  });

  final ToolboxAsymmetricKeyRecord record;
  final String publicDigest;
  final String? privateDigest;
}
