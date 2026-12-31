import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import '../../../../core/io/windows_selected_file.dart';
import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';
import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import 'veracrypt_secure_cleanup.dart';
import 'veracrypt_workspace_models.dart';
import 'veracrypt_workspace_platform.dart';

typedef VeraCryptWorkspaceSecureDelete = Future<void> Function(File file);

final class ToolboxVeraCryptWorkspaceStore {
  ToolboxVeraCryptWorkspaceStore({
    Future<Directory> Function()? rootDirectoryProvider,
    ToolboxVeraCryptWorkspacePlatform? platform,
    VeraCryptWorkspaceSecureDelete? secureDelete,
  }) : _rootDirectoryProvider =
           rootDirectoryProvider ??
           (platform ?? ToolboxVeraCryptWorkspacePlatform()).rootDirectory,
       _secureDelete =
           secureDelete ?? VeraCryptSecureCleanup.overwriteAndDelete;

  static const int maximumManifestBytes = 64 * 1024;
  static const int maximumWorkspaceCount = 256;
  static const String _manifestAName = '.manifest.a.json';
  static const String _manifestBName = '.manifest.b.json';
  static const String _dirtyMarkerName = '.dirty.v1';
  static const String _snapshotPrefix = '.commit-';
  static const String _snapshotSuffix = '.pending';
  static final RegExp _snapshotPattern = RegExp(
    r'^\.commit-[0-9a-f]{32}\.pending$',
  );
  static final RegExp _providerSnapshotPattern = RegExp(
    r'^\.provider-[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\.pending$',
  );
  static final RegExp _stagePattern = RegExp(
    r'^content(?:\.[A-Za-z0-9]{1,16})$',
  );

  final Future<Directory> Function() _rootDirectoryProvider;
  final VeraCryptWorkspaceSecureDelete _secureDelete;
  Future<void> _writeTail = Future<void>.value();

  Future<Directory> rootDirectory() async {
    final root = await _rootDirectoryProvider();
    final normalized = Directory(path.normalize(root.absolute.path));
    final type = await FileSystemEntity.type(
      normalized.path,
      followLinks: false,
    );
    if (type == FileSystemEntityType.notFound) {
      await normalized.create(recursive: true);
    }
    if (await FileSystemEntity.type(normalized.path, followLinks: false) !=
        FileSystemEntityType.directory) {
      throw const FileSystemException(
        'VeraCrypt workspace root is not a directory.',
      );
    }
    return normalized;
  }

  Future<({String workspaceId, Directory directory})>
  allocateWorkspaceDirectory() async {
    final root = await rootDirectory();
    for (var attempt = 0; attempt < 16; attempt += 1) {
      final workspaceId = _newWorkspaceId();
      final directory = Directory(path.join(root.path, workspaceId));
      if (await FileSystemEntity.type(directory.path, followLinks: false) !=
          FileSystemEntityType.notFound) {
        continue;
      }
      await directory.create();
      if (await FileSystemEntity.type(directory.path, followLinks: false) ==
          FileSystemEntityType.directory) {
        return (workspaceId: workspaceId, directory: directory);
      }
    }
    throw const FileSystemException(
      'Could not allocate a VeraCrypt workspace directory.',
    );
  }

  Future<ToolboxVeraCryptWorkspaceManifest?> read(String workspaceId) async {
    _validateWorkspaceId(workspaceId);
    await _writeTail;
    final directory = await _workspaceDirectory(workspaceId);
    if (directory == null) {
      return null;
    }
    final slots = await _readManifestSlots(directory);
    return _selectManifest(slots.$1, slots.$2)?.manifest;
  }

  Future<List<ToolboxVeraCryptWorkspaceManifest>> list({
    bool requireComplete = false,
  }) async {
    final root = await rootDirectory();
    final manifests = <ToolboxVeraCryptWorkspaceManifest>[];
    var inspected = 0;
    var issues = 0;
    await for (final entity in root.list(followLinks: false)) {
      if (++inspected > maximumWorkspaceCount) {
        issues++;
        break;
      }
      if (await FileSystemEntity.type(entity.path, followLinks: false) !=
          FileSystemEntityType.directory) {
        continue;
      }
      final id = path.basename(entity.path);
      if (!ToolboxVeraCryptWorkspaceManifest.workspaceIdPattern.hasMatch(id)) {
        continue;
      }
      try {
        final manifest = await read(id);
        if (manifest != null) {
          manifests.add(manifest);
        } else {
          issues++;
        }
      } on Object {
        issues++;
      }
    }
    if (requireComplete && issues != 0) {
      throw VeraCryptWorkspaceInspectionException(issues);
    }
    manifests.sort(
      (left, right) => right.updatedMicrosUtc.compareTo(left.updatedMicrosUtc),
    );
    return List<ToolboxVeraCryptWorkspaceManifest>.unmodifiable(manifests);
  }

  Future<ToolboxVeraCryptWorkspaceManifest> save(
    ToolboxVeraCryptWorkspaceManifest manifest,
  ) {
    manifest.validate();
    final operation = _writeTail.then<ToolboxVeraCryptWorkspaceManifest>(
      (_) => _saveUnlocked(manifest),
    );
    _writeTail = operation.then<void>(
      (_) {},
      onError: (Object _, StackTrace _) {},
    );
    return operation;
  }

  Future<ToolboxVeraCryptWorkspaceManifest> _saveUnlocked(
    ToolboxVeraCryptWorkspaceManifest manifest,
  ) async {
    final directory = await _workspaceDirectory(manifest.workspaceId);
    if (directory == null) {
      throw const FileSystemException('VeraCrypt workspace does not exist.');
    }
    final slots = await _readManifestSlots(directory);
    final current = _selectManifest(slots.$1, slots.$2)?.manifest;
    final nextGeneration = (current?.generation ?? 0) + 1;
    final normalized = manifest.copyWith(generation: nextGeneration);
    normalized.validate();
    final targetName = _targetManifestName(slots.$1, slots.$2);
    final target = File(path.join(directory.path, targetName));
    final encoded = _encodeManifest(normalized);
    try {
      await _replaceAbsentFile(target);
      await target.create(exclusive: true);
      final writer = await target.open(mode: FileMode.append);
      try {
        await writer.writeFrom(encoded);
        await writer.flush();
      } finally {
        await writer.close();
      }
      final targetType = await FileSystemEntity.type(
        target.path,
        followLinks: false,
      );
      final targetLength = targetType == FileSystemEntityType.file
          ? await target.length()
          : -1;
      final verified = await _readManifestSlot(target, targetName);
      if (verified == null ||
          verified.manifest.generation != normalized.generation ||
          targetLength != encoded.length) {
        throw const FileSystemException(
          'VeraCrypt workspace manifest could not be verified.',
        );
      }
      return normalized;
    } finally {
      wipeSensitiveListBestEffort(encoded);
    }
  }

  Future<File> stageFile(ToolboxVeraCryptWorkspaceManifest manifest) async {
    _validateWorkspaceId(manifest.workspaceId);
    _validateLeaf(manifest.stageFileName);
    final directory = await _workspaceDirectory(manifest.workspaceId);
    if (directory == null) {
      throw const FileSystemException('VeraCrypt workspace does not exist.');
    }
    return File(path.join(directory.path, manifest.stageFileName));
  }

  Future<File> _dirtyMarker(String workspaceId) async {
    _validateWorkspaceId(workspaceId);
    final directory = await _workspaceDirectory(workspaceId);
    if (directory == null) {
      throw const FileSystemException('VeraCrypt workspace does not exist.');
    }
    return File(path.join(directory.path, _dirtyMarkerName));
  }

  Future<void> markDirty(String workspaceId) async {
    final marker = await _dirtyMarker(workspaceId);
    if (await FileSystemEntity.type(marker.path, followLinks: false) ==
        FileSystemEntityType.notFound) {
      await marker.create(exclusive: true);
      await marker.writeAsString(
        DateTime.now().toUtc().microsecondsSinceEpoch.toString(),
        flush: true,
      );
    }
  }

  Future<void> clearDirty(String workspaceId) async {
    await _deleteLeafIfOwned(await _dirtyMarker(workspaceId));
  }

  Future<ToolboxVeraCryptWorkspaceCommitResult> confirmUnchanged(
    ToolboxVeraCryptWorkspaceManifest manifest,
    int nowMicros,
  ) async {
    await clearDirty(manifest.workspaceId);
    final current = manifest.status == ToolboxVeraCryptWorkspaceStatus.ready
        ? manifest
        : await save(
            manifest.copyWith(
              updatedMicrosUtc: nowMicros,
              status: ToolboxVeraCryptWorkspaceStatus.ready,
            ),
          );
    return ToolboxVeraCryptWorkspaceCommitResult(
      status: ToolboxVeraCryptWorkspaceCommitStatus.unchanged,
      manifest: current,
    );
  }

  Future<bool> hasDirtyMarker(String workspaceId) async {
    final marker = await _dirtyMarker(workspaceId);
    return FileSystemEntity.type(
      marker.path,
      followLinks: false,
    ).then((type) => type == FileSystemEntityType.file);
  }

  Future<File> createCommitSnapshot(String workspaceId) async {
    final directory = await _workspaceDirectory(workspaceId);
    if (directory == null) {
      throw const FileSystemException('VeraCrypt workspace does not exist.');
    }
    final random = CryptoNativeRandom();
    for (var attempt = 0; attempt < 8; attempt += 1) {
      final suffix = List<String>.generate(
        16,
        (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
        growable: false,
      ).join();
      final candidate = File(
        path.join(directory.path, '$_snapshotPrefix$suffix$_snapshotSuffix'),
      );
      try {
        await candidate.create(exclusive: true);
        return candidate;
      } on PathExistsException {
        continue;
      }
    }
    throw const FileSystemException(
      'Could not allocate a VeraCrypt workspace commit snapshot.',
    );
  }

  Future<void> deleteWorkspace(String workspaceId) =>
      _deleteWorkspace(workspaceId);

  /// Compare the generation and live contents under the store's write queue.
  /// Keep a newer generation intact even if the previous edit was committed.
  Future<ToolboxVeraCryptWorkspaceManifest?> deleteCommittedWorkspace(
    ToolboxVeraCryptWorkspaceManifest expected, {
    required Future<void> Function() revoke,
    required Future<bool> Function(File) verifyStage,
    required int Function() nowMicros,
  }) {
    return _deleteWorkspace(
      expected.workspaceId,
      removeCommittedStage: (current, file) async {
        if (current.generation != expected.generation ||
            current.hasPendingCommit ||
            current.status != ToolboxVeraCryptWorkspaceStatus.ready) {
          return current;
        }
        await revoke();
        // Keep the manifest slots until the checked file is gone. On Windows
        // the editor can still access the stage independently of the provider.
        if (Platform.isWindows) {
          final removed = await WindowsSelectedFile.removeCommittedStage(
            file,
            expected.baselineSize,
            expected.baselineSha256,
          );
          if (removed && !await file.exists()) return null;
        } else if (await verifyStage(file)) {
          await _deleteEntityWithoutFollowing(file);
          if (!await file.exists()) return null;
        }
        await markDirty(current.workspaceId);
        return _saveUnlocked(
          current.copyWith(
            updatedMicrosUtc: nowMicros(),
            status: ToolboxVeraCryptWorkspaceStatus.dirty,
            providerEnabled: false,
          ),
        );
      },
    );
  }

  Future<ToolboxVeraCryptWorkspaceManifest?> _deleteWorkspace(
    String workspaceId, {
    Future<ToolboxVeraCryptWorkspaceManifest?> Function(
      ToolboxVeraCryptWorkspaceManifest,
      File,
    )?
    removeCommittedStage,
  }) {
    _validateWorkspaceId(workspaceId);
    final operation = _writeTail.then<ToolboxVeraCryptWorkspaceManifest?>((
      _,
    ) async {
      final directory = await _workspaceDirectory(workspaceId);
      if (directory == null) {
        return null;
      }
      final slots = await _readManifestSlots(directory);
      final manifest = _selectManifest(slots.$1, slots.$2)?.manifest;
      final allowed = <String>{
        _manifestAName,
        _manifestBName,
        _dirtyMarkerName,
        if (manifest != null) manifest.stageFileName,
      };
      final entries = await directory.list(followLinks: false).toList();
      for (final entity in entries) {
        final name = path.basename(entity.path);
        if (_snapshotPattern.hasMatch(name)) {
          allowed.add(name);
        }
        if (_providerSnapshotPattern.hasMatch(name)) {
          allowed.add(name);
        }
        if (_stagePattern.hasMatch(name)) {
          allowed.add(name);
        }
        if (!allowed.contains(name)) {
          throw const FileSystemException(
            'VeraCrypt workspace contains an unexpected entry.',
          );
        }
      }
      if (removeCommittedStage != null) {
        if (manifest == null) {
          throw const FileSystemException('VeraCrypt workspace was not found.');
        }
        final file = File(path.join(directory.path, manifest.stageFileName));
        final retained = await removeCommittedStage(manifest, file);
        if (retained != null) return retained;
        // Never delete a later replacement at this path during the sweep.
        entries.removeWhere((entity) => entity.path == file.path);
      }
      for (final entity in entries) {
        await _deleteEntityWithoutFollowing(entity);
      }
      await directory.delete();
      return null;
    });
    _writeTail = operation.then<void>(
      (_) {},
      onError: (Object _, StackTrace _) {},
    );
    return operation;
  }

  Future<int> cleanupExpired({DateTime? now}) async {
    final current = now?.toUtc() ?? DateTime.now().toUtc();
    var removed = 0;
    for (final manifest in await list()) {
      if (!manifest.hasPendingCommit &&
          manifest.expiresMicrosUtc <= current.microsecondsSinceEpoch) {
        try {
          await deleteWorkspace(manifest.workspaceId);
          removed += 1;
        } on Object {
          // Recovery is best effort; an active editor may still hold a file.
        }
      }
    }
    return removed;
  }

  /// Removes only workspaces that cannot be commit-reconciliation journals.
  ///
  /// A pending commit may already have changed the external container. Its
  /// manifest and snapshot are therefore durable evidence, not ordinary
  /// plaintext cache. Unreadable workspace directories are also retained so a
  /// best-effort startup cleanup can never destroy an unrecognized journal.
  Future<int> purgeDiscardableWorkspaces() async {
    var removed = 0;
    for (final manifest in await list()) {
      if (manifest.hasPendingCommit) {
        continue;
      }
      try {
        await deleteWorkspace(manifest.workspaceId);
        removed += 1;
      } on Object {
        // An active editor may keep the disposable plaintext workspace open.
      }
    }
    return removed;
  }

  Future<int> purgeAll() async {
    final root = await rootDirectory();
    var removed = 0;
    await for (final entity in root.list(followLinks: false)) {
      if (await FileSystemEntity.type(entity.path, followLinks: false) !=
          FileSystemEntityType.directory) {
        continue;
      }
      final workspaceId = path.basename(entity.path);
      if (!ToolboxVeraCryptWorkspaceManifest.workspaceIdPattern.hasMatch(
        workspaceId,
      )) {
        continue;
      }
      try {
        await deleteWorkspace(workspaceId);
        removed += 1;
      } on Object {
        // A still-open external editor may delay cleanup until next startup.
      }
    }
    return removed;
  }
}

extension _WorkspaceStoreFileMethods on ToolboxVeraCryptWorkspaceStore {
  Future<Directory?> _workspaceDirectory(String workspaceId) async {
    final root = await rootDirectory();
    final candidate = Directory(path.join(root.path, workspaceId));
    final type = await FileSystemEntity.type(
      candidate.path,
      followLinks: false,
    );
    return type == FileSystemEntityType.directory ? candidate : null;
  }

  Future<void> _deleteLeafIfOwned(File file) async {
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.file ||
        type == FileSystemEntityType.link) {
      await _deleteEntityWithoutFollowing(file);
    }
  }

  Future<void> _deleteEntityWithoutFollowing(FileSystemEntity entity) async {
    final type = await FileSystemEntity.type(entity.path, followLinks: false);
    if (type == FileSystemEntityType.file) {
      await _secureDelete(File(entity.path));
    } else if (type == FileSystemEntityType.link) {
      await Link(entity.path).delete();
    } else if (type == FileSystemEntityType.directory) {
      throw const FileSystemException(
        'VeraCrypt workspace entry is unexpectedly a directory.',
      );
    } else if (type != FileSystemEntityType.notFound) {
      throw const FileSystemException(
        'VeraCrypt workspace entry has an unsafe type.',
      );
    }
  }

  Future<void> _replaceAbsentFile(File file) async {
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.file ||
        type == FileSystemEntityType.link) {
      await _deleteEntityWithoutFollowing(file);
    } else if (type != FileSystemEntityType.notFound) {
      throw const FileSystemException(
        'VeraCrypt workspace manifest slot has an unsafe type.',
      );
    }
  }

  Future<(_ManifestSlot?, _ManifestSlot?)> _readManifestSlots(
    Directory directory,
  ) async {
    return (
      await _readManifestSlot(
        File(
          path.join(
            directory.path,
            ToolboxVeraCryptWorkspaceStore._manifestAName,
          ),
        ),
        ToolboxVeraCryptWorkspaceStore._manifestAName,
      ),
      await _readManifestSlot(
        File(
          path.join(
            directory.path,
            ToolboxVeraCryptWorkspaceStore._manifestBName,
          ),
        ),
        ToolboxVeraCryptWorkspaceStore._manifestBName,
      ),
    );
  }

  Future<_ManifestSlot?> _readManifestSlot(File file, String slotName) async {
    Uint8List? bytes;
    try {
      if (await FileSystemEntity.type(file.path, followLinks: false) !=
          FileSystemEntityType.file) {
        return null;
      }
      final length = await file.length();
      if (length <= 0 ||
          length > ToolboxVeraCryptWorkspaceStore.maximumManifestBytes) {
        return null;
      }
      bytes = await file.readAsBytes();
      if (bytes.length != length) {
        return null;
      }
      final decoded = jsonDecode(utf8.decode(bytes, allowMalformed: false));
      if (decoded is! Map<String, Object?>) {
        return null;
      }
      final payload = decoded['payload'];
      final checksum = decoded['checksum'];
      if (payload is! Map<String, Object?> || checksum is! String) {
        return null;
      }
      final expected = crypto.sha256
          .convert(utf8.encode(jsonEncode(payload)))
          .toString();
      if (!_constantTimeEquals(expected, checksum)) {
        return null;
      }
      return _ManifestSlot(
        slotName: slotName,
        manifest: ToolboxVeraCryptWorkspaceManifest.fromJson(payload),
      );
    } on Object {
      return null;
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }

  _ManifestSlot? _selectManifest(_ManifestSlot? first, _ManifestSlot? second) {
    if (first == null) return second;
    if (second == null) return first;
    if (first.manifest.generation == second.manifest.generation) {
      if (jsonEncode(first.manifest.toJson()) !=
          jsonEncode(second.manifest.toJson())) {
        throw const FormatException(
          'VeraCrypt workspace manifest generations are ambiguous.',
        );
      }
      return first;
    }
    return first.manifest.generation > second.manifest.generation
        ? first
        : second;
  }

  String _targetManifestName(_ManifestSlot? first, _ManifestSlot? second) {
    final selected = _selectManifest(first, second);
    if (selected == null ||
        selected.slotName == ToolboxVeraCryptWorkspaceStore._manifestBName) {
      return ToolboxVeraCryptWorkspaceStore._manifestAName;
    }
    return ToolboxVeraCryptWorkspaceStore._manifestBName;
  }

  Uint8List _encodeManifest(ToolboxVeraCryptWorkspaceManifest manifest) {
    final payload = jsonEncode(manifest.toJson());
    final checksum = crypto.sha256.convert(utf8.encode(payload)).toString();
    final envelope = jsonEncode(<String, Object?>{
      'payload': manifest.toJson(),
      'checksum': checksum,
    });
    final bytes = Uint8List.fromList(utf8.encode(envelope));
    if (bytes.length > ToolboxVeraCryptWorkspaceStore.maximumManifestBytes) {
      wipeSensitiveListBestEffort(bytes);
      throw const FormatException('VeraCrypt workspace manifest is too large.');
    }
    return bytes;
  }

  String _newWorkspaceId() {
    final bytes = Uint8List(16);
    try {
      final random = CryptoNativeRandom();
      for (var index = 0; index < bytes.length; index += 1) {
        bytes[index] = random.nextInt(256);
      }
      return base64Url
          .encode(bytes)
          .replaceAll('=', '')
          .replaceAll('+', '-')
          .replaceAll('/', '_');
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }

  void _validateWorkspaceId(String value) {
    if (!ToolboxVeraCryptWorkspaceManifest.workspaceIdPattern.hasMatch(value)) {
      throw const FormatException('VeraCrypt workspace id is invalid.');
    }
  }

  void _validateLeaf(String value) {
    if (value.isEmpty ||
        value.length > 255 ||
        value == '.' ||
        value == '..' ||
        value.contains('/') ||
        value.contains(r'\') ||
        value.contains('\u0000')) {
      throw const FormatException('VeraCrypt workspace leaf is invalid.');
    }
  }

  bool _constantTimeEquals(String left, String right) {
    if (left.length != right.length) return false;
    var difference = 0;
    for (var index = 0; index < left.length; index += 1) {
      difference |= left.codeUnitAt(index) ^ right.codeUnitAt(index);
    }
    return difference == 0;
  }
}

@immutable
final class _ManifestSlot {
  const _ManifestSlot({required this.slotName, required this.manifest});

  final String slotName;
  final ToolboxVeraCryptWorkspaceManifest manifest;
}

/// Unknown workspaces may contain a pending commit; their container identity
/// cannot safely be inferred. Preserve them and block writes until inspected.
final class VeraCryptWorkspaceInspectionException implements Exception {
  const VeraCryptWorkspaceInspectionException(this.issueCount);
  final int issueCount;
  @override
  String toString() =>
      'VeraCrypt workspace recovery requires inspection ($issueCount unreadable directories)';
}
