import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

import 'veracrypt_mutation_journal_models.dart';

final class ToolboxVeraCryptMutationJournalStore {
  ToolboxVeraCryptMutationJournalStore({
    Future<Directory> Function()? rootDirectoryProvider,
    DateTime Function()? clock,
  }) : _rootDirectoryProvider = rootDirectoryProvider ?? _defaultRootDirectory,
       _clock = clock ?? DateTime.now;

  static const int maximumJournalBytes = 16 * 1024;
  static const int maximumRecordCount = 1024;

  final Future<Directory> Function() _rootDirectoryProvider;
  final DateTime Function() _clock;
  Future<void> _writeTail = Future<void>.value();

  Future<ToolboxVeraCryptMutationJournalEntry> begin({
    required ToolboxVeraCryptContainerIdentity identity,
    required ToolboxVeraCryptMutationKind kind,
    required int parentDirectoryCluster,
    int? destinationParentDirectoryCluster,
    List<int> oldEntryOffsets = const <int>[],
    List<int> newEntryOffsets = const <int>[],
    int? firstCluster,
    int? contentLength,
    String? contentSha256,
  }) {
    final operation = _writeTail.then<ToolboxVeraCryptMutationJournalEntry>(
      (_) => _beginUnlocked(
        identity: identity,
        kind: kind,
        parentDirectoryCluster: parentDirectoryCluster,
        destinationParentDirectoryCluster: destinationParentDirectoryCluster,
        oldEntryOffsets: oldEntryOffsets,
        newEntryOffsets: newEntryOffsets,
        firstCluster: firstCluster,
        contentLength: contentLength,
        contentSha256: contentSha256,
      ),
    );
    _recordWriteCompletion(operation);
    return operation;
  }

  Future<ToolboxVeraCryptMutationJournalEntry> update(
    String operationId, {
    required ToolboxVeraCryptMutationStatus status,
    int? destinationParentDirectoryCluster,
    List<int>? oldEntryOffsets,
    List<int>? newEntryOffsets,
    int? firstCluster,
    int? contentLength,
    String? contentSha256,
  }) {
    _validateOperationId(operationId);
    final operation = _writeTail.then<ToolboxVeraCryptMutationJournalEntry>(
      (_) => _updateUnlocked(
        operationId,
        status: status,
        destinationParentDirectoryCluster: destinationParentDirectoryCluster,
        oldEntryOffsets: oldEntryOffsets,
        newEntryOffsets: newEntryOffsets,
        firstCluster: firstCluster,
        contentLength: contentLength,
        contentSha256: contentSha256,
      ),
    );
    _recordWriteCompletion(operation);
    return operation;
  }

  Future<List<ToolboxVeraCryptMutationJournalEntry>> list() async {
    await _writeTail;
    return _listUnlocked();
  }

  Future<List<ToolboxVeraCryptMutationJournalEntry>> findByIdentity(
    ToolboxVeraCryptContainerIdentity identity,
  ) async {
    identity.validate();
    final records = await list();
    return List<ToolboxVeraCryptMutationJournalEntry>.unmodifiable(
      records.where((record) => record.identity == identity),
    );
  }

  /// Scans without deleting or rewriting damaged and unsafe records.
  ///
  /// Unlike [list], this method converts per-record storage failures into
  /// typed issues so an explicit recovery UI can report retained journals.
  Future<ToolboxVeraCryptMutationJournalInspection> inspect() async {
    await _writeTail;
    return _inspectUnlocked();
  }

  Future<void> complete(
    String operationId, {
    required bool verificationSucceeded,
  }) {
    _validateOperationId(operationId);
    if (!verificationSucceeded) {
      throw StateError('A mutation journal requires successful verification.');
    }
    final operation = _writeTail.then<void>(
      (_) => _completeUnlocked(operationId),
    );
    _recordWriteCompletion(operation);
    return operation;
  }

  /// Revalidates the exact inspected record inside the journal write queue.
  /// Recovery cannot clear a newer generation that appeared after admission.
  Future<void> completeVerifiedRecovery(
    ToolboxVeraCryptMutationJournalEntry inspected, {
    required Future<bool> Function() verificationStillValid,
  }) {
    _validateOperationId(inspected.operationId);
    final operation = _writeTail.then<void>((_) async {
      final directory = await _operationDirectory(inspected.operationId);
      if (directory == null) {
        throw StateError('Recovery record no longer exists.');
      }
      var current = await _readSelected(directory);
      if (current == null ||
          jsonEncode(current.toJson()) != jsonEncode(inspected.toJson())) {
        throw StateError('Recovery record changed after verification.');
      }
      if (!await verificationStillValid()) {
        throw StateError('Recovery verification expired.');
      }
      if (current.status == ToolboxVeraCryptMutationStatus.prepared) {
        current = await _saveUnlocked(
          directory,
          current.copyWith(status: ToolboxVeraCryptMutationStatus.committing),
        );
      }
      if (current.status == ToolboxVeraCryptMutationStatus.committing) {
        current = await _saveUnlocked(
          directory,
          current.copyWith(
            status: ToolboxVeraCryptMutationStatus.verificationRequired,
          ),
        );
      }
      if (current.status !=
              ToolboxVeraCryptMutationStatus.verificationRequired ||
          !await verificationStillValid()) {
        throw StateError('Recovery verification is no longer valid.');
      }
      await _deleteOwnedDirectory(directory, current.operationId);
    });
    _recordWriteCompletion(operation);
    return operation;
  }

  Future<Directory> rootDirectory() async {
    final supplied = await _rootDirectoryProvider();
    final root = Directory(path.normalize(supplied.absolute.path));
    var type = await FileSystemEntity.type(root.path, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      await root.create(recursive: true);
      type = await FileSystemEntity.type(root.path, followLinks: false);
    }
    if (type != FileSystemEntityType.directory) {
      throw const FileSystemException(
        'VeraCrypt mutation journal root is unsafe.',
      );
    }
    return root;
  }

  void _recordWriteCompletion(Future<Object?> operation) {
    _writeTail = operation.then<void>(
      (_) {},
      onError: (Object _, StackTrace _) {},
    );
  }

  static Future<Directory> _defaultRootDirectory() async {
    final support = await getApplicationSupportDirectory();
    return Directory(
      path.join(support.path, 'veracrypt', 'mutation-journal-v1'),
    );
  }
}

extension _MutationJournalInspection on ToolboxVeraCryptMutationJournalStore {
  Future<ToolboxVeraCryptMutationJournalInspection> _inspectUnlocked() async {
    try {
      return await _inspectRoot(await rootDirectory());
    } on FileSystemException catch (error) {
      return ToolboxVeraCryptMutationJournalInspection(
        records: const <ToolboxVeraCryptMutationJournalEntry>[],
        issues: <ToolboxVeraCryptMutationJournalIssue>[
          ToolboxVeraCryptMutationJournalIssue(
            kind: _classifyFileSystemFailure(error),
          ),
        ],
      );
    } on Object {
      return ToolboxVeraCryptMutationJournalInspection(
        records: const <ToolboxVeraCryptMutationJournalEntry>[],
        issues: const <ToolboxVeraCryptMutationJournalIssue>[
          ToolboxVeraCryptMutationJournalIssue(
            kind: ToolboxVeraCryptMutationJournalIssueKind.ioFailure,
          ),
        ],
      );
    }
  }

  Future<ToolboxVeraCryptMutationJournalInspection> _inspectRoot(
    Directory root,
  ) async {
    final records = <ToolboxVeraCryptMutationJournalEntry>[];
    final issues = <ToolboxVeraCryptMutationJournalIssue>[];
    var count = 0;
    try {
      await for (final entity in root.list(followLinks: false)) {
        final operationId = path.basename(entity.path);
        if (!ToolboxVeraCryptMutationJournalEntry.operationIdPattern.hasMatch(
          operationId,
        )) {
          continue;
        }
        count += 1;
        if (count > ToolboxVeraCryptMutationJournalStore.maximumRecordCount) {
          issues.add(
            const ToolboxVeraCryptMutationJournalIssue(
              kind:
                  ToolboxVeraCryptMutationJournalIssueKind.recordLimitExceeded,
            ),
          );
          break;
        }
        await _inspectEntity(entity, operationId, records, issues);
      }
    } on FileSystemException catch (error) {
      issues.add(
        ToolboxVeraCryptMutationJournalIssue(
          kind: _classifyFileSystemFailure(error),
        ),
      );
    } on Object {
      issues.add(
        const ToolboxVeraCryptMutationJournalIssue(
          kind: ToolboxVeraCryptMutationJournalIssueKind.ioFailure,
        ),
      );
    }
    records.sort(
      (left, right) => right.updatedMicrosUtc.compareTo(left.updatedMicrosUtc),
    );
    return ToolboxVeraCryptMutationJournalInspection(
      records: records,
      issues: issues,
    );
  }

  Future<void> _inspectEntity(
    FileSystemEntity entity,
    String operationId,
    List<ToolboxVeraCryptMutationJournalEntry> records,
    List<ToolboxVeraCryptMutationJournalIssue> issues,
  ) async {
    try {
      final type = await FileSystemEntity.type(entity.path, followLinks: false);
      if (type != FileSystemEntityType.directory) {
        issues.add(
          ToolboxVeraCryptMutationJournalIssue(
            kind: ToolboxVeraCryptMutationJournalIssueKind.unsafe,
            operationId: operationId,
          ),
        );
        return;
      }
      final directory = Directory(entity.path);
      await _validateInspectableDirectory(directory, operationId);
      final selected = await _readSelected(directory);
      if (selected == null || selected.operationId != operationId) {
        issues.add(
          ToolboxVeraCryptMutationJournalIssue(
            kind: ToolboxVeraCryptMutationJournalIssueKind.damaged,
            operationId: operationId,
          ),
        );
        return;
      }
      records.add(selected);
    } on FormatException {
      issues.add(
        ToolboxVeraCryptMutationJournalIssue(
          kind: ToolboxVeraCryptMutationJournalIssueKind.damaged,
          operationId: operationId,
        ),
      );
    } on FileSystemException catch (error) {
      issues.add(
        ToolboxVeraCryptMutationJournalIssue(
          kind: _classifyFileSystemFailure(error),
          operationId: operationId,
        ),
      );
    } on Object {
      issues.add(
        ToolboxVeraCryptMutationJournalIssue(
          kind: ToolboxVeraCryptMutationJournalIssueKind.ioFailure,
          operationId: operationId,
        ),
      );
    }
  }

  Future<void> _validateInspectableDirectory(
    Directory directory,
    String operationId,
  ) async {
    final allowed = <String>{
      _slotName(operationId, 'a'),
      _slotName(operationId, 'b'),
    };
    await for (final entity in directory.list(followLinks: false)) {
      final type = await FileSystemEntity.type(entity.path, followLinks: false);
      if (!allowed.contains(path.basename(entity.path)) ||
          type != FileSystemEntityType.file) {
        throw const FileSystemException(
          'VeraCrypt mutation journal record contains an unsafe entry.',
        );
      }
    }
  }
}

extension _MutationJournalWrites on ToolboxVeraCryptMutationJournalStore {
  Future<ToolboxVeraCryptMutationJournalEntry> _beginUnlocked({
    required ToolboxVeraCryptContainerIdentity identity,
    required ToolboxVeraCryptMutationKind kind,
    required int parentDirectoryCluster,
    required int? destinationParentDirectoryCluster,
    required List<int> oldEntryOffsets,
    required List<int> newEntryOffsets,
    required int? firstCluster,
    required int? contentLength,
    required String? contentSha256,
  }) async {
    identity.validate();
    final root = await rootDirectory();
    final count = await _countOperationDirectories(root);
    if (count >= ToolboxVeraCryptMutationJournalStore.maximumRecordCount) {
      throw const FileSystemException(
        'VeraCrypt mutation journal record limit was reached.',
      );
    }
    final allocation = await _allocateOperationDirectory(root);
    final now = _clock().toUtc().microsecondsSinceEpoch;
    final entry = ToolboxVeraCryptMutationJournalEntry(
      operationId: allocation.$1,
      generation: 0,
      identity: identity,
      kind: kind,
      status: ToolboxVeraCryptMutationStatus.prepared,
      parentDirectoryCluster: parentDirectoryCluster,
      destinationParentDirectoryCluster: destinationParentDirectoryCluster,
      oldEntryOffsets: List<int>.unmodifiable(oldEntryOffsets),
      newEntryOffsets: List<int>.unmodifiable(newEntryOffsets),
      firstCluster: firstCluster,
      contentLength: contentLength,
      contentSha256: contentSha256,
      createdMicrosUtc: now,
      updatedMicrosUtc: now,
    );
    entry.validate();
    try {
      return await _saveUnlocked(allocation.$2, entry);
    } on Object {
      await _deleteEmptyDirectoryBestEffort(allocation.$2);
      rethrow;
    }
  }

  Future<ToolboxVeraCryptMutationJournalEntry> _updateUnlocked(
    String operationId, {
    required ToolboxVeraCryptMutationStatus status,
    required int? destinationParentDirectoryCluster,
    required List<int>? oldEntryOffsets,
    required List<int>? newEntryOffsets,
    required int? firstCluster,
    required int? contentLength,
    required String? contentSha256,
  }) async {
    final directory = await _operationDirectory(operationId);
    if (directory == null) {
      throw const FileSystemException(
        'VeraCrypt mutation journal record does not exist.',
      );
    }
    final current = await _readSelected(directory);
    if (current == null) {
      throw const FormatException('VeraCrypt mutation journal is damaged.');
    }
    _validateStatusTransition(current.status, status);
    final updated = current.copyWith(
      status: status,
      destinationParentDirectoryCluster: destinationParentDirectoryCluster,
      oldEntryOffsets: oldEntryOffsets,
      newEntryOffsets: newEntryOffsets,
      firstCluster: firstCluster,
      contentLength: contentLength,
      contentSha256: contentSha256,
      updatedMicrosUtc: _clock().toUtc().microsecondsSinceEpoch,
    );
    updated.validate();
    return _saveUnlocked(directory, updated);
  }

  Future<void> _completeUnlocked(String operationId) async {
    final directory = await _operationDirectory(operationId);
    if (directory == null) {
      throw const FileSystemException(
        'VeraCrypt mutation journal record does not exist.',
      );
    }
    final current = await _readSelected(directory);
    if (current == null) {
      throw const FormatException('VeraCrypt mutation journal is damaged.');
    }
    if (current.status != ToolboxVeraCryptMutationStatus.verificationRequired) {
      throw StateError('The VeraCrypt mutation has not reached verification.');
    }
    await _deleteOwnedDirectory(directory, operationId);
  }

  void _validateStatusTransition(
    ToolboxVeraCryptMutationStatus current,
    ToolboxVeraCryptMutationStatus next,
  ) {
    final delta = next.index - current.index;
    if (delta < 0 || delta > 1) {
      throw StateError('VeraCrypt mutation journal transition is invalid.');
    }
  }
}

extension _MutationJournalPersistence on ToolboxVeraCryptMutationJournalStore {
  Future<ToolboxVeraCryptMutationJournalEntry> _saveUnlocked(
    Directory directory,
    ToolboxVeraCryptMutationJournalEntry entry,
  ) async {
    final slots = await _readSlots(directory, entry.operationId);
    final current = _selectSlot(slots.$1, slots.$2)?.entry;
    final normalized = entry.copyWith(
      generation: (current?.generation ?? 0) + 1,
    );
    normalized.validate();
    final slotName = _targetSlotName(entry.operationId, slots.$1, slots.$2);
    final target = File(path.join(directory.path, slotName));
    final encoded = _encode(normalized);
    try {
      await _replaceSlotWithFile(target);
      final writer = await target.open(mode: FileMode.append);
      try {
        await writer.writeFrom(encoded);
        await writer.flush();
      } finally {
        await writer.close();
      }
      final verified = await _readSlot(target, slotName);
      if (verified?.entry.generation != normalized.generation ||
          jsonEncode(verified?.entry.toJson()) !=
              jsonEncode(normalized.toJson()) ||
          await target.length() != encoded.length) {
        throw const FileSystemException(
          'VeraCrypt mutation journal write could not be verified.',
        );
      }
      return normalized;
    } finally {
      wipeSensitiveListBestEffort(encoded);
    }
  }

  Future<void> _replaceSlotWithFile(File target) async {
    final type = await FileSystemEntity.type(target.path, followLinks: false);
    if (type == FileSystemEntityType.file) {
      await target.delete();
    } else if (type != FileSystemEntityType.notFound) {
      throw const FileSystemException(
        'VeraCrypt mutation journal slot has an unsafe type.',
      );
    }
    await target.create(exclusive: true);
    if (await FileSystemEntity.type(target.path, followLinks: false) !=
        FileSystemEntityType.file) {
      throw const FileSystemException(
        'VeraCrypt mutation journal slot has an unsafe type.',
      );
    }
  }

  Future<(_JournalSlot?, _JournalSlot?)> _readSlots(
    Directory directory,
    String operationId,
  ) async {
    final firstName = _slotName(operationId, 'a');
    final secondName = _slotName(operationId, 'b');
    return (
      await _readSlot(File(path.join(directory.path, firstName)), firstName),
      await _readSlot(File(path.join(directory.path, secondName)), secondName),
    );
  }

  Future<_JournalSlot?> _readSlot(File file, String slotName) async {
    Uint8List? bytes;
    try {
      final type = await FileSystemEntity.type(file.path, followLinks: false);
      if (type == FileSystemEntityType.notFound) return null;
      if (type != FileSystemEntityType.file) {
        throw const FileSystemException(
          'VeraCrypt mutation journal slot has an unsafe type.',
        );
      }
      final length = await file.length();
      if (length <= 0 ||
          length > ToolboxVeraCryptMutationJournalStore.maximumJournalBytes) {
        return null;
      }
      bytes = await file.readAsBytes();
      if (bytes.length != length) return null;
      final decoded = jsonDecode(utf8.decode(bytes, allowMalformed: false));
      if (decoded is! Map<String, Object?> || !_hasExactEnvelopeKeys(decoded)) {
        return null;
      }
      final payload = decoded['payload'];
      final checksum = decoded['checksum'];
      if (payload is! Map<String, Object?> || checksum is! String) return null;
      final expected = crypto.sha256
          .convert(utf8.encode(jsonEncode(payload)))
          .toString();
      if (!_constantTimeEquals(expected, checksum)) return null;
      return _JournalSlot(
        slotName: slotName,
        entry: ToolboxVeraCryptMutationJournalEntry.fromJson(payload),
      );
    } on FormatException {
      return null;
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }

  Uint8List _encode(ToolboxVeraCryptMutationJournalEntry entry) {
    final payload = entry.toJson();
    final checksum = crypto.sha256
        .convert(utf8.encode(jsonEncode(payload)))
        .toString();
    final bytes = Uint8List.fromList(
      utf8.encode(
        jsonEncode(<String, Object?>{'payload': payload, 'checksum': checksum}),
      ),
    );
    if (bytes.length >
        ToolboxVeraCryptMutationJournalStore.maximumJournalBytes) {
      wipeSensitiveListBestEffort(bytes);
      throw const FormatException('VeraCrypt mutation journal is too large.');
    }
    return bytes;
  }
}

extension _MutationJournalDiscovery on ToolboxVeraCryptMutationJournalStore {
  Future<List<ToolboxVeraCryptMutationJournalEntry>> _listUnlocked() async {
    final root = await rootDirectory();
    final records = <ToolboxVeraCryptMutationJournalEntry>[];
    var directoryCount = 0;
    await for (final entity in root.list(followLinks: false)) {
      final operationId = path.basename(entity.path);
      if (!ToolboxVeraCryptMutationJournalEntry.operationIdPattern.hasMatch(
        operationId,
      )) {
        continue;
      }
      directoryCount += 1;
      if (directoryCount >
          ToolboxVeraCryptMutationJournalStore.maximumRecordCount) {
        throw const FormatException(
          'VeraCrypt mutation journal contains too many records.',
        );
      }
      final type = await FileSystemEntity.type(entity.path, followLinks: false);
      if (type != FileSystemEntityType.directory) {
        throw const FileSystemException(
          'VeraCrypt mutation journal record has an unsafe type.',
        );
      }
      try {
        final selected = await _readSelected(Directory(entity.path));
        if (selected != null && selected.operationId == operationId) {
          records.add(selected);
        }
      } on FormatException {
        // Damaged records remain on disk for explicit recovery inspection.
      }
    }
    records.sort(
      (left, right) => right.updatedMicrosUtc.compareTo(left.updatedMicrosUtc),
    );
    return List<ToolboxVeraCryptMutationJournalEntry>.unmodifiable(records);
  }

  Future<ToolboxVeraCryptMutationJournalEntry?> _readSelected(
    Directory directory,
  ) async {
    final operationId = path.basename(directory.path);
    _validateOperationId(operationId);
    final slots = await _readSlots(directory, operationId);
    return _selectSlot(slots.$1, slots.$2)?.entry;
  }

  _JournalSlot? _selectSlot(_JournalSlot? first, _JournalSlot? second) {
    if (first == null) return second;
    if (second == null) return first;
    if (first.entry.generation == second.entry.generation) {
      if (jsonEncode(first.entry.toJson()) !=
          jsonEncode(second.entry.toJson())) {
        throw const FormatException(
          'VeraCrypt mutation journal generations are ambiguous.',
        );
      }
      return first;
    }
    return first.entry.generation > second.entry.generation ? first : second;
  }

  String _targetSlotName(
    String operationId,
    _JournalSlot? first,
    _JournalSlot? second,
  ) {
    final selected = _selectSlot(first, second);
    if (selected == null || selected.slotName == _slotName(operationId, 'b')) {
      return _slotName(operationId, 'a');
    }
    return _slotName(operationId, 'b');
  }
}

extension _MutationJournalFileSafety on ToolboxVeraCryptMutationJournalStore {
  Future<(String, Directory)> _allocateOperationDirectory(
    Directory root,
  ) async {
    final random = CryptoNativeRandom();
    for (var attempt = 0; attempt < 16; attempt += 1) {
      final operationId = _newOperationId(random);
      final directory = Directory(path.join(root.path, operationId));
      if (await FileSystemEntity.type(directory.path, followLinks: false) !=
          FileSystemEntityType.notFound) {
        continue;
      }
      await directory.create();
      if (await FileSystemEntity.type(directory.path, followLinks: false) ==
          FileSystemEntityType.directory) {
        return (operationId, directory);
      }
    }
    throw const FileSystemException(
      'Could not allocate a VeraCrypt mutation journal record.',
    );
  }

  Future<Directory?> _operationDirectory(String operationId) async {
    final root = await rootDirectory();
    final directory = Directory(path.join(root.path, operationId));
    final type = await FileSystemEntity.type(
      directory.path,
      followLinks: false,
    );
    if (type == FileSystemEntityType.notFound) return null;
    if (type != FileSystemEntityType.directory) {
      throw const FileSystemException(
        'VeraCrypt mutation journal record has an unsafe type.',
      );
    }
    return directory;
  }

  Future<int> _countOperationDirectories(Directory root) async {
    var count = 0;
    await for (final entity in root.list(followLinks: false)) {
      if (!ToolboxVeraCryptMutationJournalEntry.operationIdPattern.hasMatch(
        path.basename(entity.path),
      )) {
        continue;
      }
      final type = await FileSystemEntity.type(entity.path, followLinks: false);
      if (type != FileSystemEntityType.directory) {
        throw const FileSystemException(
          'VeraCrypt mutation journal record has an unsafe type.',
        );
      }
      count += 1;
      if (count > ToolboxVeraCryptMutationJournalStore.maximumRecordCount) {
        break;
      }
    }
    return count;
  }

  Future<void> _deleteOwnedDirectory(
    Directory directory,
    String operationId,
  ) async {
    final allowed = <String>{
      _slotName(operationId, 'a'),
      _slotName(operationId, 'b'),
    };
    final ownedFiles = <File>[];
    await for (final entity in directory.list(followLinks: false)) {
      if (!allowed.contains(path.basename(entity.path)) ||
          await FileSystemEntity.type(entity.path, followLinks: false) !=
              FileSystemEntityType.file) {
        throw const FileSystemException(
          'VeraCrypt mutation journal record contains an unsafe entry.',
        );
      }
      ownedFiles.add(File(entity.path));
    }
    for (final file in ownedFiles) {
      await file.delete();
    }
    await directory.delete();
  }

  Future<void> _deleteEmptyDirectoryBestEffort(Directory directory) async {
    try {
      if (await FileSystemEntity.type(directory.path, followLinks: false) ==
              FileSystemEntityType.directory &&
          await directory.list(followLinks: false).isEmpty) {
        await directory.delete();
      }
    } on Object {
      // Failed begin records are retained if ownership cannot be proven.
    }
  }

  String _newOperationId(CryptoNativeRandom random) {
    final bytes = random.nextBytes(16);
    try {
      return base64Url.encode(bytes).replaceAll('=', '');
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }
}

String _slotName(String operationId, String slot) {
  return '.$operationId-$slot.journal';
}

void _validateOperationId(String operationId) {
  if (!ToolboxVeraCryptMutationJournalEntry.operationIdPattern.hasMatch(
    operationId,
  )) {
    throw const FormatException('VeraCrypt mutation operation id is invalid.');
  }
}

bool _hasExactEnvelopeKeys(Map<String, Object?> json) {
  return json.length == 2 &&
      json.containsKey('payload') &&
      json.containsKey('checksum');
}

bool _constantTimeEquals(String left, String right) {
  if (left.length != right.length) return false;
  var difference = 0;
  for (var index = 0; index < left.length; index += 1) {
    difference |= left.codeUnitAt(index) ^ right.codeUnitAt(index);
  }
  return difference == 0;
}

ToolboxVeraCryptMutationJournalIssueKind _classifyFileSystemFailure(
  FileSystemException error,
) {
  return error.message.toLowerCase().contains('unsafe')
      ? ToolboxVeraCryptMutationJournalIssueKind.unsafe
      : ToolboxVeraCryptMutationJournalIssueKind.ioFailure;
}

@immutable
final class _JournalSlot {
  const _JournalSlot({required this.slotName, required this.entry});

  final String slotName;
  final ToolboxVeraCryptMutationJournalEntry entry;
}
