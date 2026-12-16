import 'dart:convert';

import 'package:meta/meta.dart';

import '../../../../core/security/sensitive_bytes.dart';
import '../../../../services/crypto_native/crypto_native_sha256.dart' as crypto;

import '../access/veracrypt_container_access.dart';
import '../fat32/veracrypt_directory_index.dart';
import '../fat32/veracrypt_fat32_entries.dart';
import '../fat32/veracrypt_unlocked_session.dart';
import '../fat32/veracrypt_fat32_volume.dart';
import 'veracrypt_mutation_journal_models.dart';

/// Short-lived evidence from a read-only scan on the retained stable lease.
final class ToolboxVeraCryptReadOnlyVerification {
  ToolboxVeraCryptReadOnlyVerification._(this._records, this._stillCurrent)
    : _expires = DateTime.now().add(const Duration(minutes: 2));
  final Map<String, String> _records;
  final Future<bool> Function() _stillCurrent;
  final DateTime _expires;

  static final notCompleted = ToolboxVeraCryptReadOnlyVerification._(
    {},
    () async => false,
  );

  @visibleForTesting
  static ToolboxVeraCryptReadOnlyVerification forTesting() {
    if (const bool.fromEnvironment('dart.vm.product')) {
      throw StateError('test verification unavailable in production');
    }
    return ToolboxVeraCryptReadOnlyVerification._({'*': '*'}, () async => true);
  }

  Future<bool> accepts(ToolboxVeraCryptMutationJournalEntry record) async =>
      DateTime.now().isBefore(_expires) &&
      (_records['*'] == '*' ||
          _records[record.operationId] == jsonEncode(record.toJson())) &&
      await _stillCurrent();

  static Future<ToolboxVeraCryptReadOnlyVerification> verify({
    required ToolboxVeraCryptUnlockedSession session,
    required VeraCryptContainerAccessLease lease,
    required ToolboxVeraCryptContainerIdentity identity,
    required List<ToolboxVeraCryptMutationJournalEntry> records,
  }) async {
    if (session.isWritable || lease.isClosed || !session.usesLease(lease)) {
      throw StateError(
        'read-only session must use the retained recovery lease',
      );
    }
    final before = await lease.captureState();
    if (before.identity.volumeSerial != identity.volumeSerial ||
        before.identity.fileIndex != identity.fileId ||
        before.length != identity.originalLength) {
      throw StateError('recovery identity mismatch');
    }
    final header = await lease.readAt(
      0,
      before.length < 65536 ? before.length : 65536,
    );
    try {
      if (crypto.sha256.convert(header).toString() !=
          identity.headerFingerprint) {
        throw StateError('recovery header identity mismatch');
      }
    } finally {
      wipeSensitiveListBestEffort(header);
    }
    final volume = await session.openFat32Volume();
    await volume.veracryptValidateForRecovery();
    final index = await ToolboxVeraCryptDirectoryIndex.build(volume: volume);
    final entries = <int, ToolboxVeraCryptFat32Entry>{};
    for (final directory in index.directories) {
      for (final entry in index.childrenOfCluster(directory.directoryCluster)) {
        entries[entry.location!.shortEntryOffset] = entry;
      }
    }
    final verified = <String, String>{};
    for (final record in records) {
      if (record.identity != identity) continue;
      if (!await _verifyRecord(record, entries, volume)) continue;
      verified[record.operationId] = jsonEncode(record.toJson());
    }
    Future<bool> current() async {
      if (session.isClosed || lease.isClosed) return false;
      final after = await lease.captureState();
      return after.identity == before.identity &&
          after.length == before.length &&
          after.modifiedMicrosUtc == before.modifiedMicrosUtc;
    }

    if (!await current()) {
      throw StateError('container changed during verification');
    }
    return ToolboxVeraCryptReadOnlyVerification._(verified, current);
  }

  static Future<bool> _verifyRecord(
    ToolboxVeraCryptMutationJournalEntry record,
    Map<int, ToolboxVeraCryptFat32Entry> entries,
    ToolboxVeraCryptFat32Volume volume,
  ) async {
    final deleting =
        record.kind == ToolboxVeraCryptMutationKind.delete ||
        record.kind == ToolboxVeraCryptMutationKind.deleteDirectory;
    if (deleting) {
      return record.oldEntryOffsets.isNotEmpty &&
          record.oldEntryOffsets.every(
            (offset) => !entries.containsKey(offset),
          );
    }
    // An intent alone does not prove which new directory slot was committed.
    if (record.newEntryOffsets.isEmpty) return false;
    final candidates = record.newEntryOffsets
        .map((offset) => entries[offset])
        .whereType<ToolboxVeraCryptFat32Entry>()
        .toList();
    if (candidates.length != 1) return false;
    final entry = candidates.single;
    if (entry.firstCluster != record.firstCluster) return false;
    if (record.kind == ToolboxVeraCryptMutationKind.rename ||
        record.kind == ToolboxVeraCryptMutationKind.move) {
      if (record.oldEntryOffsets.any(
        (offset) =>
            entries.containsKey(offset) &&
            !record.newEntryOffsets.contains(offset),
      )) {
        return false;
      }
    }
    if (!entry.isDirectory && record.contentSha256 != null) {
      if (entry.size != record.contentLength) return false;
      final result = await volume.readFileChunks(
        entry: entry,
        expectedSha256: record.contentSha256,
        onChunk: (_) async {},
      );
      if (result.truncated || result.bytesRead != entry.size) return false;
    }
    return true;
  }
}
