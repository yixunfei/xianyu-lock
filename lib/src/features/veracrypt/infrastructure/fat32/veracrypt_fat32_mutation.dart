import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:meta/meta.dart';

import '../service/veracrypt_contracts.dart'
    show ToolboxVeraCryptCancellationToken;
import '../service/veracrypt_policy.dart';
import 'veracrypt_fat32_access.dart';
import 'veracrypt_fat32_directory.dart';
import 'veracrypt_fat32_entries.dart';
import 'veracrypt_fat32_errors.dart';
import 'veracrypt_fat32_types.dart';
import 'veracrypt_fat32_volume_base.dart';
import 'veracrypt_fat_directory_mutation.dart';
import 'veracrypt_fat_management_validation.dart';
import 'veracrypt_fat_mutation_primitives.dart';
import 'veracrypt_fat_name.dart';

/// Transaction-oriented FAT mutations used by the external-edit workspace.
///
/// File replacement uses copy-on-write clusters: new content and its FAT chain
/// are written before the directory entry is switched. A crash before that
/// switch leaves the old file reachable; a crash afterwards can at worst leak
/// the previous chain, which is reported as [cleanupPending].
@internal
mixin VeraCryptFat32Mutation
    on
        VeraCryptFat32Access,
        VeraCryptFat32Directory,
        VeraCryptFatMutationPrimitives,
        VeraCryptFatDirectoryMutation,
        VeraCryptFatManagementValidation {
  /// Replaces the content of [entry] with a copy-on-write cluster chain.
  ///
  /// When [newName] differs from the current display name, the directory entry
  /// is republished under the new name (short name and LFN slots are rewritten
  /// and the obsolete slots are freed), so a replacement source keeps its own
  /// file name instead of inheriting the replaced entry's name. Name
  /// collisions with sibling entries are resolved with a unique suffix.
  Future<ToolboxVeraCryptFat32MutationResult> replaceFileContents({
    required ToolboxVeraCryptFat32Entry entry,
    required int newSize,
    required ToolboxVeraCryptFat32ChunkReader readChunk,
    String? expectedSha256,
    String? newName,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) {
    return veracryptSerializeMutation(
      () => _replaceFileContents(
        entry: entry,
        newSize: newSize,
        readChunk: readChunk,
        expectedSha256: expectedSha256,
        newName: newName,
        cancellationToken: cancellationToken,
      ),
    );
  }

  Future<ToolboxVeraCryptFat32MutationResult> _replaceFileContents({
    required ToolboxVeraCryptFat32Entry entry,
    required int newSize,
    required ToolboxVeraCryptFat32ChunkReader readChunk,
    required String? expectedSha256,
    required String? newName,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    final preparation = await _prepareReplacement(
      entry: entry,
      newSize: newSize,
      newName: newName,
      cancellationToken: cancellationToken,
    );
    final renameRequested = preparation.renameRequested;
    final location = entry.location!;
    final reservation = preparation.reservation;
    final oldShort = preparation.oldShort;
    var newChain = const <int>[];
    var directoryCommitted = false;
    var obsoleteSlotsCleaned = true;
    String sha256;
    try {
      final oldChain = await _existingFileChain(entry, cancellationToken);
      newChain = await veracryptFindFreeClusters(
        veracryptRequiredClusterCount(newSize),
        cancellationToken: cancellationToken,
      );
      sha256 = await veracryptWriteNewContent(
        chain: newChain,
        byteLength: newSize,
        readChunk: readChunk,
        cancellationToken: cancellationToken,
      );
      if (expectedSha256 != null &&
          !_constantTimeDigestEquals(
            sha256,
            _normalizeExpectedDigest(expectedSha256),
          )) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.sourceChanged,
          'replacement source digest changed before publication',
        );
      }
      cancellationToken?.throwIfCancelled();
      await veracryptLinkClusterChain(
        newChain,
        cancellationToken: cancellationToken,
      );
      cancellationToken?.throwIfCancelled();
      final firstCluster = newChain.isEmpty ? 0 : newChain.first;
      final updatedEntry = await _publishReplacement(
        entry: entry,
        preparation: preparation,
        firstCluster: firstCluster,
        size: newSize,
      );
      directoryCommitted = true;
      if (renameRequested) {
        final obsolete = location.slotOffsets
            .where((offset) => !reservation!.slots.contains(offset))
            .toList();
        obsoleteSlotsCleaned = await veracryptDeleteSlotsBestEffort(obsolete);
      }
      final chainReleased = await veracryptReleaseChainBestEffort(oldChain);
      final cleanupPending = !chainReleased || !obsoleteSlotsCleaned;
      await session.veracryptVerifyBackingLength();
      return ToolboxVeraCryptFat32MutationResult(
        kind: ToolboxVeraCryptFat32MutationKind.replace,
        committed: true,
        bytesWritten: newSize,
        allocatedClusters: newChain.length,
        releasedClusters: cleanupPending ? 0 : oldChain.length,
        sha256: sha256,
        entry: updatedEntry,
        cleanupPending: cleanupPending,
      );
    } on Object {
      if (!directoryCommitted) {
        await veracryptReleaseChainBestEffort(newChain);
        if (reservation != null) {
          await veracryptRollbackDirectoryReservation(reservation);
        }
      }
      rethrow;
    } finally {
      wipeSensitiveListBestEffort(oldShort);
      veracryptInvalidateFatCache();
    }
  }

  Future<ToolboxVeraCryptFat32Entry> _publishReplacement({
    required ToolboxVeraCryptFat32Entry entry,
    required _ReplacementPreparation preparation,
    required int firstCluster,
    required int size,
  }) {
    if (!preparation.renameRequested) {
      return _switchDirectoryEntry(
        entry,
        firstCluster: firstCluster,
        size: size,
      );
    }
    return veracryptPublishEntry(
      slots: preparation.reservation!.slots,
      namePlan: preparation.replacementPlan!,
      firstCluster: firstCluster,
      size: size,
      attributes: entry.attributes,
      directoryCluster: entry.location!.directoryCluster,
      shortEntryTemplate: preparation.oldShort,
    );
  }

  Future<_ReplacementPreparation> _prepareReplacement({
    required ToolboxVeraCryptFat32Entry entry,
    required int newSize,
    required String? newName,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    _validateMutableFile(entry, newSize: newSize);
    await session.veracryptVerifyBackingLength();
    cancellationToken?.throwIfCancelled();
    await _verifyCurrentShortEntry(entry);
    final renameRequested = newName != null && newName != entry.displayName;
    if (!renameRequested) {
      return const _ReplacementPreparation();
    }
    final location = entry.location!;
    final listing = await listDirectory(
      dirCluster: location.directoryCluster,
      cancellationToken: cancellationToken,
    );
    final siblings = listing.entries.where(
      (candidate) =>
          candidate.location?.shortEntryOffset != location.shortEntryOffset,
    );
    final replacementPlan = veracryptPlanReplacementName(newName, siblings);
    final oldShort = await veracryptReadShortEntry(entry);
    try {
      final reservation = await veracryptAllocateDirectorySlots(
        location.directoryCluster,
        replacementPlan.slotCount,
        cancellationToken,
      );
      return _ReplacementPreparation(
        renameRequested: true,
        replacementPlan: replacementPlan,
        reservation: reservation,
        oldShort: oldShort,
      );
    } on Object {
      wipeSensitiveListBestEffort(oldShort);
      rethrow;
    }
  }

  String _normalizeExpectedDigest(String value) {
    final normalized = value.trim().toLowerCase();
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(normalized)) {
      throw ArgumentError.value(value, 'expectedSha256');
    }
    return normalized;
  }

  bool _constantTimeDigestEquals(String left, String right) {
    var difference = left.length ^ right.length;
    final length = left.length > right.length ? left.length : right.length;
    for (var index = 0; index < length; index += 1) {
      final leftUnit = index < left.length ? left.codeUnitAt(index) : 0;
      final rightUnit = index < right.length ? right.codeUnitAt(index) : 0;
      difference |= leftUnit ^ rightUnit;
    }
    return difference == 0;
  }

  Future<ToolboxVeraCryptFat32MutationResult> deleteFile({
    required ToolboxVeraCryptFat32Entry entry,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) {
    return veracryptSerializeMutation(() async {
      _validateMutableFile(entry, newSize: 0);
      await session.veracryptVerifyBackingLength();
      await _verifyCurrentShortEntry(entry);
      final oldChain = await _existingFileChain(entry, cancellationToken);
      cancellationToken?.throwIfCancelled();
      await _markDirectoryEntryDeleted(entry);
      final cleanupPending = !await veracryptReleaseChainBestEffort(oldChain);
      veracryptInvalidateFatCache();
      return ToolboxVeraCryptFat32MutationResult(
        kind: ToolboxVeraCryptFat32MutationKind.delete,
        committed: true,
        bytesWritten: 0,
        allocatedClusters: 0,
        releasedClusters: cleanupPending ? 0 : oldChain.length,
        sha256: crypto.sha256.convert(const <int>[]).toString(),
        cleanupPending: cleanupPending,
      );
    });
  }

  void _validateMutableFile(
    ToolboxVeraCryptFat32Entry entry, {
    required int newSize,
  }) {
    if (!session.isWritable) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.readOnly,
      );
    }
    if (entry.isDirectory || entry.isReadOnly) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.unsupportedMutation,
      );
    }
    if (entry.location == null) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.entryLocationUnavailable,
      );
    }
    if (newSize < 0 || newSize > veracryptMaxFat32ReadBytes) {
      throw ArgumentError.value(newSize, 'newSize');
    }
    if (veracryptRequiredClusterCount(newSize) > clusterCount) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.insufficientSpace,
      );
    }
  }

  Future<List<int>> _existingFileChain(
    ToolboxVeraCryptFat32Entry entry,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    if (entry.firstCluster == 0) {
      if (entry.size != 0) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.entryChanged,
        );
      }
      return const <int>[];
    }
    return veracryptFollowChain(
      entry.firstCluster,
      budget: VeraCryptFatReadBudget(veracryptMaxFatSectorReadsPerOperation),
      cancellationToken: cancellationToken,
    );
  }

  Future<ToolboxVeraCryptFat32Entry> _switchDirectoryEntry(
    ToolboxVeraCryptFat32Entry entry, {
    required int firstCluster,
    required int size,
  }) async {
    final location = entry.location!;
    final bytes = await _readCurrentShortEntry(entry);
    try {
      veracryptWriteLe16(bytes, 26, firstCluster & 0xffff);
      if (fatType == ToolboxVeraCryptFatType.fat32) {
        veracryptWriteLe16(bytes, 20, (firstCluster >> 16) & 0xffff);
      }
      veracryptWriteLe32(bytes, 28, size);
      await veracryptWriteDataAreaBytes(
        offsetInDataArea: location.shortEntryOffset,
        bytes: bytes,
      );
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
    return ToolboxVeraCryptFat32Entry(
      name: entry.name,
      longName: entry.longName,
      isDirectory: false,
      size: size,
      firstCluster: firstCluster,
      attributes: entry.attributes,
      location: entry.location,
    );
  }

  Future<Uint8List> _readCurrentShortEntry(
    ToolboxVeraCryptFat32Entry entry,
  ) async {
    final bytes = await session.readDataAreaBytes(
      offsetInDataArea: entry.location!.shortEntryOffset,
      length: 32,
    );
    if (bytes.length != 32 ||
        bytes[0] == 0xe5 ||
        bytes[11] != entry.attributes ||
        _shortEntryDisplayName(bytes) != entry.name ||
        _readEntryCluster(bytes) != entry.firstCluster ||
        _readLe32(bytes, 28) != entry.size) {
      wipeSensitiveListBestEffort(bytes);
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.entryChanged,
      );
    }
    try {
      await _verifyCurrentLfnSlots(entry, bytes);
    } on Object {
      wipeSensitiveListBestEffort(bytes);
      rethrow;
    }
    return bytes;
  }

  Future<void> _verifyCurrentLfnSlots(
    ToolboxVeraCryptFat32Entry entry,
    Uint8List shortEntry,
  ) async {
    final location = entry.location!;
    if (entry.longName.isEmpty) {
      if (location.slotCount != 1) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.entryChanged,
        );
      }
      return;
    }
    final expected = veracryptFatEncodeLfnSlots(
      VeraCryptFatNamePlan(
        displayName: entry.longName,
        shortNameBytes: Uint8List.fromList(shortEntry.sublist(0, 11)),
        longNameUnits: entry.longName.codeUnits,
      ),
    );
    if (expected.length + 1 != location.slotCount) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.entryChanged,
      );
    }
    for (var index = 0; index < expected.length; index += 1) {
      final current = await session.readDataAreaBytes(
        offsetInDataArea: location.slotOffsets[index],
        length: 32,
      );
      try {
        if (!_equalBytes(current, expected[index])) {
          throw const ToolboxVeraCryptFat32Exception(
            ToolboxVeraCryptFat32ErrorCode.entryChanged,
          );
        }
      } finally {
        wipeSensitiveListBestEffort(current);
      }
    }
  }

  bool _equalBytes(Uint8List left, Uint8List right) {
    if (left.length != right.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < left.length; index += 1) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }

  Future<void> _verifyCurrentShortEntry(
    ToolboxVeraCryptFat32Entry entry,
  ) async {
    final bytes = await _readCurrentShortEntry(entry);
    wipeSensitiveListBestEffort(bytes);
  }

  Future<void> _markDirectoryEntryDeleted(
    ToolboxVeraCryptFat32Entry entry,
  ) async {
    final current = await _readCurrentShortEntry(entry);
    try {
      for (final offset in entry.location!.slotOffsets) {
        if (offset == entry.location!.shortEntryOffset) {
          continue;
        }
        await veracryptWriteDataAreaBytes(
          offsetInDataArea: offset,
          bytes: Uint8List.fromList(const <int>[0xe5]),
        );
      }
      current[0] = 0xe5;
      await veracryptWriteDataAreaBytes(
        offsetInDataArea: entry.location!.shortEntryOffset,
        bytes: current,
      );
    } finally {
      wipeSensitiveListBestEffort(current);
    }
  }

  String _shortEntryDisplayName(Uint8List bytes) {
    String decodePart(int start, int length) {
      var end = start + length;
      while (end > start && bytes[end - 1] == 0x20) {
        end -= 1;
      }
      return String.fromCharCodes(bytes.sublist(start, end));
    }

    var base = decodePart(0, 8);
    var extension = decodePart(8, 3);
    final caseInfo = bytes[12];
    if ((caseInfo & 0x08) != 0) {
      base = base.toLowerCase();
    }
    if ((caseInfo & 0x10) != 0) {
      extension = extension.toLowerCase();
    }
    return extension.isEmpty ? base : '$base.$extension';
  }

  int _readEntryCluster(Uint8List bytes) {
    final low = bytes[26] | (bytes[27] << 8);
    if (fatType != ToolboxVeraCryptFatType.fat32) {
      return low;
    }
    return low | ((bytes[20] | (bytes[21] << 8)) << 16);
  }

  int _readLe32(Uint8List bytes, int offset) {
    return bytes[offset] |
        (bytes[offset + 1] << 8) |
        (bytes[offset + 2] << 16) |
        (bytes[offset + 3] << 24);
  }
}

final class _ReplacementPreparation {
  const _ReplacementPreparation({
    this.renameRequested = false,
    this.replacementPlan,
    this.reservation,
    this.oldShort,
  });

  final bool renameRequested;
  final VeraCryptFatNamePlan? replacementPlan;
  final VeraCryptFatDirectorySlotReservation? reservation;
  final Uint8List? oldShort;
}
