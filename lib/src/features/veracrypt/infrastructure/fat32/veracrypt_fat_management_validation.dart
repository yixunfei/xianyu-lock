import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../../../../core/security/sensitive_bytes.dart';
import '../service/veracrypt_contracts.dart'
    show ToolboxVeraCryptCancellationToken;
import '../service/veracrypt_policy.dart';
import 'veracrypt_fat32_access.dart';
import 'veracrypt_fat32_directory.dart';
import 'veracrypt_fat32_entries.dart';
import 'veracrypt_fat32_errors.dart';
import 'veracrypt_fat32_types.dart';
import 'veracrypt_fat_mutation_primitives.dart';
import 'veracrypt_fat_name.dart';
import 'veracrypt_fat_integrity.dart';

@internal
mixin VeraCryptFatManagementValidation
    on
        VeraCryptFat32Access,
        VeraCryptFat32Directory,
        VeraCryptFatMutationPrimitives,
        VeraCryptFatIntegrity {
  void veracryptValidateCreateSize(int size) {
    if (!session.isWritable) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.readOnly,
      );
    }
    if (size < 0 || size > veracryptMaxFat32ReadBytes) {
      throw ArgumentError.value(size, 'size');
    }
    if (veracryptRequiredClusterCount(size) > clusterCount) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.insufficientSpace,
      );
    }
  }

  String veracryptNormalizeExpectedSha256(String value) {
    final normalized = value.trim().toLowerCase();
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(normalized)) {
      throw ArgumentError.value(value, 'expectedSha256');
    }
    return normalized;
  }

  bool veracryptConstantTimeStringEquals(String left, String right) {
    var difference = left.length ^ right.length;
    final length = left.length > right.length ? left.length : right.length;
    for (var index = 0; index < length; index += 1) {
      final leftUnit = index < left.length ? left.codeUnitAt(index) : 0;
      final rightUnit = index < right.length ? right.codeUnitAt(index) : 0;
      difference |= leftUnit ^ rightUnit;
    }
    return difference == 0;
  }

  VeraCryptFatNamePlan veracryptPlanUniqueName(
    String name,
    Iterable<ToolboxVeraCryptFat32Entry> entries,
  ) {
    final folded = name.toUpperCase();
    if (entries.any(
      (entry) =>
          entry.displayName.toUpperCase() == folded ||
          entry.name.toUpperCase() == folded,
    )) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.nameConflict,
      );
    }
    return VeraCryptFatNamePlanner().plan(
      requestedName: name,
      occupiedShortNames: entries
          .expand(
            (entry) => [
              entry.name.toUpperCase(),
              entry.displayName.toUpperCase(),
            ],
          )
          .toSet(),
    );
  }

  /// Plans a replacement name against [siblings] (which must exclude the
  /// entry being replaced). Display-name collisions are resolved with a
  /// " (n)" suffix instead of failing, while short-name collisions fall back
  /// to the planner's "~n" aliases.
  VeraCryptFatNamePlan veracryptPlanReplacementName(
    String requested,
    Iterable<ToolboxVeraCryptFat32Entry> siblings,
  ) {
    final occupiedFoldedNames = siblings
        .expand(
          (entry) => [
            entry.name.toUpperCase(),
            entry.displayName.toUpperCase(),
          ],
        )
        .toSet();
    final displayName = occupiedFoldedNames.contains(requested.toUpperCase())
        ? veracryptAllocateUniqueDisplayName(requested, occupiedFoldedNames)
        : requested;
    return VeraCryptFatNamePlanner().plan(
      requestedName: displayName,
      occupiedShortNames: occupiedFoldedNames,
    );
  }

  ToolboxVeraCryptFat32EntryLocation veracryptRequireMutableLocation(
    ToolboxVeraCryptFat32Entry entry,
  ) {
    if (entry.isReadOnly || entry.location == null) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.entryLocationUnavailable,
      );
    }
    return entry.location!;
  }

  Future<void> veracryptVerifyEntryUnchanged(
    ToolboxVeraCryptFat32Entry entry,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    final location = veracryptRequireMutableLocation(entry);
    final current = await listDirectory(
      dirCluster: location.directoryCluster,
      cancellationToken: cancellationToken,
    );
    final matches = current.entries.where(
      (candidate) =>
          candidate.location?.shortEntryOffset == location.shortEntryOffset,
    );
    if (matches.length != 1 || !_entryStateMatches(matches.single, entry)) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.entryChanged,
      );
    }
  }

  bool _entryStateMatches(
    ToolboxVeraCryptFat32Entry current,
    ToolboxVeraCryptFat32Entry expected,
  ) {
    return current.displayName == expected.displayName &&
        current.firstCluster == expected.firstCluster &&
        current.size == expected.size &&
        current.attributes == expected.attributes &&
        current.location!.slotOffsets.length ==
            expected.location!.slotOffsets.length;
  }

  Future<Uint8List> veracryptReadShortEntry(
    ToolboxVeraCryptFat32Entry entry,
  ) async {
    final bytes = await session.readDataAreaBytes(
      offsetInDataArea: entry.location!.shortEntryOffset,
      length: 32,
    );
    if (bytes.length != 32 || bytes[0] == 0xe5 || bytes[0] == 0) {
      wipeSensitiveListBestEffort(bytes);
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.entryChanged,
      );
    }
    return bytes;
  }

  Future<void> veracryptRejectMoveIntoOwnTree(
    int sourceDirectoryCluster,
    int targetDirectoryCluster,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    var current = targetDirectoryCluster;
    final visited = <int>{};
    while (true) {
      cancellationToken?.throwIfCancelled();
      if (current == sourceDirectoryCluster) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.invalidMove,
          'cannot move a directory into itself or its descendant',
        );
      }
      if (current == rootCluster) return;
      if (current < 2 || !visited.add(current)) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.invalidMove,
          'invalid target-directory ancestry',
        );
      }
      final parent = veracryptVerifiedParents[current];
      if (parent == null) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.invalidMove,
        );
      }
      current = parent;
    }
  }

  Future<Uint8List> veracryptReadDirectoryParentEntry(
    int directoryCluster,
    int? expectedParentCluster,
  ) async {
    final bytes = await session.readDataAreaBytes(
      offsetInDataArea: clusterToDataAreaOffset(directoryCluster) + 32,
      length: 32,
    );
    final validName =
        bytes.length == 32 &&
        bytes[0] == 0x2e &&
        bytes[1] == 0x2e &&
        bytes.sublist(2, 11).every((byte) => byte == 0x20);
    final parent = bytes.length == 32 ? _directoryEntryCluster(bytes) : -1;
    if (!validName ||
        (bytes[11] & 0x10) == 0 ||
        (expectedParentCluster != null &&
            parent != expectedParentCluster &&
            !(expectedParentCluster == rootCluster && parent == 0))) {
      wipeSensitiveListBestEffort(bytes);
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.entryChanged,
        'directory parent entry changed',
      );
    }
    return bytes;
  }

  int _directoryEntryCluster(Uint8List bytes) {
    final low = bytes[26] | (bytes[27] << 8);
    if (fatType != ToolboxVeraCryptFatType.fat32) return low;
    return low | ((bytes[20] | (bytes[21] << 8)) << 16);
  }

  Future<void> veracryptUpdateDirectoryParent(
    int directoryCluster,
    int targetParentCluster,
    Uint8List original,
  ) async {
    final updated = Uint8List.fromList(original);
    final encodedParent = targetParentCluster == rootCluster
        ? 0
        : targetParentCluster;
    veracryptWriteLe16(updated, 26, encodedParent & 0xffff);
    if (fatType == ToolboxVeraCryptFatType.fat32) {
      veracryptWriteLe16(updated, 20, encodedParent >> 16);
    }
    final offset = clusterToDataAreaOffset(directoryCluster) + 32;
    try {
      await veracryptWriteDataAreaBytes(
        offsetInDataArea: offset,
        bytes: updated,
      );
    } on Object {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.commitIndeterminate,
        'directory parent update is indeterminate',
      );
    } finally {
      wipeSensitiveListBestEffort(updated);
    }
  }
}
