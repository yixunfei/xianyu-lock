import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:meta/meta.dart';

import '../../../../core/security/sensitive_bytes.dart';
import '../service/veracrypt_contracts.dart'
    show ToolboxVeraCryptCancellationToken;
import 'veracrypt_fat32_access.dart';
import 'veracrypt_fat32_directory.dart';
import 'veracrypt_fat32_entries.dart';
import 'veracrypt_fat32_errors.dart';
import 'veracrypt_fat32_types.dart';
import 'veracrypt_fat32_volume_base.dart';
import 'veracrypt_fat_directory_mutation.dart';
import 'veracrypt_fat_management_validation.dart';
import 'veracrypt_fat_mutation_primitives.dart';

@internal
mixin VeraCryptFatManagement
    on
        VeraCryptFat32Access,
        VeraCryptFat32Directory,
        VeraCryptFatMutationPrimitives,
        VeraCryptFatDirectoryMutation,
        VeraCryptFatManagementValidation {
  Future<ToolboxVeraCryptFat32MutationResult> createFile({
    required int parentDirectoryCluster,
    required String name,
    required int size,
    required String expectedSha256,
    required ToolboxVeraCryptFat32ChunkReader readChunk,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) {
    return veracryptSerializeMutation(
      () => _createFile(
        parentDirectoryCluster: parentDirectoryCluster,
        name: name,
        size: size,
        expectedSha256: expectedSha256,
        readChunk: readChunk,
        cancellationToken: cancellationToken,
      ),
    );
  }

  Future<ToolboxVeraCryptFat32MutationResult> _createFile({
    required int parentDirectoryCluster,
    required String name,
    required int size,
    required String expectedSha256,
    required ToolboxVeraCryptFat32ChunkReader readChunk,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    veracryptValidateCreateSize(size);
    final expected = veracryptNormalizeExpectedSha256(expectedSha256);
    await session.veracryptVerifyBackingLength();
    final entries = await listDirectory(
      dirCluster: parentDirectoryCluster,
      cancellationToken: cancellationToken,
    );
    final namePlan = veracryptPlanUniqueName(name, entries.entries);
    final reservation = await veracryptAllocateDirectorySlots(
      parentDirectoryCluster,
      namePlan.slotCount,
      cancellationToken,
    );
    var chain = const <int>[];
    var published = false;
    try {
      chain = await veracryptFindFreeClusters(
        veracryptRequiredClusterCount(size),
        cancellationToken: cancellationToken,
      );
      final digest = await veracryptWriteNewContent(
        chain: chain,
        byteLength: size,
        readChunk: readChunk,
        cancellationToken: cancellationToken,
      );
      _verifyCreateDigest(digest, expected);
      await veracryptLinkClusterChain(
        chain,
        cancellationToken: cancellationToken,
      );
      cancellationToken?.throwIfCancelled();
      final entry = await veracryptPublishEntry(
        slots: reservation.slots,
        namePlan: namePlan,
        firstCluster: chain.isEmpty ? 0 : chain.first,
        size: size,
        attributes: 0x20,
        directoryCluster: parentDirectoryCluster,
      );
      published = true;
      await session.veracryptVerifyBackingLength();
      return _createdResult(entry, size, chain.length, digest);
    } on Object {
      if (!published) {
        await veracryptReleaseChainBestEffort(chain);
        await veracryptRollbackDirectoryReservation(reservation);
      }
      rethrow;
    } finally {
      veracryptInvalidateFatCache();
    }
  }

  void _verifyCreateDigest(String actual, String expected) {
    if (!veracryptConstantTimeStringEquals(actual, expected)) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.sourceChanged,
        'import source digest changed before publication',
      );
    }
  }

  ToolboxVeraCryptFat32MutationResult _createdResult(
    ToolboxVeraCryptFat32Entry entry,
    int size,
    int clusterCount,
    String digest,
  ) => ToolboxVeraCryptFat32MutationResult(
    kind: ToolboxVeraCryptFat32MutationKind.create,
    committed: true,
    bytesWritten: size,
    allocatedClusters: clusterCount,
    releasedClusters: 0,
    sha256: digest,
    entry: entry,
  );

  Future<ToolboxVeraCryptFat32MutationResult> createDirectory({
    required int parentDirectoryCluster,
    required String name,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) {
    return veracryptSerializeMutation(
      () => _createDirectory(parentDirectoryCluster, name, cancellationToken),
    );
  }

  Future<ToolboxVeraCryptFat32MutationResult> _createDirectory(
    int parentCluster,
    String name,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    await session.veracryptVerifyBackingLength();
    final entries = await listDirectory(
      dirCluster: parentCluster,
      cancellationToken: cancellationToken,
    );
    final namePlan = veracryptPlanUniqueName(name, entries.entries);
    final reservation = await veracryptAllocateDirectorySlots(
      parentCluster,
      namePlan.slotCount,
      cancellationToken,
    );
    var chain = const <int>[];
    var published = false;
    try {
      chain = await veracryptFindFreeClusters(
        1,
        cancellationToken: cancellationToken,
      );
      await veracryptInitializeDirectoryCluster(chain.single, parentCluster);
      await veracryptLinkClusterChain(
        chain,
        cancellationToken: cancellationToken,
      );
      cancellationToken?.throwIfCancelled();
      final entry = await veracryptPublishEntry(
        slots: reservation.slots,
        namePlan: namePlan,
        firstCluster: chain.single,
        size: 0,
        attributes: 0x10,
        directoryCluster: parentCluster,
      );
      published = true;
      return _createdResult(entry, 0, 1, _emptyDigest);
    } on Object {
      if (!published) {
        await veracryptReleaseChainBestEffort(chain);
        await veracryptRollbackDirectoryReservation(reservation);
      }
      rethrow;
    } finally {
      veracryptInvalidateFatCache();
    }
  }

  Future<ToolboxVeraCryptFat32MutationResult> renameEntry({
    required ToolboxVeraCryptFat32Entry entry,
    required String newName,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) {
    return veracryptSerializeMutation(
      () => _renameEntry(entry, newName, cancellationToken),
    );
  }

  Future<ToolboxVeraCryptFat32MutationResult> _renameEntry(
    ToolboxVeraCryptFat32Entry entry,
    String newName,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    final location = veracryptRequireMutableLocation(entry);
    await veracryptVerifyEntryUnchanged(entry, cancellationToken);
    final directory = await listDirectory(
      dirCluster: location.directoryCluster,
      cancellationToken: cancellationToken,
    );
    final others = directory.entries.where(
      (candidate) =>
          candidate.location?.shortEntryOffset != location.shortEntryOffset,
    );
    final plan = veracryptPlanUniqueName(newName, others);
    final oldShort = await veracryptReadShortEntry(entry);
    VeraCryptFatDirectorySlotReservation? reservation;
    try {
      reservation = await veracryptAllocateDirectorySlots(
        location.directoryCluster,
        plan.slotCount,
        cancellationToken,
      );
      final renamed = await veracryptPublishEntry(
        slots: reservation.slots,
        namePlan: plan,
        firstCluster: entry.firstCluster,
        size: entry.size,
        attributes: entry.attributes,
        directoryCluster: location.directoryCluster,
        shortEntryTemplate: oldShort,
      );
      final publishedSlots = reservation.slots;
      final obsolete = location.slotOffsets.where(
        (offset) => !publishedSlots.contains(offset),
      );
      final cleaned = await veracryptDeleteSlotsBestEffort(obsolete.toList());
      return _relocatedResult(renamed, !cleaned, isMove: false);
    } on Object {
      if (reservation != null) {
        await veracryptRollbackDirectoryReservation(reservation);
      }
      rethrow;
    } finally {
      wipeSensitiveListBestEffort(oldShort);
    }
  }

  Future<ToolboxVeraCryptFat32MutationResult> moveEntry({
    required ToolboxVeraCryptFat32Entry entry,
    required int targetDirectoryCluster,
    String? newName,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) {
    return veracryptSerializeMutation(
      () => _moveEntry(
        entry,
        targetDirectoryCluster,
        newName ?? entry.displayName,
        cancellationToken,
      ),
    );
  }

  Future<ToolboxVeraCryptFat32MutationResult> _moveEntry(
    ToolboxVeraCryptFat32Entry entry,
    int targetDirectoryCluster,
    String targetName,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    final source = veracryptRequireMutableLocation(entry);
    if (targetDirectoryCluster == source.directoryCluster) {
      return _renameEntry(entry, targetName, cancellationToken);
    }
    await veracryptVerifyEntryUnchanged(entry, cancellationToken);
    final target = await listDirectory(
      dirCluster: targetDirectoryCluster,
      cancellationToken: cancellationToken,
    );
    if (entry.isDirectory) {
      await veracryptRejectMoveIntoOwnTree(
        entry.firstCluster,
        targetDirectoryCluster,
        cancellationToken,
      );
    }
    final plan = veracryptPlanUniqueName(targetName, target.entries);
    final oldShort = await veracryptReadShortEntry(entry);
    VeraCryptFatDirectorySlotReservation? reservation;
    Uint8List? oldParent;
    try {
      if (entry.isDirectory) {
        oldParent = await veracryptReadDirectoryParentEntry(
          entry.firstCluster,
          source.directoryCluster,
        );
      }
      reservation = await veracryptAllocateDirectorySlots(
        targetDirectoryCluster,
        plan.slotCount,
        cancellationToken,
      );
      final moved = await veracryptPublishEntry(
        slots: reservation.slots,
        namePlan: plan,
        firstCluster: entry.firstCluster,
        size: entry.size,
        attributes: entry.attributes,
        directoryCluster: targetDirectoryCluster,
        shortEntryTemplate: oldShort,
      );
      if (oldParent != null) {
        await veracryptUpdateDirectoryParent(
          entry.firstCluster,
          targetDirectoryCluster,
          oldParent,
        );
      }
      final cleaned = await veracryptDeleteSlotsBestEffort(source.slotOffsets);
      return _relocatedResult(moved, !cleaned, isMove: true);
    } on Object {
      if (reservation != null) {
        await veracryptRollbackDirectoryReservation(reservation);
      }
      rethrow;
    } finally {
      wipeSensitiveListBestEffort(oldShort);
      wipeSensitiveListBestEffort(oldParent);
    }
  }

  ToolboxVeraCryptFat32MutationResult _relocatedResult(
    ToolboxVeraCryptFat32Entry entry,
    bool cleanupPending, {
    required bool isMove,
  }) => ToolboxVeraCryptFat32MutationResult(
    kind: isMove
        ? ToolboxVeraCryptFat32MutationKind.move
        : ToolboxVeraCryptFat32MutationKind.rename,
    committed: true,
    bytesWritten: 0,
    allocatedClusters: 0,
    releasedClusters: 0,
    sha256: _emptyDigest,
    entry: entry,
    cleanupPending: cleanupPending,
  );

  Future<ToolboxVeraCryptFat32MutationResult> deleteEmptyDirectory({
    required ToolboxVeraCryptFat32Entry entry,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) {
    return veracryptSerializeMutation(
      () => _deleteEmptyDirectory(entry, cancellationToken),
    );
  }

  Future<ToolboxVeraCryptFat32MutationResult> _deleteEmptyDirectory(
    ToolboxVeraCryptFat32Entry entry,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    if (!entry.isDirectory || entry.firstCluster < 2 || entry.isReadOnly) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.unsupportedMutation,
      );
    }
    veracryptRequireMutableLocation(entry);
    await veracryptVerifyEntryUnchanged(entry, cancellationToken);
    final contents = await listDirectory(
      dirCluster: entry.firstCluster,
      cancellationToken: cancellationToken,
    );
    if (contents.entries.isNotEmpty) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.directoryNotEmpty,
      );
    }
    final chain = await veracryptFollowChain(
      entry.firstCluster,
      budget: VeraCryptFatReadBudget(veracryptMaxFatSectorReadsPerOperation),
      cancellationToken: cancellationToken,
    );
    cancellationToken?.throwIfCancelled();
    await veracryptMarkEntryDeleted(entry);
    final released = await veracryptReleaseChainBestEffort(chain);
    return ToolboxVeraCryptFat32MutationResult(
      kind: ToolboxVeraCryptFat32MutationKind.delete,
      committed: true,
      bytesWritten: 0,
      allocatedClusters: 0,
      releasedClusters: released ? chain.length : 0,
      sha256: _emptyDigest,
      cleanupPending: !released,
    );
  }

  String get _emptyDigest => crypto.sha256.convert(const <int>[]).toString();
}
