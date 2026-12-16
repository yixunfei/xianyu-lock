import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:meta/meta.dart';

import '../../../../core/security/sensitive_bytes.dart';
import '../service/veracrypt_contracts.dart'
    show ToolboxVeraCryptCancellationToken;
import '../service/veracrypt_policy.dart';
import 'veracrypt_fat32_access.dart';
import 'veracrypt_fat32_errors.dart';
import 'veracrypt_fat32_types.dart';
import 'veracrypt_fat32_volume_base.dart';

@internal
mixin VeraCryptFatMutationPrimitives on VeraCryptFat32Access {
  int veracryptRequiredClusterCount(int byteLength) {
    if (byteLength == 0) {
      return 0;
    }
    return (byteLength + bytesPerCluster - 1) ~/ bytesPerCluster;
  }

  Future<List<int>> veracryptFindFreeClusters(
    int count, {
    ToolboxVeraCryptCancellationToken? cancellationToken,
    Set<int> excluded = const <int>{},
  }) async {
    if (count == 0) {
      return const <int>[];
    }
    if (count > veracryptMaxFat32ClusterChain) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.fatChainTooLong,
      );
    }
    final found = <int>[];
    final budget = VeraCryptFatReadBudget(
      veracryptMaxFatSectorReadsPerOperation,
    );
    for (var cluster = 2; cluster < clusterCount + 2; cluster += 1) {
      cancellationToken?.throwIfCancelled();
      if (excluded.contains(cluster)) {
        continue;
      }
      final value = await veracryptFatEntry(
        cluster,
        budget: budget,
        cancellationToken: cancellationToken,
      );
      if (value == 0) {
        found.add(cluster);
        if (found.length == count) {
          return found;
        }
      }
    }
    throw const ToolboxVeraCryptFat32Exception(
      ToolboxVeraCryptFat32ErrorCode.insufficientSpace,
    );
  }

  Future<String> veracryptWriteNewContent({
    required List<int> chain,
    required int byteLength,
    required ToolboxVeraCryptFat32ChunkReader readChunk,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    final digestSink = VeraCryptFatDigestSink();
    final digestInput = crypto.sha256.startChunkedConversion(digestSink);
    var offset = 0;
    var digestClosed = false;
    try {
      for (final cluster in chain) {
        cancellationToken?.throwIfCancelled();
        final readLength = math.min(bytesPerCluster, byteLength - offset);
        final owned = await readChunk(offset, readLength);
        if (owned.length != readLength) {
          wipeSensitiveListBestEffort(owned);
          throw const ToolboxVeraCryptFat32Exception(
            ToolboxVeraCryptFat32ErrorCode.ioFailure,
            'mutation source returned a short chunk',
          );
        }
        await _writeOwnedCluster(cluster, owned, digestInput);
        offset += readLength;
      }
      if (offset != byteLength) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.ioFailure,
          'mutation source length mismatch',
        );
      }
      digestInput.close();
      digestClosed = true;
      return digestSink.digest.toString();
    } finally {
      if (!digestClosed) {
        digestInput.close();
      }
    }
  }

  Future<void> _writeOwnedCluster(
    int cluster,
    Uint8List owned,
    ByteConversionSink digestInput,
  ) async {
    final clusterBytes = Uint8List(bytesPerCluster);
    try {
      clusterBytes.setRange(0, owned.length, owned);
      digestInput.add(owned);
      await veracryptWriteDataAreaBytes(
        offsetInDataArea: clusterToDataAreaOffset(cluster),
        bytes: clusterBytes,
      );
    } finally {
      wipeSensitiveListBestEffort(owned);
      wipeSensitiveListBestEffort(clusterBytes);
    }
  }

  Future<void> veracryptLinkClusterChain(
    List<int> chain, {
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    for (var index = 0; index < chain.length; index += 1) {
      cancellationToken?.throwIfCancelled();
      final next = index == chain.length - 1
          ? fatType.entryMask
          : chain[index + 1];
      await veracryptWriteFatEntryMirrored(chain[index], next);
    }
  }

  Future<bool> veracryptReleaseChainBestEffort(List<int> chain) async {
    try {
      for (final cluster in chain) {
        await veracryptWriteFatEntryMirrored(cluster, 0);
      }
      return true;
    } on Object {
      return false;
    }
  }

  Future<void> veracryptWriteFatEntryMirrored(int cluster, int value) async {
    final entryOffset = switch (fatType) {
      ToolboxVeraCryptFatType.fat12 => cluster + (cluster ~/ 2),
      ToolboxVeraCryptFatType.fat16 => cluster * 2,
      ToolboxVeraCryptFatType.fat32 => cluster * 4,
    };
    final byteLength = fatType == ToolboxVeraCryptFatType.fat32 ? 4 : 2;
    var copiesWritten = 0;
    try {
      for (var fatIndex = 0; fatIndex < numFats; fatIndex += 1) {
        final offset =
            fat0Offset +
            fatIndex * sectorsPerFat * bytesPerSector +
            entryOffset;
        await _patchMirroredFatEntry(
          offset: offset,
          byteLength: byteLength,
          cluster: cluster,
          value: value,
        );
        copiesWritten++;
      }
    } on Object {
      // A later read can fail after the first FAT copy was already changed.
      // Compensating writes would then risk recycling a published chain.
      if (copiesWritten > 0) veracryptMarkWriteIndeterminate();
      rethrow;
    }
    veracryptInvalidateFatCache();
  }

  Future<void> _patchMirroredFatEntry({
    required int offset,
    required int byteLength,
    required int cluster,
    required int value,
  }) async {
    final current = await session.readDataAreaBytes(
      offsetInDataArea: offset,
      length: byteLength,
    );
    if (current.length != byteLength) {
      wipeSensitiveListBestEffort(current);
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.ioFailure,
        'short mirrored FAT entry read',
      );
    }
    try {
      veracryptPatchFatEntryBytes(current, cluster: cluster, value: value);
      await veracryptWriteDataAreaBytes(
        offsetInDataArea: offset,
        bytes: current,
      );
    } finally {
      wipeSensitiveListBestEffort(current);
    }
  }

  void veracryptPatchFatEntryBytes(
    Uint8List bytes, {
    required int cluster,
    required int value,
  }) {
    final masked = value & fatType.entryMask;
    switch (fatType) {
      case ToolboxVeraCryptFatType.fat12:
        final existing = bytes[0] | (bytes[1] << 8);
        final patched = cluster.isEven
            ? (existing & 0xf000) | masked
            : (existing & 0x000f) | (masked << 4);
        bytes[0] = patched & 0xff;
        bytes[1] = (patched >> 8) & 0xff;
      case ToolboxVeraCryptFatType.fat16:
        bytes[0] = masked & 0xff;
        bytes[1] = (masked >> 8) & 0xff;
      case ToolboxVeraCryptFatType.fat32:
        final reserved = bytes[3] & 0xf0;
        bytes[0] = masked & 0xff;
        bytes[1] = (masked >> 8) & 0xff;
        bytes[2] = (masked >> 16) & 0xff;
        bytes[3] = reserved | ((masked >> 24) & 0x0f);
    }
  }

  void veracryptWriteLe16(Uint8List bytes, int offset, int value) {
    bytes[offset] = value & 0xff;
    bytes[offset + 1] = (value >> 8) & 0xff;
  }

  void veracryptWriteLe32(Uint8List bytes, int offset, int value) {
    bytes[offset] = value & 0xff;
    bytes[offset + 1] = (value >> 8) & 0xff;
    bytes[offset + 2] = (value >> 16) & 0xff;
    bytes[offset + 3] = (value >> 24) & 0xff;
  }
}
