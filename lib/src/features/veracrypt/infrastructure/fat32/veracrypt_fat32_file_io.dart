import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:meta/meta.dart';

import '../service/veracrypt_contracts.dart'
    show ToolboxVeraCryptCancellationToken;
import '../service/veracrypt_policy.dart';
import 'veracrypt_fat32_access.dart';
import 'veracrypt_fat32_entries.dart';
import 'veracrypt_fat32_errors.dart';
import 'veracrypt_fat32_volume_base.dart';

class _FatFileReadPlan {
  const _FatFileReadPlan({
    required this.entry,
    required this.normalizedExpectedSha,
    required this.readLength,
    required this.truncated,
    required this.notes,
    required this.extents,
  });

  final ToolboxVeraCryptFat32Entry entry;
  final String? normalizedExpectedSha;
  final int readLength;
  final bool truncated;
  final List<String> notes;
  final List<VeraCryptFat32ReadExtent> extents;
}

@internal
mixin VeraCryptFat32FileIo on VeraCryptFat32Access {
  Future<ToolboxVeraCryptFat32FileResult> readFile({
    required ToolboxVeraCryptFat32Entry entry,
    ToolboxVeraCryptCancellationToken? cancellationToken,
    String? expectedSha256,
  }) async {
    final outputLength = math.min(entry.size, veracryptMaxFat32ReadBytes);
    final output = Uint8List(outputLength);
    var writeOffset = 0;
    try {
      final summary = await readFileChunks(
        entry: entry,
        cancellationToken: cancellationToken,
        expectedSha256: expectedSha256,
        onChunk: (chunk) async {
          output.setRange(writeOffset, writeOffset + chunk.length, chunk);
          writeOffset += chunk.length;
        },
      );
      if (writeOffset != output.length) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.ioFailure,
          'streamed FAT file length mismatch',
        );
      }
      return ToolboxVeraCryptFat32FileResult(
        entry: entry,
        bytes: output,
        notes: summary.notes,
        truncated: summary.truncated,
      );
    } on Object {
      wipeSensitiveListBestEffort(output);
      rethrow;
    }
  }

  /// Streams a bounded FAT file through [onChunk] without materializing the
  /// entire plaintext file. Each chunk is at most
  /// [defaultMaxExtentReadBytes] in production and is best-effort overwritten
  /// after the consumer future completes.
  ///
  /// [expectedSha256], when supplied, binds a second read/export to a prior
  /// preview. The operation also checks the backing container length before
  /// and after reading. These checks catch truncation/appends and same-length
  /// content replacement that changes the exported plaintext digest; they do
  /// not claim to defeat an attacker controlling the OS or file handle.
  /// Consumers must therefore keep output provisional until this future
  /// completes successfully, then atomically promote or otherwise commit it.
  Future<ToolboxVeraCryptFat32FileStreamResult> readFileChunks({
    required ToolboxVeraCryptFat32Entry entry,
    required Future<void> Function(Uint8List chunk) onChunk,
    ToolboxVeraCryptCancellationToken? cancellationToken,
    String? expectedSha256,
  }) async {
    final plan = await _prepareFileRead(
      entry: entry,
      expectedSha256: expectedSha256,
      cancellationToken: cancellationToken,
    );
    if (plan.readLength == 0) {
      return _finishEmptyFileRead(plan, cancellationToken);
    }
    return _streamFileRead(plan, onChunk, cancellationToken);
  }

  Future<_FatFileReadPlan> _prepareFileRead({
    required ToolboxVeraCryptFat32Entry entry,
    required String? expectedSha256,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    veracryptEnsureUsable();
    cancellationToken?.throwIfCancelled();
    if (entry.isDirectory) {
      throw ArgumentError.value(entry.name, 'entry', 'is a directory');
    }
    if (entry.size < 0) {
      throw ArgumentError.value(
        entry.size,
        'entry.size',
        'must be non-negative',
      );
    }
    final normalizedExpectedSha = expectedSha256?.trim().toLowerCase();
    if (normalizedExpectedSha != null &&
        !RegExp(r'^[0-9a-f]{64}$').hasMatch(normalizedExpectedSha)) {
      throw ArgumentError.value(
        expectedSha256,
        'expectedSha256',
        'must be a lowercase or uppercase SHA-256 hex digest',
      );
    }

    await session.veracryptVerifyBackingLength();
    cancellationToken?.throwIfCancelled();
    final maxBytes = veracryptMaxFat32ReadBytes;
    final truncated = entry.size > maxBytes;
    final readLength = truncated ? maxBytes : entry.size;
    final notes = <String>[
      'toolbox.crypto.veracrypt.fs.note.read_only_file',
      if (truncated) 'toolbox.crypto.veracrypt.fs.note.file_truncated',
    ];
    if (readLength == 0) {
      return _FatFileReadPlan(
        entry: entry,
        normalizedExpectedSha: normalizedExpectedSha,
        readLength: 0,
        truncated: false,
        notes: notes,
        extents: const <VeraCryptFat32ReadExtent>[],
      );
    }
    final requiredClusters =
        (readLength + bytesPerCluster - 1) ~/ bytesPerCluster;
    if (requiredClusters > veracryptMaxFat32ClusterChain ||
        requiredClusters > clusterCount) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.fatChainTooLong,
        'declared FAT file exceeds the cluster-chain work budget',
      );
    }
    final chain = await veracryptFollowChain(
      entry.firstCluster,
      maxClusters: requiredClusters,
      returnPartialAtLimit: true,
      budget: VeraCryptFatReadBudget(veracryptMaxFatSectorReadsPerOperation),
      cancellationToken: cancellationToken,
    );
    if (readLength > chain.length * bytesPerCluster) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.ioFailure,
        'file size exceeds its existing cluster chain capacity',
      );
    }
    final extents = veracryptBuildReadExtents(
      chain: chain,
      byteLength: readLength,
    );
    return _FatFileReadPlan(
      entry: entry,
      normalizedExpectedSha: normalizedExpectedSha,
      readLength: readLength,
      truncated: truncated,
      notes: notes,
      extents: extents,
    );
  }

  Future<ToolboxVeraCryptFat32FileStreamResult> _finishEmptyFileRead(
    _FatFileReadPlan plan,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    final digest = crypto.sha256.convert(const <int>[]).toString();
    _validateExpectedFileDigest(digest, plan.normalizedExpectedSha);
    await session.veracryptVerifyBackingLength();
    cancellationToken?.throwIfCancelled();
    return ToolboxVeraCryptFat32FileStreamResult(
      entry: plan.entry,
      bytesRead: 0,
      sha256: digest,
      notes: plan.notes,
      truncated: false,
    );
  }

  Future<ToolboxVeraCryptFat32FileStreamResult> _streamFileRead(
    _FatFileReadPlan plan,
    Future<void> Function(Uint8List chunk) onChunk,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    final digestSink = VeraCryptFatDigestSink();
    final digestInput = crypto.sha256.startChunkedConversion(digestSink);
    var bytesRead = 0;
    var digestClosed = false;
    try {
      for (final extent in plan.extents) {
        cancellationToken?.throwIfCancelled();
        final chunk = await veracryptReadExtent(
          extent,
          cancellationToken: cancellationToken,
        );
        try {
          digestInput.add(chunk);
          await onChunk(chunk);
          cancellationToken?.throwIfCancelled();
          bytesRead += chunk.length;
        } finally {
          wipeSensitiveListBestEffort(chunk);
        }
      }
      if (bytesRead != plan.readLength) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.ioFailure,
          'streamed FAT file length mismatch',
        );
      }
      digestInput.close();
      digestClosed = true;
      await session.veracryptVerifyBackingLength();
      cancellationToken?.throwIfCancelled();
      final digest = digestSink.digest.toString();
      _validateExpectedFileDigest(digest, plan.normalizedExpectedSha);
      return ToolboxVeraCryptFat32FileStreamResult(
        entry: plan.entry,
        bytesRead: bytesRead,
        sha256: digest,
        notes: plan.notes,
        truncated: plan.truncated,
      );
    } finally {
      if (!digestClosed) {
        digestInput.close();
      }
    }
  }

  void _validateExpectedFileDigest(String actual, String? expected) {
    if (expected != null && actual != expected) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.ioFailure,
        'FAT file changed since preview',
      );
    }
  }

  /// Overwrites the existing content of [entry] without changing FAT metadata.
  ///
  /// This is a test-only primitive used to verify bounded write correctness.
  /// Production UI opens read-only sessions and cannot reach this path.
  ///
  /// This is intentionally narrower than full FAT32 write support: the target
  /// must be a regular file, [bytes.length] must exactly match [entry.size],
  /// and the existing cluster chain must already have enough capacity. The
  /// method does not create directory entries, allocate clusters, free clusters,
  /// update FSInfo, or change timestamps.
  Future<ToolboxVeraCryptFat32FileWriteResult> overwriteFileSameSize({
    required ToolboxVeraCryptFat32Entry entry,
    required Uint8List bytes,
  }) => veracryptSerializeMutation(
    () => _overwriteFileSameSize(entry: entry, bytes: bytes),
  );

  Future<ToolboxVeraCryptFat32FileWriteResult> _overwriteFileSameSize({
    required ToolboxVeraCryptFat32Entry entry,
    required Uint8List bytes,
  }) async {
    if (entry.isDirectory) {
      throw ArgumentError.value(entry.name, 'entry', 'is a directory');
    }
    if (bytes.length != entry.size) {
      throw ArgumentError.value(
        bytes.length,
        'bytes.length',
        'must equal the existing FAT32 file size',
      );
    }
    if (bytes.isEmpty) {
      return ToolboxVeraCryptFat32FileWriteResult(
        entry: entry,
        bytesWritten: 0,
        clustersTouched: 0,
      );
    }
    final requiredClusters =
        (bytes.length + bytesPerCluster - 1) ~/ bytesPerCluster;
    if (requiredClusters > veracryptMaxFat32ClusterChain) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.fatChainTooLong,
      );
    }
    final chain = await veracryptFollowChain(
      entry.firstCluster,
      maxClusters: requiredClusters,
      returnPartialAtLimit: true,
      budget: VeraCryptFatReadBudget(veracryptMaxFatSectorReadsPerOperation),
    );
    final capacity = chain.length * bytesPerCluster;
    if (bytes.length > capacity) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.ioFailure,
        'file size exceeds its existing cluster chain capacity',
      );
    }

    var readOffset = 0;
    var clustersTouched = 0;
    for (final cluster in chain) {
      if (readOffset >= bytes.length) {
        break;
      }
      final copyLength = math.min(bytesPerCluster, bytes.length - readOffset);
      final offset = clusterToDataAreaOffset(cluster);
      await veracryptWriteDataAreaBytes(
        offsetInDataArea: offset,
        bytes: Uint8List.sublistView(
          bytes,
          readOffset,
          readOffset + copyLength,
        ),
      );
      readOffset += copyLength;
      clustersTouched += 1;
    }
    return ToolboxVeraCryptFat32FileWriteResult(
      entry: entry,
      bytesWritten: readOffset,
      clustersTouched: clustersTouched,
    );
  }
}
