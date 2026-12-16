import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';

import '../../../core/security/sensitive_bytes.dart';
import '../application/media_reveal_budget.dart';
import '../domain/steganography_limits.dart';
import '../domain/steganography_models.dart';
import 'iso_bmff_carrier.dart';
import 'iso_bmff_file_dense_engine.dart';
import 'iso_bmff_file_parser.dart';
import 'iso_bmff_lsb_engine.dart';
import 'media_lsb_protocol.dart';
import 'steganography_binary_codec.dart';

final class SteganographyIsoBmffFileStealthSelection {
  const SteganographyIsoBmffFileStealthSelection({
    required this.region,
    required this.capacityBytes,
    required this.coverCapacityBytes,
    required this.hiddenCapacityBytes,
  });

  final SteganographyIsoBmffFreeRegion region;
  final int capacityBytes;
  final int coverCapacityBytes;
  final int hiddenCapacityBytes;
}

final class SteganographyIsoBmffFileStealthReadResult {
  const SteganographyIsoBmffFileStealthReadResult({
    required this.block,
    required this.slot,
    required this.region,
    required this.policyPositions,
    required this.headerPositions,
    required this.payloadPositions,
  });

  final Uint8List block;
  final int? slot;
  final SteganographyIsoBmffFreeRegion region;
  final List<int> policyPositions;
  final Iterable<int> headerPositions;
  final Iterable<int> payloadPositions;
}

final class SteganographyIsoBmffFileLsbEngine {
  const SteganographyIsoBmffFileLsbEngine({
    required this.lsb,
    this.fileDense = const SteganographyIsoBmffFileDenseEngine(),
  });

  static const int _ioChunkBytes = 1024 * 1024;
  static const int maximumRegionBytes = SteganographyLimits.maxTailCarrierBytes;

  final SteganographyIsoBmffLsbEngine lsb;
  final SteganographyIsoBmffFileDenseEngine fileDense;

  SteganographyIsoBmffFileStealthSelection? select(
    SteganographyIsoBmffFileCarrier carrier, {
    required SteganographyMediaLsbProtocol protocol,
  }) {
    final reservedDenseRegion = fileDense.terminalDenseRegion(carrier);
    final regions = carrier.boxes
        .where(
          (box) =>
              box.type == 'free' &&
              box.offset != reservedDenseRegion?.offset &&
              box.dataLength >= lsb.minimumFreeBoxDataBytes,
        )
        .map(_boundedRegion)
        .toList(growable: false);
    if (regions.isEmpty) return null;
    regions.sort((left, right) {
      final capacity = lsb
          .blockCapacity(right)
          .compareTo(lsb.blockCapacity(left));
      return capacity != 0 ? capacity : left.offset.compareTo(right.offset);
    });
    final region = regions.first;
    final policy = lsb
        .policyPositionsForRegion(
          region,
          roundMaterialFactory: protocol.publicPolicyRoundMaterial,
        )
        .toList(growable: false);
    return SteganographyIsoBmffFileStealthSelection(
      region: region,
      capacityBytes: lsb.blockCapacity(region),
      coverCapacityBytes: lsb.slotCapacity(region, 1, policyPositions: policy),
      hiddenCapacityBytes: lsb.slotCapacity(region, 0, policyPositions: policy),
    );
  }

  Future<Uint8List> readLocatorHeader({
    required SteganographyIsoBmffFileCarrier carrier,
    required SteganographyIsoBmffFreeRegion region,
    required int byteCount,
    required SteganographyMediaLsbProtocol protocol,
    void Function()? checkpoint,
  }) async {
    final positions = lsb.policyPositionsForRegion(
      region,
      roundMaterialFactory: protocol.publicPolicyRoundMaterial,
    );
    final handle = await carrier.source.file.open(mode: FileMode.read);
    try {
      return await _readBitsAtRelativePositions(
        handle,
        region,
        byteCount,
        positions,
        checkpoint,
      );
    } finally {
      await handle.close();
    }
  }

  Future<SteganographyIsoBmffFileEmbedResult> embedSingle({
    required SteganographyIsoBmffFileCarrier carrier,
    required File target,
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List block,
    required Uint8List locatorHeader,
    required CryptoNativeKeyHandle locatorSecret,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
    required String outputExtension,
    void Function()? checkpoint,
  }) {
    final selection = _requireSelection(carrier, protocol);
    _requireCapacity(block.length, selection.capacityBytes);
    return _writeTransaction(
      carrier: carrier,
      target: target,
      region: selection.region,
      payloadBytes: block.length,
      capacityBytes: selection.capacityBytes,
      outputExtension: outputExtension,
      carrierDetail:
          '${carrier.displayLabel} ${mediaKind.name} existing free-space LSB capacity',
      checkpoint: checkpoint,
      patch: (bytes, digest, localRegion, policy) {
        lsb.writeBlockWithPolicyReservation(
          carrierBytes: bytes,
          region: localRegion,
          block: block,
          mediaKind: mediaKind,
          carrierDigest: digest,
          locatorSecret: locatorSecret,
          slot: null,
          policyPositions: policy,
          locatorAlgorithm: locatorAlgorithm,
          protocol: protocol,
        );
        lsb.writeBytesAtOffsets(bytes, locatorHeader, policy);
      },
      protocol: protocol,
    );
  }

  Future<SteganographyIsoBmffFileEmbedResult> embedDual({
    required SteganographyIsoBmffFileCarrier carrier,
    required File target,
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List coverBlock,
    required Uint8List hiddenBlock,
    required Uint8List locatorHeader,
    required CryptoNativeKeyHandle coverLocatorSecret,
    required CryptoNativeKeyHandle hiddenLocatorSecret,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
    required String outputExtension,
    void Function()? checkpoint,
  }) {
    final selection = _requireSelection(carrier, protocol);
    _requireCapacity(coverBlock.length, selection.coverCapacityBytes);
    _requireCapacity(hiddenBlock.length, selection.hiddenCapacityBytes);
    return _writeTransaction(
      carrier: carrier,
      target: target,
      region: selection.region,
      payloadBytes: coverBlock.length + hiddenBlock.length,
      capacityBytes:
          selection.coverCapacityBytes + selection.hiddenCapacityBytes,
      outputExtension: outputExtension,
      carrierDetail:
          '${carrier.displayLabel} ${mediaKind.name} dual existing free-space LSB capacity',
      checkpoint: checkpoint,
      patch: (bytes, digest, localRegion, policy) {
        _writeSlot(
          bytes: bytes,
          region: localRegion,
          block: hiddenBlock,
          mediaKind: mediaKind,
          digest: digest,
          locatorSecret: hiddenLocatorSecret,
          slot: 0,
          policy: policy,
          locatorAlgorithm: locatorAlgorithm,
          protocol: protocol,
        );
        _writeSlot(
          bytes: bytes,
          region: localRegion,
          block: coverBlock,
          mediaKind: mediaKind,
          digest: digest,
          locatorSecret: coverLocatorSecret,
          slot: 1,
          policy: policy,
          locatorAlgorithm: locatorAlgorithm,
          protocol: protocol,
        );
        lsb.writeBytesAtOffsets(bytes, locatorHeader, policy);
      },
      protocol: protocol,
    );
  }

  Future<SteganographyIsoBmffFileStealthReadResult> readBlock({
    required SteganographyIsoBmffFileCarrier carrier,
    required ToolboxSteganographyMediaKind mediaKind,
    required SteganographyIsoBmffFreeRegion region,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
    void Function()? checkpoint,
  }) {
    return readFirstBlock(
      carrier: carrier,
      mediaKind: mediaKind,
      region: region,
      locatorSecret: locatorSecret,
      slots: <int?>[slot],
      locatorAlgorithm: locatorAlgorithm,
      protocol: protocol,
      checkpoint: checkpoint,
    );
  }

  Future<SteganographyIsoBmffFileStealthReadResult> readFirstBlock({
    required SteganographyIsoBmffFileCarrier carrier,
    required ToolboxSteganographyMediaKind mediaKind,
    required SteganographyIsoBmffFreeRegion region,
    required CryptoNativeKeyHandle locatorSecret,
    required List<int?> slots,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
    void Function()? checkpoint,
  }) async {
    final material = await _readRegionAndDigest(
      carrier.source.file,
      carrier.source.length,
      region,
      checkpoint,
    );
    try {
      final policy = lsb
          .policyPositionsForRegion(
            region,
            roundMaterialFactory: protocol.publicPolicyRoundMaterial,
          )
          .toList(growable: false);
      final localRegion = _localRegion(region);
      final budget = SteganographyMediaRevealBudget(
        region.dataLength,
        mediaKind: mediaKind,
      );
      final errors = <ToolboxSteganographyException>[];
      for (final slot in slots) {
        try {
          final result = lsb.readBlockWithPolicyReservation(
            carrierBytes: material.bytes,
            region: localRegion,
            mediaKind: mediaKind,
            locatorSecret: locatorSecret,
            slot: slot,
            policyPositions: policy,
            policyOffsets: policy,
            carrierDigest: material.digest,
            revealBudget: budget,
            locatorAlgorithm: locatorAlgorithm,
            protocol: protocol,
          );
          return SteganographyIsoBmffFileStealthReadResult(
            block: result.block,
            slot: slot,
            region: region,
            policyPositions: policy,
            headerPositions: result.headerOffsets,
            payloadPositions: result.payloadOffsets,
          );
        } on ToolboxSteganographyException catch (error) {
          errors.add(error);
        }
      }
      throw errors.lastOrNull ?? _invalidStealth();
    } finally {
      material.wipe();
    }
  }

  Future<File> sanitizeTo({
    required SteganographyIsoBmffFileCarrier carrier,
    required File target,
    required SteganographyIsoBmffFileStealthReadResult read,
    required Uint8List Function(int length) randomBytes,
    void Function()? checkpoint,
  }) {
    return _copyAndPatch(
      source: carrier.source.file,
      sourceLength: carrier.source.length,
      target: target,
      region: read.region,
      checkpoint: checkpoint,
      patch: (_, bytes) {
        lsb.clearOffsets(
          bytes,
          read.payloadPositions,
          read.block.length,
          randomBytes: randomBytes,
        );
        lsb.clearOffsets(
          bytes,
          read.headerPositions,
          lsb.payloadHeaderLength,
          randomBytes: randomBytes,
        );
        lsb.clearOffsets(
          bytes,
          read.policyPositions,
          lsb.policyHeaderLength,
          randomBytes: randomBytes,
        );
      },
    );
  }
}

extension _StealthFileOperations on SteganographyIsoBmffFileLsbEngine {
  void _writeSlot({
    required Uint8List bytes,
    required SteganographyIsoBmffFreeRegion region,
    required Uint8List block,
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List digest,
    required CryptoNativeKeyHandle locatorSecret,
    required int slot,
    required List<int> policy,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
  }) {
    lsb.writeBlockWithPolicyReservation(
      carrierBytes: bytes,
      region: region,
      block: block,
      mediaKind: mediaKind,
      carrierDigest: digest,
      locatorSecret: locatorSecret,
      slot: slot,
      policyPositions: policy,
      locatorAlgorithm: locatorAlgorithm,
      protocol: protocol,
    );
  }

  Future<SteganographyIsoBmffFileEmbedResult> _writeTransaction({
    required SteganographyIsoBmffFileCarrier carrier,
    required File target,
    required SteganographyIsoBmffFreeRegion region,
    required int payloadBytes,
    required int capacityBytes,
    required String outputExtension,
    required String carrierDetail,
    required void Function(
      Uint8List bytes,
      Uint8List digest,
      SteganographyIsoBmffFreeRegion localRegion,
      List<int> policy,
    )
    patch,
    required SteganographyMediaLsbProtocol protocol,
    void Function()? checkpoint,
  }) async {
    final output = await _copyAndPatchWithDigest(
      carrier: carrier,
      target: target,
      region: region,
      protocol: protocol,
      patch: patch,
      retainLease: true,
      checkpoint: checkpoint,
    );
    final fingerprint = await fileDense.fingerprint(
      output,
      carrier.source.length,
      checkpoint,
    );
    return SteganographyIsoBmffFileEmbedResult(
      file: output,
      sourceBytes: carrier.source.length,
      outputBytes: carrier.source.length,
      payloadBytes: payloadBytes,
      capacityBytes: capacityBytes,
      outputExtension: outputExtension,
      fingerprint: fingerprint,
      carrierDetail: carrierDetail,
    );
  }

  Future<File> _copyAndPatchWithDigest({
    required SteganographyIsoBmffFileCarrier carrier,
    required File target,
    required SteganographyIsoBmffFreeRegion region,
    required SteganographyMediaLsbProtocol protocol,
    required void Function(
      Uint8List bytes,
      Uint8List digest,
      SteganographyIsoBmffFreeRegion localRegion,
      List<int> policy,
    )
    patch,
    bool retainLease = false,
    void Function()? checkpoint,
  }) async {
    return _copyAndPatch(
      source: carrier.source.file,
      sourceLength: carrier.source.length,
      target: target,
      region: region,
      checkpoint: checkpoint,
      patch: (pending, bytes) async {
        final digest = await _carrierDigest(
          file: pending,
          carrierLength: carrier.source.length,
          region: region,
          checkpoint: checkpoint,
        );
        try {
          final policy = lsb
              .policyPositionsForRegion(
                region,
                roundMaterialFactory: protocol.publicPolicyRoundMaterial,
              )
              .toList(growable: false);
          patch(bytes, digest, _localRegion(region), policy);
        } finally {
          wipeSensitiveListBestEffort(digest);
        }
      },
      retainLease: retainLease,
    );
  }

  Future<File> _copyAndPatch({
    required File source,
    required int sourceLength,
    required File target,
    required SteganographyIsoBmffFreeRegion region,
    required FutureOr<void> Function(File pending, Uint8List bytes) patch,
    bool retainLease = false,
    void Function()? checkpoint,
  }) async {
    final pending = await _createPendingSibling(target);
    var committed = false;
    try {
      await _copyFile(source, pending, sourceLength, checkpoint);
      final bytes = await _readRegion(pending, region, checkpoint);
      try {
        await patch(pending, bytes);
        await _writeRegion(pending, region, bytes);
      } finally {
        wipeSensitiveListBestEffort(bytes);
      }
      await _validatePending(pending, sourceLength);
      final result = retainLease
          ? pending
          : await pending.rename(target.absolute.path);
      committed = true;
      return result;
    } finally {
      if (!committed) await _deleteLeafBestEffort(pending);
    }
  }

  Future<Uint8List> _carrierDigest({
    required File file,
    required int carrierLength,
    required SteganographyIsoBmffFreeRegion region,
    void Function()? checkpoint,
  }) async {
    final material = await _readRegionAndDigest(
      file,
      carrierLength,
      region,
      checkpoint,
    );
    try {
      return Uint8List.fromList(material.digest);
    } finally {
      material.wipe();
    }
  }

  Future<_StealthMaterial> _readRegionAndDigest(
    File file,
    int carrierLength,
    SteganographyIsoBmffFreeRegion region,
    void Function()? checkpoint,
  ) async {
    final bytes = Uint8List(region.dataLength);
    final sink = _DigestSink();
    final input = sha256.startChunkedConversion(sink);
    input.add(<int>[
      ...utf8.encode('cipher_vault_stego_mp4_free_digest_v1'),
      0,
      ...encodeUint64BigEndian(carrierLength),
      ...encodeUint64BigEndian(region.offset),
      ...encodeUint64BigEndian(region.dataOffset),
      ...encodeUint64BigEndian(region.dataLength),
      0,
    ]);
    final handle = await file.open(mode: FileMode.read);
    try {
      var offset = 0;
      while (offset < carrierLength) {
        checkpoint?.call();
        final chunk = await handle.read(
          math.min(
            SteganographyIsoBmffFileLsbEngine._ioChunkBytes,
            carrierLength - offset,
          ),
        );
        if (chunk.isEmpty) throw _invalidStealth();
        _captureAndMask(chunk, offset, bytes, region);
        input.add(chunk);
        offset += chunk.length;
      }
      input.close();
      return _StealthMaterial(bytes, Uint8List.fromList(sink.value.bytes));
    } catch (_) {
      wipeSensitiveListBestEffort(bytes);
      rethrow;
    } finally {
      await handle.close();
    }
  }

  void _captureAndMask(
    List<int> chunk,
    int chunkOffset,
    Uint8List regionBytes,
    SteganographyIsoBmffFreeRegion region,
  ) {
    final start = math.max(chunkOffset, region.dataOffset);
    final end = math.min(chunkOffset + chunk.length, region.dataEnd);
    if (start >= end) return;
    final chunkStart = start - chunkOffset;
    final regionStart = start - region.dataOffset;
    regionBytes.setRange(
      regionStart,
      regionStart + (end - start),
      chunk,
      chunkStart,
    );
    for (var index = chunkStart; index < chunkStart + (end - start); index++) {
      chunk[index] &= 0xfe;
    }
  }

  Future<Uint8List> _readRegion(
    File file,
    SteganographyIsoBmffFreeRegion region,
    void Function()? checkpoint,
  ) async {
    final output = Uint8List(region.dataLength);
    final handle = await file.open(mode: FileMode.read);
    try {
      await handle.setPosition(region.dataOffset);
      var offset = 0;
      while (offset < output.length) {
        checkpoint?.call();
        final chunk = await handle.read(
          math.min(
            SteganographyIsoBmffFileLsbEngine._ioChunkBytes,
            output.length - offset,
          ),
        );
        if (chunk.isEmpty) throw _invalidStealth();
        output.setRange(offset, offset + chunk.length, chunk);
        offset += chunk.length;
      }
      return output;
    } catch (_) {
      wipeSensitiveListBestEffort(output);
      rethrow;
    } finally {
      await handle.close();
    }
  }

  Future<void> _writeRegion(
    File file,
    SteganographyIsoBmffFreeRegion region,
    Uint8List bytes,
  ) async {
    final handle = await file.open(mode: FileMode.append);
    try {
      await handle.setPosition(region.dataOffset);
      await handle.writeFrom(bytes);
      await handle.flush();
    } finally {
      await handle.close();
    }
  }

  Future<Uint8List> _readBitsAtRelativePositions(
    RandomAccessFile handle,
    SteganographyIsoBmffFreeRegion region,
    int byteCount,
    Iterable<int> positions,
    void Function()? checkpoint,
  ) async {
    final output = Uint8List(byteCount);
    final iterator = positions.iterator;
    for (var bit = 0; bit < byteCount * 8; bit++) {
      if ((bit & 0xff) == 0) checkpoint?.call();
      if (!iterator.moveNext()) throw _invalidStealth();
      await handle.setPosition(region.dataOffset + iterator.current);
      final byte = await handle.readByte();
      if (byte < 0) throw _invalidStealth();
      output[bit >> 3] |= (byte & 1) << (7 - (bit & 7));
    }
    return output;
  }

  Future<void> _copyFile(
    File source,
    File target,
    int length,
    void Function()? checkpoint,
  ) async {
    final input = await source.open(mode: FileMode.read);
    final output = await target.open(mode: FileMode.append);
    try {
      var remaining = length;
      while (remaining > 0) {
        checkpoint?.call();
        final chunk = await input.read(
          math.min(SteganographyIsoBmffFileLsbEngine._ioChunkBytes, remaining),
        );
        if (chunk.isEmpty) throw _invalidStealth();
        await output.writeFrom(chunk);
        remaining -= chunk.length;
      }
      await output.flush();
    } finally {
      await input.close();
      await output.close();
    }
  }

  Future<File> _createPendingSibling(File target) async {
    final absolute = target.absolute;
    if (await FileSystemEntity.type(absolute.parent.path, followLinks: false) !=
            FileSystemEntityType.directory ||
        await FileSystemEntity.type(absolute.path, followLinks: false) !=
            FileSystemEntityType.notFound) {
      throw const ToolboxSteganographyException('Output target is invalid.');
    }
    for (var attempt = 0; attempt < 8; attempt++) {
      final candidate = File('${absolute.path}.pending.${_randomHex()}');
      try {
        await candidate.create(exclusive: true);
        return candidate;
      } on FileSystemException {
        await _deleteLeafBestEffort(candidate);
      }
    }
    throw const ToolboxSteganographyException(
      'Output target cannot be created.',
    );
  }

  Future<void> _validatePending(File pending, int length) async {
    if (await FileSystemEntity.type(pending.path, followLinks: false) !=
            FileSystemEntityType.file ||
        await pending.length() != length) {
      throw _invalidStealth();
    }
  }

  Future<void> _deleteLeafBestEffort(File file) async {
    try {
      final type = await FileSystemEntity.type(file.path, followLinks: false);
      if (type == FileSystemEntityType.file) await file.delete();
      if (type == FileSystemEntityType.link) await Link(file.path).delete();
    } on Object {
      // Opaque pending files can be retried by crash cleanup.
    }
  }

  SteganographyIsoBmffFreeRegion _boundedRegion(SteganographyIsoBmffBox box) {
    return SteganographyIsoBmffFreeRegion(
      offset: box.offset,
      dataOffset: box.dataOffset,
      dataLength: math.min(
        box.dataLength,
        SteganographyIsoBmffFileLsbEngine.maximumRegionBytes,
      ),
    );
  }

  SteganographyIsoBmffFreeRegion _localRegion(
    SteganographyIsoBmffFreeRegion region,
  ) {
    return SteganographyIsoBmffFreeRegion(
      offset: region.offset,
      dataOffset: 0,
      dataLength: region.dataLength,
    );
  }

  SteganographyIsoBmffFileStealthSelection _requireSelection(
    SteganographyIsoBmffFileCarrier carrier,
    SteganographyMediaLsbProtocol protocol,
  ) {
    final selection = select(carrier, protocol: protocol);
    if (selection == null) {
      throw const ToolboxSteganographyException(
        SteganographyIsoBmffLsbEngine.freePaddingRequiredMessage,
      );
    }
    return selection;
  }

  void _requireCapacity(int required, int capacity) {
    if (required <= 0 || required > capacity) {
      throw const ToolboxSteganographyException(
        'Secret payload is too large for existing free-space padding.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  String _randomHex() {
    final random = math.Random.secure();
    return List<int>.generate(
      16,
      (_) => random.nextInt(256),
    ).map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
  }

  ToolboxSteganographyException _invalidStealth() =>
      const ToolboxSteganographyException(
        'Stealth media carrier is damaged or incomplete.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
}

final class _StealthMaterial {
  const _StealthMaterial(this.bytes, this.digest);
  final Uint8List bytes;
  final Uint8List digest;
  void wipe() {
    wipeSensitiveListBestEffort(bytes);
    wipeSensitiveListBestEffort(digest);
  }
}

final class _DigestSink implements Sink<Digest> {
  late Digest value;
  @override
  void add(Digest data) => value = data;
  @override
  void close() {}
}
