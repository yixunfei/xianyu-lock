import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';

import '../../../core/security/sensitive_bytes.dart';
import '../domain/steganography_limits.dart';
import '../domain/steganography_models.dart';
import 'iso_bmff_carrier.dart';
import 'iso_bmff_dense_engine.dart';
import 'iso_bmff_file_parser.dart';
import 'media_lsb_protocol.dart';
import 'steganography_binary_codec.dart';

import 'iso_bmff_file_engine_models.dart';

export 'iso_bmff_file_engine_models.dart';

/// Random-access implementation of the dense ISO BMFF protocol.
final class SteganographyIsoBmffFileDenseEngine {
  const SteganographyIsoBmffFileDenseEngine({
    this.dense = const SteganographyIsoBmffDenseEngine(),
  });

  final SteganographyIsoBmffDenseEngine dense;
  static const int _boxHeaderBytes = 8;
  static const int _ioChunkBytes = 1024 * 1024;

  SteganographyIsoBmffFreeRegion? terminalDenseRegion(
    SteganographyIsoBmffFileCarrier carrier,
  ) {
    final box = carrier.boxes.lastOrNull;
    if (box == null ||
        box.type != 'free' ||
        box.end != carrier.source.length ||
        box.dataOffset != box.offset + _boxHeaderBytes ||
        box.dataLength < dense.prefixBytes + dense.chunkBytes * 2 ||
        (box.dataLength - dense.prefixBytes) % dense.chunkBytes != 0) {
      return null;
    }
    return SteganographyIsoBmffFreeRegion(
      offset: box.offset,
      dataOffset: box.dataOffset,
      dataLength: box.dataLength,
    );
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
    required Uint8List Function(int length) randomBytes,
    int? paddingChunks,
    void Function()? checkpoint,
  }) {
    final layout = dense.planSingle(
      requiredBytes: block.length,
      paddingChunks: paddingChunks,
    );
    return _writeTransaction(
      carrier: carrier,
      target: target,
      layout: layout,
      payloadBytes: block.length,
      outputExtension: outputExtension,
      carrierDetail:
          '${carrier.displayLabel} ${mediaKind.name} detectable dense encrypted capacity',
      randomBytes: randomBytes,
      checkpoint: checkpoint,
      patch: (handle, region, digest) async {
        await _initializeChannel(
          handle,
          region,
          digest,
          locatorHeader,
          protocol,
        );
        await _writeBlock(
          handle: handle,
          region: region,
          mediaKind: mediaKind,
          block: block,
          carrierDigest: digest,
          locatorSecret: locatorSecret,
          slot: null,
          locatorAlgorithm: locatorAlgorithm,
          protocol: protocol,
          checkpoint: checkpoint,
        );
      },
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
    required Uint8List Function(int length) randomBytes,
    int? coverPaddingChunks,
    int? hiddenPaddingChunks,
    void Function()? checkpoint,
  }) {
    final layout = dense.planDual(
      coverRequiredBytes: coverBlock.length,
      hiddenRequiredBytes: hiddenBlock.length,
      coverPaddingChunks: coverPaddingChunks,
      hiddenPaddingChunks: hiddenPaddingChunks,
    );
    return _writeTransaction(
      carrier: carrier,
      target: target,
      layout: layout,
      payloadBytes: coverBlock.length + hiddenBlock.length,
      outputExtension: outputExtension,
      carrierDetail:
          '${carrier.displayLabel} ${mediaKind.name} dual detectable dense encrypted capacity',
      randomBytes: randomBytes,
      checkpoint: checkpoint,
      patch: (handle, region, digest) async {
        await _initializeChannel(
          handle,
          region,
          digest,
          locatorHeader,
          protocol,
        );
        await _writeBlock(
          handle: handle,
          region: region,
          mediaKind: mediaKind,
          block: hiddenBlock,
          carrierDigest: digest,
          locatorSecret: hiddenLocatorSecret,
          slot: 0,
          locatorAlgorithm: locatorAlgorithm,
          protocol: protocol,
          checkpoint: checkpoint,
        );
        await _writeBlock(
          handle: handle,
          region: region,
          mediaKind: mediaKind,
          block: coverBlock,
          carrierDigest: digest,
          locatorSecret: coverLocatorSecret,
          slot: 1,
          locatorAlgorithm: locatorAlgorithm,
          protocol: protocol,
          checkpoint: checkpoint,
        );
      },
    );
  }

  Future<Uint8List?> probeDigest(
    SteganographyIsoBmffFileCarrier carrier, {
    void Function()? checkpoint,
  }) async {
    final region = terminalDenseRegion(carrier);
    if (region == null) return null;
    final handle = await carrier.source.file.open(mode: FileMode.read);
    try {
      final digest = await _carrierDigest(
        handle,
        carrier.source.length,
        region,
        checkpoint,
      );
      return digest;
    } finally {
      await handle.close();
    }
  }

  Future<Uint8List> readLocatorHeader({
    required SteganographyIsoBmffFileCarrier carrier,
    required Uint8List carrierDigest,
    required int policyHeaderBytes,
    required SteganographyMediaLsbProtocol protocol,
  }) async {
    final region = terminalDenseRegion(carrier);
    if (region == null) throw _invalidDense();
    final handle = await carrier.source.file.open(mode: FileMode.read);
    try {
      final prefix = await _readAt(
        handle,
        region.dataOffset,
        dense.prefixBytes,
      );
      try {
        return _readLsb(
          prefix,
          policyHeaderBytes,
          dense.policyPositions(
            carrierDigest: carrierDigest,
            region: region,
            policyHeaderBytes: policyHeaderBytes,
            roundMaterialFactory: protocol.publicPolicyRoundMaterial,
          ),
        );
      } finally {
        wipeSensitiveListBestEffort(prefix);
      }
    } finally {
      await handle.close();
    }
  }

  Future<SteganographyIsoBmffFileReadResult> readBlock({
    required SteganographyIsoBmffFileCarrier carrier,
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierDigest,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
    void Function()? checkpoint,
  }) async {
    final region = terminalDenseRegion(carrier);
    if (region == null) throw _invalidDense();
    final handle = await carrier.source.file.open(mode: FileMode.read);
    try {
      final ordered = dense.orderedPhysicalSlots(
        region: region,
        mediaKind: mediaKind,
        carrierDigest: carrierDigest,
        locatorSecret: locatorSecret,
        slot: slot,
        locatorAlgorithm: locatorAlgorithm,
        protocol: protocol,
      );
      return await _readOrderedBlock(
        handle: handle,
        region: region,
        mediaKind: mediaKind,
        carrierDigest: carrierDigest,
        locatorSecret: locatorSecret,
        slot: slot,
        locatorAlgorithm: locatorAlgorithm,
        protocol: protocol,
        orderedSlots: ordered,
        checkpoint: checkpoint,
      );
    } finally {
      await handle.close();
    }
  }

  Future<File> sanitizeTo({
    required SteganographyIsoBmffFileCarrier carrier,
    required File target,
    required SteganographyIsoBmffFreeRegion region,
    void Function()? checkpoint,
  }) {
    if (region.dataEnd != carrier.source.length) throw _invalidDense();
    return _copyTransaction(
      source: carrier.source.file,
      target: target,
      bytesToCopy: region.offset,
      checkpoint: checkpoint,
    );
  }
}

extension _DenseBlockOperations on SteganographyIsoBmffFileDenseEngine {
  Future<void> _initializeChannel(
    RandomAccessFile handle,
    SteganographyIsoBmffFreeRegion region,
    Uint8List carrierDigest,
    Uint8List locatorHeader,
    SteganographyMediaLsbProtocol protocol,
  ) async {
    final prefix = await _readAt(handle, region.dataOffset, dense.prefixBytes);
    try {
      _writeLsb(
        prefix,
        locatorHeader,
        dense.policyPositions(
          carrierDigest: carrierDigest,
          region: region,
          policyHeaderBytes: locatorHeader.length,
          roundMaterialFactory: protocol.publicPolicyRoundMaterial,
        ),
      );
      await _writeAt(handle, region.dataOffset, prefix);
    } finally {
      wipeSensitiveListBestEffort(prefix);
    }
  }

  Future<void> _writeBlock({
    required RandomAccessFile handle,
    required SteganographyIsoBmffFreeRegion region,
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List block,
    required Uint8List carrierDigest,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
    void Function()? checkpoint,
  }) async {
    final ordered = dense.orderedPhysicalSlots(
      region: region,
      mediaKind: mediaKind,
      carrierDigest: carrierDigest,
      locatorSecret: locatorSecret,
      slot: slot,
      locatorAlgorithm: locatorAlgorithm,
      protocol: protocol,
    );
    final chunks = (block.length + dense.chunkBytes - 1) ~/ dense.chunkBytes;
    if (ordered.length < chunks + 1) throw _payloadTooLarge();
    final material = _controlMaterial(
      mediaKind: mediaKind,
      blockLength: block.length,
      carrierDigest: carrierDigest,
      locatorSecret: locatorSecret,
      slot: slot,
      locatorAlgorithm: locatorAlgorithm,
      protocol: protocol,
    );
    try {
      await _writeSlot(handle, region, ordered.first, material.control);
      var offset = 0;
      for (var index = 0; index < chunks; index += 1) {
        checkpoint?.call();
        final end = math.min(offset + dense.chunkBytes, block.length);
        await _writeSlot(
          handle,
          region,
          ordered[index + 1],
          Uint8List.sublistView(block, offset, end),
        );
        offset = end;
      }
    } finally {
      material.wipe();
    }
  }

  _ControlMaterial _controlMaterial({
    required ToolboxSteganographyMediaKind mediaKind,
    required int blockLength,
    required Uint8List carrierDigest,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
  }) {
    final nonce = protocol.randomBytes(
      SteganographyIsoBmffDenseEngine.controlNonceBytes,
    );
    final purpose = _purpose(slot);
    final magic = protocol.magic(
      mediaKind: mediaKind,
      locatorSecret: locatorSecret,
      nonce: nonce,
      carrierDigest: carrierDigest,
      purpose: purpose,
      locatorAlgorithm: locatorAlgorithm,
    );
    final masked =
        blockLength ^
        protocol.lengthMask(
          mediaKind: mediaKind,
          locatorSecret: locatorSecret,
          nonce: nonce,
          carrierDigest: carrierDigest,
          purpose: purpose,
          locatorAlgorithm: locatorAlgorithm,
        );
    return _ControlMaterial(
      nonce,
      magic,
      Uint8List.fromList(<int>[
        ...magic,
        ...nonce,
        ...encodeUint32BigEndian(masked),
      ]),
    );
  }

  Future<SteganographyIsoBmffFileReadResult> _readOrderedBlock({
    required RandomAccessFile handle,
    required SteganographyIsoBmffFreeRegion region,
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierDigest,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
    required List<int> orderedSlots,
    void Function()? checkpoint,
  }) async {
    if (orderedSlots.isEmpty) throw _invalidDense();
    final control = await _readSlot(
      handle,
      region,
      orderedSlots.first,
      SteganographyIsoBmffDenseEngine.controlHeaderBytes,
    );
    final nonce = Uint8List.fromList(control.sublist(16, 32));
    final expected = protocol.magic(
      mediaKind: mediaKind,
      locatorSecret: locatorSecret,
      nonce: nonce,
      carrierDigest: carrierDigest,
      purpose: _purpose(slot),
      locatorAlgorithm: locatorAlgorithm,
    );
    try {
      if (!constantTimeBytesEqual(control.sublist(0, 16), expected)) {
        throw const ToolboxSteganographyException(
          'No dense media payload found.',
          code: ToolboxSteganographyErrorCode.authentication,
        );
      }
      final length = _payloadLength(
        control,
        nonce,
        mediaKind,
        carrierDigest,
        locatorSecret,
        slot,
        locatorAlgorithm,
        protocol,
      );
      return await _readPayloadChunks(
        handle,
        region,
        orderedSlots,
        length,
        slot,
        checkpoint,
      );
    } finally {
      wipeSensitiveListBestEffort(control);
      wipeSensitiveListBestEffort(nonce);
      wipeSensitiveListBestEffort(expected);
    }
  }

  int _payloadLength(
    Uint8List control,
    Uint8List nonce,
    ToolboxSteganographyMediaKind mediaKind,
    Uint8List carrierDigest,
    CryptoNativeKeyHandle locatorSecret,
    int? slot,
    ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    SteganographyMediaLsbProtocol protocol,
  ) {
    final length =
        readUint32BigEndian(control, 32) ^
        protocol.lengthMask(
          mediaKind: mediaKind,
          locatorSecret: locatorSecret,
          nonce: nonce,
          carrierDigest: carrierDigest,
          purpose: _purpose(slot),
          locatorAlgorithm: locatorAlgorithm,
        );
    if (length <= 0 || length > SteganographyLimits.maxDenseMediaPayloadBytes) {
      throw _invalidDense();
    }
    return length;
  }

  Future<SteganographyIsoBmffFileReadResult> _readPayloadChunks(
    RandomAccessFile handle,
    SteganographyIsoBmffFreeRegion region,
    List<int> slots,
    int length,
    int? slot,
    void Function()? checkpoint,
  ) async {
    final chunks = (length + dense.chunkBytes - 1) ~/ dense.chunkBytes;
    if (slots.length < chunks + 1) throw _invalidDense();
    final output = Uint8List(length);
    try {
      var offset = 0;
      for (var index = 0; index < chunks; index += 1) {
        checkpoint?.call();
        final count = math.min(dense.chunkBytes, length - offset);
        final chunk = await _readSlot(handle, region, slots[index + 1], count);
        try {
          output.setRange(offset, offset + count, chunk);
        } finally {
          wipeSensitiveListBestEffort(chunk);
        }
        offset += count;
      }
      return SteganographyIsoBmffFileReadResult(
        block: output,
        slot: slot,
        region: region,
      );
    } catch (_) {
      wipeSensitiveListBestEffort(output);
      rethrow;
    }
  }
}

extension SteganographyIsoBmffFileDenseTransactions
    on SteganographyIsoBmffFileDenseEngine {
  Future<SteganographyIsoBmffFileEmbedResult> _writeTransaction({
    required SteganographyIsoBmffFileCarrier carrier,
    required File target,
    required SteganographyIsoBmffDenseLayout layout,
    required int payloadBytes,
    required String outputExtension,
    required String carrierDetail,
    required Uint8List Function(int length) randomBytes,
    required Future<void> Function(
      RandomAccessFile handle,
      SteganographyIsoBmffFreeRegion region,
      Uint8List digest,
    )
    patch,
    void Function()? checkpoint,
  }) async {
    final outputLength =
        carrier.source.length +
        SteganographyIsoBmffFileDenseEngine._boxHeaderBytes +
        layout.dataLength;
    if (outputLength > SteganographyLimits.maxMediaFileCarrierBytes) {
      throw const ToolboxSteganographyException(
        'Dense media output exceeds the resource limit.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    final pending = await _createPendingSibling(target);
    var committed = false;
    try {
      final region = await _copyAndAppend(
        source: carrier.source.file,
        pending: pending,
        sourceLength: carrier.source.length,
        layout: layout,
        randomBytes: randomBytes,
        checkpoint: checkpoint,
      );
      await _patchPending(pending, outputLength, region, patch, checkpoint);
      await _validatePending(pending, outputLength, checkpoint);
      final outputFingerprint = await fingerprint(
        pending,
        outputLength,
        checkpoint,
      );
      final output = await _retainPendingLease(pending, target);
      committed = true;
      return SteganographyIsoBmffFileEmbedResult(
        file: output,
        sourceBytes: carrier.source.length,
        outputBytes: outputLength,
        payloadBytes: payloadBytes,
        capacityBytes: layout.totalCapacityBytes,
        outputExtension: outputExtension,
        fingerprint: outputFingerprint,
        carrierDetail: carrierDetail,
      );
    } finally {
      if (!committed) await _deleteLeafBestEffort(pending);
    }
  }

  Future<void> _patchPending(
    File pending,
    int outputLength,
    SteganographyIsoBmffFreeRegion region,
    Future<void> Function(
      RandomAccessFile,
      SteganographyIsoBmffFreeRegion,
      Uint8List,
    )
    patch,
    void Function()? checkpoint,
  ) async {
    final handle = await pending.open(mode: FileMode.append);
    try {
      final digest = await _carrierDigest(
        handle,
        outputLength,
        region,
        checkpoint,
      );
      try {
        await patch(handle, region, digest);
        await handle.flush();
      } finally {
        wipeSensitiveListBestEffort(digest);
      }
    } finally {
      await handle.close();
    }
  }

  Future<SteganographyIsoBmffFreeRegion> _copyAndAppend({
    required File source,
    required File pending,
    required int sourceLength,
    required SteganographyIsoBmffDenseLayout layout,
    required Uint8List Function(int length) randomBytes,
    void Function()? checkpoint,
  }) async {
    final input = await source.open(mode: FileMode.read);
    final output = await pending.open(mode: FileMode.append);
    try {
      await _copyHandles(input, output, sourceLength, checkpoint);
      final boxSize =
          SteganographyIsoBmffFileDenseEngine._boxHeaderBytes +
          layout.dataLength;
      await output.writeFrom(
        Uint8List.fromList(<int>[
          ...encodeUint32BigEndian(boxSize),
          ...ascii.encode('free'),
        ]),
      );
      await _writeRandom(output, layout.dataLength, randomBytes, checkpoint);
      return SteganographyIsoBmffFreeRegion(
        offset: sourceLength,
        dataOffset:
            sourceLength + SteganographyIsoBmffFileDenseEngine._boxHeaderBytes,
        dataLength: layout.dataLength,
      );
    } finally {
      await input.close();
      await output.close();
    }
  }

  Future<Uint8List> _carrierDigest(
    RandomAccessFile handle,
    int carrierLength,
    SteganographyIsoBmffFreeRegion region,
    void Function()? checkpoint,
  ) async {
    final sink = _DigestSink();
    final input = sha256.startChunkedConversion(sink);
    input.add(<int>[
      ...utf8.encode('cipher-vault/steganography/iso-bmff-dense/digest/v1'),
      0,
      ...encodeUint64BigEndian(region.offset),
      ...encodeUint64BigEndian(region.dataOffset),
      ...encodeUint64BigEndian(region.dataLength),
      ...encodeUint64BigEndian(carrierLength),
      0,
    ]);
    await handle.setPosition(0);
    var remaining = region.dataOffset;
    while (remaining > 0) {
      checkpoint?.call();
      final chunk = await handle.read(
        math.min(SteganographyIsoBmffFileDenseEngine._ioChunkBytes, remaining),
      );
      if (chunk.isEmpty) throw _invalidDense();
      input.add(chunk);
      remaining -= chunk.length;
    }
    input.close();
    return Uint8List.fromList(sink.value.bytes);
  }

  Future<ToolboxSteganographyCarrierFingerprint> fingerprint(
    File file,
    int length,
    void Function()? checkpoint,
  ) async {
    final sink = _DigestSink();
    final input = sha256.startChunkedConversion(sink);
    final handle = await file.open(mode: FileMode.read);
    try {
      var remaining = length;
      while (remaining > 0) {
        checkpoint?.call();
        final chunk = await handle.read(
          math.min(
            SteganographyIsoBmffFileDenseEngine._ioChunkBytes,
            remaining,
          ),
        );
        if (chunk.isEmpty) throw _invalidDense();
        input.add(chunk);
        remaining -= chunk.length;
      }
      input.close();
      return ToolboxSteganographyCarrierFingerprint(
        version: 1,
        byteLength: length,
        sha256Hex: sink.value.toString(),
      );
    } finally {
      await handle.close();
    }
  }

  Future<void> _copyHandles(
    RandomAccessFile input,
    RandomAccessFile output,
    int count,
    void Function()? checkpoint,
  ) async {
    var remaining = count;
    while (remaining > 0) {
      checkpoint?.call();
      final chunk = await input.read(
        math.min(SteganographyIsoBmffFileDenseEngine._ioChunkBytes, remaining),
      );
      if (chunk.isEmpty) throw _invalidDense();
      await output.writeFrom(chunk);
      remaining -= chunk.length;
    }
  }

  Future<void> _writeRandom(
    RandomAccessFile output,
    int count,
    Uint8List Function(int length) randomBytes,
    void Function()? checkpoint,
  ) async {
    var remaining = count;
    while (remaining > 0) {
      checkpoint?.call();
      final chunk = randomBytes(
        math.min(SteganographyIsoBmffFileDenseEngine._ioChunkBytes, remaining),
      );
      try {
        if (chunk.isEmpty || chunk.length > remaining) {
          throw const ToolboxSteganographyException(
            'Random source returned an invalid chunk.',
            code: ToolboxSteganographyErrorCode.invalidFormat,
          );
        }
        await output.writeFrom(chunk);
        remaining -= chunk.length;
      } finally {
        wipeSensitiveListBestEffort(chunk);
      }
    }
  }

  Future<void> _writeSlot(
    RandomAccessFile handle,
    SteganographyIsoBmffFreeRegion region,
    int slot,
    Uint8List bytes,
  ) => _writeAt(
    handle,
    region.dataOffset + dense.prefixBytes + slot * dense.chunkBytes,
    bytes,
  );

  Future<Uint8List> _readSlot(
    RandomAccessFile handle,
    SteganographyIsoBmffFreeRegion region,
    int slot,
    int count,
  ) => _readAt(
    handle,
    region.dataOffset + dense.prefixBytes + slot * dense.chunkBytes,
    count,
  );

  Future<Uint8List> _readAt(
    RandomAccessFile handle,
    int offset,
    int count,
  ) async {
    await handle.setPosition(offset);
    final bytes = await handle.read(count);
    if (bytes.length != count) throw _invalidDense();
    return Uint8List.fromList(bytes);
  }

  Future<void> _writeAt(
    RandomAccessFile handle,
    int offset,
    Uint8List bytes,
  ) async {
    await handle.setPosition(offset);
    await handle.writeFrom(bytes);
  }

  void _writeLsb(Uint8List prefix, Uint8List bytes, Iterable<int> positions) {
    final iterator = positions.iterator;
    for (var bit = 0; bit < bytes.length * 8; bit += 1) {
      if (!iterator.moveNext()) throw _invalidDense();
      final index = iterator.current;
      prefix[index] =
          (prefix[index] & 0xfe) | ((bytes[bit >> 3] >> (7 - (bit & 7))) & 1);
    }
  }

  Uint8List _readLsb(Uint8List prefix, int count, Iterable<int> positions) {
    final output = Uint8List(count);
    final iterator = positions.iterator;
    for (var bit = 0; bit < count * 8; bit += 1) {
      if (!iterator.moveNext()) throw _invalidDense();
      output[bit >> 3] |= (prefix[iterator.current] & 1) << (7 - (bit & 7));
    }
    return output;
  }

  Future<File> _copyTransaction({
    required File source,
    required File target,
    required int bytesToCopy,
    void Function()? checkpoint,
  }) async {
    final pending = await _createPendingSibling(target);
    var committed = false;
    try {
      final input = await source.open(mode: FileMode.read);
      final output = await pending.open(mode: FileMode.append);
      try {
        await _copyHandles(input, output, bytesToCopy, checkpoint);
        await output.flush();
      } finally {
        await input.close();
        await output.close();
      }
      await _validatePending(pending, bytesToCopy, checkpoint);
      final result = await _commitPending(pending, target);
      committed = true;
      return result;
    } finally {
      if (!committed) await _deleteLeafBestEffort(pending);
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
    for (var attempt = 0; attempt < 8; attempt += 1) {
      final candidate = File('${absolute.path}.pending.${_randomHex()}');
      try {
        await candidate.create(exclusive: true);
        if (await FileSystemEntity.type(candidate.path, followLinks: false) ==
                FileSystemEntityType.file &&
            await candidate.length() == 0) {
          return candidate;
        }
      } on FileSystemException {
        continue;
      }
      await _deleteLeafBestEffort(candidate);
    }
    throw const ToolboxSteganographyException(
      'Output target cannot be created.',
    );
  }

  Future<void> _validatePending(
    File pending,
    int expectedLength,
    void Function()? checkpoint,
  ) async {
    checkpoint?.call();
    if (await FileSystemEntity.type(pending.path, followLinks: false) !=
            FileSystemEntityType.file ||
        await pending.length() != expectedLength) {
      throw _invalidDense();
    }
  }

  Future<File> _commitPending(File pending, File target) async {
    if (await FileSystemEntity.type(target.absolute.path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      throw const ToolboxSteganographyException(
        'Output target already exists.',
      );
    }
    return pending.rename(target.absolute.path);
  }

  Future<File> _retainPendingLease(File pending, File target) async {
    if (await FileSystemEntity.type(target.absolute.path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      throw const ToolboxSteganographyException(
        'Output target already exists.',
      );
    }
    return pending;
  }

  String _randomHex() {
    final random = math.Random.secure();
    return List<int>.generate(
      16,
      (_) => random.nextInt(256),
    ).map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
  }

  Future<void> _deleteLeafBestEffort(File file) async {
    try {
      final type = await FileSystemEntity.type(file.path, followLinks: false);
      if (type == FileSystemEntityType.file) await file.delete();
      if (type == FileSystemEntityType.link) await Link(file.path).delete();
    } on Object {
      // The pending name is opaque and crash cleanup can retry.
    }
  }

  String _purpose(int? slot) =>
      slot == null ? 'iso-bmff-dense' : 'iso-bmff-dense-slot-$slot';

  ToolboxSteganographyException _payloadTooLarge() =>
      const ToolboxSteganographyException(
        'Secret payload is too large for dense media capacity.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );

  ToolboxSteganographyException _invalidDense() =>
      const ToolboxSteganographyException(
        'Dense media carrier is damaged or incomplete.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
}

final class _ControlMaterial {
  const _ControlMaterial(this.nonce, this.magic, this.control);
  final Uint8List nonce;
  final Uint8List magic;
  final Uint8List control;
  void wipe() {
    wipeSensitiveListBestEffort(nonce);
    wipeSensitiveListBestEffort(magic);
    wipeSensitiveListBestEffort(control);
  }
}

final class _DigestSink implements Sink<Digest> {
  late Digest value;
  @override
  void add(Digest data) => value = data;
  @override
  void close() {}
}
