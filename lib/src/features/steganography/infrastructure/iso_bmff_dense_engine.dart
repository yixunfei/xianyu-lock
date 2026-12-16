import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';

import '../../../core/security/sensitive_bytes.dart';
import '../application/media_reveal_budget.dart';
import '../domain/steganography_limits.dart';
import '../domain/steganography_models.dart';
import 'iso_bmff_carrier.dart';
import 'media_lsb_protocol.dart';
import 'position_sequences.dart';
import 'steganography_binary_codec.dart';

/// Capacity layout for the dense ISO BMFF channel.
final class SteganographyIsoBmffDenseLayout {
  const SteganographyIsoBmffDenseLayout({
    required this.dualLayer,
    required this.dataLength,
    required this.slotCount,
    required this.coverCapacityBytes,
    required this.hiddenCapacityBytes,
  });

  final bool dualLayer;
  final int dataLength;
  final int slotCount;
  final int coverCapacityBytes;
  final int? hiddenCapacityBytes;

  int get totalCapacityBytes => coverCapacityBytes + (hiddenCapacityBytes ?? 0);
}

final class SteganographyIsoBmffDenseReadResult {
  const SteganographyIsoBmffDenseReadResult({
    required this.block,
    required this.slot,
    required this.region,
  });

  final Uint8List block;
  final int? slot;
  final SteganographyIsoBmffFreeRegion region;
}

/// Dense encrypted storage inside an app-created terminal `free` box.
///
/// The box body is CSPRNG-filled and contains no public channel marker.
/// Terminal box geometry identifies only a candidate region; credentials are
/// required to authenticate its locator-keyed control block. Locator bytes
/// remain sparse LSBs in the prefix, while authenticated payload blocks occupy
/// locator-keyed 64 KiB slots. The payload crypto envelope remains the final
/// authority for confidentiality and plaintext release.
final class SteganographyIsoBmffDenseEngine {
  const SteganographyIsoBmffDenseEngine({
    this.chunkBytes = SteganographyLimits.denseMediaChunkBytes,
    this.prefixBytes = SteganographyLimits.denseMediaPrefixBytes,
    this.maximumPaddingChunks = SteganographyLimits.maxDenseMediaPaddingChunks,
  });

  final int chunkBytes;
  final int prefixBytes;
  final int maximumPaddingChunks;

  static const int controlNonceBytes = 16;
  static const int controlMagicBytes = 16;
  static const int controlHeaderBytes =
      controlMagicBytes + controlNonceBytes + 4;
  static const int _boxHeaderBytes = 8;

  SteganographyIsoBmffDenseLayout planSingle({
    required int requiredBytes,
    int? paddingChunks,
  }) {
    _validatePayloadLength(requiredBytes);
    final padding = _paddingChunks(paddingChunks);
    final slots = _payloadChunks(requiredBytes) + 1 + padding;
    return SteganographyIsoBmffDenseLayout(
      dualLayer: false,
      dataLength: prefixBytes + slots * chunkBytes,
      slotCount: slots,
      coverCapacityBytes: (slots - 1) * chunkBytes,
      hiddenCapacityBytes: null,
    );
  }

  SteganographyIsoBmffDenseLayout planDual({
    required int coverRequiredBytes,
    required int hiddenRequiredBytes,
    int? coverPaddingChunks,
    int? hiddenPaddingChunks,
  }) {
    _validatePayloadLength(coverRequiredBytes);
    _validatePayloadLength(hiddenRequiredBytes);
    final coverSlots =
        _payloadChunks(coverRequiredBytes) +
        1 +
        _paddingChunks(coverPaddingChunks);
    final hiddenSlots =
        _payloadChunks(hiddenRequiredBytes) +
        1 +
        _paddingChunks(hiddenPaddingChunks);
    final physicalSlots = math.max(coverSlots * 2, hiddenSlots * 2 - 1);
    final coverPhysical = physicalSlots ~/ 2;
    final hiddenPhysical = (physicalSlots + 1) ~/ 2;
    return SteganographyIsoBmffDenseLayout(
      dualLayer: true,
      dataLength: prefixBytes + physicalSlots * chunkBytes,
      slotCount: physicalSlots,
      coverCapacityBytes: (coverPhysical - 1) * chunkBytes,
      hiddenCapacityBytes: (hiddenPhysical - 1) * chunkBytes,
    );
  }

  int maximumOutputBytes({
    required int sourceBytes,
    required int coverRequiredBytes,
    int? hiddenRequiredBytes,
  }) {
    final layout = hiddenRequiredBytes == null
        ? planSingle(
            requiredBytes: coverRequiredBytes,
            paddingChunks: maximumPaddingChunks,
          )
        : planDual(
            coverRequiredBytes: coverRequiredBytes,
            hiddenRequiredBytes: hiddenRequiredBytes,
            coverPaddingChunks: maximumPaddingChunks,
            hiddenPaddingChunks: maximumPaddingChunks,
          );
    return sourceBytes + _boxHeaderBytes + layout.dataLength;
  }

  ({Uint8List bytes, SteganographyIsoBmffFreeRegion region}) appendRandomBox({
    required Uint8List carrierBytes,
    required SteganographyIsoBmffDenseLayout layout,
    required Uint8List Function(int length) randomBytes,
  }) {
    final boxSize = _boxHeaderBytes + layout.dataLength;
    if (boxSize > 0xffffffff ||
        carrierBytes.length + boxSize >
            SteganographyLimits.maxMediaFileCarrierBytes) {
      throw const ToolboxSteganographyException(
        'Dense media output exceeds the resource limit.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    final output = Uint8List(carrierBytes.length + boxSize)
      ..setRange(0, carrierBytes.length, carrierBytes)
      ..setRange(
        carrierBytes.length,
        carrierBytes.length + 4,
        encodeUint32BigEndian(boxSize),
      )
      ..setRange(
        carrierBytes.length + 4,
        carrierBytes.length + _boxHeaderBytes,
        ascii.encode('free'),
      );
    final dataOffset = carrierBytes.length + _boxHeaderBytes;
    _fillRandomRange(
      output,
      start: dataOffset,
      length: layout.dataLength,
      randomBytes: randomBytes,
    );
    return (
      bytes: output,
      region: SteganographyIsoBmffFreeRegion(
        offset: carrierBytes.length,
        dataOffset: dataOffset,
        dataLength: layout.dataLength,
      ),
    );
  }

  bool isDenseTerminalRegion(
    Uint8List carrierBytes,
    SteganographyIsoBmffFreeRegion region,
  ) => _isValidDenseRegion(carrierBytes.length, region);

  /// Returns a digest for a structurally valid terminal candidate.
  ///
  /// This does not assert that a payload exists. Only the credential-derived
  /// control block and payload AEAD can authenticate that fact. Callers own
  /// and must wipe the returned bytes.
  Uint8List? probeTerminalRegion(
    Uint8List carrierBytes,
    SteganographyIsoBmffFreeRegion region, {
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    if (!_isValidDenseRegion(carrierBytes.length, region)) {
      return null;
    }
    return carrierDigest(carrierBytes, region, revealBudget: revealBudget);
  }

  Uint8List carrierDigest(
    Uint8List carrierBytes,
    SteganographyIsoBmffFreeRegion region, {
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    if (!_isValidDenseRegion(carrierBytes.length, region)) {
      throw const ToolboxSteganographyException(
        'Dense media carrier is damaged or incomplete.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    revealBudget?.chargeScanBytes(region.dataOffset);
    final sink = _DigestSink();
    final input = sha256.startChunkedConversion(sink);
    input.add(<int>[
      ...utf8.encode('cipher-vault/steganography/iso-bmff-dense/digest/v1'),
      0,
      ...encodeUint64BigEndian(region.offset),
      ...encodeUint64BigEndian(region.dataOffset),
      ...encodeUint64BigEndian(region.dataLength),
      ...encodeUint64BigEndian(carrierBytes.length),
      0,
    ]);
    const chunkSize = 1024 * 1024;
    for (var offset = 0; offset < region.dataOffset; offset += chunkSize) {
      revealBudget?.checkpoint();
      final end = math.min(offset + chunkSize, region.dataOffset);
      input.add(Uint8List.sublistView(carrierBytes, offset, end));
    }
    input.close();
    return Uint8List.fromList(sink.value.bytes);
  }

  Iterable<int> policyPositions({
    required Uint8List carrierDigest,
    required SteganographyIsoBmffFreeRegion region,
    required int policyHeaderBytes,
    required SteganographyPublicPolicyRoundMaterialFactory roundMaterialFactory,
  }) {
    final available = prefixBytes;
    final count = policyHeaderBytes * 8;
    if (available <= 0 ||
        count > available ||
        region.dataLength < prefixBytes) {
      throw const ToolboxSteganographyException(
        'Dense media prefix is too small.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    final seed = Uint8List.fromList(
      sha256.convert(<int>[
        ...utf8.encode('cipher-vault/steganography/iso-bmff-dense/locator/v1'),
        0,
        ...carrierDigest,
        ...encodeUint64BigEndian(region.dataLength),
      ]).bytes,
    );
    const algorithm = ToolboxSteganographyLocatorAlgorithm.sha256;
    return PublicPolicyPrpPositionSequence(
      total: available,
      count: count,
      permutation: PublicPolicyCycleWalkingPermutation(
        total: available,
        roundMaterial: roundMaterialFactory(seed, algorithm),
      ),
    );
  }

  void initializeChannel({
    required Uint8List carrierBytes,
    required SteganographyIsoBmffFreeRegion region,
    required Uint8List carrierDigest,
    required Uint8List locatorHeader,
    required SteganographyMediaLsbProtocol protocol,
  }) {
    final positions = policyPositions(
      carrierDigest: carrierDigest,
      region: region,
      policyHeaderBytes: locatorHeader.length,
      roundMaterialFactory: protocol.publicPolicyRoundMaterial,
    );
    _writeLsbBytes(carrierBytes, region, locatorHeader, positions);
  }

  Uint8List readLocatorHeader({
    required Uint8List carrierBytes,
    required SteganographyIsoBmffFreeRegion region,
    required Uint8List carrierDigest,
    required int policyHeaderBytes,
    required SteganographyMediaLsbProtocol protocol,
  }) {
    return _readLsbBytes(
      carrierBytes,
      region,
      byteCount: policyHeaderBytes,
      positions: policyPositions(
        carrierDigest: carrierDigest,
        region: region,
        policyHeaderBytes: policyHeaderBytes,
        roundMaterialFactory: protocol.publicPolicyRoundMaterial,
      ),
    );
  }

  void writeBlock({
    required Uint8List carrierBytes,
    required SteganographyIsoBmffFreeRegion region,
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List block,
    required Uint8List carrierDigest,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
  }) {
    _validatePayloadLength(block.length);
    final orderedSlots = orderedPhysicalSlots(
      region: region,
      mediaKind: mediaKind,
      carrierDigest: carrierDigest,
      locatorSecret: locatorSecret,
      slot: slot,
      locatorAlgorithm: locatorAlgorithm,
      protocol: protocol,
    );
    final requiredChunks = _payloadChunks(block.length);
    if (orderedSlots.length < requiredChunks + 1) {
      throw const ToolboxSteganographyException(
        'Secret payload is too large for dense media capacity.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    final nonce = protocol.randomBytes(controlNonceBytes);
    final purpose = _purpose(slot);
    final magic = protocol.magic(
      mediaKind: mediaKind,
      locatorSecret: locatorSecret,
      nonce: nonce,
      carrierDigest: carrierDigest,
      purpose: purpose,
      locatorAlgorithm: locatorAlgorithm,
    );
    final maskedLength =
        block.length ^
        protocol.lengthMask(
          mediaKind: mediaKind,
          locatorSecret: locatorSecret,
          nonce: nonce,
          carrierDigest: carrierDigest,
          purpose: purpose,
          locatorAlgorithm: locatorAlgorithm,
        );
    final control = Uint8List.fromList(<int>[
      ...magic,
      ...nonce,
      ...encodeUint32BigEndian(maskedLength),
    ]);
    try {
      _writeSlotPrefix(carrierBytes, region, orderedSlots.first, control);
      var sourceOffset = 0;
      for (var index = 0; index < requiredChunks; index += 1) {
        final length = math.min(chunkBytes, block.length - sourceOffset);
        _writeSlotPrefix(
          carrierBytes,
          region,
          orderedSlots[index + 1],
          Uint8List.sublistView(block, sourceOffset, sourceOffset + length),
        );
        sourceOffset += length;
      }
    } finally {
      wipeSensitiveListBestEffort(nonce);
      wipeSensitiveListBestEffort(magic);
      wipeSensitiveListBestEffort(control);
    }
  }

  SteganographyIsoBmffDenseReadResult readBlock({
    required Uint8List carrierBytes,
    required SteganographyIsoBmffFreeRegion region,
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierDigest,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final orderedSlots = orderedPhysicalSlots(
      region: region,
      mediaKind: mediaKind,
      carrierDigest: carrierDigest,
      locatorSecret: locatorSecret,
      slot: slot,
      locatorAlgorithm: locatorAlgorithm,
      protocol: protocol,
    );
    if (orderedSlots.isEmpty) throw _incompletePayload();
    return _readPayloadBlock(
      carrierBytes: carrierBytes,
      region: region,
      mediaKind: mediaKind,
      carrierDigest: carrierDigest,
      locatorSecret: locatorSecret,
      slot: slot,
      locatorAlgorithm: locatorAlgorithm,
      protocol: protocol,
      orderedSlots: orderedSlots,
      revealBudget: revealBudget,
    );
  }

  SteganographyIsoBmffDenseReadResult _readPayloadBlock({
    required Uint8List carrierBytes,
    required SteganographyIsoBmffFreeRegion region,
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierDigest,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
    required List<int> orderedSlots,
    required SteganographyMediaRevealBudget? revealBudget,
  }) {
    revealBudget?.checkpoint();
    final control = _readSlotPrefix(
      carrierBytes,
      region,
      orderedSlots.first,
      controlHeaderBytes,
    );
    revealBudget?.chargeScanBytes(control.length);
    final nonce = Uint8List.fromList(
      control.sublist(controlMagicBytes, controlMagicBytes + controlNonceBytes),
    );
    final purpose = _purpose(slot);
    final expectedMagic = protocol.magic(
      mediaKind: mediaKind,
      locatorSecret: locatorSecret,
      nonce: nonce,
      carrierDigest: carrierDigest,
      purpose: purpose,
      locatorAlgorithm: locatorAlgorithm,
    );
    try {
      if (!constantTimeBytesEqual(
        control.sublist(0, controlMagicBytes),
        expectedMagic,
      )) {
        throw const ToolboxSteganographyException(
          'No dense media payload found.',
          code: ToolboxSteganographyErrorCode.authentication,
        );
      }
      final maskedLength = readUint32BigEndian(
        control,
        controlMagicBytes + controlNonceBytes,
      );
      final payloadLength =
          maskedLength ^
          protocol.lengthMask(
            mediaKind: mediaKind,
            locatorSecret: locatorSecret,
            nonce: nonce,
            carrierDigest: carrierDigest,
            purpose: purpose,
            locatorAlgorithm: locatorAlgorithm,
          );
      _validatePayloadLength(payloadLength);
      final chunks = _payloadChunks(payloadLength);
      if (orderedSlots.length < chunks + 1) throw _incompletePayload();
      final block = Uint8List(payloadLength);
      var offset = 0;
      for (var index = 0; index < chunks; index += 1) {
        revealBudget?.checkpoint();
        final length = math.min(chunkBytes, payloadLength - offset);
        block.setRange(
          offset,
          offset + length,
          _readSlotPrefix(
            carrierBytes,
            region,
            orderedSlots[index + 1],
            length,
          ),
        );
        revealBudget?.chargeScanBytes(length);
        offset += length;
      }
      return SteganographyIsoBmffDenseReadResult(
        block: block,
        slot: slot,
        region: region,
      );
    } finally {
      wipeSensitiveListBestEffort(control);
      wipeSensitiveListBestEffort(nonce);
      wipeSensitiveListBestEffort(expectedMagic);
    }
  }

  ToolboxSteganographyException _incompletePayload() =>
      const ToolboxSteganographyException(
        'Dense media payload is incomplete.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );

  Uint8List removeTerminalRegion(
    Uint8List carrierBytes,
    SteganographyIsoBmffFreeRegion region,
  ) {
    if (!_isValidDenseRegion(carrierBytes.length, region)) {
      throw const ToolboxSteganographyException(
        'Dense media carrier is damaged or incomplete.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return Uint8List.fromList(
      Uint8List.sublistView(carrierBytes, 0, region.offset),
    );
  }

  /// Returns the locator-keyed physical slot order shared by memory and file
  /// sessions. The list contains at most a few hundred chunk ordinals.
  List<int> orderedPhysicalSlots({
    required SteganographyIsoBmffFreeRegion region,
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierDigest,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
  }) {
    final totalSlots = (region.dataLength - prefixBytes) ~/ chunkBytes;
    final layerSlots = slot == null
        ? totalSlots
        : (totalSlots + (slot == 0 ? 1 : 0)) ~/ 2;
    if (layerSlots <= 0) {
      return const <int>[];
    }
    final sequence = protocol.positionSequence(
      mediaKind: mediaKind,
      locatorSecret: locatorSecret,
      purpose: 'iso-bmff-dense-slot-order-${slot ?? 'single'}',
      carrierDigest: carrierDigest,
      locatorAlgorithm: locatorAlgorithm,
      total: layerSlots,
      count: layerSlots,
    );
    return sequence
        .map((ordinal) => slot == null ? ordinal : slot + ordinal * 2)
        .toList(growable: false);
  }

  void _writeSlotPrefix(
    Uint8List carrierBytes,
    SteganographyIsoBmffFreeRegion region,
    int slot,
    Uint8List bytes,
  ) {
    if (bytes.length > chunkBytes) {
      throw ArgumentError.value(bytes.length, 'bytes');
    }
    final offset = region.dataOffset + prefixBytes + slot * chunkBytes;
    if (offset < region.dataOffset || offset + bytes.length > region.dataEnd) {
      throw const ToolboxSteganographyException(
        'Dense media payload is incomplete.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    carrierBytes.setRange(offset, offset + bytes.length, bytes);
  }

  Uint8List _readSlotPrefix(
    Uint8List carrierBytes,
    SteganographyIsoBmffFreeRegion region,
    int slot,
    int length,
  ) {
    final offset = region.dataOffset + prefixBytes + slot * chunkBytes;
    if (length < 0 ||
        length > chunkBytes ||
        offset < region.dataOffset ||
        offset + length > region.dataEnd) {
      throw const ToolboxSteganographyException(
        'Dense media payload is incomplete.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return Uint8List.fromList(
      Uint8List.sublistView(carrierBytes, offset, offset + length),
    );
  }

  void _writeLsbBytes(
    Uint8List carrierBytes,
    SteganographyIsoBmffFreeRegion region,
    Uint8List bytes,
    Iterable<int> positions,
  ) {
    final iterator = positions.iterator;
    for (var bit = 0; bit < bytes.length * 8; bit += 1) {
      if (!iterator.moveNext()) {
        throw const ToolboxSteganographyException(
          'Dense media prefix is incomplete.',
          code: ToolboxSteganographyErrorCode.invalidFormat,
        );
      }
      final offset = region.dataOffset + iterator.current;
      carrierBytes[offset] =
          (carrierBytes[offset] & 0xfe) |
          ((bytes[bit >> 3] >> (7 - (bit & 7))) & 1);
    }
  }

  Uint8List _readLsbBytes(
    Uint8List carrierBytes,
    SteganographyIsoBmffFreeRegion region, {
    required int byteCount,
    required Iterable<int> positions,
  }) {
    final output = Uint8List(byteCount);
    final iterator = positions.iterator;
    for (var bit = 0; bit < byteCount * 8; bit += 1) {
      if (!iterator.moveNext()) {
        throw const ToolboxSteganographyException(
          'Dense media prefix is incomplete.',
          code: ToolboxSteganographyErrorCode.invalidFormat,
        );
      }
      final offset = region.dataOffset + iterator.current;
      output[bit >> 3] |= (carrierBytes[offset] & 1) << (7 - (bit & 7));
    }
    return output;
  }

  void _fillRandomRange(
    Uint8List output, {
    required int start,
    required int length,
    required Uint8List Function(int length) randomBytes,
  }) {
    const fillChunkBytes = 1024 * 1024;
    var offset = start;
    final end = start + length;
    while (offset < end) {
      final chunk = randomBytes(math.min(fillChunkBytes, end - offset));
      try {
        output.setRange(offset, offset + chunk.length, chunk);
        offset += chunk.length;
      } finally {
        wipeSensitiveListBestEffort(chunk);
      }
    }
  }

  bool _isValidDenseRegion(
    int carrierLength,
    SteganographyIsoBmffFreeRegion region,
  ) {
    return region.offset >= 0 &&
        region.dataOffset == region.offset + _boxHeaderBytes &&
        region.dataLength >= prefixBytes + chunkBytes * 2 &&
        (region.dataLength - prefixBytes) % chunkBytes == 0 &&
        region.dataEnd == carrierLength;
  }

  int _payloadChunks(int bytes) => (bytes + chunkBytes - 1) ~/ chunkBytes;

  int _paddingChunks(int? value) {
    final padding = value ?? maximumPaddingChunks;
    if (padding < 1 || padding > maximumPaddingChunks) {
      throw ArgumentError.value(value, 'paddingChunks');
    }
    return padding;
  }

  void _validatePayloadLength(int bytes) {
    if (bytes <= 0 || bytes > SteganographyLimits.maxDenseMediaPayloadBytes) {
      throw const ToolboxSteganographyException(
        'Dense media payload exceeds the resource limit.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  String _purpose(int? slot) =>
      slot == null ? 'iso-bmff-dense' : 'iso-bmff-dense-slot-$slot';
}

final class _DigestSink implements Sink<Digest> {
  late Digest value;

  @override
  void add(Digest data) => value = data;

  @override
  void close() {}
}
