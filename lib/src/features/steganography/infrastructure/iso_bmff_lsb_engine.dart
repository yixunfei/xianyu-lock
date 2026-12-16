import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../services/crypto_native/crypto_native.dart';
import '../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';

import '../application/media_reveal_budget.dart';
import '../domain/steganography_models.dart';
import 'iso_bmff_carrier.dart';
import 'media_lsb_protocol.dart';
import 'position_sequences.dart';
import 'steganography_binary_codec.dart';

final class SteganographyIsoBmffBlockReadResult {
  const SteganographyIsoBmffBlockReadResult({
    required this.block,
    required this.headerOffsets,
    required this.payloadOffsets,
    required this.policyOffsets,
    required this.slot,
    this.denseTerminalRegion,
  });

  final Uint8List block;
  final Iterable<int> headerOffsets;
  final Iterable<int> payloadOffsets;
  final Iterable<int> policyOffsets;
  final int? slot;

  /// Present only for the authenticated dense-capacity channel. Sanitizers
  /// remove this whole app-created terminal box instead of leaving a
  /// recognizable empty structural artifact behind.
  final SteganographyIsoBmffFreeRegion? denseTerminalRegion;
}

/// ISO BMFF free-box capacity, LSB read/write and clear engine.
final class SteganographyIsoBmffLsbEngine {
  const SteganographyIsoBmffLsbEngine({
    required this.policyHeaderLength,
    required this.payloadHeaderLength,
    required this.magicLength,
    required this.nonceLength,
    required this.maximumByteRatio,
    required this.minimumFreeBoxDataBytes,
    this.carrierParser = const SteganographyIsoBmffCarrierParser(),
  });

  static const String freePaddingRequiredMessage =
      'ISO BMFF carrier needs an existing free-space padding box.';
  static const String largerFreePaddingRequiredMessage =
      'ISO BMFF carrier needs a larger free-space padding box.';

  final int policyHeaderLength;
  final int payloadHeaderLength;
  final int magicLength;
  final int nonceLength;
  final double maximumByteRatio;
  final int minimumFreeBoxDataBytes;
  final SteganographyIsoBmffCarrierParser carrierParser;

  SteganographyIsoBmffFreeRegion largestWritableRegion(
    SteganographyIsoBmffCarrier carrier,
  ) {
    final regions = writableRegions(carrier);
    if (regions.isEmpty) {
      throw const ToolboxSteganographyException(freePaddingRequiredMessage);
    }
    regions.sort((left, right) {
      final capacityOrder = blockCapacity(right).compareTo(blockCapacity(left));
      return capacityOrder != 0
          ? capacityOrder
          : left.offset.compareTo(right.offset);
    });
    final selected = regions.first;
    if (blockCapacity(selected) <= 0) {
      throw const ToolboxSteganographyException(
        largerFreePaddingRequiredMessage,
      );
    }
    return selected;
  }

  List<SteganographyIsoBmffFreeRegion> writableRegions(
    SteganographyIsoBmffCarrier carrier,
  ) {
    return carrierParser.writableFreeRegions(
      carrier,
      minimumDataBytes: minimumFreeBoxDataBytes,
    );
  }

  int blockCapacity(SteganographyIsoBmffFreeRegion region) {
    final budget = _densityLimitedPositionBudget(region.dataLength);
    return (budget - ((policyHeaderLength + payloadHeaderLength) * 8)) ~/ 8;
  }

  int slotCapacity(
    SteganographyIsoBmffFreeRegion region,
    int slot, {
    required Iterable<int> policyPositions,
  }) {
    final slotBytes = (region.dataLength + (slot == 0 ? 1 : 0)) ~/ 2;
    final slotBudget = _densityLimitedPositionBudget(slotBytes);
    final reservedPolicy = policyPositions
        .where((position) => position.isEven == (slot == 0))
        .length;
    return (slotBudget - reservedPolicy - (payloadHeaderLength * 8)) ~/ 8;
  }

  Iterable<int> policyPositions(
    Uint8List carrierBytes,
    SteganographyIsoBmffFreeRegion region, {
    required SteganographyPublicPolicyRoundMaterialFactory roundMaterialFactory,
  }) {
    if (region.dataEnd > carrierBytes.length) {
      throw const ToolboxSteganographyException(
        largerFreePaddingRequiredMessage,
      );
    }
    return policyPositionsForRegion(
      region,
      roundMaterialFactory: roundMaterialFactory,
    );
  }

  Iterable<int> policyPositionsForRegion(
    SteganographyIsoBmffFreeRegion region, {
    required SteganographyPublicPolicyRoundMaterialFactory roundMaterialFactory,
  }) {
    if (region.dataLength < policyHeaderLength * 8) {
      throw const ToolboxSteganographyException(
        largerFreePaddingRequiredMessage,
      );
    }
    final metadata = Uint8List.fromList(<int>[
      ...encodeUint64BigEndian(region.offset),
      ...encodeUint64BigEndian(region.dataOffset),
      ...encodeUint64BigEndian(region.dataLength),
    ]);
    final seed = Uint8List.fromList(
      sha256.convert(<int>[
        ...utf8.encode('cipher_vault_mp4_locator_positions_v1'),
        0,
        ...metadata,
      ]).bytes,
    );
    const algorithm = ToolboxSteganographyLocatorAlgorithm.sha256;
    return PublicPolicyPrpPositionSequence(
      total: region.dataLength,
      count: policyHeaderLength * 8,
      permutation: PublicPolicyCycleWalkingPermutation(
        total: region.dataLength,
        roundMaterial: roundMaterialFactory(seed, algorithm),
      ),
    );
  }

  Iterable<int> absoluteOffsets(
    SteganographyIsoBmffFreeRegion region,
    Iterable<int> relativePositions,
  ) {
    return OffsetPositionSequence(region.dataOffset, relativePositions);
  }
}

extension SteganographyIsoBmffBlockOperations on SteganographyIsoBmffLsbEngine {
  void writeBlock({
    required Uint8List carrierBytes,
    required SteganographyIsoBmffFreeRegion region,
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List block,
    required CryptoNativeKeyHandle locatorSecret,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
    required Uint8List Function() buildLocatorHeader,
  }) {
    final digest = carrierDigest(carrierBytes, region);
    final policy = policyPositions(
      carrierBytes,
      region,
      roundMaterialFactory: protocol.publicPolicyRoundMaterial,
    );
    writeBlockWithPolicyReservation(
      carrierBytes: carrierBytes,
      region: region,
      mediaKind: mediaKind,
      block: block,
      carrierDigest: digest,
      locatorSecret: locatorSecret,
      slot: null,
      policyPositions: policy,
      locatorAlgorithm: locatorAlgorithm,
      protocol: protocol,
    );
    writeBytesAtOffsets(
      carrierBytes,
      buildLocatorHeader(),
      absoluteOffsets(region, policy),
    );
  }

  void writeBlockInSlot({
    required Uint8List carrierBytes,
    required SteganographyIsoBmffFreeRegion region,
    required Uint8List block,
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierDigest,
    required CryptoNativeKeyHandle locatorSecret,
    required int slot,
    required Iterable<int> policyPositions,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
  }) {
    writeBlockWithPolicyReservation(
      carrierBytes: carrierBytes,
      region: region,
      block: block,
      mediaKind: mediaKind,
      carrierDigest: carrierDigest,
      locatorSecret: locatorSecret,
      slot: slot,
      policyPositions: policyPositions,
      locatorAlgorithm: locatorAlgorithm,
      protocol: protocol,
    );
  }

  void writeBlockWithPolicyReservation({
    required Uint8List carrierBytes,
    required SteganographyIsoBmffFreeRegion region,
    required Uint8List block,
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierDigest,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required Iterable<int> policyPositions,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
  }) {
    final policy = policyPositions.toList(growable: false);
    _validateWriteCapacity(region, block.length, slot, policy);
    final nonce = protocol.randomBytes(nonceLength);
    final purpose = slot == null ? 'video-free' : 'video-free-slot-$slot';
    final header = _buildHeader(
      protocol: protocol,
      mediaKind: mediaKind,
      locatorSecret: locatorSecret,
      nonce: nonce,
      payloadLength: block.length,
      carrierDigest: carrierDigest,
      purpose: purpose,
      locatorAlgorithm: locatorAlgorithm,
    );
    final headerPositions = _protocolPositions(
      total: region.dataLength,
      count: header.length * 8,
      protocol: protocol,
      mediaKind: mediaKind,
      locatorSecret: locatorSecret,
      purpose: slot == null
          ? 'video-free-header'
          : 'video-free-header-slot-$slot',
      carrierDigest: carrierDigest,
      slot: slot,
      excluded: Set<int>.from(policy),
      locatorAlgorithm: locatorAlgorithm,
    );
    final payloadPositions = _protocolPositions(
      total: region.dataLength,
      count: block.length * 8,
      protocol: protocol,
      mediaKind: mediaKind,
      locatorSecret: locatorSecret,
      purpose: slot == null
          ? 'video-free-payload'
          : 'video-free-payload-slot-$slot',
      carrierDigest: carrierDigest,
      nonce: nonce,
      slot: slot,
      excluded: <int>{...policy, ...headerPositions},
      locatorAlgorithm: locatorAlgorithm,
    );
    writeBytesAtOffsets(
      carrierBytes,
      header,
      absoluteOffsets(region, headerPositions),
    );
    writeBytesAtOffsets(
      carrierBytes,
      block,
      absoluteOffsets(region, payloadPositions),
    );
  }

  void _validateWriteCapacity(
    SteganographyIsoBmffFreeRegion region,
    int blockLength,
    int? slot,
    List<int> policyPositions,
  ) {
    final capacity = slot == null
        ? blockCapacity(region)
        : slotCapacity(region, slot, policyPositions: policyPositions);
    if (blockLength <= 0 || blockLength > capacity) {
      throw const ToolboxSteganographyException('Payload is too large.');
    }
  }

  SteganographyIsoBmffBlockReadResult readBlockWithPolicyReservation({
    required Uint8List carrierBytes,
    required SteganographyIsoBmffFreeRegion region,
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required Iterable<int> policyPositions,
    required Iterable<int> policyOffsets,
    required Uint8List carrierDigest,
    required SteganographyMediaRevealBudget revealBudget,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
  }) {
    final header = _readHeader(
      carrierBytes: carrierBytes,
      region: region,
      mediaKind: mediaKind,
      locatorSecret: locatorSecret,
      slot: slot,
      policyPositions: policyPositions,
      carrierDigest: carrierDigest,
      revealBudget: revealBudget,
      locatorAlgorithm: locatorAlgorithm,
      protocol: protocol,
    );
    final payloadPositions = _protocolPositions(
      total: region.dataLength,
      count: header.payloadLength * 8,
      protocol: protocol,
      mediaKind: mediaKind,
      locatorSecret: locatorSecret,
      purpose: slot == null
          ? 'video-free-payload'
          : 'video-free-payload-slot-$slot',
      carrierDigest: carrierDigest,
      nonce: header.nonce,
      slot: slot,
      excluded: <int>{...policyPositions, ...header.positions},
      locatorAlgorithm: locatorAlgorithm,
    );
    final payloadOffsets = absoluteOffsets(region, payloadPositions);
    return SteganographyIsoBmffBlockReadResult(
      block: readBytesAtOffsets(
        carrierBytes,
        byteCount: header.payloadLength,
        offsets: payloadOffsets,
        revealBudget: revealBudget,
      ),
      headerOffsets: header.offsets,
      payloadOffsets: payloadOffsets,
      policyOffsets: policyOffsets,
      slot: slot,
    );
  }
}

extension SteganographyIsoBmffByteOperations on SteganographyIsoBmffLsbEngine {
  void writeBytesAtOffsets(
    Uint8List carrierBytes,
    Uint8List bytes,
    Iterable<int> offsets, {
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final totalBits = bytes.length * 8;
    if (offsets.length < totalBits) {
      throw const ToolboxSteganographyException(
        'Hidden media payload is damaged or incomplete.',
      );
    }
    revealBudget?.chargePositionProbes(totalBits);
    final iterator = offsets.iterator;
    for (var bitIndex = 0; bitIndex < totalBits; bitIndex += 1) {
      if ((bitIndex & 0xffff) == 0) {
        revealBudget?.checkpoint();
      }
      if (!iterator.moveNext()) {
        throw const ToolboxSteganographyException(
          'Hidden media payload is damaged or incomplete.',
        );
      }
      final offset = iterator.current;
      if (offset < 0 || offset >= carrierBytes.length) {
        throw const ToolboxSteganographyException(
          'Hidden media payload is damaged or incomplete.',
        );
      }
      carrierBytes[offset] =
          (carrierBytes[offset] & 0xfe) | _bitAt(bytes, bitIndex);
    }
  }

  Uint8List readBytesAtOffsets(
    Uint8List carrierBytes, {
    required int byteCount,
    required Iterable<int> offsets,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final totalBits = byteCount * 8;
    if (offsets.length < totalBits) {
      throw const ToolboxSteganographyException(
        'Hidden media payload is incomplete.',
      );
    }
    revealBudget?.chargeScanBytes(totalBits);
    revealBudget?.chargePositionProbes(totalBits);
    final output = Uint8List(byteCount);
    final iterator = offsets.iterator;
    for (var bitIndex = 0; bitIndex < totalBits; bitIndex += 1) {
      if ((bitIndex & 0xffff) == 0) {
        revealBudget?.checkpoint();
      }
      if (!iterator.moveNext()) {
        throw const ToolboxSteganographyException(
          'Hidden media payload is incomplete.',
        );
      }
      final offset = iterator.current;
      if (offset < 0 || offset >= carrierBytes.length) {
        throw const ToolboxSteganographyException(
          'Hidden media payload is damaged or incomplete.',
        );
      }
      output[bitIndex >> 3] |=
          (carrierBytes[offset] & 1) << (7 - (bitIndex & 7));
    }
    return output;
  }

  void clearOffsets(
    Uint8List output,
    Iterable<int> offsets,
    int byteCount, {
    required Uint8List Function(int length) randomBytes,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final replacement = randomBytes(byteCount);
    try {
      writeBytesAtOffsets(
        output,
        replacement,
        offsets,
        revealBudget: revealBudget,
      );
    } finally {
      wipeSensitiveListBestEffort(replacement);
    }
  }

  Uint8List carrierDigest(
    Uint8List carrierBytes,
    SteganographyIsoBmffFreeRegion region, {
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    revealBudget?.chargeScanBytes(carrierBytes.length);
    final output = _DigestSink();
    final input = sha256.startChunkedConversion(output);
    input.add(<int>[
      ...utf8.encode('cipher_vault_stego_mp4_free_digest_v1'),
      0,
      ...encodeUint64BigEndian(carrierBytes.length),
      ...encodeUint64BigEndian(region.offset),
      ...encodeUint64BigEndian(region.dataOffset),
      ...encodeUint64BigEndian(region.dataLength),
      0,
    ]);
    _addMaskedCarrierBytes(input, carrierBytes, region, revealBudget);
    input.close();
    return Uint8List.fromList(output.value.bytes);
  }

  void _addMaskedCarrierBytes(
    ByteConversionSink input,
    Uint8List carrierBytes,
    SteganographyIsoBmffFreeRegion region,
    SteganographyMediaRevealBudget? revealBudget,
  ) {
    const chunkSize = 8192;
    for (var offset = 0; offset < carrierBytes.length; offset += chunkSize) {
      revealBudget?.checkpoint();
      final end = math.min(offset + chunkSize, carrierBytes.length).toInt();
      if (end <= region.dataOffset || offset >= region.dataEnd) {
        input.add(Uint8List.sublistView(carrierBytes, offset, end));
        continue;
      }
      final chunk = Uint8List.fromList(
        Uint8List.sublistView(carrierBytes, offset, end),
      );
      final maskStart = math.max(region.dataOffset, offset) - offset;
      final maskEnd = math.min(region.dataEnd, end) - offset;
      for (var index = maskStart; index < maskEnd; index += 1) {
        chunk[index] &= 0xfe;
      }
      input.add(chunk);
    }
  }

  _IsoBmffReadHeader _readHeader({
    required Uint8List carrierBytes,
    required SteganographyIsoBmffFreeRegion region,
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required Iterable<int> policyPositions,
    required Uint8List carrierDigest,
    required SteganographyMediaRevealBudget revealBudget,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
  }) {
    final purpose = slot == null ? 'video-free' : 'video-free-slot-$slot';
    final positions = _protocolPositions(
      total: region.dataLength,
      count: payloadHeaderLength * 8,
      protocol: protocol,
      mediaKind: mediaKind,
      locatorSecret: locatorSecret,
      purpose: slot == null
          ? 'video-free-header'
          : 'video-free-header-slot-$slot',
      carrierDigest: carrierDigest,
      slot: slot,
      excluded: Set<int>.from(policyPositions),
      locatorAlgorithm: locatorAlgorithm,
    );
    final offsets = absoluteOffsets(region, positions);
    final bytes = readBytesAtOffsets(
      carrierBytes,
      byteCount: payloadHeaderLength,
      offsets: offsets,
      revealBudget: revealBudget,
    );
    final nonce = Uint8List.fromList(
      bytes.sublist(magicLength, magicLength + nonceLength),
    );
    final expectedMagic = protocol.magic(
      mediaKind: mediaKind,
      locatorSecret: locatorSecret,
      nonce: nonce,
      carrierDigest: carrierDigest,
      purpose: purpose,
      locatorAlgorithm: locatorAlgorithm,
    );
    if (!constantTimeBytesEqual(bytes.sublist(0, magicLength), expectedMagic)) {
      throw const ToolboxSteganographyException(
        'No hidden media payload found.',
        code: ToolboxSteganographyErrorCode.authentication,
      );
    }
    final maskedLength = readUint32BigEndian(bytes, magicLength + nonceLength);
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
    final capacity = slot == null
        ? blockCapacity(region)
        : slotCapacity(region, slot, policyPositions: policyPositions);
    if (payloadLength <= 0 || payloadLength > capacity) {
      throw const ToolboxSteganographyException(
        'Hidden media payload is damaged or incomplete.',
      );
    }
    return _IsoBmffReadHeader(
      positions: positions,
      offsets: offsets,
      nonce: nonce,
      payloadLength: payloadLength,
    );
  }

  Iterable<int> _protocolPositions({
    required int total,
    required int count,
    required SteganographyMediaLsbProtocol protocol,
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeKeyHandle locatorSecret,
    required String purpose,
    required Uint8List carrierDigest,
    Uint8List? nonce,
    int? slot,
    required Set<int> excluded,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  }) {
    if (slot == null) {
      return RandomPositionSequence.withNativeSecretPermutation(
        total: total,
        count: count,
        excluded: excluded,
        createPermutation: (candidateCount) => protocol.positionSequence(
          mediaKind: mediaKind,
          locatorSecret: locatorSecret,
          purpose: purpose,
          carrierDigest: carrierDigest,
          nonce: nonce,
          locatorAlgorithm: locatorAlgorithm,
          total: candidateCount,
          count: count,
        ),
      );
    }
    return SlotPositionSequence.withNativeSecretPermutation(
      total: total,
      count: count,
      slot: slot,
      excluded: excluded,
      createPermutation: (candidateCount) => protocol.positionSequence(
        mediaKind: mediaKind,
        locatorSecret: locatorSecret,
        purpose: purpose,
        carrierDigest: carrierDigest,
        nonce: nonce,
        locatorAlgorithm: locatorAlgorithm,
        total: candidateCount,
        count: count,
      ),
    );
  }

  Uint8List _buildHeader({
    required SteganographyMediaLsbProtocol protocol,
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeKeyHandle locatorSecret,
    required Uint8List nonce,
    required int payloadLength,
    required Uint8List carrierDigest,
    required String purpose,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  }) {
    final maskedLength =
        payloadLength ^
        protocol.lengthMask(
          mediaKind: mediaKind,
          locatorSecret: locatorSecret,
          nonce: nonce,
          carrierDigest: carrierDigest,
          purpose: purpose,
          locatorAlgorithm: locatorAlgorithm,
        );
    return Uint8List.fromList(<int>[
      ...protocol.magic(
        mediaKind: mediaKind,
        locatorSecret: locatorSecret,
        nonce: nonce,
        carrierDigest: carrierDigest,
        purpose: purpose,
        locatorAlgorithm: locatorAlgorithm,
      ),
      ...nonce,
      ...encodeUint32BigEndian(maskedLength),
    ]);
  }

  int _densityLimitedPositionBudget(int positions) {
    if (positions <= 0) {
      return 0;
    }
    return math.max(0, (positions * maximumByteRatio).floor());
  }

  int _bitAt(Uint8List bytes, int bitIndex) {
    return (bytes[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1;
  }
}

final class _IsoBmffReadHeader {
  const _IsoBmffReadHeader({
    required this.positions,
    required this.offsets,
    required this.nonce,
    required this.payloadLength,
  });

  final Iterable<int> positions;
  final Iterable<int> offsets;
  final Uint8List nonce;
  final int payloadLength;
}

final class _DigestSink implements Sink<Digest> {
  late Digest value;

  @override
  void add(Digest data) => value = data;

  @override
  void close() {}
}
