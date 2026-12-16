import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../services/crypto_native/crypto_native.dart';
import '../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';
import 'package:image/image.dart' as img;

import '../application/media_reveal_budget.dart';
import '../domain/steganography_models.dart';
import 'image_lsb_protocol.dart';
import 'position_sequences.dart';
import 'steganography_binary_codec.dart';

final class SteganographyImageBlockReadResult {
  const SteganographyImageBlockReadResult({
    required this.block,
    required this.slot,
  });

  final Uint8List block;
  final int? slot;
}

/// Randomized RGB LSB placement, capacity, read and authenticated clear engine.
///
/// The caller owns KDF work, locator salts and locator-secret cleanup. This
/// engine preserves the existing image wire domains and only mutates admitted
/// decoded pixels.
final class SteganographyImageLsbEngine {
  const SteganographyImageLsbEngine({
    required this.policyHeaderLength,
    required this.payloadHeaderLength,
    required this.magicLength,
    required this.nonceLength,
  });

  final int policyHeaderLength;
  final int payloadHeaderLength;
  final int magicLength;
  final int nonceLength;

  int singleCapacityForDimensions({required int width, required int height}) {
    final totalPositions = _totalPositions(width, height);
    return (totalPositions -
            ((policyHeaderLength + payloadHeaderLength) * 8)) ~/
        8;
  }

  int slotCapacityForDimensions({
    required int width,
    required int height,
    required Iterable<int> policyPositions,
    required int slot,
  }) {
    _validateSlot(slot);
    final totalPositions = _totalPositions(width, height);
    final slotPositions = (totalPositions + (slot == 0 ? 1 : 0)) ~/ 2;
    final reservedPolicy = policyPositions
        .where((position) => position.isEven == (slot == 0))
        .length;
    return (slotPositions - reservedPolicy - (payloadHeaderLength * 8)) ~/ 8;
  }

  int minimumSingleLayerPixels(int requiredBytes) {
    final requiredBits =
        (requiredBytes * 8) + ((payloadHeaderLength + policyHeaderLength) * 8);
    return (requiredBits + 2) ~/ 3;
  }

  int minimumDualLayerPixels({
    required int coverRequiredBytes,
    required int hiddenRequiredBytes,
  }) {
    final policyBits = policyHeaderLength * 8;
    final headerBits = payloadHeaderLength * 8;
    final coverSlotBits = (coverRequiredBytes * 8) + headerBits + policyBits;
    final hiddenSlotBits = (hiddenRequiredBytes * 8) + headerBits + policyBits;
    final totalPositions = math.max(
      coverSlotBits * 2,
      (hiddenSlotBits * 2) - 1,
    );
    return (totalPositions + 2) ~/ 3;
  }

  Iterable<int> policyPositions(
    img.Image image, {
    required SteganographyImageLsbProtocol protocol,
  }) {
    return policyPositionsForDimensions(
      width: image.width,
      height: image.height,
      protocol: protocol,
    );
  }

  Iterable<int> policyPositionsForDimensions({
    required int width,
    required int height,
    required SteganographyImageLsbProtocol protocol,
  }) {
    final totalPositions = _totalPositions(width, height);
    final count = policyHeaderLength * 8;
    if (totalPositions < count) {
      throw const ToolboxSteganographyException('Image is too small.');
    }
    final seed = _policyPositionSeed(width: width, height: height);
    return selectPositions(
      total: totalPositions,
      count: count,
      seed: seed,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      protocol: protocol,
    );
  }

  Iterable<int> selectPositions({
    required int total,
    required int count,
    required Uint8List seed,
    Set<int>? excluded,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyImageLsbProtocol protocol,
  }) {
    return RandomPositionSequence.forPublicPolicy(
      total: total,
      count: count,
      excluded: excluded ?? const <int>{},
      roundMaterial: protocol.publicPolicyRoundMaterial(seed, locatorAlgorithm),
    );
  }

  Iterable<int> selectSlotPositions({
    required int total,
    required int count,
    required Uint8List seed,
    required int slot,
    Set<int>? excluded,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyImageLsbProtocol protocol,
  }) {
    _validateSlot(slot);
    return SlotPositionSequence.forPublicPolicy(
      total: total,
      count: count,
      slot: slot,
      excluded: excluded ?? const <int>{},
      roundMaterial: protocol.publicPolicyRoundMaterial(seed, locatorAlgorithm),
    );
  }

  Uint8List _policyPositionSeed({required int width, required int height}) {
    const domain = 'cipher-vault/steganography/image/policy-positions/v1';
    final builder = BytesBuilder(copy: false)
      ..add(utf8.encode(domain))
      ..addByte(0)
      ..add(encodeUint32BigEndian(width))
      ..add(encodeUint32BigEndian(height));
    return Uint8List.fromList(sha256.convert(builder.takeBytes()).bytes);
  }

  int _totalPositions(int width, int height) => width * height * 3;

  void _validateSlot(int slot) {
    if (slot != 0 && slot != 1) {
      throw ArgumentError.value(slot, 'slot');
    }
  }
}

extension SteganographyImageBlockOperations on SteganographyImageLsbEngine {
  void writeBlock({
    required img.Image image,
    required Uint8List block,
    required CryptoNativeKeyHandle locatorSecret,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyImageLsbProtocol protocol,
    required Uint8List Function() buildLocatorHeader,
  }) {
    final policy = policyPositions(image, protocol: protocol);
    final capacity = singleCapacityForDimensions(
      width: image.width,
      height: image.height,
    );
    if (block.isEmpty || block.length > capacity) {
      throw const ToolboxSteganographyException('Payload is too large.');
    }
    final nonce = protocol.randomBytes(nonceLength);
    final header = _buildHeader(
      protocol: protocol,
      locatorSecret: locatorSecret,
      nonce: nonce,
      payloadLength: block.length,
      width: image.width,
      height: image.height,
      locatorAlgorithm: locatorAlgorithm,
    );
    try {
      final headerPositions = _protocolPositions(
        image: image,
        count: header.length * 8,
        protocol: protocol,
        locatorSecret: locatorSecret,
        purpose: 'image-header',
        excluded: Set<int>.from(policy),
        locatorAlgorithm: locatorAlgorithm,
      );
      final payloadPositions = _protocolPositions(
        image: image,
        count: block.length * 8,
        protocol: protocol,
        locatorSecret: locatorSecret,
        purpose: 'image-payload',
        nonce: nonce,
        excluded: <int>{...policy, ...headerPositions},
        locatorAlgorithm: locatorAlgorithm,
      );
      writeBytesAtPositions(image, header, headerPositions, protocol: protocol);
      writeBytesAtPositions(image, block, payloadPositions, protocol: protocol);
      final locatorHeader = buildLocatorHeader();
      try {
        writeBytesAtPositions(image, locatorHeader, policy, protocol: protocol);
      } finally {
        wipeSensitiveListBestEffort(locatorHeader);
      }
    } finally {
      wipeSensitiveListBestEffort(nonce);
      wipeSensitiveListBestEffort(header);
    }
  }

  void writeBlockInSlot({
    required img.Image image,
    required Uint8List block,
    required CryptoNativeKeyHandle locatorSecret,
    required int slot,
    required Iterable<int> policyPositions,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyImageLsbProtocol protocol,
  }) {
    _validateSlot(slot);
    final capacity = slotCapacityForDimensions(
      width: image.width,
      height: image.height,
      policyPositions: policyPositions,
      slot: slot,
    );
    if (block.isEmpty || block.length > capacity) {
      throw const ToolboxSteganographyException('Payload is too large.');
    }
    final nonce = protocol.randomBytes(nonceLength);
    final header = _buildHeader(
      protocol: protocol,
      locatorSecret: locatorSecret,
      nonce: nonce,
      payloadLength: block.length,
      width: image.width,
      height: image.height,
      locatorAlgorithm: locatorAlgorithm,
    );
    try {
      final headerPositions = _protocolPositions(
        image: image,
        count: header.length * 8,
        protocol: protocol,
        locatorSecret: locatorSecret,
        purpose: 'image-header-slot-$slot',
        slot: slot,
        excluded: Set<int>.from(policyPositions),
        locatorAlgorithm: locatorAlgorithm,
      );
      final payloadPositions = _protocolPositions(
        image: image,
        count: block.length * 8,
        protocol: protocol,
        locatorSecret: locatorSecret,
        purpose: 'image-payload-slot-$slot',
        nonce: nonce,
        slot: slot,
        excluded: <int>{...policyPositions, ...headerPositions},
        locatorAlgorithm: locatorAlgorithm,
      );
      writeBytesAtPositions(image, header, headerPositions, protocol: protocol);
      writeBytesAtPositions(image, block, payloadPositions, protocol: protocol);
    } finally {
      wipeSensitiveListBestEffort(nonce);
      wipeSensitiveListBestEffort(header);
    }
  }

  SteganographyImageBlockReadResult readBlockWithPolicyReservation({
    required img.Image image,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required Iterable<int> policyPositions,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyImageLsbProtocol protocol,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final header = _readHeader(
      image: image,
      locatorSecret: locatorSecret,
      slot: slot,
      policyPositions: policyPositions,
      locatorAlgorithm: locatorAlgorithm,
      protocol: protocol,
      revealBudget: revealBudget,
    );
    try {
      final payloadPositions = _protocolPositions(
        image: image,
        count: header.payloadLength * 8,
        protocol: protocol,
        locatorSecret: locatorSecret,
        purpose: slot == null ? 'image-payload' : 'image-payload-slot-$slot',
        nonce: header.nonce,
        slot: slot,
        excluded: <int>{...policyPositions, ...header.positions},
        locatorAlgorithm: locatorAlgorithm,
      );
      return SteganographyImageBlockReadResult(
        block: readBytesAtPositions(
          image,
          byteCount: header.payloadLength,
          positions: payloadPositions,
          revealBudget: revealBudget,
        ),
        slot: slot,
      );
    } finally {
      wipeSensitiveListBestEffort(header.nonce);
    }
  }

  bool clearBlockWithPolicyReservation({
    required img.Image image,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required Iterable<int> policyPositions,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyImageLsbProtocol protocol,
    required Uint8List Function() randomPolicyDecoy,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final header = _readHeader(
      image: image,
      locatorSecret: locatorSecret,
      slot: slot,
      policyPositions: policyPositions,
      locatorAlgorithm: locatorAlgorithm,
      protocol: protocol,
      revealBudget: revealBudget,
      invalidLengthCode: ToolboxSteganographyErrorCode.invalidFormat,
    );
    try {
      final payloadPositions = _protocolPositions(
        image: image,
        count: header.payloadLength * 8,
        protocol: protocol,
        locatorSecret: locatorSecret,
        purpose: slot == null ? 'image-payload' : 'image-payload-slot-$slot',
        nonce: header.nonce,
        slot: slot,
        excluded: <int>{...policyPositions, ...header.positions},
        locatorAlgorithm: locatorAlgorithm,
      );
      if (slot == null) {
        final policyDecoy = randomPolicyDecoy();
        try {
          writeBytesAtPositions(
            image,
            policyDecoy,
            policyPositions,
            match: false,
            protocol: protocol,
            revealBudget: revealBudget,
          );
        } finally {
          wipeSensitiveListBestEffort(policyDecoy);
        }
      }
      clearPositions(
        image,
        header.positions,
        payloadHeaderLength,
        protocol: protocol,
        revealBudget: revealBudget,
      );
      clearPositions(
        image,
        payloadPositions,
        header.payloadLength,
        protocol: protocol,
        revealBudget: revealBudget,
      );
      return true;
    } finally {
      wipeSensitiveListBestEffort(header.nonce);
    }
  }

  _ImageReadHeader _readHeader({
    required img.Image image,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required Iterable<int> policyPositions,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyImageLsbProtocol protocol,
    SteganographyMediaRevealBudget? revealBudget,
    ToolboxSteganographyErrorCode? invalidLengthCode,
  }) {
    if (slot != null) {
      _validateSlot(slot);
    }
    final positions = _protocolPositions(
      image: image,
      count: payloadHeaderLength * 8,
      protocol: protocol,
      locatorSecret: locatorSecret,
      purpose: slot == null ? 'image-header' : 'image-header-slot-$slot',
      slot: slot,
      excluded: Set<int>.from(policyPositions),
      locatorAlgorithm: locatorAlgorithm,
    );
    final bytes = readBytesAtPositions(
      image,
      byteCount: payloadHeaderLength,
      positions: positions,
      revealBudget: revealBudget,
    );
    Uint8List? nonce;
    Uint8List? expectedMagic;
    var returned = false;
    try {
      nonce = Uint8List.fromList(
        bytes.sublist(magicLength, magicLength + nonceLength),
      );
      expectedMagic = protocol.magic(
        locatorSecret: locatorSecret,
        nonce: nonce,
        width: image.width,
        height: image.height,
        locatorAlgorithm: locatorAlgorithm,
      );
      if (!constantTimeBytesEqual(
        bytes.sublist(0, magicLength),
        expectedMagic,
      )) {
        throw const ToolboxSteganographyException(
          'No hidden image payload found.',
          code: ToolboxSteganographyErrorCode.authentication,
        );
      }
      final maskedLength = readUint32BigEndian(
        bytes,
        magicLength + nonceLength,
      );
      final payloadLength =
          maskedLength ^
          protocol.lengthMask(
            locatorSecret: locatorSecret,
            nonce: nonce,
            width: image.width,
            height: image.height,
            locatorAlgorithm: locatorAlgorithm,
          );
      final capacity = slot == null
          ? singleCapacityForDimensions(
              width: image.width,
              height: image.height,
            )
          : slotCapacityForDimensions(
              width: image.width,
              height: image.height,
              policyPositions: policyPositions,
              slot: slot,
            );
      if (payloadLength <= 0 || payloadLength > capacity) {
        throw ToolboxSteganographyException(
          'Hidden image payload is damaged or incomplete.',
          code: invalidLengthCode,
        );
      }
      returned = true;
      return _ImageReadHeader(
        positions: positions,
        nonce: nonce,
        payloadLength: payloadLength,
      );
    } finally {
      wipeSensitiveListBestEffort(bytes);
      wipeSensitiveListBestEffort(expectedMagic);
      if (!returned) {
        wipeSensitiveListBestEffort(nonce);
      }
    }
  }

  Iterable<int> _protocolPositions({
    required img.Image image,
    required int count,
    required SteganographyImageLsbProtocol protocol,
    required CryptoNativeKeyHandle locatorSecret,
    required String purpose,
    Uint8List? nonce,
    int? slot,
    required Iterable<int> excluded,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  }) {
    final excludedSet = Set<int>.from(excluded);
    return slot == null
        ? RandomPositionSequence.withNativeSecretPermutation(
            total: image.width * image.height * 3,
            count: count,
            excluded: excludedSet,
            createPermutation: (candidateCount) => protocol.positionSequence(
              locatorSecret: locatorSecret,
              purpose: purpose,
              width: image.width,
              height: image.height,
              nonce: nonce,
              locatorAlgorithm: locatorAlgorithm,
              total: candidateCount,
              count: count,
            ),
          )
        : SlotPositionSequence.withNativeSecretPermutation(
            total: image.width * image.height * 3,
            count: count,
            slot: slot,
            excluded: excludedSet,
            createPermutation: (candidateCount) => protocol.positionSequence(
              locatorSecret: locatorSecret,
              purpose: purpose,
              width: image.width,
              height: image.height,
              nonce: nonce,
              locatorAlgorithm: locatorAlgorithm,
              total: candidateCount,
              count: count,
            ),
          );
  }

  Uint8List _buildHeader({
    required SteganographyImageLsbProtocol protocol,
    required CryptoNativeKeyHandle locatorSecret,
    required Uint8List nonce,
    required int payloadLength,
    required int width,
    required int height,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  }) {
    final maskedLength =
        payloadLength ^
        protocol.lengthMask(
          locatorSecret: locatorSecret,
          nonce: nonce,
          width: width,
          height: height,
          locatorAlgorithm: locatorAlgorithm,
        );
    return Uint8List.fromList(<int>[
      ...protocol.magic(
        locatorSecret: locatorSecret,
        nonce: nonce,
        width: width,
        height: height,
        locatorAlgorithm: locatorAlgorithm,
      ),
      ...nonce,
      ...encodeUint32BigEndian(maskedLength),
    ]);
  }
}

extension SteganographyImageByteOperations on SteganographyImageLsbEngine {
  void writeBytesAtPositions(
    img.Image image,
    Uint8List bytes,
    Iterable<int> positions, {
    required SteganographyImageLsbProtocol protocol,
    bool match = true,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final totalBits = bytes.length * 8;
    if (positions.length < totalBits) {
      throw const ToolboxSteganographyException(
        'Hidden image payload is damaged or incomplete.',
      );
    }
    revealBudget?.chargePositionProbes(totalBits);
    final iterator = positions.iterator;
    for (var bitIndex = 0; bitIndex < totalBits; bitIndex += 1) {
      if ((bitIndex & 0xffff) == 0) {
        revealBudget?.checkpoint();
      }
      if (!iterator.moveNext()) {
        throw const ToolboxSteganographyException(
          'Hidden image payload is damaged or incomplete.',
        );
      }
      _setLsbAtPosition(
        image,
        iterator.current,
        _bitAt(bytes, bitIndex),
        match: match,
        protocol: protocol,
      );
    }
  }

  Uint8List readBytesAtPositions(
    img.Image image, {
    required int byteCount,
    required Iterable<int> positions,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final totalBits = byteCount * 8;
    if (positions.length < totalBits) {
      throw const ToolboxSteganographyException(
        'Hidden payload is incomplete.',
      );
    }
    revealBudget?.chargeScanBytes(totalBits);
    revealBudget?.chargePositionProbes(totalBits);
    final output = Uint8List(byteCount);
    final iterator = positions.iterator;
    try {
      for (var bitIndex = 0; bitIndex < totalBits; bitIndex += 1) {
        if ((bitIndex & 0xffff) == 0) {
          revealBudget?.checkpoint();
        }
        if (!iterator.moveNext()) {
          throw const ToolboxSteganographyException(
            'Hidden payload is incomplete.',
          );
        }
        output[bitIndex >> 3] |=
            _lsbAtPosition(image, iterator.current) << (7 - (bitIndex & 7));
      }
      return output;
    } on Object {
      wipeSensitiveListBestEffort(output);
      rethrow;
    }
  }

  void clearPositions(
    img.Image image,
    Iterable<int> positions,
    int byteCount, {
    required SteganographyImageLsbProtocol protocol,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final replacement = protocol.randomBytes(byteCount);
    try {
      writeBytesAtPositions(
        image,
        replacement,
        positions,
        match: false,
        protocol: protocol,
        revealBudget: revealBudget,
      );
    } finally {
      wipeSensitiveListBestEffort(replacement);
    }
  }

  void _setLsbAtPosition(
    img.Image image,
    int position,
    int bit, {
    required bool match,
    required SteganographyImageLsbProtocol protocol,
  }) {
    final pixelIndex = position ~/ 3;
    final x = pixelIndex % image.width;
    final y = pixelIndex ~/ image.width;
    final channel = position % 3;
    final pixel = image.getPixel(x, y);
    var r = pixel.r.toInt();
    var g = pixel.g.toInt();
    var b = pixel.b.toInt();
    final a = pixel.a.toInt();
    switch (channel) {
      case 0:
        r = _applyLsb(r, bit, match: match, protocol: protocol);
      case 1:
        g = _applyLsb(g, bit, match: match, protocol: protocol);
      case 2:
        b = _applyLsb(b, bit, match: match, protocol: protocol);
    }
    image.setPixelRgba(x, y, r, g, b, a);
  }

  int _applyLsb(
    int value,
    int bit, {
    required bool match,
    required SteganographyImageLsbProtocol protocol,
  }) {
    final normalized = value & 0xff;
    if ((normalized & 1) == bit) {
      return normalized;
    }
    if (!match) {
      return (normalized & 0xfe) | bit;
    }
    if (normalized <= 0) {
      return 1;
    }
    if (normalized >= 255) {
      return 254;
    }
    return protocol.randomBool() ? normalized + 1 : normalized - 1;
  }

  int _lsbAtPosition(img.Image image, int position) {
    final pixelIndex = position ~/ 3;
    final x = pixelIndex % image.width;
    final y = pixelIndex ~/ image.width;
    final channel = position % 3;
    final pixel = image.getPixel(x, y);
    return switch (channel) {
      0 => pixel.r.toInt() & 1,
      1 => pixel.g.toInt() & 1,
      _ => pixel.b.toInt() & 1,
    };
  }

  int _bitAt(Uint8List bytes, int bitIndex) {
    return (bytes[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1;
  }
}

final class _ImageReadHeader {
  const _ImageReadHeader({
    required this.positions,
    required this.nonce,
    required this.payloadLength,
  });

  final Iterable<int> positions;
  final Uint8List nonce;
  final int payloadLength;
}
