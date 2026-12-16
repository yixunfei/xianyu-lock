import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../services/crypto_native/crypto_native.dart';
import '../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';

import '../application/media_reveal_budget.dart';
import '../domain/steganography_models.dart';
import 'media_lsb_protocol.dart';
import 'position_sequences.dart';
import 'steganography_binary_codec.dart';
import 'wav_carrier.dart';

final class SteganographyWavBlockReadResult {
  const SteganographyWavBlockReadResult({
    required this.block,
    required this.headerSamples,
    required this.payloadSamples,
    required this.policySamples,
    required this.slot,
  });

  final Uint8List block;
  final Iterable<int> headerSamples;
  final Iterable<int> payloadSamples;
  final Iterable<int> policySamples;
  final int? slot;
}

/// WAV-specific low-density LSB placement, capacity, read and clear engine.
///
/// Credential derivation and locator lifecycle remain owned by the application
/// service. This engine only mutates admitted PCM sample positions.
final class SteganographyWavLsbEngine {
  const SteganographyWavLsbEngine({
    required this.policyHeaderLength,
    required this.payloadHeaderLength,
    required this.magicLength,
    required this.nonceLength,
    required this.maximumSampleRatio,
    this.carrierAdapter = const SteganographyWavCarrierAdapter(),
  });

  final int policyHeaderLength;
  final int payloadHeaderLength;
  final int magicLength;
  final int nonceLength;
  final double maximumSampleRatio;
  final SteganographyWavCarrierAdapter carrierAdapter;

  SteganographyWavProfile createProfile(
    Uint8List carrierBytes,
    SteganographyWavCarrier wav, {
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    return carrierAdapter.createProfile(
      carrierBytes,
      wav,
      revealBudget: revealBudget,
      minimumUsableSamples: (policyHeaderLength + payloadHeaderLength) * 8,
    );
  }

  Iterable<int> selectSamples({
    required SteganographyWavCarrier wav,
    required SteganographyWavProfile profile,
    required int count,
    required SteganographyPositionSequence permutation,
    int? slot,
    Iterable<int> excluded = const <int>[],
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    return carrierAdapter.selectSamples(
      wav: wav,
      profile: profile,
      count: count,
      slot: slot,
      excluded: excluded,
      revealBudget: revealBudget,
      permutation: permutation,
    );
  }

  int blockCapacity(
    SteganographyWavProfile profile, {
    required Iterable<int> policySamples,
  }) {
    final budget = _densityLimitedPositionBudget(profile.usableSamples);
    return (budget - policySamples.length - (payloadHeaderLength * 8)) ~/ 8;
  }

  int slotCapacity(
    SteganographyWavProfile profile,
    int slot, {
    required Iterable<int> policySamples,
  }) {
    final slotBudget = _densityLimitedPositionBudget(
      profile.usableSamplesForSlot(slot),
    );
    final reservedPolicy = policySamples
        .where((sample) => sample.isEven == (slot == 0))
        .length;
    return (slotBudget - reservedPolicy - (payloadHeaderLength * 8)) ~/ 8;
  }

  int minimumSamples(int requiredBytes) {
    final requiredPositions =
        (requiredBytes * 8) + ((policyHeaderLength + payloadHeaderLength) * 8);
    return (requiredPositions / maximumSampleRatio).ceil();
  }

  int minimumCarrierBytes(SteganographyWavCarrier wav, int requiredBytes) {
    final minimumFrames =
        (minimumSamples(requiredBytes) + wav.channels - 1) ~/ wav.channels;
    return _carrierBytesForDataLength(wav, minimumFrames * wav.blockAlign);
  }

  int minimumDualSamples({
    required int coverRequiredBytes,
    required int hiddenRequiredBytes,
  }) {
    final policyBits = policyHeaderLength * 8;
    final headerBits = payloadHeaderLength * 8;
    final coverSlotSamples = _minimumDensityLimitedPositions(
      (coverRequiredBytes * 8) + headerBits + policyBits,
    );
    final hiddenSlotSamples = _minimumDensityLimitedPositions(
      (hiddenRequiredBytes * 8) + headerBits + policyBits,
    );
    return math.max(coverSlotSamples * 2, (hiddenSlotSamples * 2) - 1);
  }

  int minimumDualCarrierBytes(
    SteganographyWavCarrier wav, {
    required int coverRequiredBytes,
    required int hiddenRequiredBytes,
  }) {
    final samples = minimumDualSamples(
      coverRequiredBytes: coverRequiredBytes,
      hiddenRequiredBytes: hiddenRequiredBytes,
    );
    final minimumFrames = (samples + wav.channels - 1) ~/ wav.channels;
    return _carrierBytesForDataLength(wav, minimumFrames * wav.blockAlign);
  }

  Iterable<int> policySamples(
    SteganographyWavCarrier wav, {
    required SteganographyPublicPolicyRoundMaterialFactory roundMaterialFactory,
  }) {
    final count = policyHeaderLength * 8;
    if (wav.sampleCount < count) {
      throw const ToolboxSteganographyException('Audio carrier is too small.');
    }
    final metadata = Uint8List.fromList(<int>[
      ...encodeUint32BigEndian(wav.channels),
      ...encodeUint32BigEndian(wav.bitsPerSample),
      ...encodeUint32BigEndian(wav.blockAlign),
      ...encodeUint64BigEndian(wav.dataOffset),
      ...encodeUint64BigEndian(wav.dataLength),
    ]);
    final seed = Uint8List.fromList(
      sha256.convert(<int>[
        ...utf8.encode('cipher_vault_wav_locator_positions_v1'),
        0,
        ...metadata,
      ]).bytes,
    );
    const algorithm = ToolboxSteganographyLocatorAlgorithm.sha256;
    return PublicPolicyPrpPositionSequence(
      total: wav.sampleCount,
      count: count,
      permutation: PublicPolicyCycleWalkingPermutation(
        total: wav.sampleCount,
        roundMaterial: roundMaterialFactory(seed, algorithm),
      ),
    );
  }
}

extension SteganographyWavBlockOperations on SteganographyWavLsbEngine {
  void writeBlock({
    required Uint8List carrierBytes,
    required SteganographyWavCarrier wav,
    required SteganographyWavProfile profile,
    required Iterable<int> policySamples,
    required Uint8List block,
    required CryptoNativeKeyHandle locatorSecret,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
    required Uint8List Function() buildLocatorHeader,
  }) {
    final digest = carrierDigest(carrierBytes, wav);
    final nonce = protocol.randomBytes(nonceLength);
    final usedPositions =
        policySamples.length + (payloadHeaderLength * 8) + (block.length * 8);
    if (usedPositions > _densityLimitedPositionBudget(profile.usableSamples)) {
      throw const ToolboxSteganographyException('Payload is too large.');
    }
    final header = _buildHeader(
      protocol: protocol,
      locatorSecret: locatorSecret,
      nonce: nonce,
      payloadLength: block.length,
      carrierDigest: digest,
      purpose: 'audio',
      locatorAlgorithm: locatorAlgorithm,
    );
    final headerSamples = _protocolSamples(
      wav: wav,
      profile: profile,
      count: header.length * 8,
      protocol: protocol,
      locatorSecret: locatorSecret,
      purpose: 'audio-header',
      carrierDigest: digest,
      excluded: Set<int>.from(policySamples),
      locatorAlgorithm: locatorAlgorithm,
    );
    final payloadSamples = _protocolSamples(
      wav: wav,
      profile: profile,
      count: block.length * 8,
      protocol: protocol,
      locatorSecret: locatorSecret,
      purpose: 'audio-payload',
      carrierDigest: digest,
      nonce: nonce,
      excluded: <int>{...policySamples, ...headerSamples},
      locatorAlgorithm: locatorAlgorithm,
    );
    writeBytesAtSamples(carrierBytes, wav, header, headerSamples);
    writeBytesAtSamples(carrierBytes, wav, block, payloadSamples);
    writeBytesAtSamples(carrierBytes, wav, buildLocatorHeader(), policySamples);
  }

  void writeBlockInSlot({
    required Uint8List carrierBytes,
    required SteganographyWavCarrier wav,
    required SteganographyWavProfile profile,
    required Uint8List block,
    required Uint8List carrierDigest,
    required CryptoNativeKeyHandle locatorSecret,
    required int slot,
    required Iterable<int> policySamples,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
  }) {
    final nonce = protocol.randomBytes(nonceLength);
    final reservedPolicy = policySamples
        .where((sample) => sample.isEven == (slot == 0))
        .length;
    final usedPositions =
        reservedPolicy + (payloadHeaderLength * 8) + (block.length * 8);
    final budget = _densityLimitedPositionBudget(
      profile.usableSamplesForSlot(slot),
    );
    if (usedPositions > budget) {
      throw const ToolboxSteganographyException('Payload is too large.');
    }
    final header = _buildHeader(
      protocol: protocol,
      locatorSecret: locatorSecret,
      nonce: nonce,
      payloadLength: block.length,
      carrierDigest: carrierDigest,
      purpose: 'audio-slot-$slot',
      locatorAlgorithm: locatorAlgorithm,
    );
    final headerSamples = _protocolSamples(
      wav: wav,
      profile: profile,
      count: header.length * 8,
      protocol: protocol,
      locatorSecret: locatorSecret,
      purpose: 'audio-header-slot-$slot',
      carrierDigest: carrierDigest,
      slot: slot,
      excluded: Set<int>.from(policySamples),
      locatorAlgorithm: locatorAlgorithm,
    );
    final payloadSamples = _protocolSamples(
      wav: wav,
      profile: profile,
      count: block.length * 8,
      protocol: protocol,
      locatorSecret: locatorSecret,
      purpose: 'audio-payload-slot-$slot',
      carrierDigest: carrierDigest,
      nonce: nonce,
      slot: slot,
      excluded: <int>{...policySamples, ...headerSamples},
      locatorAlgorithm: locatorAlgorithm,
    );
    writeBytesAtSamples(carrierBytes, wav, header, headerSamples);
    writeBytesAtSamples(carrierBytes, wav, block, payloadSamples);
  }

  SteganographyWavBlockReadResult readBlockWithPolicyReservation({
    required Uint8List carrierBytes,
    required SteganographyWavCarrier wav,
    required SteganographyWavProfile profile,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required Iterable<int> policySamples,
    required Uint8List carrierDigest,
    required SteganographyMediaRevealBudget revealBudget,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
  }) {
    final header = _readHeader(
      carrierBytes: carrierBytes,
      wav: wav,
      profile: profile,
      locatorSecret: locatorSecret,
      slot: slot,
      policySamples: policySamples,
      carrierDigest: carrierDigest,
      revealBudget: revealBudget,
      locatorAlgorithm: locatorAlgorithm,
      protocol: protocol,
    );
    final payloadSamples = _protocolSamples(
      wav: wav,
      profile: profile,
      count: header.payloadLength * 8,
      protocol: protocol,
      locatorSecret: locatorSecret,
      purpose: slot == null ? 'audio-payload' : 'audio-payload-slot-$slot',
      carrierDigest: carrierDigest,
      nonce: header.nonce,
      slot: slot,
      excluded: <int>{...policySamples, ...header.samples},
      revealBudget: revealBudget,
      locatorAlgorithm: locatorAlgorithm,
    );
    return SteganographyWavBlockReadResult(
      block: readBytesAtSamples(
        carrierBytes,
        wav,
        byteCount: header.payloadLength,
        samples: payloadSamples,
        revealBudget: revealBudget,
      ),
      headerSamples: header.samples,
      payloadSamples: payloadSamples,
      policySamples: policySamples,
      slot: slot,
    );
  }
}

extension SteganographyWavByteOperations on SteganographyWavLsbEngine {
  void writeBytesAtSamples(
    Uint8List carrierBytes,
    SteganographyWavCarrier wav,
    Uint8List bytes,
    Iterable<int> samples, {
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final totalBits = bytes.length * 8;
    if (samples.length < totalBits) {
      throw const ToolboxSteganographyException(
        'Hidden payload is damaged or incomplete.',
      );
    }
    revealBudget?.chargePositionProbes(totalBits);
    final iterator = samples.iterator;
    for (var bitIndex = 0; bitIndex < totalBits; bitIndex += 1) {
      if ((bitIndex & 0xffff) == 0) {
        revealBudget?.checkpoint();
      }
      if (!iterator.moveNext()) {
        throw const ToolboxSteganographyException(
          'Hidden payload is damaged or incomplete.',
        );
      }
      _setLsbAtSample(
        carrierBytes,
        wav,
        iterator.current,
        _bitAt(bytes, bitIndex),
      );
    }
  }

  Uint8List readBytesAtSamples(
    Uint8List carrierBytes,
    SteganographyWavCarrier wav, {
    required int byteCount,
    required Iterable<int> samples,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final totalBits = byteCount * 8;
    if (samples.length < totalBits) {
      throw const ToolboxSteganographyException(
        'Hidden audio payload is incomplete.',
      );
    }
    revealBudget?.chargeScanBytes(totalBits);
    final output = Uint8List(byteCount);
    final iterator = samples.iterator;
    for (var bitIndex = 0; bitIndex < totalBits; bitIndex += 1) {
      if ((bitIndex & 0xffff) == 0) {
        revealBudget?.checkpoint();
      }
      if (!iterator.moveNext()) {
        throw const ToolboxSteganographyException(
          'Hidden audio payload is incomplete.',
        );
      }
      output[bitIndex >> 3] |=
          _lsbAtSample(carrierBytes, wav, iterator.current) <<
          (7 - (bitIndex & 7));
    }
    return output;
  }

  void clearSamples(
    Uint8List output,
    SteganographyWavCarrier wav,
    Iterable<int> samples,
    int byteCount, {
    required Uint8List Function(int length) randomBytes,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final replacement = randomBytes(byteCount);
    try {
      writeBytesAtSamples(
        output,
        wav,
        replacement,
        samples,
        revealBudget: revealBudget,
      );
    } finally {
      wipeSensitiveListBestEffort(replacement);
    }
  }

  Uint8List carrierDigest(
    Uint8List carrierBytes,
    SteganographyWavCarrier wav, {
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    revealBudget?.chargeScanBytes(carrierBytes.length);
    final output = _DigestSink();
    final input = sha256.startChunkedConversion(output);
    input.add(<int>[
      ...utf8.encode('cipher_vault_stego_wav_digest_v1'),
      0,
      ...encodeUint32BigEndian(wav.channels),
      ...encodeUint32BigEndian(wav.bitsPerSample),
      ...encodeUint32BigEndian(wav.blockAlign),
      ...encodeUint32BigEndian(wav.dataLength),
      0,
    ]);
    if (wav.dataOffset > 0) {
      input.add(Uint8List.sublistView(carrierBytes, 0, wav.dataOffset));
    }
    _addMaskedSampleData(input, carrierBytes, wav, revealBudget);
    final dataEnd = wav.dataOffset + wav.dataLength;
    if (dataEnd < carrierBytes.length) {
      input.add(Uint8List.sublistView(carrierBytes, dataEnd));
    }
    input.close();
    return Uint8List.fromList(output.value.bytes);
  }

  void _addMaskedSampleData(
    ByteConversionSink input,
    Uint8List carrierBytes,
    SteganographyWavCarrier wav,
    SteganographyMediaRevealBudget? revealBudget,
  ) {
    const chunkSize = 8192;
    final dataEnd = wav.dataOffset + wav.dataLength;
    for (var offset = wav.dataOffset; offset < dataEnd; offset += chunkSize) {
      revealBudget?.checkpoint();
      final end = math.min(offset + chunkSize, dataEnd).toInt();
      final chunk = Uint8List.fromList(
        Uint8List.sublistView(carrierBytes, offset, end),
      );
      final phase = (offset - wav.dataOffset) % wav.bytesPerSample;
      final firstSampleOffset = phase == 0 ? 0 : wav.bytesPerSample - phase;
      for (
        var sampleOffset = firstSampleOffset;
        sampleOffset < chunk.length;
        sampleOffset += wav.bytesPerSample
      ) {
        chunk[sampleOffset] &= 0xfe;
      }
      input.add(chunk);
    }
  }

  _WavReadHeader _readHeader({
    required Uint8List carrierBytes,
    required SteganographyWavCarrier wav,
    required SteganographyWavProfile profile,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required Iterable<int> policySamples,
    required Uint8List carrierDigest,
    required SteganographyMediaRevealBudget revealBudget,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaLsbProtocol protocol,
  }) {
    final purpose = slot == null ? 'audio' : 'audio-slot-$slot';
    final samples = _protocolSamples(
      wav: wav,
      profile: profile,
      count: payloadHeaderLength * 8,
      protocol: protocol,
      locatorSecret: locatorSecret,
      purpose: slot == null ? 'audio-header' : 'audio-header-slot-$slot',
      carrierDigest: carrierDigest,
      slot: slot,
      excluded: Set<int>.from(policySamples),
      revealBudget: revealBudget,
      locatorAlgorithm: locatorAlgorithm,
    );
    final bytes = readBytesAtSamples(
      carrierBytes,
      wav,
      byteCount: payloadHeaderLength,
      samples: samples,
      revealBudget: revealBudget,
    );
    final nonce = Uint8List.fromList(
      bytes.sublist(magicLength, magicLength + nonceLength),
    );
    final expectedMagic = protocol.magic(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      locatorSecret: locatorSecret,
      nonce: nonce,
      carrierDigest: carrierDigest,
      purpose: purpose,
      locatorAlgorithm: locatorAlgorithm,
    );
    if (!constantTimeBytesEqual(bytes.sublist(0, magicLength), expectedMagic)) {
      throw const ToolboxSteganographyException(
        'No hidden audio payload found.',
        code: ToolboxSteganographyErrorCode.authentication,
      );
    }
    final maskedLength = readUint32BigEndian(bytes, magicLength + nonceLength);
    final payloadLength =
        maskedLength ^
        protocol.lengthMask(
          mediaKind: ToolboxSteganographyMediaKind.audio,
          locatorSecret: locatorSecret,
          nonce: nonce,
          carrierDigest: carrierDigest,
          purpose: purpose,
          locatorAlgorithm: locatorAlgorithm,
        );
    final capacity = slot == null
        ? blockCapacity(profile, policySamples: policySamples)
        : slotCapacity(profile, slot, policySamples: policySamples);
    if (payloadLength <= 0 || payloadLength > capacity) {
      throw const ToolboxSteganographyException(
        'Hidden audio payload is damaged or incomplete.',
      );
    }
    return _WavReadHeader(
      samples: samples,
      nonce: nonce,
      payloadLength: payloadLength,
    );
  }

  Iterable<int> _protocolSamples({
    required SteganographyWavCarrier wav,
    required SteganographyWavProfile profile,
    required int count,
    required SteganographyMediaLsbProtocol protocol,
    required CryptoNativeKeyHandle locatorSecret,
    required String purpose,
    required Uint8List carrierDigest,
    Uint8List? nonce,
    int? slot,
    required Iterable<int> excluded,
    SteganographyMediaRevealBudget? revealBudget,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  }) {
    final domain = slot == null
        ? wav.sampleCount
        : (wav.sampleCount + (slot == 0 ? 1 : 0)) ~/ 2;
    final permutation = protocol.positionSequence(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      locatorSecret: locatorSecret,
      purpose: purpose,
      carrierDigest: carrierDigest,
      nonce: nonce,
      locatorAlgorithm: locatorAlgorithm,
      total: domain,
      count: domain,
    );
    return selectSamples(
      wav: wav,
      profile: profile,
      count: count,
      slot: slot,
      excluded: excluded,
      revealBudget: revealBudget,
      permutation: permutation,
    );
  }

  Uint8List _buildHeader({
    required SteganographyMediaLsbProtocol protocol,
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
          mediaKind: ToolboxSteganographyMediaKind.audio,
          locatorSecret: locatorSecret,
          nonce: nonce,
          carrierDigest: carrierDigest,
          purpose: purpose,
          locatorAlgorithm: locatorAlgorithm,
        );
    return Uint8List.fromList(<int>[
      ...protocol.magic(
        mediaKind: ToolboxSteganographyMediaKind.audio,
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

  int _minimumDensityLimitedPositions(int requiredBudget) {
    var positions = (requiredBudget / maximumSampleRatio).ceil();
    while (_densityLimitedPositionBudget(positions) < requiredBudget) {
      positions += 1;
    }
    return positions;
  }

  int _densityLimitedPositionBudget(int positions) {
    if (positions <= 0) {
      return 0;
    }
    return math.max(0, (positions * maximumSampleRatio).floor());
  }

  int _carrierBytesForDataLength(SteganographyWavCarrier wav, int dataBytes) {
    final oldDataPadding = wav.dataLength.isOdd ? 1 : 0;
    final newDataPadding = dataBytes.isOdd ? 1 : 0;
    final containerOverhead =
        wav.carrierLength - wav.dataLength - oldDataPadding;
    return containerOverhead + dataBytes + newDataPadding;
  }

  void _setLsbAtSample(
    Uint8List carrierBytes,
    SteganographyWavCarrier wav,
    int sample,
    int bit,
  ) {
    final offset = wav.dataOffset + (sample * wav.bytesPerSample);
    if (sample < 0 || offset >= wav.dataOffset + wav.dataLength) {
      throw const ToolboxSteganographyException(
        'Hidden payload is damaged or incomplete.',
      );
    }
    carrierBytes[offset] = (carrierBytes[offset] & 0xfe) | bit;
  }

  int _lsbAtSample(
    Uint8List carrierBytes,
    SteganographyWavCarrier wav,
    int sample,
  ) {
    final offset = wav.dataOffset + (sample * wav.bytesPerSample);
    if (sample < 0 || offset >= wav.dataOffset + wav.dataLength) {
      throw const ToolboxSteganographyException(
        'Hidden audio payload is damaged or incomplete.',
      );
    }
    return carrierBytes[offset] & 1;
  }

  int _bitAt(Uint8List bytes, int bitIndex) {
    return (bytes[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1;
  }
}

final class _WavReadHeader {
  const _WavReadHeader({
    required this.samples,
    required this.nonce,
    required this.payloadLength,
  });

  final Iterable<int> samples;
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
