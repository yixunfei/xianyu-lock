import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';

import '../../../services/crypto_native/crypto_native.dart';
import '../domain/steganography_models.dart';

abstract class SteganographyPositionSequence extends Iterable<int> {
  const SteganographyPositionSequence();

  @override
  int get length;
}

/// Re-iterable view over an opaque Rust permutation session. Only bounded
/// position batches cross FFI; PRF seeds, round material, ChaCha state and
/// Feistel tables remain in locked native memory.
final class NativePrpPositionSequence extends SteganographyPositionSequence {
  const NativePrpPositionSequence({
    required this.createSession,
    required this.length,
  });

  final CryptoNativeStegoPositionSession Function() createSession;

  @override
  final int length;

  @override
  Iterator<int> get iterator =>
      _NativePrpPositionIterator(createSession(), length);
}

abstract interface class DisposablePositionIterator implements Iterator<int> {
  void dispose();
}

final class _NativePrpPositionIterator implements DisposablePositionIterator {
  _NativePrpPositionIterator(this._session, this._length);

  static const int _batchSize = 4096;

  final CryptoNativeStegoPositionSession _session;
  final int _length;
  Uint32List _batch = Uint32List(0);
  int _batchOffset = 0;
  int _nextStart = 0;
  int _current = 0;
  bool _disposed = false;

  @override
  int get current => _current;

  @override
  bool moveNext() {
    if (_batchOffset >= _batch.length) {
      if (_nextStart >= _length) {
        dispose();
        return false;
      }
      try {
        final nextBatch = _session.readBatch(
          start: _nextStart,
          maximumPositions: _batchSize,
        );
        wipeSensitiveListBestEffort(_batch);
        _batch = nextBatch;
      } on Object {
        dispose();
        rethrow;
      }
      if (_batch.isEmpty) {
        dispose();
        throw StateError('Native position session ended before its length.');
      }
      _batchOffset = 0;
      _nextStart += _batch.length;
    }
    _current = _batch[_batchOffset];
    _batchOffset += 1;
    return true;
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    wipeSensitiveListBestEffort(_batch);
    _batch = Uint32List(0);
    _session.dispose();
  }
}

class OffsetPositionSequence extends SteganographyPositionSequence {
  const OffsetPositionSequence(this.offset, this.source);

  final int offset;
  final Iterable<int> source;

  @override
  int get length => source.length;

  @override
  Iterator<int> get iterator =>
      source.map((position) => offset + position).iterator;
}

/// Round material for deterministic public-format policy positions.
///
/// Callers must derive this only from public carrier structure such as image
/// dimensions, WAV layout, or ISO BMFF offsets. Locator secrets must stay in
/// [NativePrpPositionSequence] and must never enter this Dart implementation.
typedef PublicPolicyRoundMaterial = Uint8List Function(Uint8List context);

/// A collision-free deterministic walk for public policy positions.
///
/// The underlying permutation is an eight-round minimum-width Feistel network
/// restricted to the exact range with cycle walking. Its memory use is bounded
/// by the square root of the hard carrier domain (under 192 KiB for 27 bits),
/// independent of [count], and it avoids the linear fingerprint of an affine
/// `start + index * step` walk. This class is not a fallback for secret,
/// locator-keyed positions; those fail closed through [NativePrpPositionSequence].
final class PublicPolicyPrpPositionSequence
    extends SteganographyPositionSequence {
  factory PublicPolicyPrpPositionSequence({
    required int total,
    required int count,
    required PublicPolicyCycleWalkingPermutation permutation,
  }) {
    if (total <= 0 ||
        count < 0 ||
        count > total ||
        permutation.total != total) {
      throw const ToolboxSteganographyException(
        'Hidden media payload is damaged or incomplete.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return PublicPolicyPrpPositionSequence._(
      count: count,
      permutation: permutation,
    );
  }

  const PublicPolicyPrpPositionSequence._({
    required this.count,
    required this.permutation,
  });

  final int count;
  final PublicPolicyCycleWalkingPermutation permutation;

  @override
  int get length => count;

  @override
  Iterator<int> get iterator => _generate().iterator;

  Iterable<int> _generate() sync* {
    for (var index = 0; index < count; index += 1) {
      yield permutation.permute(index);
    }
  }
}

final class PublicPolicyCycleWalkingPermutation {
  factory PublicPolicyCycleWalkingPermutation({
    required int total,
    required PublicPolicyRoundMaterial roundMaterial,
  }) {
    if (total <= 0 || total > (1 << maxBlockBits)) {
      throw const ToolboxSteganographyException(
        'Steganography position domain exceeds the resource limit.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    return PublicPolicyCycleWalkingPermutation._(
      total: total,
      block: PublicPolicyFeistelPermutation(
        total: total,
        roundMaterial: roundMaterial,
      ),
    );
  }

  const PublicPolicyCycleWalkingPermutation._({
    required this.total,
    required this.block,
  });

  static const int maxBlockBits = 30;
  static const int maxCycleWalks = 256;

  final int total;
  final PublicPolicyFeistelPermutation block;

  int get tableBytes => block.tableBytes;

  int permute(int input) {
    if (input < 0 || input >= total) {
      throw const ToolboxSteganographyException(
        'Hidden media payload is damaged or incomplete.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    var value = input;
    for (var walk = 0; walk < maxCycleWalks; walk += 1) {
      value = block.permute(value);
      if (value < total) {
        return value;
      }
    }
    throw const ToolboxSteganographyException(
      'Steganography position permutation exceeded the resource limit.',
      code: ToolboxSteganographyErrorCode.resourceLimit,
    );
  }
}

final class PublicPolicyFeistelPermutation {
  factory PublicPolicyFeistelPermutation({
    required int total,
    required PublicPolicyRoundMaterial roundMaterial,
  }) {
    final bitWidth = (total - 1).bitLength;
    if (bitWidth == 0) {
      return const PublicPolicyFeistelPermutation._(
        bitWidth: 0,
        leftBits: 0,
        rightBits: 0,
        rightMask: 0,
        swapBit: 0,
        tables: <Uint16List>[],
      );
    }
    final leftBits = bitWidth ~/ 2;
    final rightBits = bitWidth - leftBits;
    if (bitWidth == 1) {
      final material = roundMaterial(
        _positionRoundContext(
          total: total,
          bitWidth: bitWidth,
          leftBits: leftBits,
          rightBits: rightBits,
          round: 0,
        ),
      );
      try {
        if (material.length != roundMaterialBytes) {
          throw const ToolboxSteganographyException(
            'Steganography position PRF returned an invalid length.',
            code: ToolboxSteganographyErrorCode.invalidFormat,
          );
        }
        return PublicPolicyFeistelPermutation._(
          bitWidth: bitWidth,
          leftBits: leftBits,
          rightBits: rightBits,
          rightMask: 1,
          swapBit: material[0] & 1,
          tables: const <Uint16List>[],
        );
      } finally {
        wipeSensitiveListBestEffort(material);
      }
    }

    final tables = <Uint16List>[];
    for (var round = 0; round < roundCount; round += 1) {
      final inputBits = round.isEven ? rightBits : leftBits;
      final outputBits = round.isEven ? leftBits : rightBits;
      final entryCount = 1 << inputBits;
      final outputMask = (1 << outputBits) - 1;
      final material = roundMaterial(
        _positionRoundContext(
          total: total,
          bitWidth: bitWidth,
          leftBits: leftBits,
          rightBits: rightBits,
          round: round,
        ),
      );
      if (material.length != roundMaterialBytes) {
        wipeSensitiveListBestEffort(material);
        throw const ToolboxSteganographyException(
          'Steganography position PRF returned an invalid length.',
          code: ToolboxSteganographyErrorCode.invalidFormat,
        );
      }
      final key = Uint8List.fromList(material.sublist(0, 32));
      final nonce = Uint8List.fromList(material.sublist(32, 44));
      Uint8List? stream;
      try {
        stream = CryptoNative.chacha20Keystream(
          key: key,
          nonce: nonce,
          outputLength: entryCount * 2,
        );
        final table = Uint16List(entryCount);
        for (var index = 0; index < entryCount; index += 1) {
          table[index] =
              ((stream[index * 2] << 8) | stream[index * 2 + 1]) & outputMask;
        }
        tables.add(table);
      } finally {
        wipeSensitiveListBestEffort(material);
        wipeSensitiveListBestEffort(key);
        wipeSensitiveListBestEffort(nonce);
        wipeSensitiveListBestEffort(stream);
      }
    }
    return PublicPolicyFeistelPermutation._(
      bitWidth: bitWidth,
      leftBits: leftBits,
      rightBits: rightBits,
      rightMask: (1 << rightBits) - 1,
      swapBit: 0,
      tables: List<Uint16List>.unmodifiable(tables),
    );
  }

  const PublicPolicyFeistelPermutation._({
    required this.bitWidth,
    required this.leftBits,
    required this.rightBits,
    required this.rightMask,
    required this.swapBit,
    required this.tables,
  });

  static const int roundCount = 8;
  static const int roundMaterialBytes = 44;

  final int bitWidth;
  final int leftBits;
  final int rightBits;
  final int rightMask;
  final int swapBit;
  final List<Uint16List> tables;

  int get tableBytes =>
      tables.fold<int>(0, (total, table) => total + table.lengthInBytes);

  int permute(int input) {
    if (bitWidth == 0) {
      return 0;
    }
    if (bitWidth == 1) {
      return input ^ swapBit;
    }
    var left = input >> rightBits;
    var right = input & rightMask;
    for (var round = 0; round < roundCount; round += 1) {
      final nextLeft = right;
      final nextRight = left ^ tables[round][right];
      left = nextLeft;
      right = nextRight;
    }
    return (left << rightBits) | right;
  }
}

Uint8List _positionRoundContext({
  required int total,
  required int bitWidth,
  required int leftBits,
  required int rightBits,
  required int round,
}) {
  final context = Uint8List(12);
  final data = ByteData.sublistView(context);
  data.setUint32(0, total, Endian.big);
  context[4] = bitWidth;
  context[5] = leftBits;
  context[6] = rightBits;
  context[7] = round;
  data.setUint32(8, PublicPolicyFeistelPermutation.roundCount, Endian.big);
  return context;
}

/// Deterministic WAV sample selection backed by a one-bit eligibility map.
/// The PRP visits every sample ordinal at most once, so adversarially sparse PCM
/// cannot trigger retry storms or a carrier-sized boxed integer list.

class RandomPositionSequence extends SteganographyPositionSequence {
  factory RandomPositionSequence.forPublicPolicy({
    required int total,
    required int count,
    required Set<int> excluded,
    required PublicPolicyRoundMaterial roundMaterial,
  }) {
    if (total < 0 || count < 0) {
      throw const ToolboxSteganographyException(
        'Hidden image payload is damaged or incomplete.',
      );
    }
    for (final position in excluded) {
      if (position < 0 || position >= total) {
        throw const ToolboxSteganographyException(
          'Hidden image payload is damaged or incomplete.',
        );
      }
    }
    if (count > total - excluded.length) {
      throw const ToolboxSteganographyException(
        'Hidden image payload is damaged or incomplete.',
      );
    }
    final excludedPositions = excluded.toList(growable: false)..sort();
    return RandomPositionSequence._(
      total: total,
      count: count,
      candidateCount: total - excludedPositions.length,
      excludedPositions: List<int>.unmodifiable(excludedPositions),
      ordinals: count == 0
          ? null
          : PublicPolicyPrpPositionSequence(
              total: total - excludedPositions.length,
              count: count,
              permutation: PublicPolicyCycleWalkingPermutation(
                total: total - excludedPositions.length,
                roundMaterial: roundMaterial,
              ),
            ),
    );
  }

  factory RandomPositionSequence.withNativeSecretPermutation({
    required int total,
    required int count,
    required Set<int> excluded,
    required SteganographyPositionSequence Function(int candidateCount)
    createPermutation,
  }) {
    if (total < 0 || count < 0) {
      throw const ToolboxSteganographyException(
        'Hidden image payload is damaged or incomplete.',
      );
    }
    for (final position in excluded) {
      if (position < 0 || position >= total) {
        throw const ToolboxSteganographyException(
          'Hidden image payload is damaged or incomplete.',
        );
      }
    }
    if (count > total - excluded.length) {
      throw const ToolboxSteganographyException(
        'Hidden image payload is damaged or incomplete.',
      );
    }
    final excludedPositions = excluded.toList(growable: false)..sort();
    final candidateCount = total - excludedPositions.length;
    final ordinals = count == 0 ? null : createPermutation(candidateCount);
    if (ordinals != null && ordinals.length != count) {
      throw const ToolboxSteganographyException(
        'Native position permutation returned an invalid length.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return RandomPositionSequence._(
      total: total,
      count: count,
      candidateCount: candidateCount,
      excludedPositions: List<int>.unmodifiable(excludedPositions),
      ordinals: ordinals,
    );
  }

  const RandomPositionSequence._({
    required this.total,
    required this.count,
    required this.candidateCount,
    required this.excludedPositions,
    required this.ordinals,
  });

  final int total;
  final int count;
  final int candidateCount;
  final List<int> excludedPositions;
  final Iterable<int>? ordinals;

  @override
  int get length => count;

  @override
  Iterator<int> get iterator => _generate().iterator;

  Iterable<int> _generate() sync* {
    if (count == 0) {
      return;
    }
    for (final ordinal in ordinals!) {
      yield _candidatePosition(ordinal);
    }
  }

  int _candidatePosition(int candidateIndex) {
    var low = candidateIndex;
    var high = candidateIndex + excludedPositions.length;
    while (low < high) {
      final middle = (low + high) >> 1;
      final removed = _upperBound(excludedPositions, middle);
      if (middle - removed < candidateIndex) {
        low = middle + 1;
      } else {
        high = middle;
      }
    }
    if (low < 0 || low >= total) {
      throw const ToolboxSteganographyException(
        'Hidden image payload is damaged or incomplete.',
      );
    }
    return low;
  }
}

class SlotPositionSequence extends SteganographyPositionSequence {
  factory SlotPositionSequence.forPublicPolicy({
    required int total,
    required int count,
    required int slot,
    required Set<int> excluded,
    required PublicPolicyRoundMaterial roundMaterial,
  }) {
    if (total < 0 || count < 0 || (slot != 0 && slot != 1)) {
      throw const ToolboxSteganographyException(
        'Hidden image payload is damaged or incomplete.',
      );
    }
    final excludedOrdinals = <int>[];
    for (final position in excluded) {
      if (position < 0 || position >= total) {
        throw const ToolboxSteganographyException(
          'Hidden image payload is damaged or incomplete.',
        );
      }
      if (position.isEven == (slot == 0)) {
        excludedOrdinals.add((position - slot) ~/ 2);
      }
    }
    excludedOrdinals.sort();
    final baseCount = (total + (slot == 0 ? 1 : 0)) ~/ 2;
    final candidateCount = baseCount - excludedOrdinals.length;
    if (count > candidateCount) {
      throw const ToolboxSteganographyException(
        'Hidden image payload is damaged or incomplete.',
      );
    }
    return SlotPositionSequence._(
      total: total,
      count: count,
      slot: slot,
      candidateCount: candidateCount,
      excludedOrdinals: List<int>.unmodifiable(excludedOrdinals),
      ordinals: count == 0
          ? null
          : PublicPolicyPrpPositionSequence(
              total: candidateCount,
              count: count,
              permutation: PublicPolicyCycleWalkingPermutation(
                total: candidateCount,
                roundMaterial: roundMaterial,
              ),
            ),
    );
  }

  factory SlotPositionSequence.withNativeSecretPermutation({
    required int total,
    required int count,
    required int slot,
    required Set<int> excluded,
    required SteganographyPositionSequence Function(int candidateCount)
    createPermutation,
  }) {
    if (total < 0 || count < 0 || (slot != 0 && slot != 1)) {
      throw const ToolboxSteganographyException(
        'Hidden image payload is damaged or incomplete.',
      );
    }
    final excludedOrdinals = <int>[];
    for (final position in excluded) {
      if (position < 0 || position >= total) {
        throw const ToolboxSteganographyException(
          'Hidden image payload is damaged or incomplete.',
        );
      }
      if (position.isEven == (slot == 0)) {
        excludedOrdinals.add((position - slot) ~/ 2);
      }
    }
    excludedOrdinals.sort();
    final baseCount = (total + (slot == 0 ? 1 : 0)) ~/ 2;
    final candidateCount = baseCount - excludedOrdinals.length;
    if (count > candidateCount) {
      throw const ToolboxSteganographyException(
        'Hidden image payload is damaged or incomplete.',
      );
    }
    final ordinals = count == 0 ? null : createPermutation(candidateCount);
    if (ordinals != null && ordinals.length != count) {
      throw const ToolboxSteganographyException(
        'Native position permutation returned an invalid length.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return SlotPositionSequence._(
      total: total,
      count: count,
      slot: slot,
      candidateCount: candidateCount,
      excludedOrdinals: List<int>.unmodifiable(excludedOrdinals),
      ordinals: ordinals,
    );
  }

  const SlotPositionSequence._({
    required this.total,
    required this.count,
    required this.slot,
    required this.candidateCount,
    required this.excludedOrdinals,
    required this.ordinals,
  });

  final int total;
  final int count;
  final int slot;
  final int candidateCount;
  final List<int> excludedOrdinals;
  final Iterable<int>? ordinals;

  @override
  int get length => count;

  @override
  Iterator<int> get iterator => _generate().iterator;

  Iterable<int> _generate() sync* {
    if (count == 0) {
      return;
    }
    for (final ordinal in ordinals!) {
      yield _candidatePosition(ordinal);
    }
  }

  int _candidatePosition(int candidateIndex) {
    var low = candidateIndex;
    var high = candidateIndex + excludedOrdinals.length;
    while (low < high) {
      final middle = (low + high) >> 1;
      final removed = _upperBound(excludedOrdinals, middle);
      if (middle - removed < candidateIndex) {
        low = middle + 1;
      } else {
        high = middle;
      }
    }
    final position = slot + low * 2;
    if (position < 0 || position >= total) {
      throw const ToolboxSteganographyException(
        'Hidden image payload is damaged or incomplete.',
      );
    }
    return position;
  }
}

int _upperBound(List<int> sorted, int value) {
  var low = 0;
  var high = sorted.length;
  while (low < high) {
    final middle = (low + high) >> 1;
    if (sorted[middle] <= value) {
      low = middle + 1;
    } else {
      high = middle;
    }
  }
  return low;
}
