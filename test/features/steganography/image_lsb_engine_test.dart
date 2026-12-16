import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;

import 'package:cipher_vault_toolbox/src/features/steganography/application/media_reveal_budget.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/image_lsb_engine.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/image_lsb_protocol.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/position_sequences.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_binary_codec.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';

const _engine = SteganographyImageLsbEngine(
  policyHeaderLength: 8,
  payloadHeaderLength: 12,
  magicLength: 4,
  nonceLength: 4,
);

void main() {
  group('SteganographyImageLsbEngine', () {
    _registerCapacityTests();
    _registerSingleLayerTests();
    _registerDualLayerTests();
    _registerBudgetTests();
  });
}

void _registerCapacityTests() {
  test('derives stable policy positions and slot capacities', () {
    final protocol = _DeterministicImageProtocol();
    final first = _engine
        .policyPositionsForDimensions(width: 48, height: 48, protocol: protocol)
        .toList(growable: false);
    final second = _engine
        .policyPositionsForDimensions(width: 48, height: 48, protocol: protocol)
        .toList(growable: false);

    expect(second, first);
    expect(first.toSet(), hasLength(first.length));
    expect(
      _engine.slotCapacityForDimensions(
        width: 48,
        height: 48,
        policyPositions: first,
        slot: 0,
      ),
      greaterThan(0),
    );
    expect(_engine.minimumSingleLayerPixels(64), greaterThan(64));
  });
}

void _registerSingleLayerTests() {
  test('round trips, preserves alpha, and clears an authenticated block', () {
    final protocol = _DeterministicImageProtocol();
    final image = _boundaryImage();
    final original = img.Image.from(image);
    final secret = _TestKeyHandle(
      Uint8List.fromList(List<int>.generate(32, (i) => i + 1)),
    );
    final block = Uint8List.fromList(<int>[1, 3, 5, 7, 9, 11]);

    _engine.writeBlock(
      image: image,
      block: block,
      locatorSecret: secret,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      protocol: protocol,
      buildLocatorHeader: () => Uint8List(8),
    );
    final policy = _engine.policyPositions(image, protocol: protocol);
    final read = _engine.readBlockWithPolicyReservation(
      image: image,
      locatorSecret: secret,
      slot: null,
      policyPositions: policy,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      protocol: protocol,
    );

    expect(read.block, block);
    _expectMatchingBoundariesAndAlpha(image, original);
    expect(
      _engine.clearBlockWithPolicyReservation(
        image: image,
        locatorSecret: secret,
        slot: null,
        policyPositions: policy,
        locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
        protocol: protocol,
        randomPolicyDecoy: () => Uint8List.fromList(List<int>.filled(8, 0xa5)),
      ),
      isTrue,
    );
    expect(
      () => _engine.readBlockWithPolicyReservation(
        image: image,
        locatorSecret: secret,
        slot: null,
        policyPositions: policy,
        locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
        protocol: protocol,
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
  });

  test('rejects a wrong locator secret', () {
    final protocol = _DeterministicImageProtocol();
    final image = _boundaryImage();
    final secret = _TestKeyHandle(Uint8List.fromList(List<int>.filled(32, 7)));
    _engine.writeBlock(
      image: image,
      block: Uint8List.fromList(<int>[4, 2]),
      locatorSecret: secret,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      protocol: protocol,
      buildLocatorHeader: () => Uint8List(8),
    );

    expect(
      () => _engine.readBlockWithPolicyReservation(
        image: image,
        locatorSecret: _TestKeyHandle(
          Uint8List.fromList(List<int>.filled(32, 8)),
        ),
        slot: null,
        policyPositions: _engine.policyPositions(image, protocol: protocol),
        locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
        protocol: protocol,
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.authentication,
        ),
      ),
    );
  });
}

void _registerDualLayerTests() {
  test('keeps even and odd slots independently readable', () {
    final protocol = _DeterministicImageProtocol();
    final image = _boundaryImage();
    final policy = _engine.policyPositions(image, protocol: protocol);
    final coverSecret = _TestKeyHandle(
      Uint8List.fromList(List<int>.filled(32, 0x31)),
    );
    final hiddenSecret = _TestKeyHandle(
      Uint8List.fromList(List<int>.filled(32, 0x52)),
    );
    final cover = Uint8List.fromList(<int>[1, 2, 3]);
    final hidden = Uint8List.fromList(<int>[8, 9, 10, 11]);

    _engine.writeBlockInSlot(
      image: image,
      block: hidden,
      locatorSecret: hiddenSecret,
      slot: 0,
      policyPositions: policy,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      protocol: protocol,
    );
    _engine.writeBlockInSlot(
      image: image,
      block: cover,
      locatorSecret: coverSecret,
      slot: 1,
      policyPositions: policy,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      protocol: protocol,
    );

    expect(
      _engine
          .readBlockWithPolicyReservation(
            image: image,
            locatorSecret: coverSecret,
            slot: 1,
            policyPositions: policy,
            locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
            protocol: protocol,
          )
          .block,
      cover,
    );
    expect(
      _engine
          .readBlockWithPolicyReservation(
            image: image,
            locatorSecret: hiddenSecret,
            slot: 0,
            policyPositions: policy,
            locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
            protocol: protocol,
          )
          .block,
      hidden,
    );
  });
}

void _registerBudgetTests() {
  test('fails closed when the reveal deadline has expired', () {
    final protocol = _DeterministicImageProtocol();
    final image = _boundaryImage();
    final secret = _TestKeyHandle(
      Uint8List.fromList(List<int>.filled(32, 0x44)),
    );
    _engine.writeBlock(
      image: image,
      block: Uint8List.fromList(<int>[1, 2, 3]),
      locatorSecret: secret,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      protocol: protocol,
      buildLocatorHeader: () => Uint8List(8),
    );
    final budget = SteganographyMediaRevealBudget(
      256,
      mediaKind: ToolboxSteganographyMediaKind.image,
      clockMicros: () => 2,
      deadlineEpochMicros: 1,
    );

    expect(
      () => _engine.readBlockWithPolicyReservation(
        image: image,
        locatorSecret: secret,
        slot: null,
        policyPositions: _engine.policyPositions(image, protocol: protocol),
        locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
        protocol: protocol,
        revealBudget: budget,
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.resourceLimit,
        ),
      ),
    );
  });
}

img.Image _boundaryImage() {
  final image = img.Image(width: 48, height: 48, numChannels: 4);
  for (var y = 0; y < image.height; y += 1) {
    for (var x = 0; x < image.width; x += 1) {
      final low = (x + y).isEven;
      image.setPixelRgba(x, y, low ? 0 : 255, low ? 255 : 0, low ? 0 : 255, 73);
    }
  }
  return image;
}

void _expectMatchingBoundariesAndAlpha(img.Image actual, img.Image original) {
  for (var y = 0; y < actual.height; y += 1) {
    for (var x = 0; x < actual.width; x += 1) {
      final current = actual.getPixel(x, y);
      final before = original.getPixel(x, y);
      expect(
        (current.r.toInt() - before.r.toInt()).abs(),
        lessThanOrEqualTo(1),
      );
      expect(
        (current.g.toInt() - before.g.toInt()).abs(),
        lessThanOrEqualTo(1),
      );
      expect(
        (current.b.toInt() - before.b.toInt()).abs(),
        lessThanOrEqualTo(1),
      );
      expect(current.a.toInt(), before.a.toInt());
    }
  }
}

final class _DeterministicImageProtocol
    implements SteganographyImageLsbProtocol {
  var _randomCounter = 0;
  var _boolCounter = 0;

  @override
  Uint8List randomBytes(int length) {
    final start = _randomCounter++;
    return Uint8List.fromList(
      List<int>.generate(length, (index) => (start + index + 1) & 0xff),
    );
  }

  @override
  bool randomBool() => (_boolCounter++ & 1) == 0;

  @override
  PublicPolicyRoundMaterial publicPolicyRoundMaterial(
    Uint8List seed,
    ToolboxSteganographyLocatorAlgorithm algorithm,
  ) {
    return (context) => Uint8List.fromList(
      sha512
          .convert(<int>[...seed, algorithm.formatCode, ...context])
          .bytes
          .sublist(0, PublicPolicyFeistelPermutation.roundMaterialBytes),
    );
  }

  @override
  Uint8List magic({
    required CryptoNativeKeyHandle locatorSecret,
    required Uint8List nonce,
    required int width,
    required int height,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  }) {
    return _digest(<int>[
      ..._testKeyBytes(locatorSecret),
      ...nonce,
      ...encodeUint32BigEndian(width),
      ...encodeUint32BigEndian(height),
      locatorAlgorithm.formatCode,
    ]).sublist(0, 4);
  }

  @override
  int lengthMask({
    required CryptoNativeKeyHandle locatorSecret,
    required Uint8List nonce,
    required int width,
    required int height,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  }) {
    return readUint32BigEndian(
      _digest(<int>[
        ..._testKeyBytes(locatorSecret),
        0,
        ...nonce,
        ...encodeUint32BigEndian(width),
        ...encodeUint32BigEndian(height),
        locatorAlgorithm.formatCode,
      ]),
      0,
    );
  }

  @override
  SteganographyPositionSequence positionSequence({
    required CryptoNativeKeyHandle locatorSecret,
    required String purpose,
    required int width,
    required int height,
    Uint8List? nonce,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required int total,
    required int count,
  }) {
    final seed = _digest(<int>[
      ..._testKeyBytes(locatorSecret),
      ...purpose.codeUnits,
      ...encodeUint32BigEndian(width),
      ...encodeUint32BigEndian(height),
      ...?nonce,
      locatorAlgorithm.formatCode,
    ]);
    return PublicPolicyPrpPositionSequence(
      total: total,
      count: count,
      permutation: PublicPolicyCycleWalkingPermutation(
        total: total,
        roundMaterial: publicPolicyRoundMaterial(seed, locatorAlgorithm),
      ),
    );
  }

  Uint8List _digest(List<int> input) {
    return Uint8List.fromList(sha256.convert(input).bytes);
  }
}

Uint8List _testKeyBytes(CryptoNativeKeyHandle key) =>
    (key as _TestKeyHandle).bytes;

final class _TestKeyHandle implements CryptoNativeKeyHandle {
  _TestKeyHandle(this.bytes);

  final Uint8List bytes;

  @override
  int get handleForNativePlatformUse => throw UnsupportedError('test key');

  @override
  int get length => bytes.length;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  CryptoNativeKeyHandle duplicate() =>
      _TestKeyHandle(Uint8List.fromList(bytes));

  @override
  void dispose() {}
}
