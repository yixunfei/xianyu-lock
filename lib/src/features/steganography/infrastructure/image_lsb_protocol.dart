import 'dart:typed_data';

import '../../../services/crypto_native/crypto_native.dart';
import '../domain/steganography_models.dart';
import 'position_sequences.dart';

/// Cryptographic and entropy boundary required by the image LSB engine.
///
/// Locator derivation and secret ownership remain with the service facade. The
/// engine only borrows locator secrets while deriving deterministic positions.
abstract interface class SteganographyImageLsbProtocol {
  Uint8List randomBytes(int length);

  bool randomBool();

  PublicPolicyRoundMaterial publicPolicyRoundMaterial(
    Uint8List seed,
    ToolboxSteganographyLocatorAlgorithm algorithm,
  );

  Uint8List magic({
    required CryptoNativeKeyHandle locatorSecret,
    required Uint8List nonce,
    required int width,
    required int height,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  });

  int lengthMask({
    required CryptoNativeKeyHandle locatorSecret,
    required Uint8List nonce,
    required int width,
    required int height,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  });

  SteganographyPositionSequence positionSequence({
    required CryptoNativeKeyHandle locatorSecret,
    required String purpose,
    required int width,
    required int height,
    Uint8List? nonce,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required int total,
    required int count,
  });
}
