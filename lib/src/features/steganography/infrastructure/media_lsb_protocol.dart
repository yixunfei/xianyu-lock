import 'dart:typed_data';

import '../../../services/crypto_native/crypto_native.dart';
import '../domain/steganography_models.dart';
import 'position_sequences.dart';

typedef SteganographyPublicPolicyRoundMaterialFactory =
    PublicPolicyRoundMaterial Function(
      Uint8List seed,
      ToolboxSteganographyLocatorAlgorithm algorithm,
    );

/// Carrier-independent cryptographic primitives required by media LSB engines.
///
/// The service supplies this boundary so carrier engines never own credential
/// derivation, KDF accounting or locator-secret cleanup.
abstract interface class SteganographyMediaLsbProtocol {
  Uint8List randomBytes(int length);

  PublicPolicyRoundMaterial publicPolicyRoundMaterial(
    Uint8List seed,
    ToolboxSteganographyLocatorAlgorithm algorithm,
  );

  Uint8List magic({
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeKeyHandle locatorSecret,
    required Uint8List nonce,
    required Uint8List carrierDigest,
    required String purpose,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  });

  int lengthMask({
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeKeyHandle locatorSecret,
    required Uint8List nonce,
    required Uint8List carrierDigest,
    required String purpose,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  });

  SteganographyPositionSequence positionSequence({
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeKeyHandle locatorSecret,
    required String purpose,
    required Uint8List carrierDigest,
    Uint8List? nonce,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required int total,
    required int count,
  });
}
