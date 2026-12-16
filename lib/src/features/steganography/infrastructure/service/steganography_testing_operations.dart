import 'steganography_service_engine.dart';

extension SteganographyTestingOperations on SteganographyServiceEngine {
  /// A suite is an ordered HMAC cascade. For every output counter the framed
  /// domain/context enters the first primitive, then each primitive consumes
  /// the previous primitive's complete digest. The fixed orders are:
  /// SHA-256; SHA-512; SM3; SHA-256 -> SM3; SHA-512 -> SM3; and
  /// SHA-256 -> SHA-512 -> SM3. Repeated counters extend the final digest to
  /// the requested length. Primitive and suite wire codes are explicit.
  Uint8List stegoPrfForTesting({
    required ToolboxSteganographyLocatorAlgorithm algorithm,
    required Uint8List key,
    required String domain,
    required Uint8List context,
    int length = 64,
  }) {
    return prfSuite.deriveFromBytesForTesting(
      algorithm: algorithm,
      key: key,
      domain: domain,
      context: context,
      length: length,
    );
  }

  List<int> selectPositionsForTesting({
    required int total,
    required int count,
    required Uint8List seed,
    Set<int>? excluded,
    ToolboxSteganographyLocatorAlgorithm locatorAlgorithm =
        ToolboxSteganographyLocatorAlgorithm.sha256,
  }) {
    return imageLsbEngine
        .selectPositions(
          total: total,
          count: count,
          seed: seed,
          excluded: excluded,
          locatorAlgorithm: locatorAlgorithm,
          protocol: imageLsbProtocol,
        )
        .toList(growable: false);
  }

  PublicPolicyCycleWalkingPermutation publicPolicyPermutation({
    required int total,
    required Uint8List seed,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  }) {
    return PublicPolicyCycleWalkingPermutation(
      total: total,
      roundMaterial: prfSuite.publicPolicyRoundMaterial(seed, locatorAlgorithm),
    );
  }

  int publicPolicyPermutationTableBytesForTesting({
    required int total,
    required Uint8List seed,
    ToolboxSteganographyLocatorAlgorithm locatorAlgorithm =
        ToolboxSteganographyLocatorAlgorithm.sha256,
  }) {
    return publicPolicyPermutation(
      total: total,
      seed: seed,
      locatorAlgorithm: locatorAlgorithm,
    ).tableBytes;
  }

  List<int> selectSlotPositionsForTesting({
    required int total,
    required int count,
    required Uint8List seed,
    required int slot,
    Set<int>? excluded,
  }) {
    return imageLsbEngine
        .selectSlotPositions(
          total: total,
          count: count,
          seed: seed,
          slot: slot,
          excluded: excluded,
          locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
          protocol: imageLsbProtocol,
        )
        .toList(growable: false);
  }
}
