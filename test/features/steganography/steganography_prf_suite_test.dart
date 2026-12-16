import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/position_sequences.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_prf_suite.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const suite = SteganographyPrfSuite();
  final key = Uint8List.fromList(List<int>.generate(32, (index) => index));
  final context = Uint8List.fromList(<int>[1, 3, 5, 7]);

  test('PRF resource ceiling accepts exactly 1024 bytes', () {
    final output = suite.deriveFromBytesForTesting(
      algorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      key: key,
      domain: 'test/resource-ceiling',
      context: context,
      length: SteganographyPrfSuite.maximumOutputBytes,
    );

    expect(output, hasLength(SteganographyPrfSuite.maximumOutputBytes));
  });

  test('PRF resource ceiling rejects 1025 bytes', () {
    expect(
      () => suite.deriveFromBytesForTesting(
        algorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
        key: key,
        domain: 'test/resource-ceiling',
        context: context,
        length: SteganographyPrfSuite.maximumOutputBytes + 1,
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
  });

  test('public policy permutation requests the documented material length', () {
    final material = suite.publicPolicyRoundMaterial(
      key,
      ToolboxSteganographyLocatorAlgorithm.sha256Sha512Sm3,
    )(context);

    expect(
      material,
      hasLength(PublicPolicyFeistelPermutation.roundMaterialBytes),
    );
    expect(
      PublicPolicyFeistelPermutation.roundMaterialBytes,
      lessThanOrEqualTo(SteganographyPrfSuite.maximumOutputBytes),
    );
  });
}
