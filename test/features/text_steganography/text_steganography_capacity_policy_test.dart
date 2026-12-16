import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_workflow_policy.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_application_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('CVC1 decode admits a minimum frame without requiring a full class', () {
    const state = TextSteganographyPublicState(
      profile: TextSteganographyProfileId.chineseLongformCvc1,
      mode: TextSteganographyMode.decode,
    );
    expect(
      TextSteganographyWorkflowPolicy.validateDecode(
        state: state,
        carrierCount: 680,
      ),
      isNull,
    );
    expect(
      TextSteganographyWorkflowPolicy.validateDecode(
        state: state,
        carrierCount: 679,
      ),
      TextSteganographyFailureCode.insufficientCarrierCount,
    );
    expect(
      TextSteganographyWorkflowPolicy.clearCarrierPool(state).requiredCarriers,
      680,
    );
  });

  test('explicit CVF1 bucket determines the preflight carrier requirement', () {
    const state = TextSteganographyPublicState(
      bucket: TextSteganographyBucket.large,
    );
    expect(
      TextSteganographyWorkflowPolicy.validateEncode(
        state: state,
        payloadBytes: 1,
        carrierCount: TextSteganographyBucket.small.requiredCarriers,
        bucket: TextSteganographyBucket.large,
      ),
      TextSteganographyFailureCode.insufficientCarrierCount,
    );
  });
}
