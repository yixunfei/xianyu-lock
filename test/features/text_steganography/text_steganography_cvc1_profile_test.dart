import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const profile = TextSteganographyProfileId.chineseLongformCvc1;

  test(
    'CVC1 shares the long-form resource and has exact transport metadata',
    () {
      expect(
        profile.nativeId,
        TextSteganographyProfileId.chineseLongform.nativeId,
      );
      expect(profile.profileId, 'zh-longform-indent-v1');
      expect(profile.policyId, 'ideographic-indent-balanced-experimental');
      expect(profile.resourceMagic, 'CVTXR101');
      expect(profile.resourceSchema, 1);
      expect(
        profile.resourceSha256,
        TextSteganographyProfileId.chineseLongform.resourceSha256,
      );
      expect(profile.resourceBytes, 346);
      expect(profile.transportFormat, TextSteganographyTransportFormat.cvc1);
      expect(profile.transportFormat.nativeId, 2);
      expect(profile.transportFormat.maximumPayloadBytes, 2048);
    },
  );

  test('CVC1 payload limits and minimum carrier math are exact', () {
    const expectations = <TextSteganographyBucket, (int, int)>{
      TextSteganographyBucket.small: (256, 2728),
      TextSteganographyBucket.medium: (512, 4776),
      TextSteganographyBucket.large: (2048, 17064),
    };
    expect(profile.minimumCarriersForPayload(0), 680);
    for (final entry in expectations.entries) {
      expect(
        profile.maximumPayload(entry.key),
        entry.value.$1,
        reason: '${entry.key.name} payload limit',
      );
      expect(
        profile.minimumCarriers(entry.key),
        entry.value.$2,
        reason: '${entry.key.name} full payload',
      );
      expect(
        profile.minimumCarriersForPayload(entry.value.$1),
        entry.value.$2,
        reason: '${entry.key.name} payload-sized lower bound',
      );
    }
  });

  test('CVC1 bucket selection covers each payload boundary', () {
    const boundaries = <int, TextSteganographyBucket>{
      0: TextSteganographyBucket.small,
      256: TextSteganographyBucket.small,
      257: TextSteganographyBucket.medium,
      512: TextSteganographyBucket.medium,
      513: TextSteganographyBucket.large,
      2048: TextSteganographyBucket.large,
    };
    for (final entry in boundaries.entries) {
      expect(profile.bucketForPayload(entry.key), entry.value);
    }
    expect(() => profile.bucketForPayload(-1), throwsArgumentError);
    expect(() => profile.bucketForPayload(2049), throwsArgumentError);
  });

  test('legacy bucket selection retains its CVF1 boundaries', () {
    const boundaries = <int, TextSteganographyBucket>{
      0: TextSteganographyBucket.small,
      18: TextSteganographyBucket.small,
      19: TextSteganographyBucket.medium,
      68: TextSteganographyBucket.medium,
      69: TextSteganographyBucket.large,
      118: TextSteganographyBucket.large,
    };
    for (final entry in boundaries.entries) {
      expect(TextSteganographyBucket.forPayloadLength(entry.key), entry.value);
    }
    expect(
      () => TextSteganographyBucket.forPayloadLength(-1),
      throwsArgumentError,
    );
    expect(
      () => TextSteganographyBucket.forPayloadLength(119),
      throwsArgumentError,
    );
    expect(TextSteganographyBucket.small.requiredCarriers, 7680);
    expect(TextSteganographyBucket.medium.requiredCarriers, 12800);
    expect(TextSteganographyBucket.large.requiredCarriers, 17920);
  });
}
