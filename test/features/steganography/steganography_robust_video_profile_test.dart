import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_carrier_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_robust_video_profile.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('robust video v1 has an independent single-layer product identity', () {
    expect(
      SteganographyRobustVideoProfileV1.codecId,
      SteganographyCarrierCodecId.robustMp4LumaQimV1,
    );
    expect(
      SteganographyRobustVideoProfileV1.codecId,
      isNot(SteganographyCarrierCodecId.isoBmffVideoFreeLsbV1),
    );
    expect(
      SteganographyRobustVideoProfileV1.signalDomain,
      SteganographyCarrierSignalDomainId.videoLumaMidbandQim,
    );
    expect(SteganographyRobustVideoProfileV1.maximumPayloadLayers, 1);
    expect(
      SteganographyRobustVideoProfileV1.maximumPayloadBlockBytes,
      64 * 1024,
    );
  });

  test('robust video v1 freezes MP4 H.264 YUV420 AAC output', () {
    final output = SteganographyRobustVideoProfileV1.outputProfile;
    expect(output.id.value, 'mp4-h264-yuv420-aac-v1');
    expect(output.format.value, 'mp4');
    expect(output.extension, 'mp4');
    expect(output.encodingLabel, contains('H.264 8-bit YUV420/AAC'));
    expect(output.normalizesInput, isTrue);
    expect(output.lossy, isTrue);
    expect(
      SteganographyRobustVideoProfileV1.minimumDuration,
      const Duration(seconds: 10),
    );
    expect(SteganographyRobustVideoProfileV1.minimumShortEdge, 480);
    expect(SteganographyRobustVideoProfileV1.minimumLongEdge, 640);
  });
}
