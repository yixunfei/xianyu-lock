import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/ui/features/content_media/content_media_preview_policy.dart';

void main() {
  test('downsamples a large preview to its physical display bounds', () {
    final size = contentMediaPreviewDecodeSize(
      sourceWidth: 8000,
      sourceHeight: 4000,
      logicalMaxWidth: 360,
      logicalMaxHeight: 220,
      devicePixelRatio: 3,
    );

    expect(size, (width: 1080, height: 540));
  });

  test('keeps small previews at their source resolution', () {
    final size = contentMediaPreviewDecodeSize(
      sourceWidth: 320,
      sourceHeight: 200,
      logicalMaxWidth: 360,
      logicalMaxHeight: 220,
      devicePixelRatio: 2,
    );

    expect(size, isNull);
  });

  test('does not request a resize when dimensions are unavailable', () {
    final size = contentMediaPreviewDecodeSize(
      sourceWidth: null,
      sourceHeight: null,
      logicalMaxWidth: 360,
      logicalMaxHeight: 220,
      devicePixelRatio: 3,
    );

    expect(size, isNull);
  });
}
