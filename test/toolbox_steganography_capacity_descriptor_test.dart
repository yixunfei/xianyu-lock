import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;

void main() {
  group('steganography capacity descriptors', () {
    final service = ToolboxSteganographyService();

    _registerSizesUTF8ExactlyAndRejectsInvalidUnicodeWithoutEncoding(service);

    _registerRejectsOversizedCredentialMetadataBeforeCapacityParsing(service);

    _registerTextDescriptorMatchesTheFullInputCapacityResult(service);

    _registerFilePreviewAcceptsALengthWithoutOwningTheSecretBody(service);

    _registerMaximumDeclaredFileLengthIsRejectedWithoutProportionalAllocation(
      service,
    );

    _registerFilePreviewRejectsLengthsAboveTheStegoIngressLimit(service);

    _registerDualCapacityTracksCoverAndHiddenSlotsIndependently(service);

    _registerDualCapacityFailsClosedWhenASlotDescriptorIsIncomplete(service);

    _registerDualDescriptorAggregatesBothSlotCapacitiesAndRequirements(service);
  });
}

void _registerSizesUTF8ExactlyAndRejectsInvalidUnicodeWithoutEncoding(
  ToolboxSteganographyService service,
) {
  test('sizes UTF-8 exactly and rejects invalid Unicode without encoding', () {
    expect(
      ToolboxSteganographyService.validateTextPayloadResource(
        'éé',
        maximumBytes: 4,
      ),
      4,
    );
    expect(
      () => ToolboxSteganographyService.validateTextPayloadResource(
        'ééa',
        maximumBytes: 4,
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
    expect(
      () => ToolboxSteganographyService.validateTextPayloadResource(
        String.fromCharCodes(<int>[0xd800]),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.message,
          'message',
          'Secret text contains invalid Unicode.',
        ),
      ),
    );
    expect(
      () => ToolboxSteganographyService.validateTextPayloadResource(
        'ok',
        maximumBytes: ToolboxSteganographyService.maxTextPayloadUtf8Bytes + 1,
      ),
      throwsArgumentError,
    );
  });
}

void _registerRejectsOversizedCredentialMetadataBeforeCapacityParsing(
  ToolboxSteganographyService service,
) {
  test('rejects oversized credential metadata before capacity parsing', () {
    final oversized = _MetadataOnlyCredential(
      ToolboxCryptoService.maxPassphraseUtf8Bytes + 1,
    );
    expect(
      () => service.validateWriteCredentialPolicy(
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.extreme,
        credential: oversized,
        dualLayerEnabled: false,
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.message,
          'message',
          'Protected credential is invalid.',
        ),
      ),
    );
  });
}

void _registerTextDescriptorMatchesTheFullInputCapacityResult(
  ToolboxSteganographyService service,
) {
  test('text length descriptor is deterministic', () {
    final carrier = _pngCarrier();
    const text = '秘密 capacity';
    final first = service.checkTextWriteCapacityFromUtf8Lengths(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrier,
      textUtf8Bytes: utf8.encode(text).length,
      dualLayerEnabled: false,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    );
    final descriptor = service.checkTextWriteCapacityFromUtf8Lengths(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrier,
      textUtf8Bytes: utf8.encode(text).length,
      dualLayerEnabled: false,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    );

    expect(descriptor.requiredBytes, first.requiredBytes);
    expect(descriptor.capacityBytes, first.capacityBytes);
    expect(descriptor.minimumPixels, first.minimumPixels);
  });
}

final class _MetadataOnlyCredential implements CryptoNativeCredentialHandle {
  const _MetadataOnlyCredential(this.utf8Length);

  @override
  final int utf8Length;

  @override
  int get utf16Length => utf8Length;

  @override
  int get unicodeScalarLength => utf8Length;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  int get handleForNativePlatformUse => throw UnsupportedError('metadata only');

  @override
  CryptoNativeCredentialHandle duplicate() => this;

  @override
  bool equals(CryptoNativeCredentialHandle other) => identical(this, other);

  @override
  void dispose() {}
}

void _registerFilePreviewAcceptsALengthWithoutOwningTheSecretBody(
  ToolboxSteganographyService service,
) {
  test('file preview accepts a length without owning the secret body', () {
    final carrier = _pngCarrier(width: 20, height: 20);
    const declaredSecretBytes = 8 * 1024 * 1024;
    final descriptor = service.checkFileWriteCapacityFromLengths(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrier,
      fileBytesLength: declaredSecretBytes,
      dualLayerEnabled: false,
      fileName: 'large.bin',
      mediaType: 'application/octet-stream',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    );

    expect(descriptor.fits, isFalse);
    expect(descriptor.requiredBytes, greaterThan(declaredSecretBytes));
    expect(descriptor.requiredBytes, greaterThan(descriptor.capacityBytes));
  });
}

void _registerMaximumDeclaredFileLengthIsRejectedWithoutProportionalAllocation(
  ToolboxSteganographyService service,
) {
  test(
    'maximum declared file length is rejected without proportional allocation',
    () {
      final carrier = _pngCarrier(width: 20, height: 20);
      final descriptor = service.checkFileWriteCapacityFromLengths(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: carrier,
        fileBytesLength: ToolboxSteganographyService.maxSecretFileBytes,
        dualLayerEnabled: false,
        fileName: 'maximum.bin',
        mediaType: 'application/octet-stream',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
      );

      expect(descriptor.fits, isFalse);
      expect(
        descriptor.requiredBytes,
        greaterThan(ToolboxSteganographyService.maxSecretFileBytes),
      );
      expect(descriptor.capacityBytes, lessThan(descriptor.requiredBytes));
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
}

void _registerFilePreviewRejectsLengthsAboveTheStegoIngressLimit(
  ToolboxSteganographyService service,
) {
  test('file preview rejects lengths above the Stego ingress limit', () {
    final carrier = _pngCarrier(width: 20, height: 20);
    expect(
      () => service.checkFileWriteCapacityFromLengths(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: carrier,
        fileBytesLength: ToolboxSteganographyService.maxSecretFileBytes + 1,
        dualLayerEnabled: false,
        encryption: ToolboxCryptoAlgorithm.aesGcm,
      ),
      throwsA(
        isA<ToolboxSteganographyException>()
            .having(
              (error) => error.code,
              'code',
              ToolboxSteganographyErrorCode.resourceLimit,
            )
            .having(
              (error) => error.message,
              'message',
              'Secret file exceeds the resource limit.',
            ),
      ),
    );
  });
}

void _registerDualCapacityTracksCoverAndHiddenSlotsIndependently(
  ToolboxSteganographyService service,
) {
  test('dual capacity tracks cover and hidden slots independently', () {
    const fitting = ToolboxSteganographyCapacityCheck(
      dualLayer: true,
      width: 1,
      height: 1,
      capacityBytes: 320,
      requiredBytes: 260,
      minimumPixels: 1,
      coverCapacityBytes: 64,
      hiddenCapacityBytes: 256,
      coverRequiredBytes: 60,
      hiddenRequiredBytes: 200,
    );
    expect(fitting.fits, isTrue);

    const coverOverflow = ToolboxSteganographyCapacityCheck(
      dualLayer: true,
      width: 1,
      height: 1,
      capacityBytes: 320,
      requiredBytes: 266,
      minimumPixels: 1,
      coverCapacityBytes: 64,
      hiddenCapacityBytes: 256,
      coverRequiredBytes: 65,
      hiddenRequiredBytes: 201,
    );
    expect(coverOverflow.fits, isFalse);

    const hiddenOverflow = ToolboxSteganographyCapacityCheck(
      dualLayer: true,
      width: 1,
      height: 1,
      capacityBytes: 320,
      requiredBytes: 317,
      minimumPixels: 1,
      coverCapacityBytes: 64,
      hiddenCapacityBytes: 256,
      coverRequiredBytes: 60,
      hiddenRequiredBytes: 257,
    );
    expect(hiddenOverflow.fits, isFalse);
  });
}

void _registerDualCapacityFailsClosedWhenASlotDescriptorIsIncomplete(
  ToolboxSteganographyService service,
) {
  test('dual capacity fails closed when a slot descriptor is incomplete', () {
    const incomplete = ToolboxSteganographyCapacityCheck(
      dualLayer: true,
      width: 1,
      height: 1,
      capacityBytes: 320,
      requiredBytes: 260,
      minimumPixels: 1,
      coverCapacityBytes: 64,
      hiddenCapacityBytes: 256,
      coverRequiredBytes: 60,
    );

    expect(incomplete.fits, isFalse);
  });
}

void _registerDualDescriptorAggregatesBothSlotCapacitiesAndRequirements(
  ToolboxSteganographyService service,
) {
  test('dual descriptor aggregates both slot capacities and requirements', () {
    final descriptor = service.checkTextWriteCapacityFromUtf8Lengths(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: _pngCarrier(width: 128, height: 128),
      textUtf8Bytes: 9,
      coverTextUtf8Bytes: 3,
      dualLayerEnabled: true,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    );

    expect(
      descriptor.capacityBytes,
      descriptor.coverCapacityBytes! + descriptor.hiddenCapacityBytes!,
    );
    expect(
      descriptor.requiredBytes,
      descriptor.coverRequiredBytes! + descriptor.hiddenRequiredBytes!,
    );
  });
}

Uint8List _pngCarrier({int width = 32, int height = 32}) {
  final image = img.Image(width: width, height: height, numChannels: 4);
  return Uint8List.fromList(img.encodePng(image));
}
