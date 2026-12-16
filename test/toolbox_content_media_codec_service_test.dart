@Tags(<String>['slow'])
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;
import 'package:cipher_vault_toolbox/src/services/toolbox_content_media_codec_service.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';

import 'support/native_credential_test_support.dart';

void main() {
  group('ToolboxContentMediaCodecService', () {
    final service = ToolboxContentMediaCodecService();

    test('two ordinary PNG animation frames are rejected before decode', () {
      final image = img.Image(width: 64, height: 64)..frameDuration = 100;
      image.addFrame(img.Image(width: 64, height: 64)..frameDuration = 100);
      expect(
        () => service.inspectMediaForDecode(
          mediaBytes: img.encodePng(image),
          extension: 'png',
        ),
        throwsA(
          isA<ToolboxContentMediaException>().having(
            (error) => error.toString(),
            'message',
            contains('static PNG'),
          ),
        ),
      );
    });

    _registerEncryptsTextToPNGColorBlocksAndRestoresIt(service);

    _registerHonorsMinimumPNGSizeAndRestoresNaturalizedPayload(service);

    _registerSimulatesPNGTransferDamageWithoutTouchingHiddenPayload(service);

    _registerEncryptsBytesToWAVSpectrumSamplesAndRestoresThem(service);

    _registerSupportsSM4GCMWithAnSM3MACInPNGMedia(service);

    _registerSupportsFixedAndOrderedCustomSM4CascadesInWAVMedia(service);

    _registerBoundsAdversarialWAVChunkScanning(service);

    _registerRequiresMatchingKeyFileForGeneratedMedia(service);

    _registerRejectsTamperedPNGPayloadBeforeDecryptingEnvelope(service);

    _registerRejectsOversizedPNGDimensionsBeforeFullDecode(service);

    _registerRejectsUnsupportedMediaBytes(service);

    _registerBoundsExtensionMetadataBeforeNormalization(service);

    _registerTracksAttemptLimits(service);

    _registerHeapClearingUsesOneBoundedZeroFillAndSkipsLargeMedia(service);

    _registerValidatesNetworkImageURLsAndPNGResponseHints(service);

    _registerBlocksSSRFHostEncodingBypassesAndEmptyContentTypes(service);

    _registerKeepsPublicUnicastRangeBoundariesFailClosed(service);

    _registerResolvesNetworkImageAddressesWithFailClosedValidation(service);

    _registerMatchesActualConnectionsOnlyToPrevalidatedAddresses(service);

    _registerFailsClosedWhenTheImagePreDecodeProbeCannotParse(service);

    _registerEnforcesALowMemoryPNGWorksetBeforeDecodeOrKDF(service);

    _registerModelsTheSelectedKDFStrengthWithoutSilentDowngrade(service);

    _registerRejectsOversizedImageDimensionsWithoutOverflowBypass(service);

    _registerNormalizesGeneratedMediaOutputFileNames(service);
  });
}

void _registerEncryptsTextToPNGColorBlocksAndRestoresIt(
  ToolboxContentMediaCodecService service,
) {
  test('encrypts text to PNG color blocks and restores it', () {
    final plain = Uint8List.fromList(utf8.encode('secret media text'));
    final encoded = service.encryptToPngImage(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('media-passphrase'),
      fileName: 'note.txt',
      mediaType: 'text/plain',
    );

    expect(encoded.bytes.length, greaterThan(encoded.envelopeBytes.length));
    expect(encoded.fileName.endsWith('.png'), isTrue);
    expect(encoded.imageWidth, isNotNull);
    expect(encoded.imageHeight, isNotNull);
    expect(encoded.envelopeSha256.length, 64);

    final decoded = service.decryptFromPngImage(
      imageBytes: encoded.bytes,
      credential: createAutoDisposedNativeTestCredential('media-passphrase'),
    );
    expect(decoded.format, ToolboxContentMediaFormat.imagePng);
    expect(decoded.fileName, 'note.txt');
    expect(decoded.mediaType, 'text/plain');
    expect(decoded.plainBytes, plain);
    expect(decoded.envelopeSha256, encoded.envelopeSha256);
  });
}

void _registerHonorsMinimumPNGSizeAndRestoresNaturalizedPayload(
  ToolboxContentMediaCodecService service,
) {
  test('honors minimum PNG size and restores naturalized payload', () {
    final plain = Uint8List.fromList(utf8.encode('natural media text'));
    final encoded = service.encryptToPngImage(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.xchacha20Poly1305,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('natural-passphrase'),
      minimumImageWidth: 192,
      minimumImageHeight: 128,
      fillMode: ToolboxContentMediaImageFillMode.paperGrain,
    );

    expect(encoded.imageWidth, greaterThanOrEqualTo(192));
    expect(encoded.imageHeight, greaterThanOrEqualTo(128));

    final decoded = service.decryptFromPngImage(
      imageBytes: encoded.bytes,
      credential: createAutoDisposedNativeTestCredential('natural-passphrase'),
    );
    expect(decoded.plainBytes, plain);
    expect(decoded.envelopeSha256, encoded.envelopeSha256);
  });
}

void _registerSimulatesPNGTransferDamageWithoutTouchingHiddenPayload(
  ToolboxContentMediaCodecService service,
) {
  test('simulates PNG transfer damage without touching hidden payload', () {
    final plain = Uint8List.fromList(utf8.encode('damaged but restorable'));
    final encoded = service.encryptToPngImage(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('damage-passphrase'),
      minimumImageWidth: 160,
      minimumImageHeight: 160,
    );
    final damaged = service.simulatePngTransferDamage(
      imageBytes: encoded.bytes,
      level: ToolboxContentMediaDamageLevel.medium,
    );

    expect(damaged, isNot(encoded.bytes));
    final decoded = service.decryptFromPngImage(
      imageBytes: damaged,
      credential: createAutoDisposedNativeTestCredential('damage-passphrase'),
    );
    expect(decoded.plainBytes, plain);
    expect(decoded.envelopeSha256, encoded.envelopeSha256);
  });
}

void _registerEncryptsBytesToWAVSpectrumSamplesAndRestoresThem(
  ToolboxContentMediaCodecService service,
) {
  test('encrypts bytes to WAV spectrum samples and restores them', () {
    final plain = Uint8List.fromList(
      List<int>.generate(1024, (index) => (index * 29) & 255),
    );
    final keyFile = _fixedKeyFileBytes(8);
    final encoded = service.encryptToWavAudio(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.serpentGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('media-passphrase'),
      keyFileBytes: keyFile,
      fileName: 'payload.bin',
    );

    expect(ascii.decode(encoded.bytes.sublist(0, 4)), 'RIFF');
    expect(ascii.decode(encoded.bytes.sublist(8, 12)), 'WAVE');
    expect(encoded.fileName.endsWith('.wav'), isTrue);
    expect(encoded.duration, isNotNull);

    final decoded = service.decryptFromWavAudio(
      wavBytes: encoded.bytes,
      credential: createAutoDisposedNativeTestCredential('media-passphrase'),
      keyFileBytes: keyFile,
    );
    expect(decoded.format, ToolboxContentMediaFormat.audioWav);
    expect(decoded.fileName, 'payload.bin');
    expect(decoded.algorithm, ToolboxCryptoAlgorithm.serpentGcm);
    expect(decoded.plainBytes, plain);
  });
}

void _registerSupportsSM4GCMWithAnSM3MACInPNGMedia(
  ToolboxContentMediaCodecService service,
) {
  test('supports SM4-GCM with an SM3 MAC in PNG media', () {
    final plain = Uint8List.fromList(
      utf8.encode('SM4 and SM3 content-media interoperability'),
    );
    final encoded = service.encryptToPngImage(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.sm4Gcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential(
        'content-media-sm4-sm3',
      ),
      macAlgorithm: ToolboxCryptoMacAlgorithm.sm3,
      signatureMode: ToolboxCryptoSignatureMode.none,
    );

    final decoded = service.decryptFromPngImage(
      imageBytes: encoded.bytes,
      credential: createAutoDisposedNativeTestCredential(
        'content-media-sm4-sm3',
      ),
    );
    expect(decoded.algorithm, ToolboxCryptoAlgorithm.sm4Gcm);
    expect(decoded.plainBytes, plain);
  });
}

void _registerSupportsFixedAndOrderedCustomSM4CascadesInWAVMedia(
  ToolboxContentMediaCodecService service,
) {
  test('supports fixed and ordered custom SM4 cascades in WAV media', () {
    final plain = Uint8List.fromList(
      List<int>.generate(257, (index) => (index * 43 + 9) & 0xff),
    );
    const customCascade = <ToolboxCryptoCascadeCipher>[
      ToolboxCryptoCascadeCipher.sm4,
      ToolboxCryptoCascadeCipher.aes,
      ToolboxCryptoCascadeCipher.serpent,
      ToolboxCryptoCascadeCipher.kuznyechik,
    ];

    for (final configuration
        in <
          ({
            ToolboxCryptoAlgorithm algorithm,
            List<ToolboxCryptoCascadeCipher>? cascade,
            CryptoNativeCredentialHandle credential,
          })
        >[
          (
            algorithm: ToolboxCryptoAlgorithm
                .aesTwofishCamelliaSerpentKuznyechikSm4Gcm,
            cascade: null,
            credential: createAutoDisposedNativeTestCredential(
              'content-media-fixed-six',
            ),
          ),
          (
            algorithm: ToolboxCryptoAlgorithm.customCascade,
            cascade: customCascade,
            credential: createAutoDisposedNativeTestCredential(
              'content-media-custom-sm4',
            ),
          ),
        ]) {
      final encoded = service.encryptToWavAudio(
        plainBytes: plain,
        algorithm: configuration.algorithm,
        strength: ToolboxCryptoStrength.standard,
        credential: configuration.credential,
        cascade: configuration.cascade,
        signatureMode: ToolboxCryptoSignatureMode.none,
      );
      final decoded = service.decryptFromWavAudio(
        wavBytes: encoded.bytes,
        credential: configuration.credential,
      );
      expect(decoded.algorithm, configuration.algorithm);
      expect(decoded.plainBytes, plain);
    }
  });
}

void _registerBoundsAdversarialWAVChunkScanning(
  ToolboxContentMediaCodecService service,
) {
  test('bounds adversarial WAV chunk scanning', () {
    final wav = _makeWavWithEmptyChunks(
      ToolboxContentMediaCodecService.maxWavChunks + 1,
    );

    expect(
      () => service.decryptFromWavAudio(
        wavBytes: wav,
        credential: createAutoDisposedNativeTestCredential('resource-limit'),
      ),
      throwsA(
        isA<ToolboxContentMediaException>()
            .having(
              (error) => error.code,
              'code',
              ToolboxContentMediaErrorCode.resourceLimit,
            )
            .having(
              (error) => error.message,
              'message',
              'WAV media is too large.',
            ),
      ),
    );
  });
}

void _registerRequiresMatchingKeyFileForGeneratedMedia(
  ToolboxContentMediaCodecService service,
) {
  test('requires matching key file for generated media', () {
    final encoded = service.encryptToPngImage(
      plainBytes: Uint8List.fromList(<int>[1, 2, 3, 4]),
      algorithm: ToolboxCryptoAlgorithm.twofishGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('keyed-media'),
      keyFileBytes: _fixedKeyFileBytes(1),
    );

    expect(
      () => service.decryptFromPngImage(
        imageBytes: encoded.bytes,
        credential: createAutoDisposedNativeTestCredential('keyed-media'),
        keyFileBytes: _fixedKeyFileBytes(3),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerRejectsTamperedPNGPayloadBeforeDecryptingEnvelope(
  ToolboxContentMediaCodecService service,
) {
  test('rejects tampered PNG payload before decrypting envelope', () {
    final encoded = service.encryptToPngImage(
      plainBytes: Uint8List.fromList(utf8.encode('tamper me')),
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('tamper-media'),
    );
    final tampered = Uint8List.fromList(encoded.bytes);
    tampered[tampered.length - 16] ^= 0x01;

    expect(
      () => service.decryptFromPngImage(
        imageBytes: tampered,
        credential: createAutoDisposedNativeTestCredential('tamper-media'),
      ),
      throwsA(isA<ToolboxContentMediaException>()),
    );
  });
}

void _registerRejectsOversizedPNGDimensionsBeforeFullDecode(
  ToolboxContentMediaCodecService service,
) {
  test('rejects oversized PNG dimensions before full decode', () {
    final oversized = _makePngHeaderOnly(
      width: ToolboxContentMediaCodecService.maxImagePixels + 1,
      height: 1,
    );

    expect(
      () => service.decryptFromPngImage(
        imageBytes: oversized,
        credential: createAutoDisposedNativeTestCredential('oversized'),
      ),
      throwsA(
        isA<ToolboxContentMediaException>().having(
          (error) => error.message,
          'message',
          'Image media dimensions are too large.',
        ),
      ),
    );
  });
}

void _registerRejectsUnsupportedMediaBytes(
  ToolboxContentMediaCodecService service,
) {
  test('rejects unsupported media bytes', () {
    expect(
      () => service.decryptFromMediaBytes(
        mediaBytes: Uint8List.fromList(utf8.encode('not media')),
        credential: createAutoDisposedNativeTestCredential('x'),
      ),
      throwsA(isA<ToolboxContentMediaException>()),
    );
  });
}

void _registerBoundsExtensionMetadataBeforeNormalization(
  ToolboxContentMediaCodecService service,
) {
  test('bounds extension metadata before normalization', () {
    final media = Uint8List.fromList(<int>[1, 2, 3, 4]);
    for (final extension in <String>[
      List<String>.filled(
        ToolboxContentMediaCodecService.maxDecodeExtensionCodeUnits + 1,
        'a',
      ).join(),
      ' png',
      'png\u202e',
      String.fromCharCode(0xd800),
    ]) {
      expect(
        () => service.inspectMediaForDecode(
          mediaBytes: media,
          extension: extension,
        ),
        throwsA(
          isA<ToolboxContentMediaException>()
              .having(
                (error) => error.code,
                'code',
                ToolboxContentMediaErrorCode.resourceLimit,
              )
              .having(
                (error) => error.message,
                'message',
                'Media extension metadata is invalid.',
              ),
        ),
      );
    }
  });
}

void _registerTracksAttemptLimits(ToolboxContentMediaCodecService service) {
  test('tracks attempt limits', () {
    const policy = ToolboxContentMediaAttemptPolicy(
      maxDecrypts: 2,
      maxErrors: 3,
      successfulDecrypts: 1,
      failedAttempts: 2,
    );

    expect(policy.blocksBeforeDecrypt, isFalse);
    expect(policy.clearsAfterDecryptSuccess, isTrue);
    expect(policy.clearsAfterDecryptFailure, isTrue);
  });
}

void _registerHeapClearingUsesOneBoundedZeroFillAndSkipsLargeMedia(
  ToolboxContentMediaCodecService service,
) {
  test('heap clearing uses one bounded zero fill and skips large media', () {
    final small = Uint8List.fromList(
      List<int>.generate(64, (index) => index + 1),
    );
    final oversized =
        Uint8List(
          ToolboxContentMediaSecureWiper.maxSynchronousZeroFillBytes + 1,
        )..fillRange(
          0,
          ToolboxContentMediaSecureWiper.maxSynchronousZeroFillBytes + 1,
          0x5a,
        );
    var zeroFillCalls = 0;

    final smallResult = ToolboxContentMediaSecureWiper.clearSmallBuffer(
      small,
      zeroFillForTesting: (bytes) {
        zeroFillCalls += 1;
        bytes.fillRange(0, bytes.length, 0);
      },
    );
    final oversizedResult = ToolboxContentMediaSecureWiper.clearSmallBuffer(
      oversized,
      zeroFillForTesting: (_) => zeroFillCalls += 1,
    );

    expect(smallResult, ToolboxContentMediaHeapClearResult.cleared);
    expect(small, everyElement(0));
    expect(
      oversizedResult,
      ToolboxContentMediaHeapClearResult.skippedOversized,
    );
    expect(oversized.first, 0x5a);
    expect(oversized.last, 0x5a);
    expect(zeroFillCalls, 1);
  });
}

void _registerValidatesNetworkImageURLsAndPNGResponseHints(
  ToolboxContentMediaCodecService service,
) {
  test('validates network image URLs and PNG response hints', () {
    final uri = ToolboxContentMediaCodecService.normalizeNetworkImageUri(
      'https://uguu.se/example.png',
    );
    expect(uri.scheme, 'https');
    expect(
      ToolboxContentMediaCodecService.networkImageFileName(uri),
      'example.png',
    );
    expect(
      ToolboxContentMediaCodecService.networkImageFileName(
        Uri.parse('https://example.com/download/temporary'),
      ),
      'temporary.png',
    );
    expect(
      ToolboxContentMediaCodecService.networkImageFileName(
        Uri.parse('https://example.com/download/%2E%2E%5Csecret?.png'),
      ),
      'secret.png',
    );
    expect(
      ToolboxContentMediaCodecService.allowsNetworkImageContentType(
        'image/png; charset=binary',
      ),
      isTrue,
    );
    expect(
      ToolboxContentMediaCodecService.allowsNetworkImageContentType(
        'image/jpeg',
      ),
      isFalse,
    );
    expect(
      ToolboxContentMediaCodecService.hasPngSignature(
        Uint8List.fromList(<int>[137, 80, 78, 71, 13, 10, 26, 10, 0]),
      ),
      isTrue,
    );

    expect(
      () => ToolboxContentMediaCodecService.normalizeNetworkImageUri(
        'http://example.com/payload.png',
      ),
      throwsA(isA<ToolboxContentMediaException>()),
    );
    expect(
      () => ToolboxContentMediaCodecService.normalizeNetworkImageUri(
        'https://127.0.0.1/payload.png',
      ),
      throwsA(isA<ToolboxContentMediaException>()),
    );
    expect(
      () => ToolboxContentMediaCodecService.normalizeNetworkImageUri(
        'https://192.168.1.2/payload.png',
      ),
      throwsA(isA<ToolboxContentMediaException>()),
    );
    expect(
      ToolboxContentMediaCodecService.isBlockedNetworkImageHost(
        'fcdn.example.com',
      ),
      isFalse,
    );
    expect(
      () => ToolboxContentMediaCodecService.validateNetworkImageAddresses(
        const <String>['203.0.113.10', '10.0.0.2'],
      ),
      throwsA(isA<ToolboxContentMediaException>()),
    );
    expect(
      () => ToolboxContentMediaCodecService.validateNetworkImageAddresses(
        const <String>['images.example.com'],
      ),
      throwsA(isA<ToolboxContentMediaException>()),
    );
    expect(
      () => ToolboxContentMediaCodecService.validateNetworkImageAddresses(
        List<String>.filled(
          ToolboxContentMediaCodecService.networkImageMaxResolvedAddresses + 1,
          '93.184.216.34',
        ),
      ),
      throwsA(isA<ToolboxContentMediaException>()),
    );
  });
}

void _registerBlocksSSRFHostEncodingBypassesAndEmptyContentTypes(
  ToolboxContentMediaCodecService service,
) {
  test('blocks SSRF host-encoding bypasses and empty content types', () {
    // Only ordinary globally routable unicast literals are accepted. Keep
    // this corpus broad so future blacklist-style regressions are visible.
    const blockedHosts = <String>[
      '::ffff:127.0.0.1', // IPv4-mapped IPv6 loopback
      '::ffff:169.254.169.254', // IPv4-mapped link-local metadata
      '::ffff:93.184.216.34', // all IPv4-mapped routes are rejected
      '2130706433', // decimal/dword form of 127.0.0.1
      '0x7f000001', // hex form of 127.0.0.1
      '0177.0.0.1', // octal-padded loopback
      '0.1.2.3', // this-network 0/8
      '::1', // IPv6 loopback
      '168.63.129.16', // Azure host wire-server virtual address
      '169.254.169.254', // cloud metadata
      '100.64.0.1', // CGNAT range
      '192.0.0.9', // special-purpose anycast block
      '192.0.2.1', // TEST-NET-1
      '192.31.196.1', // AS112 special-purpose
      '192.52.193.1', // AMT special-purpose
      '192.88.99.1', // deprecated 6to4 relay
      '192.175.48.1', // AS112 direct delegation
      '198.18.0.1', // benchmark /15 lower boundary
      '198.19.255.254', // benchmark /15 upper boundary
      '198.51.100.1', // TEST-NET-2
      '203.0.113.1', // TEST-NET-3
      '224.0.0.1', // multicast
      '240.0.0.1', // reserved
      '64:ff9b::0808:0808', // NAT64 well-known prefix
      '64:ff9b:1::1', // NAT64 local-use prefix
      '100::1', // discard-only
      '2001::1', // Teredo special-purpose block
      '2001:2::1', // IPv6 benchmarking
      '2001:db8::1', // IPv6 documentation
      '2002:0808:0808::1', // 6to4
      '3fff::1', // IPv6 documentation
      'fc00::1', // ULA
      'fe80::1', // link-local
      'ff02::1', // multicast
    ];
    for (final host in blockedHosts) {
      expect(
        ToolboxContentMediaCodecService.isBlockedNetworkImageHost(host),
        isTrue,
        reason: 'host should be blocked: $host',
      );
    }
    // Ordinary public hosts remain allowed.
    expect(
      ToolboxContentMediaCodecService.isBlockedNetworkImageHost(
        'images.example.com',
      ),
      isFalse,
    );
    for (final address in <String>[
      '1.1.1.1',
      '8.8.8.8',
      '93.184.216.34',
      '2001:4860:4860::8888',
      '2606:4700:4700::1111',
    ]) {
      expect(
        ToolboxContentMediaCodecService.isGloballyRoutableNetworkImageAddress(
          InternetAddress(address),
        ),
        isTrue,
        reason: 'ordinary public unicast should be allowed: $address',
      );
    }
    // An empty/absent content type must no longer be accepted by default.
    expect(
      ToolboxContentMediaCodecService.allowsNetworkImageContentType(''),
      isFalse,
    );
    expect(
      ToolboxContentMediaCodecService.allowsNetworkImageContentType(null),
      isFalse,
    );
  });
}

void _registerKeepsPublicUnicastRangeBoundariesFailClosed(
  ToolboxContentMediaCodecService service,
) {
  test('keeps public-unicast range boundaries fail closed', () {
    const blocked = <String>[
      '100.64.0.0',
      '100.127.255.255',
      '172.16.0.0',
      '172.31.255.255',
      '198.18.0.0',
      '198.19.255.255',
      '224.0.0.0',
      '255.255.255.255',
      '2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff',
      '2001:db8:ffff:ffff:ffff:ffff:ffff:ffff',
      '2002::',
      '2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
      '3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff',
    ];
    const allowed = <String>[
      '100.63.255.255',
      '100.128.0.0',
      '172.15.255.255',
      '172.32.0.0',
      '198.17.255.255',
      '198.20.0.0',
      '223.255.255.255',
      '2001:200::1',
      '2001:db7:ffff::1',
      '2001:db9::1',
      '2003::1',
      '3fff:1000::1',
    ];
    for (final value in blocked) {
      expect(
        ToolboxContentMediaCodecService.isGloballyRoutableNetworkImageAddress(
          InternetAddress(value),
        ),
        isFalse,
        reason: 'boundary must be rejected: $value',
      );
    }
    for (final value in allowed) {
      expect(
        ToolboxContentMediaCodecService.isGloballyRoutableNetworkImageAddress(
          InternetAddress(value),
        ),
        isTrue,
        reason: 'adjacent ordinary unicast must remain usable: $value',
      );
    }
  });
}

void _registerResolvesNetworkImageAddressesWithFailClosedValidation(
  ToolboxContentMediaCodecService service,
) {
  test(
    'resolves network image addresses with fail-closed validation',
    () async {
      final publicAddress = InternetAddress('93.184.216.34');
      final resolved =
          await ToolboxContentMediaCodecService.resolveNetworkImageAddresses(
            'cdn.example.com',
            lookup: (_) async => <InternetAddress>[publicAddress],
          );

      expect(resolved, <InternetAddress>[publicAddress]);

      final publicIpv6 = InternetAddress('2606:4700:4700::1111');
      expect(
        await ToolboxContentMediaCodecService.resolveNetworkImageAddresses(
          'ipv6.example.com',
          lookup: (_) async => <InternetAddress>[publicIpv6],
        ),
        <InternetAddress>[publicIpv6],
      );

      await expectLater(
        ToolboxContentMediaCodecService.resolveNetworkImageAddresses(
          'cdn.example.com',
          lookup: (_) async => <InternetAddress>[],
        ),
        throwsA(
          isA<ToolboxContentMediaException>().having(
            (error) => error.message,
            'message',
            'Network image host is local or private.',
          ),
        ),
      );
      await expectLater(
        ToolboxContentMediaCodecService.resolveNetworkImageAddresses(
          'cdn.example.com',
          lookup: (_) async => <InternetAddress>[
            publicAddress,
            InternetAddress('10.0.0.2'),
          ],
        ),
        throwsA(isA<ToolboxContentMediaException>()),
      );
      await expectLater(
        ToolboxContentMediaCodecService.resolveNetworkImageAddresses(
          'cdn.example.com',
          lookup: (_) async => <InternetAddress>[
            InternetAddress('64:ff9b::5db8:d822'),
          ],
        ),
        throwsA(isA<ToolboxContentMediaException>()),
      );
      await expectLater(
        ToolboxContentMediaCodecService.resolveNetworkImageAddresses(
          'cdn.example.com',
          lookup: (_) => Future<List<InternetAddress>>.error(
            const SocketException('resolver failure'),
          ),
        ),
        throwsA(
          isA<ToolboxContentMediaException>().having(
            (error) => error.message,
            'message',
            'Network image host is local or private.',
          ),
        ),
      );
    },
  );
}

void _registerMatchesActualConnectionsOnlyToPrevalidatedAddresses(
  ToolboxContentMediaCodecService service,
) {
  test('matches actual connections only to prevalidated addresses', () {
    final allowed = InternetAddress('93.184.216.34');

    expect(
      ToolboxContentMediaCodecService.networkImageAddressMatches(
        allowed,
        <InternetAddress>[allowed],
      ),
      isTrue,
    );
    expect(
      ToolboxContentMediaCodecService.networkImageAddressMatches(
        InternetAddress('::ffff:93.184.216.34'),
        <InternetAddress>[allowed],
      ),
      isFalse,
    );
    expect(
      ToolboxContentMediaCodecService.networkImageAddressMatches(
        InternetAddress('93.184.216.35'),
        <InternetAddress>[allowed],
      ),
      isFalse,
    );
    expect(
      ToolboxContentMediaCodecService.networkImageAddressMatches(
        InternetAddress('10.0.0.1'),
        <InternetAddress>[InternetAddress('10.0.0.1')],
      ),
      isFalse,
    );
    final allowedIpv6 = InternetAddress('2606:4700:4700::1111');
    expect(
      ToolboxContentMediaCodecService.networkImageAddressMatches(
        InternetAddress('2606:4700:4700::1111'),
        <InternetAddress>[allowedIpv6],
      ),
      isTrue,
    );
    expect(
      ToolboxContentMediaCodecService.networkImageAddressMatches(
        InternetAddress('2606:4700:4700::1001'),
        <InternetAddress>[allowedIpv6],
      ),
      isFalse,
    );
  });
}

void _registerFailsClosedWhenTheImagePreDecodeProbeCannotParse(
  ToolboxContentMediaCodecService service,
) {
  test('fails closed when the image pre-decode probe cannot parse', () {
    final malformed = Uint8List.fromList(const <int>[
      137,
      80,
      78,
      71,
      13,
      10,
      26,
      10,
    ]);

    expect(
      () => ToolboxContentMediaCodecService.validateDecodableDimensions(
        malformed,
      ),
      throwsA(
        isA<ToolboxContentMediaException>().having(
          (error) => error.message,
          'message',
          'Image media is invalid or unsupported.',
        ),
      ),
    );
  });
}

void _registerEnforcesALowMemoryPNGWorksetBeforeDecodeOrKDF(
  ToolboxContentMediaCodecService service,
) {
  test('enforces a low-memory PNG workset before decode or KDF', () {
    const pixels = ToolboxContentMediaCodecService.maxImagePixels;
    const width = 4096;
    const height = pixels ~/ width;
    final standardKdf = ToolboxCryptoStrength.standard.argon2WorkingMemoryBytes;
    final base = ToolboxContentMediaCodecService.estimatePngWorkingSet(
      encodedBytes: 0,
      width: width,
      height: height,
      kdfWorkingMemoryBytes: standardKdf,
    );
    final largestAcceptedInput =
        (ToolboxContentMediaCodecService.maxPngMediaWorkingSetBytes -
            base.codecBytes -
            base.payloadBytes -
            base.reserveBytes) ~/
        2;

    _expectLargestAcceptedPngInputBoundary(
      largestAcceptedInput: largestAcceptedInput,
      width: width,
      height: height,
      standardKdf: standardKdf,
    );
    _expectHostilePngWorksetsAreRejected(
      width: width,
      height: height,
      standardKdf: standardKdf,
    );
  });
}

void _expectLargestAcceptedPngInputBoundary({
  required int largestAcceptedInput,
  required int width,
  required int height,
  required int standardKdf,
}) {
  ToolboxContentMediaCodecService.validatePngWorkingSet(
    encodedBytes: largestAcceptedInput,
    width: width,
    height: height,
    kdfWorkingMemoryBytes: standardKdf,
  );
  expect(
    () => ToolboxContentMediaCodecService.validatePngWorkingSet(
      encodedBytes: largestAcceptedInput + 1,
      width: width,
      height: height,
      kdfWorkingMemoryBytes: standardKdf,
    ),
    throwsA(
      isA<ToolboxContentMediaException>()
          .having(
            (error) => error.code,
            'code',
            ToolboxContentMediaErrorCode.resourceLimit,
          )
          .having(
            (error) => error.message,
            'message',
            'Image media exceeds the safe processing resource limit.',
          ),
    ),
  );
}

void _expectHostilePngWorksetsAreRejected({
  required int width,
  required int height,
  required int standardKdf,
}) {
  final ancillaryBomb = ToolboxContentMediaCodecService.estimatePngWorkingSet(
    encodedBytes: 96 * 1024 * 1024,
    width: 32,
    height: 32,
    kdfWorkingMemoryBytes: standardKdf,
  );
  expect(
    ancillaryBomb.kdfPhaseBytes,
    lessThan(ToolboxContentMediaCodecService.maxContentKdfWorkingSetBytes),
  );
  ToolboxContentMediaCodecService.validatePngWorkingSet(
    encodedBytes: 96 * 1024 * 1024,
    width: 32,
    height: 32,
    kdfWorkingMemoryBytes: standardKdf,
  );

  final extremeKdf = ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes;
  expect(
    () => ToolboxContentMediaCodecService.validatePngWorkingSet(
      encodedBytes: 96 * 1024 * 1024,
      width: 32,
      height: 32,
      kdfWorkingMemoryBytes: extremeKdf,
    ),
    throwsA(
      isA<ToolboxContentMediaException>().having(
        (error) => error.code,
        'code',
        ToolboxContentMediaErrorCode.resourceLimit,
      ),
    ),
  );

  final hostile = ToolboxContentMediaCodecService.estimatePngWorkingSet(
    encodedBytes: 96 * 1024 * 1024,
    width: width,
    height: height,
    kdfWorkingMemoryBytes: standardKdf,
  );
  expect(
    hostile.totalBytes,
    greaterThan(400 * 1024 * 1024),
    reason: 'the preflight proxy must account for the old >400 MiB peak',
  );
  expect(
    () => ToolboxContentMediaCodecService.validatePngWorkingSet(
      encodedBytes: 96 * 1024 * 1024,
      width: width,
      height: height,
      kdfWorkingMemoryBytes: standardKdf,
    ),
    throwsA(
      isA<ToolboxContentMediaException>().having(
        (error) => error.code,
        'code',
        ToolboxContentMediaErrorCode.resourceLimit,
      ),
    ),
  );
}

void _registerModelsTheSelectedKDFStrengthWithoutSilentDowngrade(
  ToolboxContentMediaCodecService service,
) {
  test('models the selected KDF strength without silent downgrade', () {
    final estimates = ToolboxCryptoStrength.values
        .map(
          (strength) => ToolboxContentMediaCodecService.estimatePngWorkingSet(
            encodedBytes: 1024,
            width: 64,
            height: 64,
            kdfWorkingMemoryBytes: strength.argon2WorkingMemoryBytes,
          ),
        )
        .toList(growable: false);

    expect(
      estimates.map((estimate) => estimate.kdfWorkingMemoryBytes),
      <int>[64, 128, 256].map((mib) => mib * 1024 * 1024),
    );
    expect(estimates[0].mediaPhaseBytes, estimates[2].mediaPhaseBytes);
    expect(
      estimates[2].kdfPhaseBytes - estimates[0].kdfPhaseBytes,
      192 * 1024 * 1024,
    );

    final exactRetainedBytes =
        ToolboxContentMediaCodecService.maxContentKdfWorkingSetBytes -
        ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes -
        8 * 1024 * 1024;
    ToolboxContentMediaCodecService.validateContentKdfWorkingSet(
      retainedInputBytes: exactRetainedBytes,
      envelopeBytes: 0,
      keyFileResidentBytes: 0,
      kdfWorkingMemoryBytes:
          ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes,
    );
    expect(
      () => ToolboxContentMediaCodecService.validateContentKdfWorkingSet(
        retainedInputBytes: exactRetainedBytes + 1,
        envelopeBytes: 0,
        keyFileResidentBytes: 0,
        kdfWorkingMemoryBytes:
            ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes,
      ),
      throwsA(
        isA<ToolboxContentMediaException>().having(
          (error) => error.code,
          'code',
          ToolboxContentMediaErrorCode.resourceLimit,
        ),
      ),
    );
  });
}

void _registerRejectsOversizedImageDimensionsWithoutOverflowBypass(
  ToolboxContentMediaCodecService service,
) {
  test('rejects oversized image dimensions without overflow bypass', () {
    // IHDR width/height chosen so width*height overflows a signed 64-bit int
    // and would wrap negative under a naive `> maxPixels` comparison.
    final png = BytesBuilder();
    png.add(<int>[137, 80, 78, 71, 13, 10, 26, 10]);
    png.add(<int>[0, 0, 0, 13]); // IHDR length
    png.add(ascii.encode('IHDR'));
    png.add(<int>[0xFF, 0xFF, 0xFF, 0xF0]); // width ~4.29e9
    png.add(<int>[0xFF, 0xFF, 0xFF, 0xF0]); // height ~4.29e9
    png.add(<int>[8, 6, 0, 0, 0]); // bit depth/color/etc
    expect(
      () =>
          ToolboxContentMediaCodecService.validatePngDimensions(png.toBytes()),
      throwsA(isA<ToolboxContentMediaException>()),
    );
  });
}

void _registerNormalizesGeneratedMediaOutputFileNames(
  ToolboxContentMediaCodecService service,
) {
  test('normalizes generated media output file names', () {
    final encoded = service.encryptToPngImage(
      plainBytes: Uint8List.fromList(<int>[1, 2, 3, 4]),
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('media-passphrase'),
      outputFileName: r'..\bad:name?.png',
    );

    expect(encoded.fileName, 'bad_name.png');

    final wav = service.encryptToWavAudio(
      plainBytes: Uint8List.fromList(<int>[1, 2, 3, 4]),
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('media-passphrase'),
      outputFileName: r'C:\tmp\payload<>',
    );

    expect(wav.fileName, 'payload.wav');
  });
}

Uint8List _fixedKeyFileBytes(int seed) {
  return Uint8List.fromList(
    List<int>.generate(
      ToolboxCryptoService.minKeyFileBytes,
      (index) => (seed + index * 19) & 255,
    ),
  );
}

Uint8List _makePngHeaderOnly({required int width, required int height}) {
  final bytes = Uint8List(33);
  bytes.setRange(0, 8, const <int>[137, 80, 78, 71, 13, 10, 26, 10]);
  bytes[11] = 13;
  bytes.setRange(12, 16, ascii.encode('IHDR'));
  _writeUint32(bytes, 16, width);
  _writeUint32(bytes, 20, height);
  bytes[24] = 8;
  bytes[25] = 6;
  return bytes;
}

Uint8List _makeWavWithEmptyChunks(int chunkCount) {
  final bytes = Uint8List(12 + chunkCount * 8);
  bytes.setRange(0, 4, ascii.encode('RIFF'));
  bytes.setRange(8, 12, ascii.encode('WAVE'));
  for (var index = 0; index < chunkCount; index += 1) {
    final offset = 12 + index * 8;
    bytes.setRange(offset, offset + 4, ascii.encode('JUNK'));
  }
  return bytes;
}

void _writeUint32(Uint8List bytes, int offset, int value) {
  bytes[offset] = (value >> 24) & 255;
  bytes[offset + 1] = (value >> 16) & 255;
  bytes[offset + 2] = (value >> 8) & 255;
  bytes[offset + 3] = value & 255;
}
