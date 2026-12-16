import '../toolbox_steganography_test_dependencies.dart';
import 'support.dart';

void registerSteganographyFileResourceTests(
  ToolboxSteganographyService service,
) {
  _registerRejectsOversizedPNGDimensionsBeforeFullImageDecode(service);
  _registerEmbedsAndRevealsEncryptedFilesInImageCarriers(service);
  _registerEmbedsDualEncryptedFilesAndRevealsMatchingFileLayer(service);
  _registerEmbedsAndRevealsFilesInAudioAndVideoCarriers(service);
  _registerAllowsExtremeStrengthImageWritesWithPassphraseOnly(service);
  _registerRequiresExplicitConfirmationBeforeAHighCostPayloadKDF(service);
  _registerMapsLocatorStrengthsToScryptBackedCryptoStrengths(service);
  _registerCarrierFingerprintRoundTripsAndDetectsModifiedOutput(service);
  _registerFingerprintParserRejectsObsoleteNoncanonicalAndOversizedData(
    service,
  );
  _registerLSBMatchingRoundTripsOnExtreme0255BoundaryCarriers(service);
}

void _registerRejectsOversizedPNGDimensionsBeforeFullImageDecode(
  ToolboxSteganographyService service,
) {
  test('rejects oversized PNG dimensions before full image decode', () {
    final oversized = steganographyTestMakePngHeaderOnly(
      width: ToolboxSteganographyService.maxImagePixels + 1,
      height: 1,
    );

    expect(
      () => service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: oversized,
        credential: createAutoDisposedNativeTestCredential('oversized-secure'),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.message,
          'message',
          'Image dimensions are too large.',
        ),
      ),
    );
  });
}

void _registerEmbedsAndRevealsEncryptedFilesInImageCarriers(
  ToolboxSteganographyService service,
) {
  test('embeds and reveals encrypted files in image carriers', () {
    final secretFile = Uint8List.fromList(
      List<int>.generate(48, (index) => (index * 13) & 255),
    );
    final embedded = service.embedFile(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(width: 160, height: 160),
      fileBytes: secretFile,
      fileName: 'payload.bin',
      encryption: ToolboxCryptoAlgorithm.customCascade,
      credential: createAutoDisposedNativeTestCredential('file-key-secure'),
      sourceExtension: 'png',
      cascade: const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.twofish,
      ],
      keyBits: ToolboxCryptoKeyBits.bits256,
      macAlgorithm: ToolboxCryptoMacAlgorithm.whirlpool,
      allowCarrierOverwrite: true,
    );
    final revealed = service.revealFile(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('file-key-secure'),
    );

    expect(revealed.bytes, secretFile);
    expect(revealed.fileName, 'payload.bin');
    expect(revealed.encryption, ToolboxCryptoAlgorithm.customCascade);
  });
}

void _registerEmbedsDualEncryptedFilesAndRevealsMatchingFileLayer(
  ToolboxSteganographyService service,
) {
  test('embeds dual encrypted files and reveals matching file layer', () {
    final coverFile = Uint8List.fromList(
      List<int>.generate(32, (index) => (index * 7) & 255),
    );
    final hiddenFile = Uint8List.fromList(
      List<int>.generate(40, (index) => (index * 19) & 255),
    );
    final embedded = service.embedDualFile(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(width: 220, height: 220),
      coverFileBytes: coverFile,
      hiddenFileBytes: hiddenFile,
      coverFileName: 'cover.bin',
      hiddenFileName: 'hidden.bin',
      encryption: ToolboxCryptoAlgorithm.aesTwofishGcm,
      coverCredential: createAutoDisposedNativeTestCredential('cover-file-key'),
      hiddenCredential: createAutoDisposedNativeTestCredential(
        'hidden-file-key',
      ),
      sourceExtension: 'png',
      allowCarrierOverwrite: true,
    );

    final cover = service.revealFile(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('cover-file-key'),
    );
    final hidden = service.revealFile(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('hidden-file-key'),
      hiddenLayer: true,
    );

    expect(cover.bytes, coverFile);
    expect(cover.fileName, 'cover.bin');
    expect(hidden.bytes, hiddenFile);
    expect(hidden.fileName, 'hidden.bin');
    expect(
      () => service.revealFile(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: embedded.bytes,
        credential: createAutoDisposedNativeTestCredential('cover-file-key'),
        keyFileBytes: steganographyTestFixedKeyFileBytes(1),
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
  });
}

void _registerEmbedsAndRevealsFilesInAudioAndVideoCarriers(
  ToolboxSteganographyService service,
) {
  test('embeds and reveals files in audio and video carriers', () {
    final secretFile = Uint8List.fromList(
      List<int>.generate(64, (index) => (index * 11) & 255),
    );
    for (final item
        in <({ToolboxSteganographyMediaKind kind, Uint8List carrier})>[
          (
            kind: ToolboxSteganographyMediaKind.audio,
            carrier: steganographyTestMakeWavCarrier(samples: 180000),
          ),
          (
            kind: ToolboxSteganographyMediaKind.video,
            carrier: steganographyTestMakeMp4Carrier(freePaddingBytes: 64000),
          ),
        ]) {
      final embedded = service.embedFile(
        mediaKind: item.kind,
        carrierBytes: item.carrier,
        fileBytes: secretFile,
        fileName: 'payload.bin',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: createAutoDisposedNativeTestCredential('file-media-key'),
        allowCarrierOverwrite: true,
      );
      expect(embedded.outputBytes, item.carrier.length);

      final revealed = service.revealFile(
        mediaKind: item.kind,
        carrierBytes: embedded.bytes,
        credential: createAutoDisposedNativeTestCredential('file-media-key'),
      );
      expect(revealed.bytes, secretFile);
      expect(revealed.fileName, 'payload.bin');
    }
  });
}

void _registerAllowsExtremeStrengthImageWritesWithPassphraseOnly(
  ToolboxSteganographyService service,
) {
  test('allows extreme-strength image writes with passphrase only', () {
    // T2: an independent key file is recommended but no longer required at
    // extreme strength. Passphrase-only embedding must succeed.
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      text: 'extreme secret',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.extreme,
      credential: createAutoDisposedNativeTestCredential('extreme-key-secure'),
      allowCarrierOverwrite: true,
    );
    expect(embedded.bytes, isNotEmpty);

    // The non-blocking advisory is still produced for the UI.
    final advisories = ToolboxSteganographyService.stegoSecurityAdvisoryKeys(
      strength: ToolboxCryptoStrength.extreme,
      keyFileBytes: null,
    );
    expect(
      advisories,
      contains('toolbox.crypto.stego.advisory.extreme_keyfile_recommended'),
    );

    // With no passphrase and no key file the soft credential check still trips.
    expect(
      () => service.embedText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: steganographyTestMakePngCarrier(),
        text: 'extreme secret',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.extreme,
        credential: null,
        allowCarrierOverwrite: true,
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
  });
}

void _registerRequiresExplicitConfirmationBeforeAHighCostPayloadKDF(
  ToolboxSteganographyService service,
) {
  test('requires explicit confirmation before a high-cost payload KDF', () {
    var scryptInvocations = 0;
    final guardedService = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(
        onArgon2idInvocation: () => scryptInvocations += 1,
      ),
    );
    final embedded = guardedService.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      text: 'high-cost payload secret',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.strong,
      credential: createAutoDisposedNativeTestCredential(
        'high-cost-payload-key',
      ),
      allowCarrierOverwrite: true,
    );

    final plan = guardedService.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
    );
    final locator = guardedService.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(
        'high-cost-payload-key',
      ),
      hiddenLayer: false,
    );
    ToolboxSteganographyPreparedReveal? prepared;
    try {
      prepared = guardedService.extractPreparedRevealWithLocator(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: embedded.bytes,
        plan: plan,
        locator: locator,
      );
      scryptInvocations = 0;
      expect(
        () => guardedService.decryptPreparedText(
          prepared: prepared!,
          credential: createAutoDisposedNativeTestCredential(
            'high-cost-payload-key',
          ),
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
                contains('explicit confirmation'),
              ),
        ),
      );
      expect(scryptInvocations, 0);

      final confirmedCost = ToolboxCryptoService().inspectEnvelopeKdfResource(
        prepared.cryptoEnvelopeBytes,
      );
      final revealed = guardedService.decryptPreparedText(
        prepared: prepared,
        credential: createAutoDisposedNativeTestCredential(
          'high-cost-payload-key',
        ),
        confirmedKdfCost: confirmedCost,
      );
      expect(revealed.text, 'high-cost payload secret');
      expect(scryptInvocations, 1);
    } finally {
      prepared?.wipe();
      locator.wipe();
      plan.wipe();
    }
  });
}

void _registerMapsLocatorStrengthsToScryptBackedCryptoStrengths(
  ToolboxSteganographyService service,
) {
  test('maps locator strengths to scrypt-backed crypto strengths', () {
    expect(
      ToolboxSteganographyLocatorStrength.standard.cryptoStrength,
      ToolboxCryptoStrength.standard,
    );
    expect(
      ToolboxSteganographyLocatorStrength.strong.cryptoStrength,
      ToolboxCryptoStrength.strong,
    );
    expect(
      ToolboxSteganographyLocatorStrength.extreme.cryptoStrength,
      ToolboxCryptoStrength.extreme,
    );
  });
}

void _registerCarrierFingerprintRoundTripsAndDetectsModifiedOutput(
  ToolboxSteganographyService service,
) {
  test('carrier fingerprint round trips and detects modified output', () {
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      text: 'fingerprinted payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('fingerprint-key'),
      allowCarrierOverwrite: true,
    );

    final fingerprint = embedded.fingerprint;
    expect(fingerprint.matchesBytes(embedded.bytes), isTrue);
    expect(
      ToolboxSteganographyService.parseFingerprintBytes(
        fingerprint.toFileBytes(),
      ).sha256Hex,
      fingerprint.sha256Hex,
    );
    expect(
      ToolboxSteganographyService.parseFingerprintBytes(
        Uint8List.fromList(utf8.encode(fingerprint.toCopyText())),
      ).sha256Hex,
      fingerprint.sha256Hex,
    );

    final modified = Uint8List.fromList(embedded.bytes);
    modified[modified.length - 1] ^= 1;
    expect(fingerprint.matchesBytes(modified), isFalse);
  });
}

void _registerFingerprintParserRejectsObsoleteNoncanonicalAndOversizedData(
  ToolboxSteganographyService service,
) {
  test(
    'fingerprint parser rejects obsolete, noncanonical, and oversized data',
    () {
      final digest = sha256.convert(utf8.encode('carrier')).toString();
      final obsoleteJson = Uint8List.fromList(
        utf8.encode(
          jsonEncode(<String, Object?>{
            'type': 'vocabulary_sleep_stego_fingerprint',
            'version': 1,
            'byteLength': 7,
            'md5': List<String>.filled(32, '0').join(),
            'sha256': digest,
            'mixed': List<String>.filled(64, '0').join(),
          }),
        ),
      );
      final invalidInputs = <Uint8List>[
        obsoleteJson,
        Uint8List.fromList(utf8.encode('VSSIG-v1\nbytes=7\nsha256=$digest')),
        Uint8List.fromList(
          utf8.encode('CVTFP1\nbytes=7\nsha256=${digest.toUpperCase()}'),
        ),
        Uint8List(ToolboxSteganographyService.maxFingerprintFileBytes + 1),
      ];
      for (final bytes in invalidInputs) {
        expect(
          () => ToolboxSteganographyService.parseFingerprintBytes(bytes),
          throwsA(isA<ToolboxSteganographyException>()),
        );
      }
    },
  );
}

void _registerLSBMatchingRoundTripsOnExtreme0255BoundaryCarriers(
  ToolboxSteganographyService service,
) {
  test('LSB matching round-trips on extreme 0/255 boundary carriers', () {
    const secret = 'boundary matching secret 你好';
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakeBoundaryPngCarrier(),
      text: secret,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('boundary-key'),
      allowCarrierOverwrite: true,
    );
    final revealed = service.revealText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('boundary-key'),
    );
    expect(revealed.text, secret);
  });
}
