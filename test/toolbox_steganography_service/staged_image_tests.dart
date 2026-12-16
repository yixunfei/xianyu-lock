import '../toolbox_steganography_test_dependencies.dart';
import 'support.dart';

void registerSteganographyStagedImageTests(
  ToolboxSteganographyService service,
) {
  _registerEmbedsAndRevealsTextInPNGImageLSBPayload(service);
  _registerEmbedsAndRevealsTextInJpegDctPayload(service);
  _registerAuthenticatesOnceBeforeExposingAPreparedPayloadType();
  _registerKeepsPayloadMetadataOpaqueAndAuthenticatesEnvelopeTampering(service);
  _registerRejectsRemovedV3PayloadMetadataBeforePayloadKDF(service);
  _registerStagedImagePipelineRestoresAll18SelfDescribedSuites(service);
  _registerStagedWAVAndISOBMFFRestoreAllSixLocatorSuites(service);
  _registerStagedFileRestoreSupportsSM3LocatorAndCipherCascade(service);
  _registerPreparedDualStripRemovesBothLayersAndRandomizesThePolicyHeader(
    service,
  );
}

void _registerEmbedsAndRevealsTextInJpegDctPayload(
  ToolboxSteganographyService service,
) {
  test('embeds and reveals one text layer in JPEG DCT coefficients', () {
    const metadataSentinel = 'Exif\u0000\u0000cvt-service-private-metadata';
    final carrier = steganographyTestAddJpegApp1Metadata(
      steganographyTestMakeJpegCarrier(),
      Uint8List.fromList(latin1.encode(metadataSentinel)),
    );
    final capacity = service.checkTextWriteCapacityFromUtf8Lengths(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrier,
      textUtf8Bytes: utf8.encode('jpeg coefficient secret').length,
      dualLayerEnabled: false,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    );

    expect(capacity.fits, isTrue);
    expect(capacity.capacityBytes, greaterThan(capacity.requiredBytes));
    expect(capacity.carrierLabel, contains('matrix-coded DCT'));
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrier,
      text: 'jpeg coefficient secret',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(
        'jpeg-coefficient-passphrase',
      ),
      allowCarrierOverwrite: true,
    );

    expect(embedded.outputExtension, 'jpg');
    expect(embedded.bytes.sublist(0, 2), <int>[0xff, 0xd8]);
    expect(embedded.carrierDetail, contains('matrix-coded DCT'));
    expect(embedded.capacityBytes, capacity.capacityBytes);
    expect(latin1.decode(embedded.bytes), isNot(contains(metadataSentinel)));
    expect(
      () => service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: embedded.bytes,
        credential: createAutoDisposedNativeTestCredential(
          'wrong-jpeg-coefficient-passphrase',
        ),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.authentication,
        ),
      ),
    );
    final revealed = service.revealText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential(
        'jpeg-coefficient-passphrase',
      ),
    );
    expect(revealed.text, 'jpeg coefficient secret');

    expect(
      () => service.checkTextWriteCapacityFromUtf8Lengths(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: carrier,
        textUtf8Bytes: 4,
        dualLayerEnabled: true,
        coverTextUtf8Bytes: 4,
        encryption: ToolboxCryptoAlgorithm.aesGcm,
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.invalidFormat,
        ),
      ),
    );
  });
}

void _registerEmbedsAndRevealsTextInPNGImageLSBPayload(
  ToolboxSteganographyService service,
) {
  test('embeds and reveals text in PNG image LSB payload', () {
    final carrier = steganographyTestMakePngCarrier();
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrier,
      text: 'sleepy secret \u4f60\u597d',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('moon-key-secure'),
      allowCarrierOverwrite: true,
    );

    expect(embedded.outputExtension, 'png');
    expect(embedded.payloadBytes, greaterThan(0));
    expect(embedded.capacityBytes, isNotNull);

    final revealed = service.revealText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('moon-key-secure'),
    );
    expect(revealed.text, 'sleepy secret \u4f60\u597d');
    expect(revealed.encryption, ToolboxCryptoAlgorithm.aesGcm);
  });
}

void _registerAuthenticatesOnceBeforeExposingAPreparedPayloadType() {
  test('authenticates once before exposing a prepared payload type', () {
    var scryptInvocations = 0;
    final routedService = ToolboxSteganographyService(
      cryptoService: ToolboxCryptoService(
        onArgon2idInvocation: () => scryptInvocations += 1,
      ),
    );
    final payload = routedService.prepareTextPayload(
      text: 'authenticated routing payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(
        'authenticated-routing-passphrase',
      ),
    );
    ToolboxSteganographyPreparedLocator? writeLocator;
    ToolboxSteganographyLocatorReadPlan? plan;
    ToolboxSteganographyPreparedLocator? coverLocator;
    ToolboxSteganographyPreparedLocator? hiddenLocator;
    ToolboxSteganographyPreparedReveal? prepared;
    ToolboxSteganographyDecryptedPayload? decrypted;
    try {
      writeLocator = routedService.deriveWriteLocator(
        mediaKind: ToolboxSteganographyMediaKind.image,
        credential: createAutoDisposedNativeTestCredential(
          'authenticated-routing-passphrase',
        ),
        locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
        locatorStrength: ToolboxSteganographyLocatorStrength.standard,
        carrierProtectionMode:
            ToolboxSteganographyCarrierProtectionMode.deniable,
        hiddenLayer: false,
      );
      final embedded = routedService.embedPreparedSingle(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: steganographyTestMakePngCarrier(),
        payload: payload,
        locator: writeLocator,
        carrierProtectionMode:
            ToolboxSteganographyCarrierProtectionMode.deniable,
        allowCarrierOverwrite: true,
      );
      plan = routedService.inspectRevealLocator(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: embedded.bytes,
      );
      coverLocator = routedService.deriveRevealLocator(
        plan: plan,
        credential: createAutoDisposedNativeTestCredential(
          'authenticated-routing-passphrase',
        ),
        hiddenLayer: false,
      );
      hiddenLocator = routedService.deriveRevealLocator(
        plan: plan,
        credential: createAutoDisposedNativeTestCredential(
          'authenticated-routing-passphrase',
        ),
        hiddenLayer: true,
      );
      prepared = routedService.extractPreparedReveal(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: embedded.bytes,
        plan: plan,
        coverLocator: coverLocator,
        hiddenLocator: hiddenLocator,
      );

      scryptInvocations = 0;
      _expectPreparedFileTypeRejected(routedService, prepared);
      expect(scryptInvocations, 1);

      scryptInvocations = 0;
      decrypted = routedService.decryptPreparedPayloadBytes(
        prepared: prepared,
        credential: createAutoDisposedNativeTestCredential(
          'authenticated-routing-passphrase',
        ),
      );
      expect(scryptInvocations, 1);
      expect(decrypted.payloadKind, ToolboxSteganographyPayloadKind.text);
      expect(utf8.decode(decrypted.bytes), 'authenticated routing payload');
    } finally {
      decrypted?.wipe();
      prepared?.wipe();
      hiddenLocator?.wipe();
      coverLocator?.wipe();
      plan?.wipe();
      writeLocator?.wipe();
      payload.wipe();
    }
  });
}

void _expectPreparedFileTypeRejected(
  ToolboxSteganographyService service,
  ToolboxSteganographyPreparedReveal prepared,
) {
  expect(
    () => service.decryptPreparedFile(
      prepared: prepared,
      credential: createAutoDisposedNativeTestCredential(
        'authenticated-routing-passphrase',
      ),
    ),
    throwsA(
      isA<ToolboxSteganographyException>().having(
        (error) => error.message,
        'message',
        'This payload does not contain a hidden file.',
      ),
    ),
  );
}

void _registerKeepsPayloadMetadataOpaqueAndAuthenticatesEnvelopeTampering(
  ToolboxSteganographyService service,
) {
  test(
    'keeps payload metadata opaque and authenticates envelope tampering',
    _testPayloadMetadataOpacityAndTampering,
  );
}

void _testPayloadMetadataOpacityAndTampering() {
  final boundService = ToolboxSteganographyService(
    cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
  );
  final payload = boundService.prepareFilePayload(
    fileBytes: Uint8List.fromList(<int>[3, 1, 4, 1, 5, 9]),
    fileName: 'alpha.txt',
    mediaType: 'text/plain',
    encryption: ToolboxCryptoAlgorithm.aesGcm,
    credential: createAutoDisposedNativeTestCredential(
      'outer-metadata-aad-key',
    ),
  );
  ToolboxSteganographyPreparedLocator? locator;
  ToolboxSteganographyLocatorReadPlan? plan;
  ToolboxSteganographyPreparedLocator? coverLocator;
  ToolboxSteganographyPreparedLocator? hiddenLocator;
  ToolboxSteganographyPreparedReveal? preparedReveal;
  try {
    locator = boundService.deriveWriteLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      credential: createAutoDisposedNativeTestCredential(
        'outer-metadata-aad-key',
      ),
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      hiddenLayer: false,
    );
    final embedded = boundService.embedPreparedSingle(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(width: 160, height: 160),
      payload: payload,
      locator: locator,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      allowCarrierOverwrite: true,
    );
    plan = boundService.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
    );
    coverLocator = boundService.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(
        'outer-metadata-aad-key',
      ),
      hiddenLayer: false,
    );
    hiddenLocator = boundService.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(
        'outer-metadata-aad-key',
      ),
      hiddenLayer: true,
    );
    preparedReveal = boundService.extractPreparedReveal(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      plan: plan,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
    );
    expect(preparedReveal.payloadKind, isNull);
    expect(preparedReveal.fileName, isNull);
    expect(preparedReveal.mediaType, isNull);
    _expectTamperedEnvelopeRejected(
      boundService,
      embedded.bytes,
      locator,
      payload,
    );
  } finally {
    preparedReveal?.wipe();
    hiddenLocator?.wipe();
    coverLocator?.wipe();
    plan?.wipe();
    locator?.wipe();
    payload.wipe();
  }
}

void _expectTamperedEnvelopeRejected(
  ToolboxSteganographyService service,
  Uint8List embeddedBytes,
  ToolboxSteganographyPreparedLocator locator,
  ToolboxSteganographyPreparedPayload payload,
) {
  final forgedBlock = steganographyTestMutateOpaquePayloadBlock(
    payload.blockBytes,
  );
  late final Uint8List forgedCarrier;
  try {
    forgedCarrier = steganographyTestRewriteSingleImagePayloadBlock(
      embeddedPng: embeddedBytes,
      locatorKey: locator.locatorKey,
      replacementBlock: forgedBlock,
    );
  } finally {
    forgedBlock.fillRange(0, forgedBlock.length, 0);
  }
  expect(
    () => service.revealFile(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: forgedCarrier,
      credential: createAutoDisposedNativeTestCredential(
        'outer-metadata-aad-key',
      ),
    ),
    throwsA(
      isA<ToolboxSteganographyException>().having(
        (error) => error.code,
        'code',
        ToolboxSteganographyErrorCode.authentication,
      ),
    ),
  );
}

void _registerRejectsRemovedV3PayloadMetadataBeforePayloadKDF(
  ToolboxSteganographyService service,
) {
  test('rejects unpublished legacy JSON payload before payload KDF', () {
    var scryptCalls = 0;
    final crypto = SteganographyTestFastLocatorToolboxCryptoService(
      onArgon2idInvocation: () => scryptCalls += 1,
    );
    final legacyGateService = ToolboxSteganographyService(
      cryptoService: crypto,
    );
    const testValue = 'legacy-downgrade-gate-key';
    final payload = legacyGateService.prepareTextPayload(
      text: 'authenticated v1 source',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(testValue),
    );
    final ordinaryPlain = Uint8List.fromList(
      utf8.encode('ordinary crypto module payload'),
    );
    final ordinary = crypto.encryptBytes(
      plainBytes: ordinaryPlain,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential(testValue),
    );
    ToolboxSteganographyPreparedLocator? locator;
    try {
      expect(ascii.decode(ordinary.envelopeBytes.sublist(0, 8)), 'CVTENC01');
      locator = legacyGateService.deriveWriteLocator(
        mediaKind: ToolboxSteganographyMediaKind.image,
        credential: createAutoDisposedNativeTestCredential(testValue),
        locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
        locatorStrength: ToolboxSteganographyLocatorStrength.standard,
        carrierProtectionMode:
            ToolboxSteganographyCarrierProtectionMode.deniable,
        hiddenLayer: false,
      );
      final embedded = legacyGateService.embedPreparedSingle(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: steganographyTestMakePngCarrier(width: 160, height: 160),
        payload: payload,
        locator: locator,
        carrierProtectionMode:
            ToolboxSteganographyCarrierProtectionMode.deniable,
        allowCarrierOverwrite: true,
      );
      final forgedJson = jsonEncode(<String, Object?>{
        'version': 3,
        'payloadKind': 'file',
        'encoding': 'bytes',
        'fileName': null,
        'mediaType': null,
        'cryptoEnvelope': base64Encode(ordinary.envelopeBytes),
      });
      final legacyBlock = steganographyTestBuildLegacyJsonStegoBlock(
        forgedJson,
      );
      late final Uint8List forged;
      try {
        forged = steganographyTestRewriteSingleImagePayloadBlock(
          embeddedPng: embedded.bytes,
          locatorKey: locator.locatorKey,
          replacementBlock: legacyBlock,
        );
      } finally {
        legacyBlock.fillRange(0, legacyBlock.length, 0);
      }

      scryptCalls = 0;
      expect(
        () => legacyGateService.revealText(
          mediaKind: ToolboxSteganographyMediaKind.image,
          carrierBytes: forged,
          credential: createAutoDisposedNativeTestCredential(testValue),
        ),
        throwsA(
          isA<ToolboxSteganographyException>().having(
            (error) => error.code,
            'code',
            isNotNull,
          ),
        ),
      );
      // One locator KDF is required to find the block. The unpublished legacy
      // block must be rejected before a second, payload-decryption KDF.
      expect(scryptCalls, 1);
    } finally {
      locator?.wipe();
      payload.wipe();
      ordinaryPlain.fillRange(0, ordinaryPlain.length, 0);
      ordinary.envelopeBytes.fillRange(0, ordinary.envelopeBytes.length, 0);
      ordinary.cipherBytes.fillRange(0, ordinary.cipherBytes.length, 0);
    }
  });
}

void _registerStagedImagePipelineRestoresAll18SelfDescribedSuites(
  ToolboxSteganographyService service,
) {
  test('staged image pipeline restores all 18 self-described suites', () {
    final locatorService = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
    );
    final payload = locatorService.prepareTextPayload(
      text: 'all locator suites',
      encryption: ToolboxCryptoAlgorithm.sm4Gcm,
      credential: createAutoDisposedNativeTestCredential(
        'all-locator-suites-key',
      ),
      macAlgorithm: ToolboxCryptoMacAlgorithm.sm3,
    );
    Uint8List? expectedEnvelope;
    try {
      for (final algorithm in ToolboxSteganographyLocatorAlgorithm.values) {
        for (final strength in ToolboxSteganographyLocatorStrength.values) {
          expectedEnvelope = _exerciseStagedImageLocatorSuite(
            service: locatorService,
            payload: payload,
            algorithm: algorithm,
            strength: strength,
            expectedEnvelope: expectedEnvelope,
          );
        }
      }
    } finally {
      payload.wipe();
      final envelopeToWipe = expectedEnvelope;
      envelopeToWipe?.fillRange(0, envelopeToWipe.length, 0);
    }
  });
}

Uint8List _exerciseStagedImageLocatorSuite({
  required ToolboxSteganographyService service,
  required ToolboxSteganographyPreparedPayload payload,
  required ToolboxSteganographyLocatorAlgorithm algorithm,
  required ToolboxSteganographyLocatorStrength strength,
  required Uint8List? expectedEnvelope,
}) {
  final suite = '${algorithm.id}/${strength.id}';
  ToolboxSteganographyPreparedLocator? writeLocator;
  ToolboxSteganographyLocatorReadPlan? plan;
  ToolboxSteganographyPreparedLocator? coverLocator;
  ToolboxSteganographyPreparedLocator? hiddenLocator;
  ToolboxSteganographyPreparedReveal? preparedReveal;
  try {
    writeLocator = service.deriveWriteLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      credential: createAutoDisposedNativeTestCredential(
        'all-locator-suites-key',
      ),
      locatorAlgorithm: algorithm,
      locatorStrength: strength,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      hiddenLayer: false,
    );
    final embedded = service.embedPreparedSingle(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      payload: payload,
      locator: writeLocator,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      allowCarrierOverwrite: true,
    );
    plan = service.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
    );
    expect(
      steganographyTestReadPolicyLsbBytes(embedded.bytes, 16),
      plan.coverSalt,
      reason: 'fixed public selector: $suite',
    );
    expect(plan.locatorAlgorithm, algorithm, reason: suite);
    expect(plan.locatorStrength, strength, reason: suite);
    coverLocator = service.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(
        'all-locator-suites-key',
      ),
      hiddenLayer: false,
      allowHighCostLocator: true,
    );
    hiddenLocator = service.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(
        'all-locator-suites-key',
      ),
      hiddenLayer: true,
      allowHighCostLocator: true,
    );
    preparedReveal = service.extractPreparedReveal(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      plan: plan,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
    );
    expect(preparedReveal.payloadKind, isNull, reason: suite);
    expect(preparedReveal.fileName, isNull, reason: suite);
    expect(preparedReveal.mediaType, isNull, reason: suite);
    if (expectedEnvelope != null) {
      expect(
        preparedReveal.cryptoEnvelopeBytes,
        expectedEnvelope,
        reason: suite,
      );
      return expectedEnvelope;
    }
    expect(
      service
          .decryptPreparedText(
            prepared: preparedReveal,
            credential: createAutoDisposedNativeTestCredential(
              'all-locator-suites-key',
            ),
          )
          .text,
      'all locator suites',
    );
    return Uint8List.fromList(preparedReveal.cryptoEnvelopeBytes);
  } finally {
    preparedReveal?.wipe();
    hiddenLocator?.wipe();
    coverLocator?.wipe();
    plan?.wipe();
    writeLocator?.wipe();
  }
}

void _registerStagedWAVAndISOBMFFRestoreAllSixLocatorSuites(
  ToolboxSteganographyService service,
) {
  test('staged WAV and ISO BMFF restore all six locator suites', () {
    final locatorService = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
    );
    final payload = locatorService.prepareTextPayload(
      text: 'all media locator suites',
      encryption: ToolboxCryptoAlgorithm.sm4Gcm,
      credential: createAutoDisposedNativeTestCredential(
        'all-media-suites-key',
      ),
      macAlgorithm: ToolboxCryptoMacAlgorithm.sm3,
    );
    Uint8List? expectedEnvelope;
    try {
      for (final item
          in <({ToolboxSteganographyMediaKind kind, Uint8List carrier})>[
            (
              kind: ToolboxSteganographyMediaKind.audio,
              carrier: steganographyTestMakeWavCarrier(samples: 160000),
            ),
            (
              kind: ToolboxSteganographyMediaKind.video,
              carrier: steganographyTestMakeMp4Carrier(freePaddingBytes: 64000),
            ),
          ]) {
        for (final algorithm in ToolboxSteganographyLocatorAlgorithm.values) {
          expectedEnvelope = _exerciseStagedMediaLocatorSuite(
            service: locatorService,
            payload: payload,
            mediaKind: item.kind,
            carrierBytes: item.carrier,
            algorithm: algorithm,
            expectedEnvelope: expectedEnvelope,
          );
        }
      }
    } finally {
      payload.wipe();
      final envelopeToWipe = expectedEnvelope;
      envelopeToWipe?.fillRange(0, envelopeToWipe.length, 0);
    }
  });
}

Uint8List _exerciseStagedMediaLocatorSuite({
  required ToolboxSteganographyService service,
  required ToolboxSteganographyPreparedPayload payload,
  required ToolboxSteganographyMediaKind mediaKind,
  required Uint8List carrierBytes,
  required ToolboxSteganographyLocatorAlgorithm algorithm,
  required Uint8List? expectedEnvelope,
}) {
  ToolboxSteganographyPreparedLocator? writeLocator;
  ToolboxSteganographyLocatorReadPlan? plan;
  ToolboxSteganographyPreparedLocator? coverLocator;
  ToolboxSteganographyPreparedLocator? hiddenLocator;
  ToolboxSteganographyPreparedReveal? preparedReveal;
  try {
    writeLocator = service.deriveWriteLocator(
      mediaKind: mediaKind,
      credential: createAutoDisposedNativeTestCredential(
        'all-media-suites-key',
      ),
      locatorAlgorithm: algorithm,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
    );
    final embedded = service.embedPreparedSingle(
      mediaKind: mediaKind,
      carrierBytes: carrierBytes,
      payload: payload,
      locator: writeLocator,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      allowCarrierOverwrite: true,
    );
    plan = service.inspectRevealLocator(
      mediaKind: mediaKind,
      carrierBytes: embedded.bytes,
    );
    expect(plan.locatorAlgorithm, algorithm);
    expect(plan.locatorStrength, ToolboxSteganographyLocatorStrength.standard);
    coverLocator = service.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(
        'all-media-suites-key',
      ),
      hiddenLayer: false,
    );
    hiddenLocator = service.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(
        'all-media-suites-key',
      ),
      hiddenLayer: true,
    );
    preparedReveal = service.extractPreparedReveal(
      mediaKind: mediaKind,
      carrierBytes: embedded.bytes,
      plan: plan,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
    );
    if (expectedEnvelope != null) {
      expect(
        preparedReveal.cryptoEnvelopeBytes,
        expectedEnvelope,
        reason: '$mediaKind/${algorithm.id}',
      );
      return expectedEnvelope;
    }
    expect(
      service
          .decryptPreparedText(
            prepared: preparedReveal,
            credential: createAutoDisposedNativeTestCredential(
              'all-media-suites-key',
            ),
          )
          .text,
      'all media locator suites',
    );
    return Uint8List.fromList(preparedReveal.cryptoEnvelopeBytes);
  } finally {
    preparedReveal?.wipe();
    hiddenLocator?.wipe();
    coverLocator?.wipe();
    plan?.wipe();
    writeLocator?.wipe();
  }
}

void _registerStagedFileRestoreSupportsSM3LocatorAndCipherCascade(
  ToolboxSteganographyService service,
) {
  test('staged file restore supports SM3 locator and cipher cascade', () {
    final locatorService = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
    );
    final secret = Uint8List.fromList(
      List<int>.generate(257, (index) => (index * 37 + 11) & 0xff),
    );
    final payload = locatorService.prepareFilePayload(
      fileBytes: secret,
      fileName: 'sm-cascade.bin',
      mediaType: 'application/octet-stream',
      encryption: ToolboxCryptoAlgorithm.customCascade,
      credential: createAutoDisposedNativeTestCredential(
        'staged-file-cascade-key',
      ),
      cascade: const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.sm4,
        ToolboxCryptoCascadeCipher.serpent,
        ToolboxCryptoCascadeCipher.kuznyechik,
      ],
      macAlgorithm: ToolboxCryptoMacAlgorithm.sm3,
    );
    final writeLocator = locatorService.deriveWriteLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      credential: createAutoDisposedNativeTestCredential(
        'staged-file-cascade-key',
      ),
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256Sha512Sm3,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
    );
    final embedded = locatorService.embedPreparedSingle(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(width: 180, height: 180),
      payload: payload,
      locator: writeLocator,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      allowCarrierOverwrite: true,
    );
    final plan = locatorService.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
    );
    final coverLocator = locatorService.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(
        'staged-file-cascade-key',
      ),
      hiddenLayer: false,
    );
    final hiddenLocator = locatorService.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(
        'staged-file-cascade-key',
      ),
      hiddenLayer: true,
    );
    final preparedReveal = locatorService.extractPreparedReveal(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      plan: plan,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
    );
    final revealed = locatorService.decryptPreparedFile(
      prepared: preparedReveal,
      credential: createAutoDisposedNativeTestCredential(
        'staged-file-cascade-key',
      ),
    );
    try {
      expect(revealed.bytes, secret);
      expect(revealed.fileName, 'sm-cascade.bin');
      expect(revealed.encryption, ToolboxCryptoAlgorithm.customCascade);
    } finally {
      revealed.bytes.fillRange(0, revealed.bytes.length, 0);
      preparedReveal.wipe();
      hiddenLocator.wipe();
      coverLocator.wipe();
      plan.wipe();
      writeLocator.wipe();
      payload.wipe();
      secret.fillRange(0, secret.length, 0);
    }
  });
}

void _registerPreparedDualStripRemovesBothLayersAndRandomizesThePolicyHeader(
  ToolboxSteganographyService service,
) {
  test(
    'prepared dual strip removes both layers and randomizes the policy header',
    () {
      final strippedBlocks = <({String label, bool zeroed})>[];
      final stripService = ToolboxSteganographyService(
        cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
        onSensitiveBytesWiped: (label, bytes) {
          if (label.startsWith('strip.')) {
            strippedBlocks.add((
              label: label,
              zeroed: bytes.every((byte) => byte == 0),
            ));
          }
        },
      );
      final coverPayload = stripService.prepareTextPayload(
        text: 'prepared strip cover',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: createAutoDisposedNativeTestCredential(
          'prepared-strip-cover-key',
        ),
      );
      final hiddenPayload = stripService.prepareTextPayload(
        text: 'prepared strip hidden',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: createAutoDisposedNativeTestCredential(
          'prepared-strip-hidden-key',
        ),
      );
      try {
        for (final item
            in <({ToolboxSteganographyMediaKind kind, Uint8List carrier})>[
              (
                kind: ToolboxSteganographyMediaKind.image,
                carrier: steganographyTestMakePngCarrier(
                  width: 180,
                  height: 180,
                ),
              ),
              (
                kind: ToolboxSteganographyMediaKind.audio,
                carrier: steganographyTestMakeWavCarrier(samples: 240000),
              ),
              (
                kind: ToolboxSteganographyMediaKind.audio,
                carrier: steganographyTestMakeMp4Carrier(
                  freePaddingBytes: 128000,
                  majorBrand: 'M4A ',
                ),
              ),
              (
                kind: ToolboxSteganographyMediaKind.video,
                carrier: steganographyTestMakeMp4Carrier(
                  freePaddingBytes: 128000,
                ),
              ),
            ]) {
          _expectPreparedDualStripForCarrier(
            service: stripService,
            coverPayload: coverPayload,
            hiddenPayload: hiddenPayload,
            strippedBlocks: strippedBlocks,
            mediaKind: item.kind,
            carrierBytes: item.carrier,
          );
        }
      } finally {
        hiddenPayload.wipe();
        coverPayload.wipe();
      }
    },
  );
}

void _expectPreparedDualStripForCarrier({
  required ToolboxSteganographyService service,
  required ToolboxSteganographyPreparedPayload coverPayload,
  required ToolboxSteganographyPreparedPayload hiddenPayload,
  required List<({String label, bool zeroed})> strippedBlocks,
  required ToolboxSteganographyMediaKind mediaKind,
  required Uint8List carrierBytes,
}) {
  ToolboxSteganographyPreparedLocator? writeCover;
  ToolboxSteganographyPreparedLocator? writeHidden;
  ToolboxSteganographyLocatorReadPlan? plan;
  ToolboxSteganographyPreparedLocator? readCover;
  ToolboxSteganographyPreparedLocator? readHidden;
  try {
    writeCover = service.deriveWriteLocator(
      mediaKind: mediaKind,
      credential: createAutoDisposedNativeTestCredential(
        'prepared-strip-cover-key',
      ),
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
    );
    writeHidden = service.deriveWriteLocator(
      mediaKind: mediaKind,
      credential: createAutoDisposedNativeTestCredential(
        'prepared-strip-hidden-key',
      ),
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      coverLocator: writeCover,
      hiddenLayer: true,
    );
    final embedded = service.embedPreparedDual(
      mediaKind: mediaKind,
      carrierBytes: carrierBytes,
      coverPayload: coverPayload,
      hiddenPayload: hiddenPayload,
      coverLocator: writeCover,
      hiddenLocator: writeHidden,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      allowCarrierOverwrite: true,
    );
    plan = service.inspectRevealLocator(
      mediaKind: mediaKind,
      carrierBytes: embedded.bytes,
    );
    readCover = service.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(
        'prepared-strip-cover-key',
      ),
      hiddenLayer: false,
    );
    readHidden = service.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(
        'prepared-strip-hidden-key',
      ),
      hiddenLayer: true,
    );
    strippedBlocks.clear();
    final stripped = service.stripPrepared(
      mediaKind: mediaKind,
      carrierBytes: embedded.bytes,
      plan: plan,
      coverLocator: readCover,
      hiddenLocator: readHidden,
    );
    _expectPreparedDualStripResult(
      service: service,
      mediaKind: mediaKind,
      stripped: stripped,
      strippedBlocks: strippedBlocks,
    );
  } finally {
    readHidden?.wipe();
    readCover?.wipe();
    plan?.wipe();
    writeHidden?.wipe();
    writeCover?.wipe();
  }
}

void _expectPreparedDualStripResult({
  required ToolboxSteganographyService service,
  required ToolboxSteganographyMediaKind mediaKind,
  required ToolboxSteganographySanitizeResult stripped,
  required List<({String label, bool zeroed})> strippedBlocks,
}) {
  expect(stripped.removed, isTrue, reason: mediaKind.name);
  expect(
    strippedBlocks.map((event) => event.label),
    unorderedEquals(<String>['strip.coverBlock', 'strip.hiddenBlock']),
    reason: '${mediaKind.name} verified blocks',
  );
  expect(
    strippedBlocks.every((event) => event.zeroed),
    isTrue,
    reason: '${mediaKind.name} zeroization',
  );
  final decoyPlan = service.inspectRevealLocator(
    mediaKind: mediaKind,
    carrierBytes: stripped.bytes,
  );
  try {
    expect(
      decoyPlan.headerConfidence,
      ToolboxSteganographyHeaderConfidence.ambiguous,
    );
    expect(decoyPlan.coverSalt.any((byte) => byte != 0), isTrue);
  } finally {
    decoyPlan.wipe();
  }
  for (final testCase in <({String testValue, bool hidden})>[
    (testValue: 'prepared-strip-cover-key', hidden: false),
    (testValue: 'prepared-strip-hidden-key', hidden: true),
  ]) {
    expect(
      () => service.revealText(
        mediaKind: mediaKind,
        carrierBytes: stripped.bytes,
        credential: createAutoDisposedNativeTestCredential(testCase.testValue),
        hiddenLayer: testCase.hidden,
        allowHighCostLocator: true,
      ),
      throwsA(isA<ToolboxSteganographyException>()),
      reason: '${mediaKind.name}/${testCase.hidden}',
    );
  }
}
