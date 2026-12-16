import 'package:image/image.dart' as img;

import '../toolbox_steganography_test_dependencies.dart';
import 'support.dart';

void registerSteganographyPermutationPreparationTests(
  ToolboxSteganographyService service,
) {
  _registerPublicPolicyPRPIsDeterministicCompleteAndCollisionFree(service);
  _registerPublicPolicySlotPRPCoversEveryAllowedPositionWithoutCollisions(
    service,
  );
  _registerPublicPolicyPRPHasNoAffineSecondDifferenceFingerprint(service);
  _registerMaximumPublicPolicyPRPRoundTablesStayBelow192KiB(service);
  _registerStegoPRFSuitesMatchIndependentKnownAnswerVectors(service);
  _registerCanonicalSelectorParsesTheRealSamplePublicHeader(service);
  _registerWipesOwnedLocatorSecretsWhilePreservingReturnedOwnershipAndEnvelopeBuffers(
    service,
  );
  _registerPreparedPayloadAndLocatorPlanBindingsRejectMutation(service);
  _registerPreparedRevealAndStripRejectAChangedCarrier(service);
  _registerRevealKDFDeadlineExhaustionIsATypedResourceLimit(service);
  _registerStagedRevealDeadlineStartsAtLocatorInspection(service);
  _registerExpiredStagedRevealAndStripNeverDegradeToNoPayload(service);
  _registerResourceExhaustionInsidePreparedStripIsRethrown(service);
}

void _registerPublicPolicyPRPIsDeterministicCompleteAndCollisionFree(
  ToolboxSteganographyService service,
) {
  test('public policy PRP is deterministic, complete, and collision-free', () {
    final seed = Uint8List.fromList(List<int>.generate(32, (index) => index));
    for (final total in <int>[
      1,
      2,
      3,
      4,
      5,
      7,
      8,
      9,
      15,
      16,
      17,
      255,
      256,
      257,
    ]) {
      final actual = service.selectPositionsForTesting(
        total: total,
        count: total,
        seed: seed,
      );
      expect(actual, hasLength(total));
      expect(actual.toSet(), hasLength(total));
      expect(
        actual.every((position) => position >= 0 && position < total),
        isTrue,
      );
      expect(
        service.selectPositionsForTesting(
          total: total,
          count: total,
          seed: seed,
        ),
        actual,
      );
    }

    final excluded = <int>{4, 5, 6};
    final nearFull = service.selectPositionsForTesting(
      total: 1000,
      count: 997,
      seed: seed,
      excluded: excluded,
    );
    expect(nearFull.toSet(), hasLength(997));
    expect(nearFull.any(excluded.contains), isFalse);
  });
}

void _registerPublicPolicySlotPRPCoversEveryAllowedPositionWithoutCollisions(
  ToolboxSteganographyService service,
) {
  test(
    'public policy slot PRP covers allowed positions without collisions',
    () {
      final seed = Uint8List.fromList(
        List<int>.generate(32, (index) => 255 - index),
      );
      final excluded = <int>{0, 3, 6, 9, 50, 51};
      for (final slot in <int>[0, 1]) {
        final allowed = <int>[
          for (var position = slot; position < 101; position += 2)
            if (!excluded.contains(position)) position,
        ];
        final actual = service.selectSlotPositionsForTesting(
          total: 101,
          count: allowed.length,
          seed: seed,
          slot: slot,
          excluded: excluded,
        );
        expect(actual.toSet(), allowed.toSet());
        expect(actual.toSet(), hasLength(actual.length));
        expect(
          actual.every((position) => position.isEven == (slot == 0)),
          isTrue,
        );
      }
    },
  );
}

void _registerPublicPolicyPRPHasNoAffineSecondDifferenceFingerprint(
  ToolboxSteganographyService service,
) {
  test('public policy PRP has no affine second-difference fingerprint', () {
    final seed = Uint8List.fromList(
      List<int>.generate(32, (index) => index * 7),
    );
    final positions = service.selectPositionsForTesting(
      total: 1009,
      count: 128,
      seed: seed,
    );
    final secondDifferences = <int>{
      for (var index = 0; index + 2 < positions.length; index += 1)
        (positions[index + 2] - (2 * positions[index + 1]) + positions[index]) %
            1009,
    };
    expect(secondDifferences, isNot(equals(<int>{0})));

    final sorted = positions.toList(growable: false)..sort();
    final gaps = <int>{
      for (var index = 0; index < sorted.length; index += 1)
        (sorted[(index + 1) % sorted.length] - sorted[index]) % 1009,
    };
    expect(gaps.length, greaterThan(3));
  });
}

void _registerMaximumPublicPolicyPRPRoundTablesStayBelow192KiB(
  ToolboxSteganographyService service,
) {
  test('maximum public policy PRP tables stay below 192 KiB', () {
    final tableBytes = service.publicPolicyPermutationTableBytesForTesting(
      total: 1 << 27,
      seed: Uint8List.fromList(List<int>.generate(32, (index) => index)),
    );
    expect(tableBytes, 192 * 1024);
  });
}

void _registerStegoPRFSuitesMatchIndependentKnownAnswerVectors(
  ToolboxSteganographyService service,
) {
  test('stego PRF suites match independent known-answer vectors', () {
    final key = Uint8List.fromList(List<int>.generate(32, (index) => index));
    final context = Uint8List.fromList(const <int>[0, 1, 2, 253, 254, 255]);
    const expected = <ToolboxSteganographyLocatorAlgorithm, String>{
      ToolboxSteganographyLocatorAlgorithm.sha256: 'ywidscoyrWid94NjycOrxcVoK0bp8XmWWau7d8fzMIO5B42xaQ/6Bht+9x0u8dDJ+08YVJpOfnIM9+xMQE/x3Q==',
      ToolboxSteganographyLocatorAlgorithm.sha512: 'n8Fm4q7/u+Ac8AFOkZwJBgvzS28sSipxvv2U/OKXlO4wJ5DCKynsyPq5fCRtS9DuH9nIzPNsVQflQiVIRWOEww==',
      ToolboxSteganographyLocatorAlgorithm.sm3: 'rQxh2nP68rjavDxBMKr5+Q1sPteDGPmnqEBLLsOrloFByg3QgJ0UTHsMBrNM39Dmu3rU6rzuo1RNVZMvrW6qew==',
      ToolboxSteganographyLocatorAlgorithm.sha256Sm3: 'GdSQlW6aPiVB8sQmw5Nx593Ed2cuuI4txVvsV8INWL1WEhOEhqnoRwYOf4yOOjArbF7DKxdU7/+OYwZfvSwjUw==',
      ToolboxSteganographyLocatorAlgorithm.sha512Sm3: 'hQBw/UV1CPnG0VVzh1l/1DUOIJAFH3taVSkyKaxehDHP3CJyv1DZtXnlWFfx7VjsXrkyzFDxvuSneWpj7+Rhrw==',
      ToolboxSteganographyLocatorAlgorithm.sha256Sha512Sm3: 'XBbZljVGsS788nAbClB+pvRnwRxoJ0edgRJUBcYNwQPAg8OKVBM86VQTF4f0IFugnJJHNcru95u1TFvHpvto+A==',
    };

    final actual = <ToolboxSteganographyLocatorAlgorithm, String>{
      for (final algorithm in expected.keys)
        algorithm: base64Encode(
          service.stegoPrfForTesting(
            algorithm: algorithm,
            key: key,
            domain: 'kat-domain',
            context: context,
            length: 64,
          ),
        ),
    };
    expect(actual, expected);
  });
}

void _registerCanonicalSelectorParsesTheRealSamplePublicHeader(
  ToolboxSteganographyService service,
) {
  test('canonical selector parses the real sample public header', () {
    final image = img.Image(width: 2500, height: 2498, numChannels: 3);
    final publicHeader = Uint8List.fromList(const <int>[
      0xbb,
      0x5f,
      0xf8,
      0x48,
      0xe0,
      0xb0,
      0xda,
      0x23,
      0x78,
      0x30,
      0x7e,
      0x8d,
      0x9f,
      0x36,
      0x27,
      0xfe,
      0xfd,
      0xc6,
      0x2e,
      0xde,
      0x89,
      0x49,
      0x8f,
    ]);
    steganographyTestWriteLsbBytesAtPositions(
      image,
      publicHeader,
      steganographyTestImagePolicyPositions(image),
    );
    final headerSum = publicHeader.fold<int>(0, (sum, byte) => sum + byte);
    expect(headerSum, 3268);
    final settingsIndex = (headerSum % 18 + 2) % 18;
    expect(settingsIndex, 12);

    final plan = service.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: Uint8List.fromList(img.encodePng(image)),
    );
    try {
      expect(plan.coverSalt, publicHeader.sublist(0, 16));
      expect(
        plan.locatorAlgorithm,
        ToolboxSteganographyLocatorAlgorithm.sha256,
      );
      expect(plan.locatorStrength, ToolboxSteganographyLocatorStrength.extreme);
    } finally {
      plan.wipe();
    }
  }, timeout: const Timeout(Duration(minutes: 1)));
}

void
_registerWipesOwnedLocatorSecretsWhilePreservingReturnedOwnershipAndEnvelopeBuffers(
  ToolboxSteganographyService service,
) {
  test('wipes owned locator secrets while preserving returned ownership and envelope buffers', () {
    final crypto = SteganographyTestCountingToolboxCryptoService();
    final wipes = <({String label, bool zeroed})>[];
    final observed = ToolboxSteganographyService(
      cryptoService: crypto,
      onSensitiveBytesWiped: (label, bytes) {
        wipes.add((label: label, zeroed: bytes.every((byte) => byte == 0)));
      },
    );
    final embedCredential = createNativeTestCredential('owned-locator-key');
    late final ToolboxSteganographyEmbedResult embedded;
    try {
      embedded = observed.embedText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: steganographyTestMakePngCarrier(),
        text: 'owned locator secret',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: embedCredential,
        allowCarrierOverwrite: true,
      );
    } finally {
      embedCredential.dispose();
    }
    expect(embedded.bytes, isNotEmpty);
    expect(crypto.locatorKeys, isNotEmpty);
    expect(
      () => crypto.locatorKeys.single.handleForNativePlatformUse,
      throwsA(isA<StateError>()),
    );
    expect(
      wipes.any((event) => event.label == 'envelope.cryptoEnvelope'),
      isTrue,
    );
    expect(wipes.any((event) => event.label == 'envelope.ciphertext'), isTrue);
    expect(wipes.any((event) => event.label == 'envelope.json'), isTrue);
    expect(wipes.any((event) => event.label == 'envelope.payloadAad'), isTrue);
    expect(wipes.any((event) => event.label == 'envelope.plainText'), isTrue);
    expect(wipes.every((event) => event.zeroed), isTrue);

    crypto.locatorKeys.clear();
    wipes.clear();
    _expectReturnedLocatorOwnershipAndWiping(observed, crypto, wipes);
  });
}

void _expectReturnedLocatorOwnershipAndWiping(
  ToolboxSteganographyService service,
  SteganographyTestCountingToolboxCryptoService crypto,
  List<({String label, bool zeroed})> wipes,
) {
  final cover = _deriveWriteLocatorWithNativeTestCredential(
    service: service,
    testValue: 'returned-cover-key',
    mediaKind: ToolboxSteganographyMediaKind.image,
    locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    locatorStrength: ToolboxSteganographyLocatorStrength.standard,
    carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
  );
  final keyFile = steganographyTestFixedKeyFileBytes(37);
  final hidden = _deriveWriteLocatorWithNativeTestCredential(
    service: service,
    testValue: 'returned-hidden-密钥',
    mediaKind: ToolboxSteganographyMediaKind.image,
    keyFileBytes: keyFile,
    locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    locatorStrength: ToolboxSteganographyLocatorStrength.standard,
    carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
    coverLocator: cover,
    hiddenLayer: true,
  );
  try {
    expect(identical(crypto.locatorKeys.first, cover.locatorKey), isTrue);
    expect(identical(crypto.locatorKeys.last, hidden.locatorKey), isTrue);
    expect(cover.locatorKey.handleForNativePlatformUse, greaterThan(0));
    expect(hidden.locatorKey.handleForNativePlatformUse, greaterThan(0));
    expect(
      wipes.where((event) => event.label.startsWith('hiddenLocator.')),
      isEmpty,
      reason: 'Locator credential material must never be copied into Dart.',
    );
  } finally {
    cover.wipe();
    hidden.wipe();
    keyFile.fillRange(0, keyFile.length, 0);
  }
  expect(
    () => cover.locatorKey.handleForNativePlatformUse,
    throwsA(isA<StateError>()),
  );
  expect(
    () => hidden.locatorKey.handleForNativePlatformUse,
    throwsA(isA<StateError>()),
  );
}

ToolboxSteganographyPreparedLocator
_deriveWriteLocatorWithNativeTestCredential({
  required ToolboxSteganographyService service,
  required String testValue,
  required ToolboxSteganographyMediaKind mediaKind,
  Uint8List? keyFileBytes,
  required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  required ToolboxSteganographyLocatorStrength locatorStrength,
  required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
  ToolboxSteganographyPreparedLocator? coverLocator,
  bool hiddenLayer = false,
}) {
  final credential = createNativeTestCredential(testValue);
  try {
    return service.deriveWriteLocator(
      mediaKind: mediaKind,
      credential: credential,
      keyFileBytes: keyFileBytes,
      locatorAlgorithm: locatorAlgorithm,
      locatorStrength: locatorStrength,
      carrierProtectionMode: carrierProtectionMode,
      coverLocator: coverLocator,
      hiddenLayer: hiddenLayer,
    );
  } finally {
    credential.dispose();
  }
}

void _registerPreparedPayloadAndLocatorPlanBindingsRejectMutation(
  ToolboxSteganographyService service,
) {
  test('prepared payload and locator plan bindings reject mutation', () {
    final bindingService = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
    );
    final payload = bindingService.prepareTextPayload(
      text: 'prepared binding',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(
        'prepared-binding-key',
      ),
    );
    final writeLocator = bindingService.deriveWriteLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      credential: createAutoDisposedNativeTestCredential(
        'prepared-binding-key',
      ),
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sm3,
      locatorStrength: ToolboxSteganographyLocatorStrength.strong,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
    );
    ToolboxSteganographyLocatorReadPlan? plan;
    try {
      payload.blockBytes[0] ^= 1;
      expect(
        () => bindingService.embedPreparedSingle(
          mediaKind: ToolboxSteganographyMediaKind.image,
          carrierBytes: steganographyTestMakePngCarrier(),
          payload: payload,
          locator: writeLocator,
          carrierProtectionMode:
              ToolboxSteganographyCarrierProtectionMode.deniable,
          allowCarrierOverwrite: true,
        ),
        throwsA(
          isA<ToolboxSteganographyException>().having(
            (error) => error.code,
            'code',
            ToolboxSteganographyErrorCode.invalidFormat,
          ),
        ),
      );
      payload.blockBytes[0] ^= 1;
      final embedded = bindingService.embedPreparedSingle(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: steganographyTestMakePngCarrier(),
        payload: payload,
        locator: writeLocator,
        carrierProtectionMode:
            ToolboxSteganographyCarrierProtectionMode.deniable,
        allowCarrierOverwrite: true,
      );
      plan = bindingService.inspectRevealLocator(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: embedded.bytes,
      );
      plan.coverSalt[0] ^= 1;
      expect(
        () => bindingService.deriveRevealLocator(
          plan: plan!,
          credential: createAutoDisposedNativeTestCredential(
            'prepared-binding-key',
          ),
          hiddenLayer: false,
        ),
        throwsA(
          isA<ToolboxSteganographyException>().having(
            (error) => error.code,
            'code',
            ToolboxSteganographyErrorCode.invalidFormat,
          ),
        ),
      );
    } finally {
      plan?.wipe();
      writeLocator.wipe();
      payload.wipe();
    }
  });
}

void _registerPreparedRevealAndStripRejectAChangedCarrier(
  ToolboxSteganographyService service,
) {
  test('prepared reveal and strip reject a changed carrier', () {
    final bindingService = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
    );
    final payload = bindingService.prepareTextPayload(
      text: 'carrier-bound prepared reveal',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('carrier-binding-key'),
    );
    final writeLocator = bindingService.deriveWriteLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      credential: createAutoDisposedNativeTestCredential('carrier-binding-key'),
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
    );
    final embedded = bindingService.embedPreparedSingle(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      payload: payload,
      locator: writeLocator,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      allowCarrierOverwrite: true,
    );
    final plan = bindingService.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
    );
    final coverLocator = bindingService.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential('carrier-binding-key'),
      hiddenLayer: false,
    );
    final hiddenLocator = bindingService.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential('carrier-binding-key'),
      hiddenLayer: true,
    );
    final tampered = Uint8List.fromList(embedded.bytes);
    tampered[tampered.length - 1] ^= 1;
    final replacement = steganographyTestMakePngCarrier();
    try {
      for (final changedCarrier in <Uint8List>[tampered, replacement]) {
        for (final operation in <void Function()>[
          () => bindingService.extractPreparedReveal(
            mediaKind: ToolboxSteganographyMediaKind.image,
            carrierBytes: changedCarrier,
            plan: plan,
            coverLocator: coverLocator,
            hiddenLocator: hiddenLocator,
          ),
          () => bindingService.stripPrepared(
            mediaKind: ToolboxSteganographyMediaKind.image,
            carrierBytes: changedCarrier,
            plan: plan,
            coverLocator: coverLocator,
            hiddenLocator: hiddenLocator,
          ),
        ]) {
          expect(
            operation,
            throwsA(
              isA<ToolboxSteganographyException>()
                  .having(
                    (error) => error.code,
                    'code',
                    ToolboxSteganographyErrorCode.invalidFormat,
                  )
                  .having(
                    (error) => error.message,
                    'message',
                    'Carrier changed after locator inspection.',
                  ),
            ),
          );
        }
      }
    } finally {
      hiddenLocator.wipe();
      coverLocator.wipe();
      plan.wipe();
      writeLocator.wipe();
      payload.wipe();
    }
  });
}

void _registerRevealKDFDeadlineExhaustionIsATypedResourceLimit(
  ToolboxSteganographyService service,
) {
  test('reveal KDF deadline exhaustion is a typed resource limit', () {
    const passphrase = 'reveal-deadline-passphrase';
    final writer = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
    );
    final embedded = writer.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      text: 'deadline protected payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(passphrase),
      allowCarrierOverwrite: true,
    );
    var clockMicros = 1000000;
    final expiringService = ToolboxSteganographyService(
      cryptoService: SteganographyTestClockAdvancingLocatorCryptoService(
        onLocatorDerivation: () {
          clockMicros +=
              ToolboxSteganographyService.maxMediaRevealWallWork.inMicroseconds;
        },
      ),
      revealClockMicros: () => clockMicros,
    );
    final plan = expiringService.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
    );
    try {
      final resourceLimit = isA<ToolboxSteganographyException>().having(
        (error) => error.code,
        'code',
        ToolboxSteganographyErrorCode.resourceLimit,
      );
      expect(
        () => expiringService.deriveRevealLocator(
          plan: plan,
          credential: createAutoDisposedNativeTestCredential(passphrase),
          hiddenLayer: false,
        ),
        throwsA(resourceLimit),
      );
      expect(
        () => expiringService.stripHiddenData(
          mediaKind: ToolboxSteganographyMediaKind.image,
          carrierBytes: embedded.bytes,
          credential: createAutoDisposedNativeTestCredential(passphrase),
        ),
        throwsA(resourceLimit),
      );
    } finally {
      plan.wipe();
    }
  });
}

void _registerStagedRevealDeadlineStartsAtLocatorInspection(
  ToolboxSteganographyService service,
) {
  test('staged reveal deadline starts at locator inspection', () {
    const passphrase = 'inspect-deadline-passphrase';
    var clockMicros = 2000000;
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
      revealClockMicros: () => clockMicros,
    );
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      text: 'inspection starts the reveal budget',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(passphrase),
      allowCarrierOverwrite: true,
    );
    final plan = service.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
    );
    try {
      clockMicros +=
          ToolboxSteganographyService.maxMediaRevealWallWork.inMicroseconds + 1;
      expect(
        () => service.deriveRevealLocator(
          plan: plan,
          credential: createAutoDisposedNativeTestCredential(passphrase),
          hiddenLayer: false,
        ),
        throwsA(
          isA<ToolboxSteganographyException>().having(
            (error) => error.code,
            'code',
            ToolboxSteganographyErrorCode.resourceLimit,
          ),
        ),
      );
    } finally {
      plan.wipe();
    }
  });
}

void _registerExpiredStagedRevealAndStripNeverDegradeToNoPayload(
  ToolboxSteganographyService service,
) {
  test('expired staged reveal and strip never degrade to no payload', () {
    const coverPassphrase = 'expired-stage-cover-passphrase';
    const hiddenPassphrase = 'expired-stage-hidden-passphrase';
    var clockMicros = 5000000;
    final deadlineService = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
      revealClockMicros: () => clockMicros,
    );
    final embedded = deadlineService.embedDualText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      coverText: 'expired cover payload',
      hiddenText: 'expired hidden payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      coverCredential: createAutoDisposedNativeTestCredential(coverPassphrase),
      hiddenCredential: createAutoDisposedNativeTestCredential(
        hiddenPassphrase,
      ),
      allowCarrierOverwrite: true,
    );
    final plan = deadlineService.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
    );
    final coverLocator = deadlineService.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(coverPassphrase),
      hiddenLayer: false,
    );
    final hiddenLocator = deadlineService.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(hiddenPassphrase),
      hiddenLayer: true,
    );
    try {
      clockMicros +=
          ToolboxSteganographyService.maxMediaRevealWallWork.inMicroseconds + 1;
      final resourceLimit = isA<ToolboxSteganographyException>().having(
        (error) => error.code,
        'code',
        ToolboxSteganographyErrorCode.resourceLimit,
      );
      expect(
        () => deadlineService.extractPreparedReveal(
          mediaKind: ToolboxSteganographyMediaKind.image,
          carrierBytes: embedded.bytes,
          plan: plan,
          coverLocator: coverLocator,
          hiddenLocator: hiddenLocator,
        ),
        throwsA(resourceLimit),
      );
      expect(
        () => deadlineService.stripPrepared(
          mediaKind: ToolboxSteganographyMediaKind.image,
          carrierBytes: embedded.bytes,
          plan: plan,
          coverLocator: coverLocator,
          hiddenLocator: hiddenLocator,
        ),
        throwsA(resourceLimit),
      );
    } finally {
      hiddenLocator.wipe();
      coverLocator.wipe();
      plan.wipe();
    }
  });
}

void _registerResourceExhaustionInsidePreparedStripIsRethrown(
  ToolboxSteganographyService service,
) {
  test('resource exhaustion inside prepared strip is rethrown', () {
    const coverPassphrase = 'mid-strip-cover-passphrase';
    const hiddenPassphrase = 'mid-strip-hidden-passphrase';
    var clockMicros = 9000000;
    var stripClockCalls = 0;
    var expireDuringStrip = false;
    int revealClockMicros() {
      if (expireDuringStrip) {
        stripClockCalls += 1;
        if (stripClockCalls == 9) {
          clockMicros +=
              ToolboxSteganographyService
                  .maxMediaRevealWallWork
                  .inMicroseconds +
              1;
        }
      }
      return clockMicros;
    }

    final deadlineService = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
      revealClockMicros: revealClockMicros,
    );
    final embedded = deadlineService.embedDualText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      coverText: 'mid-strip cover payload',
      hiddenText: 'mid-strip hidden payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      coverCredential: createAutoDisposedNativeTestCredential(coverPassphrase),
      hiddenCredential: createAutoDisposedNativeTestCredential(
        hiddenPassphrase,
      ),
      allowCarrierOverwrite: true,
    );
    final plan = deadlineService.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
    );
    final coverLocator = deadlineService.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(coverPassphrase),
      hiddenLayer: false,
    );
    final hiddenLocator = deadlineService.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(hiddenPassphrase),
      hiddenLayer: true,
    );
    try {
      expireDuringStrip = true;
      expect(
        () => deadlineService.stripPrepared(
          mediaKind: ToolboxSteganographyMediaKind.image,
          carrierBytes: embedded.bytes,
          plan: plan,
          coverLocator: coverLocator,
          hiddenLocator: hiddenLocator,
        ),
        throwsA(
          isA<ToolboxSteganographyException>().having(
            (error) => error.code,
            'code',
            ToolboxSteganographyErrorCode.resourceLimit,
          ),
        ),
      );
      expect(stripClockCalls, greaterThanOrEqualTo(9));
    } finally {
      hiddenLocator.wipe();
      coverLocator.wipe();
      plan.wipe();
    }
  });
}
