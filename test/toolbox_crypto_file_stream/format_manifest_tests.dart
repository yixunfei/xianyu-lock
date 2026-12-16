import 'dependencies.dart';
import 'support.dart';

void registerCryptoFileStreamFormatManifestTests(
  CryptoFileStreamTestContext context,
) {
  _registerScalesTheCooperativeTotalBudgetByDeclaredSize(context);
  _registerExposesTheWireFrozenKDFCostForEachStrengthLabel(context);
  _registerCompactModeRoundTripsBoundedChunksWithAnExactLayoutAndDigest(
    context,
  );
  _registerRoundTripsOrdinaryListEventsWithoutMutatingProducerBuffers(context);
  _registerUsesAFixed4112ByteEncryptedManifestIndependentOfMetadataSize(
    context,
  );
  _registerRequiresTheCanonicalManifestKeyOrderAtEveryLevel(context);
  _registerRejectsLegacyManifestsAndValidatesDerivedMaterialBounds(context);
  _registerRejectsFloatingPointValuesForIntegerManifestFields(context);
  _registerRejectsUnpairedUnicodeSurrogatesInOptionalMetadata(context);
  _registerSizeClassPaddingHasAnExact1MiBLengthAndRoundTrips(context);
  _registerPowerOfTwoPaddingHasAnExact512KiBLengthAndRoundTrips(context);
  _registerFixedTargetPaddingHasTheRequestedExactLengthAndRoundTrips(context);
}

void _registerRejectsLegacyManifestsAndValidatesDerivedMaterialBounds(
  CryptoFileStreamTestContext context,
) {
  test(
    'rejects legacy manifests and validates current derived-material bits',
    () {
      final service = context.service;
      final legacy = cryptoFileStreamTestValidManifestMap()
        ..remove('derivedKeyBits');
      expect(
        () => service.validateManifestMapForTesting(legacy),
        throwsA(isA<ToolboxCryptoException>()),
      );

      for (final bits in <int>[128, 256, 512, 4096]) {
        final current = cryptoFileStreamTestValidManifestMap()
          ..['derivedKeyBits'] = bits;
        expect(
          () => service.validateManifestMapForTesting(current),
          returnsNormally,
          reason: '$bits bits must be accepted',
        );
      }
      for (final bits in <int>[8, 127, 4097]) {
        final invalid = cryptoFileStreamTestValidManifestMap()
          ..['derivedKeyBits'] = bits;
        expect(
          () => service.validateManifestMapForTesting(invalid),
          throwsA(isA<ToolboxCryptoException>()),
          reason: '$bits bits must be rejected',
        );
      }
    },
  );
}

void _registerScalesTheCooperativeTotalBudgetByDeclaredSize(
  CryptoFileStreamTestContext context,
) {
  test('scales the cooperative total budget by declared size', () {
    expect(
      ToolboxCryptoOperationBudget.maximumElapsedForDeclaredBytes(1),
      const Duration(minutes: 6),
    );
    expect(
      ToolboxCryptoOperationBudget.maximumElapsedForDeclaredBytes(
        256 * 1024 * 1024,
      ),
      const Duration(minutes: 9),
    );
    expect(
      ToolboxCryptoOperationBudget.maximumElapsedForDeclaredBytes(
        ToolboxCryptoService.maxEnvelopeBytes,
      ),
      const Duration(minutes: 11),
    );
  });
}

void _registerExposesTheWireFrozenKDFCostForEachStrengthLabel(
  CryptoFileStreamTestContext context,
) {
  test('exposes the wire-frozen KDF cost for each strength label', () {
    final service = context.service;
    final expected =
        <
          ToolboxCryptoStrength,
          ({
            int profileId,
            int memoryKib,
            int iterations,
            int parallelism,
            int memoryBytes,
          })
        >{
          ToolboxCryptoStrength.standard: (
            profileId: cryptoFileStreamTestStandardKdfProfile,
            memoryKib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
            memoryBytes: 64 * 1024 * 1024,
          ),
          ToolboxCryptoStrength.strong: (
            profileId: cryptoFileStreamTestStrongKdfProfile,
            memoryKib: 128 * 1024,
            iterations: 3,
            parallelism: 2,
            memoryBytes: 128 * 1024 * 1024,
          ),
          ToolboxCryptoStrength.extreme: (
            profileId: cryptoFileStreamTestExtremeKdfProfile,
            memoryKib: 256 * 1024,
            iterations: 4,
            parallelism: 4,
            memoryBytes: 256 * 1024 * 1024,
          ),
        };

    for (final MapEntry(key: strength, value: profile) in expected.entries) {
      final cost = service.kdfCostForStrength(strength);
      expect(cost.profileId, profile.profileId);
      expect(cost.strength, strength);
      expect(cost.memoryKib, profile.memoryKib);
      expect(cost.iterations, profile.iterations);
      expect(cost.parallelism, profile.parallelism);
      expect(cost.estimatedMemoryBytes, profile.memoryBytes);
      expect(
        cost.requiresExplicitResourceConfirmation,
        strength != ToolboxCryptoStrength.standard,
      );
    }
  });
}

void _registerCompactModeRoundTripsBoundedChunksWithAnExactLayoutAndDigest(
  CryptoFileStreamTestContext context,
) {
  test(
    'compact mode round trips bounded chunks with an exact layout and digest',
    () async {
      final service = context.service;
      final plain = context.plain;
      final envelope = context.envelope;
      final output = BytesBuilder();
      var maximumWrite = 0;
      final result = await service.decryptStream(
        envelopeStream: cryptoFileStreamTestSplit(envelope, 31 * 1024),
        envelopeLength: envelope.length,
        write: (bytes) async {
          maximumWrite = bytes.length > maximumWrite
              ? bytes.length
              : maximumWrite;
          output.add(bytes);
        },
        credential: createAutoDisposedNativeTestCredential(
          'stream-test-passphrase',
        ),
      );

      expect(output.takeBytes(), plain);
      expect(result.outputBytes, plain.length);
      expect(result.fileName, 'large-test.bin');
      expect(result.mediaType, 'application/octet-stream');
      expect(result.chunkCount, 3);
      expect(result.paddingPolicy, ToolboxCryptoFilePaddingPolicy.compact);
      expect(result.coverChunkCount, 0);
      expect(
        envelope,
        hasLength(cryptoFileStreamTestCompactEnvelopeLength(plain.length)),
      );
      expect(
        result.maximumChunkBufferBytes,
        ToolboxCryptoFileStreamService.maxStreamEventBytes,
      );
      expect(
        maximumWrite,
        lessThanOrEqualTo(ToolboxCryptoFileStreamService.chunkBytes),
      );
      expect(result.outputSha256, hasLength(64));
    },
  );
}

void _registerRoundTripsOrdinaryListEventsWithoutMutatingProducerBuffers(
  CryptoFileStreamTestContext context,
) {
  test(
    'round trips ordinary List events without mutating producer buffers',
    () async {
      final service = context.service;
      final plainEvent = List<int>.generate(
        257,
        (index) => (index * 17 + 5) & 0xff,
      );
      final plainSnapshot = List<int>.of(plainEvent);
      final encryptedOutput = BytesBuilder();
      await service.encryptStream(
        plainStream: Stream<List<int>>.value(plainEvent),
        plainLength: plainEvent.length,
        write: (bytes) async => encryptedOutput.add(bytes),
        algorithm: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential(
          'ordinary-list-event-passphrase',
        ),
      );
      expect(plainEvent, plainSnapshot);

      final envelopeEvent = List<int>.of(encryptedOutput.takeBytes());
      final envelopeSnapshot = List<int>.of(envelopeEvent);
      final plainOutput = BytesBuilder();
      await service.decryptStream(
        envelopeStream: Stream<List<int>>.value(envelopeEvent),
        envelopeLength: envelopeEvent.length,
        write: (bytes) async => plainOutput.add(bytes),
        credential: createAutoDisposedNativeTestCredential(
          'ordinary-list-event-passphrase',
        ),
      );

      expect(envelopeEvent, envelopeSnapshot);
      expect(plainOutput.takeBytes(), plainSnapshot);
    },
  );
}

void _registerUsesAFixed4112ByteEncryptedManifestIndependentOfMetadataSize(
  CryptoFileStreamTestContext context,
) {
  test(
    'uses a fixed 4112-byte encrypted manifest independent of metadata size',
    () {
      final plain = context.plain;
      final envelope = context.envelope;
      final secondEnvelope = context.secondEnvelope;
      final layout = context.layout;
      final secondLayout = cryptoFileStreamTestReadAesLayout(
        secondEnvelope,
        plain.length,
      );

      expect(
        envelope.sublist(0, cryptoFileStreamTestMagicBytes.length),
        cryptoFileStreamTestMagicBytes,
      );
      expect(
        envelope[cryptoFileStreamTestFormatVersionOffset],
        ToolboxCryptoFileStreamService.formatVersion,
      );
      expect(
        envelope[layout.kdfProfileOffset],
        cryptoFileStreamTestStandardKdfProfile,
      );
      expect(layout.kdfProfileLength, 1);
      expect(layout.headerLength, cryptoFileStreamTestFixedHeaderBytes);
      expect(
        layout.manifestCipherOffset,
        cryptoFileStreamTestManifestCipherOffset,
      );
      expect(
        layout.manifestCipherLength,
        cryptoFileStreamTestManifestCipherBytes,
      );
      expect(
        envelope.sublist(layout.manifestCipherOffset, layout.headerLength),
        hasLength(cryptoFileStreamTestManifestCipherBytes),
      );
      expect(layout.transcriptMacLength, 32);
      expect(
        envelope.sublist(envelope.length - layout.transcriptMacLength),
        hasLength(32),
      );

      // One container has both a longer file name and media type while the
      // other has only a one-byte file name. The encrypted header boundary
      // and complete compact container length remain identical.
      expect(secondLayout.headerLength, layout.headerLength);
      expect(secondLayout.manifestCipherLength, layout.manifestCipherLength);
      expect(secondEnvelope.length, envelope.length);
    },
  );
}

void _registerRequiresTheCanonicalManifestKeyOrderAtEveryLevel(
  CryptoFileStreamTestContext context,
) {
  test('requires the canonical manifest key order at every level', () {
    final service = context.service;
    expect(
      () => service.validateManifestMapForTesting(
        cryptoFileStreamTestValidManifestMap(),
      ),
      returnsNormally,
    );

    final topLevelReordered = cryptoFileStreamTestValidManifestMap();
    final topLevelEntries = topLevelReordered.entries.toList();
    topLevelReordered
      ..clear()
      ..addEntries(<MapEntry<String, Object?>>[
        topLevelEntries[1],
        topLevelEntries[0],
        ...topLevelEntries.skip(2),
      ]);

    final stageReordered = cryptoFileStreamTestValidManifestMap();
    stageReordered['stages'] = <Object?>[
      <String, Object?>{'keyBits': 256, 'id': 'aes_gcm'},
    ];

    final paddingReordered = cryptoFileStreamTestValidManifestMap();
    paddingReordered['padding'] = <String, Object?>{
      'coverChunks': 0,
      'policy': 'compact',
      'lastChunkPlainBytes': ToolboxCryptoFileStreamService.chunkBytes,
      'targetBytes': cryptoFileStreamTestCompactEnvelopeLength(1),
    };

    for (final (label, manifest) in <(String, Map<String, Object?>)>[
      ('top-level', topLevelReordered),
      ('stage', stageReordered),
      ('padding', paddingReordered),
    ]) {
      expect(
        () => service.validateManifestMapForTesting(manifest),
        throwsA(
          isA<ToolboxCryptoException>().having(
            (error) => error.message,
            'message',
            'Crypto envelope is invalid.',
          ),
        ),
        reason: label,
      );
    }
  });
}

void _registerRejectsFloatingPointValuesForIntegerManifestFields(
  CryptoFileStreamTestContext context,
) {
  test('rejects floating-point values for integer manifest fields', () {
    final service = context.service;
    for (final (field, value) in <(String, double)>[
      ('version', 3.0),
      ('chunkSize', ToolboxCryptoFileStreamService.chunkBytes.toDouble()),
    ]) {
      final manifest = cryptoFileStreamTestValidManifestMap()..[field] = value;
      expect(
        () => service.validateManifestMapForTesting(manifest),
        throwsA(
          isA<ToolboxCryptoException>().having(
            (error) => error.message,
            'message',
            'Crypto envelope is invalid.',
          ),
        ),
        reason: field,
      );
    }
  });
}

void _registerRejectsUnpairedUnicodeSurrogatesInOptionalMetadata(
  CryptoFileStreamTestContext context,
) {
  test('rejects unpaired Unicode surrogates in optional metadata', () async {
    final service = context.service;
    final invalidUnicode = String.fromCharCode(0xd800);
    final manifest = cryptoFileStreamTestValidManifestMap()
      ..['fileName'] = invalidUnicode;
    expect(
      () => service.validateManifestMapForTesting(manifest),
      throwsA(
        isA<ToolboxCryptoException>().having(
          (error) => error.message,
          'message',
          'Crypto envelope is invalid.',
        ),
      ),
    );

    var listened = false;
    final controller = StreamController<List<int>>.broadcast(
      onListen: () => listened = true,
    );
    try {
      await expectLater(
        service.encryptStream(
          plainStream: controller.stream,
          plainLength: 1,
          write: (_) async {},
          algorithm: ToolboxCryptoAlgorithm.aesGcm,
          strength: ToolboxCryptoStrength.standard,
          credential: createAutoDisposedNativeTestCredential(
            'invalid-metadata-unicode-passphrase',
          ),
          fileName: invalidUnicode,
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
    } finally {
      await controller.close();
    }
    expect(listened, isFalse);
  });
}

void _registerSizeClassPaddingHasAnExact1MiBLengthAndRoundTrips(
  CryptoFileStreamTestContext context,
) {
  test(
    'size-class padding has an exact 1 MiB length and round trips',
    () async {
      final service = context.service;
      final paddingPlain = context.paddingPlain;
      final sizeClassEnvelope = context.sizeClassEnvelope;
      expect(
        service.estimateMaximumEnvelopeLength(
          plainLength: paddingPlain.length,
          paddingPolicy: ToolboxCryptoFilePaddingPolicy.sizeClass,
        ),
        cryptoFileStreamTestOneMiB,
      );
      expect(sizeClassEnvelope, hasLength(cryptoFileStreamTestOneMiB));

      final output = BytesBuilder();
      final result = await service.decryptStream(
        envelopeStream: cryptoFileStreamTestSplit(sizeClassEnvelope, 19 * 1024),
        envelopeLength: sizeClassEnvelope.length,
        write: (bytes) async => output.add(bytes),
        credential: createAutoDisposedNativeTestCredential(
          'size-class-passphrase',
        ),
      );

      expect(output.takeBytes(), paddingPlain);
      expect(result.outputBytes, paddingPlain.length);
      expect(result.paddingPolicy, ToolboxCryptoFilePaddingPolicy.sizeClass);
      expect(result.coverChunkCount, greaterThan(0));
      expect(result.chunkCount, result.coverChunkCount + 1);
    },
  );
}

void _registerPowerOfTwoPaddingHasAnExact512KiBLengthAndRoundTrips(
  CryptoFileStreamTestContext context,
) {
  test(
    'power-of-two padding has an exact 512 KiB length and round trips',
    () async {
      final service = context.service;
      final paddingPlain = context.paddingPlain;
      final powerOfTwoEnvelope = context.powerOfTwoEnvelope;
      expect(
        service.estimateMaximumEnvelopeLength(
          plainLength: paddingPlain.length,
          paddingPolicy: ToolboxCryptoFilePaddingPolicy.powerOfTwo,
        ),
        cryptoFileStreamTestPowerOfTwoTargetBytes,
      );
      expect(
        powerOfTwoEnvelope,
        hasLength(cryptoFileStreamTestPowerOfTwoTargetBytes),
      );

      expect(
        await service.decryptBytesForTesting(
          envelopeBytes: powerOfTwoEnvelope,
          credential: createAutoDisposedNativeTestCredential(
            'power-of-two-passphrase',
          ),
        ),
        paddingPlain,
      );
    },
  );
}

void _registerFixedTargetPaddingHasTheRequestedExactLengthAndRoundTrips(
  CryptoFileStreamTestContext context,
) {
  test(
    'fixed-target padding has the requested exact length and round trips',
    () async {
      final service = context.service;
      final paddingPlain = context.paddingPlain;
      final fixedTargetEnvelope = context.fixedTargetEnvelope;
      expect(
        service.estimateMaximumEnvelopeLength(
          plainLength: paddingPlain.length,
          paddingPolicy: ToolboxCryptoFilePaddingPolicy.fixedTarget,
          fixedTargetBytes: cryptoFileStreamTestFixedTargetBytes,
        ),
        cryptoFileStreamTestFixedTargetBytes,
      );
      expect(
        fixedTargetEnvelope,
        hasLength(cryptoFileStreamTestFixedTargetBytes),
      );

      expect(
        await service.decryptBytesForTesting(
          envelopeBytes: fixedTargetEnvelope,
          credential: createAutoDisposedNativeTestCredential(
            'fixed-target-passphrase',
          ),
        ),
        paddingPlain,
      );
    },
  );
}
