import 'dependencies.dart';
import 'support.dart';

void registerCryptoFileStreamRoundTripTests(
  CryptoFileStreamTestContext context,
) {
  _registerRoundTripsEveryAllowedSingleLayerAEADSuite(context);
  _registerRoundTripsPresetAndCustomDerivedMaterialBits(context);
  _registerUsesOneCVFILE01FormatForSingleAndOrderedCascadeSuites(context);
  _registerValidatesCanonicalCVFILE01StageManifestsAndExactOrder(context);
  _registerRejectsCVFILE01ManifestCipherTagTranscriptAndTruncationTampering(
    context,
  );
  _registerRejectsInvalidCascadeLimitsAndNon256BitProfilesBeforeKDF(context);
  _registerAddsAFullPaddingRecordAtAnExactPlaintextChunkBoundary(context);
  _registerRoundTripsAnExactTargetWithATagOnlyFinalCoverRecord(context);
  _registerRejectsInvalidFixedTargetsBeforeSubscribingOrWriting(context);
}

void _registerRoundTripsPresetAndCustomDerivedMaterialBits(
  CryptoFileStreamTestContext context,
) {
  test(
    'round trips preset and non-byte-aligned derived-material strengths',
    () async {
      final plain = Uint8List.fromList(<int>[0x13, 0x57, 0x9b, 0xdf]);
      try {
        for (final bits in <int>[128, 256, 512, 129]) {
          Uint8List? envelope;
          Uint8List? restored;
          try {
            envelope = await context.service.encryptBytesForTesting(
              plainBytes: plain,
              algorithm: ToolboxCryptoAlgorithm.xchacha20Poly1305,
              strength: ToolboxCryptoStrength.standard,
              credential: createAutoDisposedNativeTestCredential(
                'derived-material-round-trip-passphrase',
              ),
              derivedKeyMaterialBits: bits,
            );
            restored = await context.service.decryptBytesForTesting(
              envelopeBytes: envelope,
              credential: createAutoDisposedNativeTestCredential(
                'derived-material-round-trip-passphrase',
              ),
            );
            expect(restored, plain, reason: '$bits bits');
          } finally {
            envelope?.fillRange(0, envelope.length, 0);
            restored?.fillRange(0, restored.length, 0);
          }
        }
      } finally {
        plain.fillRange(0, plain.length, 0);
      }
    },
  );
}

void _registerRoundTripsEveryAllowedSingleLayerAEADSuite(
  CryptoFileStreamTestContext context,
) {
  test('round trips every allowed single-layer AEAD suite', () async {
    final service = context.service;
    const algorithms = <ToolboxCryptoAlgorithm>[
      ToolboxCryptoAlgorithm.aesGcm,
      ToolboxCryptoAlgorithm.xchacha20Poly1305,
      ToolboxCryptoAlgorithm.camelliaGcm,
      ToolboxCryptoAlgorithm.twofishGcm,
      ToolboxCryptoAlgorithm.serpentGcm,
      ToolboxCryptoAlgorithm.kuznyechikGcm,
      ToolboxCryptoAlgorithm.sm4Gcm,
    ];
    final suitePlain = Uint8List.fromList(<int>[0x10, 0x20, 0x30, 0x40]);
    try {
      for (final algorithm in algorithms) {
        Uint8List? suiteEnvelope;
        Uint8List? restored;
        try {
          suiteEnvelope = await service.encryptBytesForTesting(
            plainBytes: suitePlain,
            algorithm: algorithm,
            strength: ToolboxCryptoStrength.standard,
            credential: createAutoDisposedNativeTestCredential(
              'all-file-aead-suites-passphrase',
            ),
          );
          expect(
            suiteEnvelope.sublist(0, cryptoFileStreamTestMagicBytes.length),
            cryptoFileStreamTestMagicBytes,
            reason: '${algorithm.id} must use CVFILE01',
          );
          expect(
            suiteEnvelope[cryptoFileStreamTestFormatVersionOffset],
            ToolboxCryptoFileStreamService.formatVersion,
            reason: algorithm.id,
          );
          restored = await service.decryptBytesForTesting(
            envelopeBytes: suiteEnvelope,
            credential: createAutoDisposedNativeTestCredential(
              'all-file-aead-suites-passphrase',
            ),
          );
          expect(restored, suitePlain, reason: algorithm.id);
        } finally {
          suiteEnvelope?.fillRange(0, suiteEnvelope.length, 0);
          restored?.fillRange(0, restored.length, 0);
        }
      }
    } finally {
      suitePlain.fillRange(0, suitePlain.length, 0);
    }
  });
}

void _registerUsesOneCVFILE01FormatForSingleAndOrderedCascadeSuites(
  CryptoFileStreamTestContext context,
) {
  test(
    'uses one CVFILE01 format for single and ordered cascade suites',
    () async {
      final service = context.service;
      final cascadePlain = context.cascadePlain;
      final fixedCascadeEnvelope = context.fixedCascadeEnvelope;
      final customCascadeEnvelope = context.customCascadeEnvelope;
      for (final envelope in <Uint8List>[
        fixedCascadeEnvelope,
        customCascadeEnvelope,
      ]) {
        expect(
          envelope.sublist(0, cryptoFileStreamTestMagicBytes.length),
          cryptoFileStreamTestMagicBytes,
        );
        expect(
          envelope[cryptoFileStreamTestFormatVersionOffset],
          ToolboxCryptoFileStreamService.formatVersion,
        );
        final cost = service.inspectHeaderPrefix(
          Uint8List.sublistView(
            envelope,
            0,
            ToolboxCryptoFileStreamService.headerInspectionBytes,
          ),
        );
        expect(cost.profileId, cryptoFileStreamTestStandardKdfProfile);
      }

      expect(
        await service.decryptBytesForTesting(
          envelopeBytes: fixedCascadeEnvelope,
          credential: createAutoDisposedNativeTestCredential(
            'fixed-cascade-passphrase',
          ),
        ),
        cascadePlain,
      );
      expect(
        await service.decryptBytesForTesting(
          envelopeBytes: customCascadeEnvelope,
          credential: createAutoDisposedNativeTestCredential(
            'custom-cascade-passphrase',
          ),
        ),
        cascadePlain,
      );

      expect(
        fixedCascadeEnvelope.length,
        cryptoFileStreamTestCompactEnvelopeLengthForStages(
          cascadePlain.length,
          2,
        ),
      );
      expect(
        customCascadeEnvelope.length,
        cryptoFileStreamTestCompactEnvelopeLengthForStages(
          cascadePlain.length,
          3,
        ),
      );
      expect(
        service.estimateMaximumEnvelopeLength(
          plainLength: cascadePlain.length,
          algorithm: ToolboxCryptoAlgorithm.aesSm4Gcm,
        ),
        fixedCascadeEnvelope.length,
      );
      expect(
        service.estimateMaximumEnvelopeLength(
          plainLength: cascadePlain.length,
          algorithm: ToolboxCryptoAlgorithm.customCascade,
          cascade: const <ToolboxCryptoCascadeCipher>[
            ToolboxCryptoCascadeCipher.sm4,
            ToolboxCryptoCascadeCipher.aes,
            ToolboxCryptoCascadeCipher.serpent,
          ],
        ),
        customCascadeEnvelope.length,
      );
    },
  );
}

void _registerValidatesCanonicalCVFILE01StageManifestsAndExactOrder(
  CryptoFileStreamTestContext context,
) {
  test('validates canonical CVFILE01 stage manifests and exact order', () {
    final service = context.service;
    final fixedManifest = cryptoFileStreamTestValidCascadeManifestMap(
      algorithm: ToolboxCryptoAlgorithm.aesSm4Gcm,
      stages: const <({String id, int keyBits})>[
        (id: 'aes_gcm', keyBits: 256),
        (id: 'sm4_gcm', keyBits: 128),
      ],
    );
    expect(
      () => service.validateManifestMapForTesting(
        fixedManifest,
        fileFormatVersion: ToolboxCryptoFileStreamService.formatVersion,
      ),
      returnsNormally,
    );

    final customManifest = cryptoFileStreamTestValidCascadeManifestMap(
      algorithm: ToolboxCryptoAlgorithm.customCascade,
      stages: const <({String id, int keyBits})>[
        (id: 'sm4_gcm', keyBits: 128),
        (id: 'aes_gcm', keyBits: 256),
        (id: 'serpent_gcm', keyBits: 256),
      ],
    );
    expect(
      () => service.validateManifestMapForTesting(
        customManifest,
        fileFormatVersion: ToolboxCryptoFileStreamService.formatVersion,
      ),
      returnsNormally,
    );

    final swapped = cryptoFileStreamTestValidCascadeManifestMap(
      algorithm: ToolboxCryptoAlgorithm.aesSm4Gcm,
      stages: const <({String id, int keyBits})>[
        (id: 'sm4_gcm', keyBits: 128),
        (id: 'aes_gcm', keyBits: 256),
      ],
    );
    expect(
      () => service.validateManifestMapForTesting(
        swapped,
        fileFormatVersion: ToolboxCryptoFileStreamService.formatVersion,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );

    final reorderedStageKeys = cryptoFileStreamTestValidCascadeManifestMap(
      algorithm: ToolboxCryptoAlgorithm.aesSm4Gcm,
      stages: const <({String id, int keyBits})>[
        (id: 'aes_gcm', keyBits: 256),
        (id: 'sm4_gcm', keyBits: 128),
      ],
    );
    reorderedStageKeys['stages'] = <Object?>[
      <String, Object?>{'keyBits': 256, 'id': 'aes_gcm'},
      <String, Object?>{'id': 'sm4_gcm', 'keyBits': 128},
    ];
    expect(
      () => service.validateManifestMapForTesting(
        reorderedStageKeys,
        fileFormatVersion: ToolboxCryptoFileStreamService.formatVersion,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerRejectsCVFILE01ManifestCipherTagTranscriptAndTruncationTampering(
  CryptoFileStreamTestContext context,
) {
  test('rejects CVFILE01 manifest, cipher, tag, transcript, and truncation tampering', () async {
    final service = context.service;
    final fixedCascadeEnvelope = context.fixedCascadeEnvelope;
    final mutations = <String, int>{
      'manifest': cryptoFileStreamTestManifestCipherOffset + 19,
      'cipher': cryptoFileStreamTestFixedHeaderBytes + 97,
      'outer-stage-tag':
          fixedCascadeEnvelope.length -
          cryptoFileStreamTestTranscriptMacBytes -
          1,
      'transcript': fixedCascadeEnvelope.length - 1,
    };
    for (final entry in mutations.entries) {
      final tampered = Uint8List.fromList(fixedCascadeEnvelope)
        ..[entry.value] ^= 0x80;
      await expectLater(
        service.decryptBytesForTesting(
          envelopeBytes: tampered,
          credential: createAutoDisposedNativeTestCredential(
            'fixed-cascade-passphrase',
          ),
        ),
        throwsA(isA<ToolboxCryptoException>()),
        reason: entry.key,
      );
    }

    final truncated = Uint8List.fromList(
      fixedCascadeEnvelope.sublist(0, fixedCascadeEnvelope.length - 1),
    );
    await expectLater(
      service.decryptBytesForTesting(
        envelopeBytes: truncated,
        credential: createAutoDisposedNativeTestCredential(
          'fixed-cascade-passphrase',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerRejectsInvalidCascadeLimitsAndNon256BitProfilesBeforeKDF(
  CryptoFileStreamTestContext context,
) {
  test(
    'rejects invalid cascade limits and non-256-bit profiles before KDF',
    () async {
      var scryptInvocations = 0;
      final guardedService = ToolboxCryptoFileStreamService(
        cryptoService: ToolboxCryptoService(
          onArgon2idInvocation: () => scryptInvocations += 1,
        ),
      );
      var keyBitsListened = false;
      final keyBitsController = StreamController<List<int>>.broadcast(
        onListen: () => keyBitsListened = true,
      );
      try {
        await expectLater(
          guardedService.encryptStream(
            plainStream: keyBitsController.stream,
            plainLength: 1,
            write: (_) async {},
            algorithm: ToolboxCryptoAlgorithm.aesGcm,
            strength: ToolboxCryptoStrength.standard,
            credential: createAutoDisposedNativeTestCredential(
              'invalid-file-key-bits-passphrase',
            ),
            keyBits: ToolboxCryptoKeyBits.bits512,
          ),
          throwsA(isA<ToolboxCryptoException>()),
        );
      } finally {
        await keyBitsController.close();
      }
      expect(keyBitsListened, isFalse);

      var cascadeListened = false;
      final cascadeController = StreamController<List<int>>.broadcast(
        onListen: () => cascadeListened = true,
      );
      try {
        await expectLater(
          guardedService.encryptStream(
            plainStream: cascadeController.stream,
            plainLength: 1,
            write: (_) async {},
            algorithm: ToolboxCryptoAlgorithm.customCascade,
            cascade: List<ToolboxCryptoCascadeCipher>.filled(
              9,
              ToolboxCryptoCascadeCipher.aes,
            ),
            strength: ToolboxCryptoStrength.standard,
            credential: createAutoDisposedNativeTestCredential(
              'invalid-file-cascade-passphrase',
            ),
          ),
          throwsA(isA<ToolboxCryptoException>()),
        );
      } finally {
        await cascadeController.close();
      }
      expect(cascadeListened, isFalse);
      expect(scryptInvocations, 0);
    },
  );
}

void _registerAddsAFullPaddingRecordAtAnExactPlaintextChunkBoundary(
  CryptoFileStreamTestContext context,
) {
  test(
    'adds a full padding record at an exact plaintext chunk boundary',
    () async {
      final service = context.service;
      final boundaryPlain = Uint8List(ToolboxCryptoFileStreamService.chunkBytes)
        ..[0] = 0x41
        ..[ToolboxCryptoFileStreamService.chunkBytes - 1] = 0x5a;
      Uint8List? boundaryEnvelope;
      Uint8List? restored;
      try {
        boundaryEnvelope = await service.encryptBytesForTesting(
          plainBytes: boundaryPlain,
          algorithm: ToolboxCryptoAlgorithm.aesGcm,
          strength: ToolboxCryptoStrength.standard,
          credential: createAutoDisposedNativeTestCredential(
            'exact-chunk-boundary-passphrase',
          ),
        );
        expect(
          boundaryEnvelope,
          hasLength(
            cryptoFileStreamTestFixedHeaderBytes +
                (2 * cryptoFileStreamTestCipherChunkBytes) +
                cryptoFileStreamTestTranscriptMacBytes,
          ),
        );
        restored = await service.decryptBytesForTesting(
          envelopeBytes: boundaryEnvelope,
          credential: createAutoDisposedNativeTestCredential(
            'exact-chunk-boundary-passphrase',
          ),
        );
        expect(restored, boundaryPlain);
      } finally {
        boundaryPlain.fillRange(0, boundaryPlain.length, 0);
        boundaryEnvelope?.fillRange(0, boundaryEnvelope.length, 0);
        restored?.fillRange(0, restored.length, 0);
      }
    },
  );
}

void _registerRoundTripsAnExactTargetWithATagOnlyFinalCoverRecord(
  CryptoFileStreamTestContext context,
) {
  test(
    'round trips an exact target with a tag-only final cover record',
    () async {
      final service = context.service;
      final tagOnlyPlain = Uint8List.fromList(<int>[0x7a]);
      const targetBytes =
          cryptoFileStreamTestFixedHeaderBytes +
          cryptoFileStreamTestCipherChunkBytes +
          cryptoFileStreamTestAeadTagBytes +
          cryptoFileStreamTestTranscriptMacBytes;
      Uint8List? tagOnlyEnvelope;
      Uint8List? restored;
      try {
        tagOnlyEnvelope = await service.encryptBytesForTesting(
          plainBytes: tagOnlyPlain,
          algorithm: ToolboxCryptoAlgorithm.aesGcm,
          strength: ToolboxCryptoStrength.standard,
          credential: createAutoDisposedNativeTestCredential(
            'tag-only-cover-passphrase',
          ),
          paddingPolicy: ToolboxCryptoFilePaddingPolicy.fixedTarget,
          fixedTargetBytes: targetBytes,
        );
        expect(tagOnlyEnvelope, hasLength(targetBytes));
        restored = await service.decryptBytesForTesting(
          envelopeBytes: tagOnlyEnvelope,
          credential: createAutoDisposedNativeTestCredential(
            'tag-only-cover-passphrase',
          ),
        );
        expect(restored, tagOnlyPlain);
      } finally {
        tagOnlyPlain.fillRange(0, tagOnlyPlain.length, 0);
        tagOnlyEnvelope?.fillRange(0, tagOnlyEnvelope.length, 0);
        restored?.fillRange(0, restored.length, 0);
      }
    },
  );
}

void _registerRejectsInvalidFixedTargetsBeforeSubscribingOrWriting(
  CryptoFileStreamTestContext context,
) {
  test('rejects invalid fixed targets before subscribing or writing', () async {
    final service = context.service;
    final paddingPlain = context.paddingPlain;
    final compactBytes = cryptoFileStreamTestCompactEnvelopeLength(
      paddingPlain.length,
    );
    final targets = <int, String>{
      compactBytes - 1: 'Fixed target is outside the allowed range.',
      ToolboxCryptoService.maxEnvelopeBytes + 1:
          'Fixed target is outside the allowed range.',
      compactBytes + 15: 'Target cannot contain the final AEAD tag.',
    };

    for (final entry in targets.entries) {
      var listened = false;
      var writes = 0;
      final controller = StreamController<List<int>>.broadcast(
        onListen: () => listened = true,
      );
      try {
        await expectLater(
          service.encryptStream(
            plainStream: controller.stream,
            plainLength: paddingPlain.length,
            write: (_) async => writes += 1,
            algorithm: ToolboxCryptoAlgorithm.aesGcm,
            strength: ToolboxCryptoStrength.standard,
            credential: createAutoDisposedNativeTestCredential(
              'invalid-fixed-target-passphrase',
            ),
            paddingPolicy: ToolboxCryptoFilePaddingPolicy.fixedTarget,
            fixedTargetBytes: entry.key,
          ),
          throwsA(
            isA<ToolboxCryptoException>().having(
              (error) => error.message,
              'message',
              entry.value,
            ),
          ),
        );
        expect(listened, isFalse, reason: 'target ${entry.key}');
        expect(writes, 0, reason: 'target ${entry.key}');
      } finally {
        await controller.close();
      }
    }
  });
}
