import 'dependencies.dart';
import 'support.dart';

void registerCryptoServiceCascadeKeyfileTests(ToolboxCryptoService service) {
  _registerSupportsCombinationEncryptionPipeline(service);
  _registerWhirlpoolEnvelopesUseOneAdmittedScryptRootPerOperation(service);
  _registerEncryptsAndDecryptsBytesWithSerpentKuznyechikAndSM4(service);
  _registerRejectsCurrentEnvelopeSuiteConfusionAndInvalidStageKeys(service);
  _registerSupportsFullCustomCascadeAndFixedHighStrengthCascade(service);
  _registerSM3MACEnvelopesRoundTripAndAuthenticateDamage(service);
  _registerEncryptsAndDecryptsBytesWithXChaCha(service);
  _registerRequiresMatchingKeyFileWhenOneIsUsed(service);
  _registerRejectsShortKeyFilesForNewEncryptionAndImports(service);
  _registerCombinesMultipleKeyFilesWithoutDependingOnImportOrder(service);
  _registerNormalizesACombinedInputAbove1MiBBeforeCryptoUse(service);
  _registerCaseOnlyFilenameTiesRemainIndependentOfPickerOrder(service);
  _registerDerivesPassphraseKeyFilesAndRejectsTamperedEnvelopes(service);
}

void _registerSupportsCombinationEncryptionPipeline(
  ToolboxCryptoService service,
) {
  test('supports combination encryption pipeline', () {
    final plain = Uint8List.fromList(
      List<int>.generate(512, (index) => (index * 17) & 255),
    );
    final encrypted = service.encryptBytes(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('combo-key-secure'),
    );
    final decrypted = service.decryptBytes(
      envelopeBytes: encrypted.envelopeBytes,
      credential: createAutoDisposedNativeTestCredential('combo-key-secure'),
    );

    expect(decrypted.plainBytes, plain);
    expect(decrypted.algorithm, ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm);
  });
}

void _registerWhirlpoolEnvelopesUseOneAdmittedScryptRootPerOperation(
  ToolboxCryptoService service,
) {
  test('Whirlpool envelopes use one admitted scrypt root per operation', () {
    var scryptInvocations = 0;
    final observed = ToolboxCryptoService(
      onArgon2idInvocation: () => scryptInvocations += 1,
    );
    final encrypted = observed.encryptBytes(
      plainBytes: Uint8List.fromList(<int>[4, 8, 15, 16, 23, 42]),
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential(
        'single-root-whirlpool',
      ),
      macAlgorithm: ToolboxCryptoMacAlgorithm.whirlpool,
    );
    expect(scryptInvocations, 1);

    final decrypted = observed.decryptBytes(
      envelopeBytes: encrypted.envelopeBytes,
      credential: createAutoDisposedNativeTestCredential(
        'single-root-whirlpool',
      ),
    );
    expect(decrypted.plainBytes, <int>[4, 8, 15, 16, 23, 42]);
    expect(scryptInvocations, 2);
  });
}

void _registerEncryptsAndDecryptsBytesWithSerpentKuznyechikAndSM4(
  ToolboxCryptoService service,
) {
  test('encrypts and decrypts bytes with Serpent, Kuznyechik, and SM4', () {
    final plain = Uint8List.fromList(
      List<int>.generate(257, (index) => (index * 19) & 255),
    );
    for (final algorithm in <ToolboxCryptoAlgorithm>[
      ToolboxCryptoAlgorithm.serpentGcm,
      ToolboxCryptoAlgorithm.kuznyechikGcm,
      ToolboxCryptoAlgorithm.sm4Gcm,
    ]) {
      final encrypted = service.encryptBytes(
        plainBytes: plain,
        algorithm: algorithm,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential(
          'eastern-cipher-key',
        ),
      );
      cryptoServiceTestExpectOpaqueV1Envelope(
        encrypted.envelopeBytes,
        hiddenText: <String>['algorithm', algorithm.id, 'stages'],
      );

      final decrypted = service.decryptBytes(
        envelopeBytes: encrypted.envelopeBytes,
        credential: createAutoDisposedNativeTestCredential(
          'eastern-cipher-key',
        ),
      );
      expect(decrypted.plainBytes, plain);
      expect(decrypted.algorithm, algorithm);
    }
  });
}

void _registerRejectsCurrentEnvelopeSuiteConfusionAndInvalidStageKeys(
  ToolboxCryptoService service,
) {
  test('rejects current envelope suite confusion and invalid stage keys', () {
    const aes = (id: 'aes_gcm', keyBits: 256, nonceBytes: 12);
    const serpent = (id: 'serpent_gcm', keyBits: 256, nonceBytes: 12);
    const sm4 = (id: 'sm4_gcm', keyBits: 128, nonceBytes: 12);

    expect(
      () => service.validateCurrentStageProfileForTesting(
        algorithm: ToolboxCryptoAlgorithm.aesSm4Gcm,
        keyBits: ToolboxCryptoKeyBits.bits256,
        stages: const [aes, sm4],
      ),
      returnsNormally,
    );
    expect(
      () => service.validateCurrentStageProfileForTesting(
        algorithm: ToolboxCryptoAlgorithm.customCascade,
        keyBits: ToolboxCryptoKeyBits.bits256,
        stages: const [sm4, aes, serpent, sm4],
      ),
      returnsNormally,
    );

    for (final invalid in <List<({String id, int keyBits, int nonceBytes})>>[
      const [aes],
      const [sm4, aes],
      const [(id: 'sm4_gcm', keyBits: 256, nonceBytes: 12)],
      const [(id: 'serpent_gcm', keyBits: 128, nonceBytes: 12)],
      const [(id: 'unknown_gcm', keyBits: 256, nonceBytes: 12)],
      const [(id: 'sm4_gcm', keyBits: 128, nonceBytes: 11)],
    ]) {
      expect(
        () => service.validateCurrentStageProfileForTesting(
          algorithm: ToolboxCryptoAlgorithm.aesSm4Gcm,
          keyBits: ToolboxCryptoKeyBits.bits256,
          stages: invalid,
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
    }

    expect(
      () => service.validateCurrentStageProfileForTesting(
        algorithm: ToolboxCryptoAlgorithm.customCascade,
        keyBits: ToolboxCryptoKeyBits.bits512,
        stages: const [aes],
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => service.validateCurrentStageProfileForTesting(
        algorithm: ToolboxCryptoAlgorithm.customCascade,
        keyBits: ToolboxCryptoKeyBits.bits256,
        stages: const [],
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => service.validateCurrentStageProfileForTesting(
        algorithm: ToolboxCryptoAlgorithm.customCascade,
        keyBits: ToolboxCryptoKeyBits.bits256,
        stages: List.filled(9, aes),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerSupportsFullCustomCascadeAndFixedHighStrengthCascade(
  ToolboxCryptoService service,
) {
  test('supports full custom cascade and fixed high-strength cascade', () {
    final plain = Uint8List.fromList(
      List<int>.generate(401, (index) => (index * 23) & 255),
    );
    final custom = service.encryptBytes(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.customCascade,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('full-cascade-key'),
      cascade: const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.twofish,
        ToolboxCryptoCascadeCipher.camellia,
        ToolboxCryptoCascadeCipher.serpent,
        ToolboxCryptoCascadeCipher.kuznyechik,
        ToolboxCryptoCascadeCipher.xchacha20,
        ToolboxCryptoCascadeCipher.sm4,
      ],
      keyBits: ToolboxCryptoKeyBits.bits256,
    );
    cryptoServiceTestExpectOpaqueV1Envelope(
      custom.envelopeBytes,
      hiddenText: const <String>[
        'custom_cascade',
        'stages',
        'serpent_gcm',
        'kuznyechik_gcm',
        'sm4_gcm',
      ],
    );
    expect(
      service
          .decryptBytes(
            envelopeBytes: custom.envelopeBytes,
            credential: createAutoDisposedNativeTestCredential(
              'full-cascade-key',
            ),
          )
          .plainBytes,
      plain,
    );

    final fixed = service.encryptBytes(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('fixed-cascade-key'),
    );
    cryptoServiceTestExpectOpaqueV1Envelope(
      fixed.envelopeBytes,
      hiddenText: const <String>[
        'aes_twofish_camellia_serpent_kuznyechik_gcm',
        'stages',
        'serpent_gcm',
        'kuznyechik_gcm',
      ],
    );
    expect(
      service
          .decryptBytes(
            envelopeBytes: fixed.envelopeBytes,
            credential: createAutoDisposedNativeTestCredential(
              'fixed-cascade-key',
            ),
          )
          .plainBytes,
      plain,
    );

    final fixedWithSm4 = service.encryptBytes(
      plainBytes: plain,
      algorithm:
          ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikSm4Gcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential(
        'fixed-sm4-cascade-key',
      ),
    );
    _expectFixedSm4CascadeEnvelope(fixedWithSm4.envelopeBytes);
    expect(
      service
          .decryptBytes(
            envelopeBytes: fixedWithSm4.envelopeBytes,
            credential: createAutoDisposedNativeTestCredential(
              'fixed-sm4-cascade-key',
            ),
          )
          .plainBytes,
      plain,
    );
  });
}

void _expectFixedSm4CascadeEnvelope(Uint8List envelopeBytes) {
  cryptoServiceTestExpectOpaqueV1Envelope(
    envelopeBytes,
    hiddenText: const <String>[
      'aes_twofish_camellia_serpent_kuznyechik_sm4_gcm',
      'stages',
      'sm4_gcm',
    ],
  );
}

void _registerSM3MACEnvelopesRoundTripAndAuthenticateDamage(
  ToolboxCryptoService service,
) {
  test('SM3-MAC envelopes round trip and authenticate damage', () {
    final encrypted = service.encryptBytes(
      plainBytes: Uint8List.fromList(utf8.encode('sm3 authenticated data')),
      algorithm: ToolboxCryptoAlgorithm.sm4Gcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('sm3-mac-key-secure'),
      macAlgorithm: ToolboxCryptoMacAlgorithm.sm3,
    );
    expect(
      service
          .decryptBytes(
            envelopeBytes: encrypted.envelopeBytes,
            credential: createAutoDisposedNativeTestCredential(
              'sm3-mac-key-secure',
            ),
          )
          .plainBytes,
      utf8.encode('sm3 authenticated data'),
    );

    final damaged = Uint8List.fromList(encrypted.envelopeBytes)..last ^= 1;
    expect(
      () => service.decryptBytes(
        envelopeBytes: damaged,
        credential: createAutoDisposedNativeTestCredential(
          'sm3-mac-key-secure',
        ),
      ),
      throwsA(isA<ToolboxCryptoAuthenticationException>()),
    );
  });
}

void _registerEncryptsAndDecryptsBytesWithXChaCha(
  ToolboxCryptoService service,
) {
  for (final algorithm in const <ToolboxCryptoAlgorithm>[
    ToolboxCryptoAlgorithm.xchacha20Poly1305,
  ]) {
    test('encrypts and decrypts bytes with ${algorithm.label}', () {
      final plain = Uint8List.fromList(utf8.encode('${algorithm.id} payload'));
      final encrypted = service.encryptBytes(
        plainBytes: plain,
        algorithm: algorithm,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential('chacha-key-secure'),
      );

      cryptoServiceTestExpectOpaqueV1Envelope(
        encrypted.envelopeBytes,
        hiddenText: <String>['algorithm', algorithm.id, 'stages'],
      );

      final decrypted = service.decryptBytes(
        envelopeBytes: encrypted.envelopeBytes,
        credential: createAutoDisposedNativeTestCredential('chacha-key-secure'),
      );
      expect(decrypted.plainBytes, plain);
      expect(decrypted.algorithm, algorithm);
    });
  }
}

void _registerRequiresMatchingKeyFileWhenOneIsUsed(
  ToolboxCryptoService service,
) {
  test('requires matching key file when one is used', () {
    final keyFile = cryptoServiceTestFixedKeyFileBytes(9);
    final wrongKeyFile = cryptoServiceTestFixedKeyFileBytes(7);
    final encrypted = service.encryptBytes(
      plainBytes: Uint8List.fromList(<int>[1, 2, 3, 4]),
      algorithm: ToolboxCryptoAlgorithm.twofishGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('file-key-secure'),
      keyFileBytes: keyFile,
    );

    expect(
      () => service.decryptBytes(
        envelopeBytes: encrypted.envelopeBytes,
        credential: createAutoDisposedNativeTestCredential('file-key-secure'),
        keyFileBytes: wrongKeyFile,
      ),
      throwsA(isA<ToolboxCryptoAuthenticationException>()),
    );

    final decrypted = service.decryptBytes(
      envelopeBytes: encrypted.envelopeBytes,
      credential: createAutoDisposedNativeTestCredential('file-key-secure'),
      keyFileBytes: keyFile,
    );
    expect(decrypted.plainBytes, Uint8List.fromList(<int>[1, 2, 3, 4]));
  });
}

void _registerRejectsShortKeyFilesForNewEncryptionAndImports(
  ToolboxCryptoService service,
) {
  test('rejects short key files for new encryption and imports', () {
    expect(
      () => ToolboxCryptoKeyFileInput(
        name: 'short.key',
        bytes: Uint8List.fromList(<int>[1, 2, 3]),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => service.encryptBytes(
        plainBytes: Uint8List.fromList(<int>[1, 2, 3, 4]),
        algorithm: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: null,
        keyFileBytes: Uint8List.fromList(<int>[1, 2, 3]),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerCombinesMultipleKeyFilesWithoutDependingOnImportOrder(
  ToolboxCryptoService service,
) {
  test('combines multiple key files without depending on import order', () {
    final first = ToolboxCryptoKeyFileInput(
      name: 'beta.key',
      bytes: cryptoServiceTestFixedKeyFileBytes(9),
    );
    final second = ToolboxCryptoKeyFileInput(
      name: 'alpha.key',
      bytes: cryptoServiceTestFixedKeyFileBytes(1),
    );
    final left = service.combineKeyFiles(<ToolboxCryptoKeyFileInput>[
      first,
      second,
    ]);
    final right = service.combineKeyFiles(<ToolboxCryptoKeyFileInput>[
      second,
      first,
    ]);

    expect(left.sha256, right.sha256);
    expect(left.bytes, right.bytes);
    expect(left.length, ToolboxCryptoService.combinedKeyFileDigestBytes);
    expect(left.entries.map((entry) => entry.name), <String>[
      'alpha.key',
      'beta.key',
    ]);

    final encrypted = service.encryptBytes(
      plainBytes: Uint8List.fromList(utf8.encode('orderless key files')),
      algorithm: ToolboxCryptoAlgorithm.serpentGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('orderless-secure'),
      keyFileBytes: left.bytes,
    );
    final decrypted = service.decryptBytes(
      envelopeBytes: encrypted.envelopeBytes,
      credential: createAutoDisposedNativeTestCredential('orderless-secure'),
      keyFileBytes: right.bytes,
    );
    expect(utf8.decode(decrypted.plainBytes), 'orderless key files');
  });
}

void _registerNormalizesACombinedInputAbove1MiBBeforeCryptoUse(
  ToolboxCryptoService service,
) {
  test('normalizes a combined input above 1 MiB before crypto use', () {
    final firstSource = Uint8List(768 * 1024)..fillRange(0, 768 * 1024, 0x31);
    final secondSource = Uint8List(768 * 1024)..fillRange(0, 768 * 1024, 0x72);
    final first = ToolboxCryptoKeyFileInput(
      name: 'large-alpha.key',
      bytes: firstSource,
    );
    final second = ToolboxCryptoKeyFileInput(
      name: 'large-beta.key',
      bytes: secondSource,
    );
    firstSource.fillRange(0, firstSource.length, 0);
    secondSource.fillRange(0, secondSource.length, 0);
    final combined = service.combineKeyFiles(<ToolboxCryptoKeyFileInput>[
      first,
      second,
    ]);
    addTearDown(() {
      first.bytes.fillRange(0, first.bytes.length, 0);
      second.bytes.fillRange(0, second.bytes.length, 0);
      combined.bytes.fillRange(0, combined.bytes.length, 0);
    });

    expect(combined.length, ToolboxCryptoService.combinedKeyFileDigestBytes);
    final encrypted = service.encryptBytes(
      plainBytes: Uint8List.fromList(utf8.encode('large combined key')),
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: null,
      keyFileBytes: combined.bytes,
    );
    final decrypted = service.decryptBytes(
      envelopeBytes: encrypted.envelopeBytes,
      credential: null,
      keyFileBytes: combined.bytes,
    );
    expect(utf8.decode(decrypted.plainBytes), 'large combined key');
    decrypted.plainBytes.fillRange(0, decrypted.plainBytes.length, 0);
  });
}

void _registerCaseOnlyFilenameTiesRemainIndependentOfPickerOrder(
  ToolboxCryptoService service,
) {
  test('case-only filename ties remain independent of picker order', () {
    final source = cryptoServiceTestFixedKeyFileBytes(0x44);
    final upper = ToolboxCryptoKeyFileInput(name: 'Alpha.key', bytes: source);
    final lower = ToolboxCryptoKeyFileInput(name: 'alpha.key', bytes: source);
    source.fillRange(0, source.length, 0);
    final forward = service.combineKeyFiles(<ToolboxCryptoKeyFileInput>[
      upper,
      lower,
    ]);
    final reverse = service.combineKeyFiles(<ToolboxCryptoKeyFileInput>[
      lower,
      upper,
    ]);
    addTearDown(() {
      upper.bytes.fillRange(0, upper.bytes.length, 0);
      lower.bytes.fillRange(0, lower.bytes.length, 0);
      forward.bytes.fillRange(0, forward.bytes.length, 0);
      reverse.bytes.fillRange(0, reverse.bytes.length, 0);
    });

    expect(forward.bytes, reverse.bytes);
    expect(forward.entries.map((entry) => entry.name), <String>[
      'Alpha.key',
      'alpha.key',
    ]);
  });
}

void _registerDerivesPassphraseKeyFilesAndRejectsTamperedEnvelopes(
  ToolboxCryptoService service,
) {
  test('derives passphrase key files and rejects tampered envelopes', () {
    final credential = createAutoDisposedNativeTestCredential(
      'derive-key-file-passphrase',
    );
    final keyFile = service.deriveKeyFileFromCredential(
      credential: credential,
      length: 64,
      strength: ToolboxCryptoStrength.standard,
      saltText: 'user-export-context',
    );
    final repeated = service.deriveKeyFileFromCredential(
      credential: credential,
      length: 64,
      strength: ToolboxCryptoStrength.standard,
      saltText: 'user-export-context',
    );
    expect(keyFile.sha256, repeated.sha256);
    expect(keyFile.bytes.length, 64);

    // A per-derivation salt is mandatory: silently falling back to a shared
    // constant would make every user's derived key file identical for the
    // same passphrase (precomputation / cross-user correlation).
    expect(
      () => service.deriveKeyFileFromCredential(
        credential: credential,
        length: 64,
        strength: ToolboxCryptoStrength.standard,
        saltText: '',
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => service.deriveKeyFileFromCredential(
        credential: credential,
        length: 64,
        strength: ToolboxCryptoStrength.standard,
        saltText: 'short',
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );

    final encrypted = service.encryptBytes(
      plainBytes: Uint8List.fromList(utf8.encode('tamper checked')),
      algorithm: ToolboxCryptoAlgorithm.kuznyechikGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('tamper-key-secure'),
      keyFileBytes: keyFile.bytes,
    );
    cryptoServiceTestExpectOpaqueV1Envelope(
      encrypted.envelopeBytes,
      hiddenText: const <String>['kuznyechik_gcm'],
    );
    final tampered = Uint8List.fromList(encrypted.envelopeBytes);
    tampered[tampered.length - 1] ^= 0x01;
    expect(
      () => service.decryptBytes(
        envelopeBytes: tampered,
        credential: createAutoDisposedNativeTestCredential('tamper-key-secure'),
        keyFileBytes: keyFile.bytes,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}
