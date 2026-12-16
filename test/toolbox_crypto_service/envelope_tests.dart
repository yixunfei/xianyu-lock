import 'dependencies.dart';
import 'support.dart';

void registerCryptoServiceEnvelopeTests(ToolboxCryptoService service) {
  _registerEncryptsAndDecryptsBytesWithAESGCM(service);
  _registerBindsCallerAADWithoutMutatingItAndRejectsMismatch(service);
  _registerRejectsInvalidCallerAADBeforeScrypt(service);
  _registerWipesOwnedKeyMaterialOnSuccessAndAuthenticationFailure(service);
  _registerRejectsMaliciousEnvelopeResourceParametersBeforeKDFWork(service);
  _registerRejectsUnpublishedLegacyEnvelopesBeforeKDFWork(service);
  _registerRequiresExplicitConfirmationForNonStandardEnvelopeKDFs(service);
  _registerAcceptsOpaqueCredentialsWithoutDartPlaintextAdvice(service);
  _registerScalesPayloadLengthHidingToFivePercentWithA1MiBCap(service);
  _registerRejectsUnpairedUnicodeInPublicSalt();
  _registerRejectsUnpublishedLegacyCryptoEnvelopeVersions(service);
}

void _registerEncryptsAndDecryptsBytesWithAESGCM(ToolboxCryptoService service) {
  test('encrypts and decrypts bytes with AES-GCM', () {
    final plain = Uint8List.fromList(utf8.encode('secret text 浣犲ソ'));
    final encrypted = service.encryptBytes(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('moon-key-secure'),
      fileName: 'secret_plan.txt',
      mediaType: 'text/plain',
    );

    expect(encrypted.envelopeBytes.length, greaterThan(plain.length));
    expect(encrypted.cipherBytes.length, greaterThan(plain.length));
    expect(encrypted.cipherPreview, isNotEmpty);
    cryptoServiceTestExpectOpaqueV1Envelope(
      encrypted.envelopeBytes,
      hiddenText: const <String>[
        'algorithm',
        'aes_gcm',
        'padding',
        'secret_plan.txt',
        'text/plain',
        'plainSha256',
        'keyFileSha256',
      ],
    );
    final kdfResource = service.inspectEnvelopeKdfResource(
      encrypted.envelopeBytes,
    );
    expect(
      kdfResource.memoryKib,
      ToolboxCryptoStrength.standard.argon2MemoryKib,
    );
    expect(
      kdfResource.iterations,
      ToolboxCryptoStrength.standard.argon2Iterations,
    );
    expect(
      kdfResource.parallelism,
      ToolboxCryptoStrength.standard.argon2Parallelism,
    );
    expect(
      kdfResource.estimatedMemoryBytes,
      ToolboxCryptoStrength.standard.argon2WorkingMemoryBytes,
    );

    final decrypted = service.decryptBytes(
      envelopeBytes: encrypted.envelopeBytes,
      credential: createAutoDisposedNativeTestCredential('moon-key-secure'),
    );
    expect(utf8.decode(decrypted.plainBytes), 'secret text 浣犲ソ');
    expect(decrypted.algorithm, ToolboxCryptoAlgorithm.aesGcm);
    expect(decrypted.fileName, 'secret_plan.txt');
    expect(decrypted.mediaType, 'text/plain');
  });
}

void _registerBindsCallerAADWithoutMutatingItAndRejectsMismatch(
  ToolboxCryptoService service,
) {
  test('binds caller AAD without mutating it and rejects mismatch', () {
    final wipedLabels = <String>[];
    final observed = ToolboxCryptoService(
      onSensitiveBytesWiped: (label, bytes) {
        if (label.contains('additionalAuthenticatedData')) {
          expect(bytes.every((byte) => byte == 0), isTrue);
          wipedLabels.add(label);
        }
      },
    );
    final plain = Uint8List.fromList(<int>[7, 11, 19, 23, 31]);
    final aad = Uint8List.fromList(
      utf8.encode('steganography/payload-kind=file'),
    );
    final originalAad = Uint8List.fromList(aad);
    final encrypted = observed.encryptBytes(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.sm4Gcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('aad-bound-sm4-key'),
      additionalAuthenticatedData: aad,
    );
    expect(aad, originalAad);
    expect(wipedLabels, contains('encrypt.additionalAuthenticatedData'));

    final decrypted = observed.decryptBytes(
      envelopeBytes: encrypted.envelopeBytes,
      credential: createAutoDisposedNativeTestCredential('aad-bound-sm4-key'),
      additionalAuthenticatedData: aad,
    );
    try {
      expect(decrypted.plainBytes, plain);
      expect(aad, originalAad);
      expect(wipedLabels, contains('decrypt.additionalAuthenticatedData'));
    } finally {
      decrypted.plainBytes.fillRange(0, decrypted.plainBytes.length, 0);
    }

    final changedAad = Uint8List.fromList(aad)..[0] ^= 1;
    expect(
      () => observed.decryptBytes(
        envelopeBytes: encrypted.envelopeBytes,
        credential: createAutoDisposedNativeTestCredential('aad-bound-sm4-key'),
        additionalAuthenticatedData: changedAad,
      ),
      throwsA(isA<ToolboxCryptoAuthenticationException>()),
    );
    expect(
      () => observed.decryptBytes(
        envelopeBytes: encrypted.envelopeBytes,
        credential: createAutoDisposedNativeTestCredential('aad-bound-sm4-key'),
      ),
      throwsA(isA<ToolboxCryptoAuthenticationException>()),
    );
    expect(aad, originalAad);
  });
}

void _registerRejectsInvalidCallerAADBeforeScrypt(
  ToolboxCryptoService service,
) {
  test('rejects invalid caller AAD before scrypt', () {
    var scryptCalls = 0;
    final observed = ToolboxCryptoService(
      onArgon2idInvocation: () => scryptCalls += 1,
    );
    final plain = Uint8List.fromList(<int>[1, 2, 3]);
    for (final invalid in <Uint8List>[
      Uint8List(0),
      Uint8List(ToolboxCryptoService.maxAdditionalAuthenticatedDataBytes + 1),
    ]) {
      expect(
        () => observed.encryptBytes(
          plainBytes: plain,
          algorithm: ToolboxCryptoAlgorithm.aesGcm,
          strength: ToolboxCryptoStrength.standard,
          credential: createAutoDisposedNativeTestCredential('invalid-aad-key'),
          additionalAuthenticatedData: invalid,
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
    }
    expect(scryptCalls, 0);

    final encrypted = observed.encryptBytes(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('invalid-aad-key'),
    );
    scryptCalls = 0;
    for (final invalid in <Uint8List>[
      Uint8List(0),
      Uint8List(ToolboxCryptoService.maxAdditionalAuthenticatedDataBytes + 1),
    ]) {
      expect(
        () => observed.decryptBytes(
          envelopeBytes: encrypted.envelopeBytes,
          credential: createAutoDisposedNativeTestCredential('invalid-aad-key'),
          additionalAuthenticatedData: invalid,
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
    }
    expect(scryptCalls, 0);
  });
}

void _registerWipesOwnedKeyMaterialOnSuccessAndAuthenticationFailure(
  ToolboxCryptoService service,
) {
  test('wipes Dart transients while key material remains native-owned', () {
    final wipes = <({String label, int length, bool zeroed})>[];
    final observed = ToolboxCryptoService(
      onSensitiveBytesWiped: (label, bytes) {
        wipes.add((
          label: label,
          length: bytes.length,
          zeroed: bytes.every((byte) => byte == 0),
        ));
      },
    );
    final credential = createAutoDisposedNativeTestCredential(
      'owned-buffer-密钥',
    );
    final plain = Uint8List.fromList(<int>[9, 8, 7, 6, 5, 4]);
    final encrypted = observed.encryptBytes(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: credential,
    );

    expect(wipes.every((event) => event.zeroed), isTrue);
    for (final label in <String>[
      'encrypt.stageInput',
      'envelope.metadataPlain',
      'envelope.bootAssociatedData',
      'envelope.metadataCipherCopy',
      'encrypt.associatedData',
    ]) {
      expect(wipes.any((event) => event.label == label), isTrue, reason: label);
    }
    _expectNoDartOwnedKeyMaterialWipeLabels(wipes);

    wipes.clear();
    final decrypted = observed.decryptBytes(
      envelopeBytes: encrypted.envelopeBytes,
      credential: credential,
    );
    try {
      expect(decrypted.plainBytes, plain);
      expect(wipes.every((event) => event.zeroed), isTrue);
      for (final label in <String>[
        'decrypt.bootAssociatedData',
        'decrypt.metadataPlain',
        'decrypt.macBytes',
        'decrypt.expectedMac',
        'decrypt.stageInput',
        'decrypt.activeBytes',
        'decrypt.associatedData',
      ]) {
        expect(
          wipes.any((event) => event.label == label),
          isTrue,
          reason: label,
        );
      }
      _expectNoDartOwnedKeyMaterialWipeLabels(wipes);
    } finally {
      decrypted.plainBytes.fillRange(0, decrypted.plainBytes.length, 0);
    }

    wipes.clear();
    expect(
      () => observed.decryptBytes(
        envelopeBytes: encrypted.envelopeBytes,
        credential: createAutoDisposedNativeTestCredential(
          'wrong-owned-buffer-key',
        ),
      ),
      throwsA(isA<ToolboxCryptoAuthenticationException>()),
    );
    expect(wipes.every((event) => event.zeroed), isTrue);
    expect(
      wipes.any((event) => event.label == 'decrypt.bootAssociatedData'),
      isTrue,
    );
    _expectNoDartOwnedKeyMaterialWipeLabels(wipes);
    plain.fillRange(0, plain.length, 0);
  });
}

void _expectNoDartOwnedKeyMaterialWipeLabels(
  Iterable<({String label, int length, bool zeroed})> wipes,
) {
  const forbiddenFragments = <String>[
    'passphrase',
    'rootKey',
    'stageKey',
    'keyMaterial',
    'macKey',
    'metadataKey',
  ];
  for (final event in wipes) {
    for (final fragment in forbiddenFragments) {
      expect(event.label, isNot(contains(fragment)), reason: event.label);
    }
  }
}

void _registerRejectsMaliciousEnvelopeResourceParametersBeforeKDFWork(
  ToolboxCryptoService service,
) {
  test('rejects malicious envelope resource parameters before KDF work', () {
    var scryptCalls = 0;
    final observed = ToolboxCryptoService(
      onArgon2idInvocation: () => scryptCalls += 1,
    );
    final encrypted = observed.encryptBytes(
      plainBytes: Uint8List.fromList(<int>[1, 2, 3, 4]),
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('bounded-key-secure'),
    );
    scryptCalls = 0;
    _expectResourceFieldTamperingRejectedBeforeKdf(
      service: service,
      observed: observed,
      encrypted: encrypted,
      scryptInvocationCount: () => scryptCalls,
    );
    _expectCredentialBoundsRejectedBeforeKdf(
      observed: observed,
      encrypted: encrypted,
      scryptInvocationCount: () => scryptCalls,
    );
  });
}

void _expectResourceFieldTamperingRejectedBeforeKdf({
  required ToolboxCryptoService service,
  required ToolboxCryptoService observed,
  required ToolboxCryptoEncryptResult encrypted,
  required int Function() scryptInvocationCount,
}) {
  final highCostEnvelope = cryptoServiceTestCopyWithUint32(
    encrypted.envelopeBytes,
    9,
    1 << 30,
  );
  expect(
    () => observed.decryptBytes(
      envelopeBytes: highCostEnvelope,
      credential: createAutoDisposedNativeTestCredential('bounded-key-secure'),
    ),
    throwsA(isA<ToolboxCryptoException>()),
  );
  expect(scryptInvocationCount(), 0);
  expect(
    () => service.inspectEnvelopeKdfResource(highCostEnvelope),
    throwsA(isA<ToolboxCryptoException>()),
  );

  final lowCostEnvelope = cryptoServiceTestCopyWithUint32(
    encrypted.envelopeBytes,
    9,
    2,
  );
  expect(
    () => observed.decryptBytes(
      envelopeBytes: lowCostEnvelope,
      credential: createAutoDisposedNativeTestCredential('bounded-key-secure'),
    ),
    throwsA(isA<ToolboxCryptoException>()),
  );
  expect(scryptInvocationCount(), 0);
  expect(
    () => service.inspectEnvelopeKdfResource(lowCostEnvelope),
    throwsA(isA<ToolboxCryptoException>()),
  );

  final oversizedMetadataEnvelope = cryptoServiceTestCopyWithUint32(
    encrypted.envelopeBytes,
    cryptoServiceTestOpaqueMetadataLengthOffset(encrypted.envelopeBytes),
    128 * 1024,
  );
  expect(
    () => observed.decryptBytes(
      envelopeBytes: oversizedMetadataEnvelope,
      credential: createAutoDisposedNativeTestCredential('bounded-key-secure'),
    ),
    throwsA(isA<ToolboxCryptoException>()),
  );
  expect(scryptInvocationCount(), 0);

  const saltLengthOffset = 8 + 1 + 12;
  final nonCanonicalSalt = Uint8List.fromList(encrypted.envelopeBytes)
    ..[saltLengthOffset] = 15;
  final nonceLengthOffset = saltLengthOffset + 1 + 16;
  final nonCanonicalNonce = Uint8List.fromList(encrypted.envelopeBytes)
    ..[nonceLengthOffset] = 11;
  final shortMetadata = cryptoServiceTestCopyWithUint32(
    encrypted.envelopeBytes,
    cryptoServiceTestOpaqueMetadataLengthOffset(encrypted.envelopeBytes),
    15,
  );
  for (final malformed in <Uint8List>[
    nonCanonicalSalt,
    nonCanonicalNonce,
    shortMetadata,
  ]) {
    expect(
      () => observed.decryptBytes(
        envelopeBytes: malformed,
        credential: createAutoDisposedNativeTestCredential(
          'bounded-key-secure',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  }
  expect(scryptInvocationCount(), 0);
}

void _expectCredentialBoundsRejectedBeforeKdf({
  required ToolboxCryptoService observed,
  required ToolboxCryptoEncryptResult encrypted,
  required int Function() scryptInvocationCount,
}) {
  expect(
    () => observed.decryptBytes(
      envelopeBytes: encrypted.envelopeBytes,
      credential: createAutoDisposedNativeTestCredential(
        'x'.padRight(ToolboxCryptoService.maxPassphraseUtf8Bytes + 1, 'x'),
      ),
    ),
    throwsA(isA<ToolboxCryptoException>()),
  );
  expect(
    () => observed.decryptBytes(
      envelopeBytes: encrypted.envelopeBytes,
      credential: createAutoDisposedNativeTestCredential('bounded-key-secure'),
      keyFileBytes: Uint8List(ToolboxCryptoService.minKeyFileBytes - 1),
    ),
    throwsA(isA<ToolboxCryptoException>()),
  );
  expect(scryptInvocationCount(), 0);
}

void _registerRejectsUnpublishedLegacyEnvelopesBeforeKDFWork(
  ToolboxCryptoService service,
) {
  test('rejects unpublished legacy envelopes before KDF work', () {
    var scryptCalls = 0;
    final hardened = ToolboxCryptoService(
      onArgon2idInvocation: () => scryptCalls += 1,
    );
    final legacyV5 = Uint8List.fromList(<int>[
      ...ascii.encode('VSCENC5!'),
      5,
      ...List<int>.filled(32, 0),
    ]);
    for (final stageId in <String>['none', 'sha256_stream', 'rc4_legacy']) {
      final legacyV4 = Uint8List.fromList(
        utf8.encode(
          jsonEncode(<String, Object?>{
            'version': 1,
            'stages': <Object?>[
              <String, Object?>{'id': stageId},
            ],
          }),
        ),
      );
      for (final envelope in <Uint8List>[legacyV5, legacyV4]) {
        expect(
          () => hardened.inspectEnvelopeKdfResource(envelope),
          throwsA(isA<ToolboxCryptoException>()),
        );
        expect(
          () => hardened.decryptBytes(
            envelopeBytes: envelope,
            credential: createAutoDisposedNativeTestCredential(
              'legacy-rejection-key',
            ),
          ),
          throwsA(isA<ToolboxCryptoException>()),
        );
      }
    }
    expect(scryptCalls, 0);
  });
}

void _registerRequiresExplicitConfirmationForNonStandardEnvelopeKDFs(
  ToolboxCryptoService service,
) {
  test('requires explicit confirmation for non-standard envelope KDFs', () {
    var scryptCalls = 0;
    final hardened = ToolboxCryptoService(
      onArgon2idInvocation: () => scryptCalls += 1,
    );
    final strong = hardened.encryptBytes(
      plainBytes: Uint8List.fromList(<int>[1, 3, 5, 7]),
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.strong,
      credential: createAutoDisposedNativeTestCredential(
        'strong-confirmation-key',
      ),
    );
    final standard = hardened.encryptBytes(
      plainBytes: Uint8List.fromList(<int>[2, 4, 6, 8]),
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential(
        'standard-confirmation-key',
      ),
    );
    final strongCost = hardened.inspectEnvelopeKdfResource(
      strong.envelopeBytes,
    );
    final standardCost = hardened.inspectEnvelopeKdfResource(
      standard.envelopeBytes,
    );
    expect(strongCost.requiresExplicitResourceConfirmation, isTrue);
    scryptCalls = 0;
    expect(
      () => hardened.decryptBytes(
        envelopeBytes: strong.envelopeBytes,
        credential: createAutoDisposedNativeTestCredential(
          'strong-confirmation-key',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => hardened.decryptBytes(
        envelopeBytes: strong.envelopeBytes,
        credential: createAutoDisposedNativeTestCredential(
          'strong-confirmation-key',
        ),
        confirmedKdfCost: standardCost,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(scryptCalls, 0);

    final decrypted = hardened.decryptBytes(
      envelopeBytes: strong.envelopeBytes,
      credential: createAutoDisposedNativeTestCredential(
        'strong-confirmation-key',
      ),
      confirmedKdfCost: strongCost,
    );
    expect(decrypted.plainBytes, <int>[1, 3, 5, 7]);
    decrypted.plainBytes.fillRange(0, decrypted.plainBytes.length, 0);
    expect(scryptCalls, 1);
  });
}

void _registerAcceptsOpaqueCredentialsWithoutDartPlaintextAdvice(
  ToolboxCryptoService service,
) {
  test('accepts opaque credentials without Dart plaintext advice', () {
    final encrypted = service.encryptBytes(
      plainBytes: Uint8List.fromList(const <int>[1]),
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('short'),
    );
    expect(encrypted.envelopeBytes, isNotEmpty);
    final decrypted = service.decryptBytes(
      envelopeBytes: encrypted.envelopeBytes,
      credential: createAutoDisposedNativeTestCredential('short'),
    );
    expect(decrypted.plainBytes, <int>[1]);
    decrypted.plainBytes.fillRange(0, decrypted.plainBytes.length, 0);
    encrypted.envelopeBytes.fillRange(0, encrypted.envelopeBytes.length, 0);
    encrypted.cipherBytes.fillRange(0, encrypted.cipherBytes.length, 0);
    final locator = service.deriveSteganographyLocatorKey(
      credential: createAutoDisposedNativeTestCredential('weak'),
      keyFileBytes: null,
      salt: Uint8List(16),
      strength: ToolboxCryptoStrength.standard,
    );
    try {
      expect(locator.key.length, 64);
    } finally {
      locator.key.dispose();
    }
  });
}

void _registerScalesPayloadLengthHidingToFivePercentWithA1MiBCap(
  ToolboxCryptoService service,
) {
  test('scales payload length hiding to five percent with a 1 MiB cap', () {
    const twoMiB = 2 * 1024 * 1024;
    final proportional = service.estimateEnvelopeSize(
      plainBytes: twoMiB,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
    );
    expect(
      proportional.recommendedCipherBytes - twoMiB - 13 - 16,
      (twoMiB + 19) ~/ 20,
    );

    final capped = service.estimateEnvelopeSize(
      plainBytes: ToolboxCryptoService.maxPlainBytes,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
    );
    expect(
      capped.recommendedCipherBytes -
          ToolboxCryptoService.maxPlainBytes -
          13 -
          16,
      1024 * 1024,
    );
  });
}

void _registerRejectsUnpairedUnicodeInPublicSalt() {
  test('rejects unpaired Unicode in the public derivation salt', () {
    for (final invalid in <String>[
      String.fromCharCodes(<int>[0xd800]),
      String.fromCharCodes(<int>[0xdc00]),
      String.fromCharCodes(<int>[0xd800, 0x41]),
    ]) {
      expect(
        () => ToolboxCryptoService.validateDerivationSaltResource(invalid),
        throwsA(isA<ToolboxCryptoException>()),
      );
    }
  });
}

void _registerRejectsUnpublishedLegacyCryptoEnvelopeVersions(
  ToolboxCryptoService service,
) {
  test('rejects unpublished legacy crypto envelope versions', () {
    for (final staleVersion in <int>[2, 3, 4, 5]) {
      final staleEnvelope = <String, Object?>{
        'format': 'vocabulary_sleep_crypto',
        'version': staleVersion,
      };
      expect(
        () => service.decryptBytes(
          envelopeBytes: Uint8List.fromList(
            utf8.encode(jsonEncode(staleEnvelope)),
          ),
          credential: createAutoDisposedNativeTestCredential(
            'version-key-secure',
          ),
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
    }
  });
}
