import 'dependencies.dart';
import 'support.dart';

void registerCryptoFileStreamTamperAdmissionTests(
  CryptoFileStreamTestContext context,
) {
  _registerRejectsATruncatedEnvelope(context);
  _registerRejectsAFlippedFixedSizeEOFHMAC(context);
  _registerRejectsAppendedBytesAfterTheFixedEOFHMAC(context);
  _registerAuthenticatesCoverChunksAndDiscardsThemAfterRealData(context);
  _registerRejectsCiphertextTampering(context);
  _registerRejectsReorderedAndRepeatedChunks(context);
  _registerRejectsAChunkSplicedFromAnotherAuthenticatedFile(context);
  _registerFreezesAllCVFILE01KDFProfileParametersIndependentlyOfStrength(
    context,
  );
  _registerRejectsAnUnknownOneByteKDFProfileBeforeKDFOrOutput(context);
  _registerRejectsUnknownCVFILEFormatsBeforeKDFOrOutput(context);
  _registerRejectsATruncatedFixedHeaderBeforeWriting(context);
  _registerRequiresAnExactHighCostKDFProfileConfirmation(context);
  _registerRejectsOversizedDeclarationsWithoutSubscribingToInput(context);
}

void _registerRejectsATruncatedEnvelope(CryptoFileStreamTestContext context) {
  test('rejects a truncated envelope', () async {
    final service = context.service;
    final envelope = context.envelope;
    await expectLater(
      service.decryptBytesForTesting(
        envelopeBytes: Uint8List.fromList(
          envelope.sublist(0, envelope.length - 1),
        ),
        credential: createAutoDisposedNativeTestCredential(
          'stream-test-passphrase',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerRejectsAFlippedFixedSizeEOFHMAC(
  CryptoFileStreamTestContext context,
) {
  test('rejects a flipped fixed-size EOF HMAC', () async {
    final service = context.service;
    final envelope = context.envelope;
    final tampered = Uint8List.fromList(envelope)
      ..[envelope.length - 1] ^= 0x80;
    await expectLater(
      service.decryptBytesForTesting(
        envelopeBytes: tampered,
        credential: createAutoDisposedNativeTestCredential(
          'stream-test-passphrase',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerRejectsAppendedBytesAfterTheFixedEOFHMAC(
  CryptoFileStreamTestContext context,
) {
  test('rejects appended bytes after the fixed EOF HMAC', () async {
    final service = context.service;
    final envelope = context.envelope;
    final appended = Uint8List(envelope.length + 1)
      ..setRange(0, envelope.length, envelope)
      ..[envelope.length] = 0x41;
    await expectLater(
      service.decryptBytesForTesting(
        envelopeBytes: appended,
        credential: createAutoDisposedNativeTestCredential(
          'stream-test-passphrase',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerAuthenticatesCoverChunksAndDiscardsThemAfterRealData(
  CryptoFileStreamTestContext context,
) {
  test(
    'authenticates cover chunks and discards them after real data',
    () async {
      final service = context.service;
      final sizeClassEnvelope = context.sizeClassEnvelope;
      final tamperedCover = Uint8List.fromList(sizeClassEnvelope);
      final firstCoverOffset =
          cryptoFileStreamTestFixedHeaderBytes +
          cryptoFileStreamTestCipherChunkBytes;
      expect(firstCoverOffset, lessThan(sizeClassEnvelope.length - 32));
      tamperedCover[firstCoverOffset + 97] ^= 0x40;

      await expectLater(
        service.decryptBytesForTesting(
          envelopeBytes: tamperedCover,
          credential: createAutoDisposedNativeTestCredential(
            'size-class-passphrase',
          ),
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );

      // The valid size-class round trip above asserts that only the original
      // 513 bytes are emitted even though three authenticated cover records
      // follow the sole data record.
    },
  );
}

void _registerRejectsCiphertextTampering(CryptoFileStreamTestContext context) {
  test('rejects ciphertext tampering', () async {
    final service = context.service;
    final envelope = context.envelope;
    final layout = context.layout;
    final tampered = Uint8List.fromList(envelope);
    tampered[layout.headerLength + 97] ^= 0x80;
    await expectLater(
      service.decryptBytesForTesting(
        envelopeBytes: tampered,
        credential: createAutoDisposedNativeTestCredential(
          'stream-test-passphrase',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerRejectsReorderedAndRepeatedChunks(
  CryptoFileStreamTestContext context,
) {
  test('rejects reordered and repeated chunks', () async {
    final service = context.service;
    final envelope = context.envelope;
    final layout = context.layout;
    final reordered = Uint8List.fromList(envelope);
    final first = Uint8List.fromList(
      envelope.sublist(
        layout.headerLength,
        layout.headerLength + layout.cipherChunkLength,
      ),
    );
    final secondStart = layout.headerLength + layout.cipherChunkLength;
    final second = Uint8List.fromList(
      envelope.sublist(secondStart, secondStart + layout.cipherChunkLength),
    );
    reordered.setRange(
      layout.headerLength,
      layout.headerLength + layout.cipherChunkLength,
      second,
    );
    reordered.setRange(
      secondStart,
      secondStart + layout.cipherChunkLength,
      first,
    );
    await expectLater(
      service.decryptBytesForTesting(
        envelopeBytes: reordered,
        credential: createAutoDisposedNativeTestCredential(
          'stream-test-passphrase',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );

    final repeated = Uint8List.fromList(envelope)
      ..setRange(secondStart, secondStart + layout.cipherChunkLength, first);
    await expectLater(
      service.decryptBytesForTesting(
        envelopeBytes: repeated,
        credential: createAutoDisposedNativeTestCredential(
          'stream-test-passphrase',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerRejectsAChunkSplicedFromAnotherAuthenticatedFile(
  CryptoFileStreamTestContext context,
) {
  test('rejects a chunk spliced from another authenticated file', () async {
    final service = context.service;
    final plain = context.plain;
    final envelope = context.envelope;
    final secondEnvelope = context.secondEnvelope;
    final layout = context.layout;
    final secondLayout = cryptoFileStreamTestReadAesLayout(
      secondEnvelope,
      plain.length,
    );
    final spliced = Uint8List.fromList(envelope)
      ..setRange(
        layout.headerLength,
        layout.headerLength + layout.cipherChunkLength,
        secondEnvelope,
        secondLayout.headerLength,
      );
    await expectLater(
      service.decryptBytesForTesting(
        envelopeBytes: spliced,
        credential: createAutoDisposedNativeTestCredential(
          'stream-test-passphrase',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerFreezesAllCVFILE01KDFProfileParametersIndependentlyOfStrength(
  CryptoFileStreamTestContext context,
) {
  test(
    'freezes all CVFILE01 KDF profile parameters independently of strength',
    () {
      final service = context.service;
      final envelope = context.envelope;
      void expectFrozenProfile({
        required int profileId,
        required ToolboxCryptoStrength strength,
        required int memoryKib,
        required int iterations,
        required int parallelism,
        required int estimatedMemoryBytes,
      }) {
        final prefix = Uint8List.fromList(
          envelope.sublist(
            0,
            ToolboxCryptoFileStreamService.headerInspectionBytes,
          ),
        )..[cryptoFileStreamTestKdfProfileOffset] = profileId;
        final cost = service.inspectHeaderPrefix(prefix);

        expect(cost.profileId, profileId);
        expect(cost.strength, strength);
        expect(cost.memoryKib, memoryKib);
        expect(cost.iterations, iterations);
        expect(cost.parallelism, parallelism);
        expect(cost.estimatedMemoryBytes, estimatedMemoryBytes);
      }

      expectFrozenProfile(
        profileId: cryptoFileStreamTestStandardKdfProfile,
        strength: ToolboxCryptoStrength.standard,
        memoryKib: 64 * 1024,
        iterations: 3,
        parallelism: 1,
        estimatedMemoryBytes: 64 * 1024 * 1024,
      );
      expectFrozenProfile(
        profileId: cryptoFileStreamTestStrongKdfProfile,
        strength: ToolboxCryptoStrength.strong,
        memoryKib: 128 * 1024,
        iterations: 3,
        parallelism: 2,
        estimatedMemoryBytes: 128 * 1024 * 1024,
      );
      expectFrozenProfile(
        profileId: cryptoFileStreamTestExtremeKdfProfile,
        strength: ToolboxCryptoStrength.extreme,
        memoryKib: 256 * 1024,
        iterations: 4,
        parallelism: 4,
        estimatedMemoryBytes: 256 * 1024 * 1024,
      );
    },
  );
}

void _registerRejectsAnUnknownOneByteKDFProfileBeforeKDFOrOutput(
  CryptoFileStreamTestContext context,
) {
  test(
    'rejects an unknown one-byte KDF profile before KDF or output',
    () async {
      final service = context.service;
      final envelope = context.envelope;
      var writes = 0;
      final unknownProfilePrefix = Uint8List.fromList(
        envelope.sublist(
          0,
          ToolboxCryptoFileStreamService.headerInspectionBytes,
        ),
      )..[cryptoFileStreamTestKdfProfileOffset] = 0x7f;
      await expectLater(
        service.decryptStream(
          // Supplying only the 10-byte inspection prefix proves that the
          // allow-list rejects the profile before reading salt/manifest bytes
          // or starting password derivation.
          envelopeStream: Stream<List<int>>.value(unknownProfilePrefix),
          envelopeLength: envelope.length,
          write: (_) async => writes += 1,
          credential: createAutoDisposedNativeTestCredential(
            'stream-test-passphrase',
          ),
        ),
        throwsA(
          isA<ToolboxCryptoException>().having(
            (error) => error.message,
            'message',
            'Crypto KDF profile is invalid.',
          ),
        ),
      );
      expect(writes, 0);
    },
  );
}

void _registerRejectsUnknownCVFILEFormatsBeforeKDFOrOutput(
  CryptoFileStreamTestContext context,
) {
  test('rejects unknown CVFILE formats before KDF or output', () async {
    final fixedCascadeEnvelope = context.fixedCascadeEnvelope;
    var scryptInvocations = 0;
    var writes = 0;
    final guardedService = ToolboxCryptoFileStreamService(
      cryptoService: ToolboxCryptoService(
        onArgon2idInvocation: () => scryptInvocations += 1,
      ),
    );
    final validPrefix = Uint8List.fromList(
      fixedCascadeEnvelope.sublist(
        0,
        ToolboxCryptoFileStreamService.headerInspectionBytes,
      ),
    );
    final unknownMagic = Uint8List.fromList(validPrefix)..[7] = 0x37;
    final unknownVersion = Uint8List.fromList(validPrefix)
      ..[cryptoFileStreamTestFormatVersionOffset] = 7;

    for (final prefix in <Uint8List>[unknownMagic, unknownVersion]) {
      expect(
        () => guardedService.inspectHeaderPrefix(prefix),
        throwsA(isA<ToolboxCryptoException>()),
      );
      await expectLater(
        guardedService.decryptStream(
          envelopeStream: Stream<List<int>>.value(prefix),
          envelopeLength: fixedCascadeEnvelope.length,
          write: (_) async => writes += 1,
          credential: createAutoDisposedNativeTestCredential(
            'unknown-file-format-passphrase',
          ),
        ),
        throwsA(
          isA<ToolboxCryptoException>().having(
            (error) => error.message,
            'message',
            'Unsupported crypto version.',
          ),
        ),
      );
    }
    expect(writes, 0);
    expect(scryptInvocations, 0);
  });
}

void _registerRejectsATruncatedFixedHeaderBeforeWriting(
  CryptoFileStreamTestContext context,
) {
  test('rejects a truncated fixed header before writing', () async {
    final service = context.service;
    final envelope = context.envelope;
    var writes = 0;
    final truncatedHeader = Uint8List.fromList(
      envelope.sublist(0, cryptoFileStreamTestFixedHeaderBytes - 1),
    );
    await expectLater(
      service.decryptStream(
        envelopeStream: Stream<List<int>>.value(truncatedHeader),
        envelopeLength: truncatedHeader.length,
        write: (_) async => writes += 1,
        credential: createAutoDisposedNativeTestCredential(
          'stream-test-passphrase',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(writes, 0);
  });
}

void _registerRequiresAnExactHighCostKDFProfileConfirmation(
  CryptoFileStreamTestContext context,
) {
  test('requires an exact high-cost KDF profile confirmation', () async {
    final service = context.service;
    final envelope = context.envelope;
    final claimedStrong = Uint8List.fromList(envelope)
      ..[cryptoFileStreamTestKdfProfileOffset] =
          cryptoFileStreamTestStrongKdfProfile;
    final strongCost = service.inspectHeaderPrefix(claimedStrong);
    expect(strongCost.profileId, cryptoFileStreamTestStrongKdfProfile);
    expect(strongCost.estimatedMemoryBytes, 128 * 1024 * 1024);
    await expectLater(
      service.decryptStream(
        envelopeStream: Stream<List<int>>.value(claimedStrong),
        envelopeLength: claimedStrong.length,
        write: (_) async {},
        credential: createAutoDisposedNativeTestCredential(
          'stream-test-passphrase',
        ),
      ),
      throwsA(
        isA<ToolboxCryptoException>().having(
          (error) => error.message,
          'message',
          'High-cost KDF requires explicit confirmation.',
        ),
      ),
    );

    final swappedToExtreme = Uint8List.fromList(claimedStrong)
      ..[cryptoFileStreamTestKdfProfileOffset] =
          cryptoFileStreamTestExtremeKdfProfile;
    await expectLater(
      service.decryptStream(
        envelopeStream: Stream<List<int>>.value(swappedToExtreme),
        envelopeLength: swappedToExtreme.length,
        write: (_) async {},
        credential: createAutoDisposedNativeTestCredential(
          'stream-test-passphrase',
        ),
        confirmedKdfCost: strongCost,
      ),
      throwsA(
        isA<ToolboxCryptoException>().having(
          (error) => error.message,
          'message',
          'Crypto KDF changed after confirmation.',
        ),
      ),
    );
  });
}

void _registerRejectsOversizedDeclarationsWithoutSubscribingToInput(
  CryptoFileStreamTestContext context,
) {
  test('rejects oversized declarations without subscribing to input', () async {
    final service = context.service;
    var listened = false;
    final controller = StreamController<List<int>>.broadcast(
      onListen: () => listened = true,
    );
    await expectLater(
      service.decryptStream(
        envelopeStream: controller.stream,
        envelopeLength: ToolboxCryptoService.maxEnvelopeBytes + 1,
        write: (_) async {},
        credential: createAutoDisposedNativeTestCredential(
          'stream-test-passphrase',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(listened, isFalse);
    await controller.close();

    var plainListened = false;
    final plainController = StreamController<List<int>>.broadcast(
      onListen: () => plainListened = true,
    );
    await expectLater(
      service.encryptStream(
        plainStream: plainController.stream,
        plainLength: ToolboxCryptoService.maxPlainBytes + 1,
        write: (_) async {},
        algorithm: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential(
          'stream-test-passphrase',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(plainListened, isFalse);
    await plainController.close();
  });
}
