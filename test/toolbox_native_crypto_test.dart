import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';
import 'package:ffi/ffi.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerNativeAbiCapabilityTest();
  _registerNativeSensitiveBufferTest();
  _registerNativeRandomAdapterTest();
  _registerProtectedKeyPipelineTest();
  _registerDerivedKeyFileTest();
  _registerSaltedPasswordDefinitionTest();
  _registerVeraCryptNativeSessionTest();
  _registerSteganographyPositionSessionTest();
  _registerHkdfVectorTest();
  _registerHmacSha256VectorTest();
  _registerHmacSha1AndHotpVectorTest();
  _registerOpaqueHotpCredentialTest();
  _registerNativeHashVectorTests();
  _registerNativeAeadRoundTripTests();
  _registerNativeFileSessionTest();
}

void _registerNativeSensitiveBufferTest() {
  test('native sensitive buffer is explicit and disposable', () {
    final source = Uint8List.fromList(utf8.encode('transient plaintext'));
    final buffer = CryptoNative.copyToNativeSensitiveBuffer(source);
    expect(buffer.bytes, source);
    source.fillRange(0, source.length, 0);
    expect(buffer.bytes, isNot(everyElement(0)));
    buffer.dispose();
    buffer.dispose();
    expect(() => buffer.bytes, throwsStateError);
  });
}

void _registerNativeAbiCapabilityTest() {
  test('generic native ABI exposes the required capabilities', () {
    expect(CryptoNative.abiVersion, CryptoNative.expectedAbiVersion);
    expect(CryptoNative.isSupported, isTrue);
    expect(
      CryptoNative.capabilities & CryptoNative.requiredCapabilities,
      CryptoNative.requiredCapabilities,
    );
    final first = CryptoNative.randomBytes(32);
    final second = CryptoNative.randomBytes(32);
    expect(first, isNot(equals(second)));
  });
}

void _registerNativeRandomAdapterTest() {
  test(
    'native Random adapter preserves bounds without modulo bias shortcuts',
    () {
      final random = CryptoNativeRandom(bufferBytes: 64);
      try {
        expect(random.nextInt(1), 0);
        final samples = List<int>.generate(1024, (_) => random.nextInt(7));
        expect(samples, everyElement(inInclusiveRange(0, 6)));
        expect(samples.toSet(), hasLength(greaterThan(1)));
        expect(random.nextDouble(), inInclusiveRange(0.0, 1.0));
        expect(random.nextBytes(32), hasLength(32));
        expect(() => random.nextInt(0), throwsRangeError);
        expect(() => random.nextInt((1 << 32) + 1), throwsRangeError);
      } finally {
        random.dispose();
      }
      random.dispose();
      expect(() => random.nextInt(2), throwsStateError);
    },
  );
}

void _registerProtectedKeyPipelineTest() {
  test('protected-key KDF, HKDF, AEAD, and HMAC stay handle-only', () {
    final credential = _testCredential('native protected key credential');
    CryptoNativeKeyHandle? rootKey;
    CryptoNativeKeyHandle? stageKey;
    Uint8List? cipher;
    Uint8List? restored;
    try {
      final derived = CryptoNativeProtectedKey.deriveCryptoRootKey(
        credential: credential,
        keyFileBytes: Uint8List.fromList('test key file'.codeUnits),
        salt: Uint8List.fromList('protected-salt'.codeUnits),
        context: Uint8List.fromList('test-root-v1'.codeUnits),
        memoryKib: 32,
        iterations: 2,
        parallelism: 1,
      );
      rootKey = derived.key;
      expect(rootKey.length, 64);
      expect(
        rootKey.protection,
        anyOf(
          CryptoNativeMemoryProtection.locked,
          CryptoNativeMemoryProtection.unlockedWithSessionConsent,
        ),
      );
      expect(
        derived.workspaceProtection,
        anyOf(
          CryptoNativeMemoryProtection.locked,
          CryptoNativeMemoryProtection.unlockedWithSessionConsent,
          CryptoNativeMemoryProtection.unlockedNoDump,
        ),
      );
      stageKey = CryptoNativeProtectedKey.deriveHkdfSha256Key(
        key: rootKey,
        salt: Uint8List(0),
        info: Uint8List.fromList('test-stage'.codeUnits),
        outputLength: 32,
      );
      final nonce = Uint8List(12)..fillRange(0, 12, 7);
      final aad = Uint8List.fromList('associated'.codeUnits);
      final plain = Uint8List.fromList('protected payload'.codeUnits);
      cipher = CryptoNativeProtectedKey.processAead(
        key: stageKey,
        algorithm: CryptoNativeAeadAlgorithm.aes256Gcm,
        encrypt: true,
        nonce: nonce,
        associatedData: aad,
        input: plain,
      );
      restored = CryptoNativeProtectedKey.processAead(
        key: stageKey,
        algorithm: CryptoNativeAeadAlgorithm.aes256Gcm,
        encrypt: false,
        nonce: nonce,
        associatedData: aad,
        input: cipher,
      );
      expect(restored, plain);
      final tag = CryptoNativeProtectedKey.hmac(
        key: stageKey,
        algorithm: CryptoNativeHmacAlgorithm.sha256,
        input: cipher,
      );
      expect(tag, hasLength(32));
      cipher[cipher.length - 1] ^= 1;
      expect(
        () => CryptoNativeProtectedKey.processAead(
          key: stageKey!,
          algorithm: CryptoNativeAeadAlgorithm.aes256Gcm,
          encrypt: false,
          nonce: nonce,
          associatedData: aad,
          input: cipher!,
        ),
        throwsA(
          isA<CryptoNativeException>().having(
            (error) => error.isAuthenticationFailure,
            'isAuthenticationFailure',
            isTrue,
          ),
        ),
      );
    } finally {
      cipher?.fillRange(0, cipher.length, 0);
      restored?.fillRange(0, restored.length, 0);
      stageKey?.dispose();
      rootKey?.dispose();
      credential.dispose();
    }
  });
}

void _registerDerivedKeyFileTest() {
  test(
    'protected credential derives key-file output without exporting root',
    () {
      final credential = _testCredential('native derived key-file credential');
      Uint8List? first;
      Uint8List? repeated;
      Uint8List? separated;
      try {
        CryptoNativeDerivedKeyFileResult derive(String salt) {
          return CryptoNative.deriveKeyFileMaterial(
            credential: credential,
            saltTextBytes: Uint8List.fromList(utf8.encode(salt)),
            memoryKib: 32,
            iterations: 1,
            parallelism: 1,
            outputLength: 9000,
          );
        }

        final firstResult = derive('public export context');
        final repeatedResult = derive('public export context');
        final separatedResult = derive('different public export context');
        first = firstResult.bytes;
        repeated = repeatedResult.bytes;
        separated = separatedResult.bytes;
        expect(first, repeated);
        expect(first, isNot(equals(separated)));
        expect(first, hasLength(9000));
        expect(
          firstResult.workspaceProtection,
          anyOf(
            CryptoNativeMemoryProtection.locked,
            CryptoNativeMemoryProtection.unlockedWithSessionConsent,
            CryptoNativeMemoryProtection.unlockedNoDump,
          ),
        );
      } finally {
        first?.fillRange(0, first.length, 0);
        repeated?.fillRange(0, repeated.length, 0);
        separated?.fillRange(0, separated.length, 0);
        credential.dispose();
      }
    },
  );
}

void _registerSaltedPasswordDefinitionTest() {
  test(
    'protected credential derives only the salted-password functional record',
    () {
      const password = 'native salted password credential';
      final credential = _testCredential(password);
      Uint8List? first;
      Uint8List? repeated;
      Uint8List? separated;
      try {
        CryptoNativeSaltedPasswordDefinitionResult derive(String salt) {
          return CryptoNative.deriveSaltedPasswordDefinition(
            credential: credential,
            saltBytes: Uint8List.fromList(utf8.encode(salt)),
            memoryKib: 32,
            iterations: 1,
            parallelism: 1,
          );
        }

        final firstResult = derive('public-salt-value');
        final repeatedResult = derive('public-salt-value');
        final separatedResult = derive('different-salt-value');
        first = firstResult.bytes;
        repeated = repeatedResult.bytes;
        separated = separatedResult.bytes;

        expect(first, repeated);
        expect(first, isNot(equals(separated)));
        final firstText = utf8.decode(first);
        expect(firstText, startsWith('vspwd1:argon2id-v19:32:1:1:'));
        expect(firstText, isNot(contains(password)));
        expect(firstText.split(':').last, matches(RegExp(r'^[0-9a-f]{12}$')));
        expect(
          firstResult.workspaceProtection,
          anyOf(
            CryptoNativeMemoryProtection.locked,
            CryptoNativeMemoryProtection.unlockedWithSessionConsent,
            CryptoNativeMemoryProtection.unlockedNoDump,
          ),
        );
      } finally {
        first?.fillRange(0, first.length, 0);
        repeated?.fillRange(0, repeated.length, 0);
        separated?.fillRange(0, separated.length, 0);
        credential.dispose();
      }
      expect(first, everyElement(0));
      expect(repeated, everyElement(0));
      expect(separated, everyElement(0));
      expect(() => credential.handleForNativePlatformUse, throwsStateError);
    },
  );
}

void _registerVeraCryptNativeSessionTest() {
  test('VeraCrypt session keeps header and data keys native-only', () {
    const password = 'native VeraCrypt session credential';
    final credential = _testCredential(password);
    final wrongCredential = _testCredential('wrong VeraCrypt credential');
    CryptoNativeVeraCryptSession? createdSession;
    CryptoNativeVeraCryptSession? openedSession;
    Uint8List? primaryHeader;
    Uint8List? backupHeader;
    final plaintext = Uint8List(1024)..fillRange(0, 1024, 0x5a);
    final transformed = Uint8List.fromList(plaintext);
    try {
      final created = CryptoNative.createVeraCryptSession(
        credential: credential,
        keyFilePool: null,
        pim: 1,
        kdfId: 0,
        cipherChainId: 0,
        hiddenVolumeSize: 0,
        volumeSize: 4096,
        encryptedAreaStart: 131072,
        encryptedAreaLength: 4096,
        sectorSize: 512,
      );
      createdSession = created.session;
      primaryHeader = created.primaryHeader;
      backupHeader = created.backupHeader;
      expect(primaryHeader, hasLength(512));
      expect(backupHeader, hasLength(512));
      expect(primaryHeader, isNot(equals(backupHeader)));
      expect(
        utf8.decode(primaryHeader, allowMalformed: true),
        isNot(contains(password)),
      );
      _expectCreatedVeraCryptMetadata(created.metadata);

      final opened = CryptoNative.openVeraCryptSession(
        credential: credential,
        keyFilePool: null,
        header: primaryHeader,
        pim: 1,
        kdfMask: 1,
        cipherChainMask: 1,
      );
      openedSession = opened.session;
      expect(opened.metadata.volumeSize, created.metadata.volumeSize);
      createdSession.cryptInPlace(
        transformed,
        dataUnitStart: 256,
        encrypt: true,
      );
      expect(transformed, isNot(plaintext));
      openedSession.cryptInPlace(
        transformed,
        dataUnitStart: 256,
        encrypt: false,
      );
      expect(transformed, plaintext);

      expect(
        () => CryptoNative.openVeraCryptSession(
          credential: wrongCredential,
          keyFilePool: null,
          header: primaryHeader!,
          pim: 1,
          kdfMask: 1,
          cipherChainMask: 1,
        ),
        throwsA(
          isA<CryptoNativeException>().having(
            (error) => error.isAuthenticationFailure,
            'isAuthenticationFailure',
            isTrue,
          ),
        ),
      );
    } finally {
      openedSession?.dispose();
      createdSession?.dispose();
      primaryHeader?.fillRange(0, primaryHeader.length, 0);
      backupHeader?.fillRange(0, backupHeader.length, 0);
      plaintext.fillRange(0, plaintext.length, 0);
      transformed.fillRange(0, transformed.length, 0);
      wrongCredential.dispose();
      credential.dispose();
    }
    expect(primaryHeader, everyElement(0));
    expect(backupHeader, everyElement(0));
  });
}

void _expectCreatedVeraCryptMetadata(
  CryptoNativeVeraCryptSessionMetadata metadata,
) {
  expect(metadata.kdfId, 0);
  expect(metadata.cipherChainId, 0);
  expect(metadata.sectorSize, 512);
  expect(metadata.encryptedAreaStart, 131072);
  expect(
    metadata.keyProtection,
    anyOf(
      CryptoNativeMemoryProtection.locked,
      CryptoNativeMemoryProtection.unlockedWithSessionConsent,
    ),
  );
}

void _registerSteganographyPositionSessionTest() {
  test(
    'protected Stego position session is deterministic, unique, and bounded',
    () {
      final credential = _testCredential('native stego locator credential');
      CryptoNativeKeyHandle? locatorKey;
      CryptoNativeStegoPositionSession? session;
      CryptoNativeStegoPositionSession? repeatedSession;
      try {
        final derived = CryptoNativeProtectedKey.deriveCryptoRootKey(
          credential: credential,
          keyFileBytes: Uint8List(0),
          salt: Uint8List.fromList('stego-test-salt'.codeUnits),
          context: Uint8List.fromList('stego-position-test'.codeUnits),
          memoryKib: 32,
          iterations: 2,
          parallelism: 1,
        );
        locatorKey = derived.key;
        session = CryptoNativeProtectedKey.createStegoPositionSession(
          key: locatorKey,
          algorithmCode: 6,
          domain: 'image-position-seed/payload',
          context: Uint8List.fromList('public carrier context'.codeUnits),
          total: 997,
          count: 997,
        );
        repeatedSession = CryptoNativeProtectedKey.createStegoPositionSession(
          key: locatorKey,
          algorithmCode: 6,
          domain: 'image-position-seed/payload',
          context: Uint8List.fromList('public carrier context'.codeUnits),
          total: 997,
          count: 997,
        );

        expect(session.length, 997);
        expect(
          session.protection,
          anyOf(
            CryptoNativeMemoryProtection.locked,
            CryptoNativeMemoryProtection.unlockedWithSessionConsent,
          ),
        );
        final positions = <int>[];
        for (var start = 0; start < session.length;) {
          final batch = session.readBatch(start: start, maximumPositions: 113);
          expect(batch, isNotEmpty);
          positions.addAll(batch);
          start += batch.length;
        }
        expect(session.readBatch(start: session.length), isEmpty);
        expect(positions, hasLength(997));
        expect(positions.toSet(), hasLength(997));
        expect(positions, everyElement(inInclusiveRange(0, 996)));
        expect(
          repeatedSession.readBatch(start: 0, maximumPositions: 113),
          positions.take(113).toList(growable: false),
        );

        session.dispose();
        expect(() => session!.readBatch(start: 0), throwsA(isA<StateError>()));
        session = null;
      } finally {
        repeatedSession?.dispose();
        session?.dispose();
        locatorKey?.dispose();
        credential.dispose();
      }
    },
  );
}

void _registerHkdfVectorTest() {
  test('HKDF-SHA-256 matches RFC 5869 case one', () {
    final output = CryptoNative.hkdfSha256(
      inputKeyMaterial: Uint8List(22)..fillRange(0, 22, 0x0b),
      salt: Uint8List.fromList(List<int>.generate(13, (index) => index)),
      info: Uint8List.fromList(List<int>.generate(10, (index) => 0xf0 + index)),
      outputLength: 42,
    );

    expect(
      _hex(output),
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf'
      '34007208d5b887185865',
    );
  });
}

void _registerHmacSha256VectorTest() {
  test('HMAC-SHA-256 matches RFC 4231 case one', () {
    final output = CryptoNative.hmac(
      algorithm: CryptoNativeHmacAlgorithm.sha256,
      key: Uint8List(20)..fillRange(0, 20, 0x0b),
      input: Uint8List.fromList('Hi There'.codeUnits),
    );

    expect(
      _hex(output),
      'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7',
    );
  });
}

void _registerHmacSha1AndHotpVectorTest() {
  test('HMAC-SHA-1 and mixed HOTP batches match RFC 2202/4226', () {
    final sha1Output = CryptoNative.hmac(
      algorithm: CryptoNativeHmacAlgorithm.sha1,
      key: Uint8List(20)..fillRange(0, 20, 0x0b),
      input: Uint8List.fromList('Hi There'.codeUnits),
    );
    expect(_hex(sha1Output), 'b617318655057264e28bc0b6fb378c8ef146be00');

    final secret = Uint8List.fromList('12345678901234567890'.codeUnits);
    final codes = CryptoNative.hotpBatch(
      List<CryptoNativeHotpInput>.generate(
        5,
        (counter) => CryptoNativeHotpInput(
          algorithm: CryptoNativeHmacAlgorithm.sha1,
          secret: secret,
          counter: counter,
          digits: 6,
        ),
      ),
    );
    expect(codes, const <int>[755224, 287082, 359152, 969429, 338314]);
  });
}

void _registerOpaqueHotpCredentialTest() {
  test('Base32 HOTP remains an opaque protected credential', () {
    final seed = _testCredential('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    final expected = _testCredential('94287082');
    CryptoNativeCredentialHandle? code;
    try {
      code = CryptoNative.hotpCredential(
        base32Secret: seed,
        algorithm: CryptoNativeHmacAlgorithm.sha1,
        counter: 1,
        digits: 8,
      );
      expect(code.utf8Length, 8);
      expect(code.unicodeScalarLength, 8);
      expect(code.equals(expected), isTrue);
    } finally {
      code?.dispose();
      expected.dispose();
      seed.dispose();
    }
  });
}

void _registerNativeHashVectorTests() {
  test('all native hashes match independent abc vectors and stream splits', () {
    const vectors = <CryptoNativeHashAlgorithm, String>{
      CryptoNativeHashAlgorithm.md5: '900150983cd24fb0d6963f7d28e17f72',
      CryptoNativeHashAlgorithm.sha1:
          'a9993e364706816aba3e25717850c26c9cd0d89d',
      CryptoNativeHashAlgorithm.sha256:
          'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      CryptoNativeHashAlgorithm.sha384:
          'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed'
          '8086072ba1e7cc2358baeca134c825a7',
      CryptoNativeHashAlgorithm.sha512:
          'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a'
          '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
      CryptoNativeHashAlgorithm.sha3_256:
          '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532',
      CryptoNativeHashAlgorithm.sha3_512:
          'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e'
          '10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0',
      CryptoNativeHashAlgorithm.blake2b256:
          'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319',
      CryptoNativeHashAlgorithm.blake2b512:
          'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d'
          '17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923',
      CryptoNativeHashAlgorithm.whirlpool:
          '4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c'
          '7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5',
      CryptoNativeHashAlgorithm.sm3:
          '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0',
    };
    for (final entry in vectors.entries) {
      final oneShot = CryptoNative.hash(
        algorithm: entry.key,
        input: Uint8List.fromList('abc'.codeUnits),
      );
      expect(_hex(oneShot), entry.value, reason: entry.key.name);

      final session = CryptoNative.createHashSession(entry.key);
      session.update(Uint8List.fromList('a'.codeUnits));
      session.update(Uint8List.fromList('bc'.codeUnits));
      expect(_hex(session.finish()), entry.value, reason: entry.key.name);
      expect(
        () => session.update(Uint8List(1)),
        throwsA(
          isA<CryptoNativeException>().having(
            (error) => error.isInvalidHandle,
            'isInvalidHandle',
            isTrue,
          ),
        ),
      );
      session.dispose();
    }
  });
}

void _registerNativeAeadRoundTripTests() {
  test('all retained AEAD choices round-trip through native code', () {
    for (final algorithm in CryptoNativeAeadAlgorithm.values) {
      final key = Uint8List(algorithm.keyBytes)
        ..fillRange(0, algorithm.keyBytes, algorithm.id + 1);
      final nonce = Uint8List(algorithm.nonceBytes)
        ..fillRange(0, algorithm.nonceBytes, 0x42);
      final associatedData = Uint8List.fromList('native-aead-aad'.codeUnits);
      final plaintext = Uint8List.fromList(
        'native ${algorithm.name} plaintext'.codeUnits,
      );

      final ciphertext = CryptoNative.processAead(
        algorithm: algorithm,
        encrypt: true,
        key: key,
        nonce: nonce,
        associatedData: associatedData,
        input: plaintext,
      );
      final decrypted = CryptoNative.processAead(
        algorithm: algorithm,
        encrypt: false,
        key: key,
        nonce: nonce,
        associatedData: associatedData,
        input: ciphertext,
      );

      expect(decrypted, plaintext, reason: algorithm.name);
      ciphertext[0] ^= 1;
      expect(
        () => CryptoNative.processAead(
          algorithm: algorithm,
          encrypt: false,
          key: key,
          nonce: nonce,
          associatedData: associatedData,
          input: ciphertext,
        ),
        throwsA(
          isA<CryptoNativeException>().having(
            (error) => error.isAuthenticationFailure,
            'isAuthenticationFailure',
            isTrue,
          ),
        ),
        reason: algorithm.name,
      );
    }
  });
}

void _registerNativeFileSessionTest() {
  test('file cascade session owns keys and crosses FFI once per chunk', () {
    final credential = _testCredential('native file payload credential');
    CryptoNativeKeyHandle? rootKey;
    CryptoNativeKeyHandle? payloadKey;
    CryptoNativeFileSession? session;
    final plaintext = Uint8List.fromList('native cascade chunk'.codeUnits);
    try {
      final derived = CryptoNativeProtectedKey.deriveCryptoRootKey(
        credential: credential,
        keyFileBytes: Uint8List(0),
        salt: Uint8List.fromList('file-test-salt-16'.codeUnits),
        context: Uint8List.fromList('file-session-test'.codeUnits),
        memoryKib: 32,
        iterations: 2,
        parallelism: 1,
      );
      rootKey = derived.key;
      payloadKey = CryptoNativeProtectedKey.deriveHkdfSha256Key(
        key: rootKey,
        salt: Uint8List(0),
        info: Uint8List.fromList('file-payload-key'.codeUnits),
        outputLength: 32,
      );
      session = CryptoNative.createFileSession(
        payloadKeyMaterial: payloadKey,
        payloadKeyMaterialBits: 256,
        fileSalt: Uint8List(32)..fillRange(0, 32, 0x22),
        algorithmId: 'custom_cascade',
        stages: const <CryptoNativeAeadAlgorithm>[
          CryptoNativeAeadAlgorithm.aes256Gcm,
          CryptoNativeAeadAlgorithm.xchacha20Poly1305,
        ],
        nonceSeed: Uint8List(32)..fillRange(0, 32, 0x33),
        header: Uint8List.fromList('authenticated CVFILE01 header'.codeUnits),
      );
      final activeSession = session;
      final ciphertext = activeSession.processChunk(
        encrypt: true,
        chunkIndex: 2,
        chunkCount: 7,
        expectedPlainLength: plaintext.length,
        input: plaintext,
      );
      final restored = activeSession.processChunk(
        encrypt: false,
        chunkIndex: 2,
        chunkCount: 7,
        expectedPlainLength: plaintext.length,
        input: ciphertext,
      );
      expect(restored, plaintext);

      activeSession.updateTranscript(Uint8List.fromList('header'.codeUnits));
      activeSession.updateTranscript(
        Uint8List.fromList('ciphertext'.codeUnits),
      );
      expect(activeSession.finishTranscript(), hasLength(32));
      expect(
        () => activeSession.finishTranscript(),
        throwsA(isA<StateError>()),
      );

      ciphertext[0] ^= 1;
      expect(
        () => activeSession.processChunk(
          encrypt: false,
          chunkIndex: 2,
          chunkCount: 7,
          expectedPlainLength: plaintext.length,
          input: ciphertext,
        ),
        throwsA(
          isA<CryptoNativeException>().having(
            (error) => error.isAuthenticationFailure,
            'isAuthenticationFailure',
            isTrue,
          ),
        ),
      );
    } finally {
      session?.dispose();
      payloadKey?.dispose();
      rootKey?.dispose();
      credential.dispose();
    }
  });
}

String _hex(Uint8List bytes) =>
    bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();

CryptoNativeCredentialHandle _testCredential(String value) {
  final units = value.codeUnits;
  final input = calloc<Uint16>(units.length);
  final outputHandle = calloc<Uint64>();
  final outputProtection = calloc<Uint8>();
  try {
    input.asTypedList(units.length).setAll(0, units);
    final status = cvtCryptoProtectedSecretCreateUtf16(
      input,
      units.length,
      units.length,
      outputHandle,
      outputProtection,
    );
    expect(status, 0);
    return CryptoNative.adoptNativeCredentialHandle(outputHandle.value);
  } finally {
    input.asTypedList(units.length).fillRange(0, units.length, 0);
    calloc.free(input);
    calloc.free(outputHandle);
    calloc.free(outputProtection);
  }
}
