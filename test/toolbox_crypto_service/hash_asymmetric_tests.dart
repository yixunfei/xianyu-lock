import 'package:asn1lib/asn1lib.dart';
import 'package:pointycastle/export.dart' as pc;

import 'dependencies.dart';
import 'support.dart';

void registerCryptoServiceHashAsymmetricTests(ToolboxCryptoService service) {
  _registerHashesBytesWithSelectableAlgorithms(service);
  _registerSupportsCustomCascadeWith256BitStageMaterial(service);
  _registerRejectsOversizedDerivedStageMaterialForNewEncryption(service);
  _registerSupportsManagedMlDsaAndECDSAIntegrityChecks(service);
  _registerHashesWithWhirlpoolAndGeneratesRandomKeyFiles(service);
  _registerHashesCommonMD5SHAAndSM3KnownVectors(service);
  _registerUsesMlDsaKeysForSigningOnly(service);
  _registerRejectsAsymmetricFingerprintAndKeyStrengthMismatches(service);
  _registerGeneratesECCP256KeysForSigningAndEncryption(service);
  _registerGeneratesSM2KeysSignsWithSM3AndEncryptsC1C3C2(service);
  _registerEmitsLowSP256SignaturesAndRejectsMalleableEncodings(service);
  _registerVerifiesAnExternalPythonCryptographyP256Vector(service);
  _registerSupportsConfiguredStandardEcCurves(service);
  _registerExposesOnlyAuthenticatedEncryptionAlgorithmsAndStages(service);
}

void _registerHashesBytesWithSelectableAlgorithms(
  ToolboxCryptoService service,
) {
  test('hashes bytes with selectable algorithms', () {
    final sha = service.hashBytes(
      bytes: Uint8List.fromList(utf8.encode('abc')),
      algorithm: ToolboxCryptoHashAlgorithm.sha256,
    );
    final blake = service.hashBytes(
      bytes: Uint8List.fromList(utf8.encode('abc')),
      algorithm: ToolboxCryptoHashAlgorithm.blake2b256,
    );

    expect(
      sha.hex,
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    expect(blake.hex.length, 64);
  });
}

void _registerSupportsCustomCascadeWith256BitStageMaterial(
  ToolboxCryptoService service,
) {
  test('supports custom cascade with 256-bit stage material', () {
    final plain = Uint8List.fromList(
      List<int>.generate(333, (index) => (index * 31) & 255),
    );
    final encrypted = service.encryptBytes(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.customCascade,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential('custom-key-secure'),
      cascade: const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.twofish,
        ToolboxCryptoCascadeCipher.camellia,
      ],
      keyBits: ToolboxCryptoKeyBits.bits256,
      macAlgorithm: ToolboxCryptoMacAlgorithm.whirlpool,
    );

    cryptoServiceTestExpectOpaqueV1Envelope(
      encrypted.envelopeBytes,
      hiddenText: const <String>[
        'keyBits',
        'whirlpool',
        'stages',
        'twofish_gcm',
      ],
    );

    final decrypted = service.decryptBytes(
      envelopeBytes: encrypted.envelopeBytes,
      credential: createAutoDisposedNativeTestCredential('custom-key-secure'),
    );
    expect(decrypted.plainBytes, plain);
    expect(decrypted.algorithm, ToolboxCryptoAlgorithm.customCascade);
  });
}

void _registerRejectsOversizedDerivedStageMaterialForNewEncryption(
  ToolboxCryptoService service,
) {
  test('rejects oversized derived stage material for new encryption', () {
    for (final keyBits in <ToolboxCryptoKeyBits>[
      ToolboxCryptoKeyBits.bits512,
      ToolboxCryptoKeyBits.bits1024,
      ToolboxCryptoKeyBits.bits2048,
      ToolboxCryptoKeyBits.bits4096,
    ]) {
      expect(
        () => service.encryptBytes(
          plainBytes: Uint8List.fromList(<int>[1, 2, 3, 4]),
          algorithm: ToolboxCryptoAlgorithm.aesGcm,
          strength: ToolboxCryptoStrength.standard,
          credential: createAutoDisposedNativeTestCredential(
            'wide-key-material-${keyBits.id}',
          ),
          keyBits: keyBits,
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
      expect(
        () => service.estimateEnvelopeSize(
          plainBytes: 4,
          algorithm: ToolboxCryptoAlgorithm.aesGcm,
          strength: ToolboxCryptoStrength.standard,
          keyBits: keyBits,
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
    }
  });
}

void _registerSupportsManagedMlDsaAndECDSAIntegrityChecks(
  ToolboxCryptoService service,
) {
  test('supports managed ML-DSA-65 and ECDSA integrity checks', () {
    for (final mode in <ToolboxCryptoSignatureMode>[
      ToolboxCryptoSignatureMode.mlDsa65,
      ToolboxCryptoSignatureMode.ecdsaSha256,
    ]) {
      final algorithm = mode == ToolboxCryptoSignatureMode.mlDsa65
          ? ToolboxCryptoAsymmetricAlgorithm.mlDsa65
          : ToolboxCryptoAsymmetricAlgorithm.ec;
      final keyPair = NativeAsymmetricKeyTestFixture.generate(
        algorithm: algorithm,
      );
      addTearDown(keyPair.dispose);
      final encrypted = service.encryptBytes(
        plainBytes: Uint8List.fromList(utf8.encode('signed payload')),
        algorithm: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential(
          'package-signing-key',
        ),
        signatureMode: mode,
        signingPrivateKey: keyPair.key,
      );
      cryptoServiceTestExpectOpaqueV1Envelope(
        encrypted.envelopeBytes,
        hiddenText: <String>['signatureMode', mode.id, 'signaturePublic'],
      );
      final decrypted = service.decryptBytes(
        envelopeBytes: encrypted.envelopeBytes,
        credential: createAutoDisposedNativeTestCredential(
          'package-signing-key',
        ),
        verificationPublicKeyText: keyPair.publicKeyText,
      );
      expect(utf8.decode(decrypted.plainBytes), 'signed payload');
      decrypted.plainBytes.fillRange(0, decrypted.plainBytes.length, 0);
      encrypted.envelopeBytes.fillRange(0, encrypted.envelopeBytes.length, 0);
      encrypted.cipherBytes.fillRange(0, encrypted.cipherBytes.length, 0);
    }
  });
}

void _registerHashesWithWhirlpoolAndGeneratesRandomKeyFiles(
  ToolboxCryptoService service,
) {
  test('hashes with Whirlpool and generates random key files', () {
    final whirlpool = service.hashBytes(
      bytes: Uint8List.fromList(utf8.encode('abc')),
      algorithm: ToolboxCryptoHashAlgorithm.whirlpool,
    );
    final keyFile = service.generateKeyFile(length: 64);

    expect(whirlpool.hex.length, 128);
    expect(keyFile.bytes.length, 64);
    expect(keyFile.sha256.length, 64);
  });
}

void _registerHashesCommonMD5SHAAndSM3KnownVectors(
  ToolboxCryptoService service,
) {
  test('hashes common MD5, SHA, and SM3 known vectors', () {
    final bytes = Uint8List.fromList(utf8.encode('abc'));

    expect(
      service
          .hashBytes(bytes: bytes, algorithm: ToolboxCryptoHashAlgorithm.md5)
          .hex,
      '900150983cd24fb0d6963f7d28e17f72',
    );
    expect(
      service
          .hashBytes(bytes: bytes, algorithm: ToolboxCryptoHashAlgorithm.sha1)
          .hex,
      'a9993e364706816aba3e25717850c26c9cd0d89d',
    );
    expect(
      service
          .hashBytes(bytes: bytes, algorithm: ToolboxCryptoHashAlgorithm.sha256)
          .hex,
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    expect(
      service
          .hashBytes(bytes: bytes, algorithm: ToolboxCryptoHashAlgorithm.sm3)
          .hex,
      '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0',
    );
  });
}

void _registerUsesMlDsaKeysForSigningOnly(ToolboxCryptoService service) {
  test('ML-DSA-65 signs, verifies, and rejects encryption', () {
    final keyPair = NativeAsymmetricKeyTestFixture.generate(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.mlDsa65,
    );
    addTearDown(keyPair.dispose);
    final message = Uint8List.fromList(utf8.encode('ML-DSA message'));
    final tampered = Uint8List.fromList(utf8.encode('ML-DSA message!'));

    final signature = service.signBytesWithNativeKey(
      bytes: message,
      key: keyPair.key,
    );
    final secondSignature = service.signBytesWithNativeKey(
      bytes: message,
      key: keyPair.key,
    );
    expect(keyPair.publicKeyText, startsWith('-----BEGIN PUBLIC KEY-----'));
    expect(signature.algorithm, ToolboxCryptoAsymmetricAlgorithm.mlDsa65);
    expect(signature.publicKeyFingerprint, keyPair.publicKeyFingerprint);
    final signatureDocument = cryptoServiceTestJsonMapFromText(
      signature.signatureText,
    );
    expect(signatureDocument['format'], 'cipher_vault_managed_signature_v1');
    expect(signatureDocument['suite'], 'ML-DSA-65');
    expect(secondSignature.signatureText, isNot(signature.signatureText));
    expect(
      service
          .verifyBytes(
            bytes: message,
            publicKeyText: keyPair.publicKeyText,
            signatureText: signature.signatureText,
          )
          .isValid,
      isTrue,
    );
    expect(
      service
          .verifyBytes(
            bytes: tampered,
            publicKeyText: keyPair.publicKeyText,
            signatureText: signature.signatureText,
          )
          .isValid,
      isFalse,
    );

    expect(
      () => service.encryptBytesWithPublicKey(
        plainBytes: message,
        publicKeyText: keyPair.publicKeyText,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    message.fillRange(0, message.length, 0);
    tampered.fillRange(0, tampered.length, 0);
  });
}

void _registerRejectsAsymmetricFingerprintAndKeyStrengthMismatches(
  ToolboxCryptoService service,
) {
  test('rejects asymmetric fingerprint mismatches', () {
    final firstKeyPair = NativeAsymmetricKeyTestFixture.generate(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
    );
    final secondKeyPair = NativeAsymmetricKeyTestFixture.generate(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
    );
    addTearDown(firstKeyPair.dispose);
    addTearDown(secondKeyPair.dispose);
    final message = Uint8List.fromList(utf8.encode('bound message'));
    final signature = service.signBytesWithNativeKey(
      bytes: message,
      key: firstKeyPair.key,
    );

    expect(
      service
          .verifyBytes(
            bytes: message,
            publicKeyText: secondKeyPair.publicKeyText,
            signatureText: signature.signatureText,
          )
          .isValid,
      isFalse,
    );

    final cipher = service.encryptBytesWithPublicKey(
      plainBytes: message,
      publicKeyText: firstKeyPair.publicKeyText,
    );
    expect(
      () => service.decryptBytesWithNativeKey(
        cipherText: cipher.cipherText,
        key: secondKeyPair.key,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );

    message.fillRange(0, message.length, 0);
  });
}

void _registerGeneratesECCP256KeysForSigningAndEncryption(
  ToolboxCryptoService service,
) {
  test('generates ECC P-256 keys for signing and hybrid encryption', () {
    final keyPair = NativeAsymmetricKeyTestFixture.generate(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      curve: ToolboxCryptoEcCurve.p256,
    );
    addTearDown(keyPair.dispose);
    final message = Uint8List.fromList(utf8.encode('ecc message'));

    final signature = service.signBytesWithNativeKey(
      bytes: message,
      key: keyPair.key,
    );
    expect(signature.algorithm, ToolboxCryptoAsymmetricAlgorithm.ec);
    expect(
      service
          .verifyBytes(
            bytes: message,
            publicKeyText: keyPair.publicKeyText,
            signatureText: signature.signatureText,
          )
          .isValid,
      isTrue,
    );
    expect(
      service
          .verifyBytes(
            bytes: Uint8List.fromList(utf8.encode('ecc message!')),
            publicKeyText: keyPair.publicKeyText,
            signatureText: signature.signatureText,
          )
          .isValid,
      isFalse,
    );
    final encrypted = service.encryptBytesWithPublicKey(
      plainBytes: message,
      publicKeyText: keyPair.publicKeyText,
    );
    final cipherDocument = cryptoServiceTestJsonMapFromText(
      encrypted.cipherText,
    );
    expect(cipherDocument['suite'], 'ECDH-ES+HKDF-SHA256');
    expect(cipherDocument['contentCipher'], 'AES-256-GCM');
    final decrypted = service.decryptBytesWithNativeKey(
      cipherText: encrypted.cipherText,
      key: keyPair.key,
    );
    expect(decrypted, message);
    decrypted.fillRange(0, decrypted.length, 0);
    message.fillRange(0, message.length, 0);
  });
}

void _registerGeneratesSM2KeysSignsWithSM3AndEncryptsC1C3C2(
  ToolboxCryptoService service,
) {
  test('generates SM2 keys, signs with SM3, and encrypts C1C3C2', () {
    final keyPair = NativeAsymmetricKeyTestFixture.generate(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.sm2,
    );
    addTearDown(keyPair.dispose);
    final message = Uint8List.fromList(
      List<int>.generate(1024, (index) => (index * 29) & 0xff),
    );

    final signed = service.signBytesWithNativeKey(
      bytes: message,
      key: keyPair.key,
    );
    expect(signed.algorithm, ToolboxCryptoAsymmetricAlgorithm.sm2);
    final signatureDocument = cryptoServiceTestJsonMapFromText(
      signed.signatureText,
    );
    expect(signatureDocument['suite'], 'SM2SM3');
    expect(
      service
          .verifyBytes(
            bytes: message,
            publicKeyText: keyPair.publicKeyText,
            signatureText: signed.signatureText,
          )
          .isValid,
      isTrue,
    );

    final encrypted = service.encryptBytesWithPublicKey(
      plainBytes: message,
      publicKeyText: keyPair.publicKeyText,
    );
    expect(encrypted.algorithm, ToolboxCryptoAsymmetricAlgorithm.sm2);
    final cipherDocument = cryptoServiceTestJsonMapFromText(
      encrypted.cipherText,
    );
    expect(cipherDocument['suite'], 'SM2-C1C3C2-SM3');
    expect(cipherDocument['contentCipher'], 'SM4-128-GCM');
    expect(
      service.decryptBytesWithNativeKey(
        cipherText: encrypted.cipherText,
        key: keyPair.key,
      ),
      message,
    );

    final cipherBytes = base64Decode(cipherDocument['ciphertext']! as String);
    cipherBytes[0] ^= 1;
    cipherDocument['ciphertext'] = base64Encode(cipherBytes);
    expect(
      () => service.decryptBytesWithNativeKey(
        cipherText: jsonEncode(cipherDocument),
        key: keyPair.key,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerEmitsLowSP256SignaturesAndRejectsMalleableEncodings(
  ToolboxCryptoService service,
) {
  test('emits low-S P-256 signatures and rejects malleable encodings', () {
    final keyPair = NativeAsymmetricKeyTestFixture.generate(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      curve: ToolboxCryptoEcCurve.p256,
    );
    addTearDown(keyPair.dispose);
    final message = Uint8List.fromList(utf8.encode('canonical ecc message'));
    final signed = service.signBytesWithNativeKey(
      bytes: message,
      key: keyPair.key,
    );
    final signatureDocument = cryptoServiceTestJsonMapFromText(
      signed.signatureText,
    );
    expect(signatureDocument['suite'], 'ES256');
    final signatureBytes = Uint8List.fromList(
      base64Decode(signatureDocument['signature']! as String),
    );
    final signature = ASN1Parser(signatureBytes).nextObject() as ASN1Sequence;
    final r = (signature.elements[0] as ASN1Integer).valueAsBigInteger;
    final s = (signature.elements[1] as ASN1Integer).valueAsBigInteger;
    final order = pc.ECDomainParameters('secp256r1').n;

    expect(r > BigInt.zero && r < order, isTrue);
    expect(s >= BigInt.one && s <= (order >> 1), isTrue);

    final highS = order - s;
    final highSignature = ASN1Sequence()
      ..add(ASN1Integer(r))
      ..add(ASN1Integer(highS));
    signatureDocument['signature'] = base64Encode(highSignature.encodedBytes);
    expect(
      service
          .verifyBytes(
            bytes: message,
            publicKeyText: keyPair.publicKeyText,
            signatureText: jsonEncode(signatureDocument),
          )
          .isValid,
      isFalse,
    );

    signatureDocument['signature'] = base64Encode(<int>[...signatureBytes, 0]);
    expect(
      service
          .verifyBytes(
            bytes: message,
            publicKeyText: keyPair.publicKeyText,
            signatureText: jsonEncode(signatureDocument),
          )
          .isValid,
      isFalse,
    );
    signatureBytes.fillRange(0, signatureBytes.length, 0);
    message.fillRange(0, message.length, 0);
  });
}

void _registerVerifiesAnExternalPythonCryptographyP256Vector(
  ToolboxCryptoService service,
) {
  test('verifies an external Python cryptography P-256 vector', () {
    const message = 'cipher-vault-cross-library-low-s-vector-v1';
    const publicKeyText =
        '-----BEGIN PUBLIC KEY-----\n'
        'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEILGe3zIqrBl/Xeu0eieNMwk2q57j\n'
        'FrNCe8AU7AXhd1TAqj1wxTwJkh5+2VhNahBhhWpvvuEIvCUy1+8o2AsB4A==\n'
        '-----END PUBLIC KEY-----\n';
    const fingerprint =
        '7c42e85791b2b7b471b96bbcf5d976193366ec93b82451ffcb2cb25d169aee43';
    final signatureText = jsonEncode(<String, Object?>{
      'format': 'cipher_vault_asymmetric_signature_v1',
      'version': 1,
      'algorithm': 'ec',
      'suite': 'ES256',
      'publicKeyFingerprint': fingerprint,
      'signature':
          'MEUCIQDD4Ch4RH+mk6GdhaMJPi1l4OT1onO9ELVe9gJSSSkqsAIg'
          'TPGO5W8s9A6Iz8l2mwC60d2NhlQ01hBcvbtfDAQ0D9Y=',
    });

    expect(
      service
          .verifyBytes(
            bytes: Uint8List.fromList(utf8.encode(message)),
            publicKeyText: publicKeyText,
            signatureText: signatureText,
          )
          .isValid,
      isTrue,
    );
  });
}

void _registerSupportsConfiguredStandardEcCurves(ToolboxCryptoService service) {
  test('supports P-256, P-384, and P-521 standard EC keys', () {
    final message = Uint8List.fromList(utf8.encode('standard curve coverage'));
    for (final curve in <ToolboxCryptoEcCurve>[
      ToolboxCryptoEcCurve.p256,
      ToolboxCryptoEcCurve.p384,
      ToolboxCryptoEcCurve.p521,
    ]) {
      final keyPair = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        curve: curve,
      );
      addTearDown(keyPair.dispose);
      final keyInfo = service.inspectAsymmetricKey(keyPair.publicKeyText);
      expect(keyInfo.algorithm, ToolboxCryptoAsymmetricAlgorithm.ec);
      expect(keyInfo.curve, curve);

      final signature = service.signBytesWithNativeKey(
        bytes: message,
        key: keyPair.key,
      );
      final signatureDocument = cryptoServiceTestJsonMapFromText(
        signature.signatureText,
      );
      final expectedSuite = switch (curve) {
        ToolboxCryptoEcCurve.p256 => 'ES256',
        ToolboxCryptoEcCurve.p384 => 'ES384',
        ToolboxCryptoEcCurve.p521 => 'ES512',
        ToolboxCryptoEcCurve.sm2p256v1 => throw StateError('Not an EC suite.'),
      };
      expect(signatureDocument['suite'], expectedSuite);
      expect(
        service
            .verifyBytes(
              bytes: message,
              publicKeyText: keyPair.publicKeyText,
              signatureText: signature.signatureText,
            )
            .isValid,
        isTrue,
      );

      final encrypted = service.encryptBytesWithPublicKey(
        plainBytes: message,
        publicKeyText: keyPair.publicKeyText,
      );
      final decrypted = service.decryptBytesWithNativeKey(
        cipherText: encrypted.cipherText,
        key: keyPair.key,
      );
      expect(decrypted, message);
      decrypted.fillRange(0, decrypted.length, 0);
    }
    message.fillRange(0, message.length, 0);
  });
}

void _registerExposesOnlyAuthenticatedEncryptionAlgorithmsAndStages(
  ToolboxCryptoService service,
) {
  test('exposes only authenticated encryption algorithms and stages', () {
    for (final algorithm in ToolboxCryptoAlgorithm.values) {
      expect(algorithm.isAuthenticatedEncryption, isTrue);
      expect(algorithm.requiresSecret, isTrue);
      expect(
        algorithm.id,
        isNot(
          anyOf(
            'none',
            'sha256_stream',
            'rc4_legacy',
            'sha256_rsa_signature',
            'ecdsa_signature',
            'whirlpool_digest',
          ),
        ),
      );
    }
    for (final cipher in ToolboxCryptoCascadeCipher.values) {
      expect(cipher.id, isNot(anyOf('none', 'sha256_stream', 'rc4_legacy')));
    }
  });
}
