import 'dependencies.dart';

final class CryptoFileStreamTestContext {
  final ToolboxCryptoFileStreamService service =
      ToolboxCryptoFileStreamService();
  late Uint8List plain;
  late Uint8List envelope;
  late Uint8List secondEnvelope;
  late Uint8List paddingPlain;
  late Uint8List sizeClassEnvelope;
  late Uint8List powerOfTwoEnvelope;
  late Uint8List fixedTargetEnvelope;
  late Uint8List cascadePlain;
  late Uint8List fixedCascadeEnvelope;
  late Uint8List customCascadeEnvelope;
  late CryptoFileStreamTestEnvelopeLayout layout;

  Future<void> setUpAll() async {
    plain = Uint8List.fromList(
      List<int>.generate(
        (ToolboxCryptoFileStreamService.chunkBytes * 2) + 137,
        (index) => (index * 29 + 17) & 0xff,
      ),
    );
    envelope = await service.encryptBytesForTesting(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential(
        'stream-test-passphrase',
      ),
      fileName: 'large-test.bin',
      mediaType: 'application/octet-stream',
    );
    secondEnvelope = await service.encryptBytesForTesting(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential(
        'stream-test-passphrase',
      ),
      fileName: 'x',
    );
    paddingPlain = Uint8List.fromList(
      List<int>.generate(513, (index) => (index * 41 + 3) & 0xff),
    );
    sizeClassEnvelope = await service.encryptBytesForTesting(
      plainBytes: paddingPlain,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential(
        'size-class-passphrase',
      ),
      paddingPolicy: ToolboxCryptoFilePaddingPolicy.sizeClass,
    );
    powerOfTwoEnvelope = await service.encryptBytesForTesting(
      plainBytes: paddingPlain,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential(
        'power-of-two-passphrase',
      ),
      paddingPolicy: ToolboxCryptoFilePaddingPolicy.powerOfTwo,
    );
    fixedTargetEnvelope = await service.encryptBytesForTesting(
      plainBytes: paddingPlain,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential(
        'fixed-target-passphrase',
      ),
      paddingPolicy: ToolboxCryptoFilePaddingPolicy.fixedTarget,
      fixedTargetBytes: cryptoFileStreamTestFixedTargetBytes,
    );
    cascadePlain = Uint8List.fromList(
      List<int>.generate(337, (index) => (index * 53 + 11) & 0xff),
    );
    fixedCascadeEnvelope = await service.encryptBytesForTesting(
      plainBytes: cascadePlain,
      algorithm: ToolboxCryptoAlgorithm.aesSm4Gcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential(
        'fixed-cascade-passphrase',
      ),
      fileName: 'fixed-cascade.bin',
    );
    customCascadeEnvelope = await service.encryptBytesForTesting(
      plainBytes: cascadePlain,
      algorithm: ToolboxCryptoAlgorithm.customCascade,
      cascade: const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.sm4,
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.serpent,
      ],
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential(
        'custom-cascade-passphrase',
      ),
      fileName: 'custom-cascade.bin',
    );
    layout = cryptoFileStreamTestReadAesLayout(envelope, plain.length);
  }
}

final class CryptoFileStoreTestContext {
  late Directory directory;
  late Uint8List budgetPlain;
  late Uint8List budgetEnvelope;

  Future<void> setUpAll() async {
    budgetPlain = Uint8List.fromList(
      List<int>.generate(8192, (index) => (index * 29) & 0xff),
    );
    budgetEnvelope = await ToolboxCryptoFileStreamService()
        .encryptBytesForTesting(
          plainBytes: budgetPlain,
          algorithm: ToolboxCryptoAlgorithm.aesGcm,
          strength: ToolboxCryptoStrength.standard,
          credential: createAutoDisposedNativeTestCredential(
            'budget-transaction-passphrase',
          ),
        );
  }

  Future<void> setUp() async {
    directory = await Directory.systemTemp.createTemp(
      'cipher_vault_stream_store_',
    );
  }

  Future<void> tearDown() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  }
}

Matcher cryptoFileStreamTestTimeBudgetExceeded() {
  return isA<ToolboxCryptoResourceException>().having(
    (error) => error.code,
    'code',
    ToolboxCryptoResourceError.operationTimeBudgetExceeded,
  );
}

const List<int> cryptoFileStreamTestMagicBytes = <int>[
  0x43,
  0x56,
  0x46,
  0x49,
  0x4c,
  0x45,
  0x30,
  0x31,
];
const int cryptoFileStreamTestFormatVersionOffset = 8;
const int cryptoFileStreamTestKdfProfileOffset = 9;
const int cryptoFileStreamTestStandardKdfProfile = 0x01;
const int cryptoFileStreamTestStrongKdfProfile = 0x02;
const int cryptoFileStreamTestExtremeKdfProfile = 0x03;
const int cryptoFileStreamTestManifestCipherOffset = 8 + 1 + 1 + 4 + 32 + 12;
const int cryptoFileStreamTestManifestCipherBytes = 4112;
const int cryptoFileStreamTestFixedHeaderBytes = 4170;
const int cryptoFileStreamTestAeadTagBytes = 16;
const int cryptoFileStreamTestCipherChunkBytes =
    ToolboxCryptoFileStreamService.chunkBytes +
    cryptoFileStreamTestAeadTagBytes;
const int cryptoFileStreamTestTranscriptMacBytes =
    ToolboxCryptoFileStreamService.transcriptMacBytes;
const int cryptoFileStreamTestOneMiB = 1024 * 1024;
const int cryptoFileStreamTestPowerOfTwoTargetBytes = 512 * 1024;
const int cryptoFileStreamTestFixedTargetBytes = 600000;

int cryptoFileStreamTestCompactEnvelopeLength(int plainLength) {
  final chunkCount =
      (plainLength ~/ ToolboxCryptoFileStreamService.chunkBytes) + 1;
  return cryptoFileStreamTestFixedHeaderBytes +
      (chunkCount * cryptoFileStreamTestCipherChunkBytes) +
      cryptoFileStreamTestTranscriptMacBytes;
}

int cryptoFileStreamTestCompactEnvelopeLengthForStages(
  int plainLength,
  int stageCount,
) {
  final chunkCount =
      (plainLength ~/ ToolboxCryptoFileStreamService.chunkBytes) + 1;
  final cipherChunkBytes =
      ToolboxCryptoFileStreamService.chunkBytes +
      (stageCount * cryptoFileStreamTestAeadTagBytes);
  return cryptoFileStreamTestFixedHeaderBytes +
      (chunkCount * cipherChunkBytes) +
      cryptoFileStreamTestTranscriptMacBytes;
}

Map<String, Object?> cryptoFileStreamTestValidManifestMap() {
  return <String, Object?>{
    'format': 'cipher_vault_file_manifest_v1',
    'version': ToolboxCryptoFileStreamService.formatVersion,
    'algorithm': 'aes_gcm',
    'keyBits': 256,
    'derivedKeyBits': 256,
    'chunkSize': ToolboxCryptoFileStreamService.chunkBytes,
    'chunkCount': 1,
    'plainBytes': 1,
    'stages': <Object?>[
      <String, Object?>{'id': 'aes_gcm', 'keyBits': 256},
    ],
    'nonceSeed': base64Encode(Uint8List(32)),
    'fileName': null,
    'mediaType': null,
    'padding': <String, Object?>{
      'policy': 'compact',
      'coverChunks': 0,
      'lastChunkPlainBytes': ToolboxCryptoFileStreamService.chunkBytes,
      'targetBytes': cryptoFileStreamTestCompactEnvelopeLength(1),
    },
  };
}

Map<String, Object?> cryptoFileStreamTestValidCascadeManifestMap({
  required ToolboxCryptoAlgorithm algorithm,
  required List<({String id, int keyBits})> stages,
}) {
  return <String, Object?>{
    'format': 'cipher_vault_file_manifest_v1',
    'version': ToolboxCryptoFileStreamService.formatVersion,
    'algorithm': algorithm.id,
    'keyBits': 256,
    'derivedKeyBits': 256,
    'chunkSize': ToolboxCryptoFileStreamService.chunkBytes,
    'chunkCount': 1,
    'plainBytes': 1,
    'stages': <Object?>[
      for (final stage in stages)
        <String, Object?>{'id': stage.id, 'keyBits': stage.keyBits},
    ],
    'nonceSeed': base64Encode(Uint8List(32)),
    'fileName': null,
    'mediaType': null,
    'padding': <String, Object?>{
      'policy': 'compact',
      'coverChunks': 0,
      'lastChunkPlainBytes': ToolboxCryptoFileStreamService.chunkBytes,
      'targetBytes': cryptoFileStreamTestCompactEnvelopeLengthForStages(
        1,
        stages.length,
      ),
    },
  };
}

Stream<List<int>> cryptoFileStreamTestSplit(
  Uint8List bytes,
  int chunkBytes,
) async* {
  var offset = 0;
  while (offset < bytes.length) {
    final end = (offset + chunkBytes).clamp(0, bytes.length);
    yield Uint8List.fromList(bytes.sublist(offset, end));
    offset = end;
  }
}

class CryptoFileStreamTestEnvelopeLayout {
  const CryptoFileStreamTestEnvelopeLayout({
    required this.kdfProfileOffset,
    required this.kdfProfileLength,
    required this.manifestCipherOffset,
    required this.manifestCipherLength,
    required this.headerLength,
    required this.cipherChunkLength,
    required this.transcriptMacLength,
  });

  final int kdfProfileOffset;
  final int kdfProfileLength;
  final int manifestCipherOffset;
  final int manifestCipherLength;
  final int headerLength;
  final int cipherChunkLength;
  final int transcriptMacLength;
}

CryptoFileStreamTestEnvelopeLayout cryptoFileStreamTestReadAesLayout(
  Uint8List envelope,
  int plainLength,
) {
  final chunkCount =
      (plainLength ~/ ToolboxCryptoFileStreamService.chunkBytes) + 1;
  expect(
    envelope,
    hasLength(cryptoFileStreamTestCompactEnvelopeLength(plainLength)),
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
    envelope[cryptoFileStreamTestKdfProfileOffset],
    cryptoFileStreamTestStandardKdfProfile,
  );
  expect(
    envelope.length -
        cryptoFileStreamTestFixedHeaderBytes -
        cryptoFileStreamTestTranscriptMacBytes,
    chunkCount * cryptoFileStreamTestCipherChunkBytes,
  );
  return const CryptoFileStreamTestEnvelopeLayout(
    kdfProfileOffset: cryptoFileStreamTestKdfProfileOffset,
    kdfProfileLength: 1,
    manifestCipherOffset: cryptoFileStreamTestManifestCipherOffset,
    manifestCipherLength: cryptoFileStreamTestManifestCipherBytes,
    headerLength: cryptoFileStreamTestFixedHeaderBytes,
    cipherChunkLength: cryptoFileStreamTestCipherChunkBytes,
    transcriptMacLength: cryptoFileStreamTestTranscriptMacBytes,
  );
}

Future<List<FileSystemEntity>> cryptoFileStreamTestPendingFiles(
  Directory directory,
) async {
  return directory
      .list()
      .where((entity) => entity.path.contains('.pending.'))
      .toList();
}

const String cryptoFileStreamTestHostileSecretPath =
    r'C:\private\event-secret.bin';

enum CryptoFileStreamTestHostileListAccess { length, element }

class CryptoFileStreamTestHostileByteList extends ListBase<int> {
  CryptoFileStreamTestHostileByteList(
    this.failurePoint, {
    this.spoofCryptoException = false,
  });

  final CryptoFileStreamTestHostileListAccess failurePoint;
  final bool spoofCryptoException;
  final Uint8List _bytes = Uint8List.fromList(<int>[0x43]);

  Never _throwAccessFailure() {
    if (spoofCryptoException) {
      throw ToolboxCryptoException(
        'hostile list access exposed $cryptoFileStreamTestHostileSecretPath',
      );
    }
    throw FileSystemException(
      'hostile list access exposed a secret path',
      cryptoFileStreamTestHostileSecretPath,
    );
  }

  @override
  int get length {
    if (failurePoint == CryptoFileStreamTestHostileListAccess.length) {
      _throwAccessFailure();
    }
    return _bytes.length;
  }

  @override
  set length(int value) => throw UnsupportedError('immutable hostile list');

  @override
  int operator [](int index) {
    if (failurePoint == CryptoFileStreamTestHostileListAccess.element) {
      _throwAccessFailure();
    }
    return _bytes[index];
  }

  @override
  void operator []=(int index, int value) {
    throw UnsupportedError('immutable hostile list');
  }
}

Future<Object> cryptoFileStreamTestCaptureFailure(
  Future<void> Function() action,
) async {
  try {
    await action();
  } on Object catch (error) {
    return error;
  }
  throw StateError('Expected the operation to fail.');
}
