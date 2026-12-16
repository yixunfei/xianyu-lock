@Tags(<String>['slow'])
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/iso_bmff_file_parser.dart';

import '../../toolbox_steganography_service/support.dart';
import '../../support/native_credential_test_support.dart';

late Directory tempDirectory;
late ToolboxSteganographyService service;

void main() {
  setUpAll(() {
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
  });

  setUp(() async {
    tempDirectory = await Directory.systemTemp.createTemp(
      'cipher-vault-file-dense-',
    );
    service = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
    );
  });

  tearDown(() async {
    await tempDirectory.delete(recursive: true);
  });

  test(
    'automatically uses existing free padding for stealth files',
    _automaticallyUsesExistingFreePadding,
  );
  test(
    'streams a single layer and sanitizes back to the source',
    _streamsSingleLayerAndSanitizes,
  );
  test(
    'keeps cover and hidden file slots independently authenticated',
    _keepsDualSlotsIndependentlyAuthenticated,
  );
  test(
    'rejects migrated and truncated dense files before reveal',
    _rejectsMigratedAndTruncatedFiles,
  );
  test('parses a sparse carrier close to the 8 GiB ceiling', _parsesSparseFile);
  test(
    'rejects a source above the 8 GiB ceiling without reading its body',
    _rejectsOversizedSource,
  );
  test(
    'fails closed when top-level box count exceeds the parser budget',
    _rejectsExcessiveTopLevelBoxes,
  );
  test(
    'rejects dense output that would cross the 8 GiB ceiling',
    _rejectsDenseOutputAboveLimit,
  );
}

Future<void> _automaticallyUsesExistingFreePadding() async {
  final sourceBytes = steganographyTestMakeMp4Carrier(
    majorBrand: 'mp42',
    handlerTypes: const <String>['vide'],
    freePaddingBytes: 64000,
  );
  final source = await _writeFile(
    tempDirectory,
    'stealth-source.mp4',
    sourceBytes,
  );
  final outputPath =
      '${tempDirectory.path}${Platform.pathSeparator}stealth-output.mp4';
  final sanitizedPath =
      '${tempDirectory.path}${Platform.pathSeparator}stealth-clean.mp4';
  final credential = createAutoDisposedNativeTestCredential('file-stealth');
  final payload = service.prepareTextPayload(
    text: 'bounded streaming stealth payload',
    encryption: ToolboxCryptoAlgorithm.aesGcm,
    credential: credential,
  );
  final locator = service.deriveWriteLocator(
    mediaKind: ToolboxSteganographyMediaKind.video,
    credential: credential,
    locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    locatorStrength: ToolboxSteganographyLocatorStrength.standard,
    carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
  );
  try {
    final capacity = await service.checkIsoBmffFileCapacity(
      sourcePath: source.path,
      mediaKind: ToolboxSteganographyMediaKind.video,
      coverRequiredBytes: payload.blockBytes.length,
    );
    expect(
      capacity.embeddingChannel,
      ToolboxSteganographyEmbeddingChannel.stealth,
    );
    expect(capacity.requiresCapacityModeConfirmation, isFalse);
    expect(capacity.estimatedOutputBytes, sourceBytes.length);

    final embedded = await service.embedPreparedSingleInIsoBmffFile(
      sourcePath: source.path,
      targetPath: outputPath,
      mediaKind: ToolboxSteganographyMediaKind.video,
      payload: payload,
      locator: locator,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      allowCarrierOverwrite: true,
      capacityModeConfirmed: false,
      expectedSourceFingerprint: capacity.sourceFingerprint,
      expectedEmbeddingChannel: capacity.embeddingChannel,
    );
    expect(
      embedded.embeddingChannel,
      ToolboxSteganographyEmbeddingChannel.stealth,
    );
    expect(embedded.outputBytes, sourceBytes.length);
    final embeddedPath = embedded.outputPath;

    final plan = await service.inspectIsoBmffFileRevealLocator(
      sourcePath: embeddedPath,
      mediaKind: ToolboxSteganographyMediaKind.video,
    );
    await _expectFileTextReveal(
      sourcePath: embeddedPath,
      plan: plan,
      credential: credential,
      expectedText: 'bounded streaming stealth payload',
    );

    final sanitized = await service.stripPreparedIsoBmffFileWithLocator(
      sourcePath: embeddedPath,
      targetPath: sanitizedPath,
      mediaKind: ToolboxSteganographyMediaKind.video,
      plan: plan,
      locator: locator,
    );
    expect(sanitized.removed, isTrue);
    expect(sanitized.outputBytes, sourceBytes.length);
    expect(await File(sanitizedPath).length(), sourceBytes.length);
    await _expectNoFilePayload(
      sourcePath: sanitizedPath,
      credential: credential,
    );
  } finally {
    locator.wipe();
    payload.wipe();
  }
}

Future<void> _streamsSingleLayerAndSanitizes() async {
  final sourceBytes = steganographyTestMakeMp4Carrier(
    majorBrand: 'mp42',
    handlerTypes: const <String>['vide'],
  );
  final source = await _writeFile(tempDirectory, 'source.mp4', sourceBytes);
  final outputPath = '${tempDirectory.path}${Platform.pathSeparator}output.mp4';
  final sanitizedPath =
      '${tempDirectory.path}${Platform.pathSeparator}sanitized.mp4';
  final credential = createAutoDisposedNativeTestCredential('single-file');
  final payload = service.prepareTextPayload(
    text: 'streamed single payload',
    encryption: ToolboxCryptoAlgorithm.aesGcm,
    credential: credential,
  );
  final locator = service.deriveWriteLocator(
    mediaKind: ToolboxSteganographyMediaKind.video,
    credential: credential,
    locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    locatorStrength: ToolboxSteganographyLocatorStrength.standard,
    carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
  );
  try {
    final capacity = await service.checkIsoBmffFileCapacity(
      sourcePath: source.path,
      mediaKind: ToolboxSteganographyMediaKind.video,
      coverRequiredBytes: payload.blockBytes.length,
    );
    expect(
      capacity.embeddingChannel,
      ToolboxSteganographyEmbeddingChannel.capacity,
    );
    expect(capacity.requiresCapacityModeConfirmation, isTrue);

    final embedded = await service.embedPreparedSingleInIsoBmffFile(
      sourcePath: source.path,
      targetPath: outputPath,
      mediaKind: ToolboxSteganographyMediaKind.video,
      payload: payload,
      locator: locator,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      allowCarrierOverwrite: true,
      capacityModeConfirmed: true,
      expectedSourceFingerprint: capacity.sourceFingerprint,
      expectedEmbeddingChannel: capacity.embeddingChannel,
    );
    final embeddedPath = embedded.outputPath;
    expect(embeddedPath, isNot(outputPath));
    expect(embedded.outputBytes, greaterThan(sourceBytes.length));
    expect(await File(embeddedPath).length(), embedded.outputBytes);
    final outputBytes = await File(embeddedPath).readAsBytes();
    expect(outputBytes.sublist(0, sourceBytes.length), sourceBytes);
    expect(
      ascii.decode(
        outputBytes.sublist(sourceBytes.length + 4, sourceBytes.length + 8),
      ),
      'free',
    );

    final plan = await service.inspectIsoBmffFileRevealLocator(
      sourcePath: embeddedPath,
      mediaKind: ToolboxSteganographyMediaKind.video,
    );
    await _expectFileTextReveal(
      sourcePath: embeddedPath,
      plan: plan,
      credential: credential,
      expectedText: 'streamed single payload',
    );

    final sanitized = await service.stripPreparedIsoBmffFileWithLocator(
      sourcePath: embeddedPath,
      targetPath: sanitizedPath,
      mediaKind: ToolboxSteganographyMediaKind.video,
      plan: plan,
      locator: locator,
    );
    expect(sanitized.removed, isTrue);
    expect(sanitized.outputBytes, sourceBytes.length);
    expect(await File(sanitizedPath).readAsBytes(), sourceBytes);
  } finally {
    locator.wipe();
    payload.wipe();
  }
}

Future<void> _keepsDualSlotsIndependentlyAuthenticated() async {
  final sourceBytes = steganographyTestMakeMp4Carrier(
    majorBrand: 'isom',
    handlerTypes: const <String>['soun', 'vide'],
  );
  final source = await _writeFile(
    tempDirectory,
    'dual-source.mp4',
    sourceBytes,
  );
  final outputPath = '${tempDirectory.path}${Platform.pathSeparator}dual.mp4';
  final coverCredential = createAutoDisposedNativeTestCredential('cover-file');
  final hiddenCredential = createAutoDisposedNativeTestCredential(
    'hidden-file',
  );
  final coverPayload = service.prepareTextPayload(
    text: 'cover layer',
    encryption: ToolboxCryptoAlgorithm.aesGcm,
    credential: coverCredential,
  );
  final hiddenPayload = service.prepareTextPayload(
    text: 'hidden layer',
    encryption: ToolboxCryptoAlgorithm.aesGcm,
    credential: hiddenCredential,
  );
  final coverLocator = service.deriveWriteLocator(
    mediaKind: ToolboxSteganographyMediaKind.video,
    credential: coverCredential,
    locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    locatorStrength: ToolboxSteganographyLocatorStrength.standard,
    carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
  );
  final hiddenLocator = service.deriveWriteLocator(
    mediaKind: ToolboxSteganographyMediaKind.video,
    credential: hiddenCredential,
    locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    locatorStrength: ToolboxSteganographyLocatorStrength.standard,
    carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
    coverLocator: coverLocator,
    hiddenLayer: true,
  );
  try {
    final capacity = await service.checkIsoBmffFileCapacity(
      sourcePath: source.path,
      mediaKind: ToolboxSteganographyMediaKind.video,
      coverRequiredBytes: coverPayload.blockBytes.length,
      hiddenRequiredBytes: hiddenPayload.blockBytes.length,
    );
    final embedded = await service.embedPreparedDualInIsoBmffFile(
      sourcePath: source.path,
      targetPath: outputPath,
      mediaKind: ToolboxSteganographyMediaKind.video,
      coverPayload: coverPayload,
      hiddenPayload: hiddenPayload,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      allowCarrierOverwrite: true,
      capacityModeConfirmed: true,
      expectedSourceFingerprint: capacity.sourceFingerprint,
      expectedEmbeddingChannel: capacity.embeddingChannel,
    );
    final embeddedPath = embedded.outputPath;
    expect(embedded.outputBytes, greaterThan(sourceBytes.length));
    final plan = await service.inspectIsoBmffFileRevealLocator(
      sourcePath: embeddedPath,
      mediaKind: ToolboxSteganographyMediaKind.video,
    );

    await _expectFileTextReveal(
      sourcePath: embeddedPath,
      plan: plan,
      credential: coverCredential,
      expectedText: 'cover layer',
    );
    await _expectFileTextReveal(
      sourcePath: embeddedPath,
      plan: plan,
      credential: hiddenCredential,
      hiddenLayer: true,
      expectedText: 'hidden layer',
    );
  } finally {
    coverLocator.wipe();
    hiddenLocator.wipe();
    coverPayload.wipe();
    hiddenPayload.wipe();
  }
}

Future<void> _rejectsMigratedAndTruncatedFiles() async {
  final sourceBytes = steganographyTestMakeMp4Carrier(
    handlerTypes: const <String>['vide'],
  );
  final source = await _writeFile(
    tempDirectory,
    'bound-source.mp4',
    sourceBytes,
  );
  final outputPath = '${tempDirectory.path}${Platform.pathSeparator}bound.mp4';
  final migratedPath =
      '${tempDirectory.path}${Platform.pathSeparator}migrated.mp4';
  final truncatedPath =
      '${tempDirectory.path}${Platform.pathSeparator}truncated.mp4';
  final credential = createAutoDisposedNativeTestCredential('bound-file');
  final payload = service.prepareTextPayload(
    text: 'bound file',
    encryption: ToolboxCryptoAlgorithm.aesGcm,
    credential: credential,
  );
  final locator = service.deriveWriteLocator(
    mediaKind: ToolboxSteganographyMediaKind.video,
    credential: credential,
    locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    locatorStrength: ToolboxSteganographyLocatorStrength.standard,
    carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
  );
  try {
    final capacity = await service.checkIsoBmffFileCapacity(
      sourcePath: source.path,
      mediaKind: ToolboxSteganographyMediaKind.video,
      coverRequiredBytes: payload.blockBytes.length,
    );
    final embedded = await service.embedPreparedSingleInIsoBmffFile(
      sourcePath: source.path,
      targetPath: outputPath,
      mediaKind: ToolboxSteganographyMediaKind.video,
      payload: payload,
      locator: locator,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      allowCarrierOverwrite: true,
      capacityModeConfirmed: true,
      expectedSourceFingerprint: capacity.sourceFingerprint,
      expectedEmbeddingChannel: capacity.embeddingChannel,
    );
    final embeddedPath = embedded.outputPath;
    final outputBytes = await File(embeddedPath).readAsBytes();
    final migrated = Uint8List.fromList(outputBytes);
    migrated[20] ^= 1;
    await File(migratedPath).writeAsBytes(migrated, flush: true);
    await File(
      truncatedPath,
    ).writeAsBytes(outputBytes.sublist(0, outputBytes.length - 1), flush: true);
    for (final path in <String>[migratedPath, truncatedPath]) {
      try {
        final plan = await service.inspectIsoBmffFileRevealLocator(
          sourcePath: path,
          mediaKind: ToolboxSteganographyMediaKind.video,
        );
        final revealLocator = service.deriveRevealLocator(
          plan: plan,
          credential: credential,
          hiddenLayer: false,
          allowHighCostLocator: true,
        );
        try {
          await expectLater(
            service.extractPreparedRevealFromIsoBmffFile(
              sourcePath: path,
              mediaKind: ToolboxSteganographyMediaKind.video,
              plan: plan,
              locator: revealLocator,
            ),
            throwsA(isA<ToolboxSteganographyException>()),
          );
        } finally {
          revealLocator.wipe();
        }
      } catch (error) {
        expect(error, isA<ToolboxSteganographyException>());
      }
    }
  } finally {
    locator.wipe();
    payload.wipe();
  }
}

Future<void> _parsesSparseFile() async {
  final path = '${tempDirectory.path}${Platform.pathSeparator}sparse.mp4';
  final bytesBeforeMdat = <int>[
    ...steganographyTestMp4Box('ftyp', <int>[
      ...ascii.encode('isom'),
      0,
      0,
      2,
      0,
      ...ascii.encode('isom'),
    ]),
    ...steganographyTestMp4MovieBox(const <String>['vide']),
    ...<int>[0, 0, 0, 0, ...ascii.encode('mdat')],
  ];
  final length = SteganographyLimits.maxMediaFileCarrierBytes - 1;
  await _writeSparseFile(File(path), bytesBeforeMdat, length);
  final source = await SteganographyIsoBmffFileSource.open(File(path));
  final carrier = await const SteganographyIsoBmffFileParser().parse(
    source,
    mediaKind: ToolboxSteganographyMediaKind.video,
  );
  expect(carrier.source.length, length);
  expect(carrier.handlerTypes, contains('vide'));
  expect(carrier.boxes.last.type, 'mdat');
}

Future<void> _rejectsOversizedSource() async {
  final path = '${tempDirectory.path}${Platform.pathSeparator}too-large.mp4';
  final bytesBeforeMdat = <int>[
    ...steganographyTestMp4Box('ftyp', <int>[
      ...ascii.encode('isom'),
      0,
      0,
      2,
      0,
      ...ascii.encode('isom'),
    ]),
    ...steganographyTestMp4MovieBox(const <String>['vide']),
    ...<int>[0, 0, 0, 0, ...ascii.encode('mdat')],
  ];
  await _writeSparseFile(
    File(path),
    bytesBeforeMdat,
    SteganographyLimits.maxMediaFileCarrierBytes + 1,
  );
  await expectLater(
    SteganographyIsoBmffFileSource.open(File(path)),
    throwsA(
      isA<ToolboxSteganographyException>().having(
        (error) => error.code,
        'code',
        ToolboxSteganographyErrorCode.resourceLimit,
      ),
    ),
  );
}

Future<void> _rejectsExcessiveTopLevelBoxes() async {
  final bytes = <int>[
    ...steganographyTestMp4Box('ftyp', <int>[
      ...ascii.encode('isom'),
      0,
      0,
      2,
      0,
      ...ascii.encode('isom'),
    ]),
    ...steganographyTestMp4MovieBox(const <String>['vide']),
    for (var index = 0; index < 127; index += 1)
      ...steganographyTestMp4Box('free', const <int>[]),
    ...steganographyTestMp4Box('mdat', const <int>[0x5a]),
  ];
  final file = await _writeFile(tempDirectory, 'boxes.mp4', bytes);
  await expectLater(
    const SteganographyIsoBmffFileParser().parse(
      await SteganographyIsoBmffFileSource.open(file),
      mediaKind: ToolboxSteganographyMediaKind.video,
    ),
    throwsA(
      isA<ToolboxSteganographyException>().having(
        (error) => error.code,
        'code',
        ToolboxSteganographyErrorCode.resourceLimit,
      ),
    ),
  );
}

Future<void> _rejectsDenseOutputAboveLimit() async {
  final path = '${tempDirectory.path}${Platform.pathSeparator}limit.mp4';
  final bytesBeforeMdat = <int>[
    ...steganographyTestMp4Box('ftyp', <int>[
      ...ascii.encode('isom'),
      0,
      0,
      2,
      0,
      ...ascii.encode('isom'),
    ]),
    ...steganographyTestMp4MovieBox(const <String>['vide']),
    ...<int>[0, 0, 0, 0, ...ascii.encode('mdat')],
  ];
  final sourceLength = SteganographyLimits.maxMediaFileCarrierBytes - 1;
  await _writeSparseFile(File(path), bytesBeforeMdat, sourceLength);
  await expectLater(
    service.checkIsoBmffFileCapacity(
      sourcePath: path,
      mediaKind: ToolboxSteganographyMediaKind.video,
      coverRequiredBytes: 1,
    ),
    throwsA(
      isA<ToolboxSteganographyException>().having(
        (error) => error.code,
        'code',
        ToolboxSteganographyErrorCode.resourceLimit,
      ),
    ),
  );
}

Future<File> _writeFile(
  Directory directory,
  String name,
  List<int> bytes,
) async {
  final file = File('${directory.path}${Platform.pathSeparator}$name');
  await file.writeAsBytes(bytes, flush: true);
  return file;
}

Future<void> _writeSparseFile(File file, List<int> prefix, int length) async {
  if (prefix.length >= length) {
    throw ArgumentError.value(length, 'length');
  }
  final handle = await file.open(mode: FileMode.write);
  try {
    await handle.writeFrom(prefix);
    await handle.setPosition(length - 1);
    await handle.writeByte(0);
  } finally {
    await handle.close();
  }
}

Future<void> _expectFileTextReveal({
  required String sourcePath,
  required ToolboxSteganographyLocatorReadPlan plan,
  required CryptoNativeCredentialHandle credential,
  required String expectedText,
  bool hiddenLayer = false,
}) async {
  final locator = service.deriveRevealLocator(
    plan: plan,
    credential: credential,
    hiddenLayer: hiddenLayer,
  );
  try {
    final prepared = await service.extractPreparedRevealFromIsoBmffFile(
      sourcePath: sourcePath,
      mediaKind: ToolboxSteganographyMediaKind.video,
      plan: plan,
      locator: locator,
    );
    try {
      final revealed = service.decryptPreparedText(
        prepared: prepared,
        credential: credential,
      );
      expect(revealed.text, expectedText);
    } finally {
      prepared.wipe();
    }
  } finally {
    locator.wipe();
  }
}

Future<void> _expectNoFilePayload({
  required String sourcePath,
  required CryptoNativeCredentialHandle credential,
}) async {
  final plan = await service.inspectIsoBmffFileRevealLocator(
    sourcePath: sourcePath,
    mediaKind: ToolboxSteganographyMediaKind.video,
  );
  final locator = service.deriveRevealLocator(
    plan: plan,
    credential: credential,
    hiddenLayer: false,
    allowHighCostLocator: true,
  );
  try {
    await expectLater(
      service.extractPreparedRevealFromIsoBmffFile(
        sourcePath: sourcePath,
        mediaKind: ToolboxSteganographyMediaKind.video,
        plan: plan,
        locator: locator,
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
  } finally {
    locator.wipe();
  }
}
