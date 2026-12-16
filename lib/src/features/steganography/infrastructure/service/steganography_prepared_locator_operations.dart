import 'dart:math' as math;

import '../../../../core/security/sensitive_bytes.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import 'steganography_service_engine.dart';
import 'steganography_carrier_support_operations.dart';
import 'steganography_locator_crypto_operations.dart';
import 'steganography_policy_operations.dart';

extension SteganographyPreparedLocatorOperationsA
    on SteganographyServiceEngine {
  /// Derives one write locator. Exactly one locator scrypt is performed.
  ///
  /// A cover/single locator generates its public salt. A hidden locator reuses
  /// that public salt but derives a domain-separated native key from the
  /// independently supplied hidden credential.
  ToolboxSteganographyPreparedLocator deriveWriteLocator({
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeCredentialHandle? credential,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    Uint8List? keyFileBytes,
    ToolboxSteganographyPreparedLocator? coverLocator,
    bool hiddenLayer = false,
  }) {
    validateLocatorCredential(credential, keyFileBytes);
    if (hiddenLayer != (coverLocator != null)) {
      throw const ToolboxSteganographyException(
        'Prepared locator stage is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    late final Uint8List coverSalt;
    late final Uint8List derivationSalt;
    if (hiddenLayer) {
      final validatedCover = coverLocator!;
      validatePreparedLocator(validatedCover, expectHidden: false);
      if (validatedCover.mediaKind != mediaKind ||
          validatedCover.locatorAlgorithm != locatorAlgorithm ||
          validatedCover.locatorStrength != locatorStrength) {
        throw const ToolboxSteganographyException(
          'Prepared locator settings do not match.',
          code: ToolboxSteganographyErrorCode.invalidFormat,
        );
      }
      coverSalt = Uint8List.fromList(validatedCover.coverSalt);
      derivationSalt = Uint8List.fromList(coverSalt);
    } else {
      coverSalt = mediaKind == ToolboxSteganographyMediaKind.image
          ? randomLocatorSalt()
          : randomMediaLocatorSalt();
      derivationSalt = Uint8List.fromList(coverSalt);
    }
    CryptoNativeArgon2idKeyResult? derived;
    try {
      derived = deriveLocatorKey(
        credential,
        keyFileBytes,
        mediaKind: mediaKind,
        algorithm: locatorAlgorithm,
        strength: locatorStrength,
        salt: derivationSalt,
        hiddenLayer: hiddenLayer,
      );
      return createPreparedLocator(
        mediaKind: mediaKind,
        locatorAlgorithm: locatorAlgorithm,
        locatorStrength: locatorStrength,
        coverSalt: coverSalt,
        derivationSalt: derivationSalt,
        locatorKey: derived.key,
        workspaceProtection: derived.workspaceProtection,
        hiddenLayer: hiddenLayer,
      );
    } on Object {
      wipeSensitive('preparedLocator.coverSalt', coverSalt);
      if (!identical(derivationSalt, coverSalt)) {
        wipeSensitive('preparedLocator.derivationSalt', derivationSalt);
      }
      derived?.key.dispose();
      rethrow;
    }
  }

  /// Derives one locator for a previously inspected carrier. Exactly one
  /// locator scrypt is performed.
  ToolboxSteganographyPreparedLocator deriveRevealLocator({
    required ToolboxSteganographyLocatorReadPlan plan,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    required bool hiddenLayer,
    bool allowHighCostLocator = false,
  }) {
    validateLocatorPlan(plan);
    requireHighCostLocatorConfirmation(plan, confirmed: allowHighCostLocator);
    validateLocatorCredential(credential, keyFileBytes);
    final revealDeadlineEpochMicros = plan.revealDeadlineEpochMicros;
    checkpointRevealDeadline(revealDeadlineEpochMicros);
    final coverSalt = Uint8List.fromList(plan.coverSalt);
    late final Uint8List derivationSalt;
    if (hiddenLayer) {
      derivationSalt = Uint8List.fromList(coverSalt);
    } else {
      derivationSalt = Uint8List.fromList(coverSalt);
    }
    CryptoNativeArgon2idKeyResult? derived;
    try {
      derived = deriveLocatorKey(
        credential,
        keyFileBytes,
        mediaKind: plan.mediaKind,
        algorithm: plan.locatorAlgorithm,
        strength: plan.locatorStrength,
        salt: derivationSalt,
        hiddenLayer: hiddenLayer,
      );
      checkpointRevealDeadline(revealDeadlineEpochMicros);
      return createPreparedLocator(
        mediaKind: plan.mediaKind,
        locatorAlgorithm: plan.locatorAlgorithm,
        locatorStrength: plan.locatorStrength,
        coverSalt: coverSalt,
        derivationSalt: derivationSalt,
        locatorKey: derived.key,
        workspaceProtection: derived.workspaceProtection,
        hiddenLayer: hiddenLayer,
        revealDeadlineEpochMicros: revealDeadlineEpochMicros,
        revealScanBytesConsumed: plan.revealScanBytesConsumed,
        revealPositionProbesConsumed: plan.revealPositionProbesConsumed,
        revealCandidateRegionsConsumed: plan.revealCandidateRegionsConsumed,
      );
    } on Object {
      wipeSensitive('preparedLocator.coverSalt', coverSalt);
      if (!identical(derivationSalt, coverSalt)) {
        wipeSensitive('preparedLocator.derivationSalt', derivationSalt);
      }
      derived?.key.dispose();
      rethrow;
    }
  }

  ToolboxSteganographyPreparedLocator createPreparedLocator({
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    required Uint8List coverSalt,
    required Uint8List derivationSalt,
    required CryptoNativeKeyHandle locatorKey,
    required CryptoNativeMemoryProtection workspaceProtection,
    required bool hiddenLayer,
    int? revealDeadlineEpochMicros,
    int revealScanBytesConsumed = 0,
    int revealPositionProbesConsumed = 0,
    int revealCandidateRegionsConsumed = 0,
  }) {
    final binding = preparedLocatorBinding(
      mediaKind: mediaKind,
      locatorAlgorithm: locatorAlgorithm,
      locatorStrength: locatorStrength,
      coverSalt: coverSalt,
      derivationSalt: derivationSalt,
      hiddenLayer: hiddenLayer,
      revealDeadlineEpochMicros: revealDeadlineEpochMicros,
      revealScanBytesConsumed: revealScanBytesConsumed,
      revealPositionProbesConsumed: revealPositionProbesConsumed,
      revealCandidateRegionsConsumed: revealCandidateRegionsConsumed,
    );
    return ToolboxSteganographyPreparedLocator.internal(
      mediaKind: mediaKind,
      locatorAlgorithm: locatorAlgorithm,
      locatorStrength: locatorStrength,
      coverSalt: coverSalt,
      derivationSalt: derivationSalt,
      locatorKey: locatorKey,
      keyProtection: locatorKey.protection,
      workspaceProtection: workspaceProtection,
      hiddenLayer: hiddenLayer,
      revealDeadlineEpochMicros: revealDeadlineEpochMicros,
      revealScanBytesConsumed: revealScanBytesConsumed,
      revealPositionProbesConsumed: revealPositionProbesConsumed,
      revealCandidateRegionsConsumed: revealCandidateRegionsConsumed,
      bindingSha256: binding,
    );
  }

  void validatePreparedLocator(
    ToolboxSteganographyPreparedLocator locator, {
    required bool expectHidden,
  }) {
    final expectedSecretLength = locator.locatorAlgorithm.locatorSecretBytes;
    const expectedSaltLength = locatorSaltLength;
    if (locator.hiddenLayer != expectHidden ||
        locator.coverSalt.length != locatorSaltLength ||
        locator.derivationSalt.length != expectedSaltLength ||
        locator.locatorKey.length != expectedSecretLength ||
        locator.bindingSha256.length != 32 ||
        (locator.revealDeadlineEpochMicros != null &&
            locator.revealDeadlineEpochMicros! <= 0) ||
        locator.revealScanBytesConsumed < 0 ||
        locator.revealPositionProbesConsumed < 0 ||
        locator.revealCandidateRegionsConsumed < 0 ||
        (locator.revealDeadlineEpochMicros == null &&
            (locator.revealScanBytesConsumed != 0 ||
                locator.revealPositionProbesConsumed != 0 ||
                locator.revealCandidateRegionsConsumed != 0)) ||
        (!locator.hiddenLayer &&
            !constantTimeBytesEqual(
              locator.coverSalt,
              locator.derivationSalt,
            )) ||
        !constantTimeBytesEqual(
          locator.bindingSha256,
          preparedLocatorBinding(
            mediaKind: locator.mediaKind,
            locatorAlgorithm: locator.locatorAlgorithm,
            locatorStrength: locator.locatorStrength,
            coverSalt: locator.coverSalt,
            derivationSalt: locator.derivationSalt,
            hiddenLayer: locator.hiddenLayer,
            revealDeadlineEpochMicros: locator.revealDeadlineEpochMicros,
            revealScanBytesConsumed: locator.revealScanBytesConsumed,
            revealPositionProbesConsumed: locator.revealPositionProbesConsumed,
            revealCandidateRegionsConsumed:
                locator.revealCandidateRegionsConsumed,
          ),
        )) {
      throw const ToolboxSteganographyException(
        'Prepared locator is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  Uint8List preparedLocatorBinding({
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    required Uint8List coverSalt,
    required Uint8List derivationSalt,
    required bool hiddenLayer,
    required int? revealDeadlineEpochMicros,
    required int revealScanBytesConsumed,
    required int revealPositionProbesConsumed,
    required int revealCandidateRegionsConsumed,
  }) {
    return stageBinding(
      SteganographyWireFormat.preparedLocatorBindingDomain,
      <List<int>>[
        <int>[
          mediaKind.formatCode,
          locatorAlgorithm.formatCode,
          locatorStrength.formatCode,
          hiddenLayer ? 1 : 0,
        ],
        coverSalt,
        derivationSalt,
        encodeUint64BigEndian(revealDeadlineEpochMicros ?? 0),
        encodeUint64BigEndian(revealScanBytesConsumed),
        encodeUint64BigEndian(revealPositionProbesConsumed),
        encodeUint64BigEndian(revealCandidateRegionsConsumed),
      ],
    );
  }

  void validatePreparedLocatorPair({
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
  }) {
    validatePreparedLocator(coverLocator, expectHidden: false);
    validatePreparedLocator(hiddenLocator, expectHidden: true);
    if (coverLocator.mediaKind != mediaKind ||
        hiddenLocator.mediaKind != mediaKind ||
        coverLocator.locatorAlgorithm != hiddenLocator.locatorAlgorithm ||
        coverLocator.locatorStrength != hiddenLocator.locatorStrength ||
        coverLocator.revealScanBytesConsumed !=
            hiddenLocator.revealScanBytesConsumed ||
        coverLocator.revealPositionProbesConsumed !=
            hiddenLocator.revealPositionProbesConsumed ||
        coverLocator.revealCandidateRegionsConsumed !=
            hiddenLocator.revealCandidateRegionsConsumed ||
        !constantTimeBytesEqual(
          coverLocator.coverSalt,
          hiddenLocator.coverSalt,
        )) {
      throw const ToolboxSteganographyException(
        'Prepared locator pair is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  void checkpointRevealDeadline(int deadlineEpochMicros) {
    if (deadlineEpochMicros <= 0 ||
        revealClockMicros() >= deadlineEpochMicros) {
      throw const ToolboxSteganographyException(
        'Media reveal time budget exceeded.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  int newRevealDeadlineEpochMicros() {
    return revealClockMicros() + maxMediaRevealWallWork.inMicroseconds;
  }

  SteganographyMediaRevealBudget newMediaRevealBudget(
    int carrierBytes, {
    required ToolboxSteganographyMediaKind mediaKind,
    int? deadlineEpochMicros,
    int initialScanBytes = 0,
    int initialPositionProbes = 0,
    int initialCandidateRegions = 0,
  }) {
    final deadline = deadlineEpochMicros ?? newRevealDeadlineEpochMicros();
    checkpointRevealDeadline(deadline);
    return SteganographyMediaRevealBudget(
      carrierBytes,
      mediaKind: mediaKind,
      clockMicros: revealClockMicros,
      deadlineEpochMicros: deadline,
      initialScanBytes: initialScanBytes,
      initialPositionProbes: initialPositionProbes,
      initialCandidateRegions: initialCandidateRegions,
    );
  }

  SteganographyMediaRevealBudget revealBudgetForLocators(
    int carrierBytes,
    List<ToolboxSteganographyPreparedLocator> locators,
  ) {
    if (locators.isEmpty) {
      throw const ToolboxSteganographyException(
        'Prepared reveal locator is missing.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    int? deadlineEpochMicros;
    for (final locator in locators) {
      final locatorDeadline = locator.revealDeadlineEpochMicros;
      if (locatorDeadline == null) {
        throw const ToolboxSteganographyException(
          'Prepared locator was not derived for a reveal operation.',
          code: ToolboxSteganographyErrorCode.invalidFormat,
        );
      }
      deadlineEpochMicros = deadlineEpochMicros == null
          ? locatorDeadline
          : math.min(deadlineEpochMicros, locatorDeadline);
    }
    return newMediaRevealBudget(
      carrierBytes,
      mediaKind: locators.first.mediaKind,
      deadlineEpochMicros: deadlineEpochMicros,
      initialScanBytes: locators.first.revealScanBytesConsumed,
      initialPositionProbes: locators.first.revealPositionProbesConsumed,
      initialCandidateRegions: locators.first.revealCandidateRegionsConsumed,
    );
  }

  List<SteganographyPreparedLocatorReadAttempt> preparedLocatorReadAttempts(
    List<ToolboxSteganographyPreparedLocator> locators,
  ) {
    if (locators.length == 1) {
      final locator = locators.single;
      validatePreparedLocator(locator, expectHidden: locator.hiddenLayer);
      return <SteganographyPreparedLocatorReadAttempt>[
        SteganographyPreparedLocatorReadAttempt(
          locator: locator,
          slots: locator.hiddenLayer ? const <int?>[0] : const <int?>[null, 1],
        ),
      ];
    }
    if (locators.length == 2) {
      final cover = locators[0];
      final hidden = locators[1];
      validatePreparedLocatorPair(
        mediaKind: cover.mediaKind,
        coverLocator: cover,
        hiddenLocator: hidden,
      );
      return <SteganographyPreparedLocatorReadAttempt>[
        SteganographyPreparedLocatorReadAttempt(
          locator: cover,
          slots: const <int?>[null, 1],
        ),
        SteganographyPreparedLocatorReadAttempt(
          locator: hidden,
          slots: const <int?>[0],
        ),
      ];
    }
    throw const ToolboxSteganographyException(
      'Prepared locator selection is invalid.',
      code: ToolboxSteganographyErrorCode.invalidFormat,
    );
  }

  Uint8List locatorPlanBinding({
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    required ToolboxSteganographyHeaderConfidence headerConfidence,
    required Uint8List coverSalt,
    required Uint8List carrierSha256,
    required int revealDeadlineEpochMicros,
    required int revealScanBytesConsumed,
    required int revealPositionProbesConsumed,
    required int revealCandidateRegionsConsumed,
  }) {
    return stageBinding(
      SteganographyWireFormat.locatorReadPlanBindingDomain,
      <List<int>>[
        <int>[
          mediaKind.formatCode,
          locatorAlgorithm.formatCode,
          locatorStrength.formatCode,
          headerConfidence.code,
        ],
        coverSalt,
        carrierSha256,
        encodeUint64BigEndian(revealDeadlineEpochMicros),
        encodeUint64BigEndian(revealScanBytesConsumed),
        encodeUint64BigEndian(revealPositionProbesConsumed),
        encodeUint64BigEndian(revealCandidateRegionsConsumed),
      ],
    );
  }
}

extension SteganographyPreparedLocatorOperationsB
    on SteganographyServiceEngine {
  void validateLocatorPlan(ToolboxSteganographyLocatorReadPlan plan) {
    if (plan.coverSalt.length != locatorSaltLength ||
        plan.carrierSha256.length != 32 ||
        plan.revealDeadlineEpochMicros <= 0 ||
        plan.revealScanBytesConsumed < 0 ||
        plan.revealPositionProbesConsumed < 0 ||
        plan.revealCandidateRegionsConsumed < 0 ||
        plan.bindingSha256.length != 32 ||
        !constantTimeBytesEqual(
          plan.bindingSha256,
          locatorPlanBinding(
            mediaKind: plan.mediaKind,
            locatorAlgorithm: plan.locatorAlgorithm,
            locatorStrength: plan.locatorStrength,
            headerConfidence: plan.headerConfidence,
            coverSalt: plan.coverSalt,
            carrierSha256: plan.carrierSha256,
            revealDeadlineEpochMicros: plan.revealDeadlineEpochMicros,
            revealScanBytesConsumed: plan.revealScanBytesConsumed,
            revealPositionProbesConsumed: plan.revealPositionProbesConsumed,
            revealCandidateRegionsConsumed: plan.revealCandidateRegionsConsumed,
          ),
        )) {
      throw const ToolboxSteganographyException(
        'Locator read plan is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  void validateCarrierMatchesPlan(
    ToolboxSteganographyLocatorReadPlan plan,
    Uint8List carrierBytes,
    SteganographyMediaRevealBudget revealBudget,
  ) {
    revealBudget.chargeScanBytes(carrierBytes.length);
    final actualSha256 = Uint8List.fromList(sha256.convert(carrierBytes).bytes);
    try {
      revealBudget.checkpoint();
      if (!constantTimeBytesEqual(plan.carrierSha256, actualSha256)) {
        throw const ToolboxSteganographyException(
          'Carrier changed after locator inspection.',
          code: ToolboxSteganographyErrorCode.invalidFormat,
        );
      }
    } finally {
      wipeSensitiveListBestEffort(actualSha256);
    }
  }

  void validateLocatorCredential(
    CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
  ) {
    if (credential != null &&
        (credential.utf8Length <= 0 ||
            credential.utf8Length >
                ToolboxCryptoService.maxPassphraseUtf8Bytes)) {
      throw const ToolboxSteganographyException(
        'Protected credential is invalid.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    if (keyFileBytes != null &&
        keyFileBytes.isNotEmpty &&
        (keyFileBytes.length < ToolboxCryptoService.minKeyFileBytes ||
            keyFileBytes.length > ToolboxCryptoService.maxKeyFileBytes)) {
      throw const ToolboxSteganographyException(
        'Key file length must be between 32 bytes and 1 MB.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    if (credential == null && (keyFileBytes == null || keyFileBytes.isEmpty)) {
      throw const ToolboxSteganographyException(
        'A passphrase or key file is required.',
      );
    }
  }

  Uint8List stageBinding(String domain, List<List<int>> fields) {
    final output = SteganographyDigestSink();
    final input = sha256.startChunkedConversion(output);
    input.add(utf8.encode('cipher-vault/stego/$domain'));
    input.add(const <int>[0]);
    for (final field in fields) {
      input.add(encodeUint64BigEndian(field.length));
      input.add(field);
    }
    input.close();
    return Uint8List.fromList(output.value.bytes);
  }

  String carrierDetailForReveal(
    ToolboxSteganographyMediaKind mediaKind,
    Uint8List carrierBytes,
  ) {
    return switch (mediaKind) {
      ToolboxSteganographyMediaKind.image =>
        'image ${formatBytes(carrierBytes.length)}',
      ToolboxSteganographyMediaKind.audio =>
        'audio ${formatBytes(carrierBytes.length)}',
      ToolboxSteganographyMediaKind.video =>
        'video ${formatBytes(carrierBytes.length)}',
    };
  }
}
