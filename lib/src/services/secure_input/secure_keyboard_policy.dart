import 'secure_input_models.dart';
import 'secure_keyboard_audio_route_fingerprint.dart';
import 'secure_keyboard_models.dart';

export 'secure_keyboard_models.dart'
    show
        SecureKeyboardLayerScope,
        SecureKeyboardPageFamily,
        SecureKeyboardPageFamilyLookup;

/// Fine-grained randomization granularity for one keyboard page family.
///
/// * [off] — never reshuffle after the page layout was generated.
/// * [perSession] — a fresh layout per secure-input session.
/// * [perCharacter] — additionally reshuffle the current page after every
///   inserted character. Cheap for digits, expensive for letters/symbols.
enum SecureKeyboardRandomizationMode { off, perSession, perCharacter }

/// When a fresh side-channel challenge is generated and signalled.
enum SecureKeyboardChallengePolicy {
  sessionStart,
  pageSwitch,
  everyNCharacters,
  manualOnly,
}

/// The user personal meta-rule mapping a challenge to the active layer.
///
/// [directCount], [countPlusOffset] and [offsetMinusCount] use 1-indexed
/// modular arithmetic: the raw value `v` (count, or count ± offset) is
/// normalized with `layer = ((v - 1) % layerCount + layerCount) % layerCount + 1`
/// so the result is always in `1..layerCount`. [oddEven] maps odd pulse counts
/// to layer 1 and even counts to layer 2 and is therefore only meaningful when
/// `layerCount == 2`.
///
/// The exact formula is implemented by `resolveActiveLayer` in
/// `secure_keyboard_challenge.dart` and must stay in sync with this contract.
enum SecureKeyboardRuleTemplate {
  directCount,
  countPlusOffset,
  offsetMinusCount,
  oddEven,
}

enum SecureKeyboardSignalMode { automatic, haptic, privateAudio }

enum SecureKeyboardHapticStrength { gentle, balanced, strong }

/// Integrity-protected companion for the independently configurable layer
/// scope. Its revision binds it to the existing protected v1 rule without
/// changing that record's schema.
final class SecureKeyboardProtectedLayerScope {
  const SecureKeyboardProtectedLayerScope({
    required this.revision,
    required this.scope,
  });

  final int revision;
  final SecureKeyboardLayerScope scope;

  @override
  bool operator ==(Object other) =>
      other is SecureKeyboardProtectedLayerScope &&
      other.revision == revision &&
      other.scope == scope;

  @override
  int get hashCode => Object.hash(revision, scope);
}

typedef _DecodedSecureKeyboardPublicProfile = ({
  int layerCount,
  int paletteId,
  SecureKeyboardChallengePolicy challengePolicy,
  int challengeIntervalCharacters,
  int ruleRevision,
  SecureKeyboardSignalMode signalMode,
  SecureKeyboardHapticStrength hapticStrength,
  int signalRepeats,
  bool privateAudioAcknowledged,
});

final class SecureKeyboardProtectedRule {
  const SecureKeyboardProtectedRule({
    this.template = SecureKeyboardRuleTemplate.directCount,
    this.offset = 0,
    this.revision = 0,
    this.enabled = false,
    this.layerCount = SecureKeyboardSideChannelConfig.defaultLayerCount,
    this.paletteId = 0,
    this.challengePolicy = SecureKeyboardChallengePolicy.everyNCharacters,
    this.challengeIntervalCharacters =
        SecureKeyboardSideChannelConfig.defaultChallengeIntervalCharacters,
    this.signalMode = SecureKeyboardSignalMode.automatic,
    this.hapticStrength = SecureKeyboardHapticStrength.gentle,
    this.signalRepeats = SecureKeyboardSideChannelConfig.defaultSignalRepeats,
    this.privateAudioAcknowledged = false,
    this.privateAudioRouteFingerprint,
    this.privateAudioRouteManuallyConfirmed = false,
    this.calibrationPassed = false,
    this.systemAuthGate = false,
  });

  final SecureKeyboardRuleTemplate template;
  final int offset;
  final int revision;
  final bool enabled;
  final int layerCount;
  final int paletteId;
  final SecureKeyboardChallengePolicy challengePolicy;
  final int challengeIntervalCharacters;
  final SecureKeyboardSignalMode signalMode;
  final SecureKeyboardHapticStrength hapticStrength;
  final int signalRepeats;
  final bool privateAudioAcknowledged;
  final String? privateAudioRouteFingerprint;
  final bool privateAudioRouteManuallyConfirmed;
  final bool calibrationPassed;
  final bool systemAuthGate;

  Map<String, Object?> toJson() => <String, Object?>{
    'template': template.name,
    'offset': offset,
    'revision': revision,
    'enabled': enabled,
    'layerCount': layerCount,
    'paletteId': paletteId,
    'challengePolicy': challengePolicy.name,
    'challengeIntervalCharacters': challengeIntervalCharacters,
    'signalMode': signalMode.name,
    'hapticStrength': hapticStrength.name,
    'signalRepeats': signalRepeats,
    'privateAudioAcknowledged': privateAudioAcknowledged,
    'privateAudioRouteFingerprint': privateAudioRouteFingerprint,
    'privateAudioRouteManuallyConfirmed': privateAudioRouteManuallyConfirmed,
    'calibrationPassed': calibrationPassed,
    'systemAuthGate': systemAuthGate,
  };

  bool matchesProtectedProfile({
    required int layerCount,
    required int paletteId,
    required SecureKeyboardChallengePolicy challengePolicy,
    required int challengeIntervalCharacters,
    required SecureKeyboardSignalMode signalMode,
    required SecureKeyboardHapticStrength hapticStrength,
    required int signalRepeats,
    required bool privateAudioAcknowledged,
  }) {
    return this.layerCount == layerCount &&
        this.paletteId == paletteId &&
        this.challengePolicy == challengePolicy &&
        this.challengeIntervalCharacters == challengeIntervalCharacters &&
        this.signalMode == signalMode &&
        this.hapticStrength == hapticStrength &&
        this.signalRepeats == signalRepeats &&
        this.privateAudioAcknowledged == privateAudioAcknowledged &&
        (privateAudioRouteFingerprint == null ||
            isValidSecureKeyboardAudioRouteFingerprint(
              privateAudioRouteFingerprint,
            )) &&
        (!privateAudioRouteManuallyConfirmed ||
            privateAudioRouteFingerprint != null) &&
        (privateAudioRouteFingerprint == null || privateAudioAcknowledged) &&
        (signalMode != SecureKeyboardSignalMode.haptic ||
            privateAudioRouteFingerprint == null) &&
        (template != SecureKeyboardRuleTemplate.oddEven || layerCount == 2);
  }

  @override
  bool operator ==(Object other) =>
      other is SecureKeyboardProtectedRule &&
      other.template == template &&
      other.offset == offset &&
      other.revision == revision &&
      other.enabled == enabled &&
      other.layerCount == layerCount &&
      other.paletteId == paletteId &&
      other.challengePolicy == challengePolicy &&
      other.challengeIntervalCharacters == challengeIntervalCharacters &&
      other.signalMode == signalMode &&
      other.hapticStrength == hapticStrength &&
      other.signalRepeats == signalRepeats &&
      other.privateAudioAcknowledged == privateAudioAcknowledged &&
      other.privateAudioRouteFingerprint == privateAudioRouteFingerprint &&
      other.privateAudioRouteManuallyConfirmed ==
          privateAudioRouteManuallyConfirmed &&
      other.calibrationPassed == calibrationPassed &&
      other.systemAuthGate == systemAuthGate;

  @override
  int get hashCode => Object.hashAll(<Object?>[
    template,
    offset,
    revision,
    enabled,
    layerCount,
    paletteId,
    challengePolicy,
    challengeIntervalCharacters,
    signalMode,
    hapticStrength,
    signalRepeats,
    privateAudioAcknowledged,
    privateAudioRouteFingerprint,
    privateAudioRouteManuallyConfirmed,
    calibrationPassed,
    systemAuthGate,
  ]);
}

/// Side-channel (layered haptic challenge) configuration for the high-risk
/// virtual keyboard. All integer fields have hard bounds that `sanitize()`
/// enforces; JSON parsing is lenient and coerces invalid values back to
/// defaults.
final class SecureKeyboardSideChannelConfig {
  const SecureKeyboardSideChannelConfig({
    this.enabled = false,
    this.layerCount = defaultLayerCount,
    this.layerScope = SecureKeyboardLayerScope.digitsOnly,
    this.paletteId = 0,
    this.challengePolicy = SecureKeyboardChallengePolicy.everyNCharacters,
    this.challengeIntervalCharacters = defaultChallengeIntervalCharacters,
    this.ruleTemplate = SecureKeyboardRuleTemplate.directCount,
    this.ruleOffset = 0,
    this.ruleRevision = 0,
    this.signalMode = SecureKeyboardSignalMode.automatic,
    this.hapticStrength = SecureKeyboardHapticStrength.gentle,
    this.signalRepeats = defaultSignalRepeats,
    this.privateAudioAcknowledged = false,
    this.privateAudioRouteFingerprint,
    this.privateAudioRouteManuallyConfirmed = false,
    this.calibrationPassed = false,
    this.systemAuthGate = false,
  });

  static const int minimumLayerCount = 2;
  static const int maximumLayerCount = 4;
  static const int defaultLayerCount = 3;
  static const int minimumChallengeIntervalCharacters = 1;
  static const int maximumChallengeIntervalCharacters = 20;
  static const int defaultChallengeIntervalCharacters = 1;
  static const int minimumRuleOffset = 0;
  static const int maximumRuleOffset = 9;
  static const int minimumSignalRepeats = 1;
  static const int maximumSignalRepeats = 2;
  static const int defaultSignalRepeats = 1;

  final bool enabled;
  final int layerCount;
  final SecureKeyboardLayerScope layerScope;
  final int paletteId;
  final SecureKeyboardChallengePolicy challengePolicy;
  final int challengeIntervalCharacters;
  final SecureKeyboardRuleTemplate ruleTemplate;
  final int ruleOffset;
  final int ruleRevision;
  final SecureKeyboardSignalMode signalMode;
  final SecureKeyboardHapticStrength hapticStrength;
  final int signalRepeats;
  final bool privateAudioAcknowledged;
  final String? privateAudioRouteFingerprint;
  final bool privateAudioRouteManuallyConfirmed;
  final bool calibrationPassed;
  final bool systemAuthGate;

  SecureKeyboardProtectedRule get protectedRule => SecureKeyboardProtectedRule(
    template: ruleTemplate,
    offset: ruleOffset,
    revision: ruleRevision,
    enabled: enabled,
    layerCount: layerCount,
    paletteId: paletteId,
    challengePolicy: challengePolicy,
    challengeIntervalCharacters: challengeIntervalCharacters,
    signalMode: signalMode,
    hapticStrength: hapticStrength,
    signalRepeats: signalRepeats,
    privateAudioAcknowledged: privateAudioAcknowledged,
    privateAudioRouteFingerprint: privateAudioRouteFingerprint,
    privateAudioRouteManuallyConfirmed: privateAudioRouteManuallyConfirmed,
    calibrationPassed: calibrationPassed,
    systemAuthGate: systemAuthGate,
  );

  SecureKeyboardProtectedLayerScope get protectedLayerScope =>
      SecureKeyboardProtectedLayerScope(
        revision: ruleRevision,
        scope: layerScope,
      );

  SecureKeyboardSideChannelConfig copyWith({
    bool? enabled,
    int? layerCount,
    SecureKeyboardLayerScope? layerScope,
    int? paletteId,
    SecureKeyboardChallengePolicy? challengePolicy,
    int? challengeIntervalCharacters,
    SecureKeyboardRuleTemplate? ruleTemplate,
    int? ruleOffset,
    int? ruleRevision,
    SecureKeyboardSignalMode? signalMode,
    SecureKeyboardHapticStrength? hapticStrength,
    int? signalRepeats,
    bool? privateAudioAcknowledged,
    String? privateAudioRouteFingerprint,
    bool? privateAudioRouteManuallyConfirmed,
    bool clearPrivateAudioRouteBinding = false,
    bool? calibrationPassed,
    bool? systemAuthGate,
  }) => SecureKeyboardSideChannelConfig(
    enabled: enabled ?? this.enabled,
    layerCount: layerCount ?? this.layerCount,
    layerScope: layerScope ?? this.layerScope,
    paletteId: paletteId ?? this.paletteId,
    challengePolicy: challengePolicy ?? this.challengePolicy,
    challengeIntervalCharacters:
        challengeIntervalCharacters ?? this.challengeIntervalCharacters,
    ruleTemplate: ruleTemplate ?? this.ruleTemplate,
    ruleOffset: ruleOffset ?? this.ruleOffset,
    ruleRevision: ruleRevision ?? this.ruleRevision,
    signalMode: signalMode ?? this.signalMode,
    hapticStrength: hapticStrength ?? this.hapticStrength,
    signalRepeats: signalRepeats ?? this.signalRepeats,
    privateAudioAcknowledged:
        privateAudioAcknowledged ?? this.privateAudioAcknowledged,
    privateAudioRouteFingerprint: clearPrivateAudioRouteBinding
        ? null
        : privateAudioRouteFingerprint ?? this.privateAudioRouteFingerprint,
    privateAudioRouteManuallyConfirmed: clearPrivateAudioRouteBinding
        ? false
        : privateAudioRouteManuallyConfirmed ??
              this.privateAudioRouteManuallyConfirmed,
    calibrationPassed: calibrationPassed ?? this.calibrationPassed,
    systemAuthGate: systemAuthGate ?? this.systemAuthGate,
  );

  Map<String, Object?> toPublicJson() => <String, Object?>{
    'enabled': enabled,
    'layerCount': layerCount,
    'paletteId': paletteId,
    'challengePolicy': challengePolicy.name,
    'challengeIntervalCharacters': challengeIntervalCharacters,
    'ruleRevision': ruleRevision,
    'signalMode': signalMode.name,
    'hapticStrength': hapticStrength.name,
    'signalRepeats': signalRepeats,
    'privateAudioAcknowledged': privateAudioAcknowledged,
    'calibrationPassed': calibrationPassed,
    'systemAuthGate': systemAuthGate,
  };

  factory SecureKeyboardSideChannelConfig.fromPublicJson(
    Object? raw, {
    SecureKeyboardProtectedRule? protectedRule,
    SecureKeyboardProtectedLayerScope? protectedLayerScope,
  }) {
    if (raw is! Map) {
      return SecureKeyboardSideChannelConfig(
        systemAuthGate: protectedRule?.systemAuthGate == true,
      );
    }
    final decoded = _decodeSecureKeyboardPublicProfile(raw);
    final protectedScopeMatches =
        protectedLayerScope != null &&
        protectedLayerScope.revision == decoded.ruleRevision;
    final protectedProfileMatches =
        protectedRule != null &&
        decoded.ruleRevision > 0 &&
        protectedRule.revision == decoded.ruleRevision &&
        protectedScopeMatches &&
        protectedRule.matchesProtectedProfile(
          layerCount: decoded.layerCount,
          paletteId: decoded.paletteId,
          challengePolicy: decoded.challengePolicy,
          challengeIntervalCharacters: decoded.challengeIntervalCharacters,
          signalMode: decoded.signalMode,
          hapticStrength: decoded.hapticStrength,
          signalRepeats: decoded.signalRepeats,
          privateAudioAcknowledged: decoded.privateAudioAcknowledged,
        );
    final calibrationPassed =
        raw['calibrationPassed'] == true &&
        protectedProfileMatches &&
        protectedRule.calibrationPassed;
    final sideChannelReady =
        calibrationPassed &&
        (decoded.signalMode != SecureKeyboardSignalMode.privateAudio ||
            decoded.privateAudioAcknowledged);
    return SecureKeyboardSideChannelConfig(
      enabled:
          raw['enabled'] == true &&
          protectedProfileMatches &&
          protectedRule.enabled &&
          sideChannelReady,
      layerCount: decoded.layerCount,
      layerScope: protectedProfileMatches
          ? protectedLayerScope.scope
          : SecureKeyboardLayerScope.digitsOnly,
      paletteId: decoded.paletteId,
      challengePolicy: decoded.challengePolicy,
      challengeIntervalCharacters: decoded.challengeIntervalCharacters,
      ruleTemplate: protectedProfileMatches
          ? protectedRule.template
          : SecureKeyboardRuleTemplate.directCount,
      ruleOffset: (protectedProfileMatches ? protectedRule.offset : 0).clamp(
        minimumRuleOffset,
        maximumRuleOffset,
      ),
      ruleRevision: protectedProfileMatches ? decoded.ruleRevision : 0,
      signalMode: decoded.signalMode,
      hapticStrength: decoded.hapticStrength,
      signalRepeats: decoded.signalRepeats,
      privateAudioAcknowledged: decoded.privateAudioAcknowledged,
      privateAudioRouteFingerprint: protectedProfileMatches
          ? protectedRule.privateAudioRouteFingerprint
          : null,
      privateAudioRouteManuallyConfirmed:
          protectedProfileMatches &&
          protectedRule.privateAudioRouteManuallyConfirmed,
      calibrationPassed: calibrationPassed,
      systemAuthGate:
          raw['systemAuthGate'] == true ||
          protectedRule?.systemAuthGate == true,
    );
  }

  SecureKeyboardSideChannelConfig sanitize() {
    final normalizedLayerScope = layerScope.isValid
        ? layerScope
        : SecureKeyboardLayerScope.digitsOnly;
    final normalizedLayerCount = layerCount.clamp(
      minimumLayerCount,
      maximumLayerCount,
    );
    final normalizedTemplate =
        ruleTemplate == SecureKeyboardRuleTemplate.oddEven &&
            normalizedLayerCount != 2
        ? SecureKeyboardRuleTemplate.directCount
        : ruleTemplate;
    final normalizedOffset = ruleOffset.clamp(
      minimumRuleOffset,
      maximumRuleOffset,
    );
    final normalizedRepeats = signalRepeats.clamp(
      minimumSignalRepeats,
      maximumSignalRepeats,
    );
    final normalizedPaletteId = paletteId.clamp(
      0,
      secureKeyboardPalettePresets.length - 1,
    );
    final routeBindingValid =
        privateAudioRouteFingerprint == null ||
        isValidSecureKeyboardAudioRouteFingerprint(
          privateAudioRouteFingerprint,
        );
    final routeBindingPresent =
        privateAudioRouteFingerprint != null ||
        privateAudioRouteManuallyConfirmed;
    final routeBindingForbidden =
        signalMode == SecureKeyboardSignalMode.haptic ||
        !privateAudioAcknowledged;
    final clearRouteBinding =
        !routeBindingValid ||
        (routeBindingPresent && routeBindingForbidden) ||
        (privateAudioRouteManuallyConfirmed &&
            privateAudioRouteFingerprint == null);
    final profileAdjusted =
        normalizedLayerScope != layerScope ||
        normalizedLayerCount != layerCount ||
        normalizedPaletteId != paletteId ||
        normalizedTemplate != ruleTemplate ||
        normalizedOffset != ruleOffset ||
        normalizedRepeats != signalRepeats ||
        clearRouteBinding;
    final normalized = SecureKeyboardSideChannelConfig(
      enabled: profileAdjusted ? false : enabled,
      layerCount: normalizedLayerCount,
      layerScope: normalizedLayerScope,
      paletteId: normalizedPaletteId,
      challengePolicy: challengePolicy,
      challengeIntervalCharacters: challengeIntervalCharacters.clamp(
        minimumChallengeIntervalCharacters,
        maximumChallengeIntervalCharacters,
      ),
      ruleTemplate: normalizedTemplate,
      ruleOffset: normalizedOffset,
      ruleRevision: ruleRevision.clamp(0, 0x1fffffffffffff),
      signalMode: signalMode,
      hapticStrength: hapticStrength,
      signalRepeats: normalizedRepeats,
      privateAudioAcknowledged: privateAudioAcknowledged,
      privateAudioRouteFingerprint: clearRouteBinding
          ? null
          : privateAudioRouteFingerprint,
      privateAudioRouteManuallyConfirmed:
          !clearRouteBinding && privateAudioRouteManuallyConfirmed,
      calibrationPassed: profileAdjusted ? false : calibrationPassed,
      systemAuthGate: systemAuthGate,
    );
    return SecureKeyboardSideChannelConfig.fromPublicJson(
      normalized.toPublicJson(),
      protectedRule: normalized.protectedRule,
      protectedLayerScope: normalized.protectedLayerScope,
    );
  }

  bool hasSameCalibrationProfile(SecureKeyboardSideChannelConfig other) {
    return layerCount == other.layerCount &&
        paletteId == other.paletteId &&
        ruleTemplate == other.ruleTemplate &&
        ruleOffset == other.ruleOffset &&
        signalMode == other.signalMode &&
        hapticStrength == other.hapticStrength &&
        signalRepeats == other.signalRepeats &&
        privateAudioAcknowledged == other.privateAudioAcknowledged &&
        privateAudioRouteFingerprint == other.privateAudioRouteFingerprint &&
        privateAudioRouteManuallyConfirmed ==
            other.privateAudioRouteManuallyConfirmed;
  }

  @override
  bool operator ==(Object other) {
    return other is SecureKeyboardSideChannelConfig &&
        other.enabled == enabled &&
        other.layerCount == layerCount &&
        other.layerScope == layerScope &&
        other.paletteId == paletteId &&
        other.challengePolicy == challengePolicy &&
        other.challengeIntervalCharacters == challengeIntervalCharacters &&
        other.ruleTemplate == ruleTemplate &&
        other.ruleOffset == ruleOffset &&
        other.ruleRevision == ruleRevision &&
        other.signalMode == signalMode &&
        other.hapticStrength == hapticStrength &&
        other.signalRepeats == signalRepeats &&
        other.privateAudioAcknowledged == privateAudioAcknowledged &&
        other.privateAudioRouteFingerprint == privateAudioRouteFingerprint &&
        other.privateAudioRouteManuallyConfirmed ==
            privateAudioRouteManuallyConfirmed &&
        other.calibrationPassed == calibrationPassed &&
        other.systemAuthGate == systemAuthGate;
  }

  @override
  int get hashCode => Object.hash(
    enabled,
    layerCount,
    layerScope,
    paletteId,
    challengePolicy,
    challengeIntervalCharacters,
    ruleTemplate,
    ruleOffset,
    ruleRevision,
    signalMode,
    hapticStrength,
    signalRepeats,
    privateAudioAcknowledged,
    privateAudioRouteFingerprint,
    privateAudioRouteManuallyConfirmed,
    calibrationPassed,
    systemAuthGate,
  );
}

_DecodedSecureKeyboardPublicProfile _decodeSecureKeyboardPublicProfile(
  Map<Object?, Object?> raw,
) {
  return (
    layerCount:
        _coerceInt(
          raw['layerCount'],
          SecureKeyboardSideChannelConfig.defaultLayerCount,
        ).clamp(
          SecureKeyboardSideChannelConfig.minimumLayerCount,
          SecureKeyboardSideChannelConfig.maximumLayerCount,
        ),
    paletteId: _coerceInt(
      raw['paletteId'],
      0,
    ).clamp(0, secureKeyboardPalettePresets.length - 1),
    challengePolicy: _enumByName(
      SecureKeyboardChallengePolicy.values,
      raw['challengePolicy'],
      SecureKeyboardChallengePolicy.everyNCharacters,
    ),
    challengeIntervalCharacters:
        _coerceInt(
          raw['challengeIntervalCharacters'],
          SecureKeyboardSideChannelConfig.defaultChallengeIntervalCharacters,
        ).clamp(
          SecureKeyboardSideChannelConfig.minimumChallengeIntervalCharacters,
          SecureKeyboardSideChannelConfig.maximumChallengeIntervalCharacters,
        ),
    ruleRevision: _coerceInt(raw['ruleRevision'], 0).clamp(0, 0x1fffffffffffff),
    signalMode: _enumByName(
      SecureKeyboardSignalMode.values,
      raw['signalMode'],
      SecureKeyboardSignalMode.automatic,
    ),
    hapticStrength: _enumByName(
      SecureKeyboardHapticStrength.values,
      raw['hapticStrength'],
      SecureKeyboardHapticStrength.gentle,
    ),
    signalRepeats:
        _coerceInt(
          raw['signalRepeats'],
          SecureKeyboardSideChannelConfig.defaultSignalRepeats,
        ).clamp(
          SecureKeyboardSideChannelConfig.minimumSignalRepeats,
          SecureKeyboardSideChannelConfig.maximumSignalRepeats,
        ),
    privateAudioAcknowledged: raw['privateAudioAcknowledged'] == true,
  );
}

/// Canonical ARGB palettes for the layered keyboard glyphs. The layer order
/// of colors is PUBLIC (it is the visible legend); the ACTIVE layer is never
/// conveyed visually — it comes from the haptic challenge plus the user
/// personal rule.
///
/// * index 0 — classic red/blue/purple/green.
/// * index 1 — colorblind-safe orange/sky-blue/gray/brown.
/// * index 2 — soft pastels for dark themes.
const List<int> secureKeyboardClassicPalette = <int>[
  0xFFE64A3A,
  0xFF2E86DE,
  0xFF8E44AD,
  0xFF27AE60,
];

const List<int> secureKeyboardColorblindSafePalette = <int>[
  0xFFF58220,
  0xFF56B4E9,
  0xFF9A9A9A,
  0xFF6D4C41,
];

const List<int> secureKeyboardSoftDarkPalette = <int>[
  0xFFEF9A9A,
  0xFF90CAF9,
  0xFFB39DDB,
  0xFFA5D6A7,
];

const List<List<int>> secureKeyboardPalettePresets = <List<int>>[
  secureKeyboardClassicPalette,
  secureKeyboardColorblindSafePalette,
  secureKeyboardSoftDarkPalette,
];

/// Calibration rounds required to keep adaptive blind-guess acceptance at or
/// below 1 / 1024 while still covering every possible cue once up front.
///
/// The coverage prefix is a shuffled permutation, so after each correct answer
/// a guesser can eliminate that cue. Its search space is therefore
/// `layerCount!`, not `layerCount^layerCount`; the remaining rounds are
/// independent challenges.
int secureKeyboardCalibrationRounds(int layerCount) {
  return switch (layerCount) {
    2 => 11,
    3 => 8,
    4 => 7,
    _ => throw RangeError.range(
      layerCount,
      SecureKeyboardSideChannelConfig.minimumLayerCount,
      SecureKeyboardSideChannelConfig.maximumLayerCount,
      'layerCount',
    ),
  };
}

/// Returns the palette preset for [id], clamped into the available range.
List<int> secureKeyboardPaletteById(int id) {
  return secureKeyboardPalettePresets[id.clamp(
    0,
    secureKeyboardPalettePresets.length - 1,
  )];
}

/// The complete secure-keyboard user policy.
final class SecureKeyboardPolicy {
  const SecureKeyboardPolicy({
    this.digits = SecureKeyboardRandomizationMode.perCharacter,
    this.letters = SecureKeyboardRandomizationMode.perSession,
    this.symbols = SecureKeyboardRandomizationMode.perSession,
    this.sideChannel = const SecureKeyboardSideChannelConfig(),
  });

  final SecureKeyboardRandomizationMode digits;
  final SecureKeyboardRandomizationMode letters;
  final SecureKeyboardRandomizationMode symbols;
  final SecureKeyboardSideChannelConfig sideChannel;

  SecureKeyboardRandomizationMode modeFor(SecureKeyboardPageFamily family) {
    return switch (family) {
      SecureKeyboardPageFamily.digits => digits,
      SecureKeyboardPageFamily.letters => letters,
      SecureKeyboardPageFamily.symbols => symbols,
    };
  }

  SecureKeyboardLayoutConfiguration layoutConfigurationFor(
    SensitiveValueKind kind, {
    int? layerCount,
  }) {
    return SecureKeyboardLayoutConfiguration(
      initialPage: kind == SensitiveValueKind.pin
          ? SecureKeyboardPage.digits
          : SecureKeyboardPage.lowercase,
      randomizeDigits: digits != SecureKeyboardRandomizationMode.off,
      randomizeLetters: letters != SecureKeyboardRandomizationMode.off,
      randomizeSymbols: symbols != SecureKeyboardRandomizationMode.off,
      layerCount:
          layerCount ?? (sideChannel.enabled ? sideChannel.layerCount : 1),
      layerScope: sideChannel.layerScope,
    );
  }

  SecureKeyboardPolicy withMode(
    SecureKeyboardPageFamily family,
    SecureKeyboardRandomizationMode mode,
  ) {
    return switch (family) {
      SecureKeyboardPageFamily.digits => copyWith(digits: mode),
      SecureKeyboardPageFamily.letters => copyWith(letters: mode),
      SecureKeyboardPageFamily.symbols => copyWith(symbols: mode),
    };
  }

  SecureKeyboardPolicy copyWith({
    SecureKeyboardRandomizationMode? digits,
    SecureKeyboardRandomizationMode? letters,
    SecureKeyboardRandomizationMode? symbols,
    SecureKeyboardSideChannelConfig? sideChannel,
  }) => SecureKeyboardPolicy(
    digits: digits ?? this.digits,
    letters: letters ?? this.letters,
    symbols: symbols ?? this.symbols,
    sideChannel: sideChannel ?? this.sideChannel,
  );

  Map<String, Object?> toPublicJson() => <String, Object?>{
    'digits': digits.name,
    'letters': letters.name,
    'symbols': symbols.name,
    'sideChannel': sideChannel.toPublicJson(),
  };

  /// Lenient parser; delegates field coercion to the side-channel config and
  /// the enum-by-name helpers.
  factory SecureKeyboardPolicy.fromPublicJson(
    Object? raw, {
    SecureKeyboardProtectedRule? protectedRule,
    SecureKeyboardProtectedLayerScope? protectedLayerScope,
  }) {
    if (raw is! Map) {
      return const SecureKeyboardPolicy();
    }
    return SecureKeyboardPolicy(
      digits: _enumByName(
        SecureKeyboardRandomizationMode.values,
        raw['digits'],
        SecureKeyboardRandomizationMode.perCharacter,
      ),
      letters: _enumByName(
        SecureKeyboardRandomizationMode.values,
        raw['letters'],
        SecureKeyboardRandomizationMode.perSession,
      ),
      symbols: _enumByName(
        SecureKeyboardRandomizationMode.values,
        raw['symbols'],
        SecureKeyboardRandomizationMode.perSession,
      ),
      sideChannel: SecureKeyboardSideChannelConfig.fromPublicJson(
        raw['sideChannel'],
        protectedRule: protectedRule,
        protectedLayerScope: protectedLayerScope,
      ),
    );
  }

  /// Returns a list of human-readable problems. An empty list means the
  /// policy is valid:
  ///
  /// * side-channel enabled requires every family to be at least per-session.
  /// * layer count must be within 2..4.
  /// * challenge interval must be within 1..20.
  /// * rule offset must be within 0..9.
  /// * oddEven requires exactly two layers.
  List<String> validate() {
    final problems = <String>[];
    if (!sideChannel.layerScope.isValid) {
      problems.add('layerScope must contain at least one page family');
    }
    if (sideChannel.enabled) {
      for (final family in SecureKeyboardPageFamily.values) {
        if (sideChannel.layerScope.includes(family) &&
            modeFor(family) == SecureKeyboardRandomizationMode.off) {
          problems.add(
            'side-channel enabled requires ${family.name} to be at least perSession',
          );
        }
      }
      if (!sideChannel.calibrationPassed) {
        problems.add('side-channel enabled requires calibrationPassed');
      }
      if (sideChannel.signalMode == SecureKeyboardSignalMode.privateAudio &&
          !sideChannel.privateAudioAcknowledged) {
        problems.add('privateAudio requires privateAudioAcknowledged');
      }
    }
    if (sideChannel.privateAudioRouteFingerprint != null &&
        !isValidSecureKeyboardAudioRouteFingerprint(
          sideChannel.privateAudioRouteFingerprint,
        )) {
      problems.add('privateAudioRouteFingerprint must be canonical SHA-256');
    }
    if (sideChannel.privateAudioRouteManuallyConfirmed &&
        sideChannel.privateAudioRouteFingerprint == null) {
      problems.add(
        'manual private audio confirmation requires an endpoint fingerprint',
      );
    }
    if (sideChannel.privateAudioRouteFingerprint != null &&
        !sideChannel.privateAudioAcknowledged) {
      problems.add('private audio route binding requires acknowledgement');
    }
    if (sideChannel.signalMode == SecureKeyboardSignalMode.haptic &&
        sideChannel.privateAudioRouteFingerprint != null) {
      problems.add('haptic mode cannot retain a private audio route binding');
    }
    if (sideChannel.layerCount <
            SecureKeyboardSideChannelConfig.minimumLayerCount ||
        sideChannel.layerCount >
            SecureKeyboardSideChannelConfig.maximumLayerCount) {
      problems.add('layerCount must be within 2..4');
    }
    if (sideChannel.challengeIntervalCharacters <
            SecureKeyboardSideChannelConfig
                .minimumChallengeIntervalCharacters ||
        sideChannel.challengeIntervalCharacters >
            SecureKeyboardSideChannelConfig
                .maximumChallengeIntervalCharacters) {
      problems.add('challengeIntervalCharacters must be within 1..20');
    }
    if (sideChannel.ruleOffset <
            SecureKeyboardSideChannelConfig.minimumRuleOffset ||
        sideChannel.ruleOffset >
            SecureKeyboardSideChannelConfig.maximumRuleOffset) {
      problems.add('ruleOffset must be within 0..9');
    }
    if (sideChannel.ruleTemplate == SecureKeyboardRuleTemplate.oddEven &&
        sideChannel.layerCount != 2) {
      problems.add('oddEven requires layerCount == 2');
    }
    if (sideChannel.signalRepeats <
            SecureKeyboardSideChannelConfig.minimumSignalRepeats ||
        sideChannel.signalRepeats >
            SecureKeyboardSideChannelConfig.maximumSignalRepeats) {
      problems.add('signalRepeats must be within 1..2');
    }
    return problems;
  }

  bool get isValid => validate().isEmpty;

  /// Returns an equivalent policy where every invalid combination is coerced:
  /// randomization floors to perSession while the side channel is enabled and
  /// the side-channel config is normalized to its documented bounds.
  SecureKeyboardPolicy sanitize() {
    final sideChannel = this.sideChannel.sanitize();
    SecureKeyboardRandomizationMode floor(
      SecureKeyboardPageFamily family,
      SecureKeyboardRandomizationMode mode,
    ) {
      if (sideChannel.enabled &&
          sideChannel.layerScope.includes(family) &&
          mode == SecureKeyboardRandomizationMode.off) {
        return SecureKeyboardRandomizationMode.perSession;
      }
      return mode;
    }

    return SecureKeyboardPolicy(
      digits: floor(SecureKeyboardPageFamily.digits, digits),
      letters: floor(SecureKeyboardPageFamily.letters, letters),
      symbols: floor(SecureKeyboardPageFamily.symbols, symbols),
      sideChannel: sideChannel,
    );
  }

  @override
  bool operator ==(Object other) {
    return other is SecureKeyboardPolicy &&
        other.digits == digits &&
        other.letters == letters &&
        other.symbols == symbols &&
        other.sideChannel == sideChannel;
  }

  @override
  int get hashCode => Object.hash(digits, letters, symbols, sideChannel);
}

int _coerceInt(Object? raw, int fallback) {
  if (raw is int) {
    return raw;
  }
  if (raw is num) {
    return raw.toInt();
  }
  return fallback;
}

T _enumByName<T extends Enum>(List<T> values, Object? raw, T fallback) {
  if (raw is! String) {
    return fallback;
  }
  for (final value in values) {
    if (value.name == raw) {
      return value;
    }
  }
  return fallback;
}
