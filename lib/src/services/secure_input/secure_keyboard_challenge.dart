import 'dart:math' as math;

import 'secure_keyboard_policy.dart';

/// A uniformly generated, non-visual cue value. Signal implementations encode
/// this value as a pulse count or a private audio tone count.
final class SecureKeyboardChallenge {
  SecureKeyboardChallenge(this.cue) {
    if (cue < 1 || cue > SecureKeyboardSideChannelConfig.maximumLayerCount) {
      throw RangeError.range(
        cue,
        1,
        SecureKeyboardSideChannelConfig.maximumLayerCount,
        'cue',
      );
    }
  }

  final int cue;

  int get count => cue;

  @override
  bool operator ==(Object other) =>
      other is SecureKeyboardChallenge && other.cue == cue;

  @override
  int get hashCode => cue.hashCode;
}

/// Production code injects the native CSPRNG-backed `CryptoNativeRandom`;
/// tests inject a seeded [math.Random].
final class SecureKeyboardChallengeGenerator {
  SecureKeyboardChallengeGenerator({required this.random});

  final math.Random random;

  SecureKeyboardChallenge next(int layerCount) {
    if (layerCount < SecureKeyboardSideChannelConfig.minimumLayerCount ||
        layerCount > SecureKeyboardSideChannelConfig.maximumLayerCount) {
      throw RangeError.range(
        layerCount,
        SecureKeyboardSideChannelConfig.minimumLayerCount,
        SecureKeyboardSideChannelConfig.maximumLayerCount,
        'layerCount',
      );
    }
    return SecureKeyboardChallenge(1 + random.nextInt(layerCount));
  }
}

/// Resolves the active layer without rendering either the rule or result.
int resolveActiveLayer({
  required SecureKeyboardChallenge challenge,
  required SecureKeyboardRuleTemplate template,
  required int offset,
  required int layerCount,
}) {
  if (layerCount < SecureKeyboardSideChannelConfig.minimumLayerCount ||
      layerCount > SecureKeyboardSideChannelConfig.maximumLayerCount) {
    throw RangeError.range(
      layerCount,
      SecureKeyboardSideChannelConfig.minimumLayerCount,
      SecureKeyboardSideChannelConfig.maximumLayerCount,
      'layerCount',
    );
  }
  if (offset < SecureKeyboardSideChannelConfig.minimumRuleOffset ||
      offset > SecureKeyboardSideChannelConfig.maximumRuleOffset) {
    throw RangeError.range(
      offset,
      SecureKeyboardSideChannelConfig.minimumRuleOffset,
      SecureKeyboardSideChannelConfig.maximumRuleOffset,
      'offset',
    );
  }
  return switch (template) {
    SecureKeyboardRuleTemplate.directCount => _normalizeLayer(
      challenge.cue,
      layerCount,
    ),
    SecureKeyboardRuleTemplate.countPlusOffset => _normalizeLayer(
      challenge.cue + offset,
      layerCount,
    ),
    SecureKeyboardRuleTemplate.offsetMinusCount => _normalizeLayer(
      offset - challenge.cue,
      layerCount,
    ),
    SecureKeyboardRuleTemplate.oddEven =>
      layerCount == 2
          ? (challenge.cue.isOdd ? 1 : 2)
          : throw ArgumentError.value(
              template,
              'template',
              'oddEven requires layerCount == 2',
            ),
  };
}

int _normalizeLayer(int value, int layerCount) {
  var normalized = (value - 1) % layerCount;
  if (normalized < 0) {
    normalized += layerCount;
  }
  return normalized + 1;
}
