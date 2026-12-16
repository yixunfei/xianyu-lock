import 'dart:math' as math;

import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_challenge.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_policy.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerGeneratorTests();
  _registerRuleTests();
}

void _registerGeneratorTests() {
  group('SecureKeyboardChallengeGenerator', () {
    test('is deterministic under an injected seeded random source', () {
      final first = SecureKeyboardChallengeGenerator(random: math.Random(42))
          .next(3);
      final second = SecureKeyboardChallengeGenerator(random: math.Random(42))
          .next(3);

      expect(first, second);
    });

    test('always generates a cue inside the configured layer range', () {
      final generator = SecureKeyboardChallengeGenerator(
        random: math.Random(7),
      );
      for (var layerCount = 2; layerCount <= 4; layerCount += 1) {
        for (var sample = 0; sample < 500; sample += 1) {
          expect(
            generator.next(layerCount).cue,
            inInclusiveRange(1, layerCount),
          );
        }
      }
    });

    test(
      'rejects invalid layer counts and malformed cue values at runtime',
      () {
        final generator = SecureKeyboardChallengeGenerator(
          random: math.Random(1),
        );

        expect(() => generator.next(1), throwsRangeError);
        expect(() => generator.next(5), throwsRangeError);
        expect(() => SecureKeyboardChallenge(0), throwsRangeError);
        expect(() => SecureKeyboardChallenge(5), throwsRangeError);
      },
    );
  });
}

void _registerRuleTests() {
  group('resolveActiveLayer', () {
    test('matches modular arithmetic for every valid rule input', () {
      for (final template in SecureKeyboardRuleTemplate.values) {
        for (var layerCount = 2; layerCount <= 4; layerCount += 1) {
          if (template == SecureKeyboardRuleTemplate.oddEven &&
              layerCount != 2) {
            continue;
          }
          for (var offset = 0; offset <= 9; offset += 1) {
            for (var cue = 1; cue <= layerCount; cue += 1) {
              final actual = resolveActiveLayer(
                challenge: SecureKeyboardChallenge(cue),
                template: template,
                offset: offset,
                layerCount: layerCount,
              );
              expect(
                actual,
                _expectedLayer(template, cue, offset, layerCount),
                reason:
                    'template=$template layerCount=$layerCount '
                    'offset=$offset cue=$cue',
              );
              expect(actual, inInclusiveRange(1, layerCount));
            }
          }
        }
      }
    });

    test('rejects invalid rule bounds and unsupported odd-even layers', () {
      final challenge = SecureKeyboardChallenge(1);

      expect(
        () => resolveActiveLayer(
          challenge: challenge,
          template: SecureKeyboardRuleTemplate.directCount,
          offset: 0,
          layerCount: 1,
        ),
        throwsRangeError,
      );
      expect(
        () => resolveActiveLayer(
          challenge: challenge,
          template: SecureKeyboardRuleTemplate.directCount,
          offset: 10,
          layerCount: 2,
        ),
        throwsRangeError,
      );
      expect(
        () => resolveActiveLayer(
          challenge: challenge,
          template: SecureKeyboardRuleTemplate.oddEven,
          offset: 0,
          layerCount: 3,
        ),
        throwsArgumentError,
      );
    });
  });
}

int _expectedLayer(
  SecureKeyboardRuleTemplate template,
  int cue,
  int offset,
  int layerCount,
) {
  if (template == SecureKeyboardRuleTemplate.oddEven) {
    return cue.isOdd ? 1 : 2;
  }
  final raw = switch (template) {
    SecureKeyboardRuleTemplate.directCount => cue,
    SecureKeyboardRuleTemplate.countPlusOffset => cue + offset,
    SecureKeyboardRuleTemplate.offsetMinusCount => offset - cue,
    SecureKeyboardRuleTemplate.oddEven => throw StateError('unreachable'),
  };
  var normalized = (raw - 1) % layerCount;
  if (normalized < 0) {
    normalized += layerCount;
  }
  return normalized + 1;
}
