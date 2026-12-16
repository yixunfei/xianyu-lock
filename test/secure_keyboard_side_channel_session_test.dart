import 'dart:async';
import 'dart:math' as math;

import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_challenge.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_policy.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_side_channel_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_signal.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/secure_keyboard_test_fakes.dart';

const _baseConfig = SecureKeyboardSideChannelConfig(
  enabled: true,
  layerCount: 3,
  ruleRevision: 1,
  calibrationPassed: true,
  challengePolicy: SecureKeyboardChallengePolicy.manualOnly,
);

void main() {
  _registerPreparationTests();
  _registerPlaybackTests();
  _registerPolicyTriggerTests();
}

void _registerPreparationTests() {
  test(
    'missing calibration fails closed and cannot be bypassed manually',
    () async {
      final emitter = FakeSecureKeyboardSignalEmitter();
      final session = _session(
        emitter,
        config: _baseConfig.copyWith(calibrationPassed: false),
      );
      addTearDown(session.dispose);

      await session.initialize(SecureKeyboardPageFamily.digits);

      expect(session.state, SecureKeyboardCueState.failed);
      expect(session.failure, SecureKeyboardCueFailure.calibrationRequired);
      expect(session.inputAllowed, isFalse);
      expect(await session.playChallenge(), isFalse);
      expect(emitter.probedConfigs, isEmpty);
      expect(emitter.challenges, isEmpty);
    },
  );

  test(
    'unavailable capability cannot be bypassed with direct playback',
    () async {
      final emitter = FakeSecureKeyboardSignalEmitter(
        capability: const SecureKeyboardSignalCapability.unavailable(
          SecureKeyboardSignalFailure.hardwareUnavailable,
        ),
      );
      final session = _session(emitter);
      addTearDown(session.dispose);

      await session.initialize(SecureKeyboardPageFamily.digits);

      expect(session.state, SecureKeyboardCueState.failed);
      expect(session.failure, SecureKeyboardCueFailure.signalUnavailable);
      expect(
        session.signalFailure,
        SecureKeyboardSignalFailure.hardwareUnavailable,
      );
      expect(await session.playChallenge(), isFalse);
      expect(emitter.challenges, isEmpty);
    },
  );

  test(
    'manual mode probes first and remains locked until the first cue',
    () async {
      final emitter = FakeSecureKeyboardSignalEmitter();
      final session = _session(emitter);
      addTearDown(session.dispose);

      await session.initialize(SecureKeyboardPageFamily.digits);

      expect(session.state, SecureKeyboardCueState.awaiting);
      expect(session.inputAllowed, isFalse);
      expect(session.canPlayChallenge, isTrue);
      expect(emitter.probedConfigs, hasLength(1));
      expect(emitter.challenges, isEmpty);

      expect(await session.playChallenge(), isTrue);
      expect(session.state, SecureKeyboardCueState.ready);
      expect(session.inputAllowed, isTrue);
      expect(emitter.challenges, hasLength(1));
    },
  );
}

void _registerPlaybackTests() {
  test(
    'input is locked during playback and concurrent playback is rejected',
    () async {
      final emitter = FakeSecureKeyboardSignalEmitter();
      final barrier = Completer<void>();
      emitter.emitBarrier = barrier;
      final session = _session(emitter);
      addTearDown(session.dispose);
      await session.initialize(SecureKeyboardPageFamily.digits);

      final first = session.playChallenge();
      await Future<void>.delayed(Duration.zero);

      expect(session.state, SecureKeyboardCueState.playing);
      expect(session.inputAllowed, isFalse);
      expect(session.activeLayer, 0);
      expect(await session.playChallenge(), isFalse);
      expect(emitter.challenges, hasLength(1));

      barrier.complete();
      expect(await first, isTrue);
      expect(session.state, SecureKeyboardCueState.ready);
      expect(session.inputAllowed, isTrue);
    },
  );

  test(
    'playback failure stays locked and retry probes again before success',
    () async {
      final emitter = FakeSecureKeyboardSignalEmitter()
        ..emitException = const SecureKeyboardSignalException(
          SecureKeyboardSignalFailure.playbackRejected,
        );
      final session = _session(emitter);
      addTearDown(session.dispose);
      await session.initialize(SecureKeyboardPageFamily.digits);

      expect(await session.playChallenge(), isFalse);
      expect(session.state, SecureKeyboardCueState.failed);
      expect(session.failure, SecureKeyboardCueFailure.playbackFailed);
      expect(session.activeLayer, 0);
      expect(session.inputAllowed, isFalse);
      expect(session.canRetry, isTrue);

      emitter.emitException = null;
      expect(await session.retry(), isTrue);
      expect(emitter.probedConfigs, hasLength(2));
      expect(emitter.challenges, hasLength(2));
      expect(session.state, SecureKeyboardCueState.ready);
    },
  );

  test(
    'challenge source failure is converted to a locked failure state',
    () async {
      final emitter = FakeSecureKeyboardSignalEmitter();
      final session = SecureKeyboardSideChannelSession(
        config: _baseConfig,
        challengeGenerator: SecureKeyboardChallengeGenerator(
          random: _ThrowingRandom(),
        ),
        signalEmitter: emitter,
        disposeEmitter: false,
      );
      addTearDown(session.dispose);
      await session.initialize(SecureKeyboardPageFamily.digits);

      expect(await session.playChallenge(), isFalse);
      expect(session.state, SecureKeyboardCueState.failed);
      expect(session.inputAllowed, isFalse);
    },
  );

  test('only an owned emitter is disposed with the session', () async {
    final ownedEmitter = FakeSecureKeyboardSignalEmitter();
    final borrowedEmitter = FakeSecureKeyboardSignalEmitter();
    final owned = _session(ownedEmitter, disposeEmitter: true);
    final borrowed = _session(borrowedEmitter);

    owned.dispose();
    borrowed.dispose();
    await Future<void>.delayed(Duration.zero);

    expect(ownedEmitter.disposeCount, 1);
    expect(borrowedEmitter.disposeCount, 0);
  });
}

void _registerPolicyTriggerTests() {
  test(
    'unscoped families stay usable and do not emit selection signals',
    () async {
      final emitter = FakeSecureKeyboardSignalEmitter();
      final session = _session(emitter);
      addTearDown(session.dispose);

      await session.initialize(SecureKeyboardPageFamily.letters);

      expect(session.currentFamilyLayered, isFalse);
      expect(session.inputAllowed, isTrue);
      expect(emitter.probedConfigs, isEmpty);
      expect(emitter.challenges, isEmpty);

      final enteredDigits = session.handlePageChanged(
        SecureKeyboardPageFamily.digits,
      );
      expect(session.currentFamilyLayered, isTrue);
      expect(session.inputAllowed, isFalse);
      await enteredDigits;
      expect(session.state, SecureKeyboardCueState.awaiting);
      expect(session.inputAllowed, isFalse);
      expect(emitter.challenges, isEmpty);
      expect(await session.playChallenge(), isTrue);
      expect(session.inputAllowed, isTrue);
      expect(emitter.challenges, hasLength(1));

      await session.handlePageChanged(SecureKeyboardPageFamily.symbols);
      expect(session.currentFamilyLayered, isFalse);
      expect(session.inputAllowed, isTrue);
      expect(session.activeLayer, 0);

      await session.handlePageChanged(SecureKeyboardPageFamily.digits);
      expect(session.currentFamilyLayered, isTrue);
      expect(session.state, SecureKeyboardCueState.ready);
      expect(session.inputAllowed, isTrue);
      expect(emitter.probedConfigs, hasLength(2));
      expect(emitter.challenges, hasLength(1));
    },
  );

  test(
    'page-switch and character policies request cues at exact boundaries',
    () async {
      final pageEmitter = FakeSecureKeyboardSignalEmitter();
      final pageSession = _session(
        pageEmitter,
        config: _baseConfig.copyWith(
          challengePolicy: SecureKeyboardChallengePolicy.pageSwitch,
        ),
      );
      addTearDown(pageSession.dispose);
      await pageSession.initialize(SecureKeyboardPageFamily.digits);
      expect(pageEmitter.challenges, hasLength(1));
      await pageSession.handlePageChanged(SecureKeyboardPageFamily.digits);
      expect(pageEmitter.challenges, hasLength(2));

      final characterEmitter = FakeSecureKeyboardSignalEmitter();
      final characterSession = _session(
        characterEmitter,
        config: _baseConfig.copyWith(
          challengePolicy: SecureKeyboardChallengePolicy.everyNCharacters,
          challengeIntervalCharacters: 2,
        ),
      );
      addTearDown(characterSession.dispose);
      await characterSession.initialize(SecureKeyboardPageFamily.digits);
      characterSession.handleInsert(SecureKeyboardPageFamily.digits);
      expect(characterEmitter.challenges, hasLength(1));
      characterSession.handleInsert(SecureKeyboardPageFamily.digits);
      await Future<void>.delayed(Duration.zero);
      expect(characterEmitter.challenges, hasLength(2));
    },
  );
}

SecureKeyboardSideChannelSession _session(
  FakeSecureKeyboardSignalEmitter emitter, {
  SecureKeyboardSideChannelConfig config = _baseConfig,
  bool disposeEmitter = false,
}) {
  return SecureKeyboardSideChannelSession(
    config: config,
    challengeGenerator: SecureKeyboardChallengeGenerator(
      random: math.Random(17),
    ),
    signalEmitter: emitter,
    disposeEmitter: disposeEmitter,
  );
}

final class _ThrowingRandom implements math.Random {
  @override
  bool nextBool() => throw StateError('test random failure');

  @override
  double nextDouble() => throw StateError('test random failure');

  @override
  int nextInt(int max) => throw StateError('test random failure');
}
