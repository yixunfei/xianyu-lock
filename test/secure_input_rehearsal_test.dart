import 'dart:async';
import 'dart:math' as math;
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_challenge.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_policy.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_signal.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/secure_input/secure_input_rehearsal_dialog.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/secure_keyboard_test_fakes.dart';

const _config = SecureKeyboardSideChannelConfig(
  layerCount: 3,
  paletteId: 0,
  ruleTemplate: SecureKeyboardRuleTemplate.directCount,
  ruleRevision: 1,
);

void main() {
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);
  tearDown(() {
    TestWidgetsFlutterBinding.instance.handleAppLifecycleStateChanged(
      AppLifecycleState.resumed,
    );
  });

  group('SecureInputRehearsalDialog', () {
    _registerPlaybackGateTests();
    _registerFailureTests();
    _registerScoringTests();
    _registerReplayTest();
  });
}

void _registerPlaybackGateTests() {
  testWidgets('probes capability and locks answers until playback completes', (
    tester,
  ) async {
    final emitter = FakeSecureKeyboardSignalEmitter();
    emitter.emitBarrier = Completer<void>();
    await _open(tester, emitter: emitter, seed: 3);
    await tester.pump();

    expect(emitter.probedConfigs, hasLength(1));
    expect(emitter.challenges, hasLength(1));
    expect(
      find.byKey(const ValueKey<String>('secure_rehearsal_playing')),
      findsOneWidget,
    );
    _expectOptionEnabled(tester, 1, enabled: false);

    emitter.emitBarrier!.complete();
    await tester.pumpAndSettle();

    _expectOptionEnabled(tester, 1, enabled: true);
    expect(
      find.byKey(const ValueKey<String>('secure_rehearsal_option_4')),
      findsNothing,
    );
  });
}

void _registerFailureTests() {
  testWidgets('unavailable capability fails explicitly without a challenge', (
    tester,
  ) async {
    final emitter = FakeSecureKeyboardSignalEmitter(
      capability: const SecureKeyboardSignalCapability.unavailable(
        SecureKeyboardSignalFailure.hardwareUnavailable,
      ),
    );

    await _open(tester, emitter: emitter, seed: 1);
    await tester.pumpAndSettle();

    expect(
      find.byKey(const ValueKey<String>('secure_rehearsal_failure')),
      findsOneWidget,
    );
    expect(emitter.challenges, isEmpty);
  });

  testWidgets('playback rejection fails and keeps every answer locked', (
    tester,
  ) async {
    final emitter = FakeSecureKeyboardSignalEmitter()
      ..emitException = const SecureKeyboardSignalException(
        SecureKeyboardSignalFailure.playbackRejected,
      );

    await _open(tester, emitter: emitter, seed: 1);
    await tester.pumpAndSettle();

    expect(
      find.byKey(const ValueKey<String>('secure_rehearsal_failure')),
      findsOneWidget,
    );
    _expectOptionEnabled(tester, 1, enabled: false);
  });

  testWidgets('leaving the foreground invalidates the calibration run', (
    tester,
  ) async {
    final emitter = FakeSecureKeyboardSignalEmitter();
    await _open(tester, emitter: emitter, seed: 11);
    await tester.pumpAndSettle();

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();

    expect(
      find.byKey(const ValueKey<String>('secure_rehearsal_failure')),
      findsOneWidget,
    );
    _expectOptionEnabled(tester, 1, enabled: false);
    expect(emitter.disposeCount, greaterThanOrEqualTo(1));
  });

  testWidgets('view focus loss stops playback and invalidates calibration', (
    tester,
  ) async {
    final emitter = FakeSecureKeyboardSignalEmitter();
    await _open(tester, emitter: emitter, seed: 13);
    await tester.pumpAndSettle();

    tester.binding.handleViewFocusChanged(
      ui.ViewFocusEvent(
        viewId: tester.view.viewId,
        state: ui.ViewFocusState.unfocused,
        direction: ui.ViewFocusDirection.undefined,
      ),
    );
    await tester.pump();

    expect(
      find.byKey(const ValueKey<String>('secure_rehearsal_failure')),
      findsOneWidget,
    );
    expect(emitter.disposeCount, greaterThanOrEqualTo(1));
  });
}

void _registerScoringTests() {
  testWidgets('every required round must be correct for calibration', (
    tester,
  ) async {
    const seed = 20260714;
    final result = _ResultBox();
    final emitter = FakeSecureKeyboardSignalEmitter();
    await _open(tester, emitter: emitter, seed: seed, result: result);
    await tester.pumpAndSettle();

    await _completeRounds(tester, emitter, wrongRound: null);

    expect(result.value, isTrue);
    expect(
      emitter.challenges,
      hasLength(secureKeyboardCalibrationRounds(_config.layerCount)),
    );
    expect(
      emitter.challenges.map((challenge) => challenge.cue).toSet(),
      containsAll(<int>{1, 2, 3}),
    );
    expect(find.byType(AlertDialog), findsNothing);
  });

  testWidgets('one incorrect round fails the complete calibration', (
    tester,
  ) async {
    const seed = 99;
    final result = _ResultBox();
    final emitter = FakeSecureKeyboardSignalEmitter();
    await _open(tester, emitter: emitter, seed: seed, result: result);
    await tester.pumpAndSettle();

    await _completeRounds(tester, emitter, wrongRound: 2);

    expect(result.value, isFalse);
  });
}

void _registerReplayTest() {
  testWidgets('replay emits the exact current challenge again', (tester) async {
    final emitter = FakeSecureKeyboardSignalEmitter();
    await _open(tester, emitter: emitter, seed: 7);
    await tester.pumpAndSettle();
    final first = emitter.challenges.single;

    await tester.tap(
      find.byKey(const ValueKey<String>('secure_rehearsal_replay')),
    );
    await tester.pumpAndSettle();

    expect(emitter.challenges, <SecureKeyboardChallenge>[first, first]);
  });
}

Future<void> _open(
  WidgetTester tester, {
  required FakeSecureKeyboardSignalEmitter emitter,
  required int seed,
  _ResultBox? result,
}) async {
  await tester.pumpWidget(
    _RehearsalHarness(
      generator: SecureKeyboardChallengeGenerator(random: math.Random(seed)),
      emitter: emitter,
      result: result ?? _ResultBox(),
    ),
  );
  await tester.tap(find.byKey(const ValueKey<String>('open_rehearsal')));
  await tester.pump();
}

Future<void> _completeRounds(
  WidgetTester tester,
  FakeSecureKeyboardSignalEmitter emitter, {
  required int? wrongRound,
}) async {
  final totalRounds = secureKeyboardCalibrationRounds(_config.layerCount);
  for (var round = 0; round < totalRounds; round += 1) {
    final challenge = emitter.challenges.last;
    final correct = resolveActiveLayer(
      challenge: challenge,
      template: _config.ruleTemplate,
      offset: _config.ruleOffset,
      layerCount: _config.layerCount,
    );
    final picked = round == wrongRound
        ? (correct % _config.layerCount) + 1
        : correct;
    await tester.tap(
      find.byKey(ValueKey<String>('secure_rehearsal_option_$picked')),
    );
    await tester.pump();
    await tester.tap(
      find.byKey(const ValueKey<String>('secure_rehearsal_next')),
    );
    await tester.pumpAndSettle();
  }
}

void _expectOptionEnabled(
  WidgetTester tester,
  int layer, {
  required bool enabled,
}) {
  final button = tester.widget<FilledButton>(
    find.byKey(ValueKey<String>('secure_rehearsal_option_$layer')),
  );
  expect(button.onPressed != null, enabled);
}

final class _ResultBox {
  bool? value;
}

final class _RehearsalHarness extends StatelessWidget {
  const _RehearsalHarness({
    required this.generator,
    required this.emitter,
    required this.result,
  });

  final SecureKeyboardChallengeGenerator generator;
  final SecureKeyboardSignalEmitter emitter;
  final _ResultBox result;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      home: Scaffold(
        body: Builder(
          builder: (context) => FilledButton(
            key: const ValueKey<String>('open_rehearsal'),
            onPressed: () async {
              result.value = await showSecureInputRehearsal(
                context,
                config: _config,
                generator: generator,
                emitter: emitter,
              );
            },
            child: const Text('Open'),
          ),
        ),
      ),
    );
  }
}
