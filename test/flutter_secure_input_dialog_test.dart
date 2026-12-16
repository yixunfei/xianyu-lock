import 'dart:async';
import 'dart:math' as math;
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_challenge.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_policy.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_signal_models.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/secure_input/flutter_secure_input_dialog.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/secure_keyboard_test_fakes.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);
  tearDown(_restoreForeground);

  _registerLayoutTests();
  _registerEditingTests();
  _registerFailureTests();
  _registerCancellationTests();
  _registerSideChannelTests();
  _registerSystemAuthenticationTests();
}

void _registerSideChannelTests() {
  group('FlutterSecureInputDialog side-channel gates', () {
    testWidgets('capability probing locks characters and submit', (
      tester,
    ) async {
      final emitter = FakeSecureKeyboardSignalEmitter()
        ..probeBarrier = Completer<void>();
      final factory = RecordingMappingFactory();
      await _openDialog(
        tester,
        mappingCreator: factory.call,
        policy: _sideChannelPolicy(),
        emitter: emitter,
      );
      await tester.pump();
      await tester.pump();

      _expectInputEnabled(tester, factory.latest!, enabled: false);
      expect(
        find.byKey(const ValueKey<String>('secure_input_side_channel_status')),
        findsOneWidget,
      );
      emitter.probeBarrier!.complete();
      await _settle(tester);

      _expectInputEnabled(tester, factory.latest!, enabled: true);
      expect(emitter.challenges, hasLength(1));
    });

    testWidgets('every character synchronously locks for a new challenge', (
      tester,
    ) async {
      final emitter = FakeSecureKeyboardSignalEmitter();
      final factory = RecordingMappingFactory();
      await _openDialog(
        tester,
        mappingCreator: factory.call,
        policy: _sideChannelPolicy(),
        emitter: emitter,
      );
      await _settle(tester);
      expect(emitter.challenges, hasLength(1));

      emitter.emitBarrier = Completer<void>();
      await _tapFirstCharacter(tester, factory.latest!);

      expect(emitter.challenges, hasLength(2));
      _expectInputEnabled(tester, factory.latest!, enabled: false);
      emitter.emitBarrier!.complete();
      await _settle(tester);
      _expectInputEnabled(tester, factory.latest!, enabled: true);
    });

    testWidgets('playback failure stays locked until a successful retry', (
      tester,
    ) async {
      final emitter = FakeSecureKeyboardSignalEmitter()
        ..emitException = const SecureKeyboardSignalException(
          SecureKeyboardSignalFailure.playbackRejected,
        );
      final factory = RecordingMappingFactory();
      await _openDialog(
        tester,
        mappingCreator: factory.call,
        policy: _sideChannelPolicy(),
        emitter: emitter,
      );
      await _settle(tester);

      _expectInputEnabled(tester, factory.latest!, enabled: false);
      emitter.emitException = null;
      await tester.tap(
        find.byKey(const ValueKey<String>('secure_input_side_channel_action')),
      );
      await _settle(tester);

      expect(emitter.probedConfigs, hasLength(2));
      _expectInputEnabled(tester, factory.latest!, enabled: true);
    });
  });
}

void _registerLayoutTests() {
  group('FlutterSecureInputDialog layout', () {
    testWidgets('compact phone layout has no text editor or overflow', (
      tester,
    ) async {
      tester.view
        ..physicalSize = const Size(320, 640)
        ..devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await _openDialog(tester);
      await _settle(tester);

      expect(find.byType(EditableText), findsNothing);
      expect(
        find.byKey(const ValueKey<String>('flutter_secure_input_mask')),
        findsOneWidget,
      );
      expect(
        find.byKey(const ValueKey<String>('secure_keyboard_space')),
        findsOneWidget,
      );
      final sheet = tester.getRect(
        find.byKey(const ValueKey<String>('flutter_secure_input_dialog')),
      );
      expect(sheet.left, greaterThanOrEqualTo(0));
      expect(sheet.right, lessThanOrEqualTo(320));
      expect(sheet.bottom, closeTo(640, 0.5));
      expect(tester.takeException(), isNull);
    });

    for (final scale in <double>[2, 3]) {
      testWidgets('320px dialog remains scrollable at ${scale}x text', (
        tester,
      ) async {
        tester.view
          ..physicalSize = const Size(320, 640)
          ..devicePixelRatio = 1;
        tester.platformDispatcher.textScaleFactorTestValue = scale;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);
        addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);

        await _openDialog(tester);
        await _settle(tester);

        final body = find.byKey(
          const ValueKey<String>('secure_input_scrollable_body'),
        );
        final scrollable = find.descendant(
          of: body,
          matching: find.byType(Scrollable),
        );
        final submit = find.byKey(
          const ValueKey<String>('flutter_secure_input_submit'),
        );
        expect(scrollable, findsOneWidget);
        expect(
          tester.state<ScrollableState>(scrollable).position.maxScrollExtent,
          greaterThan(0),
        );
        expect(tester.getRect(submit).right, lessThanOrEqualTo(320));
        expect(tester.getRect(submit).bottom, lessThanOrEqualTo(640));
        expect(tester.takeException(), isNull);
      });
    }

    testWidgets('mask reports only whether any opaque input exists', (
      tester,
    ) async {
      final factory = RecordingMappingFactory();
      await _openDialog(tester, mappingCreator: factory.call);
      await _settle(tester);
      expect(find.byKey(const ValueKey<bool>(false)), findsOneWidget);

      await _tapFirstCharacter(tester, factory.latest!);
      expect(find.byKey(const ValueKey<bool>(true)), findsOneWidget);

      await _tapFirstCharacter(tester, factory.latest!);
      expect(find.byKey(const ValueKey<bool>(true)), findsOneWidget);
      expect(find.textContaining('•'), findsNothing);
    });
  });
}

void _registerEditingTests() {
  group('FlutterSecureInputDialog editing', () {
    testWidgets(
      'character input stays opaque and submit transfers the handle',
      (tester) async {
        final session = FakeSecureInputSession();
        final factory = RecordingMappingFactory();
        final result = _ResultBox();
        await _openDialog(
          tester,
          session: session,
          mappingCreator: factory.call,
          result: result,
        );
        await _settle(tester);

        await _tapFirstCharacter(tester, factory.latest!);
        expect(session.snapshot.unicodeScalarLength, 1);
        expect(find.text('qq'), findsNothing);
        await tester.tap(
          find.byKey(const ValueKey<String>('flutter_secure_input_submit')),
        );
        await _settle(tester);

        expect(result.value?.status, ToolboxSecureSecretStatus.accepted);
        expect(result.value?.credential, same(session.submittedHandle));
      },
    );

    testWidgets('per-character mode refreshes only its configured family', (
      tester,
    ) async {
      final factory = RecordingMappingFactory();
      await _openDialog(
        tester,
        mappingCreator: factory.call,
        policy: const SecureKeyboardPolicy(
          digits: SecureKeyboardRandomizationMode.perSession,
          letters: SecureKeyboardRandomizationMode.perCharacter,
          symbols: SecureKeyboardRandomizationMode.off,
        ),
      );
      await _settle(tester);

      await _tapFirstCharacter(tester, factory.latest!);
      expect(factory.latest?.refreshCount, 1);
      await tester.tap(
        find.byKey(const ValueKey<String>('secure_keyboard_digits_page')),
      );
      await tester.pump();
      await _tapFirstCharacter(tester, factory.latest!);
      expect(factory.latest?.refreshCount, 1);
    });

    testWidgets('empty submit exposes a live validation error', (tester) async {
      final semantics = tester.ensureSemantics();
      try {
        await _openDialog(tester);
        await _settle(tester);

        await tester.tap(
          find.byKey(const ValueKey<String>('flutter_secure_input_submit')),
        );
        await tester.pump();

        expect(
          find.byKey(const ValueKey<String>('flutter_secure_input_error')),
          findsOneWidget,
        );
        expect(find.bySemanticsLabel(_prompt.invalidLabel), findsOneWidget);
      } finally {
        semantics.dispose();
      }
    });
  });
}

void _registerFailureTests() {
  group('FlutterSecureInputDialog failures', () {
    testWidgets('mapping startup failure returns a sanitized diagnostic', (
      tester,
    ) async {
      final result = _ResultBox();
      await _openDialog(
        tester,
        result: result,
        mappingCreator: ({required target, required configuration}) {
          throw StateError('untrusted detail');
        },
      );
      await _settle(tester);

      expect(result.value?.status, ToolboxSecureSecretStatus.unavailable);
      expect(
        result.value?.diagnostic?.reason,
        ToolboxSecureInputFailureReason.keyboardInitializationFailed,
      );
      expect(
        result.value?.diagnostic?.operation,
        'secure_keyboard_mapping_create',
      );
    });

    testWidgets('post-insert refresh failure immediately cancels the session', (
      tester,
    ) async {
      final session = FakeSecureInputSession();
      final result = _ResultBox();
      late _RefreshFailingMapping mapping;
      await _openDialog(
        tester,
        session: session,
        result: result,
        policy: const SecureKeyboardPolicy(
          letters: SecureKeyboardRandomizationMode.perCharacter,
        ),
        mappingCreator: ({required target, required configuration}) =>
            mapping = _RefreshFailingMapping(target),
      );
      await _settle(tester);

      await tester.tap(find.byKey(ObjectKey(mapping.keys.first)));
      await _settle(tester);

      expect(result.value?.status, ToolboxSecureSecretStatus.unavailable);
      expect(
        result.value?.diagnostic?.operation,
        'secure_keyboard_mapping_operation',
      );
      expect(session.snapshot.lifecycle, SecureInputSessionLifecycle.disposed);
    });

    testWidgets('native session mutation failure closes secure input', (
      tester,
    ) async {
      final session = FakeSecureInputSession(
        clearError: StateError('untrusted detail'),
      );
      final result = _ResultBox();
      await _openDialog(tester, session: session, result: result);
      await _settle(tester);

      await tester.tap(
        find.byKey(const ValueKey<String>('secure_keyboard_clear')),
      );
      await _settle(tester);

      expect(result.value?.status, ToolboxSecureSecretStatus.unavailable);
      expect(
        result.value?.diagnostic?.operation,
        'secure_input_session_mutation',
      );
      expect(session.snapshot.lifecycle, SecureInputSessionLifecycle.disposed);
    });
  });
}

void _registerCancellationTests() {
  group('FlutterSecureInputDialog cancellation', () {
    testWidgets('pre-cancelled request does not create secure resources', (
      tester,
    ) async {
      final session = FakeSecureInputSession();
      final factory = RecordingMappingFactory();
      final result = _ResultBox();
      await _openDialog(
        tester,
        session: session,
        mappingCreator: factory.call,
        result: result,
        cancelBeforePresentation: true,
      );
      await _settle(tester);

      expect(result.value?.status, ToolboxSecureSecretStatus.cancelled);
      expect(session.isActive, isTrue);
      expect(factory.latest, isNull);
    });

    testWidgets('system back securely cancels and releases mapping first', (
      tester,
    ) async {
      final releases = <String>[];
      final session = FakeSecureInputSession(
        onDispose: () => releases.add('session'),
      );
      final result = _ResultBox();
      await _openDialog(
        tester,
        session: session,
        result: result,
        mappingCreator: ({required target, required configuration}) =>
            RecordingKeyboardMapping(
              target,
              configuration,
              onDispose: () => releases.add('mapping'),
            ),
      );
      await _settle(tester);

      await tester.binding.handlePopRoute();
      await _settle(tester);

      expect(result.value?.status, ToolboxSecureSecretStatus.cancelled);
      expect(releases, <String>['mapping', 'session']);
    });

    testWidgets('Escape securely cancels the focused dialog', (tester) async {
      final session = FakeSecureInputSession();
      final result = _ResultBox();
      await _openDialog(tester, session: session, result: result);
      await _settle(tester);
      expect(FocusManager.instance.primaryFocus?.context, isNotNull);

      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await _settle(tester);

      expect(result.value?.status, ToolboxSecureSecretStatus.cancelled);
      expect(session.snapshot.lifecycle, SecureInputSessionLifecycle.disposed);
    });

    testWidgets('unrelated view focus loss fails closed', (tester) async {
      final session = FakeSecureInputSession();
      final result = _ResultBox();
      await _openDialog(tester, session: session, result: result);
      await _settle(tester);

      _setViewFocus(tester, focused: false);
      await _settle(tester);

      expect(result.value?.status, ToolboxSecureSecretStatus.cancelled);
      expect(session.snapshot.lifecycle, SecureInputSessionLifecycle.disposed);
    });
  });
}

void _registerSystemAuthenticationTests() {
  group('FlutterSecureInputDialog system authentication', () {
    testWidgets('authentication gate locks input until it succeeds', (
      tester,
    ) async {
      final gate = Completer<bool>();
      final factory = RecordingMappingFactory();
      await _openDialog(
        tester,
        mappingCreator: factory.call,
        policy: const SecureKeyboardPolicy(
          sideChannel: SecureKeyboardSideChannelConfig(systemAuthGate: true),
        ),
        systemAuthGate: ({required localizedReason}) => gate.future,
      );
      await tester.pump(const Duration(milliseconds: 20));

      expect(
        find.byKey(const ValueKey<String>('secure_input_system_auth_pending')),
        findsOneWidget,
      );
      expect(
        find.byKey(const ValueKey<String>('secure_keyboard_space')),
        findsNothing,
      );
      gate.complete(true);
      await _settle(tester);

      _expectInputEnabled(tester, factory.latest!, enabled: true);
    });

    testWidgets('cancel remains available during authentication', (
      tester,
    ) async {
      final gate = Completer<bool>();
      final coordinator = ToolboxNativePromptInteractionCoordinator();
      final result = _ResultBox();
      addTearDown(coordinator.dispose);
      await _openDialog(
        tester,
        result: result,
        policy: const SecureKeyboardPolicy(
          sideChannel: SecureKeyboardSideChannelConfig(systemAuthGate: true),
        ),
        nativePromptCoordinator: coordinator,
        systemAuthGate: ({required localizedReason}) => gate.future,
      );
      await tester.pump(const Duration(milliseconds: 300));

      final cancel = find.byKey(
        const ValueKey<String>('flutter_secure_input_cancel'),
      );
      expect(tester.widget<TextButton>(cancel).onPressed, isNotNull);
      await tester.tap(cancel);
      await _settle(tester);

      expect(coordinator.active, isNull);
      expect(result.value?.status, ToolboxSecureSecretStatus.cancelled);
      gate.complete(true);
      await tester.pump();
    });

    for (final state in <AppLifecycleState>[
      AppLifecycleState.hidden,
      AppLifecycleState.paused,
    ]) {
      testWidgets('$state cancels while authentication is active', (
        tester,
      ) async {
        final gate = Completer<bool>();
        final session = FakeSecureInputSession();
        final result = _ResultBox();
        await _openDialog(
          tester,
          session: session,
          result: result,
          policy: const SecureKeyboardPolicy(
            sideChannel: SecureKeyboardSideChannelConfig(systemAuthGate: true),
          ),
          systemAuthGate: ({required localizedReason}) => gate.future,
        );
        await tester.pump(const Duration(milliseconds: 20));

        tester.binding.handleAppLifecycleStateChanged(state);
        await _settle(tester);

        expect(result.value?.status, ToolboxSecureSecretStatus.cancelled);
        expect(
          session.snapshot.lifecycle,
          SecureInputSessionLifecycle.disposed,
        );
        gate.complete(true);
      });
    }
  });
}

Future<void> _openDialog(
  WidgetTester tester, {
  FakeSecureInputSession? session,
  SecureKeyboardMappingCreator? mappingCreator,
  SecureKeyboardPolicy policy = const SecureKeyboardPolicy(),
  FakeSecureKeyboardSignalEmitter? emitter,
  SecureInputSystemAuthGate? systemAuthGate,
  ToolboxNativePromptInteractionCoordinator? nativePromptCoordinator,
  bool cancelBeforePresentation = false,
  _ResultBox? result,
}) async {
  final target = session ?? FakeSecureInputSession();
  await tester.pumpWidget(
    _DialogHarness(
      result: result ?? _ResultBox(),
      session: target,
      mappingCreator: mappingCreator ?? RecordingMappingFactory().call,
      policy: policy,
      emitter: emitter,
      systemAuthGate: systemAuthGate,
      nativePromptCoordinator: nativePromptCoordinator,
      cancelBeforePresentation: cancelBeforePresentation,
    ),
  );
  await tester.tap(find.byKey(const ValueKey<String>('open_secure_input')));
  await tester.pump();
}

Future<void> _settle(WidgetTester tester) async {
  await tester.pumpAndSettle(
    const Duration(milliseconds: 10),
    EnginePhase.sendSemanticsUpdate,
    const Duration(seconds: 2),
  );
}

Future<void> _tapFirstCharacter(
  WidgetTester tester,
  SecureKeyboardMapping mapping,
) async {
  final key = mapping.keys.firstWhere((candidate) => !candidate.isSpace);
  await tester.tap(find.byKey(ObjectKey(key)));
  await tester.pump();
}

void _expectInputEnabled(
  WidgetTester tester,
  SecureKeyboardMapping mapping, {
  required bool enabled,
}) {
  final key = mapping.keys.firstWhere((candidate) => !candidate.isSpace);
  final character = tester.widget<FilledButton>(find.byKey(ObjectKey(key)));
  final submit = tester.widget<FilledButton>(
    find.byKey(const ValueKey<String>('flutter_secure_input_submit')),
  );
  expect(character.onPressed != null, enabled);
  expect(submit.onPressed != null, enabled);
}

void _setViewFocus(WidgetTester tester, {required bool focused}) {
  tester.binding.handleViewFocusChanged(
    ui.ViewFocusEvent(
      viewId: tester.view.viewId,
      state: focused ? ui.ViewFocusState.focused : ui.ViewFocusState.unfocused,
      direction: ui.ViewFocusDirection.undefined,
    ),
  );
}

void _restoreForeground() {
  final binding = TestWidgetsFlutterBinding.instance;
  binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
  binding.handleViewFocusChanged(
    ui.ViewFocusEvent(
      viewId: binding.platformDispatcher.views.first.viewId,
      state: ui.ViewFocusState.focused,
      direction: ui.ViewFocusDirection.undefined,
    ),
  );
}

final class _ResultBox {
  ToolboxSecureSecretResult? value;
}

final class _DialogHarness extends StatelessWidget {
  const _DialogHarness({
    required this.result,
    required this.session,
    required this.mappingCreator,
    required this.policy,
    this.emitter,
    this.systemAuthGate,
    this.nativePromptCoordinator,
    this.cancelBeforePresentation = false,
  });

  final _ResultBox result;
  final FakeSecureInputSession session;
  final SecureKeyboardMappingCreator mappingCreator;
  final SecureKeyboardPolicy policy;
  final SecureKeyboardSignalEmitter? emitter;
  final SecureInputSystemAuthGate? systemAuthGate;
  final ToolboxNativePromptInteractionCoordinator? nativePromptCoordinator;
  final bool cancelBeforePresentation;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      home: Scaffold(
        body: Builder(
          builder: (context) => FilledButton(
            key: const ValueKey<String>('open_secure_input'),
            onPressed: () async {
              final cancellation = FlutterSecureInputCancellation();
              if (cancelBeforePresentation) {
                cancellation.cancel();
              }
              try {
                result.value =
                    await showModalBottomSheet<ToolboxSecureSecretResult>(
                      context: context,
                      isDismissible: false,
                      enableDrag: false,
                      isScrollControlled: true,
                      useSafeArea: false,
                      backgroundColor: Colors.transparent,
                      builder: (_) => FlutterSecureInputDialog(
                        prompt: _prompt,
                        cancellation: cancellation,
                        sessionCreator: ({
                          required kind,
                          required maximumUtf8Bytes,
                        }) => session,
                        keyboardMappingCreator: mappingCreator,
                        policy: policy,
                        signalEmitter: emitter,
                        challengeGenerator: SecureKeyboardChallengeGenerator(
                          random: math.Random(17),
                        ),
                        systemAuthGate: systemAuthGate,
                        nativePromptCoordinator: nativePromptCoordinator,
                      ),
                    );
              } finally {
                cancellation.dispose();
              }
            },
            child: const Text('Open'),
          ),
        ),
      ),
    );
  }
}

SecureKeyboardPolicy _sideChannelPolicy() {
  return const SecureKeyboardPolicy(
    sideChannel: SecureKeyboardSideChannelConfig(
      enabled: true,
      layerCount: 3,
      layerScope: SecureKeyboardLayerScope.all,
      challengePolicy: SecureKeyboardChallengePolicy.everyNCharacters,
      challengeIntervalCharacters: 1,
      ruleRevision: 1,
      calibrationPassed: true,
    ),
  );
}

const _prompt = ToolboxSecureSecretPrompt(
  title: 'Credential',
  message: 'Enter credential',
  confirmLabel: 'Confirm',
  cancelLabel: 'Cancel',
  invalidLabel: 'Invalid',
  maximumUtf8Bytes: 64,
);

final class _RefreshFailingMapping implements SecureKeyboardMapping {
  _RefreshFailingMapping(this.target);

  final SecureInputSession target;

  @override
  SecureKeyboardPage get currentPage => SecureKeyboardPage.lowercase;

  @override
  List<SecureKeyboardKey> get keys => const <SecureKeyboardKey>[
    SecureKeyboardKey(label: 'q', token: 113),
    SecureKeyboardKey(label: ' ', token: 32),
  ];

  @override
  void activatePage(SecureKeyboardPage page) {}

  @override
  void refreshCurrentPage() => throw StateError('refresh failed');

  @override
  void insertToken(int token) => target.insertScalar(token);

  @override
  void dispose() {}
}
