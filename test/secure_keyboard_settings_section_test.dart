import 'dart:io';

import 'package:cipher_vault_toolbox/src/app/cipher_vault_settings_controller.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_store.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_policy.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_private_audio_route.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_rule_store.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/secure_keyboard_settings_section.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

late Directory _directory;
late CipherVaultSettingsController _controller;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);

  setUp(() async {
    _directory = await Directory.systemTemp.createTemp(
      'secure_keyboard_settings_test_',
    );
    _controller = CipherVaultSettingsController(
      settingsStore: CipherVaultSettingsStore(
        directoryProvider: () async => _directory,
      ),
      secureKeyboardRuleStore: _MemoryRuleStore(),
    );
  });

  tearDown(() async {
    debugDefaultTargetPlatformOverride = null;
    _controller.dispose();
    if (await _directory.exists()) {
      await _directory.delete(recursive: true);
    }
  });

  _registerMobileCalibrationTest();
  _registerCalibrationReuseTest();
  _registerLayerScopeTest();
  _registerDesktopAudioTest();
  _registerDesktopHapticMigrationTest();
  _registerResponsiveLayoutTest();
  _registerLargeTextLayoutTests();
  _registerCollapsedSubtreeTest();
  _registerUnverifiedDesktopAudioTest();
  _registerRuleHelpTest();
}

void _registerCalibrationReuseTest() {
  testWidgets('previous calibration is reused only after a live probe', (
    tester,
  ) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    try {
      var calibrationCalls = 0;
      var probeCalls = 0;
      var probeAvailable = false;
      await _pumpSettings(
        tester,
        controller: _controller,
        calibrationRunner: (_) async {
          calibrationCalls += 1;
          return true;
        },
        capabilityProbe: (_) async {
          probeCalls += 1;
          return probeAvailable;
        },
      );

      await _toggleSideChannel(tester);
      expect(_controller.secureKeyboardPolicy.sideChannel.enabled, isTrue);
      expect(calibrationCalls, 1);

      await _toggleSideChannel(tester);
      expect(_controller.secureKeyboardPolicy.sideChannel.enabled, isFalse);
      expect(
        _controller.secureKeyboardPolicy.sideChannel.calibrationPassed,
        isTrue,
      );

      await _openCalibrationReuseDialog(tester);
      await _tapVisible(
        tester,
        find.byKey(
          const ValueKey<String>('secure_keyboard_calibration_reuse_accept'),
        ),
      );
      await _pumpUntil(tester, () => probeCalls == 1);
      expect(_controller.secureKeyboardPolicy.sideChannel.enabled, isFalse);
      expect(calibrationCalls, 1);

      probeAvailable = true;
      await _openCalibrationReuseDialog(tester);
      await _tapVisible(
        tester,
        find.byKey(
          const ValueKey<String>('secure_keyboard_calibration_reuse_accept'),
        ),
      );
      await _pumpUntil(
        tester,
        () => _controller.secureKeyboardPolicy.sideChannel.enabled,
      );
      expect(probeCalls, 2);
      expect(calibrationCalls, 1);
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
  });
}

void _registerLayerScopeTest() {
  testWidgets('layer scope defaults to digits and cannot become empty', (
    tester,
  ) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    try {
      await _pumpSettings(tester, controller: _controller);

      expect(
        _controller.secureKeyboardPolicy.sideChannel.layerScope,
        SecureKeyboardLayerScope.digitsOnly,
      );
      final digits = find.byKey(
        const ValueKey<String>('secure_keyboard_layer_scope_digits'),
      );
      final letters = find.byKey(
        const ValueKey<String>('secure_keyboard_layer_scope_letters'),
      );
      expect(tester.widget<CheckboxListTile>(digits).onChanged, isNull);

      await _tapVisible(tester, letters);
      await _pumpUntil(
        tester,
        () => _controller.secureKeyboardPolicy.sideChannel.layerScope.letters,
      );
      expect(tester.widget<CheckboxListTile>(digits).onChanged, isNotNull);

      await _tapVisible(tester, digits);
      await _pumpUntil(
        tester,
        () => !_controller.secureKeyboardPolicy.sideChannel.layerScope.digits,
      );
      expect(tester.widget<CheckboxListTile>(letters).onChanged, isNull);
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
  });
}

void _registerMobileCalibrationTest() {
  testWidgets('side channel enables only after a perfect calibration', (
    tester,
  ) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    try {
      var calibrationPasses = false;
      var calibrationCalls = 0;
      await _pumpSettings(
        tester,
        controller: _controller,
        calibrationRunner: (config) async {
          calibrationCalls += 1;
          expect(config.enabled, isFalse);
          expect(config.calibrationPassed, isFalse);
          return calibrationPasses;
        },
      );

      await _toggleSideChannel(tester);
      expect(calibrationCalls, 1);
      expect(_controller.secureKeyboardPolicy.sideChannel.enabled, isFalse);
      expect(
        _controller.secureKeyboardPolicy.sideChannel.calibrationPassed,
        isFalse,
      );

      calibrationPasses = true;
      await _toggleSideChannel(tester);
      expect(calibrationCalls, 2);
      expect(_controller.secureKeyboardPolicy.sideChannel.enabled, isTrue);
      expect(
        _controller.secureKeyboardPolicy.sideChannel.calibrationPassed,
        isTrue,
      );
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
  });
}

void _registerDesktopAudioTest() {
  testWidgets(
    'desktop private audio requires acknowledgement before practice',
    (tester) async {
      debugDefaultTargetPlatformOverride = TargetPlatform.windows;
      try {
        var calibrationCalls = 0;
        await _pumpSettings(
          tester,
          controller: _controller,
          privateAudioRouteInspector: () async => _recognizedAudioRoute,
          calibrationRunner: (_) async {
            calibrationCalls += 1;
            return true;
          },
        );

        await _toggleSideChannel(tester);
        expect(calibrationCalls, 0);
        expect(_controller.secureKeyboardPolicy.sideChannel.enabled, isFalse);

        await tester.tap(
          find.byKey(
            const ValueKey<String>('secure_keyboard_private_audio_ack'),
          ),
        );
        await _pumpUntil(tester, () {
          return _controller
              .secureKeyboardPolicy
              .sideChannel
              .privateAudioAcknowledged;
        });
        expect(
          _controller.secureKeyboardPolicy.sideChannel.privateAudioAcknowledged,
          isTrue,
        );
        expect(
          _controller
              .secureKeyboardPolicy
              .sideChannel
              .privateAudioRouteFingerprint,
          _audioRouteFingerprint,
        );

        await _toggleSideChannel(tester);
        expect(calibrationCalls, 1);
        expect(_controller.secureKeyboardPolicy.sideChannel.enabled, isTrue);
      } finally {
        debugDefaultTargetPlatformOverride = null;
      }
    },
  );
}

void _registerUnverifiedDesktopAudioTest() {
  testWidgets('unverified default output requires endpoint-scoped consent', (
    tester,
  ) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.windows;
    try {
      tester.view
        ..physicalSize = const Size(360, 720)
        ..devicePixelRatio = 1;
      tester.platformDispatcher.textScaleFactorTestValue = 1.15;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      await _pumpSettings(
        tester,
        controller: _controller,
        privateAudioRouteInspector: () async => _unverifiedAudioRoute,
      );

      await _openAudioRouteConfirmation(tester);
      expect(
        find.byKey(
          const ValueKey<String>(
            'secure_keyboard_audio_route_confirmation_dialog',
          ),
        ),
        findsOneWidget,
      );
      await tester.tap(
        find.byKey(
          const ValueKey<String>(
            'secure_keyboard_audio_route_confirmation_cancel',
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        _controller.secureKeyboardPolicy.sideChannel.privateAudioAcknowledged,
        isFalse,
      );

      await _openAudioRouteConfirmation(tester);
      await tester.tap(
        find.byKey(
          const ValueKey<String>(
            'secure_keyboard_audio_route_confirmation_accept',
          ),
        ),
      );
      await _pumpUntil(
        tester,
        () => _controller
            .secureKeyboardPolicy
            .sideChannel
            .privateAudioRouteManuallyConfirmed,
      );

      final config = _controller.secureKeyboardPolicy.sideChannel;
      expect(config.privateAudioAcknowledged, isTrue);
      expect(config.privateAudioRouteFingerprint, _audioRouteFingerprint);
      expect(config.privateAudioRouteManuallyConfirmed, isTrue);
      expect(
        find.byKey(
          const ValueKey<String>('secure_keyboard_private_audio_route_check'),
        ),
        findsOneWidget,
      );
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
  });
}

void _registerRuleHelpTest() {
  testWidgets('personal rule help explains a complete layered input example', (
    tester,
  ) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    try {
      tester.view
        ..physicalSize = const Size(320, 640)
        ..devicePixelRatio = 1;
      tester.platformDispatcher.textScaleFactorTestValue = 1.2;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      await _pumpSettings(tester, controller: _controller);
      final helpButton = find.byKey(
        const ValueKey<String>('secure_keyboard_rule_help'),
      );
      await tester.ensureVisible(helpButton);
      await tester.pump();
      await tester.tap(helpButton);
      await tester.pumpAndSettle();

      expect(
        find.byKey(const ValueKey<String>('secure_keyboard_rule_help_dialog')),
        findsOneWidget,
      );
      expect(find.textContaining('红色 = 1'), findsOneWidget);
      expect(find.textContaining('4 → 1'), findsOneWidget);
      expect(tester.takeException(), isNull);
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
  });
}

void _registerDesktopHapticMigrationTest() {
  testWidgets('desktop renders an existing haptic mode without crashing', (
    tester,
  ) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.windows;
    try {
      final saved = await tester.runAsync(
        () => _controller.setSecureKeyboardSideChannelConfig(
          _controller.secureKeyboardPolicy.sideChannel.copyWith(
            signalMode: SecureKeyboardSignalMode.haptic,
          ),
        ),
      );
      expect(saved, isTrue);

      await _pumpSettings(tester, controller: _controller);

      await _tapVisible(
        tester,
        find.byKey(
          const ValueKey<String>('secure_keyboard_personal_rule_header'),
        ),
      );

      expect(tester.takeException(), isNull);
      final dropdown = tester.widget<DropdownButton<SecureKeyboardSignalMode>>(
        find.descendant(
          of: find.byKey(const ValueKey<String>('secure_keyboard_signal_mode')),
          matching: find.byType(DropdownButton<SecureKeyboardSignalMode>),
        ),
      );
      expect(dropdown.value, SecureKeyboardSignalMode.haptic);
      expect(
        dropdown.items?.map((item) => item.value),
        contains(SecureKeyboardSignalMode.haptic),
      );
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
  });
}

void _registerResponsiveLayoutTest() {
  testWidgets('controls stay in bounds and align on phone and desktop widths', (
    tester,
  ) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    try {
      tester.view
        ..physicalSize = const Size(320, 640)
        ..devicePixelRatio = 1;
      tester.platformDispatcher.textScaleFactorTestValue = 1.2;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      await _pumpSettings(tester, controller: _controller);
      await _tapVisible(
        tester,
        find.byKey(
          const ValueKey<String>('secure_keyboard_personal_rule_header'),
        ),
      );

      expect(tester.takeException(), isNull);
      for (final key in _boundedControlKeys) {
        final rect = tester.getRect(find.byKey(ValueKey<String>(key)));
        expect(rect.left, greaterThanOrEqualTo(0), reason: key);
        expect(rect.right, lessThanOrEqualTo(320), reason: key);
      }

      tester.view.physicalSize = const Size(840, 900);
      tester.platformDispatcher.textScaleFactorTestValue = 1;
      await tester.pumpAndSettle();

      expect(tester.takeException(), isNull);
      final alignedRects = <Rect>[
        for (final key in _alignedControlKeys)
          tester.getRect(find.byKey(ValueKey<String>(key))),
      ];
      final expectedRight = alignedRects.first.right;
      for (final rect in alignedRects) {
        expect(rect.width, closeTo(280, 0.5));
        expect(rect.right, closeTo(expectedRight, 0.5));
      }
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
  });
}

void _registerLargeTextLayoutTests() {
  for (final scale in <double>[2, 3]) {
    testWidgets('320px settings remain bounded at ${scale}x text', (
      tester,
    ) async {
      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      try {
        tester.view
          ..physicalSize = const Size(320, 720)
          ..devicePixelRatio = 1;
        tester.platformDispatcher.textScaleFactorTestValue = scale;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);
        addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
        await _pumpSettings(tester, controller: _controller);
        await _tapVisible(
          tester,
          find.byKey(
            const ValueKey<String>('secure_keyboard_personal_rule_header'),
          ),
        );

        expect(tester.takeException(), isNull);
        for (final key in _boundedControlKeys) {
          final rect = tester.getRect(find.byKey(ValueKey<String>(key)));
          expect(rect.left, greaterThanOrEqualTo(0), reason: key);
          expect(rect.right, lessThanOrEqualTo(320), reason: key);
        }
      } finally {
        debugDefaultTargetPlatformOverride = null;
      }
    });
  }
}

void _registerCollapsedSubtreeTest() {
  testWidgets('collapsed settings remove hidden control subtrees', (
    tester,
  ) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    try {
      await _pumpSettings(tester, controller: _controller);

      expect(
        find.byKey(
          const ValueKey<String>('secure_keyboard_rule_template'),
          skipOffstage: false,
        ),
        findsNothing,
      );
      await _tapVisible(
        tester,
        find.byKey(const ValueKey<String>('secure_keyboard_settings_expand')),
      );
      expect(
        find.byKey(
          const ValueKey<String>('secure_keyboard_signal_mode'),
          skipOffstage: false,
        ),
        findsNothing,
      );
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
  });
}

const List<String> _boundedControlKeys = <String>[
  'secure_keyboard_digits_mode',
  'secure_keyboard_letters_mode',
  'secure_keyboard_symbols_mode',
  'secure_keyboard_signal_mode',
  'secure_keyboard_layer_count',
  'secure_keyboard_layer_scope_control',
  'secure_keyboard_palette',
  'secure_keyboard_haptic_strength',
  'secure_keyboard_signal_repeats_minus',
  'secure_keyboard_challenge_policy',
  'secure_keyboard_practice',
  'secure_keyboard_rule_template',
];

const List<String> _alignedControlKeys = <String>[
  'secure_keyboard_digits_mode',
  'secure_keyboard_letters_mode',
  'secure_keyboard_symbols_mode',
  'secure_keyboard_signal_mode',
  'secure_keyboard_layer_count',
  'secure_keyboard_layer_scope_control',
  'secure_keyboard_palette',
  'secure_keyboard_haptic_strength',
  'secure_keyboard_signal_repeats_control',
  'secure_keyboard_challenge_policy',
  'secure_keyboard_practice',
  'secure_keyboard_rule_template',
];

Future<void> _pumpSettings(
  WidgetTester tester, {
  required CipherVaultSettingsController controller,
  SecureKeyboardCalibrationRunner? calibrationRunner,
  SecureKeyboardCapabilityProbe? capabilityProbe,
  SecureKeyboardPrivateAudioRouteInspector? privateAudioRouteInspector,
}) async {
  await tester.pumpWidget(
    MaterialApp(
      home: Scaffold(
        body: SingleChildScrollView(
          padding: const EdgeInsets.all(16),
          child: AnimatedBuilder(
            animation: controller,
            builder: (context, _) => SecureKeyboardSettingsSection(
              controller: controller,
              i18n: AppI18n('zh'),
              calibrationRunner: calibrationRunner,
              capabilityProbe: capabilityProbe,
              privateAudioRouteInspector: privateAudioRouteInspector,
            ),
          ),
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _openCalibrationReuseDialog(WidgetTester tester) async {
  await _tapVisible(
    tester,
    find.byKey(const ValueKey<String>('secure_keyboard_side_channel')),
  );
  await _pumpUntil(
    tester,
    () => find
        .byKey(
          const ValueKey<String>('secure_keyboard_calibration_reuse_dialog'),
        )
        .evaluate()
        .isNotEmpty,
  );
  await tester.pumpAndSettle();
}

Future<void> _openAudioRouteConfirmation(WidgetTester tester) async {
  final acknowledgement = find.byKey(
    const ValueKey<String>('secure_keyboard_private_audio_ack'),
  );
  await tester.ensureVisible(acknowledgement);
  await tester.pump();
  await tester.tap(acknowledgement);
  await _pumpUntil(
    tester,
    () => find
        .byKey(
          const ValueKey<String>(
            'secure_keyboard_audio_route_confirmation_dialog',
          ),
        )
        .evaluate()
        .isNotEmpty,
  );
}

const String _audioRouteFingerprint =
    '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

const SecureKeyboardPrivateAudioRouteEvidence _recognizedAudioRoute =
    SecureKeyboardPrivateAudioRouteEvidence(
      kind: SecureKeyboardPrivateAudioRouteKind.recognizedPrivate,
      endpointFingerprint: _audioRouteFingerprint,
    );

const SecureKeyboardPrivateAudioRouteEvidence _unverifiedAudioRoute =
    SecureKeyboardPrivateAudioRouteEvidence(
      kind: SecureKeyboardPrivateAudioRouteKind.unverified,
      endpointFingerprint: _audioRouteFingerprint,
    );

Future<void> _toggleSideChannel(WidgetTester tester) async {
  await _tapVisible(
    tester,
    find.byKey(const ValueKey<String>('secure_keyboard_side_channel')),
  );
  await _pumpUntil(
    tester,
    () => find
        .byKey(
          const ValueKey<String>('secure_keyboard_settings_busy'),
          skipOffstage: false,
        )
        .evaluate()
        .isEmpty,
  );
}

Future<void> _tapVisible(WidgetTester tester, Finder finder) async {
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
  await tester.tap(finder);
  await tester.pump();
}

Future<void> _pumpUntil(WidgetTester tester, bool Function() condition) async {
  for (var attempt = 0; attempt < 100; attempt += 1) {
    if (condition()) {
      return;
    }
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 10)),
    );
    await tester.pump(const Duration(milliseconds: 20));
  }
  fail('Widget state did not settle within one real-time second.');
}

final class _MemoryRuleStore implements SecureKeyboardRuleStore {
  SecureKeyboardProtectedRule? _rule;
  SecureKeyboardProtectedLayerScope? _layerScope;

  @override
  Future<SecureKeyboardProtectedRule?> read() async => _rule;

  @override
  Future<SecureKeyboardProtectedLayerScope?> readLayerScope() async =>
      _layerScope;

  @override
  Future<void> write(SecureKeyboardProtectedRule rule) async {
    _rule = rule;
  }

  @override
  Future<void> writeLayerScope(SecureKeyboardProtectedLayerScope scope) async {
    _layerScope = scope;
  }

  @override
  Future<void> delete() async {
    _rule = null;
  }

  @override
  Future<void> deleteLayerScope() async {
    _layerScope = null;
  }
}
