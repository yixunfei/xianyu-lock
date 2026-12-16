@Tags(<String>['slow'])
library;

import 'package:cipher_vault_toolbox/src/app/cipher_vault_app.dart';
import 'package:cipher_vault_toolbox/src/app/cipher_vault_settings_controller.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_repository.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_security_boundary.dart';
import 'package:cipher_vault_toolbox/src/services/secure_secret/secure_secret_models.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  tearDown(AppI18nCatalog.resetForTesting);

  _registerRendersCryptoSecurityHubAsTheFirstScreen();

  _registerOpensAppSettingsAndUpdatesAppPreferences();

  _registerQuickEntryEmptyAreaAddsModulesAndSectionTitleToggles();

  _registerQuickEntriesUseTwoColumnsOn375dpMobileWidth();

  _registerWeakPasswordParametersRequireConfirmationButCanProceed();

  _registerWorkspaceRetention();
}

void _registerWorkspaceRetention() {
  for (final enabled in [false, true]) {
    testWidgets(
      'workspace follows blur preference $enabled and exits on lock',
      (tester) async {
        const channel = MethodChannel(toolboxSecureSecretChannelName);
        final messenger = tester.binding.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(
          channel,
          (_) async => _boundaryData(0),
        );
        addTearDown(() {
          messenger.setMockMethodCallHandler(channel, null);
          SecureInputRuntime.resetForTesting();
          tester.binding.handleAppLifecycleStateChanged(
            AppLifecycleState.resumed,
          );
        });
        FlutterSecureStorage.setMockInitialValues(const {});
        final controller = _createTestSettingsController();
        var stage = 'load settings';
        addTearDown(() => printOnFailure('Workspace test stage $stage'));
        await controller.load();
        await controller.setRetainNonSensitiveStateOnBlur(enabled);
        stage = 'mount workspace';
        await tester.pumpWidget(CipherVaultApp(settingsController: controller));
        await tester.pumpAndSettle();
        final navigator = tester.state<NavigatorState>(find.byType(Navigator));
        navigator.push<void>(
          MaterialPageRoute<void>(
            settings: const RouteSettings(name: '/tool/text_crypto'),
            builder: (_) =>
                buildTextCryptoToolPage(initialText: 'sample plaintext'),
          ),
        );
        await tester.pumpAndSettle();
        final input = find.byKey(const ValueKey('crypto_text_input_field'));
        expect(
          tester.widget<TextField>(input).controller!.text,
          'sample plaintext',
        );

        final oldEditor = tester.state<EditableTextState>(
          find.descendant(of: input, matching: find.byType(EditableText)),
        );
        stage = 'deliver native-only soft boundary';
        await _sendWorkspaceBoundary(tester, 'soft');
        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.resumed,
        );
        await tester.pumpAndSettle();
        if (enabled) {
          expect(tester.widget<TextField>(input).controller!.text, isEmpty);
          expect(oldEditor.mounted, isFalse, reason: 'discard undo history');
          stage = 'deliver hard boundary';
          await _sendWorkspaceBoundary(tester, 'hard');
          await tester.pumpAndSettle();
        }
        expect(input, findsNothing);
        expect(find.byType(CryptoSecurityHubPage), findsOneWidget);
        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.resumed,
        );
        await tester.pumpWidget(const SizedBox());
      },
    );
  }
}

Map<String, Object?> _boundaryData(int generation, {String kind = 'none'}) => {
  'protocolVersion': toolboxSecureSecretProtocolVersion,
  'generation': generation,
  'sensitiveSurfaceAllowed': kind == 'none',
  'boundaryKind': kind,
  'failureReason': kind == 'none' ? 'none' : 'hostInactive',
  'nativeCode': null,
};

Future<void> _sendWorkspaceBoundary(WidgetTester tester, String kind) =>
    tester.binding.defaultBinaryMessenger.handlePlatformMessage(
      toolboxSecureSecretChannelName,
      const StandardMethodCodec().encodeMethodCall(
        MethodCall(
          secureSecurityBoundaryEventMethod,
          _boundaryData(1, kind: kind),
        ),
      ),
      (_) {},
    );

void _registerRendersCryptoSecurityHubAsTheFirstScreen() {
  testWidgets('renders crypto security hub as the first screen', (
    WidgetTester tester,
  ) async {
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{
        'cipher_vault.app.title': '咸鱼锁',
        'cipher_vault.app.subtitle':
            'Local encryption steganography and vault workspace.',
        'cipher_vault.hub.boundary_note': 'If the device, keyboard, accessibility service, clipboard, screen capture, root, hooks, or process memory is untrusted, the app cannot protect decrypted content.',
        'cipher_vault.hub.boundary_title': 'Security boundary',
        'cipher_vault.hub.quick.title': 'Quick entries',
        'cipher_vault.hub.quick.add_tooltip': 'Add quick entry',
        'cipher_vault.hub.quick.remove_tooltip': 'Remove quick entry',
        'cipher_vault.hub.section.primary': 'Core tools',
        'cipher_vault.hub.section.expand_tooltip': 'Expand section',
        'cipher_vault.hub.section.collapse_tooltip': 'Collapse section',
      },
    });

    await tester.pumpWidget(const CipherVaultApp());
    await tester.pump();

    expect(find.byType(CryptoSecurityHubPage), findsOneWidget);
    expect(find.text('咸鱼锁'), findsWidgets);
    expect(find.byType(Image), findsOneWidget);
    expect(find.byIcon(Icons.enhanced_encryption_rounded), findsWidgets);
  });
}

void _registerOpensAppSettingsAndUpdatesAppPreferences() {
  testWidgets('opens app settings and updates app preferences', (
    WidgetTester tester,
  ) async {
    _installSettingsTestCatalog();
    final controller = _createTestSettingsController();

    await tester.pumpWidget(CipherVaultApp(settingsController: controller));
    await tester.pump();

    await tester.tap(find.byTooltip('Open settings'));
    await _pumpAndSettleBounded(tester);

    expect(find.text('App settings'), findsWidgets);
    expect(find.text('Interface language'), findsOneWidget);

    await tester.tap(find.text('Dark'));
    await _pumpUntil(
      tester,
      () => controller.theme == CipherVaultThemePreference.dark,
    );
    await tester.pump(const Duration(milliseconds: 300));
    expect(controller.theme, CipherVaultThemePreference.dark);

    await tester.ensureVisible(find.text('Graphite'));
    await _pumpAndSettleBounded(tester);
    await tester.tap(find.text('Graphite'));
    await _pumpUntil(
      tester,
      () => controller.accentTheme == CipherVaultAccentTheme.graphite,
    );
    await tester.pump(const Duration(milliseconds: 300));
    expect(controller.accentTheme, CipherVaultAccentTheme.graphite);

    await tester.ensureVisible(find.text('Compact'));
    await _pumpAndSettleBounded(tester);
    await tester.tap(find.text('Compact'));
    await _pumpUntil(
      tester,
      () => controller.density == CipherVaultDensity.compact,
    );
    await tester.pump(const Duration(milliseconds: 300));
    expect(controller.density, CipherVaultDensity.compact);

    await tester.ensureVisible(find.text('General crypto strength'));
    await _pumpAndSettleBounded(tester);
    await tester.tap(find.text('Strong').first);
    await _pumpUntil(
      tester,
      () => controller.defaultCryptoStrength == ToolboxCryptoStrength.strong,
    );
    await tester.pump(const Duration(milliseconds: 300));
    expect(controller.defaultCryptoStrength, ToolboxCryptoStrength.strong);
  });
}

void _installSettingsTestCatalog() {
  AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
    'en': <String, String>{
      'cipher_vault.app.title': '咸鱼锁',
      'cipher_vault.app.eyebrow': '咸鱼锁',
      'cipher_vault.app.subtitle':
          'Local encryption steganography and vault workspace.',
      'cipher_vault.hub.quick.title': 'Quick entries',
      'cipher_vault.hub.quick.add_tooltip': 'Add quick entry',
      'cipher_vault.hub.quick.remove_tooltip': 'Remove quick entry',
      'cipher_vault.hub.section.primary': 'Core tools',
      'cipher_vault.hub.section.expand_tooltip': 'Expand section',
      'cipher_vault.hub.section.collapse_tooltip': 'Collapse section',
      'cipher_vault.settings.open_tooltip': 'Open settings',
      'cipher_vault.settings.title': 'App settings',
      'cipher_vault.settings.subtitle':
          'Adjust language appearance page density and defaults.',
      'cipher_vault.settings.storage_note':
          'Only non-sensitive preferences are stored here.',
      'cipher_vault.settings.saved_automatically':
          'Settings are saved automatically.',
      'cipher_vault.settings.reset': 'Reset',
      'cipher_vault.settings.reset_done': 'App settings restored to defaults.',
      'cipher_vault.settings.language.title': 'Interface language',
      'cipher_vault.settings.language.subtitle':
          'Choose the interface language.',
      'cipher_vault.settings.language.system': 'System default',
      'cipher_vault.settings.theme.title': 'Theme appearance',
      'cipher_vault.settings.theme.subtitle':
          'Choose light dark or system appearance.',
      'cipher_vault.settings.theme.system': 'System',
      'cipher_vault.settings.theme.light': 'Light',
      'cipher_vault.settings.theme.dark': 'Dark',
      'cipher_vault.settings.accent.title': 'Accent theme',
      'cipher_vault.settings.accent.subtitle': 'Choose an accent color.',
      'cipher_vault.settings.accent.aegis': 'Aegis',
      'cipher_vault.settings.accent.graphite': 'Graphite',
      'cipher_vault.settings.accent.forest': 'Forest',
      'cipher_vault.settings.accent.ember': 'Ember',
      'cipher_vault.settings.accent.violet': 'Violet',
      'cipher_vault.settings.accent.rose': 'Rose',
      'cipher_vault.settings.density.title': 'Page density',
      'cipher_vault.settings.density.subtitle':
          'Controls page spacing and control density.',
      'cipher_vault.settings.density.comfortable': 'Comfortable',
      'cipher_vault.settings.density.compact': 'Compact',
      'cipher_vault.settings.advanced.title': 'Advanced defaults',
      'cipher_vault.settings.advanced.subtitle':
          'Set unified default strengths.',
      'cipher_vault.settings.advanced.crypto_strength':
          'General crypto strength',
      'cipher_vault.settings.advanced.key_bits': 'Default key bits',
      'cipher_vault.settings.advanced.stego_locator_strength':
          'Stego locator strength',
      'cipher_vault.settings.advanced.vault_strength': 'Vault record strength',
      'cipher_vault.settings.advanced.notice':
          'These settings only affect later tool defaults.',
      'toolbox.crypto.strength.standard': 'Standard',
      'toolbox.crypto.strength.strong': 'Strong',
      'toolbox.crypto.strength.extreme': 'Extreme',
      'toolbox.crypto.key_bits.256': '256-bit',
      'toolbox.crypto.key_bits.512': '512-bit',
      'toolbox.crypto.key_bits.1024': '1024-bit',
      'toolbox.crypto.key_bits.2048': '2048-bit',
      'toolbox.crypto.key_bits.4096': '4096-bit',
      'toolbox.crypto.password_vault.strength_enhanced': 'Enhanced',
      'toolbox.crypto.password_vault.strength_extreme': 'Extreme',
    },
  });
}

void _registerQuickEntryEmptyAreaAddsModulesAndSectionTitleToggles() {
  testWidgets('quick entry empty area adds modules and section title toggles', (
    WidgetTester tester,
  ) async {
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{
        'cipher_vault.app.title': '咸鱼锁',
        'cipher_vault.app.subtitle':
            'Local encryption steganography and vault workspace.',
        'cipher_vault.hub.quick.title': 'Quick entries',
        'cipher_vault.hub.quick.add_tooltip': 'Add quick entry',
        'cipher_vault.hub.quick.remove_tooltip': 'Remove quick entry',
        'cipher_vault.hub.quick.sheet_title': 'Add to quick entries',
        'cipher_vault.hub.quick.sheet_subtitle':
            'Choose a module to pin to the home quick area.',
        'cipher_vault.hub.quick.empty':
            'Tap plus to add frequently used modules.',
        'cipher_vault.hub.quick.all_added': 'All modules are already pinned.',
        'cipher_vault.hub.section.primary': 'Core tools',
        'cipher_vault.hub.section.secrets': 'Keys and Passwords',
        'cipher_vault.hub.section.crypto': 'Encryption and Carriers',
        'cipher_vault.hub.section.verify': 'Verification and Inspection',
        'cipher_vault.hub.section.expand_tooltip': 'Expand section',
        'cipher_vault.hub.section.collapse_tooltip': 'Collapse section',
        'cipher_vault.settings.open_tooltip': 'Open settings',
        'toolbox.crypto.password_vault.title': 'My Vault',
        'toolbox.crypto.password_vault.hub_subtitle':
            'Encrypted local records.',
        'toolbox.crypto.file.title': 'File encryption',
        'toolbox.crypto.file.hub_subtitle': 'Encrypt local files.',
        'cipher_vault.stego.title': 'Media steganography',
        'toolbox.crypto.stego.hub_subtitle_experimental':
            'Hide content in carriers.',
      },
    });
    final controller = _createTestSettingsController();
    for (final moduleId
        in CipherVaultSettingsController.defaultQuickModuleIds) {
      await controller.removeQuickModule(moduleId);
    }

    await tester.pumpWidget(CipherVaultApp(settingsController: controller));
    await tester.pump();

    await tester.tap(
      find.text('Tap plus to add frequently used modules.'),
      warnIfMissed: false,
    );
    await tester.pumpAndSettle();

    expect(find.text('Add to quick entries'), findsOneWidget);
    await tester.tap(find.byType(ListTile).first);
    await tester.pumpAndSettle();
    await _pumpUntil(
      tester,
      () => controller.quickModuleIds.contains('password_vault'),
    );
    expect(controller.quickModuleIds, contains('password_vault'));

    expect(find.text('File encryption'), findsOneWidget);
    await tester.tap(find.text('Core tools'));
    await tester.pumpAndSettle();
    await _pumpUntil(
      tester,
      () => controller.collapsedHubSectionIds.contains('primary'),
    );
    expect(find.text('File encryption'), findsNothing);
  });
}

Future<void> _pumpUntil(
  WidgetTester tester,
  bool Function() condition, {
  Duration timeout = const Duration(seconds: 2),
}) async {
  const interval = Duration(milliseconds: 10);
  final attempts = timeout.inMilliseconds ~/ interval.inMilliseconds;
  for (var attempt = 0; attempt < attempts; attempt += 1) {
    if (condition()) {
      return;
    }
    await tester.pump(interval);
  }
  expect(condition(), isTrue, reason: 'Timed out waiting for queued settings.');
}

Future<void> _pumpAndSettleBounded(WidgetTester tester) => tester.pumpAndSettle(
  const Duration(milliseconds: 10),
  EnginePhase.sendSemanticsUpdate,
  const Duration(seconds: 2),
);

CipherVaultSettingsController _createTestSettingsController() {
  final controller = CipherVaultSettingsController(
    settingsStore: _MemorySettingsRepository(),
  );
  addTearDown(controller.dispose);
  return controller;
}

final class _MemorySettingsRepository implements CipherVaultSettingsRepository {
  Map<String, Object?>? _payload;

  @override
  Future<Map<String, Object?>?> read() async =>
      _payload == null ? null : Map<String, Object?>.unmodifiable(_payload!);

  @override
  Future<void> write(Map<String, Object?> payload) async {
    _payload = Map<String, Object?>.of(payload);
  }
}

void _registerQuickEntriesUseTwoColumnsOn375dpMobileWidth() {
  testWidgets('quick entries use two columns on 375dp mobile width', (
    WidgetTester tester,
  ) async {
    tester.view.physicalSize = const Size(375, 812);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{
        'cipher_vault.app.title': 'Cipher Vault',
        'cipher_vault.app.subtitle':
            'Local encryption steganography and vault workspace.',
        'cipher_vault.hub.boundary_note': 'If the device, keyboard, accessibility service, clipboard, screen capture, root, hooks, or process memory is untrusted, the app cannot protect decrypted content.',
        'cipher_vault.hub.boundary_title': 'Security boundary',
        'cipher_vault.hub.quick.title': 'Quick entries',
        'cipher_vault.hub.quick.add_tooltip': 'Add quick entry',
        'cipher_vault.hub.quick.remove_tooltip': 'Remove quick entry',
        'cipher_vault.hub.section.primary': 'Core tools',
        'cipher_vault.hub.section.secrets': 'Keys and Passwords',
        'cipher_vault.hub.section.crypto': 'Encryption and Carriers',
        'cipher_vault.hub.section.verify': 'Verification and Inspection',
        'cipher_vault.hub.section.expand_tooltip': 'Expand section',
        'cipher_vault.hub.section.collapse_tooltip': 'Collapse section',
        'cipher_vault.settings.open_tooltip': 'Open settings',
        'toolbox.crypto.password_vault.title': 'My Vault',
        'toolbox.crypto.password_vault.hub_subtitle':
            'Encrypted local records.',
        'toolbox.crypto.file.title': 'File encryption',
        'toolbox.crypto.file.hub_subtitle': 'Encrypt local files.',
        'cipher_vault.stego.title': 'Media steganography',
        'toolbox.crypto.stego.hub_subtitle_experimental':
            'Hide content in carriers.',
      },
    });

    await tester.pumpWidget(const CipherVaultApp());
    await tester.pump();

    expect(find.textContaining('If the device, keyboard'), findsNothing);
    final boundary = find.text('Security boundary');
    expect(boundary, findsOneWidget);
    final boundaryRect = tester.getRect(boundary);
    expect(boundaryRect.left, greaterThanOrEqualTo(0));
    expect(boundaryRect.right, lessThanOrEqualTo(375));
    expect(
      boundaryRect.top,
      lessThan(tester.getRect(find.text('Quick entries')).top),
    );

    final firstQuickTile = tester.getRect(find.text('My Vault').first);
    final secondQuickTile = tester.getRect(find.text('File encryption').first);

    expect((firstQuickTile.top - secondQuickTile.top).abs(), lessThan(8));
    expect(secondQuickTile.left, greaterThan(firstQuickTile.left));
  });
}

void _registerWeakPasswordParametersRequireConfirmationButCanProceed() {
  testWidgets('weak password parameters require confirmation but can proceed', (
    WidgetTester tester,
  ) async {
    tester.view.physicalSize = const Size(800, 1400);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{
        'cipher_vault.app.title': 'Cipher Vault',
        'cipher_vault.hub.quick.title': 'Quick entries',
        'cipher_vault.hub.section.primary': 'Core tools',
        'cipher_vault.hub.section.secrets': 'Keys and Passwords',
        'cipher_vault.hub.section.crypto': 'Encryption and Carriers',
        'cipher_vault.hub.section.verify': 'Verification and Inspection',
        'toolbox.crypto.password.title': 'Password generator',
        'toolbox.crypto.password.generate_batch': 'Generate',
        'toolbox.crypto.password.risk_review_title': 'Review generator risks',
        'toolbox.crypto.password.risk_review_body':
            'Review each risk before generation.',
        'toolbox.crypto.password.risk_detail_entropy':
            'Estimated {bits} target {target}',
        'toolbox.crypto.password.risk_detail_short_length':
            'Short length {length}',
        'toolbox.crypto.password.risk_review_edit': 'Edit settings',
        'toolbox.crypto.password.risk_review_continue': 'Generate anyway',
        'toolbox.crypto.password.low_entropy_warning':
            'Weak result {bits} target {target}',
      },
    });

    await tester.pumpWidget(const CipherVaultApp());
    await tester.pump();
    await tester.ensureVisible(find.text('Password generator').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Password generator').last);
    await tester.pumpAndSettle();

    await tester.enterText(find.byType(TextField).first, '1');
    await tester.tap(find.text('Generate'));
    await tester.pumpAndSettle();
    expect(find.text('Review generator risks'), findsOneWidget);

    await tester.tap(find.text('Generate anyway'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Weak result'), findsOneWidget);
  });
}
