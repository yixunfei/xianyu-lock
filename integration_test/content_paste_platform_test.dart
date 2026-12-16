import 'dart:io';

import 'package:cipher_vault_toolbox/src/app/cipher_vault_settings_controller.dart';
import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_repository.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/content_paste_boundary.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_clipboard.dart';
import 'package:flutter/material.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_shamir.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

// Uses the real platform clipboard. This checks the Flutter content surface,
// not native credential prompts or the application's global security boundary.
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  _registerNativeClipboardCapacityTest();
  for (final source in ['shortcut', 'menu']) {
    _registerMaskedRecovery(source);
    testWidgets('real clipboard $source respects content policy', (
      tester,
    ) async {
      final settings = CipherVaultSettingsController(settingsStore: _Store());
      final controller = TextEditingController(text: 'original');
      final clipboard = ToolboxSecureClipboardClient();
      const fixture = 'CVT public clipboard fixture';
      await tester.pumpWidget(
        CipherVaultSettingsScope(
          controller: settings,
          child: MaterialApp(
            home: Scaffold(
              body: ContentPasteBoundary(
                child: Builder(
                  builder: (context) => TextField(
                    controller: controller,
                    selectionControls: ContentPasteBoundary.controlsOf(context),
                    contextMenuBuilder: ContentPasteBoundary.menu,
                  ),
                ),
              ),
            ),
          ),
        ),
      );
      try {
        await tester.tap(find.byType(TextField));
        await tester.pumpAndSettle();
        final copied = await clipboard.writeOrdinaryOwned(
          text: fixture,
          ttl: const Duration(seconds: 30),
          requestId: clipboard.createRequestId(),
          capabilities: await clipboard.probeCapabilities(),
        );
        expect(copied.wasWritten, isTrue);
        controller.selection = TextSelection(
          baseOffset: 0,
          extentOffset: controller.text.length,
        );
        await _paste(tester, source);
        await tester.pumpAndSettle();
        expect(controller.text, fixture);
        await settings.setAllowContentPaste(false);
        await tester.pumpAndSettle();
        controller.text = 'policy disabled';
        controller.selection = const TextSelection(
          baseOffset: 0,
          extentOffset: 15,
        );
        await _paste(tester, source, disabled: true);
        await tester.pumpAndSettle();
        expect(controller.text, 'policy disabled');
      } finally {
        await clipboard.dispose(clearCurrentOwned: true);
        await tester.pumpWidget(const SizedBox());
        controller.dispose();
        settings.dispose();
      }
    });
  }
}

void _registerNativeClipboardCapacityTest() {
  testWidgets('native clipboard advertised capacity round trip and overflow', (
    tester,
  ) async {
    await tester.pumpWidget(
      const MaterialApp(home: Scaffold(body: Text('Clipboard capacity test'))),
    );
    await tester.pumpAndSettle();
    final client = ToolboxSecureClipboardClient();
    final capability = await client.probeCapabilities();
    expect(capability.platformHintsAvailable, isTrue);
    expect(
      capability.maximumUtf8Bytes,
      Platform.isWindows || Platform.isIOS ? 10 * 1024 * 1024 : 256 * 1024,
    );
    // Four-byte Unicode exercises the native UTF-8 -> UTF-16 conversion too.
    final payload = '😀' * (capability.maximumUtf8Bytes ~/ 4);
    try {
      final copied = await client.writeWithPlatformHints(
        text: payload,
        ttl: const Duration(seconds: 30),
        requestId: client.createRequestId(),
        capabilities: capability,
      );
      expect(copied.wasWritten, isTrue);
      final read = await client.readContentPaste(isCurrent: () => true);
      expect(
        read == payload,
        isTrue,
        reason: 'Full Unicode payload must survive without truncation',
      );
      await expectLater(
        client.writeWithPlatformHints(
          text: '${payload}x',
          ttl: const Duration(seconds: 30),
          requestId: client.createRequestId(),
          capabilities: capability,
        ),
        throwsA(isA<ToolboxSecureClipboardException>()),
      );
      if (copied.ownership != null) await client.clearOwned(copied.ownership!);
    } finally {
      await client.dispose(clearCurrentOwned: true);
      await tester.pumpWidget(const SizedBox());
    }
  });
}

Future<void> _paste(
  WidgetTester tester,
  String source, {
  bool disabled = false,
  Finder? field,
}) async {
  if (source == 'shortcut') {
    final modifier = Platform.isMacOS
        ? LogicalKeyboardKey.metaLeft
        : LogicalKeyboardKey.controlLeft;
    await tester.sendKeyDownEvent(modifier);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyV);
    await tester.sendKeyUpEvent(modifier);
    return;
  }
  final editable = tester.state<EditableTextState>(
    field ?? find.byType(EditableText),
  );
  await editable.clipboardStatus.update();
  if (!editable.mounted) throw StateError('Editor left during clipboard probe');
  final label = MaterialLocalizations.of(editable.context).pasteButtonLabel;
  expect(editable.showToolbar(), isTrue);
  await tester.pumpAndSettle();
  final paste = find.text(label);
  if (disabled) {
    expect(paste, findsNothing);
    editable.hideToolbar();
  } else {
    expect(paste, findsOneWidget);
    await tester.tap(paste);
  }
}

class _Store implements CipherVaultSettingsRepository {
  @override
  Future<Map<String, Object?>?> read() async => null;
  @override
  Future<void> write(Map<String, Object?> payload) async {}
}

void _registerMaskedRecovery(String source) {
  testWidgets('masked recovery preserves line breaks via $source', (
    tester,
  ) async {
    final clipboard = ToolboxSecureClipboardClient();
    await tester.pumpWidget(
      MaterialApp(
        home: buildShamirToolPageForTesting(startInRecoverMode: true),
      ),
    );
    try {
      await tester.pumpAndSettle();
      final input = find.byKey(const ValueKey('crypto_shamir_shares_field'));
      await tester.ensureVisible(input);
      await tester.tap(input);
      await tester.pumpAndSettle();
      const fixture = 'first\r\nsecond\n';
      final copied = await clipboard.writeOrdinaryOwned(
        text: fixture,
        ttl: const Duration(seconds: 30),
        requestId: clipboard.createRequestId(),
        capabilities: await clipboard.probeCapabilities(),
      );
      expect(copied.wasWritten, isTrue);
      await _paste(
        tester,
        source,
        field: find.descendant(of: input, matching: find.byType(EditableText)),
      );
      await tester.pumpAndSettle();
      final field = tester.widget<TextField>(input);
      expect(field.obscureText, isTrue);
      expect(field.controller!.text, fixture);
    } finally {
      await clipboard.dispose(clearCurrentOwned: true);
      await tester.pumpWidget(const SizedBox());
    }
  });
}
