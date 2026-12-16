import 'dart:async';
import 'dart:ui' show SemanticsAction;

import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:flutter/material.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/app/cipher_vault_settings_controller.dart';
import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_repository.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/content_paste_boundary.dart';

class _Store implements CipherVaultSettingsRepository {
  @override
  Future<Map<String, Object?>?> read() async => null;
  @override
  Future<void> write(Map<String, Object?> value) async {}
}

void main() {
  _registerControllerReplacementTest();
  _registerActualToolbarTest();
  _registerBusyClipboardTest();
  for (final source in ['shortcut', 'menu', 'semantics']) {
    for (final stale in [
      'none',
      'policy',
      'focus',
      'dispose',
      'lifecycle',
      'security',
      'edit_restore',
      'policy_restore',
    ]) {
      testWidgets(
        'paste $source rejects stale completion: $stale',
        (tester) async {
          final settings = CipherVaultSettingsController(
            settingsStore: _Store(),
          );
          final controller = TextEditingController(text: 'original');
          final response = Completer<Object?>();
          var reads = 0;
          tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
            SystemChannels.platform,
            (call) async {
              if (call.method == 'Clipboard.hasStrings') return {'value': true};
              if (call.method == 'Clipboard.getData') {
                reads++;
                return response.future;
              }
              return null;
            },
          );
          addTearDown(() {
            settings.dispose();
            controller.dispose();
            tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
              SystemChannels.platform,
              null,
            );
          });
          await tester.pumpWidget(_protectedField(settings, controller));
          await tester.tap(find.byType(TextField));
          await tester.pump();
          controller.selection = const TextSelection(
            baseOffset: 0,
            extentOffset: 8,
          );
          await tester.pump();
          expect(find.semantics.byAction(SemanticsAction.copy), findsNothing);
          expect(find.semantics.byAction(SemanticsAction.cut), findsNothing);
          await _paste(tester, source);
          await tester.pump();
          expect(reads, 1);
          if (stale == 'security') {
            SecureInputRuntime.invalidateActiveSessions();
          }
          if (stale == 'policy') await settings.setAllowContentPaste(false);
          await _restoreDuringRead(stale, settings, controller);
          if (stale == 'focus') FocusManager.instance.primaryFocus?.unfocus();
          if (stale == 'dispose') await tester.pumpWidget(const SizedBox());
          if (stale == 'lifecycle') {
            tester.binding.handleAppLifecycleStateChanged(
              AppLifecycleState.inactive,
            );
          }
          await tester.pump();
          response.complete({'text': 'pasted'});
          await tester.pump();
          expect(controller.text, stale == 'none' ? 'pasted' : 'original');
          if (stale == 'policy') {
            await _paste(tester, 'shortcut');
            expect(reads, 1);
          }
          tester.binding.handleAppLifecycleStateChanged(
            AppLifecycleState.resumed,
          );
          await tester.pumpWidget(const SizedBox());
        },
        variant: const TargetPlatformVariant({
          TargetPlatform.windows,
          TargetPlatform.macOS,
        }),
      );
    }
  }
}

Widget _protectedField(
  CipherVaultSettingsController settings,
  TextEditingController controller,
) => CipherVaultSettingsScope(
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
);

void _registerBusyClipboardTest() {
  for (final disableDuringRetry in [false, true]) {
    testWidgets(
      'busy Windows clipboard retries only for a current paste ($disableDuringRetry)',
      (tester) async {
        final settings = CipherVaultSettingsController(settingsStore: _Store());
        final controller = TextEditingController(text: 'original');
        final messenger = tester.binding.defaultBinaryMessenger;
        var reads = 0;
        messenger.setMockMethodCallHandler(SystemChannels.platform, (
          call,
        ) async {
          if (call.method != 'Clipboard.getData') return null;
          if (++reads == 1) {
            throw PlatformException(
              code: 'Clipboard error',
              message: 'Unable to open clipboard',
              details: 5,
            );
          }
          return {'text': 'paste'};
        });
        addTearDown(() {
          messenger.setMockMethodCallHandler(SystemChannels.platform, null);
          settings.dispose();
          controller.dispose();
        });
        await tester.pumpWidget(
          CipherVaultSettingsScope(
            controller: settings,
            child: MaterialApp(
              home: Scaffold(
                body: ContentPasteBoundary(
                  child: TextField(controller: controller),
                ),
              ),
            ),
          ),
        );
        await tester.tap(find.byType(TextField));
        await tester.pump();
        controller.selection = const TextSelection(
          baseOffset: 0,
          extentOffset: 8,
        );
        await _paste(tester, 'shortcut');
        await tester.pump();
        expect(reads, 1);
        if (disableDuringRetry) await settings.setAllowContentPaste(false);
        await tester.pump(const Duration(milliseconds: 50));
        expect(reads, disableDuringRetry ? 1 : 2);
        expect(controller.text, disableDuringRetry ? 'original' : 'paste');
        await tester.pumpWidget(const SizedBox());
      },
      variant: const TargetPlatformVariant({TargetPlatform.windows}),
    );
  }
}

void _registerActualToolbarTest() {
  testWidgets(
    'the overlay toolbar uses the originating field paste policy',
    (tester) async {
      final settings = CipherVaultSettingsController(settingsStore: _Store());
      final controller = TextEditingController(text: 'original');
      addTearDown(settings.dispose);
      addTearDown(controller.dispose);
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        (call) async => switch (call.method) {
          'Clipboard.hasStrings' => {'value': true},
          'Clipboard.getData' => {'text': 'sample'},
          _ => null,
        },
      );
      addTearDown(
        () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          SystemChannels.platform,
          null,
        ),
      );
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
      await tester.tap(find.byType(TextField));
      await tester.pump();
      controller.selection = const TextSelection(
        baseOffset: 0,
        extentOffset: 8,
      );
      final editable = tester.state<EditableTextState>(
        find.byType(EditableText),
      );
      final paste = find.text(
        MaterialLocalizations.of(editable.context).pasteButtonLabel,
      );
      expect(editable.showToolbar(), isTrue);
      await tester.pumpAndSettle();
      expect(paste, findsOneWidget);
      await tester.tap(paste);
      await tester.pumpAndSettle();
      expect(controller.text, 'sample');

      await settings.setAllowContentPaste(false);
      expect(editable.showToolbar(), isTrue);
      await tester.pumpAndSettle();
      expect(paste, findsNothing);
      await tester.pumpWidget(const SizedBox());
    },
    variant: const TargetPlatformVariant({
      TargetPlatform.windows,
      TargetPlatform.android,
    }),
  );
}

void _registerControllerReplacementTest() {
  testWidgets('controller replacement rejects pending clipboard text', (
    tester,
  ) async {
    final first = TextEditingController(text: 'same');
    final second = TextEditingController(text: 'same');
    var current = first;
    late StateSetter rebuild;
    final response = Completer<Object?>();
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async =>
          call.method == 'Clipboard.getData' ? response.future : null,
    );
    await tester.pumpWidget(
      MaterialApp(
        home: StatefulBuilder(
          builder: (context, setState) {
            rebuild = setState;
            return Scaffold(
              body: ContentPasteBoundary(child: TextField(controller: current)),
            );
          },
        ),
      ),
    );
    await tester.tap(find.byType(TextField));
    await tester.pump();
    first.selection = const TextSelection(baseOffset: 0, extentOffset: 4);
    await _paste(tester, 'shortcut');
    await tester.pump();
    rebuild(() => current = second);
    await tester.pump();
    second.selection = first.selection;
    response.complete({'text': 'stale'});
    await tester.pumpAndSettle();
    expect(second.text, 'same');
    await tester.pumpWidget(const SizedBox());
    first.dispose();
    second.dispose();
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      null,
    );
  });
}

Future<void> _paste(WidgetTester tester, String source) async {
  if (source == 'semantics') {
    tester.semantics.paste(find.semantics.byAction(SemanticsAction.paste));
  } else if (source == 'menu') {
    final editable = tester.state<EditableTextState>(find.byType(EditableText));
    await editable.clipboardStatus.update();
    final menu = ContentPasteBoundary.menu(
      editable.context,
      editable,
    ) as AdaptiveTextSelectionToolbar;
    menu.buttonItems!
        .singleWhere((item) => item.type == ContextMenuButtonType.paste)
        .onPressed!();
  } else {
    final modifier = defaultTargetPlatform == TargetPlatform.macOS
        ? LogicalKeyboardKey.metaLeft
        : LogicalKeyboardKey.controlLeft;
    await tester.sendKeyDownEvent(modifier);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyV);
    await tester.sendKeyUpEvent(modifier);
  }
}

Future<void> _restoreDuringRead(
  String stale,
  CipherVaultSettingsController settings,
  TextEditingController controller,
) async {
  if (stale == 'policy_restore') {
    await settings.setAllowContentPaste(false);
    await settings.setAllowContentPaste(true);
  }
  if (stale == 'edit_restore') {
    final original = controller.value;
    controller.text = 'intervening edit';
    controller.value = original;
  }
}
