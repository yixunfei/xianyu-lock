import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/features/crypto_security_hub/hub_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/crypto_security_hub/hub_quick_access.dart';
import 'package:cipher_vault_toolbox/src/ui/features/crypto_security_hub/hub_sections.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_tool_widgets.dart';
import 'package:flutter/material.dart';
import 'package:cipher_vault_toolbox/src/ui/features/crypto_security_hub/crypto_security_hub_view.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);

  testWidgets('a short quick module sheet scrolls past the heading', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(480, 240);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    String? selected;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: MediaQuery(
            data: const MediaQueryData(
              size: Size(480, 240),
              textScaler: TextScaler.linear(2),
            ),
            child: HubAddQuickModuleSheet(
              modules: _modules,
              onAdd: (id) async {
                selected = id;
              },
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    await tester.drag(find.byType(ListView).first, const Offset(0, -1200));
    await tester.pumpAndSettle();
    await tester.tap(find.byType(ListTile).last);
    expect(selected, _modules.last.id);
  });
  _registerQuickAccessResponsiveTests();
  _registerPanelDescriptionResponsiveTest();
  _registerModuleDescriptionResponsiveTest();
  _registerModuleResizeTest();
}

void _registerQuickAccessResponsiveTests() {
  for (final width in <double>[320, 375]) {
    testWidgets('quick access uses two compact columns at ${width.toInt()}dp', (
      tester,
    ) async {
      tester.view.physicalSize = Size(width, 760);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        MaterialApp(
          locale: const Locale('en'),
          home: Scaffold(
            body: SingleChildScrollView(
              child: QuickAccessSection(
                modules: _modules,
                onAdd: () {},
                onRemove: (_) async {},
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final tiles = find.byType(QuickModuleTile);
      expect(tiles, findsNWidgets(3));
      final first = tester.getRect(tiles.at(0));
      final second = tester.getRect(tiles.at(1));
      final third = tester.getRect(tiles.at(2));
      expect(first.top, closeTo(second.top, 0.01));
      expect(first.right, lessThan(second.left));
      expect(third.top, greaterThan(first.bottom));
      for (final index in <int>[0, 1, 2]) {
        final rect = tester.getRect(tiles.at(index));
        expect(rect.left, greaterThanOrEqualTo(0));
        expect(rect.right, lessThanOrEqualTo(width));
      }
      for (final module in _modules) {
        final label = find.text(module.title);
        final paragraph = tester.renderObject<RenderParagraph>(label);
        expect(paragraph.didExceedMaxLines, isFalse);
      }
      expect(tester.takeException(), isNull);
    });
  }
}

void _registerPanelDescriptionResponsiveTest() {
  testWidgets('question button reveals the complete panel description', (
    tester,
  ) async {
    const detail =
        'Complete security details remain available without occupying the panel.';
    tester.view.physicalSize = const Size(280, 640);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      const MaterialApp(
        locale: Locale('en'),
        home: Scaffold(
          body: CryptoToolSettingsPanel(
            title: 'Security options',
            subtitle: detail,
            children: <Widget>[Text('Control')],
          ),
        ),
      ),
    );

    expect(find.text(detail), findsNothing);
    await tester.tap(find.byType(CryptoInfoButton));
    await tester.pumpAndSettle();
    expect(find.text(detail), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}

void _registerModuleDescriptionResponsiveTest() {
  testWidgets('module card question opens details without navigating', (
    tester,
  ) async {
    var navigated = false;
    const detail = 'Full module description';
    await tester.pumpWidget(
      MaterialApp(
        locale: const Locale('en'),
        home: Scaffold(
          body: CryptoSecurityModuleCard(
            module: HubModule(
              id: 'details',
              icon: Icons.lock_rounded,
              accent: Colors.teal,
              title: 'Encryption tool',
              subtitle: detail,
              builder: (_) {
                navigated = true;
                return const SizedBox.shrink();
              },
            ),
          ),
        ),
      ),
    );

    expect(find.text(detail), findsNothing);
    await tester.tap(find.byType(CryptoInfoButton));
    await tester.pumpAndSettle();
    expect(find.text(detail), findsOneWidget);
    expect(navigated, isFalse);
  });
}

void _registerModuleResizeTest() {
  testWidgets('module card remains usable while desktop window shrinks', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(600, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      MaterialApp(
        theme: ThemeData(platform: TargetPlatform.windows),
        home: Scaffold(
          body: SingleChildScrollView(
            child: CryptoSecurityModuleCard(module: _modules.last),
          ),
        ),
      ),
    );

    for (final width in <double>[600, 320, 200, 137, 136, 320, 600]) {
      tester.view.physicalSize = Size(width, 900);
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull, reason: 'Window width: $width');

      final card = tester.getRect(find.byType(CryptoSecurityModuleCard));
      final help = tester.getRect(find.byType(CryptoInfoButton));
      expect(help.left, greaterThanOrEqualTo(card.left));
      expect(help.right, lessThanOrEqualTo(card.right));
      final paragraph = tester.renderObject<RenderParagraph>(
        find.text(_modules.last.title),
      );
      expect(paragraph.size.width, greaterThan(0));
      expect(paragraph.didExceedMaxLines, isFalse);
    }

    tester.view.physicalSize = const Size(137, 900);
    await tester.pumpAndSettle();
    await tester.tap(find.byType(CryptoInfoButton));
    await tester.pumpAndSettle();
    expect(find.text(_modules.last.subtitle), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}

final List<HubModule> _modules = <HubModule>[
  HubModule(
    id: 'vault',
    icon: Icons.admin_panel_settings_rounded,
    accent: Colors.red,
    title: 'Password vault',
    subtitle: 'Vault',
    builder: _emptyPage,
  ),
  HubModule(
    id: 'file',
    icon: Icons.lock_rounded,
    accent: Colors.teal,
    title: 'File encryption',
    subtitle: 'File',
    builder: _emptyPage,
  ),
  HubModule(
    id: 'stego',
    icon: Icons.hide_image_rounded,
    accent: Colors.green,
    title: 'Media steganography',
    subtitle: 'Steganography',
    builder: _emptyPage,
  ),
];

Widget _emptyPage(BuildContext context) => const SizedBox.shrink();
