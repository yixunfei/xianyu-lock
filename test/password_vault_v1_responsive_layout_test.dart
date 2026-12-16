import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_page.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_add_record_button.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerAddButtonContrastTests();
  _registerLockedVaultTileTests();
  _registerWorkspaceLayoutTests();
}

void _registerAddButtonContrastTests() {
  for (final brightness in Brightness.values) {
    testWidgets('add button uses semantic contrast in ${brightness.name}', (
      tester,
    ) async {
      final colors = ColorScheme.fromSeed(
        seedColor: const Color(0xFF7A3F4D),
        brightness: brightness,
      );
      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData(colorScheme: colors),
          home: Scaffold(
            floatingActionButton: PasswordVaultV1AddRecordButton(
              label: 'Add record',
              onPressed: () {},
            ),
          ),
        ),
      );

      final button = tester.widget<FloatingActionButton>(
        find.byType(FloatingActionButton),
      );
      expect(button.backgroundColor, colors.primary);
      expect(button.foregroundColor, colors.onPrimary);
    });
  }
}

void _registerLockedVaultTileTests() {
  for (final width in <double>[320, 375, 600]) {
    testWidgets('locked vault tile has no overflow at ${width.toInt()}dp', (
      tester,
    ) async {
      await tester.binding.setSurfaceSize(Size(width, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      await tester.pumpWidget(
        _testShell(
          PasswordVaultV1LockedVaultTile(
            leadingIcon: Icons.shield_outlined,
            title: 'A deliberately long locked password vault display name',
            subtitle:
                'A long local hint · storage status text remains readable',
            onTap: () {},
            actions: <Widget>[
              IconButton(
                tooltip: 'Biometric unlock',
                onPressed: () {},
                icon: const Icon(Icons.fingerprint_rounded),
              ),
              IconButton.filledTonal(
                tooltip: 'Unlock',
                onPressed: () {},
                icon: const Icon(Icons.lock_open_rounded),
              ),
              PopupMenuButton<String>(
                itemBuilder: (_) => const <PopupMenuEntry<String>>[
                  PopupMenuItem<String>(value: 'manage', child: Text('Manage')),
                ],
              ),
            ],
          ),
        ),
      );

      expect(tester.takeException(), isNull);
      expect(find.textContaining('deliberately long'), findsOneWidget);
    });
  }
}

void _registerWorkspaceLayoutTests() {
  for (final width in <double>[320, 375, 600, 768, 1024]) {
    testWidgets('workspace selects a safe layout at ${width.toInt()}dp', (
      tester,
    ) async {
      await tester.binding.setSurfaceSize(Size(width, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      await tester.pumpWidget(
        _testShell(
          const PasswordVaultV1ResponsiveWorkspaceLayout(
            summary: Text(
              'Vault summary controls can wrap across multiple lines safely.',
            ),
            records: Text(
              'Record search and cards remain in their own responsive pane.',
            ),
          ),
          padding: false,
        ),
      );

      expect(tester.takeException(), isNull);
      expect(
        find.byKey(
          ValueKey<String>(
            width < 768
                ? 'password_vault_v1_workspace_single'
                : 'password_vault_v1_workspace_split',
          ),
        ),
        findsOneWidget,
      );
    });
  }
}

Widget _testShell(Widget child, {bool padding = true}) {
  return MaterialApp(
    home: MediaQuery(
      data: const MediaQueryData(textScaler: TextScaler.linear(2)),
      child: Scaffold(
        body: SingleChildScrollView(
          padding: padding ? const EdgeInsets.all(12) : EdgeInsets.zero,
          child: child,
        ),
      ),
    ),
  );
}
