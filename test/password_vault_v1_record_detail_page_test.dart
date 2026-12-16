import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_record_detail_page.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerRecordMetadataAndActionsTest();
  _registerSessionLockTest();
}

void _registerRecordMetadataAndActionsTest() {
  testWidgets(
    'record details expose metadata and native actions without a password editor',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(800, 1000));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final sessionActive = ValueNotifier<bool>(true);
      var revealCalls = 0;
      var copyCalls = 0;
      addTearDown(sessionActive.dispose);

      await tester.pumpWidget(
        MaterialApp(
          home: PasswordVaultV1RecordDetailPage(
            record: _record(),
            viewLabel: 'Primary view',
            sessionActive: sessionActive,
            onReveal: () async => revealCalls += 1,
            onCopy: () async => copyCalls += 1,
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Example account'), findsOneWidget);
      expect(find.text('alice@example.test'), findsNWidgets(2));
      expect(find.text('https://example.test'), findsOneWidget);
      expect(find.text('Primary login'), findsOneWidget);
      expect(find.text('Primary view'), findsOneWidget);
      expect(find.byType(TextField), findsNothing);
      expect(find.byType(TextFormField), findsNothing);

      final reveal = find.byKey(
        const ValueKey<String>('password_vault_v1_detail_reveal'),
      );
      await tester.tap(reveal);
      await tester.pumpAndSettle();
      final copy = find.byKey(
        const ValueKey<String>('password_vault_v1_detail_copy'),
      );
      await tester.tap(copy);
      await tester.pumpAndSettle();
      expect(revealCalls, 1);
      expect(copyCalls, 1);
    },
  );
}

void _registerSessionLockTest() {
  testWidgets('record details close as soon as the vault session locks', (
    tester,
  ) async {
    final sessionActive = ValueNotifier<bool>(true);
    addTearDown(sessionActive.dispose);

    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) => Center(
            child: FilledButton(
              onPressed: () => Navigator.of(context).push<void>(
                MaterialPageRoute<void>(
                  builder: (_) => PasswordVaultV1RecordDetailPage(
                    record: _record(),
                    viewLabel: 'Primary view',
                    sessionActive: sessionActive,
                    onReveal: () async {},
                    onCopy: () async {},
                  ),
                ),
              ),
              child: const Text('Open'),
            ),
          ),
        ),
      ),
    );

    await tester.tap(find.text('Open'));
    await tester.pumpAndSettle();
    expect(
      find.byKey(
        const ValueKey<String>('password_vault_v1_record_detail_page'),
      ),
      findsOneWidget,
    );

    sessionActive.value = false;
    await tester.pumpAndSettle();

    expect(
      find.byKey(
        const ValueKey<String>('password_vault_v1_record_detail_page'),
      ),
      findsNothing,
    );
  });
}

PasswordVaultV1RecordMetadata _record() => PasswordVaultV1RecordMetadata(
  id: Uint8List.fromList(List<int>.generate(16, (index) => index)),
  revision: 1,
  createdAt: DateTime.utc(2026, 1, 2, 3, 4),
  updatedAt: DateTime.utc(2026, 1, 3, 4, 5),
  title: 'Example account',
  username: 'alice@example.test',
  url: 'https://example.test',
  hint: 'Work',
  notes: 'Primary login',
);
