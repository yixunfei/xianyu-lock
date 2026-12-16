import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_dialog_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_record_dialog.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerNewRecordTests();
  _registerContinuousEntryTest();
  _registerEditRecordTests();
  _registerNavigationTests();
  _registerAuditRegressionTests();
  _registerAsyncSaveSafetyTests();
}

void _registerNewRecordTests() {
  testWidgets('new record uses system editors for multilingual metadata', (
    tester,
  ) async {
    Future<PasswordVaultV1RecordDraft?>? result;
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) => FilledButton(
            onPressed: () => result = showPasswordVaultV1RecordDialog(context),
            child: const Text('Open'),
          ),
        ),
      ),
    );

    await tester.tap(find.text('Open'));
    await tester.pumpAndSettle();
    expect(find.byType(TextFormField), findsNWidgets(5));
    await tester.enterText(
      find.byKey(const ValueKey<String>('password_vault_v1_record_title')),
      '工作用 パスワード été',
    );
    await tester.enterText(
      find.byKey(const ValueKey<String>('password_vault_v1_record_username')),
      '用户@example.jp',
    );
    await tester.enterText(
      find.byKey(const ValueKey<String>('password_vault_v1_record_url')),
      'https://例え.テスト/connexion',
    );
    await tester.enterText(
      find.byKey(const ValueKey<String>('password_vault_v1_record_hint')),
      '母の旧姓',
    );
    await tester.enterText(
      find.byKey(const ValueKey<String>('password_vault_v1_record_notes')),
      'Français 日本語 中文',
    );
    final generate = find.byKey(
      const ValueKey<String>('password_vault_v1_generate_secret'),
    );
    await tester.ensureVisible(generate);
    await tester.tap(generate);
    await tester.pumpAndSettle();
    final generatedSecretLength = find.byKey(
      const ValueKey<String>('password_vault_v1_generated_secret_length'),
    );
    await tester.ensureVisible(generatedSecretLength);
    await tester.tap(generatedSecretLength);
    await tester.pumpAndSettle();
    await tester.tap(find.text('32').last);
    await tester.pumpAndSettle();
    final save = find.byKey(
      const ValueKey<String>('password_vault_v1_record_save'),
    );
    await tester.ensureVisible(save);
    await tester.tap(save);
    await tester.pumpAndSettle();

    final draft = await result!;
    expect(draft?.replaceTitle, isTrue);
    expect(draft?.replaceUsername, isTrue);
    expect(draft?.replaceUrl, isTrue);
    expect(draft?.replaceHint, isTrue);
    expect(draft?.replaceNotes, isTrue);
    expect(draft?.title.value, '工作用 パスワード été');
    expect(draft?.username.value, '用户@example.jp');
    expect(draft?.url.value, 'https://例え.テスト/connexion');
    expect(draft?.hint.value, '母の旧姓');
    expect(draft?.notes.value, 'Français 日本語 中文');
    expect(draft?.replaceSecret, isTrue);
    expect(draft?.generateSecret, isTrue);
    expect(draft?.generatedSecretLength, 32);
  });
}

void _registerContinuousEntryTest() {
  testWidgets('continuous entry can save and request another record', (
    tester,
  ) async {
    Future<PasswordVaultV1RecordDraft?>? result;
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) => FilledButton(
            onPressed: () => result = showPasswordVaultV1RecordDialog(
              context,
              allowSaveAndContinue: true,
            ),
            child: const Text('Open'),
          ),
        ),
      ),
    );

    await tester.tap(find.text('Open'));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const ValueKey<String>('password_vault_v1_record_title')),
      'Title',
    );
    final saveAndContinue = find.byKey(
      const ValueKey<String>('password_vault_v1_record_save_continue'),
    );
    await tester.ensureVisible(saveAndContinue);
    await tester.tap(saveAndContinue);
    await tester.pumpAndSettle();

    expect((await result!)?.saveAndContinue, isTrue);
  });
}

void _registerEditRecordTests() {
  testWidgets('edit plan pre-fills metadata and replaces changed fields', (
    tester,
  ) async {
    Future<PasswordVaultV1RecordDraft?>? result;
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) => FilledButton(
            onPressed: () => result = showPasswordVaultV1RecordDialog(
              context,
              record: _nativeRecord(),
            ),
            child: const Text('Open'),
          ),
        ),
      ),
    );

    await tester.tap(find.text('Open'));
    await tester.pumpAndSettle();
    expect(find.text('Title'), findsOneWidget);
    expect(find.text('Username'), findsOneWidget);
    await tester.enterText(
      find.byKey(const ValueKey<String>('password_vault_v1_record_title')),
      '更新后的标题',
    );
    final save = find.byKey(
      const ValueKey<String>('password_vault_v1_record_save'),
    );
    await tester.ensureVisible(save);
    await tester.tap(save);
    await tester.pumpAndSettle();

    final draft = await result!;
    expect(draft?.replaceTitle, isTrue);
    expect(draft?.replaceNotes, isFalse);
    expect(draft?.title.value, '更新后的标题');
    expect(draft?.replaceUsername, isFalse);
    expect(draft?.replaceSecret, isFalse);
  });
}

void _registerNavigationTests() {
  testWidgets('submitted plan does not pop the owning vault route', (
    tester,
  ) async {
    Future<PasswordVaultV1RecordDraft?>? result;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: Builder(
            builder: (hubContext) => FilledButton(
              key: const ValueKey<String>('open_vault_module'),
              onPressed: () => Navigator.of(hubContext).push<void>(
                MaterialPageRoute<void>(
                  builder: (_) => Scaffold(
                    appBar: AppBar(title: const Text('Vault module')),
                    body: Builder(
                      builder: (vaultContext) => FilledButton(
                        key: const ValueKey<String>('open_record_dialog'),
                        onPressed: () => result =
                            showPasswordVaultV1RecordDialog(vaultContext),
                        child: const Text('Open record dialog'),
                      ),
                    ),
                  ),
                ),
              ),
              child: const Text('Hub page'),
            ),
          ),
        ),
      ),
    );

    await tester.tap(find.byKey(const ValueKey<String>('open_vault_module')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey<String>('open_record_dialog')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const ValueKey<String>('password_vault_v1_record_title')),
      'Title',
    );
    final save = find.byKey(
      const ValueKey<String>('password_vault_v1_record_save'),
    );
    await tester.ensureVisible(save);
    await tester.tap(save);
    await tester.pumpAndSettle();

    expect(find.text('Vault module'), findsOneWidget);
    expect(find.text('Hub page'), findsNothing);
    expect((await result!)?.replaceTitle, isTrue);
  });
}

PasswordVaultV1RecordMetadata _nativeRecord() =>
    PasswordVaultV1RecordMetadata.fromNative(
      id: Uint8List.fromList(List<int>.generate(16, (index) => index + 1)),
      revision: 1,
      createdAt: DateTime.utc(2026, 7, 31),
      updatedAt: DateTime.utc(2026, 7, 31),
      title: 'Title',
      username: 'Username',
      url: 'https://example.test',
      hint: 'Hint',
      notes: 'Notes',
    );

void _registerAuditRegressionTests() {
  testWidgets('typing renews activity and rejected save retains the draft', (
    tester,
  ) async {
    var activity = 0;
    var accepted = false;
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) => FilledButton(
            onPressed: () => showPasswordVaultV1RecordDialog(
              context,
              onActivity: () => activity++,
              onSave: (_) async => accepted,
            ),
            child: const Text('Open'),
          ),
        ),
      ),
    );
    await tester.tap(find.text('Open'));
    await tester.pumpAndSettle();
    final before = activity;
    final title = find.byKey(
      const ValueKey<String>('password_vault_v1_record_title'),
    );
    await tester.enterText(title, 'Draft survives cancelled authentication');
    expect(activity, greaterThan(before));
    final save = find.byKey(
      const ValueKey<String>('password_vault_v1_record_save'),
    );
    await tester.tap(save);
    await tester.pumpAndSettle();
    expect(
      find.text('Draft survives cancelled authentication'),
      findsOneWidget,
    );
    accepted = true;
    await tester.tap(save);
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
  });
}

void _registerAsyncSaveSafetyTests() {
  testWidgets('locking while saving closes the sensitive editor', (
    tester,
  ) async {
    final active = ValueNotifier(true);
    final saveFinished = Completer<bool>();
    addTearDown(active.dispose);
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) => FilledButton(
            onPressed: () => showPasswordVaultV1RecordDialog(
              context,
              sessionActive: active,
              onSave: (_) => saveFinished.future,
            ),
            child: const Text('Open'),
          ),
        ),
      ),
    );
    await tester.tap(find.text('Open'));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const ValueKey<String>('password_vault_v1_record_title')),
      'Sensitive draft',
    );
    await tester.tap(
      find.byKey(const ValueKey<String>('password_vault_v1_record_save')),
    );
    await tester.pump();
    active.value = false;
    await tester.pumpAndSettle();
    expect(
      find.byKey(const ValueKey<String>('password_vault_v1_record_dialog')),
      findsNothing,
    );
    saveFinished.complete(true);
  });

  testWidgets('async save keeps the submitted draft stable', (tester) async {
    final saveFinished = Completer<bool>();
    PasswordVaultV1RecordDraft? submitted;
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) => FilledButton(
            onPressed: () => showPasswordVaultV1RecordDialog(
              context,
              onSave: (draft) {
                submitted = draft;
                return saveFinished.future;
              },
            ),
            child: const Text('Open'),
          ),
        ),
      ),
    );
    await tester.tap(find.text('Open'));
    await tester.pumpAndSettle();
    final title = find.byKey(
      const ValueKey<String>('password_vault_v1_record_title'),
    );
    await tester.enterText(title, 'Submitted value');
    await tester.tap(
      find.byKey(const ValueKey<String>('password_vault_v1_record_save')),
    );
    await tester.pump();
    // The async callback owns the submitted draft; later UI events cannot
    // alter what will be committed.
    await tester.enterText(title, 'Unsubmitted value');
    saveFinished.complete(true);
    await tester.pumpAndSettle();
    expect(submitted?.title.value, 'Submitted value');
    expect(find.byType(AlertDialog), findsNothing);
  });
}
