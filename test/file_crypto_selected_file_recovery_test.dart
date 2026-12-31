import 'dart:io';

import 'package:cipher_vault_toolbox/src/app/export_recovery_notices.dart';
import 'package:cipher_vault_toolbox/src/core/io/publish_new_file.dart';
import 'package:cipher_vault_toolbox/src/core/io/selected_file_commit.dart';
import 'package:cipher_vault_toolbox/src/core/io/selected_file_recovery.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

late Directory sandbox;
late File target;
late File pending;
late File backup;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);
  setUp(() async {
    sandbox = await Directory.systemTemp.createTemp('cvt-recovery-example-');
    target = await File(path.join(sandbox.path, 'example.bin'))
        .writeAsBytes([1, 2, 3]);
    pending = await File(path.join(sandbox.path, 'pending'))
        .writeAsBytes([4, 5, 6]);
    backup = File(path.join(sandbox.path, '.cvt.backup.${'ab' * 16}'));
  });
  tearDown(() async {
    await for (final record in SelectedFileRecovery.pending()) {
      await record.forget();
    }
    await sandbox.delete(recursive: true);
  });

  for (final moved in [false, true]) {
    test(
      'restart can locate the selected version without mutating user files, moved=$moved',
      () async {
        final unrelated = await File(
          path.join(sandbox.path, '.cvt.backup.${'bc' * 16}'),
        ).writeAsBytes([8]);
        await SelectedFileRecovery.begin(target, backup);
        if (moved) {
          publishNewFile(target, backup);
          await target.writeAsBytes([9]);
        }
        // Reload solely from the private receipt, without the original owner.
        final record = await SelectedFileRecovery.pending().single;
        expect(record.original, 'example.bin');
        expect(record.backup, path.basename(backup.path));
        await record.forget();
        expect(await SelectedFileRecovery.pending().isEmpty, isTrue);
        expect(await target.readAsBytes(), moved ? [9] : [1, 2, 3]);
        if (moved) expect(await backup.readAsBytes(), [1, 2, 3]);
        expect(await unrelated.readAsBytes(), [8]);
      },
    );
  }

  test(
    'conflicting rollback retains the prior version and its exact receipt',
    () async {
      final selection = await SelectedFileCommit.capture(target);
      final notice = SelectedFileRecovery.retained.first;
      await expectLater(
        selection.publish(
          pending,
          backup,
          beforeCommit: () async {
            await target.writeAsBytes([9]);
          },
        ),
        throwsA(isA<PathExistsException>()),
      );
      expect((await notice).backup, path.basename(backup.path));
      expect(
        (await SelectedFileRecovery.pending().single).backup,
        path.basename(backup.path),
      );
      expect(await target.readAsBytes(), [9]);
      expect(await backup.readAsBytes(), [1, 2, 3]);
    },
  );

  test('same-length edit with a restored timestamp never replaces the edited version', () async {
    final modified = await target.lastModified();
    final selection = await SelectedFileCommit.capture(target);
    await target.writeAsBytes([9, 8, 7]);
    await target.setLastModified(modified);
    await expectLater(
      selection.publish(pending, backup),
      throwsA(isA<PathExistsException>()),
    );
    expect(await target.readAsBytes(), [9, 8, 7]);
    expect(await SelectedFileRecovery.pending().isEmpty, isTrue);
  });

  _registerVisibilityTest();
  _registerMultipleNoticeTest();
  _registerNoticeTests();
}

void _registerMultipleNoticeTest() {
  testWidgets(
    'browse all reminders, keep both on close and dismiss only the chosen one',
    (tester) async {
      final other = File(path.join(sandbox.path, 'other.bin'));
      final second = File(path.join(sandbox.path, '.cvt.backup.${'bc' * 16}'));
      await tester.runAsync(() async {
        await other.writeAsBytes([7]);
        await SelectedFileRecovery.begin(target, backup);
        await SelectedFileRecovery.begin(other, second);
        publishNewFile(target, backup);
        publishNewFile(other, second);
      });
      final key = GlobalKey<NavigatorState>();
      Future<void> waitFor(Finder finder) async {
        for (var i = 0; i < 100 && finder.evaluate().isEmpty; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 10)),
          );
          await tester.pump();
        }
        await tester.pumpAndSettle();
        expect(finder, findsOneWidget);
      }

      for (final dismiss in [false, true]) {
        final notices = ExportRecoveryNotices(key)..start();
        await tester.pumpWidget(
          MaterialApp(navigatorKey: key, home: const Scaffold()),
        );
        await waitFor(find.text('1 / 2'));
        final firstName =
            find.text(path.basename(backup.path)).evaluate().isNotEmpty
            ? path.basename(backup.path)
            : path.basename(second.path);
        await tester.tap(find.byIcon(Icons.chevron_right));
        await tester.pumpAndSettle();
        expect(find.text('2 / 2'), findsOneWidget);
        expect(find.text(firstName), findsNothing);
        await tester.tap(find.byIcon(Icons.chevron_left));
        await tester.pumpAndSettle();
        expect(find.text(firstName), findsOneWidget);
        if (dismiss) {
          await tester.tap(find.byIcon(Icons.chevron_right));
          await tester.pumpAndSettle();
          await tester.tap(find.text('Dismiss this notice only'));
          await waitFor(find.text(firstName));
          expect(find.byIcon(Icons.chevron_right), findsNothing);
        }
        await tester.tap(find.text('Close'));
        await tester.pumpAndSettle();
        expect(find.byType(AlertDialog), findsNothing);
        notices.dispose();
        await tester.runAsync(() async {
          final receipts = await SelectedFileRecovery.pending().toList();
          expect(receipts, hasLength(dismiss ? 1 : 2));
          if (dismiss) expect(receipts.single.backup, firstName);
          expect(await backup.readAsBytes(), [1, 2, 3]);
          expect(await second.readAsBytes(), [7]);
        });
      }
    },
  );
}

void _registerNoticeTests() {
  test('unconfirmed publication leaves both versions and a receipt', () async {
    final selection = await SelectedFileCommit.capture(target);
    await expectLater(
      selection.publish(
        pending,
        backup,
        verifyPublished: () async => throw const FileSystemException(),
      ),
      throwsA(isA<FileSystemException>()),
    );
    expect(selection.retainedBackup, isTrue);
    expect(
      (await SelectedFileRecovery.pending().single).backup,
      path.basename(backup.path),
    );
    expect(await backup.readAsBytes(), [1, 2, 3]);
    expect(await target.readAsBytes(), [4, 5, 6]);
  });

  testWidgets(
    'startup notice identifies the exact sibling and dismisses only the receipt',
    (tester) async {
      await tester.runAsync(() async {
        await SelectedFileRecovery.begin(target, backup);
        publishNewFile(target, backup);
        await target.writeAsBytes([9]);
      });
      final key = GlobalKey<NavigatorState>();
      final notices = ExportRecoveryNotices(key)..start();
      addTearDown(notices.dispose);
      await tester.pumpWidget(
        MaterialApp(navigatorKey: key, home: const Scaffold()),
      );
      final name = find.text(path.basename(backup.path));
      for (var i = 0; i < 100 && name.evaluate().isEmpty; i++) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 10)),
        );
        await tester.pump();
      }
      await tester.pumpAndSettle();
      expect(name, findsOneWidget);
      expect(find.textContaining('example.bin'), findsOneWidget);
      await tester.tap(find.text('Dismiss this notice only'));
      await tester.pumpAndSettle();
      expect(name, findsNothing);
      await tester.runAsync(() async {
        expect(await SelectedFileRecovery.pending().isEmpty, isTrue);
        expect(await backup.readAsBytes(), [1, 2, 3]);
        expect(await target.readAsBytes(), [9]);
      });
    },
  );
}

void _registerVisibilityTest() {
  test(
    'Windows rechecks 64 MiB while the original name remains available',
    () async {
      final file = await target.open(mode: FileMode.append);
      await file.truncate(64 * 1024 * 1024);
      await file.close();
      final selection = await SelectedFileCommit.capture(target);
      var reads = 0;
      var missing = 0;
      await selection.publish(
        pending,
        backup,
        checkpoint: () {
          if (target.existsSync()) {
            reads++;
          } else {
            missing++;
          }
        },
      );
      expect(reads, greaterThanOrEqualTo(8));
      expect(
        missing,
        1,
        reason: 'Only the final publication checkpoint may observe the gap.',
      );
      expect(await target.readAsBytes(), [4, 5, 6]);
      expect(await backup.exists(), isFalse);
      expect(await SelectedFileRecovery.pending().isEmpty, isTrue);
    },
    skip: !Platform.isWindows,
  );
}
