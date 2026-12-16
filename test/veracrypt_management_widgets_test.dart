@Tags(<String>['slow'])
library;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/features/veracrypt/veracrypt_management_admission.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_veracrypt_management_widgets.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(() {
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{
        'toolbox.crypto.veracrypt.management.section': 'Manage contents',
        'toolbox.crypto.veracrypt.management.section_subtitle':
            'Import, organize, replace, or delete container contents.',
        'toolbox.crypto.veracrypt.management.read_only':
            'This container is read-only. Management actions are unavailable.',
        'toolbox.crypto.veracrypt.management.admission.native_unavailable':
            'The secure native write channel is unavailable.',
        'toolbox.crypto.veracrypt.management.admission.lease_open_failed':
            'An exclusive stable write lease could not be opened.',
        'toolbox.crypto.veracrypt.management.admission.identity_failed':
            'The container identity could not be verified.',
        'toolbox.crypto.veracrypt.management.admission.journal_unsafe':
            'The write-safety journal is unsafe, damaged, or unreadable.',
        'toolbox.crypto.veracrypt.management.selected_file':
            'Selected file: {name}',
        'toolbox.crypto.veracrypt.management.selected_directory':
            'Selected folder: {name}',
        'toolbox.crypto.veracrypt.management.no_selection':
            'Select a file or folder to manage it.',
        'toolbox.crypto.veracrypt.management.selection_read_only':
            'The selected item cannot be changed.',
        'toolbox.crypto.veracrypt.management.directory_delete_warning':
            'Deleting a non-empty folder also deletes all of its contents.',
        'toolbox.crypto.veracrypt.management.import_files': 'Import files',
        'toolbox.crypto.veracrypt.management.import_folder': 'Import folder',
        'toolbox.crypto.veracrypt.management.create_folder': 'New folder',
        'toolbox.crypto.veracrypt.management.rename': 'Rename',
        'toolbox.crypto.veracrypt.management.move': 'Move',
        'toolbox.crypto.veracrypt.management.replace': 'Replace',
        'toolbox.crypto.veracrypt.management.delete': 'Delete',
        'toolbox.crypto.veracrypt.management.pending_notice':
            'This container has {count} unfinished write records.',
        'toolbox.crypto.veracrypt.management.pending_ack_action':
            'Confirm verification',
      },
    });
  });

  tearDown(AppI18nCatalog.resetForTesting);

  _registerGlobalActionTest();
  _registerSelectedFileTest();
  _registerSelectedDirectoryTest();
  _registerDisabledStateTest();
  _registerAdmissionFailureTest();
  _registerNarrowViewportTest();
  _registerPendingJournalTest();
}

void _registerAdmissionFailureTest() {
  testWidgets('typed admission failures show only fixed sanitized copy', (
    tester,
  ) async {
    const cases = <VeraCryptManagementAdmissionFailure, String>{
      VeraCryptManagementAdmissionFailure.nativeChannelUnavailable:
          'The secure native write channel is unavailable.',
      VeraCryptManagementAdmissionFailure.writableLeaseOpenFailed:
          'An exclusive stable write lease could not be opened.',
      VeraCryptManagementAdmissionFailure.identityCaptureFailed:
          'The container identity could not be verified.',
      VeraCryptManagementAdmissionFailure.journalUnsafeOrDamaged:
          'The write-safety journal is unsafe, damaged, or unreadable.',
    };

    for (final entry in cases.entries) {
      await tester.pumpWidget(
        _host(
          VeraCryptManagementViewModel(
            canWriteContainer: false,
            admissionFailure: entry.key,
          ),
          _ManagementCalls(),
        ),
      );

      expect(find.text(entry.value), findsOneWidget, reason: entry.key.name);
      expect(find.textContaining(r'C:\secret\vault.hc'), findsNothing);
      expect(find.textContaining('0123456789abcdef'), findsNothing);
      expect(
        find.textContaining('00112233445566778899aabbccddeeff'),
        findsNothing,
      );
      expect(find.textContaining('SYSTEM_ERROR_SENTINEL'), findsNothing);
      expect(find.textContaining('PlatformException'), findsNothing);
      expect(find.textContaining('FileSystemException'), findsNothing);
      _expectAllButtonsDisabled(tester);
    }
  });
}

void _registerGlobalActionTest() {
  testWidgets('writable container enables global actions without selection', (
    tester,
  ) async {
    final calls = _ManagementCalls();
    await tester.pumpWidget(
      _host(const VeraCryptManagementViewModel(canWriteContainer: true), calls),
    );

    expect(_button(tester, _importFilesKey).onPressed, isNotNull);
    expect(_button(tester, _importFolderKey).onPressed, isNotNull);
    expect(_button(tester, _createFolderKey).onPressed, isNotNull);
    expect(_button(tester, _renameKey).onPressed, isNull);
    expect(_button(tester, _moveKey).onPressed, isNull);
    expect(_button(tester, _replaceKey).onPressed, isNull);
    expect(_button(tester, _deleteKey).onPressed, isNull);

    await tester.tap(find.byKey(const ValueKey<String>(_importFilesKey)));
    await tester.tap(find.byKey(const ValueKey<String>(_importFolderKey)));
    await tester.tap(find.byKey(const ValueKey<String>(_createFolderKey)));
    expect(calls.importFiles, 1);
    expect(calls.importFolder, 1);
    expect(calls.createFolder, 1);
  });
}

void _registerSelectedFileTest() {
  testWidgets(
    'selected file enables every item action and delete is dangerous',
    (tester) async {
      final calls = _ManagementCalls();
      await tester.pumpWidget(
        _host(
          const VeraCryptManagementViewModel(
            canWriteContainer: true,
            selectionKind: VeraCryptManagementSelectionKind.file,
            selectionName: 'notes.txt',
          ),
          calls,
        ),
      );

      expect(find.text('Selected file: notes.txt'), findsOneWidget);
      for (final key in <String>[
        _renameKey,
        _moveKey,
        _replaceKey,
        _deleteKey,
      ]) {
        expect(_button(tester, key).onPressed, isNotNull);
        await tester.tap(find.byKey(ValueKey<String>(key)));
      }
      expect(calls.rename, 1);
      expect(calls.move, 1);
      expect(calls.replace, 1);
      expect(calls.delete, 1);

      final context = tester.element(find.byType(VeraCryptManagementPanel));
      final expectedError = Theme.of(context).colorScheme.error;
      final deleteForeground = _button(
        tester,
        _deleteKey,
      ).style?.foregroundColor?.resolve(<WidgetState>{});
      expect(deleteForeground, expectedError);
    },
  );
}

void _registerSelectedDirectoryTest() {
  testWidgets('selected directory disables replace and warns about deletion', (
    tester,
  ) async {
    final calls = _ManagementCalls();
    await tester.pumpWidget(
      _host(
        const VeraCryptManagementViewModel(
          canWriteContainer: true,
          selectionKind: VeraCryptManagementSelectionKind.directory,
          selectionName: 'archive',
        ),
        calls,
      ),
    );

    expect(find.text('Selected folder: archive'), findsOneWidget);
    expect(
      find.textContaining('also deletes all of its contents'),
      findsOneWidget,
    );
    expect(_button(tester, _renameKey).onPressed, isNotNull);
    expect(_button(tester, _moveKey).onPressed, isNotNull);
    expect(_button(tester, _replaceKey).onPressed, isNull);
    expect(_button(tester, _deleteKey).onPressed, isNotNull);
  });
}

void _registerDisabledStateTest() {
  testWidgets('read-only and busy states disable management actions', (
    tester,
  ) async {
    final calls = _ManagementCalls();
    await tester.pumpWidget(
      _host(
        const VeraCryptManagementViewModel(canWriteContainer: false),
        calls,
      ),
    );

    expect(
      find.byKey(
        const ValueKey<String>('crypto_veracrypt_management_read_only_notice'),
      ),
      findsOneWidget,
    );
    _expectAllButtonsDisabled(tester);

    await tester.pumpWidget(
      _host(
        const VeraCryptManagementViewModel(
          canWriteContainer: true,
          busy: true,
          selectionKind: VeraCryptManagementSelectionKind.file,
          selectionName: 'busy.txt',
        ),
        calls,
      ),
    );
    expect(
      find.byKey(
        const ValueKey<String>('crypto_veracrypt_management_busy_indicator'),
      ),
      findsOneWidget,
    );
    _expectAllButtonsDisabled(tester);
  });
}

void _registerNarrowViewportTest() {
  testWidgets('management panel fits a narrow viewport with large text', (
    tester,
  ) async {
    await tester.pumpWidget(
      _host(
        const VeraCryptManagementViewModel(
          canWriteContainer: true,
          selectionKind: VeraCryptManagementSelectionKind.directory,
          selectionName: 'A folder with a very long display name',
        ),
        _ManagementCalls(),
        mediaQuery: const MediaQueryData(
          size: Size(280, 720),
          textScaler: TextScaler.linear(2),
        ),
      ),
    );

    expect(tester.takeException(), isNull);
    expect(
      find.byKey(
        const ValueKey<String>('crypto_veracrypt_management_delete_button'),
      ),
      findsOneWidget,
    );
  });
}

void _registerPendingJournalTest() {
  testWidgets('pending journal blocks writes and exposes explicit recovery', (
    tester,
  ) async {
    final calls = _ManagementCalls();
    await tester.pumpWidget(
      _host(
        const VeraCryptManagementViewModel(
          canWriteContainer: true,
          pendingMutationCount: 2,
          status: 'Writes are blocked.',
        ),
        calls,
      ),
    );

    expect(find.textContaining('2 unfinished write records'), findsOneWidget);
    expect(find.text('Writes are blocked.'), findsOneWidget);
    _expectAllButtonsDisabled(tester);
    final recovery = find.byKey(
      const ValueKey<String>('crypto_veracrypt_management_pending_ack_button'),
    );
    expect(recovery, findsOneWidget);
    await tester.tap(recovery);
    expect(calls.acknowledgePending, 1);
  });
}

Widget _host(
  VeraCryptManagementViewModel viewModel,
  _ManagementCalls calls, {
  MediaQueryData? mediaQuery,
}) {
  final scaffold = Scaffold(
    body: SingleChildScrollView(
      child: VeraCryptManagementPanel(
        viewModel: viewModel,
        callbacks: calls.callbacks,
      ),
    ),
  );
  return MaterialApp(
    locale: const Locale('en'),
    home: mediaQuery == null
        ? scaffold
        : MediaQuery(data: mediaQuery, child: scaffold),
  );
}

OutlinedButton _button(WidgetTester tester, String key) =>
    tester.widget<OutlinedButton>(find.byKey(ValueKey<String>(key)));

void _expectAllButtonsDisabled(WidgetTester tester) {
  for (final key in _allButtonKeys) {
    expect(_button(tester, key).onPressed, isNull, reason: key);
  }
}

final class _ManagementCalls {
  var importFiles = 0;
  var importFolder = 0;
  var createFolder = 0;
  var rename = 0;
  var move = 0;
  var replace = 0;
  var delete = 0;
  var acknowledgePending = 0;

  late final VeraCryptManagementCallbacks callbacks =
      VeraCryptManagementCallbacks(
        onImportFiles: () => importFiles += 1,
        onImportFolder: () => importFolder += 1,
        onCreateFolder: () => createFolder += 1,
        onRename: () => rename += 1,
        onMove: () => move += 1,
        onReplace: () => replace += 1,
        onDelete: () => delete += 1,
        onAcknowledgePending: () => acknowledgePending += 1,
      );
}

const String _importFilesKey =
    'crypto_veracrypt_management_import_files_button';
const String _importFolderKey =
    'crypto_veracrypt_management_import_folder_button';
const String _createFolderKey =
    'crypto_veracrypt_management_create_folder_button';
const String _renameKey = 'crypto_veracrypt_management_rename_button';
const String _moveKey = 'crypto_veracrypt_management_move_button';
const String _replaceKey = 'crypto_veracrypt_management_replace_button';
const String _deleteKey = 'crypto_veracrypt_management_delete_button';
const List<String> _allButtonKeys = <String>[
  _importFilesKey,
  _importFolderKey,
  _createFolderKey,
  _renameKey,
  _moveKey,
  _replaceKey,
  _deleteKey,
];
