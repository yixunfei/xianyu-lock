@Tags(<String>['slow'])
library;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/features/veracrypt/veracrypt_page_base.dart';
import 'package:cipher_vault_toolbox/src/ui/features/veracrypt/veracrypt_page_dependencies.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_veracrypt_workspace_widgets.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(() {
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{
        'toolbox.crypto.veracrypt.workspace.section': 'Editing workspace',
        'toolbox.crypto.veracrypt.workspace.section_subtitle':
            'Edit and write back',
        'toolbox.crypto.veracrypt.workspace.read_only_entry': 'No durable verified write grant; browsing and export remain available.',
        'toolbox.crypto.veracrypt.workspace.plaintext_warning':
            'The workspace contains plaintext.',
        'toolbox.crypto.veracrypt.workspace.stage_button': 'Create workspace',
        'toolbox.crypto.veracrypt.workspace.status_ready': 'Ready',
        'toolbox.crypto.veracrypt.workspace.provider_enabled':
            'Provider enabled',
        'toolbox.crypto.veracrypt.workspace.file_name': 'File: {name}',
        'toolbox.crypto.veracrypt.workspace.baseline': 'Size: {size}',
        'toolbox.crypto.veracrypt.workspace.check_button': 'Check changes',
        'toolbox.crypto.veracrypt.workspace.open_editor_button':
            'Open external editor',
        'toolbox.crypto.veracrypt.workspace.reveal_location_button':
            'Reveal in file manager',
        'toolbox.crypto.veracrypt.workspace.commit_button':
            'Write back to container',
        'toolbox.crypto.veracrypt.workspace.abandon_button': 'Delete workspace',
      },
    });
  });

  tearDown(AppI18nCatalog.resetForTesting);

  _registerReadOnlyWorkspaceTest();
  _registerWritableWorkspaceTest();
  _registerResponsiveReadOnlyBoundaryTest();
  _registerWorkspaceLocationButtonTest();
}

void _registerReadOnlyWorkspaceTest() {
  testWidgets(
    'read-only container shows reason and disables every write action',
    (tester) async {
      final state = _FakeVeraCryptState(
        canWriteContainer: false,
        manifest: _workspaceManifest(),
      );

      await tester.pumpWidget(_host(state));

      expect(
        find.byKey(
          const ValueKey<String>('crypto_veracrypt_container_read_only_notice'),
        ),
        findsOneWidget,
      );
      expect(
        find.textContaining('No durable verified write grant'),
        findsWidgets,
      );
      expect(
        find.byKey(
          const ValueKey<String>('crypto_veracrypt_workspace_stage_button'),
        ),
        findsNothing,
      );
      expect(
        find.widgetWithText(OutlinedButton, 'Open external editor'),
        findsNothing,
      );
      expect(
        find.widgetWithText(FilledButton, 'Write back to container'),
        findsNothing,
      );
    },
  );
}

void _registerWritableWorkspaceTest() {
  testWidgets('verified desktop container keeps workspace staging enabled', (
    tester,
  ) async {
    final state = _FakeVeraCryptState(canWriteContainer: true);

    await tester.pumpWidget(_host(state));
    final stageFinder = find.byKey(
      const ValueKey<String>('crypto_veracrypt_workspace_stage_button'),
    );

    expect(
      find.byKey(
        const ValueKey<String>('crypto_veracrypt_container_read_only_notice'),
      ),
      findsNothing,
    );
    expect(tester.widget<FilledButton>(stageFinder).onPressed, isNotNull);
    await tester.tap(stageFinder);
    await tester.pump();
    expect(state.stageCalls, 1);
  });
}

void _registerResponsiveReadOnlyBoundaryTest() {
  testWidgets('read-only boundary fits 320dp at 2x text scale', (tester) async {
    final state = _FakeVeraCryptState(canWriteContainer: false);

    await tester.pumpWidget(
      _host(
        state,
        mediaQuery: const MediaQueryData(
          size: Size(320, 640),
          textScaler: TextScaler.linear(2),
        ),
      ),
    );

    expect(tester.takeException(), isNull);
    expect(
      find.byKey(
        const ValueKey<String>('crypto_veracrypt_container_read_only_notice'),
      ),
      findsOneWidget,
    );
  });
}

void _registerWorkspaceLocationButtonTest() {
  testWidgets('workspace location action is available for a staged manifest', (
    tester,
  ) async {
    final state = _FakeVeraCryptState(
      canWriteContainer: true,
      manifest: _workspaceManifest(),
    );
    await tester.pumpWidget(_host(state));

    final button = find.byKey(
      const ValueKey<String>('crypto_veracrypt_workspace_reveal_button'),
    );
    expect(button, findsOneWidget);
    await tester.tap(button);
    await tester.pump();
    expect(state.revealCalls, 1);
  });
}

Widget _host(_FakeVeraCryptState state, {MediaQueryData? mediaQuery}) {
  final app = MaterialApp(
    home: Scaffold(
      body: SingleChildScrollView(
        child: VeraCryptWorkspacePanel(
          accent: const Color(0xFF315F92),
          state: state,
        ),
      ),
    ),
  );
  return mediaQuery == null ? app : MediaQuery(data: mediaQuery, child: app);
}

final class _FakeVeraCryptState extends Fake
    implements VeraCryptPageStateBase<VeraCryptPageConfig> {
  _FakeVeraCryptState({required this.canWriteContainer, this.manifest});

  final bool canWriteContainer;
  final ToolboxVeraCryptWorkspaceManifest? manifest;
  final ToolboxVeraCryptUnlockedSession _session = _FakeUnlockedSession();
  var stageCalls = 0;
  var revealCalls = 0;

  @override
  String toString({DiagnosticLevel minLevel = DiagnosticLevel.info}) =>
      '_FakeVeraCryptState';

  @override
  bool get veraCryptCanWriteSelectedContainer => canWriteContainer;

  @override
  String? get veraCryptSelectedFilePath => 'C:/test/container.hc';

  @override
  ToolboxVeraCryptFat32Entry? get veraCryptFsSelectedEntry =>
      const ToolboxVeraCryptFat32Entry(
        name: 'NOTE.TXT',
        longName: 'note.txt',
        isDirectory: false,
        size: 4,
        firstCluster: 2,
        location: ToolboxVeraCryptFat32EntryLocation(
          directoryCluster: 0,
          shortEntryOffset: 32,
          slotOffsets: <int>[32],
        ),
      );

  @override
  ToolboxVeraCryptUnlockedSession? get veraCryptFsSession => _session;

  @override
  bool get veraCryptWorkspaceBusy => false;
  @override
  bool get veraCryptFsBusy => false;
  @override
  bool get veraCryptFsExportBusy => false;
  @override
  bool veraCryptWorkspaceMatchesSelection() => manifest != null;
  @override
  bool get veraCryptCanCommitWorkspace => manifest != null;

  @override
  ToolboxVeraCryptWorkspaceManifest? get veraCryptWorkspaceManifest => manifest;

  @override
  String? get veraCryptWorkspaceStatus => null;

  @override
  Future<void> veraCryptStageSelectedForEditing() async {
    stageCalls += 1;
  }

  @override
  Future<void> veraCryptDetectWorkspaceChanges() async {}

  @override
  Future<void> veraCryptOpenWorkspaceEditor() async {}

  @override
  Future<void> veraCryptRevealWorkspaceLocation() async {
    revealCalls += 1;
  }

  @override
  Future<void> veraCryptCommitWorkspace() async {}

  @override
  Future<void> veraCryptAbandonWorkspace() async {}

  @override
  String veraCryptFormatBytes(int bytes) => '$bytes B';
}

final class _FakeUnlockedSession extends Fake
    implements ToolboxVeraCryptUnlockedSession {
  @override
  bool get isClosed => false;
}

ToolboxVeraCryptWorkspaceManifest _workspaceManifest() {
  return const ToolboxVeraCryptWorkspaceManifest(
    workspaceId: 'abcdefghijklmnopqrstuv',
    generation: 1,
    stageFileName: 'note.txt',
    displayName: 'note.txt',
    mimeType: 'text/plain',
    pathSegments: <String>[],
    directoryCluster: 0,
    shortEntryOffset: 32,
    slotOffsets: <int>[32],
    entryAttributes: 0x20,
    entryFirstCluster: 2,
    baselineSize: 4,
    baselineSha256:
        '0000000000000000000000000000000000000000000000000000000000000000',
    containerSize: 1024,
    containerModifiedMicrosUtc: 1,
    containerHeaderFingerprint:
        '1111111111111111111111111111111111111111111111111111111111111111',
    headerWindowKind: ToolboxVeraCryptHeaderWindowKind.primary,
    volumeTarget: ToolboxVeraCryptVolumeTarget.normal,
    createdMicrosUtc: 1,
    updatedMicrosUtc: 1,
    expiresMicrosUtc: 2,
    status: ToolboxVeraCryptWorkspaceStatus.ready,
    providerEnabled: true,
  );
}
