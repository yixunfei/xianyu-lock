import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/app/cipher_vault_settings_controller.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/public_space.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_repository.dart';
import 'package:cipher_vault_toolbox/src/ui/features/crypto_security_hub/hub_sections.dart';
import 'package:cipher_vault_toolbox/src/ui/features/public_space/public_space_page.dart';
import 'package:cipher_vault_toolbox/src/ui/features/public_space/public_space_upload_source_models.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_hub.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_public_space.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);

  testWidgets(
    'tool search ignores collapsed groups and forgets the query on exit',
    (tester) async {
      final settings = CipherVaultSettingsController(
        settingsStore: _HubSettings(),
      );
      addTearDown(settings.dispose);
      await settings.setHubSectionCollapsed('secrets', true);
      await tester.pumpWidget(
        CipherVaultSettingsScope(
          controller: settings,
          child: const MaterialApp(
            locale: Locale('en'),
            home: CryptoSecurityHubPage(),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('hub_search_tools')));
      await tester.pumpAndSettle();
      final search = find.byKey(const ValueKey('tool_search_field'));
      await tester.enterText(search, '2fa');
      await tester.pumpAndSettle();
      expect(find.byType(CryptoSecurityModuleCard), findsOneWidget);
      expect(
        tester
            .widget<CryptoSecurityModuleCard>(
              find.byType(CryptoSecurityModuleCard),
            )
            .module
            .id,
        'otp',
      );
      await tester.pageBack();
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('hub_search_tools')));
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<EditableText>(
              find.descendant(of: search, matching: find.byType(EditableText)),
            )
            .controller
            .text,
        isEmpty,
      );
    },
  );
  _registerHubEntryTest();
  _registerArbitraryUrlTest();
  _registerFilebinNoticeTest();
  _registerDownloadWorkflowTest();
  _registerDownloadSettlementTests();
  _registerUploadCancellationTest();
  _registerUploadWorkflowTest();
  _registerDetailedUploadErrorTest();
  _registerDetailedDownloadErrorTest();
}

final class _HubSettings implements CipherVaultSettingsRepository {
  @override
  Future<Map<String, Object?>?> read() async => null;

  @override
  Future<void> write(Map<String, Object?> payload) async {}
}

void _registerHubEntryTest() {
  testWidgets('hub exposes a standalone public-space module', (tester) async {
    final settings = CipherVaultSettingsController();
    addTearDown(settings.dispose);
    await tester.pumpWidget(
      CipherVaultSettingsScope(
        controller: settings,
        child: const MaterialApp(
          locale: Locale('en'),
          home: CryptoSecurityHubPage(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Public space'), findsWidgets);
    await tester.ensureVisible(find.text('Public space').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Public space').last);
    await tester.pumpAndSettle();
    expect(
      find.byKey(const ValueKey<String>('public_space_mode_tabs')),
      findsOneWidget,
    );
  });
}

void _registerArbitraryUrlTest() {
  testWidgets('download view rejects arbitrary HTTPS before the gateway', (
    tester,
  ) async {
    final gateway = _PageDownloadGateway();
    await _pumpPage(tester, gateway: gateway);

    await tester.tap(find.text('Download'));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('arbitrary HTTPS URLs are rejected'),
      findsOneWidget,
    );

    await tester.enterText(
      find.byKey(const ValueKey<String>('public_space_download_url')),
      'https://example.com/file.bin',
    );
    await _tapVisible(
      tester,
      find.byKey(const ValueKey<String>('public_space_download_button')),
    );
    await tester.pump();

    expect(gateway.downloadCalls, 0);
    expect(
      find.textContaining('not handled by a configured connector'),
      findsOneWidget,
    );
  });
}

void _registerFilebinNoticeTest() {
  testWidgets('Filebin selection shows expiry and burn-after-reading warning', (
    tester,
  ) async {
    await _pumpPage(tester, gateway: _PageDownloadGateway());
    await tester.tap(find.text('Download'));
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byKey(const ValueKey<String>('public_space_download_url')),
      'https://filebin.net/test-bin/file.bin',
    );
    await tester.pump();

    expect(find.text('Filebin'), findsOneWidget);
    expect(
      find.textContaining('It is not true burn-after-reading'),
      findsOneWidget,
    );
    expect(
      find.textContaining('cookie and multiple HTTPS redirects'),
      findsOneWidget,
    );
  });
}

void _registerDownloadWorkflowTest() {
  testWidgets('recognized download is confirmed, verified, and exported', (
    tester,
  ) async {
    final gateway = _PageDownloadGateway();
    await _pumpPage(tester, gateway: gateway);
    await tester.tap(find.text('Download'));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const ValueKey<String>('public_space_download_url')),
      'https://uguu.se/file.bin',
    );
    await tester.enterText(
      find.byKey(const ValueKey<String>('public_space_expected_sha256')),
      'a' * 64,
    );
    await _tapVisible(
      tester,
      find.byKey(const ValueKey<String>('public_space_download_button')),
    );
    await tester.pumpAndSettle();

    expect(find.text('Confirm untrusted download'), findsOneWidget);
    await tester.tap(find.text('Confirm download'));
    await tester.pumpAndSettle();

    expect(gateway.downloadCalls, 1);
    expect(gateway.exportCalls, 1);
    expect(gateway.expectedSha256, 'a' * 64);
    expect(find.text('Saved file.bin safely'), findsOneWidget);
    expect(find.textContaining('b' * 64), findsOneWidget);
    await tester.enterText(
      find.byKey(const ValueKey('public_space_expected_sha256')),
      'a' * 65,
    );
    await tester.pumpAndSettle();
    expect(find.textContaining('b' * 64), findsNothing);
    expect(find.text('Saved file.bin safely'), findsNothing);
    await _tapVisible(
      tester,
      find.byKey(const ValueKey('public_space_download_button')),
    );
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(gateway.downloadCalls, 1);
  });
}

void _registerDownloadSettlementTests() {
  for (final outcome in ['committed', 'cancelled', 'unknown', 'background']) {
    testWidgets('download settles $outcome after cancellation', (tester) async {
      final export = Completer<ToolboxPublicSpaceExportResult>();
      final gateway = _PageDownloadGateway(exportResult: export.future);
      await _pumpPage(tester, gateway: gateway);
      await tester.tap(find.text('Download'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('public_space_download_url')),
        'https://uguu.se/file.bin',
      );
      // Provider details expand above the button when the URL is recognized.
      await tester.pumpAndSettle();
      await _tapVisible(
        tester,
        find.byKey(const ValueKey('public_space_download_button')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Confirm download'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));
      expect(gateway.exportCalls, 1);
      if (outcome == 'background') {
        for (final state in const [
          AppLifecycleState.inactive,
          AppLifecycleState.hidden,
          AppLifecycleState.paused,
          AppLifecycleState.hidden,
          AppLifecycleState.inactive,
          AppLifecycleState.resumed,
        ]) {
          tester.binding.handleAppLifecycleStateChanged(state);
        }
      } else {
        final cancel = find.byTooltip('Cancel');
        await tester.ensureVisible(cancel);
        await tester.pump();
        await tester.tap(cancel);
      }
      expect(gateway.exportToken!.isCancelled, isTrue);
      if (outcome == 'cancelled') {
        export.completeError(const ToolboxPublicShareCancelledException());
      } else if (outcome == 'unknown') {
        export.completeError(StateError('unknown commit'));
      } else {
        export.complete(
          const ToolboxPublicSpaceExportResult(displayedName: 'saved.bin'),
        );
      }
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Establishing a restricted connection'),
        findsNothing,
      );
      expect(
        find.text('Saved saved.bin safely'),
        outcome == 'committed' ? findsOneWidget : findsNothing,
      );
      expect(
        find.textContaining('b' * 64),
        outcome == 'committed' ? findsOneWidget : findsNothing,
      );
      expect(
        find.text('Operation cancelled'),
        outcome == 'cancelled' ? findsOneWidget : findsNothing,
      );
      expect(
        find.textContaining('The export commit could not be confirmed'),
        outcome == 'unknown' ? findsOneWidget : findsNothing,
      );
    });
  }
}

void _registerUploadCancellationTest() {
  testWidgets('late receipt after cancellation is never offered for sharing', (
    tester,
  ) async {
    final response = Completer<ToolboxPublicShareResult>();
    late ToolboxPublicShareProviderId selected;
    await _pumpPage(
      tester,
      gateway: _PageDownloadGateway(),
      filePicker: () async => PlatformFile(name: 'picked.bin', size: 3),
      uploadSourceFactory: (_) async => const _MemoryUploadSource(),
      uploadAction:
          ({required provider, required payload, cancellationToken}) async {
            selected = provider;
            return response.future;
          },
    );
    await tester.tap(
      find.byKey(const ValueKey('public_space_pick_upload_file')),
    );
    await tester.pumpAndSettle();
    await _tapVisible(tester, find.text('Upload and get link'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Confirm upload'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    final cancel = find.text('Cancel');
    await tester.ensureVisible(cancel);
    await tester.pump();
    await tester.tap(cancel);
    await tester.pump();
    response.complete(
      ToolboxPublicShareResult(
        provider: selected,
        url: Uri.parse('https://uguu.se/late.bin'),
        name: 'late.bin',
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('https://uguu.se/late.bin'), findsNothing);
    expect(find.textContaining('may have received data'), findsOneWidget);
  });
}

void _registerUploadWorkflowTest() {
  testWidgets('standalone upload picks a file and reuses public connectors', (
    tester,
  ) async {
    String? uploadedName;
    int? uploadedSize;

    await _pumpPage(
      tester,
      gateway: _PageDownloadGateway(),
      filePicker: () async => PlatformFile(name: 'picked.bin', size: 3),
      uploadSourceFactory: (_) async => const _MemoryUploadSource(),
      uploadAction:
          ({required provider, required payload, cancellationToken}) async {
            uploadedName = payload.fileName;
            uploadedSize = payload.sizeBytes;
            return ToolboxPublicShareResult(
              provider: provider,
              url: Uri.parse('https://uguu.se/public.bin'),
              name: payload.fileName,
              sizeBytes: payload.sizeBytes,
              expiry: '3h',
            );
          },
    );

    await tester.tap(
      find.byKey(const ValueKey<String>('public_space_pick_upload_file')),
    );
    await tester.pumpAndSettle();
    expect(find.text('picked.bin'), findsOneWidget);

    await _tapVisible(tester, find.text('Upload and get link'));
    await tester.pumpAndSettle();
    expect(find.text('Confirm public sharing'), findsOneWidget);
    await tester.tap(find.text('Confirm upload'));
    await tester.pumpAndSettle();

    expect(uploadedName, 'picked.bin');
    expect(uploadedSize, 3);
    expect(find.text('https://uguu.se/public.bin'), findsOneWidget);
    expect(find.byType(SelectableText), findsNothing);
    final dropdown = find.byKey(
      const ValueKey('public_share_provider_dropdown'),
    );
    final selected = tester.state<FormFieldState<ToolboxPublicShareProviderId>>(
      dropdown,
    );
    final provider = selected.value;
    await _tapVisible(tester, dropdown);
    await tester.pumpAndSettle();
    final other = find
        .byWidgetPredicate(
          (w) =>
              w is DropdownMenuItem<ToolboxPublicShareProviderId> &&
              w.value != provider,
        )
        .hitTestable();
    expect(other, findsWidgets);
    await tester.tap(other.last);
    await tester.pumpAndSettle();
    expect(selected.value, isNot(provider));
    expect(find.text('https://uguu.se/public.bin'), findsNothing);
  });
}

void _registerDetailedUploadErrorTest() {
  testWidgets('standalone upload renders sanitized technical details', (
    tester,
  ) async {
    await _pumpPage(
      tester,
      gateway: _PageDownloadGateway(),
      filePicker: () async => PlatformFile(name: 'picked.bin', size: 3),
      uploadSourceFactory: (_) async => const _MemoryUploadSource(),
      uploadAction:
          ({required provider, required payload, cancellationToken}) async {
            throw const ToolboxPublicShareException(
              'Provider TLS handshake failed.',
              kind: ToolboxPublicShareFailureKind.transport,
              technicalDetails:
                  'exception=HandshakeException\n'
                  'Authorization: Bearer upload-secret',
            );
          },
    );

    await tester.tap(
      find.byKey(const ValueKey<String>('public_space_pick_upload_file')),
    );
    await tester.pumpAndSettle();
    await _tapVisible(tester, find.text('Upload and get link'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Confirm upload'));
    await tester.pumpAndSettle();

    final details = tester.widget<SelectableText>(
      find.byKey(const ValueKey<String>('public_space_error_details')),
    );
    expect(details.data, contains('kind=transport'));
    expect(details.data, contains('Provider TLS handshake failed.'));
    expect(details.data, contains('HandshakeException'));
    expect(details.data, isNot(contains('upload-secret')));
  });
}

void _registerDetailedDownloadErrorTest() {
  testWidgets('standalone download renders sanitized technical details', (
    tester,
  ) async {
    final gateway = _PageDownloadGateway(
      downloadError: const ToolboxPublicSpaceDownloadException(
        'The host returned an invalid confirmation.',
        kind: ToolboxPublicSpaceDownloadFailureKind.invalidResponse,
        statusCode: 502,
        technicalDetails:
            'responseBody=upstream failure\nCookie: session=download-secret',
      ),
    );
    await _pumpPage(tester, gateway: gateway);
    await tester.tap(find.text('Download'));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const ValueKey<String>('public_space_download_url')),
      'https://uguu.se/file.bin',
    );
    tester.testTextInput.hide();
    await tester.pumpAndSettle();
    await _tapVisible(
      tester,
      find.byKey(const ValueKey<String>('public_space_download_button')),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Confirm download'));
    await tester.pumpAndSettle();

    final details = tester.widget<SelectableText>(
      find.byKey(const ValueKey<String>('public_space_error_details')),
    );
    expect(details.data, contains('kind=invalidResponse'));
    expect(details.data, contains('httpStatus=502'));
    expect(details.data, contains('upstream failure'));
    expect(details.data, isNot(contains('download-secret')));
  });
}

Future<void> _pumpPage(
  WidgetTester tester, {
  required _PageDownloadGateway gateway,
  ToolboxPublicSpaceUploadAction? uploadAction,
  ToolboxPublicSpaceFilePicker? filePicker,
  ToolboxPublicSpaceUploadSourceFactory? uploadSourceFactory,
}) async {
  tester.view.physicalSize = const Size(390, 844);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(
    MaterialApp(
      locale: const Locale('en'),
      home: buildPublicSpaceToolPage(
        downloadGateway: gateway,
        filePicker: filePicker,
        uploadSourceFactory: uploadSourceFactory,
        uploadAction:
            uploadAction ??
            ({required provider, required payload, cancellationToken}) async =>
                ToolboxPublicShareResult(
                  provider: provider,
                  url: Uri.parse('https://uguu.se/unused.bin'),
                  name: payload.fileName,
                ),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

final class _MemoryUploadSource implements ToolboxPublicSpaceUploadSource {
  const _MemoryUploadSource();

  @override
  String get fileName => 'picked.bin';

  @override
  int get sizeBytes => 3;

  @override
  ToolboxPublicSharePayload createPayload() => ToolboxPublicSharePayload.bytes(
    fileName: fileName,
    sizeBytes: sizeBytes,
    bytes: Uint8List.fromList(<int>[1, 2, 3]),
  );
}

Future<void> _tapVisible(WidgetTester tester, Finder finder) async {
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
  await tester.tap(finder);
}

final class _PageDownloadGateway implements ToolboxPublicSpaceDownloadGateway {
  _PageDownloadGateway({this.downloadError, this.exportResult});

  final Future<ToolboxPublicSpaceExportResult>? exportResult;
  ToolboxPublicShareCancellationToken? exportToken;

  final ToolboxPublicSpaceDownloadException? downloadError;
  var downloadCalls = 0;
  var exportCalls = 0;
  String? expectedSha256;

  @override
  bool get isSupported => true;

  @override
  bool get requiresExplicitSavePath => false;

  @override
  Future<ToolboxPublicSpaceDownloadResult> download({
    required ToolboxPublicSpaceResolvedDownload resolved,
    required String? expectedSha256,
    required ToolboxPublicShareCancellationToken cancellationToken,
    ToolboxPublicSpaceProgressCallback? onProgress,
  }) async {
    downloadCalls += 1;
    if (downloadError case final error?) {
      throw error;
    }
    this.expectedSha256 = expectedSha256;
    onProgress?.call(
      const ToolboxPublicSpaceDownloadProgress(receivedBytes: 4, totalBytes: 4),
    );
    return ToolboxPublicSpaceDownloadResult(
      connectorId: resolved.target.connectorId,
      fileName: 'file.bin',
      path: 'temporary.bin',
      sizeBytes: 4,
      sha256: 'b' * 64,
    );
  }

  @override
  Future<ToolboxPublicSpaceExportResult> export({
    required ToolboxPublicSpaceDownloadResult download,
    required String? selectedPath,
    required ToolboxPublicShareCancellationToken cancellationToken,
  }) async {
    exportCalls += 1;
    exportToken = cancellationToken;
    if (exportResult case final pending?) return pending;
    return const ToolboxPublicSpaceExportResult(displayedName: 'file.bin');
  }

  @override
  Future<void> discard(ToolboxPublicSpaceDownloadResult download) async {}
}
