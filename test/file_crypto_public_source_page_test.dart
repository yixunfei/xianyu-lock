import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/file_crypto/infrastructure/file_crypto_temp_files.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/public_space.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_file_crypto.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

late Directory _sandbox;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);

  setUp(() async {
    _sandbox = await Directory.systemTemp.createTemp(
      'cvt_file_crypto_public_page_',
    );
    final sessionRoot = await Directory(path.join(_sandbox.path, 'sessions'))
        .create();
    await configureFileCryptoTempSessionForTesting(
      temporaryDirectoryProvider: () async => sessionRoot,
    );
  });

  tearDown(() async {
    await configureFileCryptoTempSessionForTesting();
    if (await _sandbox.exists()) {
      await _sandbox.delete(recursive: true);
    }
  });
  _registerMainPart1();
  _registerMainPart2();
  _registerMainPart3();
}

Future<void> _pumpPage(
  WidgetTester tester, {
  required _PageDownloadGateway gateway,
}) async {
  tester.view.physicalSize = const Size(390, 844);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.runAsync(() => fileCryptoTempSession());
  await tester.pumpWidget(
    MaterialApp(
      locale: const Locale('en'),
      home: buildFileCryptoToolPageForTesting(
        publicDownloadService: ToolboxPublicSpaceDownloadService(
          registry: ToolboxPublicShareService.registry,
          gateway: gateway,
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _selectDecryptMode(WidgetTester tester) async {
  await tester.tap(find.widgetWithText(ChoiceChip, 'Decrypt'));
  await tester.pumpAndSettle();
  final field = find.byKey(
    const ValueKey<String>('file_crypto_public_source_url_field'),
  );
  await tester.ensureVisible(field);
}

Future<File> _createEnvelope(String name) async {
  final file = File(path.join(_sandbox.path, name));
  final bytes = Uint8List.fromList(<int>[...utf8.encode('CVFILE01'), 1, 1]);
  await file.writeAsBytes(bytes, flush: true);
  return file;
}

Future<int> _sessionPayloadCount() async {
  final lease = await fileCryptoTempSession();
  final entries = await lease.directory
      .list(followLinks: false)
      .where((entity) => path.basename(entity.path) != '.lease')
      .toList();
  return entries.length;
}

Future<void> _pumpUntil(WidgetTester tester, bool Function() condition) async {
  for (var frame = 0; frame < 240; frame += 1) {
    await tester.pump(const Duration(milliseconds: 5));
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 1)),
    );
    if (condition()) {
      return;
    }
  }
  expect(condition(), isTrue);
}

final class _PageDownloadGateway implements ToolboxPublicSpaceDownloadGateway {
  _PageDownloadGateway({this.source, this.waitForCancellation = false});

  final File? source;
  final bool waitForCancellation;
  final Completer<void> _cancellationObserved = Completer<void>();
  var downloadCalls = 0;
  var discardCalls = 0;
  var _sourceCleaned = false;

  Future<void> get cancellationObserved => _cancellationObserved.future;

  String get sha256 {
    final file = source;
    if (file == null) {
      return '';
    }
    return _digestFor(file);
  }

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
    final file = source;
    if (file == null) {
      throw StateError('test source is missing');
    }
    downloadCalls += 1;
    final size = await file.length();
    onProgress?.call(
      ToolboxPublicSpaceDownloadProgress(
        receivedBytes: waitForCancellation ? 0 : size,
        totalBytes: size,
      ),
    );
    if (waitForCancellation) {
      final cancelled = Completer<ToolboxPublicSpaceDownloadResult>();
      final removeListener = cancellationToken.listen(() {
        if (!_cancellationObserved.isCompleted) {
          _cancellationObserved.complete();
        }
        unawaited(_deleteSource());
        if (!cancelled.isCompleted) {
          cancelled.completeError(const ToolboxPublicShareCancelledException());
        }
      });
      try {
        return await cancelled.future;
      } finally {
        removeListener();
      }
    }
    cancellationToken.throwIfCancelled();
    return ToolboxPublicSpaceDownloadResult(
      connectorId: resolved.target.connectorId,
      fileName: 'remote.vsc',
      path: file.absolute.path,
      sizeBytes: size,
      sha256: _digestFor(file),
    );
  }

  @override
  Future<ToolboxPublicSpaceExportResult> export({
    required ToolboxPublicSpaceDownloadResult download,
    required String? selectedPath,
    required ToolboxPublicShareCancellationToken cancellationToken,
  }) => Future<ToolboxPublicSpaceExportResult>.error(
    StateError('export is not used by file crypto'),
  );

  @override
  Future<void> discard(ToolboxPublicSpaceDownloadResult download) async {
    discardCalls += 1;
    await _deleteSource();
  }

  Future<void> _deleteSource() async {
    if (_sourceCleaned) {
      return;
    }
    _sourceCleaned = true;
    final file = source;
    if (file != null && await file.exists()) {
      await file.delete();
    }
  }
}

String _digestFor(File file) {
  return crypto.sha256.convert(file.readAsBytesSync()).toString();
}

void _registerMainPart1() {
  testWidgets('decrypt mode exposes public-space URL and SHA-256 inputs', (
    tester,
  ) async {
    await _pumpPage(tester, gateway: _PageDownloadGateway());

    expect(
      find.byKey(const ValueKey<String>('file_crypto_public_source_url_field')),
      findsNothing,
    );
    await tester.tap(find.widgetWithText(ChoiceChip, 'Decrypt'));
    await tester.pumpAndSettle();

    expect(
      find.byKey(const ValueKey<String>('file_crypto_public_source_url_field')),
      findsOneWidget,
    );
    expect(
      find.byKey(
        const ValueKey<String>('file_crypto_public_source_sha256_field'),
      ),
      findsOneWidget,
    );
    expect(
      find.byKey(
        const ValueKey<String>('file_crypto_load_public_source_button'),
      ),
      findsOneWidget,
    );
  });
}

void _registerMainPart2() {
  testWidgets(
    'malformed SHA-256 never opens a network confirmation or truncates a paste',
    (tester) async {
      final gateway = _PageDownloadGateway();
      await _pumpPage(tester, gateway: gateway);
      await _selectDecryptMode(tester);
      await tester.enterText(
        find.byKey(const ValueKey('file_crypto_public_source_url_field')),
        'https://uguu.se/remote.vsc',
      );
      final hash = find.byKey(
        const ValueKey('file_crypto_public_source_sha256_field'),
      );
      final action = find.byKey(
        const ValueKey('file_crypto_load_public_source_button'),
      );
      for (final invalid in ['f' * 65, 'a' * 63, 'z' * 64]) {
        await tester.enterText(hash, invalid);
        expect(tester.widget<TextField>(hash).controller!.text, invalid);
        await tester.ensureVisible(action);
        await tester.pumpAndSettle();
        await tester.tap(action);
        await tester.pumpAndSettle();
        expect(find.byType(AlertDialog), findsNothing);
        expect(find.textContaining('64 hexadecimal digits'), findsWidgets);
        expect(gateway.downloadCalls, 0);
      }
    },
  );
  testWidgets('confirmed public download is adopted as the decrypt source', (
    tester,
  ) async {
    final source = await tester.runAsync(() => _createEnvelope('remote.vsc'));
    final gateway = _PageDownloadGateway(source: source);
    await _pumpPage(tester, gateway: gateway);
    await _selectDecryptMode(tester);

    await tester.enterText(
      find.byKey(const ValueKey<String>('file_crypto_public_source_url_field')),
      'https://uguu.se/remote.vsc',
    );
    await tester.enterText(
      find.byKey(
        const ValueKey<String>('file_crypto_public_source_sha256_field'),
      ),
      gateway.sha256,
    );
    await tester.tap(
      find.byKey(
        const ValueKey<String>('file_crypto_load_public_source_button'),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Confirm untrusted download'), findsOneWidget);
    await tester.tap(find.text('Confirm download'));
    await _pumpUntil(
      tester,
      () => find
          .textContaining('Loaded remote.vsc from public space.')
          .evaluate()
          .isNotEmpty,
    );

    expect(gateway.downloadCalls, 1);
    expect(gateway.discardCalls, 1);
    expect(
      tester
          .widget<TextField>(
            find.byKey(
              const ValueKey<String>('file_crypto_public_source_url_field'),
            ),
          )
          .controller
          ?.text,
      isEmpty,
    );
    expect(find.textContaining('remote.vsc'), findsWidgets);
    expect(
      find.byKey(
        const ValueKey<String>('file_crypto_cancel_public_source_button'),
      ),
      findsNothing,
    );
    expect(await tester.runAsync(_sessionPayloadCount), 1);
    expect(tester.takeException(), isNull);
  });
}

void _registerMainPart3() {
  testWidgets(
    'cancelling a public download restores idle state and cleans up',
    (tester) async {
      final source = await tester.runAsync(
        () => _createEnvelope('cancelled.vsc'),
      );
      final gateway = _PageDownloadGateway(
        source: source,
        waitForCancellation: true,
      );
      await _pumpPage(tester, gateway: gateway);
      await _selectDecryptMode(tester);
      await tester.enterText(
        find.byKey(
          const ValueKey<String>('file_crypto_public_source_url_field'),
        ),
        'https://uguu.se/cancelled.vsc',
      );
      await tester.tap(
        find.byKey(
          const ValueKey<String>('file_crypto_load_public_source_button'),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Confirm download'));
      await _pumpUntil(
        tester,
        () => find
            .byKey(
              const ValueKey<String>('file_crypto_cancel_public_source_button'),
            )
            .evaluate()
            .isNotEmpty,
      );

      await tester.tap(
        find.byKey(
          const ValueKey<String>('file_crypto_cancel_public_source_button'),
        ),
      );
      await gateway.cancellationObserved;
      await _pumpUntil(
        tester,
        () => find
            .byKey(
              const ValueKey<String>('file_crypto_cancel_public_source_button'),
            )
            .evaluate()
            .isEmpty,
      );

      expect(gateway.downloadCalls, 1);
      expect(gateway.discardCalls, 0);
      expect(
        find.textContaining('Establishing a restricted connection'),
        findsNothing,
      );
      expect(find.text('No source file selected.'), findsWidgets);
      expect(await tester.runAsync(_sessionPayloadCount), 0);
      expect(tester.takeException(), isNull);
    },
  );
}
