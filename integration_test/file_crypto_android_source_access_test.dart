import 'dart:async';
import 'dart:io';
import 'dart:ui';

import 'package:cipher_vault_toolbox/src/core/io/document_source_failure.dart';
import 'package:cipher_vault_toolbox/src/features/file_crypto/infrastructure/file_crypto_temp_files.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/features/file_crypto/file_crypto_android_content_uri.dart';
import 'package:cipher_vault_toolbox/src/ui/features/file_crypto/file_crypto_android_document_picker.dart';
import 'package:cipher_vault_toolbox/src/ui/features/file_crypto/file_crypto_page_base.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_file_crypto.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_picker/crypto_picker_platform_policy.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

const _fixtureName = 'cvt-file-crypto-source-smoke.txt';
const _fixtureBytes = [67, 86, 84, 10];

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets(
    'Android SAF grants and reads the selected file for File Crypto',
    (tester) async {
      final host = _SourcePickerHost();
      WidgetsBinding.instance.addObserver(host);
      try {
        await AppI18nCatalog.loadFromAssets();
        final page = buildFileCryptoToolPage();
        await tester.pumpWidget(MaterialApp(home: page));
        await tester.pumpAndSettle();
        await _pumpUntil(tester, () => host.coordinator.hostReady);
        await _verifyReadWithoutGrant();
        await _verifyPageSelection(tester, page);
        await _verifyAliasReceipt(host.coordinator);
      } finally {
        host.coordinator.dispose();
        WidgetsBinding.instance.removeObserver(host);
        await tester.pumpWidget(const SizedBox());
      }
    },
    skip: !Platform.isAndroid,
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

Future<void> _verifyReadWithoutGrant() async {
  final ungrantedUri = Uri(
    scheme: 'content',
    host: 'com.android.externalstorage.documents',
    pathSegments: ['document', 'primary:Download/$_fixtureName'],
  );
  await expectLater(
    FileCryptoAndroidContentUriMaterializer().materialize(
      uri: ungrantedUri.toString(),
      declaredBytes: _fixtureBytes.length,
      maximumBytes: 1024,
      isCancelled: () => false,
      whenCancelled: Completer<void>().future,
    ),
    throwsA(same(DocumentSourceFailure.documentAccessDenied)),
  );
}

Future<void> _verifyPageSelection(WidgetTester tester, Widget page) async {
  final button = find.byKey(const ValueKey('file_crypto_pick_source_button'));
  await tester.ensureVisible(button);
  await tester.pumpAndSettle();
  await tester.tap(button);
  final pageState = tester.state<FileCryptoPageStateBase>(find.byWidget(page));
  await _pumpUntil(
    tester,
    () => pageState.fileCryptoSourceName == _fixtureName,
  );
  expect(find.textContaining(_fixtureName), findsWidgets);
  expect(pageState.fileCryptoSourceOwnsTemporaryPath, isTrue);
  final source = File(pageState.fileCryptoSourcePath!);
  expect(await source.readAsBytes(), _fixtureBytes);
  final sourceLeaf = source.uri.pathSegments.last;
  final localDescriptors = Directory('/proc/self/fd')
      .listSync(followLinks: false)
      .whereType<Link>();
  expect(
    localDescriptors.where((descriptor) {
      try {
        return descriptor.targetSync().endsWith('/$sourceLeaf');
      } on FileSystemException {
        // Flutter may close unrelated descriptors while we enumerate them.
        return false;
      }
    }),
    isEmpty,
  );
}

Future<void> _verifyAliasReceipt(
  ToolboxPickerInteractionCoordinator coordinator,
) async {
  final interaction = coordinator.begin(purpose: 'file-crypto-cache-alias');
  final document = await FileCryptoAndroidDocumentPicker().pick(
    allowedExtensions: const ['txt'],
    isCancelled: () => interaction.isCancelled,
    whenCancelled: interaction.whenCancelled,
  );
  expect(document?.name, _fixtureName);
  expect(coordinator.markPickerReturned(interaction), isTrue);
  expect(await coordinator.waitUntilAdoptable(interaction), isTrue);
  expect(coordinator.beginProviderMaterialization(interaction), isTrue);

  final lease = await fileCryptoTempSession();
  final canonicalPath = await lease.newOpaqueTarget();
  final aliasPath = canonicalPath.startsWith('/data/data/')
      ? canonicalPath.replaceFirst('/data/data/', '/data/user/0/')
      : canonicalPath.replaceFirst('/data/user/0/', '/data/data/');
  expect(aliasPath, isNot(canonicalPath));
  try {
    final result =
        await const MethodChannel(fileCryptoAndroidContentUriChannelName)
            .invokeMapMethod<String, Object?>('materialize', {
              'protocolVersion': 1,
              'requestId': 2000000000,
              'uri': document!.uri,
              'targetPath': aliasPath,
              'maxBytes': 1024,
              'expectedBytes': _fixtureBytes.length,
            });
    expect(result?['status'], 'selected');
    expect(result?['path'], aliasPath);
    expect(await File(canonicalPath).readAsBytes(), _fixtureBytes);
    expect(coordinator.complete(interaction), isTrue);
  } finally {
    await lease.deleteOwnedFile(canonicalPath);
  }
  expect(coordinator.active, isNull);
}

Future<void> _pumpUntil(WidgetTester tester, bool Function() ready) async {
  final stopwatch = Stopwatch()..start();
  while (!ready() && stopwatch.elapsed < const Duration(seconds: 30)) {
    await tester.pump(const Duration(milliseconds: 50));
    await Future<void>.delayed(const Duration(milliseconds: 50));
  }
  expect(ready(), isTrue);
}

class _SourcePickerHost with WidgetsBindingObserver {
  final coordinator = createCryptoPickerInteractionCoordinator();

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    coordinator.updateLifecycle(
      ToolboxPickerHostLifecycle.values.byName(state.name),
    );
  }

  @override
  void didChangeViewFocus(ViewFocusEvent event) {
    coordinator.updateViewFocused(event.state == ViewFocusState.focused);
  }
}
