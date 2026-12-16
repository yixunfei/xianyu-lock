import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_send_history.dart';

import 'channel_session_support.dart';
import 'provider_file_send_support.dart';
import 'send_record_support.dart';

void main() {
  for (final size in [const Size(360, 800), const Size(1100, 800)]) {
    for (final status in SecureCommunicationSendRecordStatus.values) {
      _historyCase(size, status);
    }
  }
}

void _historyCase(Size size, SecureCommunicationSendRecordStatus status) {
  testWidgets(
    'file history $status at ${size.width} keeps retry and copy distinct',
    (tester) async {
      await _fonts(tester);
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = size;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final store = ProviderRecordStore();
      final pending = recordFixture(selection: channelFileSelection);
      await store.write(pending);
      if (status == SecureCommunicationSendRecordStatus.accepted) {
        final bound = pending.bindTransport('file-receipt');
        await store.write(bound);
        await store.write(bound.settle(status, receipt: recordReceipt(bound)));
      } else if (status != SecureCommunicationSendRecordStatus.pending) {
        await store.write(pending.settle(status));
      }
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      var retries = 0;
      var copies = 0;
      final boundary = GlobalKey();
      await tester.pumpWidget(
        RepaintBoundary(
          key: boundary,
          child: MaterialApp(
            debugShowCheckedModeBanner: false,
            theme: ThemeData(fontFamily: 'FileHistoryReview'),
            home: Scaffold(
              body: SecureCommunicationSendHistory(
                session: session,
                enabled: true,
                selection: channelFileSelection,
                run: (action) => action(),
                onAccepted: () => fail('File copy is not a peer receipt'),
                retryFile: (record) async {
                  expect(record.logicalOperationId, pending.logicalOperationId);
                  retries++;
                },
                export: (record) async {
                  expect(record.capsule, pending.capsule);
                  copies++;
                },
              ),
            ),
          ),
        ),
      );
      await tester.tap(
        find.byKey(const ValueKey('communication_send_history')),
      );
      await tester.pumpAndSettle();
      expect(retries, 0);
      expect(copies, 0);
      final retry = find.byKey(const ValueKey('send_record_retry_attempt-1'));
      final copy = find.byKey(const ValueKey('send_record_export_attempt-1'));
      final canRetry = status == SecureCommunicationSendRecordStatus.failed;
      expect(tester.widget<OutlinedButton>(retry).onPressed != null, canRetry);
      expect(tester.widget<OutlinedButton>(copy).onPressed, isNotNull);
      expect(tester.takeException(), isNull);
      if (canRetry) await _screenshot(tester, boundary, size.width.toInt());
      await tester.ensureVisible(canRetry ? retry : copy);
      await tester.tap(canRetry ? retry : copy);
      await tester.pumpAndSettle();
      expect(retries, canRetry ? 1 : 0);
      expect(copies, canRetry ? 0 : 1);
      expect((await store.list()).single.status, status);
      expect(tester.takeException(), isNull);
    },
  );
}

Future<void> _fonts(WidgetTester tester) async {
  const output = String.fromEnvironment('FILE_HISTORY_VISUAL_DIR');
  if (output.isEmpty || !Platform.isWindows) return;
  await tester.runAsync(() async {
    final text = FontLoader('FileHistoryReview')
      ..addFont(
        File('C:/Windows/Fonts/segoeui.ttf')
            .readAsBytes()
            .then((bytes) => bytes.buffer.asByteData()),
      );
    await text.load();
    final icons = FontLoader('MaterialIcons')
      ..addFont(rootBundle.load('fonts/MaterialIcons-Regular.otf'));
    await icons.load();
  });
}

Future<void> _screenshot(WidgetTester tester, GlobalKey key, int width) async {
  const output = String.fromEnvironment('FILE_HISTORY_VISUAL_DIR');
  if (output.isEmpty) return;
  await tester.runAsync(() async {
    final boundary =
        key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    final image = await boundary.toImage(pixelRatio: 1);
    try {
      final bytes = await image.toByteData(format: ui.ImageByteFormat.png);
      await Directory(output).create(recursive: true);
      await File('$output/file-history-$width.png')
          .writeAsBytes(bytes!.buffer.asUint8List());
    } finally {
      image.dispose();
    }
  });
}
