import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/inbox_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_channel_panel.dart';

import 'channel_session_support.dart';
import 'inbox_support.dart';

void main() {
  for (final width in [360, 1100]) {
    for (final uncertain in [false, true]) {
      for (final chinese in [false, true]) {
        _controlsCase(width, uncertain, chinese);
      }
    }
  }
}

void _controlsCase(int width, bool uncertain, bool chinese) {
  testWidgets(
    'restored inbox uncertain=$uncertain at $width chinese=$chinese gates processing and preserves export',
    (tester) async {
      await _fonts(tester, chinese);
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = Size(width.toDouble(), 900);
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final store = inboxStore();
      final record = SecureCommunicationInboxRecord.pending(
        channelArtifact().encode(),
      );
      await store.write(record);
      if (uncertain) {
        await store.write(
          record.settle(
            SecureCommunicationInboxStatus.processing,
            command: inboxCommand(channelArtifact()),
          ),
        );
      }
      var calls = 0;
      var copies = 0;
      final commands = InboxCommandsFixture(
        onReceive: (_) async => calls++,
        onRecover: (_, command) async {},
      );
      final session = channelSession(inbox: store, inboxCommands: commands);
      addTearDown(session.dispose);
      final boundary = GlobalKey();
      await tester.pumpWidget(
        _surface(boundary, session, chinese, () async {
          expect(session.pendingMailboxRecord!.capsule, record.capsule);
          copies++;
        }),
      );
      await tester.tap(
        find.byKey(const ValueKey('communication_mailbox_restore')),
      );
      await tester.pumpAndSettle();
      expect(calls, 0);
      expect(session.pending, isTrue);
      final receive = find.byKey(
        const ValueKey('communication_mailbox_receive'),
      );
      expect(
        tester.widget<OutlinedButton>(receive).onPressed != null,
        !uncertain,
      );
      expect(
        find.text(
          uncertain
              ? (chinese ? '处理结果未确认' : 'Processing outcome unconfirmed')
              : (chinese
                    ? '本地密文待验证'
                    : 'Local ciphertext awaiting verification'),
        ),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
      await _screenshot(tester, boundary, width, uncertain, chinese);
      await tester.tap(
        find.byKey(const ValueKey('communication_mailbox_export')),
      );
      await tester.pumpAndSettle();
      expect(copies, 1);
      expect((await store.list()).single.active, isTrue);
      if (uncertain) {
        await tester.tap(
          find.byKey(const ValueKey('communication_mailbox_recover_command')),
        );
      } else {
        await tester.tap(receive);
      }
      await tester.pumpAndSettle();
      expect(calls, uncertain ? 0 : 1);
      expect(session.pending, isFalse);
      expect((await store.list()).single.capsule, isNull);
      expect(commands.recovered, uncertain ? 1 : 0);
      await tester.tap(
        find.byKey(const ValueKey('communication_mailbox_archive')),
      );
      await tester.pumpAndSettle();
      expect(await store.list(), isEmpty);
      expect(tester.takeException(), isNull);
    },
  );
}

Widget _surface(
  GlobalKey key,
  SecureCommunicationChannelSession session,
  bool chinese,
  Future<void> Function() export,
) => RepaintBoundary(
  key: key,
  child: MaterialApp(
    debugShowCheckedModeBanner: false,
    locale: Locale(chinese ? 'zh' : 'en'),
    supportedLocales: const [Locale('zh'), Locale('en')],
    localizationsDelegates: GlobalMaterialLocalizations.delegates,
    theme: ThemeData(fontFamily: chinese ? 'InboxReviewZh' : 'InboxReview'),
    home: Scaffold(
      body: SingleChildScrollView(
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: SecureCommunicationChannelPanel(
            session: session,
            enabled: true,
            outgoing: null,
            selectedTransport: channelMailboxSelection.kind,
            run: (action) => action(),
            send: () async {},
            save: () async {},
            importFile: () async {},
            cancel: session.cancel,
            exportPending: export,
          ),
        ),
      ),
    ),
  ),
);

Future<void> _fonts(WidgetTester tester, bool chinese) async {
  const output = String.fromEnvironment('INBOX_VISUAL_DIR');
  if (output.isEmpty || !Platform.isWindows) return;
  await tester.runAsync(() async {
    final text = FontLoader(chinese ? 'InboxReviewZh' : 'InboxReview')
      ..addFont(
        File(
          chinese
              ? 'C:/Windows/Fonts/msyh.ttc'
              : 'C:/Windows/Fonts/segoeui.ttf',
        ).readAsBytes().then((bytes) => bytes.buffer.asByteData()),
      );
    await text.load();
    final icons = FontLoader('MaterialIcons')
      ..addFont(rootBundle.load('fonts/MaterialIcons-Regular.otf'));
    await icons.load();
  });
}

Future<void> _screenshot(
  WidgetTester tester,
  GlobalKey key,
  int width,
  bool uncertain,
  bool chinese,
) async {
  const output = String.fromEnvironment('INBOX_VISUAL_DIR');
  if (output.isEmpty) return;
  await tester.runAsync(() async {
    final boundary =
        key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    final image = await boundary.toImage(pixelRatio: 1);
    try {
      final bytes = await image.toByteData(format: ui.ImageByteFormat.png);
      await Directory(output).create(recursive: true);
      await File(
        '$output/inbox-$width-${uncertain ? 'uncertain' : 'pending'}-${chinese ? 'zh' : 'en'}.png',
      ).writeAsBytes(bytes!.buffer.asUint8List());
    } finally {
      image.dispose();
    }
  });
}
