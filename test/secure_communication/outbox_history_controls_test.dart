import 'dart:async';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/outbox_history.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_outbox_history.dart';

import 'outbox_history_support.dart';

void main() {
  testWidgets(
    'history loading, retry and empty states are selectable only after success',
    (tester) async {
      final pending = Completer<SecureCommunicationOutboxPage>();
      var calls = 0;
      await _mount(tester, (before) {
        calls++;
        return calls == 1 ? pending.future : Future.value(_page([]));
      });
      expect(find.byType(CircularProgressIndicator), findsOneWidget);
      expect(tester.widget<IconButton>(_icon('Refresh')).onPressed, isNull);
      pending.completeError(StateError('Unavailable'));
      await tester.pumpAndSettle();
      expect(find.text('History unavailable'), findsOneWidget);
      await tester.tap(find.text('Retry'));
      await tester.pumpAndSettle();
      expect(find.text('No outbox records'), findsOneWidget);
      expect(calls, 2);
      expect(
        tester.widget<IconButton>(_icon('Older records')).onPressed,
        isNull,
      );
    },
  );

  testWidgets(
    'history navigation uses bounded cursors and refresh returns to newest',
    (tester) async {
      final cursors = <int>[];
      await _mount(tester, (before) async {
        cursors.add(before);
        return before == 0
            ? _page([
                for (var i = 32; i > 0; i--) historyEntry(sequence: i),
              ], next: 1)
            : _page([historyEntry()]);
      });
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Older records'));
      await tester.pumpAndSettle();
      expect(find.text('Message  #0'), findsOneWidget);
      await tester.tap(find.byTooltip('Newer records'));
      await tester.pumpAndSettle();
      expect(find.text('Message  #32'), findsOneWidget);
      await tester.tap(find.byTooltip('Refresh'));
      await tester.pumpAndSettle();
      expect(cursors, [0, 1, 0, 0]);
    },
  );

  testWidgets(
    'late history response after dialog close cannot reopen or select',
    (tester) async {
      final pending = Completer<SecureCommunicationOutboxPage>();
      await _mount(tester, (_) => pending.future);
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
      pending.complete(_page([historyEntry()]));
      await tester.pumpAndSettle();
      expect(find.byType(SecureCommunicationOutboxHistoryDialog), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );

  for (final width in [360, 1100]) {
    for (final chinese in [false, true]) {
      _visualCase(width, chinese);
    }
  }
}

Finder _icon(String tooltip) => find.byWidgetPredicate(
  (widget) => widget is IconButton && widget.tooltip == tooltip,
);

SecureCommunicationOutboxPage _page(
  List<Map<String, Object?>> entries, {
  int? next,
}) => SecureCommunicationOutboxPage.decode(
  historyBytes(entries, nextBefore: next),
);

Future<void> _mount(
  WidgetTester tester,
  Future<SecureCommunicationOutboxPage> Function(int) load, {
  bool chinese = false,
  GlobalKey? boundary,
}) async {
  await tester.pumpWidget(
    RepaintBoundary(
      key: boundary,
      child: MaterialApp(
        debugShowCheckedModeBanner: false,
        locale: Locale(chinese ? 'zh' : 'en'),
        supportedLocales: const [Locale('zh'), Locale('en')],
        localizationsDelegates: GlobalMaterialLocalizations.delegates,
        theme: ThemeData(
          fontFamily: chinese ? 'OutboxReviewZh' : 'OutboxReviewEn',
        ),
        home: Scaffold(
          body: Builder(
            builder: (context) => TextButton(
              onPressed: () => showDialog<SecureCommunicationOutboxEntry>(
                context: context,
                builder: (_) =>
                    SecureCommunicationOutboxHistoryDialog(load: load),
              ),
              child: const Text('Open'),
            ),
          ),
        ),
      ),
    ),
  );
  await tester.tap(find.text('Open'));
  await tester.pump();
}

void _visualCase(int width, bool chinese) {
  testWidgets('history readable and selectable at $width chinese=$chinese', (
    tester,
  ) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = Size(width.toDouble(), 800);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await _fonts(tester, chinese);
    final boundary = GlobalKey();
    await _mount(
      tester,
      (_) async => _page([
        historyEntry(sequence: 4, operation: 3),
        historyEntry(sequence: 3, operation: 8),
        historyEntry(sequence: 2, operation: 7),
        historyEntry(sequence: 1, operation: 5),
        historyEntry(operation: 2),
      ]),
      chinese: chinese,
      boundary: boundary,
    );
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    await _screenshot(tester, boundary, width, chinese);
    await tester.tap(
      find.text(chinese ? '会话确认  #4' : 'Bootstrap acknowledgement  #4'),
    );
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

Future<void> _fonts(WidgetTester tester, bool chinese) async {
  const output = String.fromEnvironment('OUTBOX_VISUAL_DIR');
  if (output.isEmpty || !Platform.isWindows) return;
  await tester.runAsync(() async {
    final font = FontLoader(chinese ? 'OutboxReviewZh' : 'OutboxReviewEn')
      ..addFont(
        File(
          chinese
              ? 'C:/Windows/Fonts/msyh.ttc'
              : 'C:/Windows/Fonts/segoeui.ttf',
        ).readAsBytes().then((bytes) => bytes.buffer.asByteData()),
      );
    await font.load();
    final icons = FontLoader('MaterialIcons')
      ..addFont(rootBundle.load('fonts/MaterialIcons-Regular.otf'));
    await icons.load();
  });
}

Future<void> _screenshot(
  WidgetTester tester,
  GlobalKey key,
  int width,
  bool chinese,
) async {
  const output = String.fromEnvironment('OUTBOX_VISUAL_DIR');
  if (output.isEmpty) return;
  await tester.runAsync(() async {
    final boundary =
        key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    final image = await boundary.toImage();
    try {
      final bytes = await image.toByteData(format: ui.ImageByteFormat.png);
      await File('$output/history_${width}_${chinese ? 'zh' : 'en'}.png')
          .writeAsBytes(bytes!.buffer.asUint8List());
    } finally {
      image.dispose();
    }
  });
}
