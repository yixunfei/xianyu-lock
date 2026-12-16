import 'package:cipher_vault_toolbox/src/ui/shared/crypto_tool_widgets.dart';
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  for (final title in <String>['Encryption options', '加密设置']) {
    for (final scale in <double>[1, 2]) {
      testWidgets('title $title wraps while resizing at text scale $scale', (
        tester,
      ) async {
        tester.view.physicalSize = const Size(600, 900);
        tester.view.devicePixelRatio = 1;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);
        await _pumpTitle(tester, title: title, scale: scale);

        for (final width in <double>[600, 240, 80, 34, 28, 21, 20, 600]) {
          tester.view.physicalSize = Size(width, 900);
          await tester.pumpAndSettle();
          expect(tester.takeException(), isNull, reason: 'Width: $width');

          final paragraph = tester.renderObject<RenderParagraph>(
            find.text(title),
          );
          expect(paragraph.size.width, greaterThan(0));
          expect(paragraph.didExceedMaxLines, isFalse);
          final help = tester.getRect(find.byType(CryptoInfoButton));
          expect(help.left, greaterThanOrEqualTo(0));
          expect(help.right, lessThanOrEqualTo(width));
        }
      });
    }
  }
}

Future<void> _pumpTitle(
  WidgetTester tester, {
  required String title,
  required double scale,
}) async {
  await tester.pumpWidget(
    MaterialApp(
      theme: ThemeData(platform: TargetPlatform.windows),
      builder: (context, child) => MediaQuery(
        data: MediaQuery.of(context)
            .copyWith(textScaler: TextScaler.linear(scale)),
        child: child!,
      ),
      home: Scaffold(
        body: SingleChildScrollView(
          child: CryptoInfoTitle(title: title, description: 'Security details'),
        ),
      ),
    ),
  );
}
