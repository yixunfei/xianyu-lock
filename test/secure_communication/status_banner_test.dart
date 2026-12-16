import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_status_banner.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('busy state exposes a live progress message', (tester) async {
    await tester.pumpWidget(
      _app(const SecureCommunicationStatusBanner(busy: true)),
    );

    expect(
      find.byKey(const ValueKey('secure_communication_operation_status')),
      findsOneWidget,
    );
    expect(find.byType(CircularProgressIndicator), findsOneWidget);
    expect(
      find.textContaining('Running a secure communication operation'),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('success and error states use distinct semantic icons', (
    tester,
  ) async {
    await tester.pumpWidget(
      _app(
        const SecureCommunicationStatusBanner(
          busy: false,
          message: 'Local operation completed',
          kind: SecureCommunicationOperationStatusKind.success,
        ),
      ),
    );
    expect(find.byIcon(Icons.check_circle_outline), findsOneWidget);
    expect(find.byType(CircularProgressIndicator), findsNothing);

    await tester.pumpWidget(
      _app(
        const SecureCommunicationStatusBanner(
          busy: false,
          message: 'Recovery required',
          kind: SecureCommunicationOperationStatusKind.error,
        ),
      ),
    );
    expect(find.byIcon(Icons.error_outline), findsOneWidget);
    expect(find.text('Recovery required'), findsOneWidget);
  });

  testWidgets('long status remains inside a narrow viewport', (tester) async {
    tester.view.physicalSize = const Size(320, 240);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(
      _app(
        const SecureCommunicationStatusBanner(
          busy: false,
          message: 'Operation timed out; recover the original command. No resend started',
          kind: SecureCommunicationOperationStatusKind.error,
        ),
      ),
    );
    expect(tester.takeException(), isNull);
    final rect = tester.getRect(
      find.byKey(const ValueKey('secure_communication_operation_status')),
    );
    expect(rect.left, greaterThanOrEqualTo(0));
    expect(rect.right, lessThanOrEqualTo(320));
  });
}

Widget _app(Widget child) => MaterialApp(
  home: Scaffold(
    body: Padding(padding: const EdgeInsets.all(8), child: child),
  ),
);
