import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_destination.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

export 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_destination.dart';

/// Exercise the same visible navigation available on desktop and mobile.
Future<void> navigateCommunication(
  WidgetTester tester,
  SecureCommunicationDestination destination,
) async {
  final desktop = find.byKey(ValueKey('communication_nav_${destination.name}'));
  if (desktop.evaluate().isNotEmpty) {
    await tester.tap(desktop);
  } else {
    final dropdown = find.byType(
      DropdownButtonFormField<SecureCommunicationDestination>,
    );
    await tester.tap(dropdown);
    await tester.pumpAndSettle();
    final context = tester.element(dropdown);
    await tester.tap(find.text(destination.label(context)).last);
  }
  await tester.pumpAndSettle();
}
