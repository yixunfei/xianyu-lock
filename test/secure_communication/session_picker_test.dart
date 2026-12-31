import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_session_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('session picker shows readable ordinal labels', (tester) async {
    var additions = 0;
    const first = 'first-internal-generation';
    const second = 'second-internal-generation';
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SecureCommunicationSessionPicker(
            keys: const [first, second],
            selected: first,
            enabled: true,
            onSelected: (_) {},
            onAdd: () => additions++,
          ),
        ),
      ),
    );

    expect(find.textContaining('Conversation 1'), findsOneWidget);
    expect(find.text(first), findsNothing);
    await tester.tap(find.byKey(const ValueKey('communication_add_contact')));
    expect(additions, 1);
    await tester.tap(find.byType(DropdownButton<String>));
    await tester.pumpAndSettle();
    expect(find.textContaining('Conversation 2'), findsOneWidget);
    expect(find.text(second), findsNothing);
    await tester.tap(find.textContaining('Conversation 2').last);
    await tester.pumpAndSettle();
    expect(find.textContaining('Conversation 1'), findsOneWidget);
    expect(find.textContaining('Conversation 2'), findsNothing);
    expect(
      tester
          .widget<DropdownButton<String>>(find.byType(DropdownButton<String>))
          .value,
      first,
    );
    expect(tester.takeException(), isNull);
  });
}
