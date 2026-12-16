import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_send_history.dart';

import 'channel_session_support.dart';
import 'provider_file_send_support.dart';
import 'send_record_support.dart';

void main() {
  for (final width in [360.0, 1100.0]) {
    for (final matches in [true, false]) {
      testWidgets(
        'file verification result $matches at $width preserves the barrier',
        (tester) async {
          tester.view.physicalSize = Size(width, 800);
          tester.view.devicePixelRatio = 1;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);
          final store = ProviderRecordStore();
          final pending = recordFixture(selection: channelFileSelection);
          await store.write(pending);
          await store.write(
            pending.settle(SecureCommunicationSendRecordStatus.indeterminate),
          );
          final session = channelSession(sendRecordStore: store);
          addTearDown(session.dispose);
          var verifications = 0;
          await tester.pumpWidget(
            MaterialApp(
              home: Scaffold(
                body: SecureCommunicationSendHistory(
                  session: session,
                  enabled: true,
                  selection: channelFileSelection,
                  run: (action) => action(),
                  export: (_) async => fail('Unexpected export'),
                  onAccepted: () =>
                      fail('Verification must not report transport acceptance'),
                  verifyFile: (record) async {
                    expect(record.attemptId, pending.attemptId);
                    verifications++;
                    return matches;
                  },
                ),
              ),
            ),
          );
          await tester.tap(
            find.byKey(const ValueKey('communication_send_history')),
          );
          await tester.pumpAndSettle();
          expect(verifications, 0);
          final verify = find.byKey(
            const ValueKey('send_record_verify_attempt-1'),
          );
          await tester.ensureVisible(verify);
          await tester.tap(verify);
          await tester.pumpAndSettle();
          expect(verifications, 1);
          expect(find.text('File verification'), findsOneWidget);
          expect(
            find.textContaining(
              matches ? 'matches the original' : 'differs from the original',
            ),
            findsOneWidget,
          );
          expect((await store.list()).single.canRetry, isFalse);
          expect(tester.takeException(), isNull);
          await tester.tap(find.text('Close'));
          await tester.pumpAndSettle();
        },
      );
    }
  }
}
