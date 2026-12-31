import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/attachment_source_cleanup.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_android_attachment_source.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_ios_attachment_source.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_attachment_panel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const _id = 'partial-copy';
const _pending = {'id': _id, 'status': 'cancelled', 'cleanupPending': true};

void main() {
  test('cancel and late picker replies share one bounded cleanup', () async {
    final notices = <AttachmentCleanupNotice>[];
    final methods = <String>[];
    final cleanup = AttachmentPickerCleanup((method) async {
      methods.add(method);
      if (method == 'cancel') return _pending;
      throw PlatformException(code: 'cleanup_pending');
    }, notices.add);
    final cancellation = cleanup.cancel();
    cleanup.observe(_pending);
    await cancellation;
    cleanup.observe(_pending);
    await cleanup.cancel();
    expect(methods, ['cancel', 'release', 'release', 'release']);
    expect(notices, [AttachmentCleanupNotice.unconfirmed]);
  });

  test('ordinary picker cancellation has no cleanup warning', () async {
    final notices = <AttachmentCleanupNotice>[];
    final methods = <String>[];
    final cleanup = AttachmentPickerCleanup((method) async {
      methods.add(method);
      return {'id': _id, 'status': 'cancelled'};
    }, notices.add);
    cleanup.observe({'id': _id, 'status': 'cancelled'});
    await cleanup.cancel();
    expect(methods, ['cancel']);
    expect(notices, isEmpty);
  });

  _registerPartialCopyTests();
}

void _registerPartialCopyTests() {
  for (final (status, expected, confirmed) in [
    ('readFailed', 'The selected file could not be read.', false),
    ('tooLarge', 'The selected file exceeds the size limit', true),
    ('cancelled', 'Cancelled', false),
  ]) {
    testWidgets(
      'partial copy preserves $status and reports cleanup separately',
      (tester) async {
        final coordinator = ToolboxPickerInteractionCoordinator();
        addTearDown(coordinator.dispose);
        final methods = <String>[];
        var sends = 0;
        var picks = 0;
        final reply = {..._pending, 'status': status};
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: SingleChildScrollView(
                child: SecureCommunicationAttachmentPanel(
                  storageRoot: '/unused',
                  sessionKey: 'first',
                  coordinator: coordinator,
                  enabled: true,
                  isCurrent: () => true,
                  runExclusive: (action) => action(),
                  pickSource: (onCleanup) async {
                    picks++;
                    final cleanup = AttachmentPickerCleanup((method) async {
                      methods.add(method);
                      if (confirmed && methods.length == 2) {
                        return {'id': _id, 'status': 'released'};
                      }
                      throw PlatformException(code: 'cleanup_pending');
                    }, onCleanup);
                    try {
                      cleanup.observe(reply);
                      final parse = status == 'readFailed'
                          ? SecureCommunicationAndroidAttachmentSourcePicker
                                .parseSelectedResponse
                          : SecureCommunicationIosAttachmentSourcePicker
                                .parseSelectedResponse;
                      parse(reply, id: _id, maxBytes: 4096);
                      return null;
                    } finally {
                      await cleanup.cancel();
                    }
                  },
                  revalidate: () async {},
                  sendManifest: (_) async => sends++,
                ),
              ),
            ),
          ),
        );
        await tester.tap(find.text('Choose attachment and send manifest'));
        await tester.pumpAndSettle();
        expect(picks, 1);
        expect(sends, 0);
        expect(methods, List.filled(confirmed ? 2 : 3, 'release'));
        expect(find.textContaining(expected), findsOneWidget);
        final i18n = AppI18n('en');
        final warning = i18n.t(
          'toolbox.crypto.secure_communication.attachment_panel.source_cleanup_unconfirmed',
        );
        final retried = i18n.t(
          'toolbox.crypto.secure_communication.attachment_panel.source_cleanup_retried',
        );
        expect(find.text(warning), confirmed ? findsNothing : findsOneWidget);
        expect(find.text(retried), confirmed ? findsOneWidget : findsNothing);
        expect(find.textContaining(_id), findsNothing);
      },
    );
  }
}
