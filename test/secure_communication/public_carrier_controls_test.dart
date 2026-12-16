import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/public_carrier_reference.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_public_carrier_panel.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_send_history.dart';

import 'channel_session_support.dart';
import 'public_carrier_test_support.dart';

void main() {
  for (final size in [const Size(360, 860), const Size(1100, 820)]) {
    _formTest(size);
    _historyTest(size);
  }
}

void _formTest(Size size) {
  testWidgets('public carrier form validates explicit URLs at ${size.width}', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(size);
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await _fonts(tester);
    final session = channelSession();
    addTearDown(session.dispose);
    var published = 0;
    Uri? requested;
    String? hash;
    final boundary = GlobalKey();
    await tester.pumpWidget(
      MaterialApp(
        theme: ThemeData(fontFamily: 'CarrierReview'),
        home: RepaintBoundary(
          key: boundary,
          child: Scaffold(
            body: SingleChildScrollView(
              padding: const EdgeInsets.all(16),
              child: SecureCommunicationPublicCarrierPanel(
                session: session,
                enabled: true,
                outgoing: channelArtifact(),
                run: (action) => action(),
                publish: (_) async {
                  published++;
                },
                receive: (uri, digest) async {
                  requested = uri;
                  hash = digest;
                },
              ),
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<OutlinedButton>(
            find.byKey(const ValueKey('communication_public_publish')),
          )
          .onPressed,
      isNull,
    );
    final receive = find.byKey(const ValueKey('communication_public_receive'));
    await tester.tap(receive);
    await tester.pumpAndSettle();
    expect(requested, isNull);
    await tester.enterText(
      find.byKey(const ValueKey('communication_public_url')),
      'https://localhost/carrier.png',
    );
    await tester.tap(receive);
    await tester.pumpAndSettle();
    expect(requested, isNull);
    await tester.enterText(
      find.byKey(const ValueKey('communication_public_url')),
      TestPublicSession.uri.toString(),
    );
    await tester.enterText(
      find.byKey(const ValueKey('communication_public_fingerprint')),
      'A' * 64,
    );
    await tester.tap(receive);
    await tester.pumpAndSettle();
    expect(requested, TestPublicSession.uri);
    expect(hash, 'a' * 64);
    expect(published, 0);
    expect(tester.takeException(), isNull);
    await _screenshot(tester, boundary, 'public-${size.width.toInt()}');
  });
}

void _historyTest(Size size) {
  testWidgets('public send history wraps a long URL at ${size.width}', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(size);
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await _fonts(tester);
    final store = InMemorySecureCommunicationSendRecordStore();
    final pending = SecureCommunicationSendRecord(
      logicalOperationId: 'public-1',
      attemptId: 'attempt-1',
      selection: publicSelection,
      capsule: OpaqueDeliveryCapsule(channelArtifact().encode()),
      status: SecureCommunicationSendRecordStatus.pending,
      updatedAt: DateTime.utc(2026, 9, 12),
    );
    await store.write(pending);
    final bound = pending.bindTransport('transport-1');
    await store.write(bound);
    final url = Uri.parse('https://filebin.net/${'a' * 240}/carrier.png');
    await store.write(
      bound.settle(
        SecureCommunicationSendRecordStatus.accepted,
        receipt: TransportDispatchReceipt(
          operationId: 'transport-1',
          transport: SecureTransportKind.publicCarrier,
          accepted: true,
          capsuleDigest: pending.capsuleDigest,
          capsuleLength: pending.capsuleLength,
        ),
        publicCarrier: SecurePublicCarrierReference(
          uri: url,
          fingerprint: Uint8List.fromList(List.filled(32, 8)),
        ),
      ),
    );
    final session = channelSession(sendRecordStore: store);
    addTearDown(session.dispose);
    var exports = 0;
    final boundary = GlobalKey();
    await tester.pumpWidget(
      RepaintBoundary(
        key: boundary,
        child: MaterialApp(
          theme: ThemeData(fontFamily: 'CarrierReview'),
          home: Scaffold(
            body: SecureCommunicationSendHistory(
              session: session,
              enabled: true,
              selection: publicSelection,
              run: (action) => action(),
              export: (_) async {
                exports++;
              },
              onAccepted: () {},
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.byKey(const ValueKey('communication_send_history')));
    await tester.pumpAndSettle();
    expect(find.text(url.toString()), findsOneWidget);
    expect(tester.takeException(), isNull);
    await _screenshot(tester, boundary, 'public-history-${size.width.toInt()}');
    final export = find.byKey(const ValueKey('send_record_export_attempt-1'));
    await tester.ensureVisible(export);
    await tester.tap(export);
    await tester.pumpAndSettle();
    expect(exports, 1);
  });
}

Future<void> _fonts(WidgetTester tester) async {
  const directory = String.fromEnvironment('CHANNEL_VISUAL_DIR');
  if (directory.isEmpty || !Platform.isWindows) return;
  await tester.runAsync(() async {
    final font = FontLoader('CarrierReview')
      ..addFont(
        File('C:/Windows/Fonts/segoeui.ttf')
            .readAsBytes()
            .then((b) => b.buffer.asByteData()),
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
  String name,
) async {
  const directory = String.fromEnvironment('CHANNEL_VISUAL_DIR');
  if (directory.isEmpty) return;
  await tester.runAsync(() async {
    final boundary =
        key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    final image = await boundary.toImage();
    try {
      final data = await image.toByteData(format: ui.ImageByteFormat.png);
      final file = File('$directory/$name.png');
      await file.parent.create(recursive: true);
      await file.writeAsBytes(data!.buffer.asUint8List());
    } finally {
      image.dispose();
    }
  });
}
