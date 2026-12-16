import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_channel_panel.dart';

import 'channel_session_support.dart';

void main() {
  for (final size in [const Size(360, 860), const Size(1100, 820)]) {
    testWidgets('channel controls render at ${size.width.toInt()} px', (
      tester,
    ) async {
      await tester.binding.setSurfaceSize(size);
      addTearDown(() => tester.binding.setSurfaceSize(null));
      const directory = String.fromEnvironment('CHANNEL_VISUAL_DIR');
      if (directory.isNotEmpty && Platform.isWindows) {
        await tester.runAsync(() async {
          final loader = FontLoader('ChannelReview');
          loader.addFont(
            File('C:/Windows/Fonts/segoeui.ttf')
                .readAsBytes()
                .then((bytes) => bytes.buffer.asByteData()),
          );
          await loader.load();
          final icons = FontLoader('MaterialIcons')
            ..addFont(rootBundle.load('fonts/MaterialIcons-Regular.otf'));
          await icons.load();
        });
      }
      final session = channelSession(client: ChannelMailboxClient());
      addTearDown(session.dispose);
      await tester.runAsync(() => session.configureMailbox(channelSettings()));
      final key = GlobalKey();
      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData(
            useMaterial3: true,
            fontFamily: directory.isEmpty ? null : 'ChannelReview',
          ),
          home: RepaintBoundary(
            key: key,
            child: Scaffold(
              appBar: AppBar(title: const Text('Secure communication')),
              body: SingleChildScrollView(
                padding: const EdgeInsets.all(16),
                child: SecureCommunicationChannelPanel(
                  session: session,
                  enabled: true,
                  outgoing: channelArtifact(),
                  selectedTransport: SecureTransportKind.mailbox,
                  run: (action) => action(),
                  send: () async {},
                  save: () async {},
                  importFile: () async {},
                  cancel: session.cancel,
                ),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      final send = tester.widget<OutlinedButton>(
        find.byKey(const ValueKey('communication_channel_send')),
      );
      expect(send.onPressed, isNotNull);
      if (directory.isNotEmpty) {
        await tester.runAsync(() async {
          final boundary =
              key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
          final image = await boundary.toImage();
          try {
            final data = await image.toByteData(format: ui.ImageByteFormat.png);
            final file = File('$directory/channels-${size.width.toInt()}.png');
            await file.parent.create(recursive: true);
            await file.writeAsBytes(data!.buffer.asUint8List());
          } finally {
            image.dispose();
          }
        });
      }
    });
  }
}
