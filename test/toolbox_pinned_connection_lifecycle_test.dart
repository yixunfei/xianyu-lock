import 'dart:async';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/toolbox_network_io.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'cancel before connector returns closes late socket without TLS',
    () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final received = <int>[];
      final done = Completer<void>();
      final subscription = server.listen((socket) {
        socket.listen(
          received.addAll,
          onDone: () {
            socket.destroy();
            done.complete();
          },
        );
      });
      addTearDown(() async {
        await subscription.cancel();
        await server.close();
      });
      final connecting = Completer<ConnectionTask<Socket>>();
      var attempts = 0;
      final task = await toolboxCreatePinnedConnection(
        Uri.parse('https://localhost:${server.port}'),
        [InternetAddress.loopbackIPv4, InternetAddress.loopbackIPv4],
        requirePublicAddress: false,
        connector: (_, _) {
          attempts++;
          return connecting.future;
        },
      );
      final failure = expectLater(task.socket, throwsA(isA<Exception>()));
      task.cancel();
      final raw = await Socket.connect(
        InternetAddress.loopbackIPv4,
        server.port,
      );
      // Simulate a connector whose native completion raced with cancellation.
      connecting.complete(ConnectionTask.fromSocket(Future.value(raw), () {}));
      await failure;
      await done.future.timeout(const Duration(seconds: 2));
      expect(
        received,
        isEmpty,
        reason: 'No TLS ClientHello after cancellation',
      );
      expect(attempts, 1, reason: 'Cancellation must stop address fallback');
    },
  );
}
