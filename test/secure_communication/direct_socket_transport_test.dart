import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';

import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_direct_socket_transport.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_registry.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'retired TCP route never connects or reports an echo as delivery',
    () async {
      var connections = 0;
      final adapter = SecureDirectSocketTransportAdapter(
        endpoint: SecureDirectPeerEndpoint.admitted(
          host: '127.0.0.1',
          port: 4040,
          sessionToken: Uint8List.fromList(List.filled(16, 7)),
        ),
        connector: (_, _) {
          connections++;
          throw StateError('Retired route attempted network IO.');
        },
      );
      addTearDown(adapter.close);
      final capability = await adapter.capability();
      expect(capability.state, SecureCapabilityState.unavailable);
      expect(capability.reasonCode, 'direct_plain_tcp_retired');
      expect(capability.maxBytes, 0);
      final capsule = OpaqueDeliveryCapsule(Uint8List(32));
      for (final selection in [
        const SecureTransportSelection(
          kind: SecureTransportKind.direct,
          explicitUserChoice: true,
        ),
        const SecureTransportSelection(
          kind: SecureTransportKind.automatic,
          explicitUserChoice: false,
        ),
      ]) {
        await expectLater(
          adapter.sendExact(
            capsule: capsule,
            selection: selection,
            totalTimeout: const Duration(seconds: 1),
            idleTimeout: const Duration(milliseconds: 100),
          ),
          throwsUnsupportedError,
        );
        await expectLater(
          SecureTransportRegistry([adapter]).sendExact(
            capsule: capsule,
            selection: selection,
            totalTimeout: const Duration(seconds: 1),
            idleTimeout: const Duration(milliseconds: 100),
          ),
          throwsA(CommunicationOperationIssue.transportUnavailable),
        );
      }
      expect(connections, 0);
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
}
