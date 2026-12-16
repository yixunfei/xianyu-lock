import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_direct_socket_transport.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'retired route cannot reserve operations before or after closure',
    () async {
      final adapter = SecureDirectSocketTransportAdapter(
        endpoint: SecureDirectPeerEndpoint.admitted(
          host: '127.0.0.1',
          port: 4040,
          sessionToken: Uint8List.fromList([1, 2, 3]),
        ),
      );
      final capsule = OpaqueDeliveryCapsule(Uint8List(32));
      expect(() => adapter.operationIdFor(capsule), throwsUnsupportedError);
      await adapter.cancel('direct_retired_01');
      expect(
        await adapter.watchProgress('direct_retired_01').toList(),
        isEmpty,
      );
      await adapter.close();
      await adapter.close();
      expect(() => adapter.operationIdFor(capsule), throwsUnsupportedError);
      final capability = await adapter.capability();
      expect(capability.state, SecureCapabilityState.unavailable);
      expect(capability.reasonCode, 'direct_adapter_closed');
      expect(capability.maxBytes, 0);
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
}
