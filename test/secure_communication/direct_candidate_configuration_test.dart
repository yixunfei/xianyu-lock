import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_direct_ports.dart';

import 'product_flow_support.dart';

void main() {
  test(
    'candidate sources retain explicit order and immutable configuration',
    () {
      final servers = ['1.1.1.1:3478', '9.9.9.9:3478'];
      final configuration = _configuration(
        address: '8.8.8.8:4433',
        servers: servers,
      );
      servers.clear();
      expect(configuration.advertisedAddress, '8.8.8.8:4433');
      expect(configuration.explicitStunServers, [
        '1.1.1.1:3478',
        '9.9.9.9:3478',
      ]);
      expect(
        () => configuration.stunServers.add('8.8.8.8:3478'),
        throwsUnsupportedError,
      );
    },
  );

  test('STUN-only candidates do not invent a public route', () {
    final configuration = _configuration(servers: ['1.1.1.1:3478']);
    expect(configuration.advertisedAddress, isNull);
    expect(configuration.explicitStunServers, ['1.1.1.1:3478']);
  });

  test(
    'empty, duplicate and excessive source sets are rejected before native I/O',
    () {
      for (final servers in <List<String>>[
        [],
        [''],
        ['1.1.1.1:3478', '1.1.1.1:3478'],
        ['1.1.1.1:3478', '8.8.8.8:3478', '9.9.9.9:3478'],
      ]) {
        expect(() => _configuration(servers: servers), throwsArgumentError);
      }
      expect(() => _configuration(servers: ['x' * 129]), throwsArgumentError);
    },
  );

  test('single-source modes cannot silently add STUN contacts', () {
    for (final mode in [
      CommunicationDirectAddressMode.configured,
      CommunicationDirectAddressMode.stun,
    ]) {
      expect(
        () => _configuration(
          address: '8.8.8.8:3478',
          servers: ['1.1.1.1:3478'],
          mode: mode,
        ),
        throwsArgumentError,
      );
      final configuration = _configuration(address: '8.8.8.8:3478', mode: mode);
      expect(
        configuration.explicitStunServers,
        mode == CommunicationDirectAddressMode.stun
            ? ['8.8.8.8:3478']
            : isEmpty,
      );
      expect(
        configuration.advertisedAddress,
        mode == CommunicationDirectAddressMode.stun ? null : '8.8.8.8:3478',
      );
    }
  });
}

CommunicationDirectConfiguration _configuration({
  String address = '',
  List<String> servers = const [],
  CommunicationDirectAddressMode mode =
      CommunicationDirectAddressMode.candidates,
}) => CommunicationDirectConfiguration(
  admission: FlowAdmission(),
  generation: flowBytes(16, 1),
  listen: '0.0.0.0:0',
  address: address,
  mode: mode,
  stunServers: servers,
);
