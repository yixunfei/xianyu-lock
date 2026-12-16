import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/toolbox_network_io.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('public-space network address policy', () {
    test('accepts ordinary globally routable addresses', () {
      for (final value in <String>[
        '1.1.1.1',
        '8.8.8.8',
        '93.184.216.34',
        '2606:4700:4700::1111',
        '2a00:1450:4001:81b::200e',
      ]) {
        expect(
          toolboxNetworkAddressIsGloballyRoutable(_address(value)),
          isTrue,
          reason: value,
        );
      }
    });

    test('rejects local, reserved, documentation, and transition ranges', () {
      for (final value in <String>[
        '0.0.0.1',
        '10.0.0.1',
        '100.64.0.1',
        '127.0.0.1',
        '168.63.129.16',
        '169.254.169.254',
        '172.16.0.1',
        '192.0.2.1',
        '192.168.1.1',
        '198.18.0.1',
        '198.51.100.1',
        '203.0.113.1',
        '224.0.0.1',
        '::',
        '::1',
        '::ffff:127.0.0.1',
        'fc00::1',
        'fe80::1',
        '2001:db8::1',
        '2002::1',
        '3fff::1',
        'ff02::1',
      ]) {
        expect(
          toolboxNetworkAddressIsGloballyRoutable(_address(value)),
          isFalse,
          reason: value,
        );
      }
    });

    test('rejects ambiguous local host forms before DNS lookup', () {
      for (final value in <String>[
        '',
        'localhost',
        'service.localhost',
        '2130706433',
        '0x7f000001',
        '127.0.0.1',
        '127.1',
        '[::1]',
      ]) {
        expect(
          toolboxNetworkHostIsLocalOrNumeric(value),
          isTrue,
          reason: value,
        );
      }
      expect(toolboxNetworkHostIsLocalOrNumeric('8.8.8.8'), isFalse);
      expect(toolboxNetworkHostIsLocalOrNumeric('cdn.example.com'), isFalse);
    });

    test('matches only an explicitly pinned allowed address', () {
      final publicAddress = _address('1.1.1.1');
      final otherAddress = _address('8.8.8.8');
      final privateAddress = _address('127.0.0.1');

      expect(
        toolboxNetworkAddressMatches(publicAddress, <InternetAddress>[
          publicAddress,
        ], requirePublicAddress: true),
        isTrue,
      );
      expect(
        toolboxNetworkAddressMatches(publicAddress, <InternetAddress>[
          otherAddress,
        ], requirePublicAddress: true),
        isFalse,
      );
      expect(
        toolboxNetworkAddressMatches(privateAddress, <InternetAddress>[
          privateAddress,
        ], requirePublicAddress: true),
        isFalse,
      );
    });
  });
}

InternetAddress _address(String value) => InternetAddress.tryParse(value)!;
