import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_lan_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_lan.dart';

void main() {
  test(
    'shipped LAN ABI accepts the v1 layout and rejects an unproved runtime',
    () async {
      await expectLater(
        createCommunicationLanEndpoint('127.0.0.1:0'),
        throwsA(
          isA<CommunicationLanException>().having(
            (e) => e.code,
            'native error',
            12,
          ),
        ),
      );
    },
    skip:
        !(Platform.isWindows ||
            Platform.isAndroid ||
            Platform.isIOS ||
            Platform.isMacOS),
  );
}
